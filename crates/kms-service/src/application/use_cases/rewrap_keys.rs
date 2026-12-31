use crate::config::acl::{CompiledAcl, ControlAction, authorize_control_action};
use crate::domain::audit::models::{AuditAction, AuditLog, AuditStatus, RequestContext};
use crate::domain::audit::repository::AuditRepository;
use crate::domain::audit::service::AuditService;
use crate::domain::crypto::{KmsCryptoService, key_material_context};
use crate::domain::keys::models::ServiceId;
use crate::domain::keys::repository::{RewrapJobClaim, RewrapKeyUpdate, RewrapRepository};
use crate::errors::{AppError, AppResult};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_REWRAP_BATCH_SIZE: usize = 25;

fn rewrap_audit_event(
    context: &RequestContext,
    target_version: i32,
    phase: &str,
    details: serde_json::Value,
) -> AuditLog {
    AuditLog::new(
        Uuid::now_v7(),
        context.actor_id.clone(),
        ServiceId("master-keyring".into()),
        AuditAction::RewrapKeys,
        crate::domain::keys::models::KeyAlgorithm::AES256GCM,
        AuditStatus::Success,
        None,
        Some(context.operation_id.clone()),
        Some(context.operation_id.clone()),
        None,
        Some(
            serde_json::json!({
                "phase": phase,
                "target_master_version": target_version,
                "details": details,
            })
            .to_string(),
        ),
        chrono::Utc::now(),
    )
}

pub struct RewrapKeysInput {
    pub target_master_version: i32,
    pub batch_size: usize,
    pub caller_service: ServiceId,
    pub operation_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapKeysOutput {
    pub target_master_version: i32,
    pub rewrapped_this_run: usize,
    pub total_rewrapped: u64,
    pub completed: bool,
}

pub async fn rewrap_keys<R, A>(
    key_repo: Arc<R>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    audit_service: Arc<AuditService<A>>,
    acl_policy: Arc<CompiledAcl>,
    input: RewrapKeysInput,
) -> AppResult<RewrapKeysOutput>
where
    R: RewrapRepository + Send + Sync,
    A: AuditRepository,
{
    let context = RequestContext {
        operation_id: input.operation_id.to_string(),
        nonce: None,
        actor_id: input.caller_service.clone(),
        ip: None,
        user_agent: None,
    };
    if !authorize_control_action(
        &acl_policy,
        &input.caller_service,
        &ControlAction::RewrapKeys,
    ) {
        audit_service
            .record_access_denied(
                &context,
                AuditAction::AdminOperationDenied,
                "Administrative ACL denied",
            )
            .await?;
        return Err(AppError::Unauthorized);
    }

    audit_service
        .record_success(
            &context,
            AuditAction::RewrapKeys,
            Some(serde_json::json!({
                "phase": "started",
                "target_master_version": input.target_master_version,
                "batch_size": input.batch_size,
            })),
        )
        .await?;

    if !(1..=MAX_REWRAP_BATCH_SIZE).contains(&input.batch_size) {
        audit_service
            .record_validation_failure(
                &context,
                AuditAction::RewrapKeys,
                "Invalid rewrap batch size",
            )
            .await?;
        return Err(AppError::ValidationError(format!(
            "Rewrap batch size must be between 1 and {MAX_REWRAP_BATCH_SIZE}"
        )));
    }

    let active_version = match crypto_service.current_master_key_version().await {
        Ok(version) => version,
        Err(error) => {
            audit_service
                .record_failure(
                    &context,
                    AuditAction::RewrapKeys,
                    "Could not verify active master-key version".into(),
                )
                .await?;
            return Err(error);
        }
    };
    if active_version != input.target_master_version {
        audit_service
            .record_validation_failure(
                &context,
                AuditAction::RewrapKeys,
                "Target master key version is not active",
            )
            .await?;
        return Err(AppError::ValidationError(format!(
            "Target master key version {} does not match vHSM active version {}",
            input.target_master_version, active_version
        )));
    }

    let worker_id = Uuid::now_v7();
    let claim = match key_repo
        .claim_rewrap_job(
            input.target_master_version,
            worker_id,
            &input.caller_service,
            input.operation_id,
        )
        .await
    {
        Ok(claim) => claim,
        Err(error) => {
            audit_service
                .record_failure(
                    &context,
                    AuditAction::RewrapKeys,
                    "Could not acquire rewrap job lease".into(),
                )
                .await?;
            return Err(error);
        }
    };
    let (mut cursor, mut total_rewrapped) = match claim {
        RewrapJobClaim::Acquired {
            last_key_id,
            processed_count,
        } => (last_key_id, processed_count),
        RewrapJobClaim::Completed { processed_count } => {
            let output = RewrapKeysOutput {
                target_master_version: input.target_master_version,
                rewrapped_this_run: 0,
                total_rewrapped: processed_count,
                completed: true,
            };
            audit_service
                .record_success(
                    &context,
                    AuditAction::RewrapKeys,
                    Some(serde_json::json!({
                        "phase": "already_completed",
                        "target_master_version": input.target_master_version,
                        "total_rewrapped": processed_count,
                    })),
                )
                .await?;
            return Ok(output);
        }
        RewrapJobClaim::Busy => {
            audit_service
                .record_failure(
                    &context,
                    AuditAction::RewrapKeys,
                    "Another authorized rewrap operation owns the lease".into(),
                )
                .await?;
            return Err(AppError::Conflict(
                "A rewrap worker already owns this target version".into(),
            ));
        }
    };

    let initial_total = total_rewrapped;
    let result = async {
        loop {
            if !key_repo
                .renew_rewrap_lease(input.target_master_version, worker_id)
                .await?
            {
                return Err(AppError::Conflict(
                    "Rewrap worker lost its durable lease".into(),
                ));
            }

            let batch = key_repo
                .get_rewrap_batch(input.target_master_version, cursor, input.batch_size)
                .await?;
            if batch.is_empty() {
                if key_repo
                    .finish_or_restart_rewrap(
                        input.target_master_version,
                        worker_id,
                        rewrap_audit_event(
                            &context,
                            input.target_master_version,
                            "completed",
                            serde_json::json!({
                                "total_rewrapped": total_rewrapped,
                                "operation_id": input.operation_id,
                            }),
                        ),
                    )
                    .await?
                {
                    return Ok(RewrapKeysOutput {
                        target_master_version: input.target_master_version,
                        rewrapped_this_run: usize::try_from(total_rewrapped - initial_total)
                            .map_err(|_| {
                                AppError::Internal("Run progress exceeds platform size".into())
                            })?,
                        total_rewrapped,
                        completed: true,
                    });
                }
                // A global pending-row check found work before the saved keyset cursor.
                cursor = None;
                continue;
            }

            let last_key_id = batch.last().map(|key| key.id).ok_or_else(|| {
                AppError::Internal("Non-empty rewrap batch had no last key".into())
            })?;
            let mut updates = Vec::with_capacity(batch.len());
            for key in batch {
                if key.encrypted_private_key.master_key_version >= input.target_master_version {
                    continue;
                }
                if !key_repo
                    .renew_rewrap_lease(input.target_master_version, worker_id)
                    .await?
                {
                    return Err(AppError::Conflict(
                        "Rewrap worker lost its durable lease".into(),
                    ));
                }

                let context = key_material_context(&key.service_id.0, key.algorithm, key.version);
                let decrypted = Zeroizing::new(
                    crypto_service
                        .decrypt(&key.encrypted_private_key, context.clone())
                        .await?,
                );
                let encrypted = crypto_service.encrypt(decrypted.as_ref(), context).await?;
                if encrypted.master_key_version != input.target_master_version {
                    return Err(AppError::Conflict(format!(
                        "vHSM active key changed during rewrap (expected {}, got {})",
                        input.target_master_version, encrypted.master_key_version
                    )));
                }
                updates.push(RewrapKeyUpdate {
                    id: key.id,
                    expected_master_key_version: key.encrypted_private_key.master_key_version,
                    expected_ciphertext: key.encrypted_private_key.ciphertext,
                    encrypted,
                });
            }

            let planned_updates = updates.len();
            let updated = key_repo
                .commit_rewrap_batch(
                    input.target_master_version,
                    worker_id,
                    last_key_id,
                    updates,
                    rewrap_audit_event(
                        &context,
                        input.target_master_version,
                        "batch_committed",
                        serde_json::json!({
                            "last_key_id": last_key_id,
                            "planned_updates": planned_updates,
                        }),
                    ),
                )
                .await?;
            total_rewrapped = total_rewrapped
                .checked_add(updated as u64)
                .ok_or_else(|| AppError::Internal("Rewrap progress counter overflow".into()))?;
            cursor = Some(last_key_id);
        }
    }
    .await;

    if result.is_err()
        && let Err(release_error) = key_repo
            .release_rewrap_lease(input.target_master_version, worker_id)
            .await
    {
        return Err(AppError::Internal(format!(
            "Rewrap failed and its lease could not be released: {release_error}"
        )));
    }
    match result {
        Ok(output) => Ok(output),
        Err(error) => {
            audit_service
                .record_failure(
                    &context,
                    AuditAction::RewrapKeys,
                    "Rewrap operation failed".into(),
                )
                .await?;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::audit::models::AuditLog;
    use crate::domain::audit::repository::AuditRepository;
    use crate::domain::crypto::{GeneratedDataKey, GeneratedRootCa, KeyAlgorithm, RawKeyPair};
    use crate::domain::keys::models::{KeyPairEntity, KeyPurpose, KeyStatus, ServiceId};
    use crate::domain::keys::repository::{RewrapJobClaim, RewrapKeyUpdate};
    use chrono::Utc;
    use std::collections::{BTreeMap, HashMap};
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct FakeAuditRepo {
        logs: std::sync::Mutex<Vec<AuditLog>>,
    }

    #[async_trait::async_trait]
    impl AuditRepository for FakeAuditRepo {
        async fn record(&self, log: AuditLog) -> AppResult<()> {
            self.logs
                .lock()
                .map_err(|_| AppError::Internal("audit test mutex poisoned".into()))?
                .push(log);
            Ok(())
        }
    }

    async fn rewrap_keys<R>(
        key_repo: Arc<R>,
        crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
        input: RewrapKeysInput,
    ) -> AppResult<RewrapKeysOutput>
    where
        R: RewrapRepository + Send + Sync,
    {
        let mut actions = HashMap::new();
        actions.insert(
            input.caller_service.0.clone(),
            [ControlAction::RewrapKeys].into_iter().collect(),
        );
        super::rewrap_keys(
            key_repo,
            crypto_service,
            Arc::new(AuditService::new(Arc::new(FakeAuditRepo::default()))),
            Arc::new(CompiledAcl {
                actions,
                ..CompiledAcl::default()
            }),
            input,
        )
        .await
    }

    fn input_with_caller(
        target_master_version: i32,
        batch_size: usize,
        caller: &str,
    ) -> RewrapKeysInput {
        RewrapKeysInput {
            target_master_version,
            batch_size,
            caller_service: ServiceId(caller.into()),
            operation_id: Uuid::now_v7(),
        }
    }

    #[derive(Default)]
    struct RepoState {
        keys: BTreeMap<Uuid, KeyPairEntity>,
        owner: Option<Uuid>,
        cursor: Option<Uuid>,
        processed_count: u64,
        completed: bool,
        commits: usize,
        fail_read_after_commit: bool,
        fail_commit: bool,
        mutation_before_commit: Option<(Uuid, crate::domain::crypto::EncryptedEnvelope)>,
        audit_events: Vec<AuditLog>,
    }

    #[derive(Default)]
    struct FakeRepo {
        state: Mutex<RepoState>,
    }

    impl FakeRepo {
        async fn insert_key(&self, id: u128, version: i32, plaintext: &[u8]) {
            let encrypted = FakeCrypto::wrap(version, plaintext);
            self.state.lock().await.keys.insert(
                Uuid::from_u128(id),
                KeyPairEntity {
                    id: Uuid::from_u128(id),
                    service_id: ServiceId("svc".into()),
                    algorithm: KeyAlgorithm::Ed25519,
                    purpose: KeyPurpose::Signing,
                    public_key_pem: "public".into(),
                    encrypted_private_key: encrypted,
                    version: 1,
                    status: KeyStatus::Active,
                    created_at: Utc::now(),
                    expires_at: None,
                },
            );
        }

        async fn key(&self, id: u128) -> KeyPairEntity {
            self.state
                .lock()
                .await
                .keys
                .get(&Uuid::from_u128(id))
                .cloned()
                .expect("test key exists")
        }
    }

    impl RewrapRepository for FakeRepo {
        async fn claim_rewrap_job(
            &self,
            _target_master_version: i32,
            owner: Uuid,
            _caller_service: &ServiceId,
            _operation_id: Uuid,
        ) -> AppResult<RewrapJobClaim> {
            let mut state = self.state.lock().await;
            if state.completed {
                return Ok(RewrapJobClaim::Completed {
                    processed_count: state.processed_count,
                });
            }
            if state.owner.is_some_and(|existing| existing != owner) {
                return Ok(RewrapJobClaim::Busy);
            }
            state.owner = Some(owner);
            Ok(RewrapJobClaim::Acquired {
                last_key_id: state.cursor,
                processed_count: state.processed_count,
            })
        }

        async fn renew_rewrap_lease(
            &self,
            _target_master_version: i32,
            owner: Uuid,
        ) -> AppResult<bool> {
            Ok(self.state.lock().await.owner == Some(owner))
        }

        async fn get_rewrap_batch(
            &self,
            target_master_version: i32,
            after_id: Option<Uuid>,
            limit: usize,
        ) -> AppResult<Vec<KeyPairEntity>> {
            let mut state = self.state.lock().await;
            if state.fail_read_after_commit && state.commits > 0 {
                state.fail_read_after_commit = false;
                return Err(AppError::database_error("simulated PostgreSQL read outage"));
            }
            Ok(state
                .keys
                .range(after_id.map_or(Uuid::nil(), |id| id)..)
                .filter(|(id, key)| {
                    after_id.is_none_or(|cursor| **id > cursor)
                        && key.encrypted_private_key.master_key_version < target_master_version
                })
                .take(limit)
                .map(|(_, key)| key.clone())
                .collect())
        }

        async fn commit_rewrap_batch(
            &self,
            target_master_version: i32,
            owner: Uuid,
            last_key_id: Uuid,
            updates: Vec<RewrapKeyUpdate>,
            audit: AuditLog,
        ) -> AppResult<usize> {
            let mut state = self.state.lock().await;
            if state.fail_commit {
                return Err(AppError::database_error(
                    "simulated PostgreSQL commit outage",
                ));
            }
            if state.owner != Some(owner) {
                return Err(AppError::Conflict("lease lost".into()));
            }
            if let Some((id, encrypted)) = state.mutation_before_commit.take()
                && let Some(key) = state.keys.get_mut(&id)
            {
                key.encrypted_private_key = encrypted;
            }
            let mut updated = 0usize;
            for update in updates {
                if update.encrypted.master_key_version != target_master_version {
                    return Err(AppError::ValidationError("wrong target version".into()));
                }
                if let Some(key) = state.keys.get_mut(&update.id)
                    && key.encrypted_private_key.master_key_version
                        == update.expected_master_key_version
                    && key.encrypted_private_key.ciphertext == update.expected_ciphertext
                {
                    key.encrypted_private_key = update.encrypted;
                    updated += 1;
                }
            }
            state.cursor = Some(last_key_id);
            state.processed_count += updated as u64;
            state.commits += 1;
            state.audit_events.push(audit);
            Ok(updated)
        }

        async fn finish_or_restart_rewrap(
            &self,
            target_master_version: i32,
            owner: Uuid,
            audit: AuditLog,
        ) -> AppResult<bool> {
            let mut state = self.state.lock().await;
            if state.owner != Some(owner) {
                return Err(AppError::Conflict("lease lost".into()));
            }
            if state
                .keys
                .values()
                .any(|key| key.encrypted_private_key.master_key_version < target_master_version)
            {
                state.cursor = None;
                return Ok(false);
            }
            state.completed = true;
            state.owner = None;
            state.audit_events.push(audit);
            Ok(true)
        }

        async fn release_rewrap_lease(
            &self,
            _target_master_version: i32,
            owner: Uuid,
        ) -> AppResult<()> {
            let mut state = self.state.lock().await;
            if state.owner == Some(owner) {
                state.owner = None;
            }
            Ok(())
        }
    }

    struct FakeCrypto {
        active_version: i32,
        keys: HashMap<i32, u8>,
        unavailable: bool,
    }

    impl FakeCrypto {
        fn new(active_version: i32, versions: &[i32]) -> Self {
            Self {
                active_version,
                keys: versions
                    .iter()
                    .map(|version| (*version, *version as u8))
                    .collect(),
                unavailable: false,
            }
        }

        fn wrap(version: i32, plaintext: &[u8]) -> crate::domain::crypto::EncryptedEnvelope {
            let mask = version as u8;
            let mut ciphertext = vec![mask];
            ciphertext.extend(plaintext.iter().map(|byte| byte ^ mask));
            crate::domain::crypto::EncryptedEnvelope {
                ciphertext,
                master_key_version: version,
            }
        }
    }

    #[async_trait::async_trait]
    impl KmsCryptoService for FakeCrypto {
        async fn current_master_key_version(&self) -> AppResult<i32> {
            if self.unavailable {
                return Err(AppError::crypto_error("simulated VHSM outage"));
            }
            Ok(self.active_version)
        }

        async fn decrypt(
            &self,
            encrypted: &crate::domain::crypto::EncryptedEnvelope,
            _context: kms_core::crypto::envelope::CiphertextContext,
        ) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
            if self.unavailable {
                return Err(AppError::crypto_error("simulated VHSM outage"));
            }
            let mask = *self
                .keys
                .get(&encrypted.master_key_version)
                .ok_or_else(|| AppError::crypto_error("old key version unavailable"))?;
            if encrypted.ciphertext.first() != Some(&mask) {
                return Err(AppError::crypto_error("ciphertext version mismatch"));
            }
            Ok(zeroize::Zeroizing::new(
                encrypted.ciphertext[1..]
                    .iter()
                    .map(|byte| byte ^ mask)
                    .collect(),
            ))
        }

        async fn encrypt(
            &self,
            plaintext: &[u8],
            _context: kms_core::crypto::envelope::CiphertextContext,
        ) -> AppResult<crate::domain::crypto::EncryptedEnvelope> {
            if self.unavailable {
                return Err(AppError::crypto_error("simulated VHSM outage"));
            }
            if !self.keys.contains_key(&self.active_version) {
                return Err(AppError::crypto_error("active key version unavailable"));
            }
            Ok(Self::wrap(self.active_version, plaintext))
        }

        fn generate_ed25519_keypair(&self) -> AppResult<RawKeyPair> {
            Err(AppError::Internal("unused test method".into()))
        }
        fn generate_x25519_keypair(&self) -> AppResult<RawKeyPair> {
            Err(AppError::Internal("unused test method".into()))
        }
        fn generate_symmetric_key(&self) -> AppResult<RawKeyPair> {
            Err(AppError::Internal("unused test method".into()))
        }
        async fn generate_data_key(
            &self,
            _algorithm: KeyAlgorithm,
            _context: kms_core::crypto::envelope::CiphertextContext,
        ) -> AppResult<GeneratedDataKey> {
            Err(AppError::Internal("unused test method".into()))
        }

        async fn generate_root_ca(
            &self,
            _ca_tag: &str,
            _algorithm: &str,
            _not_after_unix: i64,
        ) -> AppResult<GeneratedRootCa> {
            Err(AppError::Internal("unused test method".into()))
        }

        async fn load_root_ca(
            &self,
            _ca_tag: &str,
            _encrypted: &[u8],
            _certificate_pem: &str,
        ) -> AppResult<()> {
            Err(AppError::Internal("unused test method".into()))
        }
    }

    fn input(target: i32, batch_size: usize) -> RewrapKeysInput {
        input_with_caller(target, batch_size, "test-admin")
    }

    #[tokio::test]
    async fn rewraps_two_versions_to_active_version() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"alpha").await;
        repo.insert_key(2, 2, b"bravo").await;
        let crypto = Arc::new(FakeCrypto::new(3, &[1, 2, 3]));

        let result = rewrap_keys(repo.clone(), crypto.clone(), input(3, 1)).await?;
        assert!(result.completed);
        assert_eq!(result.total_rewrapped, 2);
        for id in [1, 2] {
            let key = repo.key(id).await;
            assert_eq!(key.encrypted_private_key.master_key_version, 3);
            assert!(
                crypto
                    .decrypt(
                        &key.encrypted_private_key,
                        key_material_context(&key.service_id.0, key.algorithm, key.version),
                    )
                    .await
                    .is_ok()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn rewrap_requires_dedicated_grant_and_audits_authenticated_caller() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(11, 1, b"rotation secret").await;
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        let audit_repo = Arc::new(FakeAuditRepo::default());
        let audit = Arc::new(AuditService::new(audit_repo.clone()));
        let permitted_acl = Arc::new(CompiledAcl {
            actions: HashMap::from([(
                "trusted-admin".into(),
                [ControlAction::RewrapKeys].into_iter().collect(),
            )]),
            ..CompiledAcl::default()
        });
        let operation_id = Uuid::now_v7();
        let operation_id_string = operation_id.to_string();
        let result = super::rewrap_keys(
            repo.clone(),
            crypto.clone(),
            audit.clone(),
            permitted_acl,
            RewrapKeysInput {
                target_master_version: 2,
                batch_size: 1,
                caller_service: ServiceId("trusted-admin".into()),
                operation_id,
            },
        )
        .await?;
        assert!(result.completed);

        {
            let logs = audit_repo.logs.lock().unwrap();
            assert!(!logs.is_empty());
            assert!(
                logs.iter()
                    .all(|log| log.caller_service.0 == "trusted-admin")
            );
            assert!(
                logs.iter()
                    .all(|log| log.operation_id.as_deref() == Some(operation_id_string.as_str()))
            );
        }
        let persisted_events = repo.state.lock().await.audit_events.clone();
        assert!(persisted_events.len() >= 2);
        assert!(persisted_events.iter().all(|log| {
            log.caller_service.0 == "trusted-admin"
                && log.operation_id.as_deref() == Some(operation_id_string.as_str())
        }));

        // A request body cannot grant itself authority: the trusted ID comes from the
        // authenticated caller argument, and a different caller is denied before work.
        let before_commits = repo.state.lock().await.commits;
        let unauthorized_audit = Arc::new(FakeAuditRepo::default());
        let unauthorized = super::rewrap_keys(
            repo.clone(),
            crypto,
            Arc::new(AuditService::new(unauthorized_audit.clone())),
            Arc::new(CompiledAcl {
                actions: HashMap::from([(
                    "trusted-admin".into(),
                    [ControlAction::RewrapKeys].into_iter().collect(),
                )]),
                ..CompiledAcl::default()
            }),
            RewrapKeysInput {
                target_master_version: 2,
                batch_size: 1,
                caller_service: ServiceId("payload-spoofed-admin".into()),
                operation_id: Uuid::now_v7(),
            },
        )
        .await;
        assert!(matches!(unauthorized, Err(AppError::Unauthorized)));
        assert_eq!(repo.state.lock().await.commits, before_commits);
        let denial = unauthorized_audit.logs.lock().unwrap();
        assert_eq!(denial.len(), 1);
        assert_eq!(
            denial[0].status,
            crate::domain::audit::models::AuditStatus::AccessDenied
        );
        assert_eq!(denial[0].caller_service.0, "payload-spoofed-admin");
        Ok(())
    }

    #[tokio::test]
    async fn sequential_rewrap_supports_multiple_master_key_versions() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"v1").await;
        let first = Arc::new(FakeCrypto::new(2, &[1, 2]));
        rewrap_keys(repo.clone(), first, input(2, 10)).await?;
        {
            let mut state = repo.state.lock().await;
            state.owner = None;
            state.cursor = None;
            state.processed_count = 0;
            state.completed = false;
        }
        let second = Arc::new(FakeCrypto::new(3, &[1, 2, 3]));
        let result = rewrap_keys(repo.clone(), second.clone(), input(3, 10)).await?;
        assert!(result.completed);
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_batch_is_not_checkpointed_and_can_resume() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"first").await;
        repo.insert_key(2, 1, b"second").await;
        repo.state.lock().await.fail_commit = true;
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));

        assert!(
            rewrap_keys(repo.clone(), crypto.clone(), input(2, 2))
                .await
                .is_err()
        );
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            1
        );
        {
            let mut state = repo.state.lock().await;
            state.fail_commit = false;
        }
        let result = rewrap_keys(repo.clone(), crypto, input(2, 2)).await?;
        assert!(result.completed);
        assert_eq!(result.total_rewrapped, 2);
        Ok(())
    }

    #[tokio::test]
    async fn restart_resumes_from_durable_keyset_checkpoint() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        for id in 1..=3 {
            repo.insert_key(id, 1, format!("secret-{id}").as_bytes())
                .await;
        }
        repo.state.lock().await.fail_read_after_commit = true;
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));

        assert!(
            rewrap_keys(repo.clone(), crypto.clone(), input(2, 1))
                .await
                .is_err()
        );
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            2
        );
        assert_eq!(
            repo.key(2).await.encrypted_private_key.master_key_version,
            1
        );
        let result = rewrap_keys(repo.clone(), crypto, input(2, 1)).await?;
        assert!(result.completed);
        assert_eq!(
            repo.key(3).await.encrypted_private_key.master_key_version,
            2
        );
        Ok(())
    }

    #[tokio::test]
    async fn repeating_completed_request_is_idempotent() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"stable").await;
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        let first = rewrap_keys(repo.clone(), crypto.clone(), input(2, 5)).await?;
        let second = rewrap_keys(repo, crypto, input(2, 5)).await?;
        assert_eq!(first.total_rewrapped, 1);
        assert_eq!(second.total_rewrapped, 1);
        assert_eq!(second.rewrapped_this_run, 0);
        assert!(second.completed);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_rewrap_worker_is_rejected_by_job_lease() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.state.lock().await.owner = Some(Uuid::now_v7());
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        let result = rewrap_keys(repo, crypto, input(2, 5)).await;
        assert!(matches!(result, Err(AppError::Conflict(_))));
        Ok(())
    }

    #[tokio::test]
    async fn compare_and_swap_preserves_concurrent_record_update() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"original").await;
        repo.state.lock().await.mutation_before_commit =
            Some((Uuid::from_u128(1), FakeCrypto::wrap(2, b"newer-writer")));
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));

        let result = rewrap_keys(repo.clone(), crypto.clone(), input(2, 5)).await?;
        assert!(result.completed);
        let stored_key = repo.key(1).await;
        let stored = stored_key.encrypted_private_key;
        assert_eq!(
            stored.ciphertext,
            FakeCrypto::wrap(2, b"newer-writer").ciphertext
        );
        assert_eq!(
            crypto
                .decrypt(
                    &stored,
                    key_material_context(
                        &stored_key.service_id.0,
                        stored_key.algorithm,
                        stored_key.version,
                    ),
                )
                .await?
                .as_slice(),
            b"newer-writer"
        );
        Ok(())
    }

    #[tokio::test]
    async fn vhsm_failure_leaves_checkpoint_resumable() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"retry me").await;
        let mut unavailable = FakeCrypto::new(2, &[1, 2]);
        unavailable.unavailable = true;
        assert!(
            rewrap_keys(repo.clone(), Arc::new(unavailable), input(2, 5))
                .await
                .is_err()
        );
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            1
        );

        let available = Arc::new(FakeCrypto::new(2, &[1, 2]));
        assert!(
            rewrap_keys(repo.clone(), available, input(2, 5))
                .await?
                .completed
        );
        Ok(())
    }

    #[tokio::test]
    async fn postgres_failure_does_not_advance_key_or_job_checkpoint() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"durable").await;
        repo.state.lock().await.fail_commit = true;
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        assert!(
            rewrap_keys(repo.clone(), crypto.clone(), input(2, 5))
                .await
                .is_err()
        );
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            1
        );
        assert_eq!(repo.state.lock().await.cursor, None);

        repo.state.lock().await.fail_commit = false;
        assert!(rewrap_keys(repo, crypto, input(2, 5)).await?.completed);
        Ok(())
    }

    #[tokio::test]
    async fn request_requires_active_target_and_bounded_batch() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        assert!(
            rewrap_keys(repo.clone(), crypto.clone(), input(1, 1))
                .await
                .is_err()
        );
        assert!(
            rewrap_keys(repo.clone(), crypto.clone(), input(2, 0))
                .await
                .is_err()
        );
        assert!(
            rewrap_keys(repo, crypto, input(2, MAX_REWRAP_BATCH_SIZE + 1))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn stale_rows_before_cursor_are_found_before_completion() -> AppResult<()> {
        let repo = Arc::new(FakeRepo::default());
        repo.insert_key(1, 1, b"first").await;
        repo.insert_key(2, 1, b"second").await;
        // Simulates a conditional update losing to a concurrent writer that still left old wrapping.
        repo.state.lock().await.mutation_before_commit =
            Some((Uuid::from_u128(1), FakeCrypto::wrap(1, b"still-old")));
        let crypto = Arc::new(FakeCrypto::new(2, &[1, 2]));
        let result = rewrap_keys(repo.clone(), crypto, input(2, 1)).await?;
        assert!(result.completed);
        assert_eq!(
            repo.key(1).await.encrypted_private_key.master_key_version,
            2
        );
        assert_eq!(
            repo.key(2).await.encrypted_private_key.master_key_version,
            2
        );
        Ok(())
    }
}
