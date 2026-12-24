use crate::domain::crypto::KmsCryptoService;
use crate::domain::keys::repository::{RewrapJobClaim, RewrapKeyUpdate, RewrapRepository};
use crate::errors::{AppError, AppResult};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_REWRAP_BATCH_SIZE: usize = 25;

pub struct RewrapKeysInput {
    pub target_master_version: i32,
    pub batch_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapKeysOutput {
    pub target_master_version: i32,
    pub rewrapped_this_run: usize,
    pub total_rewrapped: u64,
    pub completed: bool,
}

pub async fn rewrap_keys<R>(
    key_repo: Arc<R>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    input: RewrapKeysInput,
) -> AppResult<RewrapKeysOutput>
where
    R: RewrapRepository + Send + Sync,
{
    if !(1..=MAX_REWRAP_BATCH_SIZE).contains(&input.batch_size) {
        return Err(AppError::ValidationError(format!(
            "Rewrap batch size must be between 1 and {MAX_REWRAP_BATCH_SIZE}"
        )));
    }

    let active_version = crypto_service.current_master_key_version().await?;
    if active_version != input.target_master_version {
        return Err(AppError::ValidationError(format!(
            "Target master key version {} does not match vHSM active version {}",
            input.target_master_version, active_version
        )));
    }

    let worker_id = Uuid::now_v7();
    let claim = key_repo
        .claim_rewrap_job(input.target_master_version, worker_id)
        .await?;
    let (mut cursor, mut total_rewrapped) = match claim {
        RewrapJobClaim::Acquired {
            last_key_id,
            processed_count,
        } => (last_key_id, processed_count),
        RewrapJobClaim::Completed { processed_count } => {
            return Ok(RewrapKeysOutput {
                target_master_version: input.target_master_version,
                rewrapped_this_run: 0,
                total_rewrapped: processed_count,
                completed: true,
            });
        }
        RewrapJobClaim::Busy => {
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
                    .finish_or_restart_rewrap(input.target_master_version, worker_id)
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

                let decrypted = Zeroizing::new(
                    crypto_service
                        .decrypt_private_key(&key.encrypted_private_key)
                        .await?,
                );
                let encrypted = crypto_service
                    .encrypt_private_key(decrypted.as_ref())
                    .await?;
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

            let updated = key_repo
                .commit_rewrap_batch(input.target_master_version, worker_id, last_key_id, updates)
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
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::crypto::{GeneratedDataKey, KeyAlgorithm, RawKeyPair};
    use crate::domain::keys::models::{KeyPairEntity, KeyPurpose, KeyStatus, ServiceId};
    use crate::domain::keys::repository::{RewrapJobClaim, RewrapKeyUpdate};
    use chrono::Utc;
    use std::collections::{BTreeMap, HashMap};
    use tokio::sync::Mutex;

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
        mutation_before_commit: Option<(Uuid, crate::domain::crypto::EncryptedPrivateKey)>,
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
            Ok(updated)
        }

        async fn finish_or_restart_rewrap(
            &self,
            target_master_version: i32,
            owner: Uuid,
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

        fn wrap(version: i32, plaintext: &[u8]) -> crate::domain::crypto::EncryptedPrivateKey {
            let mask = version as u8;
            let mut ciphertext = vec![mask];
            ciphertext.extend(plaintext.iter().map(|byte| byte ^ mask));
            crate::domain::crypto::EncryptedPrivateKey {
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

        async fn decrypt_private_key(
            &self,
            encrypted: &crate::domain::crypto::EncryptedPrivateKey,
        ) -> AppResult<Vec<u8>> {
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
            Ok(encrypted.ciphertext[1..]
                .iter()
                .map(|byte| byte ^ mask)
                .collect())
        }

        async fn encrypt_private_key(
            &self,
            plaintext: &[u8],
        ) -> AppResult<crate::domain::crypto::EncryptedPrivateKey> {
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
        async fn generate_data_key(&self, _algorithm: KeyAlgorithm) -> AppResult<GeneratedDataKey> {
            Err(AppError::Internal("unused test method".into()))
        }
    }

    fn input(target: i32, batch_size: usize) -> RewrapKeysInput {
        RewrapKeysInput {
            target_master_version: target,
            batch_size,
        }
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
                    .decrypt_private_key(&key.encrypted_private_key)
                    .await
                    .is_ok()
            );
        }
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
        let stored = repo.key(1).await.encrypted_private_key;
        assert_eq!(
            stored.ciphertext,
            FakeCrypto::wrap(2, b"newer-writer").ciphertext
        );
        assert_eq!(crypto.decrypt_private_key(&stored).await?, b"newer-writer");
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
