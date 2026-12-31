use std::sync::Arc;

use async_trait::async_trait;
use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    config::acl::{CompiledAcl, ControlAction, authorize_control_action},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            repository::{AuditCommandRepository, AuditRepository, MasterKeyActivationRecord},
            service::AuditService,
        },
        crypto::KmsCryptoService,
        keys::models::ServiceId,
    },
    errors::{AppError, AppResult},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterKeyActivationDetails {
    pub operation: String,
    pub ceremony_id: Option<Uuid>,
    pub algorithm: Option<String>,
    pub status: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct RegisterMasterKeyActivationInput {
    pub caller_service: ServiceId,
    pub ceremony_id: Uuid,
    pub details: MasterKeyActivationDetails,
    pub keyring_manifest: KeyringManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterMasterKeyActivationOutput {
    pub ceremony_id: Uuid,
    pub already_recorded: bool,
}

#[async_trait]
pub trait MasterKeyActivationNotifier: Send + Sync {
    async fn invalidate_after_activation(&self, ceremony_id: Uuid);
}

#[async_trait]
pub trait KeyringAuthorization: Send + Sync {
    async fn verify_current_manifest(&self, manifest: &KeyringManifest) -> AppResult<()>;
    async fn authorize_operations(&self, manifest: &KeyringManifest) -> AppResult<()>;
}

pub struct RegisterMasterKeyActivationUseCase<R, C, N, H> {
    repository: Arc<R>,
    audit_service: Arc<AuditService<R>>,
    crypto_service: Arc<C>,
    notifier: Arc<N>,
    keyring_authorization: Arc<H>,
    acl: Arc<CompiledAcl>,
}

impl<R, C, N, H> RegisterMasterKeyActivationUseCase<R, C, N, H>
where
    R: AuditRepository + AuditCommandRepository,
    C: KmsCryptoService,
    N: MasterKeyActivationNotifier,
    H: KeyringAuthorization,
{
    pub fn new(
        repository: Arc<R>,
        audit_service: Arc<AuditService<R>>,
        crypto_service: Arc<C>,
        notifier: Arc<N>,
        keyring_authorization: Arc<H>,
        acl: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            repository,
            audit_service,
            crypto_service,
            notifier,
            keyring_authorization,
            acl,
        }
    }

    pub async fn execute(
        &self,
        input: RegisterMasterKeyActivationInput,
    ) -> AppResult<RegisterMasterKeyActivationOutput> {
        let context = RequestContext {
            operation_id: input.ceremony_id.to_string(),
            nonce: None,
            actor_id: input.caller_service.clone(),
            ip: None,
            user_agent: None,
        };
        if !authorize_control_action(
            &self.acl,
            &input.caller_service,
            &ControlAction::MasterKeyActivate,
        ) {
            self.audit_service
                .record_access_denied(
                    &context,
                    AuditAction::AdminOperationDenied,
                    "Administrative ACL denied",
                )
                .await?;
            return Err(AppError::Forbidden);
        }

        if input.details.operation != "MasterKeyActivated" {
            return Err(AppError::ValidationError(
                "Unsupported ceremony operation".into(),
            ));
        }
        if input.details.ceremony_id != Some(input.ceremony_id) {
            return Err(AppError::ValidationError(
                "Ceremony ID is missing or does not match the activation request".into(),
            ));
        }
        if input.details.status.as_deref() != Some("SUCCESS") {
            return Err(AppError::ValidationError(
                "Invalid ceremony event status".into(),
            ));
        }
        if input.details.algorithm.as_deref() != Some("AES-256-GCM") {
            return Err(AppError::ValidationError(
                "Invalid master key activation algorithm".into(),
            ));
        }
        let declared_master_key_version = input
            .details
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("key_version"))
            .and_then(Value::as_i64)
            .and_then(|version| i32::try_from(version).ok())
            .filter(|version| *version > 0)
            .ok_or_else(|| {
                AppError::ValidationError("Invalid Master Key activation metadata".into())
            })?;
        let active_master_key_version = self.crypto_service.restored_master_key_version().await?;
        if declared_master_key_version != active_master_key_version {
            return Err(AppError::Conflict(
                "Master Key activation state mismatch".into(),
            ));
        }
        let active_entries: Vec<_> = input
            .keyring_manifest
            .versions
            .iter()
            .filter(|version| version.key_status == MasterKeyStatus::Active)
            .collect();
        if input.keyring_manifest.active_version != Some(active_master_key_version as u32)
            || active_entries.len() != 1
            || active_entries[0].key_version != active_master_key_version as u32
            || active_entries[0].ceremony_id != input.ceremony_id
        {
            return Err(AppError::Conflict(
                "Master Key activation manifest does not match the loaded keyring".into(),
            ));
        }
        self.keyring_authorization
            .verify_current_manifest(&input.keyring_manifest)
            .await?;

        let metadata = serde_json::to_string(&input.details)
            .map_err(|_| AppError::SerializationError("Invalid ceremony payload".into()))?;
        let already_recorded = !self
            .repository
            .record_master_key_activation_once(MasterKeyActivationRecord {
                id: Uuid::now_v7(),
                caller_service: input.caller_service.0,
                algorithm: "AES256GCM".to_string(),
                operation_id: input.ceremony_id.to_string(),
                metadata,
                created_at: chrono::Utc::now(),
            })
            .await?;

        self.notifier
            .invalidate_after_activation(input.ceremony_id)
            .await;

        // Persist the ACL-authorized activation audit before enabling cryptographic operations.
        // A retry after an HSM failure is idempotent and retries authorization.
        self.keyring_authorization
            .authorize_operations(&input.keyring_manifest)
            .await?;

        Ok(RegisterMasterKeyActivationOutput {
            ceremony_id: input.ceremony_id,
            already_recorded,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        audit::models::AuditLog,
        audit::repository::MasterKeyActivationRecord,
        crypto::{EncryptedEnvelope, GeneratedDataKey, GeneratedRootCa, KeyAlgorithm, RawKeyPair},
    };
    use kms_core::{
        crypto::envelope::CiphertextContext,
        keyring_manifest::{ManifestIntegrity, MasterKeyVersionMetadata},
    };
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct MemoryAuditRepository {
        audit_logs: Mutex<Vec<AuditLog>>,
        activations: Mutex<Vec<MasterKeyActivationRecord>>,
        fail_activation: bool,
    }

    #[async_trait]
    impl AuditRepository for MemoryAuditRepository {
        async fn record(&self, log: AuditLog) -> AppResult<()> {
            self.audit_logs.lock().unwrap().push(log);
            Ok(())
        }
    }

    #[async_trait]
    impl AuditCommandRepository for MemoryAuditRepository {
        async fn record_master_key_activation_once(
            &self,
            record: MasterKeyActivationRecord,
        ) -> AppResult<bool> {
            if self.fail_activation {
                return Err(AppError::database_error(
                    "simulated activation audit failure",
                ));
            }
            let mut records = self.activations.lock().unwrap();
            if records
                .iter()
                .any(|existing| existing.operation_id == record.operation_id)
            {
                return Ok(false);
            }
            records.push(record);
            Ok(true)
        }
    }

    struct FixedCrypto {
        master_key_version: i32,
    }

    #[async_trait]
    impl KmsCryptoService for FixedCrypto {
        fn generate_ed25519_keypair(&self) -> AppResult<RawKeyPair> {
            unreachable!("unused")
        }
        fn generate_x25519_keypair(&self) -> AppResult<RawKeyPair> {
            unreachable!("unused")
        }
        fn generate_symmetric_key(&self) -> AppResult<RawKeyPair> {
            unreachable!("unused")
        }
        async fn generate_data_key(
            &self,
            _: KeyAlgorithm,
            _: CiphertextContext,
        ) -> AppResult<GeneratedDataKey> {
            unreachable!("unused")
        }
        async fn generate_root_ca(&self, _: &str, _: &str, _: i64) -> AppResult<GeneratedRootCa> {
            unreachable!("unused")
        }
        async fn load_root_ca(&self, _: &str, _: &[u8], _: &str) -> AppResult<()> {
            unreachable!("unused")
        }
        async fn encrypt(&self, _: &[u8], _: CiphertextContext) -> AppResult<EncryptedEnvelope> {
            unreachable!("unused")
        }
        async fn decrypt(
            &self,
            _: &EncryptedEnvelope,
            _: CiphertextContext,
        ) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
            unreachable!("unused")
        }
        async fn current_master_key_version(&self) -> AppResult<i32> {
            Err(AppError::Internal(
                "activation should not require an authorized vHSM".into(),
            ))
        }
        async fn restored_master_key_version(&self) -> AppResult<i32> {
            Ok(self.master_key_version)
        }
    }

    #[derive(Default)]
    struct RecordingNotifier(AtomicUsize);

    #[async_trait]
    impl MasterKeyActivationNotifier for RecordingNotifier {
        async fn invalidate_after_activation(&self, _: Uuid) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingKeyringAuthorization {
        repository: Arc<MemoryAuditRepository>,
        verifications: AtomicUsize,
        authorizations: AtomicUsize,
    }

    #[async_trait]
    impl KeyringAuthorization for RecordingKeyringAuthorization {
        async fn verify_current_manifest(&self, manifest: &KeyringManifest) -> AppResult<()> {
            assert!(manifest.integrity.is_some());
            self.verifications.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn authorize_operations(&self, _: &KeyringManifest) -> AppResult<()> {
            assert!(!self.repository.activations.lock().unwrap().is_empty());
            self.authorizations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn manifest(ceremony_id: Uuid, version: u32) -> KeyringManifest {
        KeyringManifest {
            format_version: 1,
            keyring_id: Uuid::nil(),
            generation: 1,
            active_version: Some(version),
            versions: vec![MasterKeyVersionMetadata {
                key_version: version,
                algorithm_id: "AES-256-GCM".into(),
                key_purpose: "master_key".into(),
                key_status: MasterKeyStatus::Active,
                parameters: Default::default(),
                ceremony_id,
                threshold: 2,
                total_shares: 3,
                wrapped_key_format: "VKMS-v3".into(),
            }],
            integrity: Some(ManifestIntegrity {
                algorithm_id: "HMAC-SHA-256".into(),
                signer_key_version: version,
                tag: "test-manifest-tag".into(),
            }),
        }
    }

    fn use_case(
        repository: Arc<MemoryAuditRepository>,
        allowed: bool,
    ) -> RegisterMasterKeyActivationUseCase<
        MemoryAuditRepository,
        FixedCrypto,
        RecordingNotifier,
        RecordingKeyringAuthorization,
    > {
        let mut acl = CompiledAcl::default();
        if allowed {
            acl.actions.insert(
                "activator".into(),
                [ControlAction::MasterKeyActivate].into_iter().collect(),
            );
        }
        let audit_service = Arc::new(AuditService::new(repository.clone()));
        RegisterMasterKeyActivationUseCase::new(
            repository.clone(),
            audit_service,
            Arc::new(FixedCrypto {
                master_key_version: 7,
            }),
            Arc::new(RecordingNotifier::default()),
            Arc::new(RecordingKeyringAuthorization {
                repository: repository.clone(),
                verifications: AtomicUsize::new(0),
                authorizations: AtomicUsize::new(0),
            }),
            Arc::new(acl),
        )
    }

    fn input(ceremony_id: Uuid, key_version: i64) -> RegisterMasterKeyActivationInput {
        RegisterMasterKeyActivationInput {
            caller_service: ServiceId("activator".into()),
            ceremony_id,
            details: MasterKeyActivationDetails {
                operation: "MasterKeyActivated".into(),
                ceremony_id: Some(ceremony_id),
                algorithm: Some("AES-256-GCM".into()),
                status: Some("SUCCESS".into()),
                metadata: Some(serde_json::json!({"key_version": key_version})),
            },
            keyring_manifest: manifest(ceremony_id, key_version as u32),
        }
    }

    #[tokio::test]
    async fn activation_requires_acl_and_audits_denial_without_recording_activation() {
        let repository = Arc::new(MemoryAuditRepository::default());
        let use_case = use_case(repository.clone(), false);
        assert!(matches!(
            use_case.execute(input(Uuid::now_v7(), 7)).await,
            Err(AppError::Forbidden)
        ));
        assert!(repository.activations.lock().unwrap().is_empty());
        assert_eq!(
            repository.audit_logs.lock().unwrap()[0].action,
            AuditAction::AdminOperationDenied
        );
    }

    #[tokio::test]
    async fn activation_rejects_mismatched_key_version_before_repository_write() {
        let repository = Arc::new(MemoryAuditRepository::default());
        let use_case = use_case(repository.clone(), true);
        assert!(matches!(
            use_case.execute(input(Uuid::now_v7(), 8)).await,
            Err(AppError::Conflict(_))
        ));
        assert!(repository.activations.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn activation_rejects_manifest_for_a_different_ceremony_before_audit() {
        let repository = Arc::new(MemoryAuditRepository::default());
        let use_case = use_case(repository.clone(), true);
        let ceremony_id = Uuid::now_v7();
        let mut request = input(ceremony_id, 7);
        request.keyring_manifest.versions[0].ceremony_id = Uuid::now_v7();

        assert!(matches!(
            use_case.execute(request).await,
            Err(AppError::Conflict(_))
        ));
        assert!(repository.activations.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn activation_requires_matching_ceremony_id_and_explicit_event_metadata() {
        let repository = Arc::new(MemoryAuditRepository::default());
        let use_case = use_case(repository.clone(), true);
        let ceremony_id = Uuid::now_v7();

        let mut missing_id = input(ceremony_id, 7);
        missing_id.details.ceremony_id = None;
        assert!(matches!(
            use_case.execute(missing_id).await,
            Err(AppError::ValidationError(_))
        ));

        let mut mismatched_id = input(ceremony_id, 7);
        mismatched_id.details.ceremony_id = Some(Uuid::now_v7());
        assert!(matches!(
            use_case.execute(mismatched_id).await,
            Err(AppError::ValidationError(_))
        ));

        let mut missing_status = input(ceremony_id, 7);
        missing_status.details.status = None;
        assert!(matches!(
            use_case.execute(missing_status).await,
            Err(AppError::ValidationError(_))
        ));

        let mut wrong_algorithm = input(ceremony_id, 7);
        wrong_algorithm.details.algorithm = Some("ECDSA_P256".into());
        assert!(matches!(
            use_case.execute(wrong_algorithm).await,
            Err(AppError::ValidationError(_))
        ));

        assert!(repository.activations.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn activation_is_idempotent_and_keeps_the_request_metadata_format() {
        let repository = Arc::new(MemoryAuditRepository::default());
        let notifier = Arc::new(RecordingNotifier::default());
        let mut acl = CompiledAcl::default();
        acl.actions.insert(
            "activator".into(),
            [ControlAction::MasterKeyActivate].into_iter().collect(),
        );
        let use_case = RegisterMasterKeyActivationUseCase::new(
            repository.clone(),
            Arc::new(AuditService::new(repository.clone())),
            Arc::new(FixedCrypto {
                master_key_version: 7,
            }),
            notifier.clone(),
            Arc::new(RecordingKeyringAuthorization {
                repository: repository.clone(),
                verifications: AtomicUsize::new(0),
                authorizations: AtomicUsize::new(0),
            }),
            Arc::new(acl),
        );
        let ceremony_id = Uuid::now_v7();
        let first = use_case.execute(input(ceremony_id, 7)).await.unwrap();
        let duplicate = use_case.execute(input(ceremony_id, 7)).await.unwrap();
        assert!(!first.already_recorded);
        assert!(duplicate.already_recorded);
        assert_eq!(repository.activations.lock().unwrap().len(), 1);
        let metadata: Value =
            serde_json::from_str(&repository.activations.lock().unwrap()[0].metadata).unwrap();
        assert_eq!(metadata["operation"], "MasterKeyActivated");
        assert_eq!(metadata["ceremony_id"], ceremony_id.to_string());
        assert_eq!(metadata["metadata"]["key_version"], 7);
        assert_eq!(notifier.0.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn audit_repository_failure_is_propagated_without_cache_invalidation() {
        let repository = Arc::new(MemoryAuditRepository {
            fail_activation: true,
            ..MemoryAuditRepository::default()
        });
        let notifier = Arc::new(RecordingNotifier::default());
        let mut acl = CompiledAcl::default();
        acl.actions.insert(
            "activator".into(),
            [ControlAction::MasterKeyActivate].into_iter().collect(),
        );
        let use_case = RegisterMasterKeyActivationUseCase::new(
            repository,
            Arc::new(AuditService::new(
                Arc::new(MemoryAuditRepository::default()),
            )),
            Arc::new(FixedCrypto {
                master_key_version: 7,
            }),
            notifier.clone(),
            Arc::new(RecordingKeyringAuthorization {
                repository: Arc::new(MemoryAuditRepository::default()),
                verifications: AtomicUsize::new(0),
                authorizations: AtomicUsize::new(0),
            }),
            Arc::new(acl),
        );

        assert!(matches!(
            use_case.execute(input(Uuid::now_v7(), 7)).await,
            Err(AppError::DatabaseError(_, _))
        ));
        assert_eq!(notifier.0.load(Ordering::SeqCst), 0);
    }
}
