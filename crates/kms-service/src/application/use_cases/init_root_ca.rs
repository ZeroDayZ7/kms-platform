use std::sync::Arc;

use chrono::{Duration, Utc};
use serde_json::json;
use uuid::Uuid;

use crate::{
    config::acl::{CompiledAcl, ControlAction, authorize_control_action},
    domain::{
        audit::{
            models::{AuditAction, AuditLog, AuditStatus, RequestContext},
            repository::AuditRepository,
            service::AuditService,
        },
        crypto::{KeyAlgorithm, KmsCryptoService},
        keys::{
            models::ServiceId,
            repository::{RootCaRecord, RootCaRegistration, RootCaRepository},
            root_ca::{inspect_root_ca_certificate, is_valid_ca_tag, validate_root_ca_record},
        },
    },
    errors::{AppError, AppResult},
};

#[derive(Debug, Clone)]
pub struct InitRootCaInput {
    pub caller_service: ServiceId,
    pub operation_id: Uuid,
    pub ca_tag: String,
    pub algorithm: Option<String>,
    pub expires_at: Option<chrono::DateTime<Utc>>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitRootCaOutput {
    pub root_ca_id: Uuid,
    pub ceremony_id: Uuid,
}

pub struct InitRootCaUseCase<R, A, C> {
    repository: Arc<R>,
    audit_service: Arc<AuditService<A>>,
    crypto_service: Arc<C>,
    acl: Arc<CompiledAcl>,
}

impl<R, A, C> InitRootCaUseCase<R, A, C>
where
    R: RootCaRepository,
    A: AuditRepository,
    C: KmsCryptoService,
{
    pub fn new(
        repository: Arc<R>,
        audit_service: Arc<AuditService<A>>,
        crypto_service: Arc<C>,
        acl: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            repository,
            audit_service,
            crypto_service,
            acl,
        }
    }

    pub async fn execute(&self, input: InitRootCaInput) -> AppResult<InitRootCaOutput> {
        let context = RequestContext {
            operation_id: input.operation_id.to_string(),
            nonce: None,
            actor_id: input.caller_service.clone(),
            ip: None,
            user_agent: None,
        };
        if !authorize_control_action(
            &self.acl,
            &input.caller_service,
            &ControlAction::CaInitialize,
        ) {
            self.audit_service
                .record_access_denied(
                    &context,
                    AuditAction::CaInitialize,
                    "Administrative ACL denied",
                )
                .await?;
            return Err(AppError::Forbidden);
        }

        if !is_valid_ca_tag(&input.ca_tag) {
            return Err(AppError::ValidationError(
                "CA tag must be 1-128 ASCII letters, digits, dot, underscore, or hyphen".into(),
            ));
        }
        let algorithm = input
            .algorithm
            .as_deref()
            .filter(|algorithm| !algorithm.trim().is_empty())
            .unwrap_or("ECDSA_P256");
        if algorithm != "ECDSA_P256" {
            return Err(AppError::ValidationError(
                "Unsupported Root CA algorithm".into(),
            ));
        }
        let requested_expires_at = input
            .expires_at
            .unwrap_or_else(|| Utc::now() + Duration::days(365 * 20));
        if requested_expires_at <= Utc::now() {
            return Err(AppError::ValidationError(
                "Root CA expiry must be in the future".into(),
            ));
        }
        if self.repository.exists_by_tag(&input.ca_tag).await? {
            return Err(AppError::Conflict(format!(
                "Root CA '{}' already exists",
                input.ca_tag
            )));
        }

        self.audit_service
            .record_started(
                &context,
                AuditAction::CaInitialize,
                Some(json!({"ca_tag": input.ca_tag, "algorithm": algorithm})),
            )
            .await?;

        let generated = match self
            .crypto_service
            .generate_root_ca(&input.ca_tag, algorithm, requested_expires_at.timestamp())
            .await
        {
            Ok(generated) => generated,
            Err(error) => {
                self.record_failure(&context, "vHSM CA generation failed")
                    .await;
                return Err(error);
            }
        };
        let Some(certificate_pem) = generated.certificate_pem else {
            self.record_failure(&context, "vHSM did not return a CA certificate")
                .await;
            return Err(AppError::crypto_error(
                "vHSM did not return a Root CA certificate",
            ));
        };
        if generated.algorithm != algorithm {
            self.record_failure(&context, "vHSM returned an unexpected CA algorithm")
                .await;
            return Err(AppError::crypto_error(
                "vHSM returned an unexpected Root CA algorithm",
            ));
        }

        let (serial_number, expires_at) = match inspect_root_ca_certificate(
            &input.ca_tag,
            algorithm,
            &generated.public_key,
            &certificate_pem,
        ) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.record_failure(&context, "vHSM returned an invalid Root CA certificate")
                    .await;
                return Err(AppError::crypto_error(format!(
                    "vHSM returned an invalid Root CA certificate: {error}"
                )));
            }
        };
        if expires_at.timestamp() != requested_expires_at.timestamp() {
            self.record_failure(&context, "Root CA certificate expiry differs from request")
                .await;
            return Err(AppError::crypto_error(
                "Root CA certificate expiry differs from the requested expiry",
            ));
        }
        let candidate_record = RootCaRecord {
            id: Uuid::now_v7(),
            ca_tag: input.ca_tag.clone(),
            algorithm: generated.algorithm.clone(),
            public_key: generated.public_key.clone(),
            encrypted_private_key: generated.encrypted_private_key.clone(),
            certificate_pem: certificate_pem.clone(),
            serial_number: serial_number.clone(),
            status: "ACTIVE".into(),
            expires_at: Some(expires_at),
        };
        if let Err(error) = validate_root_ca_record(&candidate_record) {
            self.record_failure(&context, "Root CA certificate metadata validation failed")
                .await;
            return Err(AppError::crypto_error(format!(
                "Root CA certificate metadata validation failed: {error}"
            )));
        }

        let root_ca_id = Uuid::now_v7();
        let metadata = serde_json::to_string(&json!({
            "operation": "ca_init",
            "ca_tag": input.ca_tag,
            "algorithm": generated.algorithm,
        }))
        .map_err(|_| AppError::SerializationError("Invalid Root CA audit metadata".into()))?;
        let audit = AuditLog::new(
            Uuid::now_v7(),
            input.caller_service.clone(),
            ServiceId("kms-service".into()),
            AuditAction::CaInitialize,
            KeyAlgorithm::EcdsaP256,
            AuditStatus::Success,
            None,
            None,
            Some(input.operation_id.to_string()),
            Some(root_ca_id.to_string()),
            Some(metadata),
            Utc::now(),
        );
        let registration = RootCaRegistration {
            id: root_ca_id,
            ca_tag: input.ca_tag.clone(),
            algorithm: generated.algorithm,
            public_key: generated.public_key.clone(),
            encrypted_private_key: generated.encrypted_private_key.clone(),
            certificate_pem: certificate_pem.clone(),
            serial_number,
            expires_at: Some(expires_at),
        };

        if let Err(error) = self.repository.create_with_audit(registration, audit).await {
            self.record_failure(
                &context,
                "Root CA database commit failed after vHSM generation",
            )
            .await;
            return Err(error);
        }
        if let Err(error) = self
            .crypto_service
            .load_root_ca(
                &input.ca_tag,
                &generated.encrypted_private_key,
                &certificate_pem,
            )
            .await
        {
            self.record_failure(
                &context,
                "Root CA was persisted but could not be loaded into vHSM",
            )
            .await;
            return Err(AppError::crypto_error(format!(
                "Root CA was persisted but could not be activated in vHSM: {error}"
            )));
        }

        Ok(InitRootCaOutput {
            root_ca_id,
            ceremony_id: input.operation_id,
        })
    }

    async fn record_failure(&self, context: &RequestContext, reason: &str) {
        if let Err(error) = self
            .audit_service
            .record_failure(context, AuditAction::CaInitialize, reason.into())
            .await
        {
            tracing::error!(?error, operation_id = %context.operation_id, "Could not record Root CA initialization failure");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::{LoadRootCaInput, LoadRootCaUseCase};
    use crate::domain::{
        audit::repository::AuditRepository,
        crypto::{EncryptedEnvelope, GeneratedDataKey, GeneratedRootCa, RawKeyPair},
        keys::repository::{RootCaRecord, RootCaRegistration, RootCaRepository},
    };
    use async_trait::async_trait;
    use std::{collections::HashMap, sync::Mutex};
    use tokio::sync::Barrier;
    use x509_parser::prelude::FromDer;

    fn test_certificate(
        ca_tag: &str,
        not_after_unix: i64,
    ) -> (String, Vec<u8>, String, chrono::DateTime<Utc>) {
        use rcgen::{
            BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
            KeyUsagePurpose,
        };

        let mut params = CertificateParams::new(vec![format!("kms-root-ca-{ca_tag}")]);
        params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("kms-root-ca-{ca_tag}"));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_unix).unwrap();
        params.serial_number = Some(7);
        let certificate = Certificate::from_params(params).unwrap();
        let certificate_pem = certificate.serialize_pem().unwrap();
        let block = pem::parse(&certificate_pem).unwrap();
        let (_, parsed) =
            x509_parser::certificate::X509Certificate::from_der(block.contents()).unwrap();
        (
            certificate_pem,
            parsed.public_key().subject_public_key.data.to_vec(),
            parsed.raw_serial_as_string(),
            chrono::DateTime::<Utc>::from_timestamp(parsed.validity().not_after.timestamp(), 0)
                .unwrap(),
        )
    }

    fn test_root_ca_record(ca_tag: &str, encrypted_private_key: Vec<u8>) -> RootCaRecord {
        let expiry = Utc::now() + Duration::days(365);
        let (certificate_pem, public_key, serial_number, expires_at) =
            test_certificate(ca_tag, expiry.timestamp());
        RootCaRecord {
            id: Uuid::now_v7(),
            ca_tag: ca_tag.into(),
            algorithm: "ECDSA_P256".into(),
            public_key,
            encrypted_private_key,
            certificate_pem,
            serial_number,
            status: "ACTIVE".into(),
            expires_at: Some(expires_at),
        }
    }

    #[derive(Default)]
    struct MemoryAuditRepository {
        logs: Mutex<Vec<AuditLog>>,
        fail_success: bool,
    }

    #[async_trait]
    impl AuditRepository for MemoryAuditRepository {
        async fn record(&self, log: AuditLog) -> AppResult<()> {
            if self.fail_success && log.status == AuditStatus::Success {
                return Err(AppError::database_error("simulated audit append failure"));
            }
            self.logs.lock().unwrap().push(log);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryRootCaRepository {
        keys: Mutex<HashMap<String, RootCaRecord>>,
        creation_audits: Mutex<Vec<AuditLog>>,
        exists_barrier: Option<Arc<Barrier>>,
        fail_create: bool,
    }

    impl RootCaRepository for MemoryRootCaRepository {
        async fn exists_by_tag(&self, ca_tag: &str) -> AppResult<bool> {
            if let Some(barrier) = &self.exists_barrier {
                barrier.wait().await;
            }
            Ok(self.keys.lock().unwrap().contains_key(ca_tag))
        }

        async fn active_by_tag(&self, ca_tag: &str) -> AppResult<Option<RootCaRecord>> {
            Ok(self.keys.lock().unwrap().get(ca_tag).cloned())
        }

        async fn create_with_audit(
            &self,
            registration: RootCaRegistration,
            audit: AuditLog,
        ) -> AppResult<()> {
            if self.fail_create {
                return Err(AppError::database_error("simulated CA transaction failure"));
            }
            let mut keys = self.keys.lock().unwrap();
            if keys.contains_key(&registration.ca_tag) {
                return Err(AppError::Conflict("tag already exists".into()));
            }
            keys.insert(
                registration.ca_tag.clone(),
                RootCaRecord {
                    id: registration.id,
                    ca_tag: registration.ca_tag,
                    algorithm: registration.algorithm,
                    public_key: registration.public_key,
                    encrypted_private_key: registration.encrypted_private_key,
                    certificate_pem: registration.certificate_pem,
                    serial_number: registration.serial_number,
                    status: "ACTIVE".into(),
                    expires_at: registration.expires_at,
                },
            );
            self.creation_audits.lock().unwrap().push(audit);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryCrypto {
        generated_tags: Mutex<Vec<String>>,
        load_calls: Mutex<Vec<(String, Vec<u8>)>>,
        fail_generation: bool,
        fail_load: bool,
    }

    #[async_trait]
    impl KmsCryptoService for MemoryCrypto {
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
            ca_tag: &str,
            algorithm: &str,
            not_after_unix: i64,
        ) -> AppResult<GeneratedRootCa> {
            self.generated_tags.lock().unwrap().push(ca_tag.to_owned());
            if self.fail_generation {
                return Err(AppError::crypto_error("simulated vHSM failure"));
            }
            let (certificate_pem, public_key, _, _) = test_certificate(ca_tag, not_after_unix);
            Ok(GeneratedRootCa {
                encrypted_private_key: b"tag-bound-envelope".to_vec(),
                public_key,
                master_key_version: 4,
                algorithm: algorithm.to_owned(),
                certificate_pem: Some(certificate_pem),
            })
        }
        async fn load_root_ca(
            &self,
            ca_tag: &str,
            encrypted: &[u8],
            _certificate_pem: &str,
        ) -> AppResult<()> {
            self.load_calls
                .lock()
                .unwrap()
                .push((ca_tag.to_owned(), encrypted.to_vec()));
            if self.fail_load {
                Err(AppError::crypto_error("simulated vHSM load failure"))
            } else {
                Ok(())
            }
        }
        async fn encrypt(
            &self,
            _plaintext: &[u8],
            _context: kms_core::crypto::envelope::CiphertextContext,
        ) -> AppResult<EncryptedEnvelope> {
            Err(AppError::Internal("unused test method".into()))
        }
        async fn decrypt(
            &self,
            _encrypted: &EncryptedEnvelope,
            _context: kms_core::crypto::envelope::CiphertextContext,
        ) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
            Err(AppError::Internal("unused test method".into()))
        }
        async fn current_master_key_version(&self) -> AppResult<i32> {
            Ok(4)
        }
    }

    fn acl(allowed: bool) -> Arc<CompiledAcl> {
        let mut acl = CompiledAcl::default();
        if allowed {
            acl.actions.insert(
                "operator".into(),
                [ControlAction::CaInitialize].into_iter().collect(),
            );
        }
        Arc::new(acl)
    }

    fn input(tag: &str) -> InitRootCaInput {
        InitRootCaInput {
            caller_service: ServiceId("operator".into()),
            operation_id: Uuid::now_v7(),
            ca_tag: tag.into(),
            algorithm: None,
            expires_at: None,
            metadata: None,
        }
    }

    fn use_case(
        repository: Arc<MemoryRootCaRepository>,
        audit: Arc<MemoryAuditRepository>,
        crypto: Arc<MemoryCrypto>,
        acl: Arc<CompiledAcl>,
    ) -> InitRootCaUseCase<MemoryRootCaRepository, MemoryAuditRepository, MemoryCrypto> {
        InitRootCaUseCase::new(repository, Arc::new(AuditService::new(audit)), crypto, acl)
    }

    #[tokio::test]
    async fn initialization_passes_and_persists_the_exact_ca_tag_with_audit() {
        let repository = Arc::new(MemoryRootCaRepository::default());
        let audit = Arc::new(MemoryAuditRepository::default());
        let crypto = Arc::new(MemoryCrypto::default());
        let use_case = use_case(repository.clone(), audit, crypto.clone(), acl(true));

        let output = use_case
            .execute(input("tenant-ca"))
            .await
            .expect("initialize");
        assert_eq!(*crypto.generated_tags.lock().unwrap(), ["tenant-ca"]);
        assert!(repository.keys.lock().unwrap().contains_key("tenant-ca"));
        assert_eq!(
            crypto.load_calls.lock().unwrap().as_slice(),
            [("tenant-ca".to_string(), b"tag-bound-envelope".to_vec())]
        );
        let audits = repository.creation_audits.lock().unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, AuditAction::CaInitialize);
        assert_eq!(
            audits[0].target_id.as_deref(),
            Some(output.root_ca_id.to_string().as_str())
        );
        assert_eq!(output.ceremony_id.to_string().len(), 36);
    }

    #[tokio::test]
    async fn vhsm_activation_failure_is_reported_without_generating_a_replacement_on_retry() {
        let repository = Arc::new(MemoryRootCaRepository::default());
        let audit = Arc::new(MemoryAuditRepository::default());
        let crypto = Arc::new(MemoryCrypto {
            fail_load: true,
            ..MemoryCrypto::default()
        });
        let use_case = use_case(repository.clone(), audit, crypto.clone(), acl(true));

        assert!(matches!(
            use_case.execute(input("root")).await,
            Err(AppError::CryptoError(_, _))
        ));
        assert!(repository.keys.lock().unwrap().contains_key("root"));
        assert!(matches!(
            use_case.execute(input("root")).await,
            Err(AppError::Conflict(_))
        ));
        assert_eq!(crypto.generated_tags.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn acl_denial_and_existing_tag_do_not_call_vhsm() {
        let crypto = Arc::new(MemoryCrypto::default());
        let denied = use_case(
            Arc::new(MemoryRootCaRepository::default()),
            Arc::new(MemoryAuditRepository::default()),
            crypto.clone(),
            acl(false),
        );
        assert!(matches!(
            denied.execute(input("root")).await,
            Err(AppError::Forbidden)
        ));

        let repository = Arc::new(MemoryRootCaRepository::default());
        repository.keys.lock().unwrap().insert(
            "root".into(),
            test_root_ca_record("root", b"existing".to_vec()),
        );
        let existing = use_case(
            repository,
            Arc::new(MemoryAuditRepository::default()),
            crypto.clone(),
            acl(true),
        );
        assert!(matches!(
            existing.execute(input("root")).await,
            Err(AppError::Conflict(_))
        ));
        assert!(crypto.generated_tags.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_initialization_keeps_one_registration_and_one_audit() {
        let repository = Arc::new(MemoryRootCaRepository {
            exists_barrier: Some(Arc::new(Barrier::new(2))),
            ..MemoryRootCaRepository::default()
        });
        let audit = Arc::new(MemoryAuditRepository::default());
        let crypto = Arc::new(MemoryCrypto::default());
        let use_case = Arc::new(use_case(repository.clone(), audit, crypto, acl(true)));
        let (first, second) = tokio::join!(
            use_case.execute(input("root")),
            use_case.execute(input("root")),
        );
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        assert_eq!(repository.keys.lock().unwrap().len(), 1);
        assert_eq!(repository.creation_audits.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn hsm_and_database_failures_do_not_report_a_completed_initialization() {
        let audit = Arc::new(MemoryAuditRepository::default());
        let failed_hsm = use_case(
            Arc::new(MemoryRootCaRepository::default()),
            audit.clone(),
            Arc::new(MemoryCrypto {
                fail_generation: true,
                ..MemoryCrypto::default()
            }),
            acl(true),
        );
        assert!(failed_hsm.execute(input("hsm-fail")).await.is_err());
        assert!(audit.logs.lock().unwrap().iter().any(|log| {
            log.action == AuditAction::CaInitialize && log.status == AuditStatus::Failure
        }));

        let repository = Arc::new(MemoryRootCaRepository {
            fail_create: true,
            ..MemoryRootCaRepository::default()
        });
        let failed_db = use_case(
            repository.clone(),
            Arc::new(MemoryAuditRepository::default()),
            Arc::new(MemoryCrypto::default()),
            acl(true),
        );
        assert!(failed_db.execute(input("db-fail")).await.is_err());
        assert!(repository.keys.lock().unwrap().is_empty());
        assert!(repository.creation_audits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn load_acl_denial_does_not_call_vhsm_and_load_uses_the_requested_tag() {
        let repository = Arc::new(MemoryRootCaRepository::default());
        repository.keys.lock().unwrap().insert(
            "tenant-ca".into(),
            test_root_ca_record("tenant-ca", b"tag-bound-envelope".to_vec()),
        );
        let audit = Arc::new(MemoryAuditRepository::default());
        let crypto = Arc::new(MemoryCrypto::default());
        let denied = LoadRootCaUseCase::new(
            repository.clone(),
            Arc::new(AuditService::new(audit.clone())),
            crypto.clone(),
            acl(false),
        );
        assert!(matches!(
            denied
                .execute(LoadRootCaInput {
                    caller_service: ServiceId("operator".into()),
                    ca_tag: "tenant-ca".into(),
                    encrypted_private_key: None,
                })
                .await,
            Err(AppError::Forbidden)
        ));
        assert!(crypto.load_calls.lock().unwrap().is_empty());

        let permitted = LoadRootCaUseCase::new(
            repository,
            Arc::new(AuditService::new(audit)),
            crypto.clone(),
            Arc::new({
                let mut acl = CompiledAcl::default();
                acl.actions.insert(
                    "operator".into(),
                    [ControlAction::CaLoad].into_iter().collect(),
                );
                acl
            }),
        );
        permitted
            .execute(LoadRootCaInput {
                caller_service: ServiceId("operator".into()),
                ca_tag: "tenant-ca".into(),
                encrypted_private_key: None,
            })
            .await
            .expect("load CA");
        assert_eq!(
            *crypto.load_calls.lock().unwrap(),
            [("tenant-ca".into(), b"tag-bound-envelope".to_vec())]
        );
    }

    #[tokio::test]
    async fn load_reports_completion_audit_failure_after_vhsm_side_effect() {
        let repository = Arc::new(MemoryRootCaRepository::default());
        repository.keys.lock().unwrap().insert(
            "root".into(),
            test_root_ca_record("root", b"envelope".to_vec()),
        );
        let audit = Arc::new(MemoryAuditRepository {
            fail_success: true,
            ..MemoryAuditRepository::default()
        });
        let crypto = Arc::new(MemoryCrypto::default());
        let mut acl = CompiledAcl::default();
        acl.actions.insert(
            "operator".into(),
            [ControlAction::CaLoad].into_iter().collect(),
        );
        let use_case = LoadRootCaUseCase::new(
            repository,
            Arc::new(AuditService::new(audit.clone())),
            crypto.clone(),
            Arc::new(acl),
        );

        let result = use_case
            .execute(LoadRootCaInput {
                caller_service: ServiceId("operator".into()),
                ca_tag: "root".into(),
                encrypted_private_key: Some(b"envelope".to_vec()),
            })
            .await;
        assert!(matches!(result, Err(AppError::DatabaseError(_, _))));
        assert_eq!(crypto.load_calls.lock().unwrap().len(), 1);
        assert!(audit.logs.lock().unwrap().iter().any(|log| {
            log.action == AuditAction::CaLoad && log.status == AuditStatus::Recorded
        }));
    }
}
