use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use crate::{
    application::use_cases::{decrypt_data::DecryptDataInput, encrypt_data::EncryptDataInput},
    config::acl::{CompiledAcl, CryptoAccessRuleKey, CryptoOperation},
    domain::{
        audit::{
            models::{AuditAction, AuditLog, AuditStatus, RequestContext},
            repository::AuditRepository,
            service::AuditService,
        },
        crypto::{
            EncryptedEnvelope, GeneratedDataKey, GeneratedRootCa, KmsCryptoService, RawKeyPair,
        },
        keys::models::{KeyAlgorithm, ServiceId},
    },
    errors::{AppError, AppResult},
    server::extractors::authenticated_service::AuthenticatedService,
};
use async_trait::async_trait;
use axum::extract::FromRequestParts;
use kms_core::crypto::envelope::CiphertextContext;

#[derive(Default)]
struct RecordingAuditRepository {
    entries: Mutex<Vec<AuditLog>>,
}

#[async_trait]
impl AuditRepository for RecordingAuditRepository {
    async fn record(&self, log: AuditLog) -> AppResult<()> {
        self.entries.lock().unwrap().push(log);
        Ok(())
    }
}

#[derive(Default)]
struct CountingCrypto {
    encrypt_calls: AtomicUsize,
    decrypt_calls: AtomicUsize,
}

#[async_trait]
impl KmsCryptoService for CountingCrypto {
    fn generate_ed25519_keypair(&self) -> AppResult<RawKeyPair> {
        Err(AppError::Internal("unused test operation".into()))
    }

    fn generate_x25519_keypair(&self) -> AppResult<RawKeyPair> {
        Err(AppError::Internal("unused test operation".into()))
    }

    fn generate_symmetric_key(&self) -> AppResult<RawKeyPair> {
        Err(AppError::Internal("unused test operation".into()))
    }

    async fn generate_data_key(
        &self,
        _algorithm: KeyAlgorithm,
        _context: CiphertextContext,
    ) -> AppResult<GeneratedDataKey> {
        Err(AppError::Internal("unused test operation".into()))
    }

    async fn generate_root_ca(
        &self,
        _ca_tag: &str,
        _algorithm: &str,
        _not_after_unix: i64,
    ) -> AppResult<GeneratedRootCa> {
        Err(AppError::Internal("unused test operation".into()))
    }

    async fn load_root_ca(
        &self,
        _ca_tag: &str,
        _encrypted: &[u8],
        _certificate_pem: &str,
    ) -> AppResult<()> {
        Err(AppError::Internal("unused test operation".into()))
    }

    async fn encrypt(
        &self,
        plaintext: &[u8],
        _context: CiphertextContext,
    ) -> AppResult<EncryptedEnvelope> {
        self.encrypt_calls.fetch_add(1, Ordering::SeqCst);
        Ok(EncryptedEnvelope {
            ciphertext: plaintext.to_vec(),
            master_key_version: 7,
        })
    }

    async fn decrypt(
        &self,
        encrypted: &EncryptedEnvelope,
        _context: CiphertextContext,
    ) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        Ok(zeroize::Zeroizing::new(encrypted.ciphertext.clone()))
    }

    async fn current_master_key_version(&self) -> AppResult<i32> {
        Ok(7)
    }
}

fn service(value: &str) -> ServiceId {
    ServiceId(value.to_owned())
}

fn allowed_acl() -> Arc<CompiledAcl> {
    Arc::new(CompiledAcl {
        crypto: [
            CryptoAccessRuleKey {
                caller: service("client-a"),
                target: service("docs-driver-license"),
                operation: CryptoOperation::Encrypt,
            },
            CryptoAccessRuleKey {
                caller: service("client-a"),
                target: service("docs-driver-license"),
                operation: CryptoOperation::Decrypt,
            },
            CryptoAccessRuleKey {
                caller: service("client-b"),
                target: service("docs-driver-license"),
                operation: CryptoOperation::Encrypt,
            },
        ]
        .into_iter()
        .collect(),
        ..CompiledAcl::default()
    })
}

fn context(actor: &str) -> RequestContext {
    RequestContext {
        operation_id: uuid::Uuid::now_v7().to_string(),
        nonce: None,
        actor_id: service(actor),
        ip: None,
        user_agent: None,
    }
}

fn recorded_entries(repo: &RecordingAuditRepository) -> Vec<AuditLog> {
    repo.entries.lock().unwrap().clone()
}

#[tokio::test]
async fn encrypt_allowed_for_caller_and_target_runs_crypto_and_audits_verified_actor() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::encrypt_data::EncryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let output = use_case
        .execute(
            &context("client-a"),
            EncryptDataInput {
                caller_service: service("client-a"),
                target_service: service("docs-driver-license"),
                plaintext: b"test-data".to_vec(),
            },
        )
        .await
        .unwrap();

    assert_eq!(output.ciphertext, b"test-data");
    assert_eq!(crypto.encrypt_calls.load(Ordering::SeqCst), 1);
    let entries = recorded_entries(&audit_repo);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].caller_service, service("client-a"));
    assert_eq!(entries[0].target_service, service("docs-driver-license"));
    assert_eq!(entries[0].action, AuditAction::EncryptData);
    assert_eq!(entries[0].status, AuditStatus::Success);
}

#[tokio::test]
async fn encrypt_without_permission_is_denied_before_crypto_and_audited() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::encrypt_data::EncryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let result = use_case
        .execute(
            &context("client-c"),
            EncryptDataInput {
                caller_service: service("client-c"),
                target_service: service("docs-driver-license"),
                plaintext: b"test-data".to_vec(),
            },
        )
        .await;

    assert!(matches!(result, Err(AppError::Forbidden)));
    assert_eq!(crypto.encrypt_calls.load(Ordering::SeqCst), 0);
    let entries = recorded_entries(&audit_repo);
    assert_eq!(entries[0].caller_service, service("client-c"));
    assert_eq!(entries[0].target_service, service("docs-driver-license"));
    assert_eq!(entries[0].status, AuditStatus::AccessDenied);
}

#[tokio::test]
async fn decrypt_allowed_for_caller_and_target_runs_crypto_and_audits_actor() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::decrypt_data::DecryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let plaintext = use_case
        .execute(
            &context("client-a"),
            DecryptDataInput {
                caller_service: service("client-a"),
                target_service: service("docs-driver-license"),
                purpose: kms_core::crypto::envelope::EncryptionPurpose::ApplicationData,
                encrypted: EncryptedEnvelope {
                    ciphertext: b"encrypted-test-data".to_vec(),
                    master_key_version: 7,
                },
            },
        )
        .await
        .unwrap();

    assert_eq!(plaintext.as_slice(), b"encrypted-test-data");
    assert_eq!(crypto.decrypt_calls.load(Ordering::SeqCst), 1);
    let entries = recorded_entries(&audit_repo);
    assert_eq!(entries[0].caller_service, service("client-a"));
    assert_eq!(entries[0].target_service, service("docs-driver-license"));
    assert_eq!(entries[0].action, AuditAction::DecryptData);
    assert_eq!(entries[0].status, AuditStatus::Success);
}

#[tokio::test]
async fn decrypt_without_permission_is_denied_before_crypto() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::decrypt_data::DecryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let result = use_case
        .execute(
            &context("client-b"),
            DecryptDataInput {
                caller_service: service("client-b"),
                target_service: service("docs-driver-license"),
                purpose: kms_core::crypto::envelope::EncryptionPurpose::ApplicationData,
                encrypted: EncryptedEnvelope {
                    ciphertext: b"encrypted-test-data".to_vec(),
                    master_key_version: 7,
                },
            },
        )
        .await;

    assert!(matches!(result, Err(AppError::Forbidden)));
    assert_eq!(crypto.decrypt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recorded_entries(&audit_repo)[0].status,
        AuditStatus::AccessDenied
    );
}

#[tokio::test]
async fn caller_cannot_use_another_callers_acl_grant() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::encrypt_data::EncryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let result = use_case
        .execute(
            &context("client-a"),
            EncryptDataInput {
                caller_service: service("client-b"),
                target_service: service("docs-driver-license"),
                plaintext: b"test-data".to_vec(),
            },
        )
        .await;

    assert!(matches!(result, Err(AppError::Forbidden)));
    assert_eq!(crypto.encrypt_calls.load(Ordering::SeqCst), 0);
    let entry = recorded_entries(&audit_repo).remove(0);
    assert_eq!(entry.caller_service, service("client-a"));
    assert_eq!(entry.status, AuditStatus::AccessDenied);
}

#[tokio::test]
async fn authorized_caller_cannot_access_another_target_service() {
    let crypto = Arc::new(CountingCrypto::default());
    let audit_repo = Arc::new(RecordingAuditRepository::default());
    let use_case = crate::application::use_cases::encrypt_data::EncryptDataUseCase::new(
        crypto.clone(),
        Arc::new(AuditService::new(audit_repo.clone())),
        allowed_acl(),
    );

    let result = use_case
        .execute(
            &context("client-a"),
            EncryptDataInput {
                caller_service: service("client-a"),
                target_service: service("docs-passport"),
                plaintext: b"test-data".to_vec(),
            },
        )
        .await;

    assert!(matches!(result, Err(AppError::Forbidden)));
    assert_eq!(crypto.encrypt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recorded_entries(&audit_repo)[0].target_service,
        service("docs-passport")
    );
}

#[tokio::test]
async fn missing_authenticated_identity_is_rejected_by_production_extractor() {
    let (mut parts, _) = axum::http::Request::new(()).into_parts();
    let result =
        <AuthenticatedService as FromRequestParts<()>>::from_request_parts(&mut parts, &()).await;

    assert!(matches!(result, Err(AppError::Unauthorized)));
}
