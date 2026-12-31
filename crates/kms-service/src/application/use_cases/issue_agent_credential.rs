pub use crate::domain::credentials::ProvisioningStatus;
use crate::domain::credentials::{
    ActiveCredentialRecord, CredentialProvisioningRecord, CredentialProvisioningRepository,
    ProvisioningAuditRecord, ProvisioningFinalizeError, StartProvisioningResult,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::crypto::{KeyAlgorithm, KmsCryptoService};
use crate::{
    domain::audit::models::{AuditAction, AuditLog},
    errors::{AppError, AppResult},
    server::state::AppState,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};

pub const DEFAULT_PASSWORD_LEN: usize = 32;

pub struct GeneratedCredentialBlob {
    pub credential_id: uuid::Uuid,
    pub username: String,
    pub plaintext_password: zeroize::Zeroizing<String>,
}

#[derive(Debug, Deserialize)]
pub struct IssueAgentCredentialInput {
    pub caller_service: String,
    pub target_service: String,
    pub target_type: String,
    pub resource: String,
    pub ttl_seconds: u64,
}

#[derive(Debug, Serialize)]
pub struct IssueAgentCredentialOutput {
    pub credential_id: Uuid,
    pub username: String,
    pub password: String,
    pub expires_at: DateTime<Utc>,
}

pub struct IssueAgentCredentialUseCase;

pub fn build_resource_arn(target_type: &str, resource: &str) -> String {
    let target_type_clean = target_type.trim();
    let resource_trimmed = resource.trim();

    if resource_trimmed.starts_with("arn:") {
        return resource_trimmed.to_string();
    }

    format!(
        "arn:kms:{}:{}",
        target_type_clean.to_lowercase(),
        resource_trimmed
    )
}

fn target_type_matches(requested: &str, stored: &str) -> bool {
    let normalize = |value: &str| match value.trim().to_ascii_lowercase().as_str() {
        "postgresql" => "postgres".to_string(),
        other => other.to_string(),
    };
    normalize(requested) == normalize(stored)
}

pub fn validate_agent_credential_acl(
    policy: &crate::config::iam_json::IamCredentialPolicy,
    caller_service: &str,
    target_service: &str,
    target_type: &str,
    resource: &str,
) -> AppResult<()> {
    let target_type_clean = target_type.trim().to_lowercase();
    let action = format!("kms:credentials:provision:{target_type_clean}");
    let target_service = target_service.trim();
    let requested_resource = resource.trim();
    let expected_arn = build_resource_arn(target_type, target_service);
    if requested_resource != target_service && requested_resource != expected_arn {
        return Err(AppError::Forbidden);
    }
    let resource_arn = build_resource_arn(target_type, target_service);

    if !policy.is_action_allowed(caller_service, &action, &resource_arn) {
        tracing::warn!(
            caller = %caller_service,
            action = %action,
            resource = %resource_arn,
            "IAM Policy access denied for agent request"
        );
        return Err(AppError::Forbidden);
    }

    Ok(())
}

impl IssueAgentCredentialUseCase {
    pub fn validate_acl(state: &AppState, input: &IssueAgentCredentialInput) -> AppResult<()> {
        validate_agent_credential_acl(
            &state.iam_policy,
            &input.caller_service,
            &input.target_service,
            &input.target_type,
            &input.resource,
        )
    }

    pub fn validate_batch_acl(
        state: &AppState,
        inputs: &[IssueAgentCredentialInput],
    ) -> AppResult<()> {
        for input in inputs {
            Self::validate_acl(state, input)?;
        }
        Ok(())
    }

    pub async fn execute_batch(
        state: &AppState,
        inputs: Vec<IssueAgentCredentialInput>,
    ) -> AppResult<Vec<IssueAgentCredentialOutput>> {
        Self::validate_batch_acl(state, &inputs)?;
        let mut outputs = Vec::with_capacity(inputs.len());
        for input in inputs {
            outputs.push(Self::execute(state, input).await?);
        }
        Ok(outputs)
    }

    pub async fn execute(
        state: &AppState,
        input: IssueAgentCredentialInput,
    ) -> AppResult<IssueAgentCredentialOutput> {
        let target_type_clean = input.target_type.trim().to_lowercase();
        let action = format!("kms:credentials:provision:{target_type_clean}");

        Self::validate_acl(state, &input)?;

        // 2. Pobranie connection string admina dla docelowej bazy
        let target_row = state
            .credential_repository
            .fetch_target_resource(&input.target_service)
            .await?;

        let (target_id, conn_encrypted, db_default_role, stored_target_type) =
            match target_row.as_ref() {
                Some(resource) => (
                    resource.id,
                    resource.encrypted_connection.clone(),
                    resource.default_role.clone(),
                    resource.target_type.clone(),
                ),
                None => {
                    return Err(AppError::NotFound(format!(
                        "Target resource not found: {}",
                        input.target_service
                    )));
                }
            };

        if !target_type_matches(&input.target_type, &stored_target_type) {
            return Err(AppError::Forbidden);
        }

        tracing::debug!(
            operation = "fetch_target_resource",
            target_service = %input.target_service,
            target_id = %target_id,
            conn_encrypted_len = conn_encrypted.len(),
            "Fetched target resource metadata for credential provisioning"
        );

        let admin_conn_bytes = match state
            .crypto_service
            .decrypt_bytes(
                &conn_encrypted,
                CiphertextContext::new(
                    EncryptionPurpose::ConnectionString,
                    format!("target-resource:{target_id}"),
                ),
            )
            .await
        {
            Ok(b) => b,
            Err(e) => {
                // try to fetch vHSM master key version for extra context
                match state.crypto_service.current_master_key_version().await {
                    Ok(ver) => {
                        tracing::error!(operation = "[DBG] decrypt_target_conn_failed", target_service = %input.target_service, target_id = %target_id, vhsm_master_key_version = ver, error = %e, "Failed to decrypt target connection string")
                    }
                    Err(_) => {
                        tracing::error!(operation = "[DBG] decrypt_target_conn_failed", target_service = %input.target_service, target_id = %target_id, error = %e, "Failed to decrypt target connection string")
                    }
                }
                return Err(AppError::crypto_error_with_source(
                    format!("Failed to decrypt target connection string: {e}"),
                    e,
                ));
            }
        };

        tracing::debug!(
            operation = "decrypted_target_conn",
            target_service = %input.target_service,
            target_id = %target_id,
            plaintext_len = admin_conn_bytes.len(),
            "Target connection string was decrypted successfully"
        );

        let mut admin_conn_bytes = admin_conn_bytes;
        let admin_conn = match String::from_utf8(std::mem::take(&mut *admin_conn_bytes)) {
            Ok(s) => zeroize::Zeroizing::new(s),
            Err(error) => {
                let _invalid_plaintext = zeroize::Zeroizing::new(error.into_bytes());
                tracing::error!(operation = "target_conn_not_utf8", target_service = %input.target_service, target_id = %target_id, "Decrypted target connection string is not valid UTF-8");
                return Err(AppError::crypto_error(
                    "Decrypted target connection string is not valid UTF-8",
                ));
            }
        };

        let created_at = Utc::now();
        let (ttl_seconds, expires_at) = credential_expiry(created_at, input.ttl_seconds)?;

        if let Some(active) = state
            .credential_repository
            .find_latest_active(&input.caller_service, target_id)
            .await?
        {
            return decode_existing_credential(state, &input, target_id, active).await;
        }

        // Resolve granted_role: prefer DB-configured `default_role`, otherwise fall back to convention
        let granted_role_owned: String = match db_default_role.as_deref().filter(|s| !s.is_empty())
        {
            Some(role) => role.to_string(),
            None => format!("kms_{}_postgres_auth", input.caller_service),
        };

        let username = generate_unique_username(&input.caller_service);

        let provider_type = normalize_provider_type(&target_type_clean);
        let provider = state.provider_factory.get(&provider_type)?;
        let (kek_id, kek_version) = state
            .credential_repository
            .fetch_latest_kek("kms-system")
            .await?
            .ok_or_else(|| {
                AppError::KeyNotFound("No active KEK found for kms-system".to_string())
            })?;

        // Generate/wrap in vHSM before creating a durable provisioning intent. No external
        // provider side effect occurs until that intent and its start audit have committed.
        let generated = generate_secure_credential(
            &state.crypto_service,
            Some(kek_id),
            &username,
            DEFAULT_PASSWORD_LEN,
        )
        .await?;
        #[derive(serde::Serialize)]
        struct CredentialPayload<'a> {
            u: &'a str,
            p: &'a str,
        }
        let payload_bytes = serde_json::to_vec(&CredentialPayload {
            u: &username,
            p: generated.plaintext_password.as_str(),
        })
        .map_err(|_| AppError::SerializationError("Invalid credential payload".into()))?;
        let payload_zero = zeroize::Zeroizing::new(payload_bytes);
        let encrypted_blob = state
            .crypto_service
            .encrypt(
                payload_zero.as_ref(),
                CiphertextContext::new(
                    EncryptionPurpose::ProvisionedCredential,
                    format!(
                        "credential:{}:service:{}:target:{target_id}",
                        generated.credential_id, input.caller_service
                    ),
                ),
            )
            .await?;
        let secret_bytes = BASE64
            .decode(generated.plaintext_password.as_str())
            .map_err(|_| AppError::ValidationError("Invalid credential from vHSM".into()))?;
        let secret_zero = zeroize::Zeroizing::new(secret_bytes);
        let started_audit = provisioning_audit_record(
            &input,
            generated.credential_id,
            "RECORDED",
            None,
            Some(serde_json::json!({
                "credential_id": generated.credential_id,
                "target_service": input.target_service,
                "target_type": target_type_clean,
            })),
            created_at,
        )?;
        match state
            .credential_repository
            .start_provisioning(
                CredentialProvisioningRecord {
                    id: generated.credential_id,
                    service_id: input.caller_service.clone(),
                    target_id,
                    encrypted_credentials: encrypted_blob.ciphertext,
                    granted_role: granted_role_owned.clone(),
                    kek_id,
                    kek_version,
                    expires_at,
                },
                started_audit,
            )
            .await?
        {
            StartProvisioningResult::Started => {}
            StartProvisioningResult::ExistingActive(active) => {
                return decode_existing_credential(state, &input, target_id, active).await;
            }
            StartProvisioningResult::InProgress => {
                return Err(AppError::Conflict(
                    "Credential provisioning is already in progress for this service and target"
                        .into(),
                ));
            }
        }

        // The provider call is intentionally outside every PostgreSQL transaction.

        let provider_credential = match provider
            .create_user(
                &admin_conn,
                &input.caller_service,
                &username,
                (provider_type == "postgres").then_some(granted_role_owned.as_str()),
                ttl_seconds,
                Some(secret_zero.as_ref()),
            )
            .await
        {
            Ok(credential) => credential,
            Err(error) => {
                let uncertain_audit = provisioning_audit_record(
                    &input,
                    generated.credential_id,
                    "FAILURE",
                    Some("External provider result is uncertain; reconciliation is required"),
                    Some(serde_json::json!("provider_outcome_uncertain")),
                    Utc::now(),
                )?;
                state
                    .credential_repository
                    .mark_revoking(generated.credential_id, uncertain_audit)
                    .await?;
                return Err(error);
            }
        };
        drop(secret_zero);

        let success_audit = ProvisioningAuditRecord {
            caller_service: input.caller_service.clone(),
            target_service: input.target_service.clone(),
            action: action.clone(),
            algorithm: "db-credentials".into(),
            status: "Success".into(),
            reason: Some("agent credential provisioned".into()),
            request_id: Some(generated.credential_id.to_string()),
            operation_id: Some(generated.credential_id.to_string()),
            target_id: Some(generated.credential_id.to_string()),
            metadata: Some("credential_provisioned".into()),
            created_at,
        };
        match state
            .credential_repository
            .finalize_provisioning(
                generated.credential_id,
                &input.caller_service,
                target_id,
                success_audit,
            )
            .await
        {
            Ok(()) => Ok(IssueAgentCredentialOutput {
                credential_id: generated.credential_id,
                username: provider_credential.username,
                password: generated.plaintext_password.as_str().to_string(),
                expires_at,
            }),
            Err(ProvisioningFinalizeError::OutcomeUnknown(error)) => {
                // PostgreSQL may have committed despite a connection error. Do not compensate
                // the external account until a read/reconciliation determines durable state.
                Err(error)
            }
            Err(ProvisioningFinalizeError::RolledBack(_error)) => {
                Err(compensate_known_finalize_failure(
                    state.credential_repository.as_ref(),
                    provider.as_ref(),
                    &admin_conn,
                    &provider_credential.username,
                    &input,
                    generated.credential_id,
                )
                .await?)
            }
        }
    }
}

// --- Funkcje pomocnicze ---

async fn decode_existing_credential(
    state: &AppState,
    input: &IssueAgentCredentialInput,
    target_id: Uuid,
    active: ActiveCredentialRecord,
) -> AppResult<IssueAgentCredentialOutput> {
    let plaintext_bytes = state
        .crypto_service
        .decrypt_bytes(
            &active.encrypted_credentials,
            CiphertextContext::new(
                EncryptionPurpose::ProvisionedCredential,
                format!(
                    "credential:{}:service:{}:target:{target_id}",
                    active.id, input.caller_service
                ),
            ),
        )
        .await
        .map_err(|error| {
            AppError::crypto_error_with_source("Failed to decrypt stored credential", error)
        })?;
    #[derive(serde::Deserialize)]
    struct CredentialPayload {
        u: String,
        p: String,
    }
    match serde_json::from_slice::<CredentialPayload>(&plaintext_bytes) {
        Ok(payload) => Ok(IssueAgentCredentialOutput {
            credential_id: active.id,
            username: payload.u,
            password: payload.p,
            expires_at: active.expires_at,
        }),
        Err(_) => Ok(IssueAgentCredentialOutput {
            credential_id: active.id,
            username: String::new(),
            password: BASE64.encode(&plaintext_bytes),
            expires_at: active.expires_at,
        }),
    }
}

fn provisioning_audit_record(
    input: &IssueAgentCredentialInput,
    credential_id: Uuid,
    status: &str,
    reason: Option<&str>,
    details: Option<serde_json::Value>,
    created_at: DateTime<Utc>,
) -> AppResult<ProvisioningAuditRecord> {
    let metadata = AuditLog::sanitize_details(details)
        .map(|details| serde_json::to_string(&details))
        .transpose()
        .map_err(|_| AppError::SerializationError("Invalid provisioning audit metadata".into()))?;
    Ok(ProvisioningAuditRecord {
        caller_service: input.caller_service.clone(),
        // AuditService::record_internal uses the caller as target when no target is specified.
        target_service: input.caller_service.clone(),
        action: format!("{:?}", AuditAction::IssueAgentCredential),
        algorithm: KeyAlgorithm::AES256GCM.as_str().to_string(),
        status: status.into(),
        reason: AuditLog::sanitize_reason(reason),
        request_id: Some(credential_id.to_string()),
        operation_id: Some(credential_id.to_string()),
        target_id: None,
        metadata,
        created_at,
    })
}

fn normalize_provider_type(target_type: &str) -> String {
    match target_type.trim().to_ascii_lowercase().as_str() {
        "postgresql" => "postgres".into(),
        value => value.into(),
    }
}

fn credential_expiry(
    created_at: DateTime<Utc>,
    ttl_seconds: u64,
) -> AppResult<(i64, DateTime<Utc>)> {
    let ttl_seconds = i64::try_from(ttl_seconds)
        .map_err(|_| AppError::ValidationError("Credential TTL is too large".into()))?;
    if ttl_seconds <= 0 {
        return Err(AppError::ValidationError(
            "Credential TTL must be positive".into(),
        ));
    }
    let expires_at = created_at
        .checked_add_signed(chrono::Duration::seconds(ttl_seconds))
        .ok_or_else(|| AppError::ValidationError("Credential expiry is out of range".into()))?;
    Ok((ttl_seconds, expires_at))
}

async fn compensate_known_finalize_failure(
    repository: &dyn CredentialProvisioningRepository,
    provider: &dyn crate::infrastructure::providers::TargetResourceProvider,
    admin_connection: &str,
    username: &str,
    input: &IssueAgentCredentialInput,
    credential_id: Uuid,
) -> AppResult<AppError> {
    let revoking_audit = provisioning_audit_record(
        input,
        credential_id,
        "FAILURE",
        Some("Database finalization failed; provider compensation was requested"),
        Some(serde_json::json!("compensation_requested")),
        Utc::now(),
    )?;
    if let Err(error) = repository
        .mark_revoking(credential_id, revoking_audit)
        .await
    {
        tracing::error!(%credential_id, error = %error, "Could not persist compensation intent");
    }

    match provider.revoke_user(admin_connection, username).await {
        Ok(()) => {
            let failed_audit = provisioning_audit_record(
                input,
                credential_id,
                "FAILURE",
                Some("Database finalization failed; external credential was revoked"),
                Some(serde_json::json!("compensated")),
                Utc::now(),
            )?;
            repository.mark_failed(credential_id, failed_audit).await?;
            Ok(AppError::Internal("Credential provisioning failed".into()))
        }
        Err(error) => {
            tracing::error!(%credential_id, error = %error, "Credential compensation failed; leave REVOKING intent for reconciliation");
            Ok(AppError::Internal(
                "Credential provisioning requires reconciliation".into(),
            ))
        }
    }
}

pub fn generate_unique_username(caller_service: &str) -> String {
    let mut safe_prefix = caller_service
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric()) // Poprawka: zamiana filter_map na filter
        .collect::<String>();

    if safe_prefix.is_empty() {
        safe_prefix = "kms".to_string();
    }

    let prefix = if safe_prefix.len() > 10 {
        safe_prefix[..10].to_string()
    } else {
        safe_prefix
    };

    let suffix = Uuid::new_v4().simple().to_string();
    let suffix = suffix.chars().take(8).collect::<String>();

    format!("kms_{prefix}_{suffix}")
}

pub fn build_generic_username(caller_service: &str, _target_service: &str) -> String {
    generate_unique_username(caller_service)
}

pub async fn generate_secure_credential(
    crypto_service: &crate::infrastructure::crypto::kms_service::VhsmCryptoService,
    kek_id: Option<Uuid>,
    username: &str,
    length: usize,
) -> AppResult<GeneratedCredentialBlob> {
    let _key_id =
        kek_id.ok_or_else(|| AppError::Internal("No active KEK found for encryption".into()))?;

    let (credential_id, password_b64, _wrapped_password, _key_version) = crypto_service
        .generate_credential(length)
        .await
        .map_err(|e| {
            AppError::crypto_error_with_source(
                format!("Failed to generate credential via vHSM: {e}"),
                e,
            )
        })?;

    let id_bytes = hex::decode(&credential_id)
        .map_err(|_| AppError::crypto_error("Invalid credential id format from vHSM"))?;
    if id_bytes.len() != 16 {
        return Err(AppError::crypto_error(
            "Credential id from vHSM has invalid length",
        ));
    }
    let uuid = Uuid::from_slice(&id_bytes)
        .map_err(|_| AppError::crypto_error("Failed to parse credential id into UUID"))?;

    Ok(GeneratedCredentialBlob {
        credential_id: uuid,
        username: username.to_string(),
        plaintext_password: password_b64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use kms_db::repositories::AuditQueries;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct CompensationRepository {
        transitions: Mutex<Vec<&'static str>>,
        fail_revoking_write: bool,
        fail_failed_write: bool,
    }

    #[async_trait]
    impl CredentialProvisioningRepository for CompensationRepository {
        async fn fetch_target_resource(
            &self,
            _: &str,
        ) -> AppResult<Option<crate::domain::credentials::TargetResourceRecord>> {
            Ok(None)
        }

        async fn fetch_latest_kek(&self, _: &str) -> AppResult<Option<(Uuid, i32)>> {
            Ok(None)
        }

        async fn find_latest_active(
            &self,
            _: &str,
            _: Uuid,
        ) -> AppResult<Option<ActiveCredentialRecord>> {
            Ok(None)
        }

        async fn start_provisioning(
            &self,
            _: CredentialProvisioningRecord,
            _: ProvisioningAuditRecord,
        ) -> AppResult<StartProvisioningResult> {
            unreachable!("not used by compensation tests")
        }

        async fn finalize_provisioning(
            &self,
            _: Uuid,
            _: &str,
            _: Uuid,
            _: ProvisioningAuditRecord,
        ) -> Result<(), ProvisioningFinalizeError> {
            unreachable!("not used by compensation tests")
        }

        async fn mark_failed(&self, _: Uuid, _: ProvisioningAuditRecord) -> AppResult<()> {
            self.transitions.lock().unwrap().push("FAILED");
            if self.fail_failed_write {
                return Err(AppError::database_error(
                    "simulated failed-state write error",
                ));
            }
            Ok(())
        }

        async fn mark_revoking(&self, _: Uuid, _: ProvisioningAuditRecord) -> AppResult<()> {
            self.transitions.lock().unwrap().push("REVOKING");
            if self.fail_revoking_write {
                return Err(AppError::database_error(
                    "simulated revoking-state write error",
                ));
            }
            Ok(())
        }
    }

    struct CompensationProvider {
        revoke_succeeds: bool,
        revoke_calls: AtomicUsize,
    }

    #[async_trait]
    impl crate::infrastructure::providers::TargetResourceProvider for CompensationProvider {
        async fn create_user(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: i64,
            _: Option<&[u8]>,
        ) -> Result<crate::infrastructure::providers::GeneratedCredential, AppError> {
            unreachable!("not used by compensation tests")
        }

        async fn revoke_user(&self, _: &str, _: &str) -> Result<(), AppError> {
            self.revoke_calls.fetch_add(1, Ordering::SeqCst);
            if self.revoke_succeeds {
                Ok(())
            } else {
                Err(AppError::Internal(
                    "simulated provider revoke failure".into(),
                ))
            }
        }
    }

    fn compensation_input() -> IssueAgentCredentialInput {
        IssueAgentCredentialInput {
            caller_service: "caller-a".into(),
            target_service: "target-a".into(),
            target_type: "postgres".into(),
            resource: "target-a".into(),
            ttl_seconds: 120,
        }
    }

    #[tokio::test]
    async fn known_database_rollback_persists_revoking_before_compensation() {
        let repository = CompensationRepository::default();
        let provider = CompensationProvider {
            revoke_succeeds: true,
            revoke_calls: AtomicUsize::new(0),
        };
        let error = compensate_known_finalize_failure(
            &repository,
            &provider,
            "admin connection",
            "new-user",
            &compensation_input(),
            Uuid::now_v7(),
        )
        .await
        .unwrap();

        assert!(matches!(error, AppError::Internal(_)));
        assert_eq!(
            *repository.transitions.lock().unwrap(),
            ["REVOKING", "FAILED"]
        );
        assert_eq!(provider.revoke_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_provider_compensation_leaves_a_reconcilable_revoking_state() {
        let repository = CompensationRepository::default();
        let provider = CompensationProvider {
            revoke_succeeds: false,
            revoke_calls: AtomicUsize::new(0),
        };
        let error = compensate_known_finalize_failure(
            &repository,
            &provider,
            "admin connection",
            "new-user",
            &compensation_input(),
            Uuid::now_v7(),
        )
        .await
        .unwrap();

        assert!(matches!(error, AppError::Internal(_)));
        assert_eq!(*repository.transitions.lock().unwrap(), ["REVOKING"]);
        assert_eq!(provider.revoke_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn provisioning_status_transitions_are_explicit_and_safe() {
        assert_eq!(ProvisioningStatus::Pending.as_str(), "PENDING");
        assert_eq!(ProvisioningStatus::Provisioning.as_str(), "PROVISIONING");
        assert_eq!(ProvisioningStatus::Active.as_str(), "ACTIVE");
        assert_eq!(ProvisioningStatus::Failed.as_str(), "FAILED");
        assert_eq!(ProvisioningStatus::Revoking.as_str(), "REVOKING");

        assert!(ProvisioningStatus::Pending.can_transition_to(ProvisioningStatus::Provisioning));
        assert!(ProvisioningStatus::Provisioning.can_transition_to(ProvisioningStatus::Active));
        assert!(ProvisioningStatus::Active.can_transition_to(ProvisioningStatus::Revoking));
        assert!(!ProvisioningStatus::Active.can_transition_to(ProvisioningStatus::Provisioning));
    }

    #[test]
    fn validate_batch_acl_fails_fast_for_unauthorized_item() {
        let policy = crate::config::iam_json::IamCredentialPolicy {
            version: "test".to_string(),
            statements: vec![crate::config::iam_json::IamStatement {
                sid: "allow-db-auth".to_string(),
                effect: "Allow".to_string(),
                roles: vec!["auth-service".to_string()],
                actions: vec!["kms:credentials:provision:database".to_string()],
                resources: vec!["arn:kms:database:auth_db".to_string()],
            }],
        };

        let valid_result = validate_agent_credential_acl(
            &policy,
            "auth-service",
            "auth_db",
            "database",
            "auth_db",
        );
        assert!(valid_result.is_ok());

        let unauthorized_result = validate_agent_credential_acl(
            &policy,
            "auth-service",
            "other_db",
            "database",
            "other_db",
        );
        assert!(matches!(unauthorized_result, Err(AppError::Forbidden)));
    }

    #[test]
    fn credential_acl_cannot_authorize_a_different_target_than_the_one_used() {
        let policy = crate::config::iam_json::IamCredentialPolicy {
            version: "test".to_string(),
            statements: vec![crate::config::iam_json::IamStatement {
                sid: "allow-db-auth".to_string(),
                effect: "Allow".to_string(),
                roles: vec!["auth-service".to_string()],
                actions: vec!["kms:credentials:provision:database".to_string()],
                resources: vec!["arn:kms:database:auth_db".to_string()],
            }],
        };

        assert!(matches!(
            validate_agent_credential_acl(
                &policy,
                "auth-service",
                "other_db",
                "database",
                "auth_db",
            ),
            Err(AppError::Forbidden)
        ));
    }

    #[test]
    fn target_type_aliases_match_only_the_same_database_kind() {
        assert!(target_type_matches("postgres", "postgresql"));
        assert!(!target_type_matches("redis", "postgresql"));
        assert_eq!(normalize_provider_type(" PostgreSQL "), "postgres");
        assert_eq!(normalize_provider_type(" Redis "), "redis");
    }

    #[test]
    fn credential_ttl_is_positive_bounded_and_uses_checked_expiry() {
        let created_at = Utc::now();
        let (ttl, expiry) = credential_expiry(created_at, 60).unwrap();
        assert_eq!(ttl, 60);
        assert_eq!(expiry, created_at + chrono::Duration::seconds(60));

        assert!(matches!(
            credential_expiry(created_at, 0),
            Err(AppError::ValidationError(_))
        ));
        assert!(matches!(
            credential_expiry(created_at, u64::MAX),
            Err(AppError::ValidationError(_))
        ));
    }

    #[test]
    fn generate_unique_username_uses_safe_short_prefix_and_random_suffix() {
        let username1 = generate_unique_username("auth-service");
        let username2 = generate_unique_username("auth-service");

        assert!(username1.starts_with("kms_"));
        assert!(username2.starts_with("kms_"));
        assert!(username1.len() <= 24);
        assert!(username2.len() <= 24);
        assert!(username1 != username2);
        assert!(
            username1[4..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        );
    }

    #[tokio::test]
    async fn audit_chain_lock_serializes_concurrent_writes() {
        let Some(database_url) = std::env::var("DATABASE_URL").ok().or_else(|| {
            kms_db::DatabaseConfig::from_env()
                .ok()
                .map(|cfg| cfg.connection_string().to_string())
        }) else {
            eprintln!("SKIP: no DATABASE_URL configured for audit-chain concurrency test");
            return;
        };

        let pool = match sqlx::PgPool::connect(&database_url).await {
            Ok(pool) => pool,
            Err(err) => {
                eprintln!(
                    "SKIP: unable to reach PostgreSQL for audit-chain concurrency test: {err}"
                );
                return;
            }
        };

        let table_exists: Option<bool> = match sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'audit_logs')",
        )
        .fetch_optional(&pool)
        .await
        {
            Ok(value) => value,
            Err(err) => {
                eprintln!("SKIP: audit_logs table unavailable for concurrency test: {err}");
                return;
            }
        };

        if table_exists != Some(true) {
            eprintln!("SKIP: audit_logs table not present for concurrency test");
            return;
        }
        let checkpoint_table: bool =
            sqlx::query_scalar("SELECT to_regclass('audit_chain_state') IS NOT NULL")
                .fetch_one(&pool)
                .await
                .expect("checkpoint schema lookup must succeed");
        if !checkpoint_table {
            eprintln!("SKIP: audit checkpoint migration is not applied");
            return;
        }

        let checkpoint_before_rollback = AuditQueries::checkpoint(&pool)
            .await
            .expect("audit checkpoint must be readable before rollback test");
        let mut rollback_tx = pool.begin().await.expect("test transaction begins");
        AuditQueries::append_tx(
            &mut rollback_tx,
            kms_db::repositories::AuditEvent {
                id: Uuid::now_v7(),
                caller_service: "audit-test".into(),
                target_service: "audit-test".into(),
                action: "rollback-test".into(),
                algorithm: "test".into(),
                status: "SUCCESS".into(),
                reason: None,
                signature: None,
                request_id: None,
                operation_id: Some(Uuid::now_v7().to_string()),
                target_id: None,
                metadata: None,
                created_at: Utc::now(),
            },
        )
        .await
        .expect("append inside rollback transaction succeeds");
        rollback_tx
            .rollback()
            .await
            .expect("test transaction rolls back");
        assert_eq!(
            AuditQueries::checkpoint(&pool)
                .await
                .expect("audit checkpoint remains readable after rollback"),
            checkpoint_before_rollback
        );

        let group_id = Uuid::now_v7();
        let mut handles = Vec::new();

        for i in 0..8 {
            let pool = pool.clone();
            let task = tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                AuditQueries::append_tx(
                    &mut tx,
                    kms_db::repositories::AuditEvent {
                        id: Uuid::now_v7(),
                        caller_service: "audit-test".to_string(),
                        target_service: "audit-test".to_string(),
                        action: "concurrency-test".to_string(),
                        algorithm: "concurrency-test".to_string(),
                        status: "Success".to_string(),
                        reason: Some("concurrency regression test".to_string()),
                        signature: None,
                        request_id: Some(format!("req-{group_id}-{i}")),
                        operation_id: Some(format!("op-{group_id}-{i}")),
                        target_id: Some(format!("target-{group_id}-{i}")),
                        metadata: Some("concurrency_regression".to_string()),
                        created_at: Utc::now(),
                    },
                )
                .await
                .unwrap();

                tx.commit().await.unwrap();
            });

            handles.push(task);
        }

        for handle in handles {
            handle.await.unwrap();
        }

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE caller_service = 'audit-test' AND action = 'concurrency-test' AND operation_id LIKE $1",
        )
        .bind(format!("op-{group_id}-%"))
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(count, 8);

        let duplicate_operation_id = format!("dedupe-{group_id}");
        let mut duplicate_handles = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let duplicate_operation_id = duplicate_operation_id.clone();
            duplicate_handles.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.expect("idempotency transaction begins");
                let inserted = AuditQueries::append_once_tx(
                    &mut tx,
                    kms_db::repositories::AuditEvent {
                        id: Uuid::now_v7(),
                        caller_service: "audit-test".into(),
                        target_service: "audit-test".into(),
                        action: "idempotency-test".into(),
                        algorithm: "test".into(),
                        status: "SUCCESS".into(),
                        reason: None,
                        signature: None,
                        request_id: Some(duplicate_operation_id.clone()),
                        operation_id: Some(duplicate_operation_id.clone()),
                        target_id: None,
                        metadata: Some("{}".into()),
                        created_at: Utc::now(),
                    },
                    &duplicate_operation_id,
                    "idempotency-test",
                )
                .await
                .expect("idempotent append succeeds");
                tx.commit().await.expect("idempotency transaction commits");
                inserted
            }));
        }
        let mut inserted_count = 0;
        for handle in duplicate_handles {
            inserted_count += usize::from(handle.await.expect("idempotency task completes"));
        }
        assert_eq!(inserted_count, 1);

        let rows = AuditQueries::list_recent(&pool, None, true)
            .await
            .expect("full audit chain query must succeed");
        let checkpoint = AuditQueries::checkpoint(&pool)
            .await
            .expect("durable audit checkpoint must be readable");
        let audit_rows = rows.into_iter().map(Into::into).collect::<Vec<_>>();
        let report =
            crate::application::use_cases::audit::verify_rows(&audit_rows, &checkpoint, true, None);
        assert!(
            report.ok,
            "audit chain must remain linear: {:?}",
            report.errors
        );
    }
}
