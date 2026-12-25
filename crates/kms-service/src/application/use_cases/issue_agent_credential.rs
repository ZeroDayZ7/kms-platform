use chrono::{DateTime, Utc};
use kms_db::{
    Postgres, Transaction,
    repositories::{AuditEvent, AuditQueries, CredentialQueries},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::crypto::KmsCryptoService;
use crate::{
    domain::audit::models::{AuditAction, RequestContext},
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvisioningStatus {
    Pending,
    Provisioning,
    Active,
    Failed,
    Revoking,
}

impl ProvisioningStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Provisioning => "PROVISIONING",
            Self::Active => "ACTIVE",
            Self::Failed => "FAILED",
            Self::Revoking => "REVOKING",
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Provisioning)
                | (Self::Provisioning, Self::Active)
                | (Self::Provisioning, Self::Failed)
                | (Self::Active, Self::Revoking)
                | (Self::Failed, Self::Revoking)
        )
    }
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

    pub async fn execute(
        state: &AppState,
        input: IssueAgentCredentialInput,
    ) -> AppResult<IssueAgentCredentialOutput> {
        let target_type_clean = input.target_type.to_lowercase();
        let action = format!("kms:credentials:provision:{target_type_clean}");

        Self::validate_acl(state, &input)?;

        // 2. Pobranie connection string admina dla docelowej bazy
        let target_row: Option<(Uuid, Vec<u8>, Option<String>, String)> =
            CredentialQueries::fetch_target_resource(&state.db, &input.target_service)
                .await
                .map_err(|err| {
                    AppError::database_error_with_source(
                        format!("Database operation failed: {err}"),
                        err,
                    )
                })?;

        let (target_id, conn_encrypted, db_default_role, stored_target_type) =
            match target_row.as_ref() {
                Some(v) => (v.0, v.1.clone(), v.2.clone(), v.3.clone()),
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

        let admin_conn = match String::from_utf8(admin_conn_bytes) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(operation = "[DBG] target_conn_not_utf8", target_service = %input.target_service, target_id = %target_id, err = ?e, "Decrypted target connection string is not valid UTF-8");
                return Err(AppError::crypto_error(
                    "Decrypted target connection string is not valid UTF-8",
                ));
            }
        };

        let created_at = Utc::now();
        let expires_at = created_at + chrono::Duration::seconds(input.ttl_seconds as i64);

        if let Some((active_id, active_encrypted_blob, active_expires_at)) =
            CredentialQueries::fetch_latest_active_provisioned_credential_for_service_target(
                &state.db,
                &input.caller_service,
                target_id,
            )
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?
        {
            tracing::info!(
                caller = %input.caller_service,
                target = %input.target_service,
                credential_id = %active_id,
                "[Idempotency] Found existing active provisioned credential for caller+target; returning it"
            );

            tracing::debug!(
                operation = "decrypt_existing_credential",
                service = %input.caller_service,
                target_id = %target_id,
                encrypted_len = active_encrypted_blob.len(),
                "Checking existing provisioned credential metadata"
            );

            let plaintext_bytes = match state
                .crypto_service
                .decrypt_bytes(
                    &active_encrypted_blob,
                    CiphertextContext::new(
                        EncryptionPurpose::ProvisionedCredential,
                        format!(
                            "credential:{active_id}:service:{}:target:{target_id}",
                            input.caller_service
                        ),
                    ),
                )
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(operation = "[DBG] decrypt_existing_failed", service = %input.caller_service, target_id = %target_id, error = %e, "Failed to decrypt stored credential");
                    return Err(AppError::crypto_error_with_source(
                        format!("Failed to decrypt stored credential: {e}"),
                        e,
                    ));
                }
            };

            tracing::debug!(
                operation = "decrypted_existing_credential",
                service = %input.caller_service,
                target_id = %target_id,
                plaintext_len = plaintext_bytes.len(),
                "Existing credential decrypt succeeded"
            );

            // Parse JSON payload {u: username, p: password}
            #[derive(serde::Deserialize)]
            struct CredentialPayload {
                u: String,
                p: String,
            }

            let payload: CredentialPayload = match serde_json::from_slice(&plaintext_bytes) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(operation = "[DBG] existing_credential_not_json", service = %input.caller_service, target_id = %target_id, err = ?e, "Decrypted credential is not JSON - returning base64 encoded value as password");
                    return Ok(IssueAgentCredentialOutput {
                        credential_id: active_id,
                        username: String::new(),
                        password: BASE64.encode(&plaintext_bytes),
                        expires_at: active_expires_at,
                    });
                }
            };

            return Ok(IssueAgentCredentialOutput {
                credential_id: active_id,
                username: payload.u,
                password: payload.p,
                expires_at: active_expires_at,
            });
        }

        // Resolve granted_role: prefer DB-configured `default_role`, otherwise fall back to convention
        let granted_role_owned: String = match db_default_role.as_deref().filter(|s| !s.is_empty())
        {
            Some(role) => role.to_string(),
            None => format!("kms_{}_postgres_auth", input.caller_service),
        };

        let username = generate_unique_username(&input.caller_service);

        // 3. Generowanie poświadczeń przez vHSM (wykonujemy dopiero gdy nie ma aktywnego rekordu)
        let (kek_id, kek_version) = CredentialQueries::fetch_latest_kek_id(&state.db, "kms-system")
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?
            .ok_or_else(|| {
                AppError::KeyNotFound("No active KEK found for kms-system".to_string())
            })?;

        let generated = generate_secure_credential(
            &state.crypto_service,
            Some(kek_id),
            &username,
            DEFAULT_PASSWORD_LEN,
        )
        .await?;

        // 4. Rozpoczęcie transakcji SQL w KMS
        let mut tx: Transaction<'_, Postgres> = state.db.begin().await.map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;
        // 4.1 Unieważnienie starych, aktywnych poświadczeń dla tego caller
        CredentialQueries::revoke_active_credentials_for_target(
            &mut tx,
            &input.caller_service,
            target_id,
        )
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;

        // 5. Zapis pośredniego rekordu lifecycle do KMS przed utworzeniem konta zewnętrznego
        // Build encrypted_credentials payload containing username and plaintext password, then encrypt
        #[derive(serde::Serialize)]
        struct CredentialPayload<'a> {
            u: &'a str,
            p: &'a str,
        }

        let payload = CredentialPayload {
            u: &username,
            p: generated.plaintext_password.as_str(),
        };
        let payload_bytes = serde_json::to_vec(&payload).map_err(|e| {
            AppError::Internal(format!("Failed to serialize credential payload: {e}"))
        })?;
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
            .await
            .map_err(|e| {
                AppError::crypto_error_with_source(
                    format!("Failed to encrypt credential payload: {e}"),
                    e,
                )
            })?;

        insert_provisioned_credential_tx(
            &mut tx,
            ProvisionedCredentialWrite {
                id: generated.credential_id,
                service_id: input.caller_service.clone(),
                target_id,
                encrypted_credentials: encrypted_blob.ciphertext.clone(),
                granted_role: granted_role_owned.clone(),
                kek_id,
                kek_version,
                expires_at,
                status: ProvisioningStatus::Provisioning.as_str().to_string(),
            },
        )
        .await?;

        // 6. Utworzenie użytkownika bezpośrednio u target providera (np. Postgres)
        let provider = state.provider_factory.get(&target_type_clean)?;

        let audit_context = RequestContext {
            operation_id: generated.credential_id.to_string(),
            nonce: None,
            actor_id: crate::domain::keys::models::ServiceId(input.caller_service.clone()),
            ip: None,
            user_agent: None,
        };
        state
            .audit_service
            .record_started(
                &audit_context,
                AuditAction::IssueAgentCredential,
                Some(serde_json::json!({
                    "credential_id": generated.credential_id,
                    "target_service": input.target_service,
                    "target_type": target_type_clean,
                })),
            )
            .await?;

        let secret_bytes = BASE64
            .decode(generated.plaintext_password.as_str())
            .map_err(|e| {
                AppError::ValidationError(format!("Invalid base64 password from vHSM: {e}"))
            })?;
        let secret_zero = zeroize::Zeroizing::new(secret_bytes);

        // For Postgres provider, pass the `granted_role_owned` so the DB role used for grants
        // can come from the `default_role` column. For other providers, they still expect
        // the caller_service identifier.
        let provider_result = provider
            .create_user(
                &admin_conn,
                &input.caller_service,
                &username,
                // For Postgres use the granted_role, for others pass None
                if target_type_clean == "postgres" {
                    Some(granted_role_owned.as_str())
                } else {
                    None
                },
                input.ttl_seconds as i64,
                Some(secret_zero.as_ref()),
            )
            .await;

        drop(secret_zero);

        let provider_credential = match provider_result {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.rollback().await;
                state
                    .audit_service
                    .record_failure(
                        &audit_context,
                        AuditAction::IssueAgentCredential,
                        "External credential provisioning failed".into(),
                    )
                    .await?;
                return Err(e);
            }
        };

        let finalize_result = async move {
            update_provisioned_credential_status_tx(
                &mut tx,
                generated.credential_id,
                ProvisioningStatus::Active.as_str(),
            )
            .await?;
            insert_audit_log_tx(
                &mut tx,
                &input.caller_service,
                &input.target_service,
                &action,
                &generated.credential_id,
                created_at,
            )
            .await?;
            tx.commit().await.map_err(|error| {
                AppError::database_error_with_source("Credential DB commit failed", error)
            })?;
            Ok::<(), AppError>(())
        }
        .await;

        if finalize_result.is_err() {
            if provider
                .revoke_user(&admin_conn, &provider_credential.username)
                .await
                .is_err()
            {
                state
                    .audit_service
                    .record_failure(
                        &audit_context,
                        AuditAction::IssueAgentCredential,
                        "Database finalization and provider compensation failed".into(),
                    )
                    .await?;
                return Err(AppError::Internal(
                    "Credential provisioning could not be finalized or compensated".into(),
                ));
            }
            state
                .audit_service
                .record_failure(
                    &audit_context,
                    AuditAction::IssueAgentCredential,
                    "Database finalization failed; external credential was revoked".into(),
                )
                .await?;
            return Err(AppError::Internal("Credential provisioning failed".into()));
        }

        Ok(IssueAgentCredentialOutput {
            credential_id: generated.credential_id,
            username: provider_credential.username,
            password: generated.plaintext_password.as_str().to_string(),
            expires_at,
        })
    }
}

// --- Funkcje pomocnicze ---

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

pub async fn fetch_latest_kek_id(
    db: &kms_db::PgPool,
    target_service_id: &str,
) -> AppResult<(Uuid, i32)> {
    let kek = CredentialQueries::fetch_latest_kek_id(db, target_service_id)
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?
        .ok_or_else(|| {
            AppError::KeyNotFound(format!(
                "No active AES256GCM KEK found for {}",
                target_service_id
            ))
        })?;

    Ok(kek)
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
        plaintext_password: zeroize::Zeroizing::new(password_b64),
    })
}

// --- Funkcje pomocnicze transakcyjne ---

#[derive(Debug, Clone)]
pub struct ProvisionedCredentialWrite {
    pub id: Uuid,
    pub service_id: String,
    pub target_id: Uuid,
    pub encrypted_credentials: Vec<u8>,
    pub granted_role: String,
    pub kek_id: Uuid,
    pub kek_version: i32,
    pub expires_at: DateTime<Utc>,
    pub status: String,
}

pub async fn insert_provisioned_credential_tx(
    tx: &mut Transaction<'_, Postgres>,
    params: ProvisionedCredentialWrite,
) -> AppResult<()> {
    CredentialQueries::insert_provisioned_credential(
        tx,
        kms_db::repositories::ProvisionedCredentialInsert {
            id: params.id,
            service_id: params.service_id,
            target_id: params.target_id,
            encrypted_credentials: params.encrypted_credentials,
            granted_role: params.granted_role,
            kek_id: params.kek_id,
            kek_version: params.kek_version,
            expires_at: params.expires_at,
            status: params.status,
        },
    )
    .await
    .map_err(|err| {
        AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
    })?;

    Ok(())
}

pub async fn update_provisioned_credential_status_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    status: &str,
) -> AppResult<()> {
    CredentialQueries::update_provisioned_credential_status(tx, id, status)
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;

    Ok(())
}

pub async fn insert_audit_log_tx(
    tx: &mut Transaction<'_, Postgres>,
    caller_service: &str,
    target_service: &str,
    action: &str,
    credential_id: &Uuid,
    timestamp: DateTime<Utc>,
) -> AppResult<()> {
    AuditQueries::append_tx(
        tx,
        AuditEvent {
            id: Uuid::now_v7(),
            caller_service: caller_service.to_string(),
            target_service: target_service.to_string(),
            action: action.to_string(),
            algorithm: "db-credentials".to_string(),
            status: "Success".to_string(),
            reason: Some("agent credential provisioned".to_string()),
            signature: None,
            request_id: Some(credential_id.to_string()),
            operation_id: Some(credential_id.to_string()),
            target_id: Some(credential_id.to_string()),
            metadata: Some("credential_provisioned".to_string()),
            created_at: timestamp,
        },
    )
    .await
    .map_err(|err| {
        AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
