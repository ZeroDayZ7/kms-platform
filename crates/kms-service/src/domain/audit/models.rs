use crate::domain::keys::models::{KeyAlgorithm, ServiceId};
use chrono::{DateTime, Utc};
use kms_core::audit::AuditHashVersion;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditAction {
    GetPrivateKey,
    GetPublicKey,
    GetSymmetricKey,
    GenerateKey,
    GenerateDataKey,
    EncryptData,
    DecryptData,
    RotateKey,
    RewrapKeys,
    AdminOperationDenied,
    SignData,
    IssueAgentCredential,
    ImportBootstrapCredential,
    CredentialProvisioned,
    CredentialProvisionFailed,
    KeyRotated,
    KeyRevoked,
    KeyExpired,
    SystemStarted,
    SystemShutdown,
    MasterKeyGenerated,
    MasterKeyActivated,
    MasterKeyUnsealed,
    MasterKeySealed,
    MasterKeyOperationFailed,
    AuditVerification,
    CaSignIntermediate,
    CaInitialize,
    CaLoad,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditStatus {
    Recorded,
    Success,
    AccessDenied,
    NotFound,
    ValidationFailure,
    Failure,
}

impl AuditStatus {
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Recorded => "RECORDED",
            Self::Success => "SUCCESS",
            Self::AccessDenied => "ACCESS_DENIED",
            Self::NotFound => "NOT_FOUND",
            Self::ValidationFailure => "VALIDATION_FAILURE",
            Self::Failure => "FAILURE",
        }
    }
}

impl std::fmt::Display for AuditStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: uuid::Uuid,
    pub caller_service: ServiceId,
    pub target_service: ServiceId,
    pub action: AuditAction,
    pub algorithm: KeyAlgorithm,
    pub status: AuditStatus,
    pub reason: Option<String>,
    pub hash_version: AuditHashVersion,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub target_id: Option<String>,
    pub metadata: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    pub operation_id: String,
    pub nonce: Option<String>,
    pub actor_id: ServiceId,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl AuditLog {
    fn canonicalize_value(value: &Value, parent_key: Option<&str>) -> Value {
        match value {
            Value::Object(map) => {
                let mut ordered = BTreeMap::new();
                for (key, inner) in map {
                    let redacted_key = parent_key
                        .map(|parent| format!("{parent}.{key}"))
                        .unwrap_or_else(|| key.clone());
                    ordered.insert(
                        key.clone(),
                        Self::canonicalize_value(inner, Some(&redacted_key)),
                    );
                }
                Value::Object(Map::from_iter(ordered))
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| Self::canonicalize_value(item, parent_key))
                    .collect(),
            ),
            _ => {
                if parent_key.is_some_and(|key| {
                    let key = key.to_ascii_lowercase();
                    [
                        "secret",
                        "password",
                        "private_key",
                        "master_key",
                        "credential",
                        "token",
                        "plaintext",
                        "hmac",
                        "kek",
                        "dek",
                    ]
                    .iter()
                    .any(|sensitive| key.contains(sensitive))
                }) {
                    Value::String("[REDACTED]".to_string())
                } else {
                    value.clone()
                }
            }
        }
    }

    pub fn sanitize_details(details: Option<serde_json::Value>) -> Option<serde_json::Value> {
        details.map(|value| Self::canonicalize_value(&value, None))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: uuid::Uuid,
        caller_service: ServiceId,
        target_service: ServiceId,
        action: AuditAction,
        algorithm: KeyAlgorithm,
        status: AuditStatus,
        reason: Option<String>,
        request_id: Option<String>,
        operation_id: Option<String>,
        target_id: Option<String>,
        metadata: Option<String>,
        timestamp: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            caller_service,
            target_service,
            action,
            algorithm,
            status,
            reason,
            hash_version: AuditHashVersion::CURRENT,
            request_id,
            operation_id,
            target_id,
            metadata,
            timestamp,
        }
    }

    pub fn sanitize_reason(reason: Option<&str>) -> Option<String> {
        let reason = reason?;
        if reason.trim().is_empty() {
            return None;
        }

        const SENSITIVE_KEYWORDS: &[&str] = &[
            "password",
            "secret",
            "private_key",
            "master_key",
            "kek",
            "dek",
            "pin",
            "passphrase",
            "api_key",
            "hmac",
            "plaintext",
            "bootstrap",
        ];

        let lower = reason.to_ascii_lowercase();
        if SENSITIVE_KEYWORDS
            .iter()
            .any(|keyword| lower.contains(keyword))
        {
            return Some("[REDACTED]".to_string());
        }
        Some(reason.chars().take(256).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_actions_cover_bootstrap_and_startup() {
        let _ = AuditAction::SystemStarted;
        let _ = AuditAction::ImportBootstrapCredential;
        let _ = AuditAction::MasterKeyUnsealed;
        let _ = AuditAction::CredentialProvisioned;
    }

    #[test]
    fn audit_status_uses_non_secret_semantics() {
        let _ = AuditStatus::Success;
        let _ = AuditStatus::AccessDenied;
        let _ = AuditStatus::ValidationFailure;
        let _ = AuditStatus::Failure;
    }

    #[test]
    fn audit_metadata_redacts_secret_fields() {
        let sanitized = AuditLog::sanitize_details(Some(serde_json::json!({
            "algorithm": "Ed25519",
            "private_key_material": "must-not-be-recorded"
        })))
        .expect("metadata is present");
        assert_eq!(sanitized["algorithm"], "Ed25519");
        assert_eq!(sanitized["private_key_material"], "[REDACTED]");
    }

    #[test]
    fn sanitize_reason_strips_secret_like_keywords() {
        let redacted = AuditLog::sanitize_reason(Some("password=secret123 and private_key=abc"));
        assert!(redacted.is_some());
        let value = redacted.unwrap();
        assert!(value.contains("[REDACTED]"));
        assert!(!value.contains("secret123"));
        assert!(!value.contains("private_key"));
    }
}
