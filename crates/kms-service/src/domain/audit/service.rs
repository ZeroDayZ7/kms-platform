use std::sync::Arc;

use serde_json::Value;

use crate::{
    domain::{
        audit::{
            models::{AuditAction, AuditLog, AuditStatus, RequestContext},
            repository::AuditRepository,
        },
        keys::models::KeyAlgorithm,
    },
    errors::AppResult,
};

#[derive(Debug, Clone)]
pub struct AuditService<A> {
    repo: Arc<A>,
}

impl<A> AuditService<A>
where
    A: AuditRepository,
{
    pub fn new(repo: Arc<A>) -> Self {
        Self { repo }
    }

    async fn record_internal(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        status: AuditStatus,
        details: Option<Value>,
        reason: Option<String>,
        algorithm: KeyAlgorithm,
    ) -> AppResult<()> {
        let metadata = AuditLog::sanitize_details(details)
            .map(|value| serde_json::to_string(&value))
            .transpose()
            .map_err(|_| {
                crate::errors::AppError::SerializationError("Invalid audit metadata".into())
            })?;
        let audit_log = AuditLog::new(
            uuid::Uuid::now_v7(),
            ctx.actor_id.clone(),
            ctx.actor_id.clone(),
            action,
            algorithm,
            status,
            reason,
            Some(ctx.operation_id.clone()),
            Some(ctx.operation_id.clone()),
            None,
            metadata,
            chrono::Utc::now(),
        );

        self.repo.record(audit_log).await
    }

    pub async fn record_success(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        details: Option<Value>,
    ) -> AppResult<()> {
        self.record_internal(
            ctx,
            action,
            AuditStatus::Success,
            details,
            None,
            KeyAlgorithm::AES256GCM,
        )
        .await
    }

    pub async fn record_started(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        details: Option<Value>,
    ) -> AppResult<()> {
        self.record_internal(
            ctx,
            action,
            AuditStatus::Recorded,
            details,
            None,
            KeyAlgorithm::AES256GCM,
        )
        .await
    }

    pub async fn record_failure(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        reason: String,
    ) -> AppResult<()> {
        let sanitized = AuditLog::sanitize_reason(Some(&reason));
        let safe_details = sanitized.clone().map(Value::String);
        self.record_internal(
            ctx,
            action,
            AuditStatus::Failure,
            safe_details,
            sanitized,
            KeyAlgorithm::AES256GCM,
        )
        .await
    }

    pub async fn record_access_denied(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        reason: &str,
    ) -> AppResult<()> {
        let sanitized = AuditLog::sanitize_reason(Some(reason));
        let safe_details = sanitized.clone().map(Value::String);
        self.record_internal(
            ctx,
            action,
            AuditStatus::AccessDenied,
            safe_details,
            sanitized,
            KeyAlgorithm::AES256GCM,
        )
        .await
    }

    pub async fn record_validation_failure(
        &self,
        ctx: &RequestContext,
        action: AuditAction,
        reason: &str,
    ) -> AppResult<()> {
        let sanitized = AuditLog::sanitize_reason(Some(reason));
        let safe_details = sanitized.clone().map(Value::String);
        self.record_internal(
            ctx,
            action,
            AuditStatus::ValidationFailure,
            safe_details,
            sanitized,
            KeyAlgorithm::AES256GCM,
        )
        .await
    }
}
