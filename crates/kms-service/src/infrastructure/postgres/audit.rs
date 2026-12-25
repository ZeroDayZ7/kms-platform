use async_trait::async_trait;
use kms_db::{
    PgPool,
    repositories::{AuditEvent, AuditQueries},
};

pub(crate) fn to_audit_event(log: AuditLog) -> AuditEvent {
    AuditEvent {
        id: log.id,
        caller_service: log.caller_service.0,
        target_service: log.target_service.0,
        action: format!("{:?}", log.action),
        algorithm: log.algorithm.as_str().to_string(),
        status: log.status.as_str().to_string(),
        reason: AuditLog::sanitize_reason(log.reason.as_deref()),
        signature: None,
        request_id: log.request_id,
        operation_id: log.operation_id,
        target_id: log.target_id,
        metadata: log.metadata,
        created_at: log.timestamp,
    }
}

use crate::{
    domain::audit::{models::AuditLog, repository::AuditRepository},
    errors::{AppError, AppResult},
};

pub struct PgAuditRepository {
    pool: PgPool,
}

impl PgAuditRepository {
    //#region new
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn record_once(&self, log: AuditLog) -> AppResult<bool> {
        let operation_id = log.operation_id.clone().ok_or_else(|| {
            AppError::ValidationError("Idempotent audit events require an operation ID".into())
        })?;
        let action = format!("{:?}", log.action);
        let mut tx = self.pool.begin().await.map_err(|error| {
            AppError::database_error_with_source("Could not begin audit append transaction", error)
        })?;
        let inserted =
            AuditQueries::append_once_tx(&mut tx, to_audit_event(log), &operation_id, &action)
                .await
                .map_err(|error| {
                    AppError::database_error_with_source(
                        "Could not append idempotent audit event",
                        error,
                    )
                })?;
        tx.commit().await.map_err(|error| {
            AppError::database_error_with_source("Could not commit idempotent audit event", error)
        })?;
        Ok(inserted)
    }
}

#[async_trait]
impl AuditRepository for PgAuditRepository {
    async fn record(&self, log: AuditLog) -> AppResult<()> {
        AuditQueries::append(&self.pool, to_audit_event(log))
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        Ok(())
    }
}
