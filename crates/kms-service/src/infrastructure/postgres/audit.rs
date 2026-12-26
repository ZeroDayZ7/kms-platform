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
    domain::audit::{
        models::AuditLog,
        repository::{
            AuditCheckpoint, AuditCommandRepository, AuditQueryRepository, AuditReadRow,
            AuditRepository, AuditVerificationSnapshot, MasterKeyActivationRecord,
        },
    },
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

struct PgAuditVerificationSnapshot {
    transaction: sqlx::Transaction<'static, sqlx::Postgres>,
}

#[async_trait]
impl AuditVerificationSnapshot for PgAuditVerificationSnapshot {
    async fn checkpoint(&mut self) -> AppResult<AuditCheckpoint> {
        let (sequence, hash) = AuditQueries::checkpoint_tx(&mut self.transaction)
            .await
            .map_err(database_error)?;
        Ok(AuditCheckpoint { sequence, hash })
    }

    async fn page_after(&mut self, sequence: i64, limit: usize) -> AppResult<Vec<AuditReadRow>> {
        AuditQueries::verification_page_tx(&mut self.transaction, sequence, limit)
            .await
            .map(|rows| rows.into_iter().map(Into::into).collect())
            .map_err(database_error)
    }

    async fn recent_rows(&mut self, limit: usize) -> AppResult<Vec<AuditReadRow>> {
        AuditQueries::list_recent_tx(&mut self.transaction, Some(limit), false)
            .await
            .map(|rows| rows.into_iter().map(Into::into).collect())
            .map_err(database_error)
    }

    async fn finish(self: Box<Self>) -> AppResult<()> {
        self.transaction.commit().await.map_err(database_error)
    }
}

#[async_trait]
impl AuditQueryRepository for PgAuditRepository {
    async fn begin_verification_snapshot(&self) -> AppResult<Box<dyn AuditVerificationSnapshot>> {
        let mut transaction = self.pool.begin().await.map_err(database_error)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(database_error)?;
        Ok(Box::new(PgAuditVerificationSnapshot { transaction }))
    }

    async fn list_before_sequence(
        &self,
        before_sequence: Option<i64>,
        limit: usize,
    ) -> AppResult<Vec<AuditReadRow>> {
        AuditQueries::list_before_sequence(&self.pool, before_sequence, limit)
            .await
            .map(|rows| rows.into_iter().map(Into::into).collect())
            .map_err(database_error)
    }
}

#[async_trait]
impl AuditCommandRepository for PgAuditRepository {
    async fn record_master_key_activation_once(
        &self,
        record: MasterKeyActivationRecord,
    ) -> AppResult<bool> {
        let action = "MasterKeyActivated";
        let mut transaction = self.pool.begin().await.map_err(database_error)?;
        let inserted = AuditQueries::append_once_tx(
            &mut transaction,
            AuditEvent {
                id: record.id,
                caller_service: record.caller_service,
                target_service: "keyring".to_string(),
                action: action.to_string(),
                algorithm: record.algorithm,
                status: "SUCCESS".to_string(),
                reason: None,
                signature: None,
                request_id: None,
                operation_id: Some(record.operation_id.clone()),
                target_id: None,
                metadata: Some(record.metadata),
                created_at: record.created_at,
            },
            &record.operation_id,
            action,
        )
        .await
        .map_err(database_error)?;
        transaction.commit().await.map_err(database_error)?;
        Ok(inserted)
    }
}

impl From<kms_db::repositories::AuditRow> for AuditReadRow {
    fn from(row: kms_db::repositories::AuditRow) -> Self {
        Self {
            id: row.id,
            caller_service: row.caller_service,
            target_service: row.target_service,
            action: row.action,
            algorithm: row.algorithm,
            status: row.status,
            reason: row.reason,
            prev_hash: row.prev_hash,
            hash: row.hash,
            signature: row.signature,
            request_id: row.request_id,
            operation_id: row.operation_id,
            target_id: row.target_id,
            metadata: row.metadata,
            created_at: row.created_at,
            sequence: row.sequence,
            hash_version: row.hash_version,
        }
    }
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::database_error_with_source("Audit repository operation failed", error)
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
