// src/domain/audit/repository.rs
use crate::{domain::audit::models::AuditLog, errors::AppResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[async_trait]
pub trait AuditRepository: Send + Sync {
    async fn record(&self, log: AuditLog) -> AppResult<()>;
}

#[derive(Debug, Clone)]
pub struct MasterKeyActivationRecord {
    pub id: Uuid,
    pub caller_service: String,
    pub algorithm: String,
    pub operation_id: String,
    pub metadata: String,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait AuditCommandRepository: Send + Sync {
    async fn record_master_key_activation_once(
        &self,
        record: MasterKeyActivationRecord,
    ) -> AppResult<bool>;
}

#[derive(Debug, Clone)]
pub struct AuditReadRow {
    pub id: Uuid,
    pub caller_service: String,
    pub target_service: String,
    pub action: String,
    pub algorithm: String,
    pub status: String,
    pub reason: Option<String>,
    pub prev_hash: String,
    pub hash: String,
    pub signature: Option<Vec<u8>>,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub target_id: Option<String>,
    pub metadata: Option<String>,
    pub created_at: DateTime<Utc>,
    pub sequence: i64,
    pub hash_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub sequence: i64,
    pub hash: String,
}

#[async_trait]
pub trait AuditVerificationSnapshot: Send {
    async fn checkpoint(&mut self) -> AppResult<AuditCheckpoint>;
    async fn page_after(&mut self, sequence: i64, limit: usize) -> AppResult<Vec<AuditReadRow>>;
    async fn recent_rows(&mut self, limit: usize) -> AppResult<Vec<AuditReadRow>>;
    async fn finish(self: Box<Self>) -> AppResult<()>;
}

/// Read-side audit operations. The snapshot session lets application logic retain the existing
/// repeatable-read view while it verifies a large history page-by-page.
#[async_trait]
pub trait AuditQueryRepository: Send + Sync {
    async fn begin_verification_snapshot(&self) -> AppResult<Box<dyn AuditVerificationSnapshot>>;
    async fn list_before_sequence(
        &self,
        before_sequence: Option<i64>,
        limit: usize,
    ) -> AppResult<Vec<AuditReadRow>>;
}
