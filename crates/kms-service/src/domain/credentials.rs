use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::errors::{AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProvisioningStatus {
    Pending,
    Provisioning,
    Active,
    Failed,
    Revoking,
}

impl ProvisioningStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Provisioning => "PROVISIONING",
            Self::Active => "ACTIVE",
            Self::Failed => "FAILED",
            Self::Revoking => "REVOKING",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Provisioning)
                | (Self::Provisioning, Self::Active)
                | (Self::Provisioning, Self::Failed)
                | (Self::Provisioning, Self::Revoking)
                | (Self::Active, Self::Revoking)
                | (Self::Failed, Self::Revoking)
                | (Self::Revoking, Self::Failed)
        )
    }
}

#[derive(Debug, Clone)]
pub struct TargetResourceRecord {
    pub id: Uuid,
    pub encrypted_connection: Vec<u8>,
    pub default_role: Option<String>,
    pub target_type: String,
}

#[derive(Debug, Clone)]
pub struct ActiveCredentialRecord {
    pub id: Uuid,
    pub encrypted_credentials: Vec<u8>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CredentialProvisioningRecord {
    pub id: Uuid,
    pub service_id: String,
    pub target_id: Uuid,
    pub encrypted_credentials: Vec<u8>,
    pub granted_role: String,
    pub kek_id: Uuid,
    pub kek_version: i32,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ProvisioningAuditRecord {
    pub caller_service: String,
    pub target_service: String,
    pub action: String,
    pub algorithm: String,
    pub status: String,
    pub reason: Option<String>,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub target_id: Option<String>,
    pub metadata: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum StartProvisioningResult {
    Started,
    ExistingActive(ActiveCredentialRecord),
    InProgress,
}

#[derive(Debug)]
pub enum ProvisioningFinalizeError {
    RolledBack(AppError),
    OutcomeUnknown(AppError),
}

#[async_trait]
pub trait CredentialProvisioningRepository: Send + Sync {
    async fn fetch_target_resource(
        &self,
        target_name: &str,
    ) -> AppResult<Option<TargetResourceRecord>>;

    async fn fetch_latest_kek(&self, target_service_id: &str) -> AppResult<Option<(Uuid, i32)>>;

    async fn find_latest_active(
        &self,
        service_id: &str,
        target_id: Uuid,
    ) -> AppResult<Option<ActiveCredentialRecord>>;

    /// Uses a short transaction and a per-(service,target) advisory lock to make the active and
    /// in-progress checks plus the durable intent/start-audit append atomic.
    async fn start_provisioning(
        &self,
        record: CredentialProvisioningRecord,
        audit: ProvisioningAuditRecord,
    ) -> AppResult<StartProvisioningResult>;

    /// Activates the row, revokes prior KMS records, and appends the success audit atomically.
    /// `OutcomeUnknown` means PostgreSQL rejected/failed COMMIT and the caller must not
    /// automatically compensate a possibly committed external credential.
    async fn finalize_provisioning(
        &self,
        id: Uuid,
        service_id: &str,
        target_id: Uuid,
        audit: ProvisioningAuditRecord,
    ) -> Result<(), ProvisioningFinalizeError>;

    async fn mark_failed(&self, id: Uuid, audit: ProvisioningAuditRecord) -> AppResult<()>;

    async fn mark_revoking(&self, id: Uuid, audit: ProvisioningAuditRecord) -> AppResult<()>;
}
