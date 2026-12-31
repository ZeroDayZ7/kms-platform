use chrono::Utc;
use kms_db::{
    PgPool,
    repositories::{AuditQueries, CredentialQueries, RootCaQueries},
};

use crate::{
    domain::{
        audit::models::AuditLog,
        keys::repository::{RootCaRecord, RootCaRegistration, RootCaRepository},
    },
    errors::{AppError, AppResult},
};

use super::audit::to_audit_event;

pub struct PgRootCaRepository {
    pool: PgPool,
}

impl PgRootCaRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RootCaRepository for PgRootCaRepository {
    async fn exists_by_tag(&self, ca_tag: &str) -> AppResult<bool> {
        RootCaQueries::exists_by_tag(&self.pool, ca_tag)
            .await
            .map_err(database_error)
    }

    async fn active_by_tag(&self, ca_tag: &str) -> AppResult<Option<RootCaRecord>> {
        RootCaQueries::fetch_active_by_tag(&self.pool, ca_tag)
            .await
            .map(|row| {
                row.map(|row| RootCaRecord {
                    id: row.id,
                    ca_tag: row.ca_tag,
                    algorithm: row.algorithm,
                    public_key: row.public_key,
                    encrypted_private_key: row.encrypted_private_key,
                    certificate_pem: row.certificate_pem,
                    serial_number: row.serial_number,
                    status: row.status,
                    expires_at: row.expires_at,
                })
            })
            .map_err(database_error)
    }

    async fn create_with_audit(
        &self,
        registration: RootCaRegistration,
        audit: AuditLog,
    ) -> AppResult<()> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        RootCaQueries::advisory_xact_lock_tx(&mut tx, &registration.ca_tag)
            .await
            .map_err(database_error)?;
        if RootCaQueries::exists_by_tag_tx(&mut tx, &registration.ca_tag)
            .await
            .map_err(database_error)?
        {
            return Err(AppError::Conflict(format!(
                "Root CA '{}' already exists",
                registration.ca_tag
            )));
        }

        let (kek_id, kek_version) =
            CredentialQueries::fetch_latest_kek_id(&self.pool, "kms-system")
                .await
                .map_err(database_error)?
                .ok_or_else(|| {
                    AppError::KeyNotFound("No active KEK found for kms-system".into())
                })?;
        let created_at = Utc::now();
        let inserted = RootCaQueries::insert_root_ca(
            &mut tx,
            registration.id,
            &registration.ca_tag,
            &registration.algorithm,
            &registration.public_key,
            &registration.encrypted_private_key,
            kek_id,
            kek_version,
            &registration.certificate_pem,
            &registration.serial_number,
            "ACTIVE",
            created_at,
            registration.expires_at,
        )
        .await
        .map_err(database_error)?;
        if !inserted {
            return Err(AppError::Conflict(format!(
                "Root CA '{}' already exists",
                registration.ca_tag
            )));
        }

        // Keep the established audit action and append it in the same transaction as the CA row.
        let mut event = to_audit_event(audit);
        event.action = "ca_init".into();
        AuditQueries::append_tx(&mut tx, event)
            .await
            .map_err(database_error)?;
        tx.commit().await.map_err(database_error)
    }
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::database_error_with_source("Root CA repository operation failed", error)
}
