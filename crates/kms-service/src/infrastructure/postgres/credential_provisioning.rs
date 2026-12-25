use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kms_db::repositories::{
    AuditEvent, AuditQueries, CredentialQueries, ProvisionedCredentialInsert,
};
use kms_db::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    domain::credentials::{
        ActiveCredentialRecord, CredentialProvisioningRecord, CredentialProvisioningRepository,
        ProvisioningAuditRecord, ProvisioningFinalizeError, StartProvisioningResult,
        TargetResourceRecord,
    },
    errors::{AppError, AppResult},
};

pub struct PgCredentialProvisioningRepository {
    pool: PgPool,
}

impl PgCredentialProvisioningRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn append_audit_tx(
        tx: &mut Transaction<'_, Postgres>,
        audit: ProvisioningAuditRecord,
    ) -> Result<(), sqlx::Error> {
        AuditQueries::append_tx(
            tx,
            AuditEvent {
                id: Uuid::now_v7(),
                caller_service: audit.caller_service,
                target_service: audit.target_service,
                action: audit.action,
                algorithm: audit.algorithm,
                status: audit.status,
                reason: audit.reason,
                signature: None,
                request_id: audit.request_id,
                operation_id: audit.operation_id,
                target_id: audit.target_id,
                metadata: audit.metadata,
                created_at: audit.created_at,
            },
        )
        .await?;
        Ok(())
    }

    async fn commit_or_rollback_error(
        tx: Transaction<'_, Postgres>,
        result: Result<(), sqlx::Error>,
    ) -> Result<(), AppError> {
        if let Err(error) = result {
            return Err(database_error(error));
        }
        tx.commit().await.map_err(database_error)
    }
}

#[async_trait]
impl CredentialProvisioningRepository for PgCredentialProvisioningRepository {
    async fn fetch_target_resource(
        &self,
        target_name: &str,
    ) -> AppResult<Option<TargetResourceRecord>> {
        CredentialQueries::fetch_target_resource(&self.pool, target_name)
            .await
            .map(|row| {
                row.map(|(id, encrypted_connection, default_role, target_type)| {
                    TargetResourceRecord {
                        id,
                        encrypted_connection,
                        default_role,
                        target_type,
                    }
                })
            })
            .map_err(database_error)
    }

    async fn fetch_latest_kek(&self, target_service_id: &str) -> AppResult<Option<(Uuid, i32)>> {
        CredentialQueries::fetch_latest_kek_id(&self.pool, target_service_id)
            .await
            .map_err(database_error)
    }

    async fn find_latest_active(
        &self,
        service_id: &str,
        target_id: Uuid,
    ) -> AppResult<Option<ActiveCredentialRecord>> {
        CredentialQueries::fetch_latest_active_provisioned_credential_for_service_target(
            &self.pool, service_id, target_id,
        )
        .await
        .map(|row| {
            row.map(
                |(id, encrypted_credentials, expires_at)| ActiveCredentialRecord {
                    id,
                    encrypted_credentials,
                    expires_at,
                },
            )
        })
        .map_err(database_error)
    }

    async fn start_provisioning(
        &self,
        record: CredentialProvisioningRecord,
        audit: ProvisioningAuditRecord,
    ) -> AppResult<StartProvisioningResult> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        let lock_key = format!(
            "credential-provision:{}:{}",
            record.service_id, record.target_id
        );
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;

        let active = sqlx::query_as::<_, (Uuid, Vec<u8>, DateTime<Utc>)>(
            r#"SELECT id, encrypted_credentials, expires_at
               FROM provisioned_credentials
               WHERE service_id = $1 AND target_id = $2 AND revoked = false
                 AND status = 'ACTIVE' AND expires_at > NOW()
               ORDER BY created_at DESC, id DESC LIMIT 1"#,
        )
        .bind(&record.service_id)
        .bind(record.target_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?;
        if let Some((id, encrypted_credentials, expires_at)) = active {
            tx.commit().await.map_err(database_error)?;
            return Ok(StartProvisioningResult::ExistingActive(
                ActiveCredentialRecord {
                    id,
                    encrypted_credentials,
                    expires_at,
                },
            ));
        }

        let in_progress: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                   SELECT 1 FROM provisioned_credentials
                   WHERE service_id = $1 AND target_id = $2 AND revoked = false
                     AND status IN ('PROVISIONING', 'REVOKING')
               )"#,
        )
        .bind(&record.service_id)
        .bind(record.target_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_error)?;
        if in_progress {
            tx.commit().await.map_err(database_error)?;
            return Ok(StartProvisioningResult::InProgress);
        }

        CredentialQueries::insert_provisioned_credential(
            &mut tx,
            ProvisionedCredentialInsert {
                id: record.id,
                service_id: record.service_id,
                target_id: record.target_id,
                encrypted_credentials: record.encrypted_credentials,
                granted_role: record.granted_role,
                kek_id: record.kek_id,
                kek_version: record.kek_version,
                expires_at: record.expires_at,
                status: "PROVISIONING".to_string(),
            },
        )
        .await
        .map_err(database_error)?;
        Self::append_audit_tx(&mut tx, audit)
            .await
            .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        Ok(StartProvisioningResult::Started)
    }

    async fn finalize_provisioning(
        &self,
        id: Uuid,
        service_id: &str,
        target_id: Uuid,
        audit: ProvisioningAuditRecord,
    ) -> Result<(), ProvisioningFinalizeError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| ProvisioningFinalizeError::RolledBack(database_error(error)))?;
        let result = async {
            sqlx::query(
                r#"UPDATE provisioned_credentials SET revoked = true
                   WHERE service_id = $1 AND target_id = $2 AND id <> $3
                     AND revoked = false AND status = 'ACTIVE'"#,
            )
            .bind(service_id)
            .bind(target_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            let update = sqlx::query(
                "UPDATE provisioned_credentials SET status = 'ACTIVE', revoked = false WHERE id = $1 AND status = 'PROVISIONING' AND revoked = false",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            if update.rows_affected() != 1 {
                return Err(sqlx::Error::Protocol(
                    "Provisioning intent is no longer in PROVISIONING state".into(),
                ));
            }
            Self::append_audit_tx(&mut tx, audit).await?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            return Err(ProvisioningFinalizeError::RolledBack(database_error(error)));
        }
        tx.commit()
            .await
            .map_err(|error| ProvisioningFinalizeError::OutcomeUnknown(database_error(error)))
    }

    async fn mark_failed(&self, id: Uuid, audit: ProvisioningAuditRecord) -> AppResult<()> {
        self.update_status_with_audit(id, "FAILED", true, audit)
            .await
    }

    async fn mark_revoking(&self, id: Uuid, audit: ProvisioningAuditRecord) -> AppResult<()> {
        self.update_status_with_audit(id, "REVOKING", false, audit)
            .await
    }
}

impl PgCredentialProvisioningRepository {
    async fn update_status_with_audit(
        &self,
        id: Uuid,
        status: &str,
        revoked: bool,
        audit: ProvisioningAuditRecord,
    ) -> AppResult<()> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        let result = sqlx::query(
            "UPDATE provisioned_credentials SET status = $1, revoked = $2 WHERE id = $3 AND status IN ('PROVISIONING', 'REVOKING')",
        )
        .bind(status)
        .bind(revoked)
        .bind(id)
        .execute(&mut *tx)
        .await
        .and_then(|result| {
            if result.rows_affected() == 1 {
                Ok(())
            } else {
                Err(sqlx::Error::Protocol(
                    "Provisioning record is not in a recoverable state".into(),
                ))
            }
        });
        Self::append_audit_tx(&mut tx, audit)
            .await
            .map_err(database_error)?;
        Self::commit_or_rollback_error(tx, result).await
    }
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::database_error_with_source(
        "Credential provisioning repository operation failed",
        error,
    )
}
