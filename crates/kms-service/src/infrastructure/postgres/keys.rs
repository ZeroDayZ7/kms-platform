use chrono::{DateTime, Utc};
use kms_db::{
    PgPool,
    repositories::{
        KeyDbRow, KeyQueries, RewrapJobClaim as DbRewrapJobClaim,
        RewrapKeyUpdate as DbRewrapKeyUpdate, RewrapQueries,
    },
};
use uuid::Uuid;

use crate::infrastructure::redis::client::RedisManager;
use crate::{
    domain::{
        crypto::{EncryptedPrivateKey, KeyAlgorithm},
        keys::{
            models::{KeyPairEntity, KeyPurpose, KeyStatus, ServiceId},
            repository::KeyRepository,
        },
    },
    errors::{AppError, AppResult},
};
use std::sync::Arc;

pub struct PgKeyRepository {
    pool: PgPool,
    redis: Option<Arc<RedisManager>>,
}

impl PgKeyRepository {
    //#region new
    pub fn new(pool: PgPool) -> Self {
        Self { pool, redis: None }
    }

    pub fn with_redis(pool: PgPool, redis: Option<Arc<RedisManager>>) -> Self {
        Self { pool, redis }
    }

    async fn publish_key_cache_invalidation(&self) {
        if let Some(redis) = &self.redis
            && let Err(error) = redis.publish_key_cache_invalidation("all").await
        {
            // Redis Pub/Sub is only a latency optimization. Consumers validate every
            // cached version against PostgreSQL and periodically reconcile after reconnect.
            tracing::warn!(
                ?error,
                "Key-cache invalidation publish failed; DB freshness checks remain authoritative"
            );
        }
    }
}

fn parse_authoritative_master_key_version(metadata: &str) -> AppResult<i32> {
    let value: serde_json::Value = serde_json::from_str(metadata)
        .map_err(|_| AppError::Conflict("Authoritative Master Key state is invalid".into()))?;
    value
        .get("key_version")
        .or_else(|| {
            value
                .get("metadata")
                .and_then(|nested| nested.get("key_version"))
        })
        .and_then(serde_json::Value::as_i64)
        .and_then(|version| i32::try_from(version).ok())
        .filter(|version| *version > 0)
        .ok_or_else(|| AppError::Conflict("Authoritative Master Key state is invalid".into()))
}

impl KeyRepository for PgKeyRepository {
    async fn get_authoritative_master_key_version(&self) -> AppResult<i32> {
        let metadata: Option<String> = sqlx::query_scalar::<_, String>(
            "SELECT metadata FROM audit_logs WHERE action = 'MasterKeyActivated' AND status = 'SUCCESS' ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            AppError::database_error_with_source(
                "Could not verify authoritative Master Key version",
                error,
            )
        })?;
        let metadata = metadata.ok_or_else(|| {
            AppError::Conflict("Authoritative Master Key state is unavailable".into())
        })?;
        parse_authoritative_master_key_version(&metadata)
    }

    async fn save_key(&self, key_pair: &KeyPairEntity) -> AppResult<()> {
        let status = format!("{:?}", key_pair.status)
            .replace("Deprecated { valid_until: ... }", "Deprecated");
        let is_active = matches!(key_pair.status, KeyStatus::Active);

        KeyQueries::save_key(
            &self.pool,
            key_pair.id,
            &key_pair.service_id.0,
            &format!("{:?}", key_pair.algorithm),
            key_pair.version,
            &key_pair.encrypted_private_key.ciphertext,
            key_pair.encrypted_private_key.master_key_version,
            &key_pair.public_key_pem,
            &format!("{:?}", key_pair.purpose),
            &status,
            is_active,
        )
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;

        self.publish_key_cache_invalidation().await;

        Ok(())
    }

    async fn get_active_key(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
    ) -> AppResult<Option<KeyPairEntity>> {
        let row = KeyQueries::get_active_key(&self.pool, &service_id.0, &format!("{:?}", algo))
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        match row {
            Some(r) => Ok(Some(map_key_row(r)?)),
            None => Ok(None),
        }
    }

    async fn get_key_by_version(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
        version: u32,
    ) -> AppResult<Option<KeyPairEntity>> {
        let row = KeyQueries::get_key_by_version(
            &self.pool,
            &service_id.0,
            &format!("{:?}", algo),
            version,
        )
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;

        match row {
            Some(r) => Ok(Some(map_key_row(r)?)),
            None => Ok(None),
        }
    }

    async fn get_all_active_public_keys(&self) -> AppResult<Vec<KeyPairEntity>> {
        let rows = KeyQueries::get_all_active_public_keys(&self.pool)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        rows.into_iter().map(map_key_row).collect()
    }

    async fn get_all_active_keys(&self) -> AppResult<Vec<KeyPairEntity>> {
        let rows = KeyQueries::get_all_active_keys(&self.pool)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        rows.into_iter().map(map_key_row).collect()
    }

    async fn deactivate_keys_for_service(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
    ) -> AppResult<()> {
        KeyQueries::deactivate_keys_for_service(&self.pool, &service_id.0, &format!("{:?}", algo))
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;
        self.publish_key_cache_invalidation().await;
        Ok(())
    }

    async fn update_key_status(
        &self,
        key_id: &Uuid,
        status: KeyStatus,
        deprecated_until: Option<DateTime<Utc>>,
    ) -> AppResult<()> {
        let status_str = match status {
            KeyStatus::Active => "Active",
            KeyStatus::Deprecated { .. } => "Deprecated",
            KeyStatus::Revoked => "Revoked",
            KeyStatus::Expired => "Expired",
            KeyStatus::Compromised => "Compromised",
        };
        let is_active = matches!(status, KeyStatus::Active);
        let _ = deprecated_until;

        KeyQueries::update_key_status(&self.pool, *key_id, status_str, is_active)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        self.publish_key_cache_invalidation().await;

        Ok(())
    }

    async fn compare_and_set_active_to_deprecated(
        &self,
        key_id: &Uuid,
        deprecated_until: DateTime<Utc>,
    ) -> AppResult<bool> {
        let _ = deprecated_until;
        let updated = KeyQueries::compare_and_set_active_to_deprecated(&self.pool, *key_id)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;
        if updated {
            self.publish_key_cache_invalidation().await;
        }
        Ok(updated)
    }

    async fn rotate_active_key(
        &self,
        service_id: &ServiceId,
        algorithm: KeyAlgorithm,
        new_key: &crate::domain::keys::models::KeyPairEntity,
        deprecated_until: Option<DateTime<Utc>>,
    ) -> AppResult<bool> {
        let old_status = if deprecated_until.is_some() {
            "Deprecated"
        } else {
            "Compromised"
        };

        let rotated = KeyQueries::rotate_active_key(
            &self.pool,
            &service_id.0,
            &format!("{:?}", algorithm),
            old_status,
            new_key.id,
            new_key.version,
            &new_key.encrypted_private_key.ciphertext,
            &new_key.public_key_pem,
            &format!("{:?}", new_key.purpose),
            new_key.encrypted_private_key.master_key_version,
        )
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;
        if rotated {
            self.publish_key_cache_invalidation().await;
        }
        Ok(rotated)
    }

    async fn get_deprecated_keys_expired(
        &self,
        now: DateTime<Utc>,
    ) -> AppResult<Vec<KeyPairEntity>> {
        let rows = KeyQueries::get_deprecated_keys_expired(&self.pool)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        let mut out = Vec::new();
        for row in rows {
            let entity = map_key_row(row)?;
            if matches!(entity.status, KeyStatus::Deprecated { valid_until } if valid_until <= now)
            {
                out.push(entity);
            }
        }
        Ok(out)
    }

    async fn get_active_or_valid_deprecated_key(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
        now: DateTime<Utc>,
    ) -> AppResult<Option<KeyPairEntity>> {
        let rows = KeyQueries::get_active_or_valid_deprecated_key(&self.pool)
            .await
            .map_err(|err| {
                AppError::database_error_with_source(
                    format!("Database operation failed: {err}"),
                    err,
                )
            })?;

        for row in rows {
            let entity = map_key_row(row)?;
            if entity.service_id == *service_id
                && entity.algorithm == algo
                && (matches!(entity.status, KeyStatus::Active)
                    || matches!(entity.status, KeyStatus::Deprecated { valid_until } if valid_until > now))
            {
                return Ok(Some(entity));
            }
        }

        Ok(None)
    }

    async fn get_all_keys(&self) -> AppResult<Vec<KeyPairEntity>> {
        let rows = KeyQueries::get_all_keys(&self.pool).await.map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;

        rows.into_iter().map(map_key_row).collect()
    }
}

impl crate::domain::keys::repository::RewrapRepository for PgKeyRepository {
    async fn claim_rewrap_job(
        &self,
        target_master_version: i32,
        owner: Uuid,
        caller_service: &ServiceId,
        operation_id: Uuid,
    ) -> AppResult<crate::domain::keys::repository::RewrapJobClaim> {
        match RewrapQueries::claim_job(
            &self.pool,
            target_master_version,
            owner,
            &caller_service.0,
            operation_id,
            60,
        )
        .await
        .map_err(database_error)?
        {
            DbRewrapJobClaim::Acquired {
                last_key_id,
                processed_count,
            } => Ok(crate::domain::keys::repository::RewrapJobClaim::Acquired {
                last_key_id,
                processed_count,
            }),
            DbRewrapJobClaim::Completed { processed_count } => {
                Ok(crate::domain::keys::repository::RewrapJobClaim::Completed { processed_count })
            }
            DbRewrapJobClaim::Busy => Err(AppError::Conflict(
                "A rewrap worker already owns this target version".into(),
            )),
        }
    }

    async fn renew_rewrap_lease(&self, target_master_version: i32, owner: Uuid) -> AppResult<bool> {
        RewrapQueries::renew_lease(&self.pool, target_master_version, owner, 60)
            .await
            .map_err(database_error)
    }

    async fn get_rewrap_batch(
        &self,
        target_master_version: i32,
        after_id: Option<Uuid>,
        limit: usize,
    ) -> AppResult<Vec<KeyPairEntity>> {
        let limit = i64::try_from(limit)
            .map_err(|_| AppError::ValidationError("Rewrap batch size is too large".into()))?;
        let rows = RewrapQueries::get_batch(&self.pool, target_master_version, after_id, limit)
            .await
            .map_err(database_error)?;
        rows.into_iter().map(map_key_row).collect()
    }

    async fn commit_rewrap_batch(
        &self,
        target_master_version: i32,
        owner: Uuid,
        last_key_id: Uuid,
        updates: Vec<crate::domain::keys::repository::RewrapKeyUpdate>,
    ) -> AppResult<usize> {
        let mut db_updates = Vec::with_capacity(updates.len());
        for update in updates {
            if update.encrypted.master_key_version != target_master_version {
                return Err(AppError::ValidationError(
                    "Rewrap ciphertext was not encrypted by the target master key version".into(),
                ));
            }
            db_updates.push(DbRewrapKeyUpdate {
                id: update.id,
                expected_master_key_version: update.expected_master_key_version,
                expected_ciphertext: update.expected_ciphertext,
                ciphertext: update.encrypted.ciphertext,
                master_key_version: update.encrypted.master_key_version,
            });
        }
        let updated = RewrapQueries::commit_batch(
            &self.pool,
            target_master_version,
            owner,
            60,
            last_key_id,
            db_updates,
        )
        .await
        .map_err(database_error)?;
        if updated > 0 {
            self.publish_key_cache_invalidation().await;
        }
        Ok(updated)
    }

    async fn finish_or_restart_rewrap(
        &self,
        target_master_version: i32,
        owner: Uuid,
    ) -> AppResult<bool> {
        RewrapQueries::finish_or_restart(&self.pool, target_master_version, owner, 60)
            .await
            .map_err(database_error)
    }

    async fn release_rewrap_lease(&self, target_master_version: i32, owner: Uuid) -> AppResult<()> {
        RewrapQueries::release_lease(&self.pool, target_master_version, owner)
            .await
            .map_err(database_error)
    }
}

fn database_error(err: sqlx::Error) -> AppError {
    AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
}

fn map_key_row(row: KeyDbRow) -> AppResult<KeyPairEntity> {
    let algorithm = match row.algorithm.as_str() {
        "Ed25519" => KeyAlgorithm::Ed25519,
        "X25519" => KeyAlgorithm::X25519,
        "AES256GCM" => KeyAlgorithm::AES256GCM,
        "HmacSha256" => KeyAlgorithm::HmacSha256,
        _ => {
            return Err(AppError::Internal(format!(
                "Unknown algorithm in database: {}",
                row.algorithm
            )));
        }
    };

    let purpose = match row.purpose.as_str() {
        "Signing" => KeyPurpose::Signing,
        "Encryption" => KeyPurpose::Encryption,
        "Authentication" => KeyPurpose::Authentication,
        _ => {
            return Err(AppError::Internal(format!(
                "Unknown purpose in database: {}",
                row.purpose
            )));
        }
    };

    let status = match row.status.as_str() {
        "Active" => KeyStatus::Active,
        "Revoked" => KeyStatus::Revoked,
        "Compromised" => KeyStatus::Compromised,
        "Deprecated" => KeyStatus::Deprecated {
            valid_until: row.created_at + chrono::Duration::minutes(30),
        },
        "Expired" => KeyStatus::Expired,
        _ => {
            return Err(AppError::Internal(format!(
                "Unknown key status in database: {}",
                row.status
            )));
        }
    };

    Ok(KeyPairEntity {
        id: row.id,
        service_id: ServiceId(row.service_id),
        algorithm,
        purpose,
        public_key_pem: row.public_key_pem,
        encrypted_private_key: EncryptedPrivateKey {
            ciphertext: row.encrypted_key_data,
            master_key_version: row.master_key_version,
        },
        version: row.version as u32,
        status,
        created_at: row.created_at,
        expires_at: None,
    })
}

#[cfg(test)]
mod master_key_audit_tests {
    use super::*;

    #[test]
    fn parses_legacy_and_ceremony_activation_metadata_shapes() {
        assert_eq!(
            parse_authoritative_master_key_version(r#"{"key_version":4}"#).unwrap(),
            4
        );
        assert_eq!(
            parse_authoritative_master_key_version(r#"{"metadata":{"key_version":5}}"#).unwrap(),
            5
        );
    }

    #[test]
    fn rejects_missing_or_invalid_master_key_version() {
        assert!(
            parse_authoritative_master_key_version(r#"{"operation":"MasterKeyActivated"}"#)
                .is_err()
        );
        assert!(parse_authoritative_master_key_version(r#"{"key_version":-1}"#).is_err());
        assert!(parse_authoritative_master_key_version("not-json").is_err());
    }
}
