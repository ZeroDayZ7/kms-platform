use chrono::{DateTime, Utc};
use kms_core::audit::{AuditHashInput, AuditHashVersion, compute_audit_hash};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct AuditRow {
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

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub id: Uuid,
    pub caller_service: String,
    pub target_service: String,
    pub action: String,
    pub algorithm: String,
    pub status: String,
    pub reason: Option<String>,
    pub signature: Option<Vec<u8>>,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub target_id: Option<String>,
    pub metadata: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendedAuditEvent {
    pub sequence: i64,
    pub previous_hash: String,
    pub hash: String,
    pub hash_version: AuditHashVersion,
}

pub const AUDIT_CHAIN_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const AUDIT_CHAIN_LOCK_KEY: i64 = 0x4B4D535F41554449_i64;

pub struct AuditQueries;

#[derive(Debug, Clone)]
pub struct ProvisionedCredentialInsert {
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

impl AuditQueries {
    pub async fn checkpoint(pool: &PgPool) -> Result<(i64, String), sqlx::Error> {
        sqlx::query_as(
            "SELECT last_sequence, last_hash FROM audit_chain_state WHERE singleton = TRUE",
        )
        .fetch_one(pool)
        .await
    }

    pub async fn checkpoint_tx(
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(i64, String), sqlx::Error> {
        sqlx::query_as(
            "SELECT last_sequence, last_hash FROM audit_chain_state WHERE singleton = TRUE",
        )
        .fetch_one(&mut **tx)
        .await
    }

    pub async fn list_recent_tx(
        tx: &mut Transaction<'_, Postgres>,
        limit: Option<usize>,
        full: bool,
    ) -> Result<Vec<AuditRow>, sqlx::Error> {
        if full {
            sqlx::query_as::<_, AuditRow>(
                r#"SELECT id, caller_service, target_service, action, algorithm, status, reason,
                          prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                          created_at, sequence, hash_version
                   FROM audit_logs ORDER BY sequence ASC"#,
            )
            .fetch_all(&mut **tx)
            .await
        } else {
            let mut rows = sqlx::query_as::<_, AuditRow>(
                r#"SELECT id, caller_service, target_service, action, algorithm, status, reason,
                          prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                          created_at, sequence, hash_version
                   FROM audit_logs ORDER BY sequence DESC LIMIT $1"#,
            )
            .bind(i64::try_from(limit.unwrap_or(1000).saturating_add(1)).unwrap_or(i64::MAX))
            .fetch_all(&mut **tx)
            .await?;
            rows.reverse();
            Ok(rows)
        }
    }

    pub async fn verification_page_tx(
        tx: &mut Transaction<'_, Postgres>,
        after_sequence: i64,
        limit: usize,
    ) -> Result<Vec<AuditRow>, sqlx::Error> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        sqlx::query_as::<_, AuditRow>(
            r#"SELECT id, caller_service, target_service, action, algorithm, status, reason,
                      prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                      created_at, sequence, hash_version
               FROM audit_logs WHERE sequence > $1 ORDER BY sequence ASC LIMIT $2"#,
        )
        .bind(after_sequence)
        .bind(limit)
        .fetch_all(&mut **tx)
        .await
    }

    pub async fn verification_snapshot(
        pool: &PgPool,
        limit: usize,
        full: bool,
    ) -> Result<(Vec<AuditRow>, (i64, String)), sqlx::Error> {
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let rows = Self::list_recent_tx(&mut tx, Some(limit), full).await?;
        let checkpoint = Self::checkpoint_tx(&mut tx).await?;
        tx.commit().await?;
        Ok((rows, checkpoint))
    }

    pub async fn lock_audit_chain_tx(
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_CHAIN_LOCK_KEY)
            .execute(&mut **tx)
            .await
            .map(|_| ())
    }

    pub async fn append(
        pool: &PgPool,
        event: AuditEvent,
    ) -> Result<AppendedAuditEvent, sqlx::Error> {
        let mut tx = pool.begin().await?;
        let appended = Self::append_tx(&mut tx, event).await?;
        tx.commit().await?;
        Ok(appended)
    }

    pub async fn append_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: AuditEvent,
    ) -> Result<AppendedAuditEvent, sqlx::Error> {
        Self::lock_audit_chain_tx(tx).await?;
        let (head_sequence, previous_hash): (i64, String) = sqlx::query_as(
            "SELECT last_sequence, last_hash FROM audit_chain_state WHERE singleton = TRUE FOR UPDATE",
        )
        .fetch_one(&mut **tx)
        .await?;

        let tail = sqlx::query_as::<_, AuditRow>(
            r#"SELECT id, caller_service, target_service, action, algorithm, status, reason,
                      prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                      created_at, sequence, hash_version
               FROM audit_logs ORDER BY sequence DESC LIMIT 1"#,
        )
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(tail) = tail.as_ref() {
            let version = tail
                .hash_version
                .parse::<AuditHashVersion>()
                .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
            let expected_hash = compute_audit_hash(&AuditHashInput {
                id: &tail.id.to_string(),
                caller_service: &tail.caller_service,
                target_service: &tail.target_service,
                action: &tail.action,
                algorithm: &tail.algorithm,
                status: &tail.status,
                reason: tail.reason.as_deref(),
                prev_hash: &tail.prev_hash,
                timestamp: &tail.created_at,
                request_id: tail.request_id.as_deref(),
                operation_id: tail.operation_id.as_deref(),
                target_id: tail.target_id.as_deref(),
                metadata: tail.metadata.as_deref(),
                hash_version: version,
                sequence: Some(tail.sequence),
            });
            if expected_hash != tail.hash {
                return Err(sqlx::Error::Protocol(
                    "Audit chain tail hash is invalid; refusing append".into(),
                ));
            }
        }
        let stored_sequence = tail.as_ref().map_or(0, |row| row.sequence);
        let stored_hash = tail
            .as_ref()
            .map_or(AUDIT_CHAIN_GENESIS_HASH, |row| row.hash.as_str());
        if stored_sequence != head_sequence || stored_hash != previous_hash {
            return Err(sqlx::Error::Protocol(
                "Audit checkpoint does not match the stored chain tail".into(),
            ));
        }
        let sequence = head_sequence
            .checked_add(1)
            .ok_or_else(|| sqlx::Error::Protocol("Audit sequence overflow".into()))?;
        let created_at =
            DateTime::<Utc>::from_timestamp_micros(event.created_at.timestamp_micros())
                .ok_or_else(|| sqlx::Error::Protocol("Audit timestamp is out of range".into()))?;
        let hash_version = AuditHashVersion::CURRENT;
        let hash = compute_audit_hash(&AuditHashInput {
            id: &event.id.to_string(),
            caller_service: &event.caller_service,
            target_service: &event.target_service,
            action: &event.action,
            algorithm: &event.algorithm,
            status: &event.status,
            reason: event.reason.as_deref(),
            prev_hash: &previous_hash,
            timestamp: &created_at,
            request_id: event.request_id.as_deref(),
            operation_id: event.operation_id.as_deref(),
            target_id: event.target_id.as_deref(),
            metadata: event.metadata.as_deref(),
            hash_version,
            sequence: Some(sequence),
        });
        sqlx::query(
            r#"INSERT INTO audit_logs (
                id, caller_service, target_service, action, algorithm, status, reason,
                prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                created_at, sequence, hash_version
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17
            )"#,
        )
        .bind(event.id)
        .bind(event.caller_service)
        .bind(event.target_service)
        .bind(event.action)
        .bind(event.algorithm)
        .bind(event.status)
        .bind(event.reason)
        .bind(&previous_hash)
        .bind(&hash)
        .bind(event.signature)
        .bind(event.request_id)
        .bind(event.operation_id)
        .bind(event.target_id)
        .bind(event.metadata)
        .bind(created_at)
        .bind(sequence)
        .bind(hash_version.as_str())
        .execute(&mut **tx)
        .await?;

        Ok(AppendedAuditEvent {
            sequence,
            previous_hash,
            hash,
            hash_version,
        })
    }

    pub async fn append_once_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: AuditEvent,
        operation_id: &str,
        action: &str,
    ) -> Result<bool, sqlx::Error> {
        Self::lock_audit_chain_tx(tx).await?;
        let already_recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE operation_id = $1 AND action = $2)",
        )
        .bind(operation_id)
        .bind(action)
        .fetch_one(&mut **tx)
        .await?;
        if already_recorded {
            return Ok(false);
        }
        Self::append_tx(tx, event).await?;
        Ok(true)
    }

    pub async fn list_recent(
        pool: &PgPool,
        limit: Option<usize>,
        full: bool,
    ) -> Result<Vec<AuditRow>, sqlx::Error> {
        if full {
            sqlx::query_as::<_, AuditRow>(
                r#"
                SELECT id, caller_service, target_service, action, algorithm, status, reason,
                      prev_hash, hash, signature, request_id, operation_id, target_id, metadata, created_at,
                      sequence, hash_version
                FROM audit_logs
                  ORDER BY sequence ASC
                "#,
            )
            .fetch_all(pool)
            .await
        } else {
            let mut rows = sqlx::query_as::<_, AuditRow>(
                r#"
                SELECT id, caller_service, target_service, action, algorithm, status, reason,
                      prev_hash, hash, signature, request_id, operation_id, target_id, metadata, created_at,
                      sequence, hash_version
                FROM audit_logs
                  ORDER BY sequence DESC
                LIMIT $1
                "#,
            )
            .bind(i64::try_from(limit.unwrap_or(1000).saturating_add(1)).unwrap_or(i64::MAX))
            .fetch_all(pool)
            .await?;
            rows.reverse();
            Ok(rows)
        }
    }

    pub async fn list_before_sequence(
        pool: &PgPool,
        before_sequence: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AuditRow>, sqlx::Error> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut rows = sqlx::query_as::<_, AuditRow>(
            r#"
            SELECT id, caller_service, target_service, action, algorithm, status, reason,
                   prev_hash, hash, signature, request_id, operation_id, target_id, metadata,
                   created_at, sequence, hash_version
            FROM audit_logs
            WHERE ($1::BIGINT IS NULL OR sequence < $1)
            ORDER BY sequence DESC
            LIMIT $2
            "#,
        )
        .bind(before_sequence)
        .bind(limit)
        .fetch_all(pool)
        .await?;
        rows.reverse();
        Ok(rows)
    }
}

pub struct CredentialQueries;

impl CredentialQueries {
    pub async fn fetch_target_resource(
        pool: &PgPool,
        target_name: &str,
    ) -> Result<Option<(Uuid, Vec<u8>, Option<String>, String)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, Vec<u8>, Option<String>, String)>(
            "SELECT id, connection_url_encrypted, default_role, target_type FROM target_resources WHERE target_name = $1 AND active = true LIMIT 1",
        )
        .bind(target_name)
        .fetch_optional(pool)
        .await
    }

    pub async fn revoke_active_credentials_for_target(
        tx: &mut Transaction<'_, Postgres>,
        service_id: &str,
        target_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE provisioned_credentials
            SET revoked = true
            WHERE service_id = $1
              AND target_id = $2
              AND revoked = false
            "#,
        )
        .bind(service_id)
        .bind(target_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
    }

    pub async fn fetch_latest_kek_id(
        pool: &PgPool,
        target_service_id: &str,
    ) -> Result<Option<(Uuid, i32)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, i32)>(
            r#"
            SELECT id, version FROM keys
            WHERE service_id = $1
              AND is_active = true
              AND algorithm = 'AES256GCM'
            ORDER BY version DESC
            LIMIT 1
            "#,
        )
        .bind(target_service_id)
        .fetch_optional(pool)
        .await
    }

    pub async fn insert_provisioned_credential(
        tx: &mut Transaction<'_, Postgres>,
        record: ProvisionedCredentialInsert,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO provisioned_credentials
                (id, service_id, target_id, encrypted_credentials, granted_role, kek_id, kek_version, expires_at, revoked, status, created_at)
            VALUES
                ($1, $2, $3, $4, $5, $6, $7, $8, false, $9, $10)
            "#,
        )
        .bind(record.id)
        .bind(record.service_id)
        .bind(record.target_id)
        .bind(record.encrypted_credentials)
        .bind(record.granted_role)
        .bind(record.kek_id)
        .bind(record.kek_version)
        .bind(record.expires_at)
        .bind(record.status)
        .bind(Utc::now())
        .execute(&mut **tx)
        .await
        .map(|_| ())
    }

    pub async fn fetch_active_provisioned_credential(
        pool: &PgPool,
        service_id: &str,
        target_id: Uuid,
    ) -> Result<Option<(Uuid, Vec<u8>, DateTime<Utc>)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, Vec<u8>, DateTime<Utc>)>(
            r#"
            SELECT id, encrypted_credentials, expires_at
            FROM provisioned_credentials
            WHERE service_id = $1
              AND target_id = $2
              AND revoked = false
              AND status = 'ACTIVE'
              AND expires_at > NOW()
            LIMIT 1
            "#,
        )
        .bind(service_id)
        .bind(target_id)
        .fetch_optional(pool)
        .await
    }

    pub async fn fetch_latest_active_provisioned_credential_for_service_target(
        pool: &PgPool,
        service_id: &str,
        target_id: Uuid,
    ) -> Result<Option<(Uuid, Vec<u8>, DateTime<Utc>)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, Vec<u8>, DateTime<Utc>)>(
            r#"
            SELECT id, encrypted_credentials, expires_at
            FROM provisioned_credentials
            WHERE service_id = $1
              AND target_id = $2
              AND revoked = false
              AND status = 'ACTIVE'
              AND expires_at > NOW()
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .bind(service_id)
        .bind(target_id)
        .fetch_optional(pool)
        .await
    }

    pub async fn update_provisioned_credential_status(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        status: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE provisioned_credentials
            SET status = $1
            WHERE id = $2
            "#,
        )
        .bind(status)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
    }
}

pub struct BootstrapQueries;

impl BootstrapQueries {
    pub async fn target_resource_exists_by_id(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM target_resources WHERE id = $1)")
            .bind(id)
            .fetch_one(&mut **tx)
            .await
    }

    pub async fn credential_exists_by_id(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM provisioned_credentials WHERE id = $1)",
        )
        .bind(id)
        .fetch_one(&mut **tx)
        .await
    }

    pub async fn insert_target_resource(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        target_name: &str,
        target_type: &str,
        connection_url_encrypted: &[u8],
        default_role: Option<&str>,
        created_at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            r#"
            INSERT INTO target_resources (id, target_name, target_type, connection_url_encrypted, default_role, active, created_at)
            VALUES ($1, $2, $3, $4, $5, true, $6)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(id)
        .bind(target_name)
        .bind(target_type)
        .bind(connection_url_encrypted)
        .bind(default_role)
        .bind(created_at)
        .execute(&mut **tx)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    pub async fn active_credential_exists(
        tx: &mut Transaction<'_, Postgres>,
        service_id: &str,
        target_type: &str,
        target_db: &str,
        // username removed: uniqueness handled at application layer
    ) -> Result<Option<Uuid>, sqlx::Error> {
        sqlx::query_scalar::<_, Uuid>(
            r#"
            SELECT id FROM db_credentials
            WHERE service_id = $1 AND target_type = $2 AND target_db = $3 AND status = 'ACTIVE'
            LIMIT 1
            "#,
        )
        .bind(service_id)
        .bind(target_type)
        .bind(target_db)
        .fetch_optional(&mut **tx)
        .await
    }

    pub async fn latest_kek_id(
        tx: &mut Transaction<'_, Postgres>,
        service_id: &str,
    ) -> Result<Option<(Uuid, i32)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, i32)>(
            "SELECT id, version FROM keys WHERE service_id = $1 AND is_active = true ORDER BY version DESC LIMIT 1",
        )
        .bind(service_id)
        .fetch_optional(&mut **tx)
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_db_credential(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        service_id: &str,
        target_type: &str,
        target_db: &str,
        resource: &str,
        encrypted_credentials: &[u8],
        kek_id: Uuid,
        kek_version: i32,
        created_at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            r#"
            INSERT INTO db_credentials
                (id, service_id, target_type, target_db, resource, encrypted_credentials, kek_id, kek_version, status, created_at)
            VALUES
                ($1, $2, $3, $4, $5, $6, $7, $8, 'ACTIVE', $9)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(id)
        .bind(service_id)
        .bind(target_type)
        .bind(target_db)
        .bind(resource)
        .bind(encrypted_credentials)
        .bind(kek_id)
        .bind(kek_version)
        .bind(created_at)
        .execute(&mut **tx)
        .await?;

        Ok(result.rows_affected() == 1)
    }
}

// Legacy ceremonies repository removed — ceremonies are recorded via audit_logs

#[derive(Debug, Clone, FromRow)]
pub struct KeyDbRow {
    pub id: Uuid,
    pub service_id: String,
    pub algorithm: String,
    pub version: i32,
    pub encrypted_key_data: Vec<u8>,
    pub master_key_version: i32,
    pub public_key_pem: String,
    pub purpose: String,
    pub status: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

pub const KEY_MASTER_VERSION_WRITE_LOCK_KEY: i64 = 0x4B4D535F4D4B5752_i64;

#[derive(Debug, Clone)]
pub struct RewrapKeyUpdate {
    pub id: Uuid,
    pub expected_master_key_version: i32,
    pub expected_ciphertext: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub master_key_version: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewrapJobClaim {
    Acquired {
        last_key_id: Option<Uuid>,
        processed_count: u64,
    },
    Completed {
        processed_count: u64,
    },
    Busy,
}

async fn lock_key_master_version_writes(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(KEY_MASTER_VERSION_WRITE_LOCK_KEY)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

async fn ensure_master_key_version_not_stale(
    tx: &mut Transaction<'_, Postgres>,
    master_key_version: i32,
) -> Result<(), sqlx::Error> {
    let completed_version = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT MAX(target_master_version) FROM key_rewrap_jobs WHERE status = 'Completed'",
    )
    .fetch_one(&mut **tx)
    .await?
    .unwrap_or(0);
    if master_key_version < completed_version {
        return Err(sqlx::Error::Protocol(format!(
            "Master key version {master_key_version} is below completed rewrap floor {completed_version}"
        )));
    }
    Ok(())
}

pub struct KeyQueries;

impl KeyQueries {
    #[allow(clippy::too_many_arguments)]
    pub async fn save_key_with_audit_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        service_id: &str,
        algorithm: &str,
        version: u32,
        encrypted_key_data: &[u8],
        master_key_version: i32,
        public_key_pem: &str,
        purpose: &str,
        status: &str,
        is_active: bool,
        revoke_existing: bool,
        audit_event: AuditEvent,
    ) -> Result<(), sqlx::Error> {
        lock_key_master_version_writes(tx).await?;
        ensure_master_key_version_not_stale(tx, master_key_version).await?;
        if revoke_existing {
            sqlx::query(
                "UPDATE keys SET status = 'Revoked', is_active = FALSE WHERE service_id = $1 AND algorithm = $2 AND is_active = TRUE AND id <> $3",
            )
            .bind(service_id)
            .bind(algorithm)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        }
        Self::save_key_tx(
            tx,
            id,
            service_id,
            algorithm,
            version,
            encrypted_key_data,
            master_key_version,
            public_key_pem,
            purpose,
            status,
            is_active,
        )
        .await?;
        AuditQueries::append_tx(tx, audit_event).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn save_key_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        service_id: &str,
        algorithm: &str,
        version: u32,
        encrypted_key_data: &[u8],
        master_key_version: i32,
        public_key_pem: &str,
        purpose: &str,
        status: &str,
        is_active: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO keys (
                id, service_id, algorithm, version, encrypted_key_data, master_key_version,
                public_key_pem, purpose, status, is_active, created_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW()
            )
            ON CONFLICT (service_id, algorithm, version)
            DO UPDATE SET
                encrypted_key_data = EXCLUDED.encrypted_key_data,
                master_key_version = EXCLUDED.master_key_version,
                public_key_pem = EXCLUDED.public_key_pem,
                purpose = EXCLUDED.purpose,
                status = EXCLUDED.status,
                is_active = EXCLUDED.is_active,
                created_at = NOW()
            "#,
        )
        .bind(id)
        .bind(service_id)
        .bind(algorithm)
        .bind(version as i32)
        .bind(encrypted_key_data)
        .bind(master_key_version)
        .bind(public_key_pem)
        .bind(purpose)
        .bind(status)
        .bind(is_active)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub async fn get_active_key(
        pool: &PgPool,
        service_id: &str,
        algorithm: &str,
    ) -> Result<Option<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE service_id = $1 AND algorithm = $2 AND is_active = true LIMIT 1",
        )
        .bind(service_id)
        .bind(algorithm)
        .fetch_optional(pool)
        .await
    }

    pub async fn get_key_by_version(
        pool: &PgPool,
        service_id: &str,
        algorithm: &str,
        version: u32,
    ) -> Result<Option<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE service_id = $1 AND algorithm = $2 AND version = $3 LIMIT 1",
        )
        .bind(service_id)
        .bind(algorithm)
        .bind(version as i32)
        .fetch_optional(pool)
        .await
    }

    pub async fn get_all_active_public_keys(pool: &PgPool) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE is_active = true ORDER BY service_id, algorithm, version DESC",
        )
        .fetch_all(pool)
        .await
    }

    pub async fn get_all_active_keys(pool: &PgPool) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE is_active = true ORDER BY service_id, algorithm, version DESC",
        )
        .fetch_all(pool)
        .await
    }

    pub async fn update_key_status_with_audit_tx(
        tx: &mut Transaction<'_, Postgres>,
        key_id: Uuid,
        status: &str,
        is_active: bool,
        audit_event: AuditEvent,
    ) -> Result<(), sqlx::Error> {
        let update = sqlx::query(
            "UPDATE keys SET status = $2, is_active = $3 WHERE id = $1 AND status = 'Deprecated'",
        )
        .bind(key_id)
        .bind(status)
        .bind(is_active)
        .execute(&mut **tx)
        .await?;
        if update.rows_affected() != 1 {
            return Err(sqlx::Error::RowNotFound);
        }
        AuditQueries::append_tx(tx, audit_event).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_active_key(
        pool: &PgPool,
        service_id: &str,
        algorithm: &str,
        old_status: &str,
        new_key_id: Uuid,
        new_key_version: u32,
        encrypted_key_data: &[u8],
        public_key_pem: &str,
        purpose: &str,
        master_key_version: i32,
        audit_event: AuditEvent,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = pool.begin().await?;
        lock_key_master_version_writes(&mut tx).await?;
        ensure_master_key_version_not_stale(&mut tx, master_key_version).await?;
        let rows = sqlx::query(
            r#"
            WITH retired AS (
                UPDATE keys
                SET status = $3,
                    is_active = FALSE,
                    created_at = NOW()
                WHERE service_id = $1
                  AND algorithm = $2
                  AND is_active = TRUE
                RETURNING id
            )
            INSERT INTO keys (
                id, service_id, algorithm, version, encrypted_key_data, master_key_version,
                public_key_pem, purpose, status, is_active, created_at
            )
            VALUES (
                $4, $1, $2, $5, $6, $7, $8, $9, 'Active', TRUE, NOW()
            )
            ON CONFLICT (service_id, algorithm, version)
            DO UPDATE SET
                encrypted_key_data = EXCLUDED.encrypted_key_data,
                master_key_version = EXCLUDED.master_key_version,
                public_key_pem = EXCLUDED.public_key_pem,
                purpose = EXCLUDED.purpose,
                status = EXCLUDED.status,
                is_active = EXCLUDED.is_active,
                created_at = NOW();
            "#,
        )
        .bind(service_id)
        .bind(algorithm)
        .bind(old_status)
        .bind(new_key_id)
        .bind(new_key_version as i32)
        .bind(encrypted_key_data)
        .bind(master_key_version)
        .bind(public_key_pem)
        .bind(purpose)
        .execute(&mut *tx)
        .await?;

        if rows.rows_affected() == 1 {
            AuditQueries::append_tx(&mut tx, audit_event).await?;
        }
        tx.commit().await?;
        Ok(rows.rows_affected() == 1)
    }

    pub async fn get_deprecated_keys_expired(pool: &PgPool) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE status = 'Deprecated' ORDER BY created_at DESC",
        )
        .fetch_all(pool)
        .await
    }

    pub async fn get_active_or_valid_deprecated_key(
        pool: &PgPool,
    ) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys WHERE is_active = true ORDER BY service_id, algorithm, version DESC",
        )
        .fetch_all(pool)
        .await
    }

    pub async fn get_all_keys(pool: &PgPool) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            "SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version, public_key_pem, purpose, status, is_active, created_at FROM keys ORDER BY created_at DESC",
        )
        .fetch_all(pool)
        .await
    }
}

pub struct RewrapQueries;

impl RewrapQueries {
    pub async fn claim_job(
        pool: &PgPool,
        target_master_version: i32,
        owner: Uuid,
        caller_service: &str,
        operation_id: Uuid,
        lease_seconds: i64,
    ) -> Result<RewrapJobClaim, sqlx::Error> {
        sqlx::query(
            "INSERT INTO key_rewrap_jobs (target_master_version, caller_service, operation_id) VALUES ($1, $2, $3) ON CONFLICT (target_master_version) DO NOTHING",
        )
        .bind(target_master_version)
        .bind(caller_service)
        .bind(operation_id)
        .execute(pool)
        .await?;

        let acquired = sqlx::query_as::<_, (Option<Uuid>, i64)>(
            r#"
            UPDATE key_rewrap_jobs
            SET lease_owner = $2,
                lease_expires_at = NOW() + ($3 * INTERVAL '1 second'),
                updated_at = NOW()
            WHERE target_master_version = $1
              AND status = 'Running'
              AND (lease_owner IS NULL OR lease_expires_at <= NOW() OR lease_owner = $2)
            RETURNING last_key_id, processed_count
            "#,
        )
        .bind(target_master_version)
        .bind(owner)
        .bind(lease_seconds)
        .fetch_optional(pool)
        .await?;

        if let Some((last_key_id, processed_count)) = acquired {
            return Ok(RewrapJobClaim::Acquired {
                last_key_id,
                processed_count: u64::try_from(processed_count).map_err(|_| {
                    sqlx::Error::Protocol("Negative rewrap progress count".to_string())
                })?,
            });
        }

        let status = sqlx::query_as::<_, (String, i64)>(
            "SELECT status, processed_count FROM key_rewrap_jobs WHERE target_master_version = $1",
        )
        .bind(target_master_version)
        .fetch_one(pool)
        .await?;
        if status.0 == "Completed" {
            Ok(RewrapJobClaim::Completed {
                processed_count: u64::try_from(status.1).map_err(|_| {
                    sqlx::Error::Protocol("Negative rewrap progress count".to_string())
                })?,
            })
        } else {
            Ok(RewrapJobClaim::Busy)
        }
    }

    pub async fn renew_lease(
        pool: &PgPool,
        target_master_version: i32,
        owner: Uuid,
        lease_seconds: i64,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            r#"
            UPDATE key_rewrap_jobs
            SET lease_expires_at = NOW() + ($3 * INTERVAL '1 second'), updated_at = NOW()
            WHERE target_master_version = $1 AND status = 'Running'
              AND lease_owner = $2 AND lease_expires_at > NOW()
            "#,
        )
        .bind(target_master_version)
        .bind(owner)
        .bind(lease_seconds)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn get_batch(
        pool: &PgPool,
        target_master_version: i32,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<KeyDbRow>, sqlx::Error> {
        sqlx::query_as::<_, KeyDbRow>(
            r#"
            SELECT id, service_id, algorithm, version, encrypted_key_data, master_key_version,
                   public_key_pem, purpose, status, is_active, created_at
            FROM keys
            WHERE master_key_version < $1 AND ($2::uuid IS NULL OR id > $2)
            ORDER BY id ASC
            LIMIT $3
            "#,
        )
        .bind(target_master_version)
        .bind(after_id)
        .bind(limit)
        .fetch_all(pool)
        .await
    }

    pub async fn commit_batch(
        pool: &PgPool,
        target_master_version: i32,
        owner: Uuid,
        lease_seconds: i64,
        last_key_id: Uuid,
        updates: Vec<RewrapKeyUpdate>,
        audit_event: AuditEvent,
    ) -> Result<usize, sqlx::Error> {
        let mut tx = pool.begin().await?;
        lock_key_master_version_writes(&mut tx).await?;
        ensure_master_key_version_not_stale(&mut tx, target_master_version).await?;
        let mut updated = 0usize;
        for update in updates {
            let result = sqlx::query(
                r#"
                UPDATE keys
                SET encrypted_key_data = $4, master_key_version = $5
                WHERE id = $1 AND master_key_version = $2 AND encrypted_key_data = $3
                "#,
            )
            .bind(update.id)
            .bind(update.expected_master_key_version)
            .bind(update.expected_ciphertext)
            .bind(update.ciphertext)
            .bind(update.master_key_version)
            .execute(&mut *tx)
            .await?;
            updated += result.rows_affected() as usize;
        }

        let checkpoint = sqlx::query(
            r#"
            UPDATE key_rewrap_jobs
            SET last_key_id = $3,
                processed_count = processed_count + $4,
                lease_expires_at = NOW() + ($5 * INTERVAL '1 second'),
                updated_at = NOW()
            WHERE target_master_version = $1 AND status = 'Running'
              AND lease_owner = $2 AND lease_expires_at > NOW()
            "#,
        )
        .bind(target_master_version)
        .bind(owner)
        .bind(last_key_id)
        .bind(updated as i64)
        .bind(lease_seconds)
        .execute(&mut *tx)
        .await?;
        if checkpoint.rows_affected() != 1 {
            return Err(sqlx::Error::Protocol(
                "Rewrap lease was lost before checkpoint commit".to_string(),
            ));
        }
        AuditQueries::append_tx(&mut tx, audit_event).await?;
        tx.commit().await?;
        Ok(updated)
    }

    pub async fn finish_or_restart(
        pool: &PgPool,
        target_master_version: i32,
        owner: Uuid,
        lease_seconds: i64,
        audit_event: AuditEvent,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = pool.begin().await?;
        lock_key_master_version_writes(&mut tx).await?;
        let has_pending = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM keys WHERE master_key_version < $1)",
        )
        .bind(target_master_version)
        .fetch_one(&mut *tx)
        .await?;

        let status = if has_pending { "Running" } else { "Completed" };
        let result = sqlx::query(
            r#"
            UPDATE key_rewrap_jobs
            SET status = $3,
                last_key_id = $4,
                lease_owner = CASE WHEN $3 = 'Completed' THEN NULL ELSE lease_owner END,
                lease_expires_at = CASE WHEN $3 = 'Completed' THEN NULL
                    ELSE NOW() + ($5 * INTERVAL '1 second') END,
                completed_at = CASE WHEN $3 = 'Completed' THEN NOW() ELSE NULL END,
                updated_at = NOW()
            WHERE target_master_version = $1 AND status = 'Running'
              AND lease_owner = $2 AND lease_expires_at > NOW()
            "#,
        )
        .bind(target_master_version)
        .bind(owner)
        .bind(status)
        .bind(None::<Uuid>)
        .bind(lease_seconds)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(sqlx::Error::Protocol(
                "Rewrap lease was lost before completion verification".to_string(),
            ));
        }
        if !has_pending {
            sqlx::query(
                r#"
                UPDATE key_rewrap_jobs
                SET status = 'Completed', lease_owner = NULL, lease_expires_at = NULL,
                    completed_at = COALESCE(completed_at, NOW()), updated_at = NOW()
                WHERE target_master_version < $1 AND status = 'Running'
                "#,
            )
            .bind(target_master_version)
            .execute(&mut *tx)
            .await?;
            AuditQueries::append_tx(&mut tx, audit_event).await?;
        }
        tx.commit().await?;
        Ok(!has_pending)
    }

    pub async fn release_lease(
        pool: &PgPool,
        target_master_version: i32,
        owner: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE key_rewrap_jobs SET lease_owner = NULL, lease_expires_at = NULL, updated_at = NOW() WHERE target_master_version = $1 AND status = 'Running' AND lease_owner = $2",
        )
        .bind(target_master_version)
        .bind(owner)
        .execute(pool)
        .await
        .map(|_| ())
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct RootCaRow {
    pub id: Uuid,
    pub ca_tag: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub encrypted_private_key: Vec<u8>,
    pub kek_id: Uuid,
    pub kek_version: i32,
    pub certificate_pem: String,
    pub serial_number: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub struct RootCaQueries;

impl RootCaQueries {
    pub async fn fetch_active_by_tag(
        pool: &PgPool,
        ca_tag: &str,
    ) -> Result<Option<RootCaRow>, sqlx::Error> {
        sqlx::query_as::<_, RootCaRow>(
            "SELECT id, ca_tag, algorithm, public_key, encrypted_private_key, kek_id, kek_version, certificate_pem, serial_number, status, created_at, expires_at FROM root_cas WHERE ca_tag = $1 AND UPPER(status) = 'ACTIVE' AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1",
        )
        .bind(ca_tag)
        .fetch_optional(pool)
        .await
    }

    pub async fn exists_by_tag(pool: &PgPool, ca_tag: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM root_cas WHERE ca_tag = $1)")
            .bind(ca_tag)
            .fetch_one(pool)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_root_ca(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        ca_tag: &str,
        algorithm: &str,
        public_key: &[u8],
        encrypted_private_key: &[u8],
        kek_id: Uuid,
        kek_version: i32,
        certificate_pem: &str,
        serial_number: &str,
        status: &str,
        created_at: DateTime<Utc>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            r#"
            INSERT INTO root_cas
                (id, ca_tag, algorithm, public_key, encrypted_private_key, kek_id, kek_version, certificate_pem, serial_number, status, created_at, expires_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
            ON CONFLICT (ca_tag) DO NOTHING
            "#,
        )
        .bind(id)
        .bind(ca_tag)
        .bind(algorithm)
        .bind(public_key)
        .bind(encrypted_private_key)
        .bind(kek_id)
        .bind(kek_version)
        .bind(certificate_pem)
        .bind(serial_number)
        .bind(status)
        .bind(created_at)
        .bind(expires_at)
        .execute(&mut **tx)
        .await?;

        Ok(res.rows_affected() == 1)
    }

    pub async fn advisory_xact_lock_tx(
        tx: &mut Transaction<'_, Postgres>,
        key: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(key)
            .execute(&mut **tx)
            .await
            .map(|_| ())
    }

    pub async fn exists_by_tag_tx(
        tx: &mut Transaction<'_, Postgres>,
        ca_tag: &str,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM root_cas WHERE ca_tag = $1)")
            .bind(ca_tag)
            .fetch_one(&mut **tx)
            .await
    }

    pub async fn update_encrypted_private_key(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        encrypted_private_key: &[u8],
        kek_version: i32,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE root_cas SET encrypted_private_key = $2, kek_version = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(encrypted_private_key)
        .bind(kek_version)
        .execute(&mut **tx)
        .await
        .map(|_| ())
    }

    pub async fn fetch_by_id(pool: &PgPool, id: Uuid) -> Result<Option<RootCaRow>, sqlx::Error> {
        sqlx::query_as::<_, RootCaRow>(
            "SELECT id, ca_tag, algorithm, encrypted_private_key, kek_id, kek_version, certificate_pem, serial_number, status, created_at, expires_at FROM root_cas WHERE id = $1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
    }
}

pub struct DatabaseHealth;

impl DatabaseHealth {
    pub async fn ping(pool: &PgPool) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1").fetch_one(pool).await.map(|_| ())
    }
}
