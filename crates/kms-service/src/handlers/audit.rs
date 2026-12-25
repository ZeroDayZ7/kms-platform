use crate::config::acl::ControlAction;
use crate::domain::audit::models::AuditLog;
use crate::errors::{AppError, AppResult};
use crate::server::{extractors::authenticated_service::AuthenticatedService, state::AppState};
use axum::{Json, extract::State};
use kms_core::audit::{AuditHashInput, AuditHashVersion, compute_audit_hash};
use kms_db::repositories::AuditQueries;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    pub limit: Option<usize>,
    pub full: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub total_checked: usize,
    pub ok_count: usize,
    pub errors: Vec<String>,
    pub complete_history: bool,
    pub checkpoint_sequence: i64,
    pub checkpoint_hash: String,
}

const MAX_VERIFY_LIMIT: usize = 5_000;
const MAX_LOG_PAGE_SIZE: usize = 500;
const AUDIT_GENESIS_HASH: &str = kms_db::repositories::AUDIT_CHAIN_GENESIS_HASH;

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub before_sequence: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct AuditLogsPage {
    pub logs: Vec<serde_json::Value>,
    pub next_before_sequence: Option<i64>,
}

pub(crate) fn verify_rows(
    rows: &[kms_db::repositories::AuditRow],
    checkpoint: &(i64, String),
    complete_history: bool,
    anchor: Option<(i64, String)>,
) -> VerifyReport {
    let mut errors = Vec::new();
    let mut ok_count = 0usize;
    let covers_full_history = complete_history
        || (anchor.is_none()
            && ((rows.is_empty() && checkpoint.0 == 0)
                || (rows.first().is_some_and(|row| row.sequence == 1)
                    && checkpoint.0 == rows.len() as i64)));
    let mut expected_sequence = anchor
        .as_ref()
        .map_or(1, |(sequence, _)| sequence.saturating_add(1));
    let mut previous_hash = anchor
        .as_ref()
        .map_or_else(|| AUDIT_GENESIS_HASH.to_string(), |(_, hash)| hash.clone());

    for row in rows {
        if row.sequence != expected_sequence {
            errors.push(format!(
                "Audit sequence gap or reorder at sequence {}",
                row.sequence
            ));
            break;
        }
        if row.prev_hash != previous_hash {
            errors.push(format!(
                "Previous-hash mismatch at sequence {}",
                row.sequence
            ));
            break;
        }
        let version = match row.hash_version.parse::<AuditHashVersion>() {
            Ok(version) => version,
            Err(_) => {
                errors.push(format!(
                    "Unsupported hash format at sequence {}",
                    row.sequence
                ));
                break;
            }
        };
        let computed = compute_audit_hash(&AuditHashInput {
            id: &row.id.to_string(),
            caller_service: &row.caller_service,
            target_service: &row.target_service,
            action: &row.action,
            algorithm: &row.algorithm,
            status: &row.status,
            reason: row.reason.as_deref(),
            prev_hash: &row.prev_hash,
            timestamp: &row.created_at,
            request_id: row.request_id.as_deref(),
            operation_id: row.operation_id.as_deref(),
            target_id: row.target_id.as_deref(),
            metadata: row.metadata.as_deref(),
            hash_version: version,
            sequence: Some(row.sequence),
        });
        if computed != row.hash {
            errors.push(format!("Event hash mismatch at sequence {}", row.sequence));
            break;
        }
        expected_sequence = expected_sequence.saturating_add(1);
        previous_hash.clone_from(&row.hash);
        ok_count += 1;
    }

    if errors.is_empty() {
        let tail_is_covered = rows
            .last()
            .is_some_and(|row| row.sequence == checkpoint.0 && row.hash == checkpoint.1);
        if covers_full_history {
            if checkpoint.0 != rows.len() as i64 || (checkpoint.0 == 0 && !rows.is_empty()) {
                errors.push("Checkpoint sequence does not match the complete history".into());
            } else if checkpoint.1 != previous_hash {
                errors.push("Checkpoint hash does not match the verified chain head".into());
            }
        } else if !tail_is_covered {
            errors.push("Selected range does not reach the durable chain checkpoint".into());
        }
    }

    VerifyReport {
        ok: errors.is_empty(),
        total_checked: ok_count + usize::from(!errors.is_empty()),
        ok_count,
        errors,
        complete_history: covers_full_history,
        checkpoint_sequence: checkpoint.0,
        checkpoint_hash: checkpoint.1.clone(),
    }
}

pub(crate) async fn verify_full_chain(pool: &kms_db::PgPool) -> AppResult<VerifyReport> {
    const PAGE_SIZE: usize = 1_000;
    let mut tx = pool.begin().await.map_err(|error| {
        AppError::database_error_with_source("Could not begin audit verification snapshot", error)
    })?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            AppError::database_error_with_source(
                "Could not establish audit verification snapshot",
                error,
            )
        })?;
    let checkpoint = AuditQueries::checkpoint_tx(&mut tx)
        .await
        .map_err(|error| {
            AppError::database_error_with_source("Could not read audit checkpoint", error)
        })?;

    let mut anchor: Option<(i64, String)> = None;
    let mut total_checked = 0usize;
    let mut errors = Vec::new();
    loop {
        let after_sequence = anchor.as_ref().map_or(0, |(sequence, _)| *sequence);
        let page = AuditQueries::verification_page_tx(&mut tx, after_sequence, PAGE_SIZE)
            .await
            .map_err(|error| {
                AppError::database_error_with_source(
                    "Could not read audit verification page",
                    error,
                )
            })?;
        if page.is_empty() {
            break;
        }
        let page_anchor = anchor.clone();
        let Some(last) = page.last() else {
            break;
        };
        let page_checkpoint = (last.sequence, last.hash.clone());
        let report = verify_rows(&page, &page_checkpoint, false, page_anchor);
        total_checked = total_checked.saturating_add(report.total_checked);
        if !report.ok {
            errors.extend(report.errors);
            break;
        }
        anchor = Some(page_checkpoint);
        if page.len() < PAGE_SIZE {
            break;
        }
    }

    let (last_sequence, last_hash) = anchor.unwrap_or((0, AUDIT_GENESIS_HASH.to_string()));
    if errors.is_empty() && (last_sequence != checkpoint.0 || last_hash != checkpoint.1) {
        errors.push("Verified history does not match the durable checkpoint".into());
    }
    tx.commit().await.map_err(|error| {
        AppError::database_error_with_source("Could not finish audit verification snapshot", error)
    })?;

    Ok(VerifyReport {
        ok: errors.is_empty(),
        total_checked,
        ok_count: total_checked,
        errors,
        complete_history: true,
        checkpoint_sequence: checkpoint.0,
        checkpoint_hash: checkpoint.1,
    })
}

#[allow(clippy::collapsible_if, clippy::redundant_closure)]
pub async fn verify_audit_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    axum::extract::Query(q): axum::extract::Query<VerifyQuery>,
) -> AppResult<Json<VerifyReport>> {
    if !state
        .settings
        .acl
        .has_control_action(&caller, &ControlAction::AuditVerify)
    {
        return Err(AppError::Forbidden);
    }

    let limit = q.limit.unwrap_or(1000);
    let full = q.full.unwrap_or(false);
    if limit == 0 || limit > MAX_VERIFY_LIMIT {
        return Err(AppError::ValidationError(format!(
            "Audit verification limit must be between 1 and {MAX_VERIFY_LIMIT}"
        )));
    }

    if full {
        return Ok(Json(verify_full_chain(&state.db).await?));
    }
    let (mut rows, checkpoint) = AuditQueries::verification_snapshot(&state.db, limit, false)
        .await
        .map_err(|err| {
            AppError::database_error_with_source("Could not read audit verification snapshot", err)
        })?;
    let anchor = if !full && rows.len() > limit {
        let anchor_row = rows.remove(0);
        Some((anchor_row.sequence, anchor_row.hash))
    } else {
        None
    };
    Ok(Json(verify_rows(&rows, &checkpoint, full, anchor)))
}

pub async fn audit_logs_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    axum::extract::Query(query): axum::extract::Query<AuditLogsQuery>,
) -> AppResult<Json<AuditLogsPage>> {
    if !state
        .settings
        .acl
        .has_control_action(&caller, &ControlAction::AuditRead)
    {
        return Err(AppError::Forbidden);
    }

    let limit = query.limit.unwrap_or(100);
    if limit == 0 || limit > MAX_LOG_PAGE_SIZE {
        return Err(AppError::ValidationError(format!(
            "Audit page limit must be between 1 and {MAX_LOG_PAGE_SIZE}"
        )));
    }
    if query.before_sequence.is_some_and(|sequence| sequence <= 0) {
        return Err(AppError::ValidationError(
            "Audit cursor must be a positive sequence".into(),
        ));
    }
    let rows = AuditQueries::list_before_sequence(&state.db, query.before_sequence, limit + 1)
        .await
        .map_err(|err| {
            AppError::database_error_with_source(format!("Database operation failed: {err}"), err)
        })?;
    let has_more = rows.len() > limit;
    let rows = rows.into_iter().take(limit).collect::<Vec<_>>();
    let next_before_sequence = if has_more {
        rows.first().map(|row| row.sequence)
    } else {
        None
    };

    let logs: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|rec| {
            let mut map = serde_json::Map::new();
            map.insert(
                "id".to_string(),
                serde_json::Value::String(rec.id.to_string()),
            );
            map.insert(
                "caller_service".to_string(),
                serde_json::Value::String(rec.caller_service),
            );
            map.insert(
                "target_service".to_string(),
                serde_json::Value::String(rec.target_service),
            );
            map.insert("action".to_string(), serde_json::Value::String(rec.action));
            map.insert(
                "algorithm".to_string(),
                serde_json::Value::String(rec.algorithm),
            );
            map.insert("status".to_string(), serde_json::Value::String(rec.status));
            map.insert(
                "reason".to_string(),
                match AuditLog::sanitize_reason(rec.reason.as_deref()) {
                    Some(reason) => serde_json::Value::String(reason),
                    None => serde_json::Value::Null,
                },
            );
            map.insert(
                "prev_hash".to_string(),
                serde_json::Value::String(rec.prev_hash),
            );
            map.insert("hash".to_string(), serde_json::Value::String(rec.hash));
            map.insert(
                "sequence".to_string(),
                serde_json::Value::from(rec.sequence),
            );
            map.insert(
                "hash_version".to_string(),
                serde_json::Value::String(rec.hash_version),
            );
            map.insert(
                "created_at".to_string(),
                serde_json::Value::String(rec.created_at.to_rfc3339()),
            );
            serde_json::Value::Object(map)
        })
        .collect();

    Ok(Json(AuditLogsPage {
        logs,
        next_before_sequence,
    }))
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn linked_rows(count: i64) -> (Vec<kms_db::repositories::AuditRow>, (i64, String)) {
        let mut rows = Vec::new();
        let mut previous_hash = AUDIT_GENESIS_HASH.to_string();
        for sequence in 1..=count {
            let id = Uuid::from_u128(sequence as u128);
            let created_at = Utc::now();
            let event = kms_core::audit::AuditHashInput {
                id: &id.to_string(),
                caller_service: "audit-test",
                target_service: "test-resource",
                action: "TestEvent",
                algorithm: "AES256GCM",
                status: "SUCCESS",
                reason: None,
                prev_hash: &previous_hash,
                timestamp: &created_at,
                request_id: None,
                operation_id: Some("test-operation"),
                target_id: Some("test-resource"),
                metadata: Some(r#"{"safe":true}"#),
                hash_version: AuditHashVersion::V2,
                sequence: Some(sequence),
            };
            let hash = compute_audit_hash(&event);
            rows.push(kms_db::repositories::AuditRow {
                id,
                caller_service: "audit-test".into(),
                target_service: "test-resource".into(),
                action: "TestEvent".into(),
                algorithm: "AES256GCM".into(),
                status: "SUCCESS".into(),
                reason: None,
                prev_hash: previous_hash,
                hash: hash.clone(),
                signature: None,
                request_id: None,
                operation_id: Some("test-operation".into()),
                target_id: Some("test-resource".into()),
                metadata: Some(r#"{ "safe": true }"#.into()),
                created_at,
                sequence,
                hash_version: "v2".into(),
            });
            previous_hash = hash;
        }
        (rows, (count, previous_hash))
    }

    #[test]
    fn verifies_complete_chain_and_checkpoint() {
        let (rows, checkpoint) = linked_rows(3);
        let report = verify_rows(&rows, &checkpoint, true, None);
        assert!(report.ok, "{:?}", report.errors);
        assert_eq!(report.ok_count, 3);
        assert!(report.complete_history);
    }

    #[test]
    fn detects_mutation_deletion_reordering_and_bad_previous_hash() {
        let (rows, checkpoint) = linked_rows(3);

        let mut mutated = rows.clone();
        mutated[1].status = "FAILURE".into();
        assert!(!verify_rows(&mutated, &checkpoint, true, None).ok);

        let deleted = vec![rows[0].clone(), rows[2].clone()];
        assert!(!verify_rows(&deleted, &checkpoint, true, None).ok);

        let reordered = vec![rows[1].clone(), rows[0].clone(), rows[2].clone()];
        assert!(!verify_rows(&reordered, &checkpoint, true, None).ok);

        let mut broken_link = rows.clone();
        broken_link[1].prev_hash = AUDIT_GENESIS_HASH.into();
        assert!(!verify_rows(&broken_link, &checkpoint, true, None).ok);
    }

    #[test]
    fn detects_checkpoint_mismatch_fork_sequence_gap_and_unknown_hash_version() {
        let (rows, checkpoint) = linked_rows(2);

        assert!(!verify_rows(&rows, &(1, checkpoint.1.clone()), true, None).ok);
        let mut duplicate_sequence = rows.clone();
        duplicate_sequence[1].sequence = 1;
        assert!(!verify_rows(&duplicate_sequence, &checkpoint, true, None).ok);
        let mut unknown_version = rows.clone();
        unknown_version[0].hash_version = "v999".into();
        assert!(!verify_rows(&unknown_version, &checkpoint, true, None).ok);

        assert!(!verify_rows(&[], &(2, checkpoint.1), true, None).ok);
    }

    #[test]
    fn partial_verification_is_anchored_and_reports_incomplete_history() {
        let (rows, checkpoint) = linked_rows(3);
        let anchor = (rows[0].sequence, rows[0].hash.clone());
        let report = verify_rows(&rows[1..], &checkpoint, false, Some(anchor));
        assert!(report.ok, "{:?}", report.errors);
        assert!(!report.complete_history);
    }
}
