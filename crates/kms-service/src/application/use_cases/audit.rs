use std::sync::Arc;

use kms_core::audit::{
    AUDIT_CHAIN_GENESIS_HASH, AuditHashInput, AuditHashVersion, compute_audit_hash,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    config::acl::{CompiledAcl, ControlAction, authorize_control_action},
    domain::{
        audit::{
            models::AuditLog,
            repository::{AuditQueryRepository, AuditReadRow},
        },
        keys::models::ServiceId,
    },
    errors::{AppError, AppResult},
};

const MAX_VERIFY_LIMIT: usize = 5_000;
const MAX_LOG_PAGE_SIZE: usize = 500;
const VERIFY_PAGE_SIZE: usize = 1_000;
const AUDIT_GENESIS_HASH: &str = AUDIT_CHAIN_GENESIS_HASH;

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerificationReport {
    pub ok: bool,
    pub total_checked: usize,
    pub ok_count: usize,
    pub errors: Vec<String>,
    pub complete_history: bool,
    pub checkpoint_sequence: i64,
    pub checkpoint_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogView {
    pub id: Uuid,
    pub caller_service: String,
    pub target_service: String,
    pub action: String,
    pub algorithm: String,
    pub status: String,
    pub reason: Option<String>,
    pub prev_hash: String,
    pub hash: String,
    pub sequence: i64,
    pub hash_version: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogsPage {
    pub logs: Vec<AuditLogView>,
    pub next_before_sequence: Option<i64>,
}

pub struct VerifyAuditChainUseCase<R> {
    repository: Arc<R>,
    acl: Arc<CompiledAcl>,
}

impl<R> VerifyAuditChainUseCase<R>
where
    R: AuditQueryRepository,
{
    pub fn new(repository: Arc<R>, acl: Arc<CompiledAcl>) -> Self {
        Self { repository, acl }
    }

    pub async fn execute(
        &self,
        caller: &ServiceId,
        limit: Option<usize>,
        full: bool,
    ) -> AppResult<AuditVerificationReport> {
        if !authorize_control_action(&self.acl, caller, &ControlAction::AuditVerify) {
            return Err(AppError::Forbidden);
        }
        let limit = limit.unwrap_or(1_000);
        if limit == 0 || limit > MAX_VERIFY_LIMIT {
            return Err(AppError::ValidationError(format!(
                "Audit verification limit must be between 1 and {MAX_VERIFY_LIMIT}"
            )));
        }
        if full {
            self.verify_complete_history().await
        } else {
            self.verify_recent_history(limit).await
        }
    }

    /// Startup uses the same complete-chain verifier as the HTTP operation, but must fail closed
    /// rather than continue with an unverified audit history.
    pub async fn verify_at_startup(&self) -> AppResult<()> {
        let report = self.verify_complete_history().await?;
        if !report.ok {
            return Err(AppError::Conflict(format!(
                "Audit history/checkpoint integrity verification failed: {}",
                report.errors.join("; ")
            )));
        }
        Ok(())
    }

    async fn verify_complete_history(&self) -> AppResult<AuditVerificationReport> {
        let mut snapshot = self.repository.begin_verification_snapshot().await?;
        let checkpoint = snapshot.checkpoint().await?;
        let mut anchor: Option<(i64, String)> = None;
        let mut total_checked = 0usize;
        let mut errors = Vec::new();

        loop {
            let after_sequence = anchor.as_ref().map_or(0, |(sequence, _)| *sequence);
            let page = snapshot
                .page_after(after_sequence, VERIFY_PAGE_SIZE)
                .await?;
            if page.is_empty() {
                break;
            }
            let Some(last) = page.last() else {
                break;
            };
            let page_checkpoint = (last.sequence, last.hash.clone());
            let report = verify_rows(&page, &page_checkpoint, false, anchor.clone());
            total_checked = total_checked.saturating_add(report.total_checked);
            if !report.ok {
                errors.extend(report.errors);
                break;
            }
            anchor = Some(page_checkpoint);
            if page.len() < VERIFY_PAGE_SIZE {
                break;
            }
        }

        let (last_sequence, last_hash) = anchor.unwrap_or((0, AUDIT_GENESIS_HASH.to_string()));
        if errors.is_empty()
            && (last_sequence != checkpoint.sequence || last_hash != checkpoint.hash)
        {
            errors.push("Verified history does not match the durable checkpoint".into());
        }
        snapshot.finish().await?;

        Ok(AuditVerificationReport {
            ok: errors.is_empty(),
            total_checked,
            ok_count: total_checked,
            errors,
            complete_history: true,
            checkpoint_sequence: checkpoint.sequence,
            checkpoint_hash: checkpoint.hash,
        })
    }

    async fn verify_recent_history(&self, limit: usize) -> AppResult<AuditVerificationReport> {
        let mut snapshot = self.repository.begin_verification_snapshot().await?;
        let mut rows = snapshot.recent_rows(limit).await?;
        let checkpoint = snapshot.checkpoint().await?;
        let anchor = if rows.len() > limit {
            let anchor_row = rows.remove(0);
            Some((anchor_row.sequence, anchor_row.hash))
        } else {
            None
        };
        let report = verify_rows(
            &rows,
            &(checkpoint.sequence, checkpoint.hash.clone()),
            false,
            anchor,
        );
        snapshot.finish().await?;
        Ok(report)
    }
}

pub struct ListAuditLogsUseCase<R> {
    repository: Arc<R>,
    acl: Arc<CompiledAcl>,
}

impl<R> ListAuditLogsUseCase<R>
where
    R: AuditQueryRepository,
{
    pub fn new(repository: Arc<R>, acl: Arc<CompiledAcl>) -> Self {
        Self { repository, acl }
    }

    pub async fn execute(
        &self,
        caller: &ServiceId,
        before_sequence: Option<i64>,
        limit: Option<usize>,
    ) -> AppResult<AuditLogsPage> {
        if !authorize_control_action(&self.acl, caller, &ControlAction::AuditRead) {
            return Err(AppError::Forbidden);
        }
        let limit = limit.unwrap_or(100);
        if limit == 0 || limit > MAX_LOG_PAGE_SIZE {
            return Err(AppError::ValidationError(format!(
                "Audit page limit must be between 1 and {MAX_LOG_PAGE_SIZE}"
            )));
        }
        if before_sequence.is_some_and(|sequence| sequence <= 0) {
            return Err(AppError::ValidationError(
                "Audit cursor must be a positive sequence".into(),
            ));
        }

        let rows = self
            .repository
            .list_before_sequence(before_sequence, limit + 1)
            .await?;
        let has_more = rows.len() > limit;
        let rows = rows.into_iter().take(limit).collect::<Vec<_>>();
        let next_before_sequence = if has_more {
            rows.first().map(|row| row.sequence)
        } else {
            None
        };
        let logs = rows.into_iter().map(audit_log_view).collect();
        Ok(AuditLogsPage {
            logs,
            next_before_sequence,
        })
    }
}

fn audit_log_view(row: AuditReadRow) -> AuditLogView {
    AuditLogView {
        id: row.id,
        caller_service: row.caller_service,
        target_service: row.target_service,
        action: row.action,
        algorithm: row.algorithm,
        status: row.status,
        reason: AuditLog::sanitize_reason(row.reason.as_deref()),
        prev_hash: row.prev_hash,
        hash: row.hash,
        sequence: row.sequence,
        hash_version: row.hash_version,
        created_at: row.created_at.to_rfc3339(),
    }
}

pub(crate) fn verify_rows(
    rows: &[AuditReadRow],
    checkpoint: &(i64, String),
    complete_history: bool,
    anchor: Option<(i64, String)>,
) -> AuditVerificationReport {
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

    AuditVerificationReport {
        ok: errors.is_empty(),
        total_checked: ok_count + usize::from(!errors.is_empty()),
        ok_count,
        errors,
        complete_history: covers_full_history,
        checkpoint_sequence: checkpoint.0,
        checkpoint_hash: checkpoint.1.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::audit::repository::{AuditCheckpoint, AuditVerificationSnapshot};
    use async_trait::async_trait;
    use chrono::Utc;
    use kms_core::audit::{AuditHashVersion, compute_audit_hash};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const GENESIS: &str = AUDIT_GENESIS_HASH;

    #[derive(Clone)]
    struct MemoryAuditRepository {
        rows: Arc<Vec<AuditReadRow>>,
        checkpoint: AuditCheckpoint,
        begin_error: bool,
        page_error: bool,
        list_error: bool,
        calls: Arc<AtomicUsize>,
    }

    impl MemoryAuditRepository {
        fn new(rows: Vec<AuditReadRow>, checkpoint: AuditCheckpoint) -> Self {
            Self {
                rows: Arc::new(rows),
                checkpoint,
                begin_error: false,
                page_error: false,
                list_error: false,
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    struct MemorySnapshot {
        repository: MemoryAuditRepository,
    }

    #[async_trait]
    impl AuditVerificationSnapshot for MemorySnapshot {
        async fn checkpoint(&mut self) -> AppResult<AuditCheckpoint> {
            Ok(self.repository.checkpoint.clone())
        }

        async fn page_after(
            &mut self,
            sequence: i64,
            limit: usize,
        ) -> AppResult<Vec<AuditReadRow>> {
            if self.repository.page_error {
                return Err(AppError::database_error("simulated page-read error"));
            }
            Ok(self
                .repository
                .rows
                .iter()
                .filter(|row| row.sequence > sequence)
                .take(limit)
                .cloned()
                .collect())
        }

        async fn recent_rows(&mut self, limit: usize) -> AppResult<Vec<AuditReadRow>> {
            let count = limit.saturating_add(1);
            let start = self.repository.rows.len().saturating_sub(count);
            Ok(self.repository.rows[start..].to_vec())
        }

        async fn finish(self: Box<Self>) -> AppResult<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl AuditQueryRepository for MemoryAuditRepository {
        async fn begin_verification_snapshot(
            &self,
        ) -> AppResult<Box<dyn AuditVerificationSnapshot>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.begin_error {
                return Err(AppError::database_error("simulated snapshot error"));
            }
            Ok(Box::new(MemorySnapshot {
                repository: self.clone(),
            }))
        }

        async fn list_before_sequence(
            &self,
            before_sequence: Option<i64>,
            limit: usize,
        ) -> AppResult<Vec<AuditReadRow>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.list_error {
                return Err(AppError::database_error("simulated list-read error"));
            }
            let mut rows = self
                .rows
                .iter()
                .filter(|row| before_sequence.is_none_or(|before| row.sequence < before))
                .cloned()
                .collect::<Vec<_>>();
            if rows.len() > limit {
                rows.drain(..rows.len() - limit);
            }
            Ok(rows)
        }
    }

    fn linked_rows(count: i64) -> (Vec<AuditReadRow>, AuditCheckpoint) {
        let mut rows = Vec::new();
        let mut previous_hash = GENESIS.to_string();
        for sequence in 1..=count {
            let id = Uuid::from_u128(sequence as u128);
            let created_at = Utc::now();
            let id_text = id.to_string();
            let hash = compute_audit_hash(&AuditHashInput {
                id: &id_text,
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
            });
            rows.push(AuditReadRow {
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
        (
            rows,
            AuditCheckpoint {
                sequence: count,
                hash: previous_hash,
            },
        )
    }

    fn verifier(
        repository: MemoryAuditRepository,
    ) -> VerifyAuditChainUseCase<MemoryAuditRepository> {
        VerifyAuditChainUseCase::new(Arc::new(repository), Arc::new(CompiledAcl::default()))
    }

    #[test]
    fn verifies_complete_chain_and_allows_empty_genesis_chain() {
        let (rows, checkpoint) = linked_rows(3);
        let report = verify_rows(&rows, &(checkpoint.sequence, checkpoint.hash), true, None);
        assert!(report.ok, "{:?}", report.errors);
        assert_eq!(report.ok_count, 3);
        assert!(report.complete_history);

        let empty = verify_rows(&[], &(0, GENESIS.into()), true, None);
        assert!(empty.ok, "{:?}", empty.errors);
    }

    #[test]
    fn detects_mutation_bad_hash_sequence_gap_and_unknown_version() {
        let (rows, checkpoint) = linked_rows(3);
        let mut changed = rows.clone();
        changed[1].status = "FAILURE".into();
        assert!(
            !verify_rows(
                &changed,
                &(checkpoint.sequence, checkpoint.hash.clone()),
                true,
                None
            )
            .ok
        );

        let mut changed_hash = rows.clone();
        changed_hash[0].hash.push('0');
        assert!(
            !verify_rows(
                &changed_hash,
                &(checkpoint.sequence, checkpoint.hash.clone()),
                true,
                None
            )
            .ok
        );

        let mut gap = rows.clone();
        gap.remove(1);
        assert!(
            !verify_rows(
                &gap,
                &(checkpoint.sequence, checkpoint.hash.clone()),
                true,
                None
            )
            .ok
        );

        let mut unknown = rows;
        unknown[0].hash_version = "v999".into();
        assert!(
            !verify_rows(
                &unknown,
                &(checkpoint.sequence, checkpoint.hash),
                true,
                None
            )
            .ok
        );
    }

    #[test]
    fn detects_previous_hash_and_checkpoint_mismatch_and_verifies_anchored_ranges() {
        let (rows, checkpoint) = linked_rows(3);
        let mut bad_link = rows.clone();
        bad_link[1].prev_hash = GENESIS.into();
        assert!(
            !verify_rows(
                &bad_link,
                &(checkpoint.sequence, checkpoint.hash.clone()),
                true,
                None
            )
            .ok
        );
        assert!(!verify_rows(&rows, &(2, checkpoint.hash.clone()), true, None).ok);

        let anchor = (rows[0].sequence, rows[0].hash.clone());
        let partial = verify_rows(
            &rows[1..],
            &(checkpoint.sequence, checkpoint.hash),
            false,
            Some(anchor),
        );
        assert!(partial.ok, "{:?}", partial.errors);
        assert!(!partial.complete_history);
    }

    #[tokio::test]
    async fn repository_errors_propagate_and_startup_fails_closed_on_bad_chain() {
        let (_, empty_checkpoint) = linked_rows(0);
        let mut unavailable = MemoryAuditRepository::new(Vec::new(), empty_checkpoint);
        unavailable.begin_error = true;
        assert!(verifier(unavailable).verify_at_startup().await.is_err());

        let (mut broken, checkpoint) = linked_rows(1);
        broken[0].hash.push('x');
        let corrupt = MemoryAuditRepository::new(broken, checkpoint);
        assert!(matches!(
            verifier(corrupt).verify_at_startup().await,
            Err(AppError::Conflict(_))
        ));

        let (rows, checkpoint) = linked_rows(1);
        let mut page_failure = MemoryAuditRepository::new(rows, checkpoint);
        page_failure.page_error = true;
        assert!(verifier(page_failure).verify_at_startup().await.is_err());
    }

    #[tokio::test]
    async fn startup_verification_checks_every_page_of_a_long_chain() {
        let (rows, checkpoint) = linked_rows(VERIFY_PAGE_SIZE as i64 + 1);
        let repository = MemoryAuditRepository::new(rows, checkpoint);
        verifier(repository).verify_at_startup().await.unwrap();
    }

    #[tokio::test]
    async fn verification_requires_acl_before_repository_access() {
        let (rows, checkpoint) = linked_rows(1);
        let repository = MemoryAuditRepository::new(rows, checkpoint);
        let use_case = verifier(repository.clone());
        assert!(matches!(
            use_case
                .execute(&ServiceId("unauthorized".into()), None, true)
                .await,
            Err(AppError::Forbidden)
        ));
        assert_eq!(repository.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn audit_log_reads_enforce_acl_validate_transport_bounds_and_propagate_db_errors() {
        let (rows, checkpoint) = linked_rows(1);
        let repository = MemoryAuditRepository::new(rows, checkpoint);
        let denied = ListAuditLogsUseCase::new(
            Arc::new(repository.clone()),
            Arc::new(CompiledAcl::default()),
        );
        assert!(matches!(
            denied
                .execute(&ServiceId("unauthorized".into()), None, None)
                .await,
            Err(AppError::Forbidden)
        ));
        assert_eq!(repository.calls.load(Ordering::SeqCst), 0);

        let mut acl = CompiledAcl::default();
        acl.actions.insert(
            "auditor".into(),
            [ControlAction::AuditRead].into_iter().collect(),
        );
        let allowed = ListAuditLogsUseCase::new(Arc::new(repository.clone()), Arc::new(acl));
        assert!(matches!(
            allowed
                .execute(&ServiceId("auditor".into()), None, Some(0))
                .await,
            Err(AppError::ValidationError(_))
        ));
        assert_eq!(repository.calls.load(Ordering::SeqCst), 0);

        let mut unavailable = repository.clone();
        unavailable.list_error = true;
        let read_error = ListAuditLogsUseCase::new(
            Arc::new(unavailable),
            Arc::new({
                let mut acl = CompiledAcl::default();
                acl.actions.insert(
                    "auditor".into(),
                    [ControlAction::AuditRead].into_iter().collect(),
                );
                acl
            }),
        );
        assert!(matches!(
            read_error
                .execute(&ServiceId("auditor".into()), None, None)
                .await,
            Err(AppError::DatabaseError(_, _))
        ));
    }
}
