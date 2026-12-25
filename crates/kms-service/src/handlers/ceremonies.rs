use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::config::acl::{CompiledAcl, ControlAction, authorize_control_action};
use crate::domain::audit::models::{AuditAction, RequestContext};
use crate::domain::crypto::KmsCryptoService;
use crate::server::extractors::authenticated_service::AuthenticatedService;
use crate::server::state::AppState;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
use kms_core::audit::{self as core_audit, AuditHashVersion};
use kms_db::repositories::{AuditInsert, AuditQueries};

fn may_record_master_key_activation(
    acl: &CompiledAcl,
    caller: &crate::domain::keys::models::ServiceId,
) -> bool {
    authorize_control_action(acl, caller, &ControlAction::MasterKeyActivate)
}

async fn invalidate_key_cache_after_activation(state: &AppState, ceremony_id: Uuid) {
    state.key_cache.clear();
    if let Some(redis) = &state.redis_manager {
        let event = format!("master-key-activated:{ceremony_id}");
        if let Err(error) = redis.publish_key_cache_invalidation(&event).await {
            tracing::warn!(?error, %ceremony_id, "Master Key activation was audited, but cache invalidation publication failed");
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct CeremonyRequest {
    pub operation: String,
    pub ceremony_id: Option<Uuid>,
    pub algorithm: Option<String>,
    pub status: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

pub async fn register_ceremony_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<CeremonyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // This endpoint is only for the master-key activation record. It is not a
    // general-purpose audit append API.
    let ceremony_id = payload.ceremony_id.unwrap_or_else(Uuid::now_v7);
    let context = RequestContext {
        operation_id: ceremony_id.to_string(),
        nonce: None,
        actor_id: caller.clone(),
        ip: None,
        user_agent: None,
    };
    if !may_record_master_key_activation(&state.settings.acl.compile(), &caller) {
        if state
            .audit_service
            .record_access_denied(
                &context,
                AuditAction::AdminOperationDenied,
                "Administrative ACL denied",
            )
            .await
            .is_err()
        {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "operation failed".into()));
        }
        return Err((StatusCode::FORBIDDEN, "forbidden".into()));
    }
    if payload.operation != "MasterKeyActivated" {
        return Err((
            StatusCode::BAD_REQUEST,
            "unsupported ceremony operation".into(),
        ));
    }
    if payload.status.as_deref().unwrap_or("SUCCESS") != "SUCCESS" {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid ceremony event status".into(),
        ));
    }
    let declared_master_key_version = payload
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("key_version"))
        .and_then(serde_json::Value::as_i64)
        .and_then(|version| i32::try_from(version).ok())
        .filter(|version| *version > 0)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid Master Key activation metadata".into(),
            )
        })?;
    let active_master_key_version = state
        .crypto_service
        .current_master_key_version()
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Master Key state unavailable".into(),
            )
        })?;
    if declared_master_key_version != active_master_key_version {
        return Err((
            StatusCode::CONFLICT,
            "Master Key activation state mismatch".into(),
        ));
    }

    let event_status = "SUCCESS";
    let manifest = serde_json::to_vec(&payload)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid payload: {}", e)))?;

    let mut tx: Transaction<'_, Postgres> = state.db.begin().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("db begin error: {}", e),
        )
    })?;

    // Append an audit log entry representing the ceremony
    AuditQueries::lock_audit_chain_tx(&mut tx)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("lock audit chain: {}", e),
            )
        })?;

    let already_recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE operation_id = $1 AND action = $2)",
    )
    .bind(ceremony_id.to_string())
    .bind(&payload.operation)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("audit dedupe lookup: {e}"),
        )
    })?;
    if already_recorded {
        tx.commit()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("tx commit: {e}")))?;
        invalidate_key_cache_after_activation(&state, ceremony_id).await;
        return Ok(Json(
            serde_json::json!({"ceremony_id": ceremony_id, "already_recorded": true}),
        ));
    }

    let prev_hash = AuditQueries::latest_hash_tx(&mut tx)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("latest_hash: {}", e),
            )
        })?
        .unwrap_or_default();

    let metadata_str = match std::str::from_utf8(manifest.as_slice()) {
        Ok(s) => s.to_string(),
        Err(_) => BASE64_ENGINE.encode(manifest.as_slice()),
    };

    let audit_id = uuid::Uuid::new_v4();
    let now = chrono::Utc::now();

    let algorithm_name = payload
        .algorithm
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("ECDSA_P256");

    let hash = core_audit::compute_audit_hash(&core_audit::AuditHashInput {
        id: &audit_id.to_string(),
        caller_service: &caller.0,
        target_service: "keyring",
        action: &payload.operation,
        algorithm: algorithm_name,
        status: event_status,
        reason: None,
        prev_hash: &prev_hash,
        timestamp: &now,
        request_id: None,
        operation_id: Some(&ceremony_id.to_string()),
        target_id: None,
        metadata: Some(&metadata_str),
        hash_version: AuditHashVersion::CURRENT,
    });

    let audit_row = AuditInsert {
        id: audit_id,
        caller_service: caller.0.clone(),
        target_service: "keyring".to_string(),
        action: payload.operation.clone(),
        algorithm: algorithm_name.to_string(),
        status: event_status.to_string(),
        reason: None,
        prev_hash: prev_hash.clone(),
        hash,
        signature: Some(Vec::new()),
        request_id: None,
        operation_id: Some(ceremony_id.to_string()),
        target_id: None,
        metadata: Some(metadata_str),
        created_at: now,
    };

    AuditQueries::insert_tx(&mut tx, audit_row)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("insert audit: {}", e),
            )
        })?;

    tx.commit().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("tx commit: {}", e),
        )
    })?;

    // The durable audit row is authoritative; Redis publication is only a fast
    // notification and is repaired by cache reconciliation if it is lost.
    invalidate_key_cache_after_activation(&state, ceremony_id).await;

    Ok(Json(serde_json::json!({"ceremony_id": ceremony_id})))
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn master_key_activation_requires_its_dedicated_control_action() {
        let caller = crate::domain::keys::models::ServiceId("service-a".into());
        let hmac_only = CompiledAcl::default();
        let other_admin_action = CompiledAcl {
            actions: HashMap::from([(
                caller.0.clone(),
                [ControlAction::AuditRead]
                    .into_iter()
                    .collect::<HashSet<_>>(),
            )]),
            ..CompiledAcl::default()
        };
        let explicit_grant = CompiledAcl {
            actions: HashMap::from([(
                caller.0.clone(),
                [ControlAction::MasterKeyActivate]
                    .into_iter()
                    .collect::<HashSet<_>>(),
            )]),
            ..CompiledAcl::default()
        };

        assert!(!may_record_master_key_activation(&hmac_only, &caller));
        assert!(!may_record_master_key_activation(
            &other_admin_action,
            &caller
        ));
        assert!(may_record_master_key_activation(&explicit_grant, &caller));
    }
}
