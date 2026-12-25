use axum::{Json, extract::State};
use serde::Deserialize;

use crate::application::use_cases::init_root_ca::{
    InitRootCaInput, execute as init_root_ca_execute,
};
use crate::config::acl::{ControlAction, authorize_control_action};
use crate::domain::audit::models::{AuditAction, RequestContext};
use crate::errors::AppError;
use crate::server::extractors::authenticated_service::AuthenticatedService;
use crate::server::state::AppState;

#[derive(Deserialize)]
pub struct LoadCaRequest {
    pub ca_tag: String,
    pub encrypted_private_key_b64: Option<String>,
}

#[derive(Deserialize)]
pub struct SignIntermediateRequest {
    pub ca_tag: String,
    pub csr_pem: String,
    pub validity_days: u32,
}

pub async fn post_ca_load(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<LoadCaRequest>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let context = RequestContext {
        operation_id: uuid::Uuid::now_v7().to_string(),
        nonce: None,
        actor_id: caller.clone(),
        ip: None,
        user_agent: None,
    };
    if !authorize_control_action(
        &state.settings.acl.compile(),
        &caller,
        &ControlAction::CaLoad,
    ) {
        if state
            .audit_service
            .record_access_denied(&context, AuditAction::CaLoad, "Administrative ACL denied")
            .await
            .is_err()
        {
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            ));
        }
        return Err((axum::http::StatusCode::FORBIDDEN, "forbidden".into()));
    }
    let socket = &state.settings.crypto.hsm_socket_path;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
    // Determine encrypted blob: prefer provided payload, otherwise fetch from DB
    let encrypted: Vec<u8> = if let Some(ref b64) = payload.encrypted_private_key_b64 {
        BASE64_ENGINE.decode(b64).map_err(|e| {
            (
                axum::http::StatusCode::BAD_REQUEST,
                format!("invalid base64: {}", e),
            )
        })?
    } else {
        // Fetch from DB
        match kms_db::repositories::RootCaQueries::fetch_active_by_tag(&state.db, &payload.ca_tag)
            .await
            .map_err(|e| {
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    format!("db error: {}", e),
                )
            })? {
            Some(row) => row.encrypted_private_key,
            None => {
                return Err((
                    axum::http::StatusCode::NOT_FOUND,
                    format!("root CA not found for tag '{}'", payload.ca_tag),
                ));
            }
        }
    };

    state
        .audit_service
        .record_started(
            &context,
            AuditAction::CaLoad,
            Some(serde_json::json!({"ca_tag": payload.ca_tag})),
        )
        .await
        .map_err(|_| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            )
        })?;

    if let Err(error) =
        crate::hsm::client::load_root_ca(socket, &payload.ca_tag, &encrypted, None).await
    {
        let _ = state
            .audit_service
            .record_failure(
                &context,
                AuditAction::CaLoad,
                "vHSM rejected CA load".into(),
            )
            .await;
        tracing::error!(?error, ca_tag = %payload.ca_tag, "vHSM CA load failed");
        return Err((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "operation failed".into(),
        ));
    }

    state
        .audit_service
        .record_success(
            &context,
            AuditAction::CaLoad,
            Some(serde_json::json!({"ca_tag": payload.ca_tag})),
        )
        .await
        .map_err(|_| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            )
        })?;

    Ok(Json(serde_json::json!({"status": "loaded"})))
}

#[derive(Deserialize)]
pub struct CaInitRequest {
    pub ca_tag: String,
    pub algorithm: Option<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub metadata: Option<serde_json::Value>,
}

pub async fn post_ca_init(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<CaInitRequest>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let operation_id = uuid::Uuid::now_v7();
    let context = RequestContext {
        operation_id: operation_id.to_string(),
        nonce: None,
        actor_id: caller.clone(),
        ip: None,
        user_agent: None,
    };
    if !authorize_control_action(
        &state.settings.acl.compile(),
        &caller,
        &ControlAction::CaInitialize,
    ) {
        if state
            .audit_service
            .record_access_denied(
                &context,
                AuditAction::CaInitialize,
                "Administrative ACL denied",
            )
            .await
            .is_err()
        {
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            ));
        }
        return Err((axum::http::StatusCode::FORBIDDEN, "forbidden".into()));
    }

    let algorithm = payload
        .algorithm
        .clone()
        .unwrap_or_else(|| "ECDSA_P256".to_string());
    if algorithm != "ECDSA_P256" {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            "unsupported CA algorithm".into(),
        ));
    }
    match kms_db::repositories::RootCaQueries::exists_by_tag(&state.db, &payload.ca_tag).await {
        Ok(true) => {
            return Err((
                axum::http::StatusCode::CONFLICT,
                "root CA already exists".into(),
            ));
        }
        Ok(false) => {}
        Err(error) => {
            tracing::error!(?error, "CA existence check failed");
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            ));
        }
    }

    state
        .audit_service
        .record_started(
            &context,
            AuditAction::CaInitialize,
            Some(serde_json::json!({"ca_tag": payload.ca_tag, "algorithm": algorithm})),
        )
        .await
        .map_err(|_| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            )
        })?;

    let (encrypted_private_key, public_key, _master_key_version, generated_algorithm, certificate) =
        match kms_core::hsm::client::generate_root_ca_via_hsm(
            &state.settings.crypto.hsm_socket_path,
            &algorithm,
            None,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => {
                tracing::error!(?error, ca_tag = %payload.ca_tag, "vHSM CA generation failed");
                let _ = state
                    .audit_service
                    .record_failure(
                        &context,
                        AuditAction::CaInitialize,
                        "vHSM CA generation failed".into(),
                    )
                    .await;
                return Err((
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "operation failed".into(),
                ));
            }
        };
    let certificate_pem = match certificate {
        Some(certificate) => certificate,
        None => {
            let _ = state
                .audit_service
                .record_failure(
                    &context,
                    AuditAction::CaInitialize,
                    "vHSM did not return a CA certificate".into(),
                )
                .await;
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "operation failed".into(),
            ));
        }
    };
    let serial = uuid::Uuid::now_v7().to_string();
    let status = "ACTIVE".to_string();
    let expires_at = payload
        .expires_at
        .or_else(|| Some(chrono::Utc::now() + chrono::Duration::days(365 * 20)));

    let input = InitRootCaInput {
        caller_service: caller,
        operation_id,
        ca_tag: payload.ca_tag.clone(),
        algorithm: generated_algorithm,
        public_key: public_key.to_vec(),
        encrypted_private_key: encrypted_private_key.to_vec(),
        certificate_pem,
        serial,
        status,
        expires_at,
        metadata: payload.metadata.clone(),
    };

    match init_root_ca_execute(&state, input).await {
        Ok(output) => Ok(Json(
            serde_json::json!({"root_ca_id": output.root_ca_id, "ceremony_id": output.ceremony_id}),
        )),
        Err(error) => {
            let _ = state
                .audit_service
                .record_failure(
                    &context,
                    AuditAction::CaInitialize,
                    "Root CA database commit failed after vHSM generation".into(),
                )
                .await;
            match error {
                AppError::ValidationError(message) => {
                    Err((axum::http::StatusCode::CONFLICT, message))
                }
                _ => Err((
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "operation failed".into(),
                )),
            }
        }
    }
}

pub async fn post_sign_intermediate(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<SignIntermediateRequest>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let use_case =
        crate::application::use_cases::sign_intermediate_ca::SignIntermediateCaUseCase::new(
            state.audit_service.clone(),
        );
    match use_case
        .execute(
            &state,
            crate::application::use_cases::sign_intermediate_ca::SignIntermediateCaInput {
                caller_service: caller,
                ca_tag: payload.ca_tag,
                csr_pem: payload.csr_pem,
                validity_days: payload.validity_days,
            },
        )
        .await
    {
        Ok(output) => Ok(Json(
            serde_json::json!({"status": "ok", "certificate_pem": output.certificate_pem}),
        )),
        Err(AppError::Forbidden | AppError::Unauthorized) => {
            Err((axum::http::StatusCode::FORBIDDEN, "forbidden".into()))
        }
        Err(_) => Err((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "operation failed".into(),
        )),
    }
}
