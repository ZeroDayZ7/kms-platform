use axum::{Json, extract::State};
use serde::Deserialize;

use crate::application::use_cases::{InitRootCaInput, LoadRootCaInput};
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

fn map_ca_error(error: AppError) -> (axum::http::StatusCode, String) {
    use axum::http::StatusCode;
    match error {
        AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".into()),
        AppError::Forbidden => (StatusCode::FORBIDDEN, "forbidden".into()),
        AppError::NotFound(_) => (StatusCode::NOT_FOUND, "root CA not found".into()),
        AppError::Conflict(_) => (StatusCode::CONFLICT, "root CA already exists".into()),
        AppError::ValidationError(_) | AppError::SerializationError(_) => {
            (StatusCode::BAD_REQUEST, "invalid CA request".into())
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "operation failed".into()),
    }
}

pub async fn post_ca_load(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<LoadCaRequest>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
    let encrypted_private_key = payload
        .encrypted_private_key_b64
        .map(|value| {
            BASE64_ENGINE.decode(value).map_err(|error| {
                (
                    axum::http::StatusCode::BAD_REQUEST,
                    format!("invalid base64: {error}"),
                )
            })
        })
        .transpose()?;
    state
        .use_cases
        .load_root_ca
        .execute(LoadRootCaInput {
            caller_service: caller,
            ca_tag: payload.ca_tag,
            encrypted_private_key,
        })
        .await
        .map_err(map_ca_error)?;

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
    let output = state
        .use_cases
        .init_root_ca
        .execute(InitRootCaInput {
            caller_service: caller,
            operation_id: uuid::Uuid::now_v7(),
            ca_tag: payload.ca_tag,
            algorithm: payload.algorithm,
            expires_at: payload.expires_at,
            metadata: payload.metadata,
        })
        .await
        .map_err(map_ca_error)?;

    Ok(Json(serde_json::json!({
        "root_ca_id": output.root_ca_id,
        "ceremony_id": output.ceremony_id
    })))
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
                validity_seconds: payload.validity_days.saturating_mul(86_400),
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
