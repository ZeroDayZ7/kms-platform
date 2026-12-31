use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::application::use_cases::{MasterKeyActivationDetails, RegisterMasterKeyActivationInput};
use crate::errors::AppError;
use crate::server::extractors::authenticated_service::AuthenticatedService;
use crate::server::state::AppState;
use kms_core::keyring_manifest::KeyringManifest;

#[derive(Deserialize, Serialize)]
pub struct CeremonyRequest {
    pub operation: String,
    pub ceremony_id: Option<Uuid>,
    pub algorithm: Option<String>,
    pub status: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub keyring_manifest: KeyringManifest,
}

pub async fn register_ceremony_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    Json(payload): Json<CeremonyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let ceremony_id = required_ceremony_id(payload.ceremony_id)?;
    let details = MasterKeyActivationDetails {
        operation: payload.operation,
        ceremony_id: payload.ceremony_id,
        algorithm: payload.algorithm,
        status: payload.status,
        metadata: payload.metadata,
    };
    let result = state
        .use_cases
        .register_master_key_activation
        .execute(RegisterMasterKeyActivationInput {
            caller_service: caller,
            ceremony_id,
            details,
            keyring_manifest: payload.keyring_manifest,
        })
        .await
        .map_err(map_activation_error)?;

    let response = if result.already_recorded {
        serde_json::json!({
            "ceremony_id": result.ceremony_id,
            "already_recorded": true
        })
    } else {
        serde_json::json!({"ceremony_id": result.ceremony_id})
    };
    Ok(Json(response))
}

fn required_ceremony_id(ceremony_id: Option<Uuid>) -> Result<Uuid, (StatusCode, String)> {
    ceremony_id.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "ceremony_id is required for an activation audit".into(),
        )
    })
}

fn map_activation_error(error: AppError) -> (StatusCode, String) {
    match error {
        AppError::Forbidden => (StatusCode::FORBIDDEN, "forbidden".into()),
        AppError::ValidationError(message) => (StatusCode::BAD_REQUEST, message),
        AppError::SerializationError(_) => {
            (StatusCode::BAD_REQUEST, "invalid ceremony payload".into())
        }
        AppError::Conflict(_) => (
            StatusCode::CONFLICT,
            "Master Key activation state mismatch".into(),
        ),
        AppError::HsmError(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Master Key state unavailable".into(),
        ),
        AppError::CryptoError(_, _) | AppError::RuntimeError(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Master Key state unavailable".into(),
        ),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "operation failed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_application_errors_map_to_expected_http_statuses() {
        assert_eq!(
            map_activation_error(AppError::Forbidden).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            map_activation_error(AppError::ValidationError("invalid".into())).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            map_activation_error(AppError::Conflict("mismatch".into())).0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            map_activation_error(AppError::database_error("unavailable")).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            map_activation_error(AppError::crypto_error("vHSM is not ready")).0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            map_activation_error(AppError::RuntimeError("vHSM timeout".into())).0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn activation_requires_a_ceremony_id_in_the_transport_request() {
        assert_eq!(
            required_ceremony_id(None).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        let ceremony_id = Uuid::now_v7();
        assert_eq!(
            required_ceremony_id(Some(ceremony_id)).unwrap(),
            ceremony_id
        );
    }
}
