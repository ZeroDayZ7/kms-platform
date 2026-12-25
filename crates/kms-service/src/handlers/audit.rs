use axum::{Json, extract::State};
use serde::Deserialize;

use crate::{
    application::use_cases::{AuditLogsPage, AuditVerificationReport},
    errors::AppResult,
    server::{extractors::authenticated_service::AuthenticatedService, state::AppState},
};

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    pub limit: Option<usize>,
    pub full: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub before_sequence: Option<i64>,
    pub limit: Option<usize>,
}

pub async fn verify_audit_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    axum::extract::Query(query): axum::extract::Query<VerifyQuery>,
) -> AppResult<Json<AuditVerificationReport>> {
    let report = state
        .use_cases
        .verify_audit
        .execute(&caller, query.limit, query.full.unwrap_or(false))
        .await?;
    Ok(Json(report))
}

pub async fn audit_logs_handler(
    State(state): State<AppState>,
    AuthenticatedService(caller): AuthenticatedService,
    axum::extract::Query(query): axum::extract::Query<AuditLogsQuery>,
) -> AppResult<Json<AuditLogsPage>> {
    let page = state
        .use_cases
        .list_audit_logs
        .execute(&caller, query.before_sequence, query.limit)
        .await?;
    Ok(Json(page))
}
