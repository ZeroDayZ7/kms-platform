use std::sync::Arc;

use serde_json::json;

use crate::{
    config::acl::{ControlAction, authorize_control_action},
    domain::keys::root_ca::{is_valid_ca_tag, validate_root_ca_record},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            service::AuditService,
        },
        keys::{models::ServiceId, repository::RootCaRepository},
    },
    errors::{AppError, AppResult},
    server::state::AppState,
};

#[derive(Debug, Clone)]
pub struct SignIntermediateCaInput {
    pub caller_service: ServiceId,
    pub ca_tag: String,
    pub csr_pem: String,
    pub validity_seconds: u32,
}

#[derive(Debug, Clone)]
pub struct SignIntermediateCaOutput {
    pub certificate_pem: String,
    pub root_certificate_pem: String,
}

pub struct SignIntermediateCaUseCase<A>
where
    A: crate::domain::audit::repository::AuditRepository,
{
    audit_service: Arc<AuditService<A>>,
}

impl<A> SignIntermediateCaUseCase<A>
where
    A: crate::domain::audit::repository::AuditRepository,
{
    pub fn new(audit_service: Arc<AuditService<A>>) -> Self {
        Self { audit_service }
    }

    pub async fn execute(
        &self,
        state: &AppState,
        input: SignIntermediateCaInput,
    ) -> AppResult<SignIntermediateCaOutput> {
        let caller = &input.caller_service;
        let context = RequestContext {
            operation_id: uuid::Uuid::now_v7().to_string(),
            nonce: None,
            actor_id: caller.clone(),
            ip: None,
            user_agent: None,
        };

        if !authorize_control_action(
            &state.settings.acl.compile(),
            caller,
            &ControlAction::CaSignIntermediate,
        ) {
            self.audit_service
                .record_access_denied(
                    &context,
                    AuditAction::CaSignIntermediate,
                    "ACL policy violation for CA_SIGN_INTERMEDIATE",
                )
                .await?;

            return Err(AppError::Forbidden);
        }
        if !is_valid_ca_tag(&input.ca_tag) {
            return Err(AppError::ValidationError("Invalid Root CA tag".into()));
        }

        self.audit_service
            .record_started(
                &context,
                AuditAction::CaSignIntermediate,
                Some(json!({
                    "ca_tag": input.ca_tag,
                    "validity_seconds": input.validity_seconds,
                    "csr_pem_len": input.csr_pem.len(),
                })),
            )
            .await?;

        let root_ca = match state.root_ca_repo.active_by_tag(&input.ca_tag).await? {
            Some(record) => record,
            None => {
                self.audit_service
                    .record_failure(
                        &context,
                        AuditAction::CaSignIntermediate,
                        "No active Root CA record exists for the requested tag".into(),
                    )
                    .await?;
                return Err(AppError::NotFound("Active Root CA not found".into()));
            }
        };
        if let Err(error) = validate_root_ca_record(&root_ca) {
            self.audit_service
                .record_failure(
                    &context,
                    AuditAction::CaSignIntermediate,
                    "Active Root CA certificate metadata validation failed".into(),
                )
                .await?;
            return Err(AppError::crypto_error(format!(
                "Root CA record validation failed: {error}"
            )));
        }

        let req = kms_core::hsm::protocol::HsmRequest::SignIntermediateCa {
            ca_tag: input.ca_tag.clone(),
            csr_pem: input.csr_pem.clone(),
            root_certificate_pem: root_ca.certificate_pem.clone(),
            validity_seconds: input.validity_seconds,
        };

        let response = match crate::hsm::client::send_hsm_request(
            &state.settings.crypto.hsm_socket_path,
            &req,
            None,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                self.audit_service
                    .record_failure(
                        &context,
                        AuditAction::CaSignIntermediate,
                        "vHSM signing request failed".into(),
                    )
                    .await?;
                return Err(error);
            }
        };

        match response {
            kms_core::hsm::protocol::HsmResponse::SignedIntermediate { certificate_pem } => {
                self.audit_service
                    .record_success(
                        &context,
                        AuditAction::CaSignIntermediate,
                        Some(json!({
                            "ca_tag": input.ca_tag,
                            "validity_seconds": input.validity_seconds,
                            "csr_pem_len": input.csr_pem.len(),
                            "certificate_pem_len": certificate_pem.len(),
                        })),
                    )
                    .await?;

                Ok(SignIntermediateCaOutput {
                    certificate_pem,
                    root_certificate_pem: root_ca.certificate_pem,
                })
            }
            kms_core::hsm::protocol::HsmResponse::Error { .. } => {
                self.audit_service
                    .record_failure(
                        &context,
                        AuditAction::CaSignIntermediate,
                        "vHSM rejected CA signing request".into(),
                    )
                    .await?;

                Err(AppError::CryptoError("CA signing failed".into(), None))
            }
            _other => {
                self.audit_service
                    .record_failure(
                        &context,
                        AuditAction::CaSignIntermediate,
                        "Unexpected vHSM response for CA signing".into(),
                    )
                    .await?;

                Err(AppError::CryptoError("CA signing failed".into(), None))
            }
        }
    }
}
