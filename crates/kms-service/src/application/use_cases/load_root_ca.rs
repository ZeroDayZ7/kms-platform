use std::sync::Arc;

use serde_json::json;

use crate::{
    config::acl::{CompiledAcl, ControlAction, authorize_control_action},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            repository::AuditRepository,
            service::AuditService,
        },
        crypto::KmsCryptoService,
        keys::{
            models::ServiceId,
            repository::RootCaRepository,
            root_ca::{is_valid_ca_tag, validate_root_ca_record},
        },
    },
    errors::{AppError, AppResult},
};

#[derive(Debug, Clone)]
pub struct LoadRootCaInput {
    pub caller_service: ServiceId,
    pub ca_tag: String,
    /// An explicit envelope may be loaded by an authorized operator; otherwise resolve the
    /// active, unexpired record for `ca_tag` through the repository.
    pub encrypted_private_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadRootCaOutput;

pub struct LoadRootCaUseCase<R, A, C> {
    repository: Arc<R>,
    audit_service: Arc<AuditService<A>>,
    crypto_service: Arc<C>,
    acl: Arc<CompiledAcl>,
}

impl<R, A, C> LoadRootCaUseCase<R, A, C>
where
    R: RootCaRepository,
    A: AuditRepository,
    C: KmsCryptoService,
{
    pub fn new(
        repository: Arc<R>,
        audit_service: Arc<AuditService<A>>,
        crypto_service: Arc<C>,
        acl: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            repository,
            audit_service,
            crypto_service,
            acl,
        }
    }

    pub async fn execute(&self, input: LoadRootCaInput) -> AppResult<LoadRootCaOutput> {
        let context = RequestContext {
            operation_id: uuid::Uuid::now_v7().to_string(),
            nonce: None,
            actor_id: input.caller_service.clone(),
            ip: None,
            user_agent: None,
        };
        if !authorize_control_action(&self.acl, &input.caller_service, &ControlAction::CaLoad) {
            self.audit_service
                .record_access_denied(&context, AuditAction::CaLoad, "Administrative ACL denied")
                .await?;
            return Err(AppError::Forbidden);
        }
        if !is_valid_ca_tag(&input.ca_tag) {
            return Err(AppError::ValidationError("Invalid Root CA tag".into()));
        }

        self.audit_service
            .record_started(
                &context,
                AuditAction::CaLoad,
                Some(json!({"ca_tag": input.ca_tag})),
            )
            .await?;

        let record = match self.repository.active_by_tag(&input.ca_tag).await? {
            Some(record) => record,
            None => {
                self.record_failure(&context).await;
                return Err(AppError::NotFound("Loadable Root CA not found".into()));
            }
        };
        if let Err(error) = validate_root_ca_record(&record) {
            self.record_failure(&context).await;
            return Err(AppError::crypto_error(format!(
                "Root CA record validation failed: {error}"
            )));
        }
        let encrypted = match input.encrypted_private_key {
            Some(encrypted) if encrypted == record.encrypted_private_key => encrypted,
            Some(_) => {
                self.record_failure(&context).await;
                return Err(AppError::ValidationError(
                    "Explicit Root CA envelope does not match the active record".into(),
                ));
            }
            None => record.encrypted_private_key.clone(),
        };

        if let Err(error) = self
            .crypto_service
            .load_root_ca(&input.ca_tag, &encrypted, &record.certificate_pem)
            .await
        {
            self.record_failure(&context).await;
            return Err(error);
        }

        // Loading changes vHSM memory before the final audit append. If that append fails,
        // surface the failure explicitly; the durable Started event remains for reconciliation.
        if let Err(error) = self
            .audit_service
            .record_success(
                &context,
                AuditAction::CaLoad,
                Some(json!({"ca_tag": input.ca_tag})),
            )
            .await
        {
            tracing::error!(
                ?error,
                ca_tag = %input.ca_tag,
                operation_id = %context.operation_id,
                "vHSM loaded the Root CA, but completion audit could not be recorded"
            );
            return Err(error);
        }

        Ok(LoadRootCaOutput)
    }

    async fn record_failure(&self, context: &RequestContext) {
        if let Err(error) = self
            .audit_service
            .record_failure(
                context,
                AuditAction::CaLoad,
                "vHSM CA load did not return confirmed success".into(),
            )
            .await
        {
            tracing::error!(?error, operation_id = %context.operation_id, "Could not record Root CA load failure");
        }
    }
}
