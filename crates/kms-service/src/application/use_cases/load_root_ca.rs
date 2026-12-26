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
        keys::{models::ServiceId, repository::RootCaRepository},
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
        if input.ca_tag.trim().is_empty() {
            return Err(AppError::ValidationError("CA tag must not be empty".into()));
        }

        let encrypted = match input.encrypted_private_key {
            Some(encrypted) => encrypted,
            None => {
                self.repository
                    .loadable_private_key_by_tag(&input.ca_tag)
                    .await?
                    .ok_or_else(|| AppError::NotFound("Loadable Root CA not found".into()))?
                    .encrypted_private_key
            }
        };

        self.audit_service
            .record_started(
                &context,
                AuditAction::CaLoad,
                Some(json!({"ca_tag": input.ca_tag})),
            )
            .await?;

        if let Err(error) = self
            .crypto_service
            .load_root_ca(&input.ca_tag, &encrypted)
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
