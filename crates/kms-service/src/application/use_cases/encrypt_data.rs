use std::sync::Arc;

use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};
use serde_json::json;

use crate::{
    config::acl::{CompiledAcl, CryptoOperation, authorize_crypto_operation},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            service::AuditService,
        },
        crypto::{EncryptedEnvelope, KmsCryptoService},
        keys::models::ServiceId,
    },
    errors::AppResult,
};

#[derive(Debug, Clone)]
pub struct EncryptDataInput {
    pub caller_service: ServiceId,
    pub target_service: ServiceId,
    pub plaintext: Vec<u8>,
}

pub struct EncryptDataUseCase<C, A>
where
    C: KmsCryptoService,
    A: crate::domain::audit::repository::AuditRepository,
{
    crypto: Arc<C>,
    audit_service: Arc<AuditService<A>>,
    acl_policy: Arc<CompiledAcl>,
}

impl<C, A> EncryptDataUseCase<C, A>
where
    C: KmsCryptoService,
    A: crate::domain::audit::repository::AuditRepository,
{
    pub fn new(
        crypto: Arc<C>,
        audit_service: Arc<AuditService<A>>,
        acl_policy: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            crypto,
            audit_service,
            acl_policy,
        }
    }

    pub async fn execute(
        &self,
        ctx: &RequestContext,
        input: EncryptDataInput,
    ) -> AppResult<EncryptedEnvelope> {
        if ctx.actor_id != input.caller_service
            || !authorize_crypto_operation(
                &self.acl_policy,
                &input.caller_service,
                &input.target_service,
                CryptoOperation::Encrypt,
            )
        {
            self.audit_service
                .record_access_denied_for_target(
                    ctx,
                    AuditAction::EncryptData,
                    &input.target_service,
                    "Crypto operation ACL denied",
                )
                .await?;
            return Err(crate::errors::AppError::Forbidden);
        }

        let context = CiphertextContext::new(
            EncryptionPurpose::ApplicationData,
            format!(
                "caller:{}:target:{}",
                input.caller_service.0, input.target_service.0
            ),
        );
        match self.crypto.encrypt(&input.plaintext, context).await {
            Ok(data) => {
                self.audit_service
                    .record_success_for_target(
                        ctx,
                        AuditAction::EncryptData,
                        &input.target_service,
                        Some(json!({
                            "plaintext_length": input.plaintext.len(),
                            "result": "ok",
                            "master_key_version": data.master_key_version
                        })),
                    )
                    .await?;
                Ok(data)
            }
            Err(err) => {
                self.audit_service
                    .record_failure_for_target(
                        ctx,
                        AuditAction::EncryptData,
                        &input.target_service,
                        err.to_string(),
                    )
                    .await?;
                Err(crate::errors::AppError::crypto_error(err.to_string()))
            }
        }
    }
}
