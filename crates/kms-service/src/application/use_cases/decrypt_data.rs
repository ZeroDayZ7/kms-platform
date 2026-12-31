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
pub struct DecryptDataInput {
    pub caller_service: ServiceId,
    pub target_service: ServiceId,
    pub purpose: EncryptionPurpose,
    pub encrypted: EncryptedEnvelope,
}

pub struct DecryptDataUseCase<C, A>
where
    C: KmsCryptoService,
    A: crate::domain::audit::repository::AuditRepository,
{
    crypto: Arc<C>,
    audit_service: Arc<AuditService<A>>,
    acl_policy: Arc<CompiledAcl>,
}

impl<C, A> DecryptDataUseCase<C, A>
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
        input: DecryptDataInput,
    ) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
        if ctx.actor_id != input.caller_service
            || !authorize_crypto_operation(
                &self.acl_policy,
                &input.caller_service,
                &input.target_service,
                CryptoOperation::Decrypt,
            )
        {
            self.audit_service
                .record_access_denied_for_target(
                    ctx,
                    AuditAction::DecryptData,
                    &input.target_service,
                    "Crypto operation ACL denied",
                )
                .await?;
            return Err(crate::errors::AppError::Forbidden);
        }

        let binding = match input.purpose {
            EncryptionPurpose::ApplicationData => format!(
                "caller:{}:target:{}",
                input.caller_service.0, input.target_service.0
            ),
            EncryptionPurpose::WrappedDek => format!("service:{}", input.caller_service.0),
            _ => {
                return Err(crate::errors::AppError::ValidationError(
                    "This decrypt endpoint does not support the requested ciphertext purpose"
                        .into(),
                ));
            }
        };
        let context = CiphertextContext::new(input.purpose, binding);
        match self.crypto.decrypt(&input.encrypted, context).await {
            Ok(data) => {
                self.audit_service
                    .record_success_for_target(
                        ctx,
                        AuditAction::DecryptData,
                        &input.target_service,
                        Some(json!({
                            "ciphertext_length": input.encrypted.ciphertext.len(),
                            "master_key_version": input.encrypted.master_key_version,
                            "result": "ok"
                        })),
                    )
                    .await?;
                Ok(data)
            }
            Err(err) => {
                self.audit_service
                    .record_failure_for_target(
                        ctx,
                        AuditAction::DecryptData,
                        &input.target_service,
                        err.to_string(),
                    )
                    .await?;
                Err(crate::errors::AppError::crypto_error(err.to_string()))
            }
        }
    }
}
