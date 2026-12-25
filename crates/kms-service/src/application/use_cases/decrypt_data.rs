use std::sync::Arc;

use serde_json::json;

use crate::{
    config::acl::{CompiledAcl, CryptoOperation, authorize_crypto_operation},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            service::AuditService,
        },
        crypto::{EncryptedPrivateKey, KmsCryptoService},
        keys::models::ServiceId,
    },
    errors::AppResult,
};

#[derive(Debug, Clone)]
pub struct DecryptDataInput {
    pub caller_service: ServiceId,
    pub target_service: ServiceId,
    pub encrypted: EncryptedPrivateKey,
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
    ) -> AppResult<Vec<u8>> {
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

        match self.crypto.decrypt_private_key(&input.encrypted).await {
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
