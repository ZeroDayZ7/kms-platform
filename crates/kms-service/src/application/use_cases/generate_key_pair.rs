use chrono::Utc;
use std::sync::Arc;

use serde_json::json;

use crate::{
    config::acl::{CompiledAcl, ControlAction, authorize_control_action},
    domain::{
        audit::{
            models::{AuditAction, AuditLog, AuditStatus, RequestContext},
            service::AuditService,
        },
        crypto::{KmsCryptoService, key_material_context},
        keys::{
            models::{KeyAlgorithm, KeyPairEntity, KeyPurpose, ServiceId},
            repository::KeyRepository,
        },
    },
    errors::{AppError, AppResult},
};

pub struct GenerateKeyPairInput {
    pub caller_service: ServiceId,
    pub service_id: ServiceId,
    pub algorithm: KeyAlgorithm,
    pub purpose: KeyPurpose,
}

fn may_generate_or_rotate_for(acl: &CompiledAcl, caller: &ServiceId, target: &ServiceId) -> bool {
    authorize_control_action(acl, caller, &ControlAction::GenerateKeys)
        || authorize_control_action(acl, caller, &ControlAction::RotateAllKeys)
        || (caller == target
            && authorize_control_action(acl, caller, &ControlAction::RotateOwnKeys))
}

fn may_replace_existing_key(acl: &CompiledAcl, caller: &ServiceId, target: &ServiceId) -> bool {
    authorize_control_action(acl, caller, &ControlAction::RotateAllKeys)
        || (caller == target
            && authorize_control_action(acl, caller, &ControlAction::RotateOwnKeys))
}

pub struct GenerateKeyPairUseCase<R, A> {
    key_repo: Arc<R>,
    audit_service: Arc<AuditService<A>>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    acl_policy: Arc<CompiledAcl>,
}

impl<R, A> GenerateKeyPairUseCase<R, A>
where
    R: KeyRepository,
    A: crate::domain::audit::repository::AuditRepository,
{
    pub fn new(
        key_repo: Arc<R>,
        audit_service: Arc<AuditService<A>>,
        crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
        acl_policy: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            key_repo,
            audit_service,
            crypto_service,
            acl_policy,
        }
    }

    pub async fn execute(
        &self,
        ctx: &RequestContext,
        input: GenerateKeyPairInput,
    ) -> AppResult<KeyPairEntity> {
        if !may_generate_or_rotate_for(&self.acl_policy, &input.caller_service, &input.service_id) {
            self.audit_service
                .record_access_denied(
                    ctx,
                    AuditAction::GenerateKey,
                    "ACL Policy Violation for GenerateKey",
                )
                .await?;
            return Err(AppError::Unauthorized);
        }

        let current_key = self
            .key_repo
            .get_active_key(&input.service_id, input.algorithm)
            .await?;

        if current_key.is_some()
            && !may_replace_existing_key(&self.acl_policy, &input.caller_service, &input.service_id)
        {
            self.audit_service
                .record_access_denied(
                    ctx,
                    AuditAction::GenerateKey,
                    "ACL policy does not permit replacing an existing key",
                )
                .await?;
            return Err(AppError::Unauthorized);
        }

        let replacing_existing = current_key.is_some();
        let version = match current_key {
            Some(ref key) => key.version + 1,
            None => 1,
        };

        let generated_pair = match input.algorithm {
            KeyAlgorithm::Ed25519 => self.crypto_service.generate_ed25519_keypair()?,
            KeyAlgorithm::X25519 => self.crypto_service.generate_x25519_keypair()?,
            KeyAlgorithm::AES256GCM | KeyAlgorithm::HmacSha256 => {
                self.crypto_service.generate_symmetric_key()?
            }
            KeyAlgorithm::EcdsaP256 => {
                return Err(AppError::ValidationError(
                    "ECDSA_P256 is not supported for in-process key generation".to_string(),
                ));
            }
        };

        let public_key_pem = generated_pair.public_key_pem.clone();

        // DODANO: .await
        let encrypted_private_key = self
            .crypto_service
            .encrypt(
                generated_pair.private_key_bytes.as_bytes(),
                key_material_context(&input.service_id.0, input.algorithm, version),
            )
            .await?;

        let target_service = input.service_id.clone();
        let entity = KeyPairEntity {
            id: uuid::Uuid::now_v7(),
            service_id: target_service.clone(),
            algorithm: input.algorithm,
            purpose: input.purpose,
            public_key_pem,
            encrypted_private_key,
            version,
            status: crate::domain::keys::models::KeyStatus::Active,
            created_at: Utc::now(),
            expires_at: None,
        };

        let audit = AuditLog::new(
            uuid::Uuid::now_v7(),
            input.caller_service.clone(),
            target_service,
            AuditAction::GenerateKey,
            input.algorithm,
            AuditStatus::Success,
            None,
            Some(ctx.operation_id.clone()),
            Some(ctx.operation_id.clone()),
            Some(entity.id.to_string()),
            Some(
                json!({
                    "target_service": entity.service_id.0,
                    "algorithm": input.algorithm,
                    "key_id": entity.id,
                    "version": entity.version,
                    "purpose": input.purpose
                })
                .to_string(),
            ),
            Utc::now(),
        );
        self.key_repo
            .save_key_with_audit(&entity, replacing_existing, audit)
            .await?;

        Ok(entity)
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    fn acl(caller: &str, actions: &[ControlAction]) -> CompiledAcl {
        CompiledAcl {
            actions: HashMap::from([(
                caller.to_string(),
                actions.iter().cloned().collect::<HashSet<_>>(),
            )]),
            ..CompiledAcl::default()
        }
    }

    #[test]
    fn rotate_own_keys_is_scoped_to_the_authenticated_service() {
        let caller = ServiceId("service-a".into());
        let target = ServiceId("service-b".into());
        let policy = acl("service-a", &[ControlAction::RotateOwnKeys]);

        assert!(may_generate_or_rotate_for(&policy, &caller, &caller));
        assert!(!may_generate_or_rotate_for(&policy, &caller, &target));
        assert!(!may_replace_existing_key(&policy, &caller, &target));
    }

    #[test]
    fn generating_a_new_key_does_not_authorize_replacing_an_existing_key() {
        let caller = ServiceId("service-a".into());
        let policy = acl("service-a", &[ControlAction::GenerateKeys]);

        assert!(may_generate_or_rotate_for(
            &policy,
            &caller,
            &ServiceId("service-b".into())
        ));
        assert!(!may_replace_existing_key(
            &policy,
            &caller,
            &ServiceId("service-b".into())
        ));
    }
}
