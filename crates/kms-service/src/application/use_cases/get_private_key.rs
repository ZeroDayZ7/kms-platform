// src/application/use_cases/get_private_key.rs
use std::sync::Arc;

use serde_json::json;

use crate::{
    config::acl::{CompiledAcl, KeyAccessLevel, authorize_key_access},
    domain::{
        audit::{
            models::{AuditAction, RequestContext},
            service::AuditService,
        },
        crypto::{KmsCryptoService, key_material_context},
        keys::{
            models::{KeyAlgorithm, ServiceId},
            repository::KeyRepository,
        },
    },
    errors::{AppError, AppResult},
    server::state::KeyCache,
};

pub struct GetPrivateKeyInput {
    pub caller_service: ServiceId,
    pub target_service: ServiceId,
    pub algorithm: KeyAlgorithm,
}

pub struct GetPrivateKeyOutput {
    pub service_id: ServiceId,
    pub algorithm: KeyAlgorithm,
    pub version: u32,
    pub private_key_bytes: zeroize::Zeroizing<Vec<u8>>,
}

pub struct GetPrivateKeyUseCase<R, A> {
    key_repo: Arc<R>,
    audit_service: Arc<AuditService<A>>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    key_cache: Arc<KeyCache>,
    acl_policy: Arc<CompiledAcl>,
}

impl<R, A> GetPrivateKeyUseCase<R, A>
where
    R: KeyRepository,
    A: crate::domain::audit::repository::AuditRepository,
{
    pub fn new(
        key_repo: Arc<R>,
        audit_service: Arc<AuditService<A>>,
        crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
        key_cache: Arc<KeyCache>,
        acl_policy: Arc<CompiledAcl>,
    ) -> Self {
        Self {
            key_repo,
            audit_service,
            crypto_service,
            key_cache,
            acl_policy,
        }
    }

    pub async fn execute(
        &self,
        ctx: &RequestContext,
        input: GetPrivateKeyInput,
    ) -> AppResult<GetPrivateKeyOutput> {
        let is_allowed = authorize_key_access(
            &self.acl_policy,
            &input.caller_service,
            &input.target_service,
            input.algorithm,
            KeyAccessLevel::PrivateKey,
        );

        // 1. Weryfikacja ACL i logowanie próby nieautoryzowanego dostępu
        if !is_allowed {
            self.audit_service
                .record_access_denied(ctx, AuditAction::GetPrivateKey, "ACL Policy Violation")
                .await?;

            return Err(AppError::Unauthorized);
        }

        let active_key = match self
            .key_repo
            .get_active_key(&input.target_service, input.algorithm)
            .await?
        {
            Some(key) => key,
            None => {
                self.audit_service
                    .record_validation_failure(
                        ctx,
                        AuditAction::GetPrivateKey,
                        "Key does not exist",
                    )
                    .await?;
                return Err(AppError::NotFound("Key not found".into()));
            }
        };
        // vHSM readiness is checked even on a local cache hit. A sealed or
        // unaudited keyring must never be bypassed by plaintext cached keys.
        let current_master_key_version = self.crypto_service.current_master_key_version().await?;
        let authoritative_master_key_version =
            self.key_repo.get_authoritative_master_key_version().await?;
        if authoritative_master_key_version != current_master_key_version {
            self.audit_service
                .record_failure(
                    ctx,
                    AuditAction::GetPrivateKey,
                    "Master Key state is not synchronized".into(),
                )
                .await?;
            return Err(AppError::Conflict(
                "Keyring state is not synchronized".into(),
            ));
        }

        if let Some(cached_bytes) = self.key_cache.with_key(
            &input.target_service,
            input.algorithm,
            active_key.version,
            current_master_key_version,
            |_, cached_bytes| cached_bytes.to_vec(),
        ) {
            self.audit_service
                .record_success(
                    ctx,
                    AuditAction::GetPrivateKey,
                    Some(json!({
                        "cache_hit": true,
                        "target_service": input.target_service.0,
                        "algorithm": input.algorithm
                    })),
                )
                .await?;

            return Ok(GetPrivateKeyOutput {
                service_id: input.target_service.clone(),
                algorithm: input.algorithm,
                version: active_key.version,
                private_key_bytes: zeroize::Zeroizing::new(cached_bytes),
            });
        }

        // 3. Odszyfrowanie klucza prywatnego Master Keyem
        let decrypted_private_key = self
            .crypto_service
            .decrypt(
                &active_key.encrypted_private_key,
                key_material_context(
                    &active_key.service_id.0,
                    active_key.algorithm,
                    active_key.version,
                ),
            )
            .await?;

        let preload_enabled = self
            .acl_policy
            .should_preload_for(&input.target_service, input.algorithm);
        if preload_enabled
            && active_key.encrypted_private_key.master_key_version == current_master_key_version
        {
            self.key_cache.insert(
                &input.target_service,
                input.algorithm,
                active_key.version,
                active_key.encrypted_private_key.master_key_version,
                decrypted_private_key.to_vec(),
            );
        }

        // 4. Rejestracja udanego odczytu w audycie
        self.audit_service
            .record_success(
                ctx,
                AuditAction::GetPrivateKey,
                Some(json!({
                    "target_service": input.target_service.0,
                    "algorithm": input.algorithm,
                    "version": active_key.version
                })),
            )
            .await?;

        Ok(GetPrivateKeyOutput {
            service_id: active_key.service_id,
            algorithm: active_key.algorithm,
            version: active_key.version,
            private_key_bytes: decrypted_private_key,
        })
    }
}
