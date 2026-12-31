use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};
use kms_core::hsm::client::send_hsm_request;
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};

use crate::{
    config::acl::AclSettings,
    domain::{
        audit::models::{AuditAction, AuditLog, AuditStatus},
        crypto::{KmsCryptoService, key_material_context},
        keys::{
            models::{KeyAlgorithm, KeyPairEntity, KeyPurpose, KeyStatus},
            repository::KeyRepository,
        },
    },
    errors::{AppError, AppResult},
};

/// Sprawdza w pętli dostępność i stan odblokowania (unseal) vHSM przed podjęciem operacji bootstrapu
pub async fn wait_for_vhsm_unsealed(socket_path: &str) -> anyhow::Result<()> {
    info!("Checking vHSM availability");

    for attempt in 1..=12 {
        match send_hsm_request(socket_path, &HsmRequest::Status, None).await {
            Ok(HsmResponse::StatusInfo {
                initialized,
                keyring_loaded,
                ..
            }) => {
                info!("vHSM connection established");
                let state = if initialized && keyring_loaded {
                    "UNSEALED"
                } else if keyring_loaded {
                    "KEYRING_RESTORED_AWAITING_AUTHORIZATION"
                } else {
                    "WAITING_FOR_INITIALIZATION"
                };
                info!(state, "vHSM state reported by daemon");

                if initialized && keyring_loaded {
                    let test_req = HsmRequest::Encrypt {
                        key_id: "master_key".to_string(),
                        key_version: None,
                        context: CiphertextContext::new(
                            EncryptionPurpose::ApplicationData,
                            "startup-healthcheck",
                        ),
                        plaintext: b"healthcheck".to_vec(),
                    };
                    match send_hsm_request(socket_path, &test_req, None).await {
                        Ok(HsmResponse::Encrypted { .. }) => {
                            info!("Cryptographic operations enabled");
                            return Ok(());
                        }
                        Ok(HsmResponse::Error { code, .. }) => {
                            warn!(
                                attempt,
                                code, "vHSM status is authorized but crypto probe failed"
                            );
                        }
                        Err(error) => {
                            warn!(attempt, %error, "vHSM crypto probe failed after status query");
                        }
                        _ => warn!(
                            attempt,
                            "vHSM returned an unexpected response to crypto probe"
                        ),
                    }
                } else {
                    warn!(
                        attempt,
                        state, "vHSM is not yet ready for cryptographic operations"
                    );
                }
            }
            Ok(HsmResponse::Error { code, .. }) => {
                warn!(attempt, code, "vHSM status request was rejected");
            }
            Err(err) => {
                warn!(attempt, %err, "vHSM socket is unavailable; waiting for daemon");
            }
            _ => warn!(
                attempt,
                "vHSM returned an unexpected response to status query"
            ),
        }

        if attempt < 12 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    anyhow::bail!(
        "vHSM did not become operational within 60 seconds; inspect `make dev-status`, then run `make unlock-dev` or start KMS authorization as indicated"
    )
}

/// Waits until vHSM has reconstructed a complete manifest-listed keyring. The keyring can
/// remain non-operational until KMS validates and records its activation audit checkpoint.
pub async fn wait_for_vhsm_keyring_loaded(socket_path: &str) -> anyhow::Result<()> {
    for attempt in 1..=12 {
        match send_hsm_request(socket_path, &HsmRequest::Status, None).await {
            Ok(HsmResponse::StatusInfo {
                keyring_loaded: true,
                ..
            }) => return Ok(()),
            Ok(HsmResponse::Error { .. }) => {
                warn!(
                    attempt,
                    "vHSM has not restored a complete keyring; waiting briefly for manifest unseal"
                );
            }
            Err(error) => {
                warn!(
                    ?error,
                    "vHSM is unavailable while waiting for keyring restoration"
                );
            }
            _ => warn!(attempt, "vHSM has not restored a complete keyring yet"),
        }
        if attempt < 12 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    anyhow::bail!(
        "vHSM keyring is still incomplete after 60 seconds; run `make dev-status` and restore the original signed manifest/shares"
    )
}

pub async fn verify_and_preload_existing_keys<R>(
    acl_settings: &AclSettings,
    key_repo: Arc<R>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    key_cache: Arc<crate::server::state::KeyCache>,
) -> AppResult<()>
where
    R: KeyRepository,
{
    let active_keys = key_repo.get_all_active_keys().await?;
    let key_map: HashMap<_, _> = active_keys
        .into_iter()
        .map(|key| ((key.service_id.clone(), key.algorithm), key))
        .collect();
    let active_master_version = crypto_service.current_master_key_version().await?;

    for service_cfg in acl_settings.services.values() {
        for rule in &service_cfg.allowed_access {
            let Some(key) = key_map.get(&(rule.target_service.clone(), rule.algorithm)) else {
                return Err(AppError::KeyNotFound(format!(
                    "Required ACL key is missing for service '{}' and algorithm '{:?}'; run the explicit kms-service bootstrap-keys command",
                    rule.target_service.0, rule.algorithm
                )));
            };
            if rule.preload && key.encrypted_private_key.master_key_version == active_master_version
            {
                let plaintext = crypto_service
                    .decrypt(
                        &key.encrypted_private_key,
                        key_material_context(&key.service_id.0, key.algorithm, key.version),
                    )
                    .await?;
                key_cache.insert(
                    &key.service_id,
                    key.algorithm,
                    key.version,
                    key.encrypted_private_key.master_key_version,
                    plaintext.to_vec(),
                );
            }
        }
    }
    info!("Existing ACL keys verified; no keys were generated during service startup.");
    Ok(())
}

pub async fn bootstrap_keys<R>(
    acl_settings: &AclSettings,
    key_repo: Arc<R>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    key_cache: Arc<crate::server::state::KeyCache>,
) -> AppResult<()>
where
    R: KeyRepository,
{
    info!("Rozpoczynanie weryfikacji i bootstrapu kluczy z konfiguracji ACL...");

    // Pobierz wszystkie aktywne klucze jednorazowo, aby uniknąć zapytań N+1
    let active_keys = key_repo.get_all_active_keys().await?;
    let mut key_map: HashMap<
        (crate::domain::keys::models::ServiceId, KeyAlgorithm),
        KeyPairEntity,
    > = HashMap::new();

    for k in active_keys.into_iter() {
        key_map.insert((k.service_id.clone(), k.algorithm), k);
    }

    for service_cfg in acl_settings.services.values() {
        for rule in &service_cfg.allowed_access {
            let target_service = rule.target_service.clone();
            let algorithm = rule.algorithm;

            // 1. Sprawdź lub utwórz w PostgreSQL (Zawsze!) — użyj lokalnej mapy zamiast N+1 zapytań
            let existing_key = key_map.get(&(target_service.clone(), algorithm)).cloned();
            let active_key = match existing_key {
                Some(key) => key,
                None => {
                    warn!(
                        service = %target_service.0,
                        alg = ?algorithm,
                        "Brak aktywnego klucza w DB. Generowanie nowego klucza..."
                    );

                    let (generated_key, purpose) = match algorithm {
                        KeyAlgorithm::Ed25519 => (
                            crypto_service.generate_ed25519_keypair()?,
                            KeyPurpose::Signing,
                        ),
                        KeyAlgorithm::X25519 => (
                            crypto_service.generate_x25519_keypair()?,
                            KeyPurpose::Encryption,
                        ),
                        KeyAlgorithm::AES256GCM => (
                            crypto_service.generate_symmetric_key()?,
                            KeyPurpose::Encryption,
                        ),
                        KeyAlgorithm::HmacSha256 => (
                            crypto_service.generate_symmetric_key()?,
                            KeyPurpose::Authentication,
                        ),
                        KeyAlgorithm::EcdsaP256 => {
                            return Err(AppError::ValidationError(
                                "ECDSA_P256 is not supported for bootstrap-generated service keys"
                                    .to_string(),
                            ));
                        }
                    };

                    let encrypted_private_key = crypto_service
                        .encrypt(
                            generated_key.private_key_bytes.as_bytes(),
                            key_material_context(&target_service.0, algorithm, 1),
                        )
                        .await?;

                    let new_key = KeyPairEntity {
                        id: uuid::Uuid::now_v7(),
                        service_id: target_service.clone(),
                        algorithm,
                        purpose,
                        public_key_pem: generated_key.public_key_pem.clone(),
                        encrypted_private_key,
                        version: 1,
                        status: KeyStatus::Active,
                        created_at: chrono::Utc::now(),
                        expires_at: None,
                    };

                    let operation_id = uuid::Uuid::now_v7().to_string();
                    let audit = AuditLog::new(
                        uuid::Uuid::now_v7(),
                        crate::domain::keys::models::ServiceId("kms-service".into()),
                        target_service.clone(),
                        AuditAction::GenerateKey,
                        algorithm,
                        AuditStatus::Success,
                        None,
                        Some(operation_id.clone()),
                        Some(operation_id),
                        Some(new_key.id.to_string()),
                        Some(
                            serde_json::json!({
                                "source": "startup_bootstrap",
                                "target_service": target_service.0,
                                "algorithm": algorithm,
                                "version": new_key.version,
                            })
                            .to_string(),
                        ),
                        chrono::Utc::now(),
                    );
                    key_repo.save_key_with_audit(&new_key, false, audit).await?;
                    // dodaj do lokalnej mapy, żeby kolejne iteracje widziały nowy klucz
                    key_map.insert((target_service.clone(), algorithm), new_key.clone());
                    info!(
                        service = %target_service.0,
                        alg = ?algorithm,
                        "✅ Pomyślnie wygenerowano i zapisano nowy klucz w PostgreSQL"
                    );

                    new_key
                }
            };

            // 2. Ładuj do RAM tylko wtedy, gdy preload == true
            if rule.preload {
                let private_key = crypto_service
                    .decrypt(
                        &active_key.encrypted_private_key,
                        key_material_context(
                            &active_key.service_id.0,
                            active_key.algorithm,
                            active_key.version,
                        ),
                    )
                    .await?;

                key_cache.insert(
                    &target_service,
                    algorithm,
                    active_key.version,
                    active_key.encrypted_private_key.master_key_version,
                    private_key.to_vec(),
                );
                info!(
                    service = %target_service.0,
                    alg = ?algorithm,
                        "✅ Klucz preloaded do KeyCache (RAM)."
                );
            }
        }
    }

    info!("Bootstrap kluczy zakończony sukcesem.");
    Ok(())
}
