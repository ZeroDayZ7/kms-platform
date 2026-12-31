// crates/kms-service/src/server/state.rs
use crate::application::use_cases::{
    DecryptDataUseCase, EncryptDataUseCase, GenerateDataKeyUseCase, GenerateKeyPairUseCase,
    GetPrivateKeyUseCase, GetPublicKeyUseCase, GetSymmetricKeyUseCase, InitRootCaUseCase,
    ListAuditLogsUseCase, LoadRootCaUseCase, RegisterMasterKeyActivationUseCase, RotateKeyUseCase,
    SignDataUseCase, VerifyAuditChainUseCase,
};
use crate::config::Settings;
use crate::config::iam_json::IamCredentialPolicy;
use crate::domain::audit::service::AuditService;
use crate::domain::keys::models::{KeyAlgorithm, ServiceId};
use crate::domain::rate_limiter::{
    InMemoryNonceStore, InMemoryRateLimiter, NonceStore, RateLimiter, RedisNonceStore,
};
use crate::errors::AppResult;
use crate::infrastructure::crypto::kms_service::VhsmCryptoService;
use crate::infrastructure::crypto::vhsm_client::VhsmClient;
use crate::infrastructure::identity::SpiffeX509IdentityProvider;
use crate::infrastructure::postgres::{
    PgAuditRepository, PgCredentialProvisioningRepository, PgKeyRepository, PgRootCaRepository,
    init_postgres,
};
use crate::infrastructure::providers::ProviderFactory;
use crate::infrastructure::redis::client::RedisManager;
use crate::infrastructure::redis::rate_limiter::RedisRateLimiter;

use kms_db::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub type ConcreteEncryptDataUseCase = EncryptDataUseCase<VhsmCryptoService, PgAuditRepository>;
pub type ConcreteDecryptDataUseCase = DecryptDataUseCase<VhsmCryptoService, PgAuditRepository>;
pub type ConcreteGenerateDataKeyUseCase = GenerateDataKeyUseCase<PgAuditRepository>;
pub type ConcreteGenerateKeyPairUseCase =
    GenerateKeyPairUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteGetPublicKeyUseCase = GetPublicKeyUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteGetPrivateKeyUseCase = GetPrivateKeyUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteGetSymmetricKeyUseCase =
    GetSymmetricKeyUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteRotateKeyUseCase = RotateKeyUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteSignDataUseCase = SignDataUseCase<PgKeyRepository, PgAuditRepository>;
pub type ConcreteInitRootCaUseCase =
    InitRootCaUseCase<PgRootCaRepository, PgAuditRepository, VhsmCryptoService>;
pub type ConcreteLoadRootCaUseCase =
    LoadRootCaUseCase<PgRootCaRepository, PgAuditRepository, VhsmCryptoService>;
pub type ConcreteVerifyAuditChainUseCase = VerifyAuditChainUseCase<PgAuditRepository>;
pub type ConcreteListAuditLogsUseCase = ListAuditLogsUseCase<PgAuditRepository>;
pub type ConcreteRegisterMasterKeyActivationUseCase = RegisterMasterKeyActivationUseCase<
    PgAuditRepository,
    VhsmCryptoService,
    KeyCacheActivationNotifier,
    VhsmCryptoService,
>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyCacheKey {
    pub target_service: String,
    pub algorithm: KeyAlgorithm,
}

#[derive(ZeroizeOnDrop)]
pub struct CachedKeyValue {
    pub version: u32,
    pub master_key_version: i32,
    pub bytes: crate::domain::crypto::SecretBytes,
}
impl CachedKeyValue {
    pub fn new(version: u32, master_key_version: i32, bytes: Vec<u8>) -> Self {
        Self {
            version,
            master_key_version,
            bytes: crate::domain::crypto::SecretBytes::new(bytes),
        }
    }
}

#[derive(Clone, Default)]
pub struct KeyCache {
    entries: Arc<RwLock<HashMap<KeyCacheKey, CachedKeyValue>>>,
}

impl KeyCache {
    //#region new
    pub fn new() -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn with_key<R>(
        &self,
        target_service: &ServiceId,
        algorithm: KeyAlgorithm,
        expected_version: u32,
        expected_master_key_version: i32,
        f: impl FnOnce(u32, &[u8]) -> R,
    ) -> Option<R> {
        let key = KeyCacheKey {
            target_service: target_service.0.clone(),
            algorithm,
        };

        let guard = self.entries.read().ok()?;
        let value = guard.get(&key)?;
        if value.version != expected_version
            || value.master_key_version != expected_master_key_version
        {
            return None;
        }
        let version = value.version;
        let result = f(version, value.bytes.as_bytes());
        Some(result)
    }

    //#region insert
    pub fn insert(
        &self,
        target_service: &ServiceId,
        algorithm: KeyAlgorithm,
        version: u32,
        master_key_version: i32,
        value: Vec<u8>,
    ) {
        let key = KeyCacheKey {
            target_service: target_service.0.clone(),
            algorithm,
        };

        if let Ok(mut guard) = self.entries.write() {
            guard.insert(key, CachedKeyValue::new(version, master_key_version, value));
        }
    }

    //#region remove
    pub fn remove(&self, target_service: &ServiceId, algorithm: KeyAlgorithm) {
        let key = KeyCacheKey {
            target_service: target_service.0.clone(),
            algorithm,
        };

        if let Ok(mut guard) = self.entries.write()
            && let Some(mut value) = guard.remove(&key)
        {
            value.bytes.zeroize();
        }
    }

    pub fn remove_if_not_current(
        &self,
        target_service: &ServiceId,
        algorithm: KeyAlgorithm,
        observed_version: u32,
        observed_master_key_version: i32,
        authoritative_versions: Option<(u32, i32)>,
        active_master_key_version: i32,
    ) {
        let key = KeyCacheKey {
            target_service: target_service.0.clone(),
            algorithm,
        };
        if let Ok(mut guard) = self.entries.write()
            && let Some(cached) = guard.get(&key)
            && cached.version == observed_version
            && cached.master_key_version == observed_master_key_version
            && (authoritative_versions != Some((cached.version, cached.master_key_version))
                || cached.master_key_version != active_master_key_version)
            && let Some(mut value) = guard.remove(&key)
        {
            value.bytes.zeroize();
        }
    }

    pub fn remove_all_for_service(&self, target_service: &ServiceId) {
        if let Ok(mut guard) = self.entries.write() {
            let keys: Vec<KeyCacheKey> = guard
                .keys()
                .filter(|k| k.target_service == target_service.0)
                .cloned()
                .collect();

            for k in keys {
                if let Some(mut v) = guard.remove(&k) {
                    v.bytes.zeroize();
                }
            }
        }
    }

    //#region clear
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.write() {
            for value in guard.values_mut() {
                value.bytes.zeroize();
            }
            guard.clear();
        }
    }

    pub fn keys_snapshot(&self) -> Vec<KeyCacheKey> {
        if let Ok(guard) = self.entries.read() {
            return guard.keys().cloned().collect();
        }
        Vec::new()
    }

    pub fn key_versions_snapshot(&self) -> Vec<(KeyCacheKey, u32, i32)> {
        self.entries
            .read()
            .map(|guard| {
                guard
                    .iter()
                    .map(|(key, value)| (key.clone(), value.version, value.master_key_version))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn invalidate_all(&self) {
        self.clear();
    }
}

pub struct KeyCacheActivationNotifier {
    key_cache: Arc<KeyCache>,
    redis_manager: Option<Arc<RedisManager>>,
}

impl KeyCacheActivationNotifier {
    fn new(key_cache: Arc<KeyCache>, redis_manager: Option<Arc<RedisManager>>) -> Self {
        Self {
            key_cache,
            redis_manager,
        }
    }
}

#[async_trait::async_trait]
impl crate::application::use_cases::MasterKeyActivationNotifier for KeyCacheActivationNotifier {
    async fn invalidate_after_activation(&self, ceremony_id: uuid::Uuid) {
        self.key_cache.clear();
        if let Some(redis) = &self.redis_manager {
            let event = format!("master-key-activated:{ceremony_id}");
            if let Err(error) = redis.publish_key_cache_invalidation(&event).await {
                tracing::warn!(?error, %ceremony_id, "Master Key activation was audited, but cache invalidation publication failed");
            }
        }
    }
}

pub struct UseCases {
    pub encrypt_data: Arc<ConcreteEncryptDataUseCase>,
    pub decrypt_data: Arc<ConcreteDecryptDataUseCase>,
    pub generate_data_key: Arc<ConcreteGenerateDataKeyUseCase>,
    pub generate_key_pair: Arc<ConcreteGenerateKeyPairUseCase>,
    pub get_public_key: Arc<ConcreteGetPublicKeyUseCase>,
    pub get_private_key: Arc<ConcreteGetPrivateKeyUseCase>,
    pub get_symmetric_key: Arc<ConcreteGetSymmetricKeyUseCase>,
    pub rotate_key: Arc<ConcreteRotateKeyUseCase>,
    pub sign_data: Arc<ConcreteSignDataUseCase>,
    pub init_root_ca: Arc<ConcreteInitRootCaUseCase>,
    pub load_root_ca: Arc<ConcreteLoadRootCaUseCase>,
    pub verify_audit: Arc<ConcreteVerifyAuditChainUseCase>,
    pub list_audit_logs: Arc<ConcreteListAuditLogsUseCase>,
    pub register_master_key_activation: Arc<ConcreteRegisterMasterKeyActivationUseCase>,
}

#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub use_cases: Arc<UseCases>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub nonce_store: Arc<dyn NonceStore>,
    pub db: PgPool,
    pub redis_manager: Option<Arc<RedisManager>>,
    pub key_repo: Arc<PgKeyRepository>,
    pub root_ca_repo: Arc<PgRootCaRepository>,
    pub audit_service: Arc<AuditService<PgAuditRepository>>,
    pub credential_repository: Arc<PgCredentialProvisioningRepository>,
    pub crypto_service: Arc<VhsmCryptoService>,
    pub key_cache: Arc<KeyCache>,
    pub iam_policy: Arc<IamCredentialPolicy>,
    pub provider_factory: Arc<ProviderFactory>,
    pub spiffe_identity: Option<Arc<SpiffeX509IdentityProvider>>,
}

impl AppState {
    pub async fn new(
        settings: Arc<Settings>,
        shutdown_token: CancellationToken,
    ) -> AppResult<Self> {
        let pg_pool = init_postgres(&settings.database).await?;
        let audit_repo = Arc::new(PgAuditRepository::new(pg_pool.clone()));
        let audit_service = Arc::new(AuditService::new(audit_repo.clone()));
        let compiled_acl = Arc::new(settings.acl.compile());
        let verify_audit_use_case = Arc::new(VerifyAuditChainUseCase::new(
            audit_repo.clone(),
            compiled_acl.clone(),
        ));
        verify_audit_use_case.verify_at_startup().await?;
        let list_audit_logs_use_case = Arc::new(ListAuditLogsUseCase::new(
            audit_repo.clone(),
            compiled_acl.clone(),
        ));

        let redis_manager = if settings.redis.enabled {
            Some(Arc::new(RedisManager::new(&settings.redis).await?))
        } else {
            None
        };

        let rate_limiter: Arc<dyn RateLimiter> = match redis_manager.as_ref() {
            Some(redis) => Arc::new(RedisRateLimiter::new(redis.clone()).await),
            None => Arc::new(InMemoryRateLimiter::new()),
        };

        let nonce_store: Arc<dyn NonceStore> = match redis_manager.as_ref() {
            Some(redis) => Arc::new(RedisNonceStore::new(redis.clone())),
            None => Arc::new(InMemoryNonceStore::new()),
        };

        let key_repo = Arc::new(PgKeyRepository::with_redis(
            pg_pool.clone(),
            redis_manager.clone(),
        ));
        let credential_repository =
            Arc::new(PgCredentialProvisioningRepository::new(pg_pool.clone()));
        let root_ca_repo = Arc::new(PgRootCaRepository::new(pg_pool.clone()));
        let key_cache = Arc::new(KeyCache::new());
        if let Some(redis) = redis_manager.as_ref() {
            start_key_cache_invalidation_listener(
                redis.clone(),
                key_cache.clone(),
                shutdown_token.clone(),
            );
        }
        let vhsm_client = Arc::new(VhsmClient::new(
            &settings.crypto.hsm_socket_path,
            settings.crypto.hsm_timeout_secs,
        ));
        let crypto_service = Arc::new(VhsmCryptoService::new(vhsm_client));
        let activation_notifier = Arc::new(KeyCacheActivationNotifier::new(
            key_cache.clone(),
            redis_manager.clone(),
        ));

        let provider_factory = Arc::new(ProviderFactory::new(Arc::new(
            settings.providers_acl.clone(),
        )));

        let spiffe_identity = if settings.auth.spiffe.enabled {
            let tls_identity = crate::domain::auth::TlsIdentity {
                certificate_path: settings.auth.spiffe.tls_cert_path.clone(),
                key_path: settings.auth.spiffe.tls_key_path.clone(),
                trust_bundle_path: settings.auth.spiffe.trust_bundle_path.clone(),
                workload_id: settings.auth.spiffe.workload_id.clone(),
                spiffe_id: None,
            };

            Some(Arc::new(SpiffeX509IdentityProvider::new(
                crate::domain::auth::WorkloadIdentityConfig {
                    enabled: true,
                    trust_domain: settings.auth.spiffe.trust_domain.clone(),
                    workload_id: settings.auth.spiffe.workload_id.clone(),
                    spire_agent_socket_path: settings.auth.spiffe.spire_agent_socket_path.clone(),
                    tls_identity,
                    rotation_interval_secs: settings
                        .auth
                        .spiffe
                        .rotation_interval_secs
                        .unwrap_or(300),
                    identity_mode: match settings.auth.spiffe.identity_mode {
                        crate::config::SpiffeIdentityMode::Authoritative => {
                            crate::domain::auth::SpiffeIdentityMode::Authoritative
                        }
                        crate::config::SpiffeIdentityMode::FileFallback => {
                            crate::domain::auth::SpiffeIdentityMode::FileFallback
                        }
                    },
                },
            )))
        } else {
            None
        };

        let _ = crate::workers::expiration::run_expiration_worker(
            key_repo.clone(),
            settings.crypto.expiration_check_duration(),
            shutdown_token.clone(),
        )
        .await;

        // Spawn cache cleanup worker to remove stale/invalidated cache entries
        let _ = crate::workers::cache_cleanup::run_cache_cleanup(
            key_cache.clone(),
            key_repo.clone(),
            crypto_service.clone(),
            pg_pool.clone(),
            settings.crypto.cache_cleanup_duration(),
            shutdown_token.clone(),
        )
        .await;

        let _ = crate::workers::reconciliation::run_reconciliation_worker(
            pg_pool.clone(),
            settings.crypto.expiration_check_duration(),
            shutdown_token.clone(),
        )
        .await;

        let iam_policy_path = IamCredentialPolicy::default_policy_path();
        let iam_policy = Arc::new(
            IamCredentialPolicy::load_from_file(&iam_policy_path)
                .map_err(|err| {
                    tracing::error!(error = ?err, "Failed to load IAM policy from {}", iam_policy_path.display());
                    err
                })?
        );

        let encrypt_data_use_case = Arc::new(EncryptDataUseCase::new(
            crypto_service.clone(),
            audit_service.clone(),
            compiled_acl.clone(),
        ));
        let decrypt_data_use_case = Arc::new(DecryptDataUseCase::new(
            crypto_service.clone(),
            audit_service.clone(),
            compiled_acl.clone(),
        ));

        let generate_data_key_use_case = Arc::new(GenerateDataKeyUseCase::new(
            audit_service.clone(),
            crypto_service.clone(),
            compiled_acl.clone(),
        ));
        let generate_key_pair_use_case = Arc::new(GenerateKeyPairUseCase::new(
            key_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            compiled_acl.clone(),
        ));
        let get_public_key_use_case = Arc::new(GetPublicKeyUseCase::new(
            key_repo.clone(),
            audit_service.clone(),
        ));

        let get_private_key_use_case = Arc::new(GetPrivateKeyUseCase::new(
            key_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            key_cache.clone(),
            compiled_acl.clone(),
        ));

        let get_symmetric_key_use_case = Arc::new(GetSymmetricKeyUseCase::new(
            key_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            key_cache.clone(),
            compiled_acl.clone(),
        ));

        let rotate_key_use_case = Arc::new(RotateKeyUseCase::new(
            key_repo.clone(),
            crypto_service.clone(),
            audit_service.clone(),
            key_cache.clone(),
            settings.crypto.grace_period_minutes,
            compiled_acl.clone(),
        ));

        let sign_data_use_case = Arc::new(SignDataUseCase::new(
            key_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            key_cache.clone(),
            compiled_acl.clone(),
        ));

        let init_root_ca_use_case = Arc::new(InitRootCaUseCase::new(
            root_ca_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            compiled_acl.clone(),
        ));
        let load_root_ca_use_case = Arc::new(LoadRootCaUseCase::new(
            root_ca_repo.clone(),
            audit_service.clone(),
            crypto_service.clone(),
            compiled_acl.clone(),
        ));
        let register_master_key_activation_use_case =
            Arc::new(RegisterMasterKeyActivationUseCase::new(
                audit_repo.clone(),
                audit_service.clone(),
                crypto_service.clone(),
                activation_notifier,
                crypto_service.clone(),
                compiled_acl,
            ));

        Ok(Self {
            settings,
            use_cases: Arc::new(UseCases {
                encrypt_data: encrypt_data_use_case,
                decrypt_data: decrypt_data_use_case,
                generate_data_key: generate_data_key_use_case,
                generate_key_pair: generate_key_pair_use_case,
                get_public_key: get_public_key_use_case,
                get_private_key: get_private_key_use_case,
                get_symmetric_key: get_symmetric_key_use_case,
                rotate_key: rotate_key_use_case,
                sign_data: sign_data_use_case,
                init_root_ca: init_root_ca_use_case,
                load_root_ca: load_root_ca_use_case,
                verify_audit: verify_audit_use_case,
                list_audit_logs: list_audit_logs_use_case,
                register_master_key_activation: register_master_key_activation_use_case,
            }),
            rate_limiter,
            nonce_store,
            db: pg_pool,
            redis_manager,
            key_repo,
            root_ca_repo,
            audit_service,
            credential_repository,
            crypto_service,
            key_cache,
            iam_policy,
            provider_factory,
            spiffe_identity,
        })
    }

    //#region clear_key_cache
    pub fn clear_key_cache(&self) {
        self.key_cache.clear();
    }

    pub async fn shutdown(&self) {
        self.key_cache.clear();

        if let Some(redis_manager) = &self.redis_manager
            && let Err(err) = redis_manager.close().await
        {
            tracing::warn!(error = ?err, "Redis shutdown failed");
        }

        self.db.close().await;
    }
}

fn start_key_cache_invalidation_listener(
    redis: Arc<RedisManager>,
    key_cache: Arc<KeyCache>,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        use fred::interfaces::{ClientLike, EventInterface, PubsubInterface};
        use std::time::Duration;

        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let subscriber = match redis.new_key_cache_subscriber() {
                Ok(subscriber) => subscriber,
                Err(error) => {
                    tracing::warn!(
                        ?error,
                        "Could not create Redis invalidation subscriber; retrying"
                    );
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    }
                }
            };
            subscriber.connect();
            let connected =
                tokio::time::timeout(Duration::from_secs(5), subscriber.wait_for_connect()).await;
            if !matches!(connected, Ok(Ok(_))) {
                tracing::warn!(
                    ?connected,
                    "Redis invalidation subscriber unavailable; retrying"
                );
                let _ = subscriber.quit().await;
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            }
            if let Err(error) = subscriber
                .subscribe(crate::infrastructure::redis::client::KEY_CACHE_INVALIDATION_CHANNEL)
                .await
            {
                tracing::warn!(?error, "Redis invalidation subscription failed; retrying");
                let _ = subscriber.quit().await;
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            }

            // Pub/Sub does not retain messages. Treat every fresh subscription as a
            // synchronization boundary and never assume it replayed missed invalidations.
            key_cache.clear();

            // fred tracks subscriptions and restores them on reconnection.
            let _subscription_manager = subscriber.manage_subscriptions();
            let mut messages = subscriber.message_rx();
            let mut disconnected = false;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    received = messages.recv() => match received {
                        Ok(_event) => key_cache.invalidate_all(),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            tracing::warn!("Redis invalidation consumer lagged; clearing local cache");
                            key_cache.clear();
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            tracing::warn!("Redis invalidation message stream closed; clearing cache and reconnecting");
                            key_cache.clear();
                            disconnected = true;
                            break;
                        }
                    }
                }
            }
            if let Err(error) = subscriber.quit().await {
                tracing::warn!(?error, "Redis invalidation subscriber shutdown failed");
            }
            if shutdown.is_cancelled() {
                break;
            }
            if disconnected {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    });
}

#[cfg(test)]
mod key_cache_tests {
    use super::*;

    #[test]
    fn cache_hit_requires_exact_key_and_master_key_versions() {
        let cache = KeyCache::new();
        let service = ServiceId("signing-service".into());
        cache.insert(&service, KeyAlgorithm::Ed25519, 4, 7, vec![1, 2, 3]);

        assert_eq!(
            cache.with_key(&service, KeyAlgorithm::Ed25519, 4, 7, |_, bytes| bytes
                .to_vec()),
            Some(vec![1, 2, 3])
        );
        assert!(
            cache
                .with_key(&service, KeyAlgorithm::Ed25519, 3, 7, |_, bytes| bytes
                    .to_vec())
                .is_none()
        );
        assert!(
            cache
                .with_key(&service, KeyAlgorithm::Ed25519, 4, 8, |_, bytes| bytes
                    .to_vec())
                .is_none()
        );
    }

    #[test]
    fn cache_invalidation_removes_stale_master_key_generation() {
        let cache = KeyCache::new();
        let service = ServiceId("signing-service".into());
        cache.insert(&service, KeyAlgorithm::Ed25519, 4, 7, vec![9, 8, 7]);

        cache.remove_if_not_current(&service, KeyAlgorithm::Ed25519, 4, 7, Some((4, 7)), 8);

        assert!(
            cache
                .with_key(&service, KeyAlgorithm::Ed25519, 4, 7, |_, bytes| bytes
                    .to_vec())
                .is_none()
        );
    }

    #[test]
    fn cache_invalidation_removes_changed_database_key_version() {
        let cache = KeyCache::new();
        let service = ServiceId("signing-service".into());
        cache.insert(&service, KeyAlgorithm::Ed25519, 4, 7, vec![9, 8, 7]);

        cache.remove_if_not_current(&service, KeyAlgorithm::Ed25519, 4, 7, Some((5, 7)), 7);

        assert!(
            cache
                .with_key(&service, KeyAlgorithm::Ed25519, 4, 7, |_, bytes| bytes
                    .to_vec())
                .is_none()
        );
    }
}
