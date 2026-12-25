use crate::domain::crypto::KmsCryptoService;
use crate::domain::keys::models::ServiceId;
use crate::domain::keys::repository::KeyRepository;
use crate::server::state::KeyCache;
use kms_db::PgPool;
use std::sync::Arc;
use tokio::time::{Duration, sleep};
use tokio_util::sync::CancellationToken;

pub async fn run_cache_cleanup<K>(
    key_cache: Arc<KeyCache>,
    key_repo: Arc<K>,
    crypto_service: Arc<dyn KmsCryptoService + Send + Sync>,
    db: PgPool,
    cleanup_interval: Duration,
    shutdown: CancellationToken,
) where
    K: KeyRepository + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut last_audit_marker: Option<(chrono::DateTime<chrono::Utc>, uuid::Uuid)> = None;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("Wygaszanie zadania run_cache_cleanup");
                    break;
                }
                _ = async {
                    // Reconciliation reads the authoritative active version from PostgreSQL.
                    // This repairs lost Redis notifications and is fail-closed on DB errors.
                    let active_master_key_version = match crypto_service.current_master_key_version().await {
                        Ok(version) => version,
                        Err(error) => {
                            tracing::warn!(?error, "Cannot verify active Master Key version; clearing local key cache");
                            key_cache.clear();
                            sleep(cleanup_interval).await;
                            return;
                        }
                    };
                    match key_repo.get_authoritative_master_key_version().await {
                        Ok(authoritative_version) if authoritative_version == active_master_key_version => {}
                        Ok(_) => {
                            tracing::warn!("Local vHSM and authoritative Master Key versions differ; clearing local key cache");
                            key_cache.clear();
                            sleep(cleanup_interval).await;
                            return;
                        }
                        Err(error) => {
                            tracing::warn!(?error, "Cannot verify authoritative Master Key version; clearing local key cache");
                            key_cache.clear();
                            sleep(cleanup_interval).await;
                            return;
                        }
                    }
                    let cached = key_cache.key_versions_snapshot();
                    let audit_marker = sqlx::query_as::<_, (chrono::DateTime<chrono::Utc>, uuid::Uuid)>(
                        "SELECT created_at, id FROM audit_logs WHERE action IN ('MasterKeyActivated', 'RewrapKeys', 'KeyRotated', 'GenerateKey', 'KeyRevoked', 'KeyExpired') ORDER BY created_at DESC, id DESC LIMIT 1",
                    )
                    .fetch_optional(&db)
                    .await;
                    match audit_marker {
                        Ok(marker) => {
                            if last_audit_marker.is_some() && marker != last_audit_marker {
                                key_cache.clear();
                            }
                            last_audit_marker = marker;
                        }
                        Err(error) => {
                            tracing::warn!(?error, "Cannot validate distributed key-cache audit watermark; clearing local key cache");
                            key_cache.clear();
                            last_audit_marker = None;
                        }
                    }
                    for (key, cached_version, cached_master_key_version) in cached {
                        let service = ServiceId(key.target_service);
                        match key_repo.get_active_key(&service, key.algorithm).await {
                            Ok(Some(active)) => key_cache.remove_if_not_current(
                                &service,
                                key.algorithm,
                                cached_version,
                                cached_master_key_version,
                                Some((
                                    active.version,
                                    active.encrypted_private_key.master_key_version,
                                )),
                                active_master_key_version,
                            ),
                            Ok(None) => key_cache.remove_if_not_current(
                                &service,
                                key.algorithm,
                                cached_version,
                                cached_master_key_version,
                                None,
                                active_master_key_version,
                            ),
                            Err(error) => {
                                tracing::warn!(?error, service = %service, "Cannot validate cached key version; clearing local key cache");
                                key_cache.clear();
                                break;
                            }
                        }
                    }

                    // Dynamiczny czas oczekiwania przekazany z konfiguracji
                    sleep(cleanup_interval).await;
                } => {}
            }
        }
    });
}
