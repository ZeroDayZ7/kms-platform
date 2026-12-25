use chrono::Utc;
use std::sync::Arc;
use tokio::time::{Duration, sleep};
use tokio_util::sync::CancellationToken;

use crate::domain::audit::models::{AuditAction, AuditLog, AuditStatus};
use crate::domain::keys::repository::KeyRepository;

pub async fn run_expiration_worker<K>(
    key_repo: Arc<K>,
    check_interval: Duration,
    shutdown_token: CancellationToken,
) where
    K: KeyRepository + Send + Sync + 'static,
{
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    tracing::info!("Expiration worker shutdown requested");
                    break;
                }
                _ = async {
                    if let Err(e) = process_expirations(Arc::clone(&key_repo)).await {
                        tracing::error!("Expiration worker error: {:?}", e);
                    }
                    sleep(check_interval).await;
                } => {}
            }
        }
    });
}

async fn process_expirations<K>(key_repo: Arc<K>) -> Result<(), Box<dyn std::error::Error>>
where
    K: KeyRepository + Send + Sync,
{
    let now = Utc::now();
    let expired = key_repo.get_deprecated_keys_expired(now).await?;

    for key in expired {
        let audit = AuditLog::new(
            uuid::Uuid::now_v7(),
            crate::domain::keys::models::ServiceId("kms-service".into()),
            key.service_id.clone(),
            AuditAction::KeyExpired,
            key.algorithm,
            AuditStatus::Success,
            AuditLog::sanitize_reason(Some("Deprecated period expired; key expired automatically")),
            None,
            None,
            Some(key.id.to_string()),
            Some("key_expired".to_string()),
            Utc::now(),
        );

        key_repo
            .update_key_status_with_audit(
                &key.id,
                crate::domain::keys::models::KeyStatus::Expired,
                audit,
            )
            .await?;
    }

    Ok(())
}
