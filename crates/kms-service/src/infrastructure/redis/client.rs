use crate::config::RedisConfig;
use crate::errors::{AppError, AppResult};
use fred::{clients::SubscriberClient, prelude::*};
use std::time::Duration;

pub struct RedisManager {
    client: Client,
    config: Config,
}

pub const KEY_CACHE_INVALIDATION_CHANNEL: &str = "kms:key-cache:invalidate:v1";

impl RedisManager {
    pub async fn new(config: &RedisConfig) -> AppResult<Self> {
        let db_index: u8 = config.db.try_into().map_err(|_| {
            AppError::ValidationError(
                "Index bazy danych Redis musi mieścić się w zakresie 0-255".into(),
            )
        })?;

        let reconnect_policy = ReconnectPolicy::new_exponential(0, 100, 5000, 2);

        let redis_config = Config {
            server: ServerConfig::Centralized {
                server: Server::new(&config.host, config.port),
            },
            password: config.password.clone(),
            database: Some(db_index),
            ..Default::default()
        };

        let perf_config = PerformanceConfig::default();

        let client = Client::new(
            redis_config.clone(),
            Some(perf_config),
            None,
            Some(reconnect_policy),
        );

        client.connect();

        match tokio::time::timeout(Duration::from_secs(5), client.wait_for_connect()).await {
            Ok(Ok(_)) => {
                tracing::info!(
                    host = %config.host,
                    port = %config.port,
                    "🚀 Connected to Redis"
                );
                Ok(Self {
                    client,
                    config: redis_config,
                })
            }
            Ok(Err(e)) => Err(AppError::from(e)),
            Err(_) => Err(AppError::ConfigError(
                "Timeout podczas inicjalizacji połączenia z Redis".into(),
            )),
        }
    }

    pub async fn set_ex(&self, key: &str, value: &str, ttl_sec: u64) -> AppResult<()> {
        let expiration = Expiration::EX(
            ttl_sec
                .try_into()
                .map_err(|_| AppError::ValidationError("TTL jest zbyt duży".into()))?,
        );

        self.client
            .set::<(), _, _>(key, value, Some(expiration), None, false)
            .await?;

        Ok(())
    }

    pub async fn set_if_not_exists(&self, key: &str, value: &str, ttl_sec: u64) -> AppResult<bool> {
        let expiration = Expiration::EX(
            ttl_sec
                .try_into()
                .map_err(|_| AppError::ValidationError("TTL jest zbyt duży".into()))?,
        );

        let result = self
            .client
            .set::<bool, _, _>(key, value, Some(expiration), None, true)
            .await?;

        Ok(result)
    }

    pub async fn get(&self, key: &str) -> AppResult<Option<String>> {
        Ok(self.client.get::<Option<String>, _>(key).await?)
    }

    pub async fn del(&self, key: &str) -> AppResult<()> {
        Ok(self.client.del::<(), _>(key).await?)
    }

    pub async fn ping(&self) -> AppResult<()> {
        Ok(self.client.ping::<()>(None).await?)
    }

    pub async fn publish_key_cache_invalidation(&self, event: &str) -> AppResult<()> {
        self.client
            .publish::<i64, _, _>(KEY_CACHE_INVALIDATION_CHANNEL, event)
            .await?;
        Ok(())
    }

    pub fn new_key_cache_subscriber(&self) -> AppResult<SubscriberClient> {
        let mut builder = Builder::from_config(self.config.clone());
        builder.set_policy(ReconnectPolicy::new_exponential(0, 100, 5000, 2));
        builder.build_subscriber_client().map_err(AppError::from)
    }

    pub async fn close(&self) -> AppResult<()> {
        self.client.quit().await?;
        Ok(())
    }

    //#region client
    pub fn client(&self) -> &Client {
        &self.client
    }
}
