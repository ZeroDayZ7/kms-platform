mod crypto;
mod handler;
mod listener;
mod state;

use std::sync::Arc;
#[cfg(not(unix))]
use std::time::Duration;
use tokio::sync::RwLock;

use state::VhsmState;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    tracing::info!("Uruchamianie vHSM Daemon w trybie zero-trust...");

    let state = Arc::new(RwLock::new(VhsmState::new()));

    #[cfg(unix)]
    {
        listener::run_unix_listener(state).await
    }

    #[cfg(not(unix))]
    {
        let lifecycle_state = state.read().await.lifecycle_state();
        tracing::warn!(
            state = lifecycle_state.as_str(),
            "Non-Unix host: vHSM runs in mock mode"
        );
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
        }
    }
}
