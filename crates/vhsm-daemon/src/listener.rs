#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use kms_core::hsm::{
    client::{MAX_HSM_FRAME_SIZE, serialize_hsm_message},
    peer::{parse_allowed_uids, peer_uid},
    protocol::{HsmRequest, zeroize_sensitive_response},
};
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::{RwLock, Semaphore},
    task::JoinSet,
};

#[cfg(unix)]
use crate::handler;
#[cfg(unix)]
use crate::state::VhsmState;

#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const MAX_CONCURRENT_REQUESTS: usize = 32;

#[cfg(unix)]
pub async fn run_unix_listener(
    state: Arc<RwLock<VhsmState>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg!(target_os = "linux") {
        return Err("vHSM UDS peer authentication requires Linux SO_PEERCRED".into());
    }
    let socket_path = std::env::var("CRYPTO__HSM_SOCKET_PATH")
        .unwrap_or_else(|_| "/run/vhsm/vhsm.sock".to_string());

    if let Some(parent) = Path::new(&socket_path).parent() {
        tokio::fs::create_dir_all(parent).await?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o770))?;
    }
    if Path::new(&socket_path).exists() {
        let metadata = std::fs::symlink_metadata(&socket_path)?;
        if !metadata.file_type().is_socket() {
            return Err(
                "Refusing to remove non-socket path at configured vHSM socket location".into(),
            );
        }
        tokio::fs::remove_file(&socket_path).await?;
    }

    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))?;
    let allowed_uids = parse_allowed_uids(
        std::env::var("VHSM_ALLOWED_CLIENT_UIDS").ok().as_deref(),
        // SAFETY: geteuid has no preconditions and returns the process effective UID.
        unsafe { libc::geteuid() },
    )
    .map_err(std::io::Error::other)?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

    let initial_state = state.read().await.lifecycle_state();
    tracing::info!(
        state = initial_state.as_str(),
        socket_path,
        "vHSM daemon is listening for keyring initialization"
    );

    let mut tasks = JoinSet::new();
    let shutdown_signal = tokio::signal::ctrl_c();
    tokio::pin!(shutdown_signal);
    loop {
        let accepted = tokio::select! {
            signal = &mut shutdown_signal => {
                if let Err(error) = signal {
                    tracing::warn!(error = %error, "vHSM shutdown signal handler failed");
                }
                break;
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::warn!(error = %error, "vHSM IPC task ended unexpectedly");
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((mut stream, _)) => {
                let uid = match peer_uid(&stream) {
                    Ok(uid) if allowed_uids.contains(&uid) => uid,
                    Ok(uid) => {
                        tracing::warn!(peer_uid = uid, "Rejected unauthorized vHSM socket peer");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "Could not authenticate vHSM socket peer; rejecting connection");
                        continue;
                    }
                };
                let state = Arc::clone(&state);
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        tracing::warn!(
                            peer_uid = uid,
                            "Rejected vHSM peer: concurrency limit reached"
                        );
                        continue;
                    }
                };

                tasks.spawn(async move {
                    let _permit = permit;
                    let mut len_buf = [0u8; 4];
                    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut len_buf)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(peer_uid = uid, error = %error, "vHSM frame header read failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(peer_uid = uid, "vHSM frame header read timed out");
                            return;
                        }
                    }

                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len > MAX_HSM_FRAME_SIZE {
                        tracing::warn!(peer_uid = uid, len, "Rejected oversized vHSM request");
                        return;
                    }
                    let mut payload = zeroize::Zeroizing::new(vec![0u8; len]);
                    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut payload)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(peer_uid = uid, error = %error, "vHSM request body read failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(peer_uid = uid, "vHSM request body read timed out");
                            return;
                        }
                    }

                    let state_before = state.read().await.lifecycle_state();
                    let mut response = match serde_json::from_slice::<HsmRequest>(&payload) {
                        Ok(request) => handler::handle_request(request, Arc::clone(&state)).await,
                        Err(_) => kms_core::hsm::protocol::HsmResponse::Error {
                            code: 400,
                            message: "Invalid HSM request".into(),
                        },
                    };
                    let state_after = state.read().await.lifecycle_state();
                    if state_after != state_before {
                        tracing::info!(
                            peer_uid = uid,
                            previous_state = state_before.as_str(),
                            state = state_after.as_str(),
                            "vHSM lifecycle state changed"
                        );
                    }

                    let serialized_result = serialize_hsm_message(&response);
                    zeroize_sensitive_response(&mut response);
                    let serialized = match serialized_result {
                        Ok(serialized) => serialized,
                        Err(error) => {
                            tracing::error!(peer_uid = uid, error = %error, "Could not serialize bounded vHSM response");
                            return;
                        }
                    };
                    if serialized.len() > MAX_HSM_FRAME_SIZE {
                        tracing::error!(peer_uid = uid, "vHSM response exceeds frame limit");
                        return;
                    }

                    let frame_len = (serialized.len() as u32).to_be_bytes();
                    let mut frame = zeroize::Zeroizing::new(Vec::with_capacity(4 + serialized.len()));
                    frame.extend_from_slice(&frame_len);
                    frame.extend_from_slice(&serialized);
                    match tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::warn!(peer_uid = uid, error = %error, "vHSM response write failed"),
                        Err(_) => tracing::warn!(peer_uid = uid, "vHSM response write timed out"),
                    }
                });
            }
            Err(error) => {
                tracing::error!(state = "SOCKET_ERROR", %error, "vHSM Unix socket accept failed");
            }
        }
    }

    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                tracing::warn!(error = %error, "vHSM IPC task ended during shutdown");
            }
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!("vHSM IPC task drain timed out; aborting remaining tasks");
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    state.write().await.zeroize_key();
    tracing::info!("vHSM key state was zeroized during graceful shutdown");
    Ok(())
}
