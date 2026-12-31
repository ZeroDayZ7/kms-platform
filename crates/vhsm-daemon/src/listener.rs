#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use kms_core::hsm::{
    client::{MAX_HSM_FRAME_SIZE, serialize_hsm_message},
    peer::{HsmPeerPolicy, HsmPeerRole, PeerCredentials, PeerIdentity, peer_credentials},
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
    let policy = HsmPeerPolicy::from_env().map_err(std::io::Error::other)?;
    let socket_gid = std::env::var("VHSM_SOCKET_GID")
        .map_err(|_| std::io::Error::other("Required setting VHSM_SOCKET_GID is missing"))?
        .parse::<u32>()
        .map_err(|_| std::io::Error::other("Required setting VHSM_SOCKET_GID is invalid"))?;

    if let Some(parent) = Path::new(&socket_path).parent() {
        tokio::fs::create_dir_all(parent).await?;
        secure_socket_directory(parent)?;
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
    secure_socket_file(Path::new(&socket_path), socket_gid)?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

    let initial_state = state.read().await.lifecycle_state();
    tracing::info!(
        state = initial_state.as_str(),
        socket_path,
        "vHSM daemon is listening with separate KMS and operator peer roles"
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
                let (peer, role) = match authenticate_peer(&stream, &policy) {
                    Ok(peer) => peer,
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
                            peer_uid = peer.uid,
                            peer_gid = peer.gid,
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
                            tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, error = %error, "vHSM frame header read failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, "vHSM frame header read timed out");
                            return;
                        }
                    }

                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len > MAX_HSM_FRAME_SIZE {
                        tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, len, "Rejected oversized vHSM request");
                        return;
                    }
                    let mut payload = zeroize::Zeroizing::new(vec![0u8; len]);
                    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut payload)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, error = %error, "vHSM request body read failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, "vHSM request body read timed out");
                            return;
                        }
                    }

                    let state_before = state.read().await.lifecycle_state();
                    let mut response = match serde_json::from_slice::<HsmRequest>(&payload) {
                        Ok(request) => handler::handle_authenticated_request(
                            request,
                            Arc::clone(&state),
                            role,
                        )
                        .await,
                        Err(_) => kms_core::hsm::protocol::HsmResponse::Error {
                            code: 400,
                            message: "Invalid HSM request".into(),
                        },
                    };
                    let state_after = state.read().await.lifecycle_state();
                    if state_after != state_before {
                        tracing::info!(
                            peer_uid = peer.uid,
                            peer_gid = peer.gid,
                            peer_role = ?role,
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
                            tracing::error!(peer_uid = peer.uid, peer_gid = peer.gid, error = %error, "Could not serialize bounded vHSM response");
                            return;
                        }
                    };
                    if serialized.len() > MAX_HSM_FRAME_SIZE {
                        tracing::error!(peer_uid = peer.uid, peer_gid = peer.gid, "vHSM response exceeds frame limit");
                        return;
                    }

                    let frame_len = (serialized.len() as u32).to_be_bytes();
                    let mut frame = zeroize::Zeroizing::new(Vec::with_capacity(4 + serialized.len()));
                    frame.extend_from_slice(&frame_len);
                    frame.extend_from_slice(&serialized);
                    match tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, error = %error, "vHSM response write failed"),
                        Err(_) => tracing::warn!(peer_uid = peer.uid, peer_gid = peer.gid, "vHSM response write timed out"),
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

#[cfg(unix)]
fn secure_socket_directory(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "vHSM socket directory must be a real directory owned by the daemon UID",
        ));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o711))
}

#[cfg(unix)]
fn secure_socket_file(path: &Path, socket_gid: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "vHSM IPC endpoint is not a Unix socket",
        ));
    }
    let path_c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path contains NUL")
    })?;
    // SAFETY: path_c is NUL-terminated and points to the socket created above. The daemon
    // retains its effective UID and is configured as a member of the shared socket group.
    if unsafe { libc::chown(path_c.as_ptr(), libc::geteuid(), socket_gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let secured = std::fs::symlink_metadata(path)?;
    if secured.uid() != unsafe { libc::geteuid() }
        || secured.gid() != socket_gid
        || secured.mode() & 0o777 != 0o660
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "vHSM socket ownership or mode does not match the configured policy",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn authenticate_peer(
    stream: &tokio::net::UnixStream,
    policy: &HsmPeerPolicy,
) -> std::io::Result<(PeerCredentials, HsmPeerRole)> {
    let credentials = peer_credentials(stream)?;
    let role = policy
        .role_for(credentials.identity())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::PermissionDenied, "peer denied"))?;
    Ok((credentials, role))
}

#[cfg(all(test, target_os = "linux"))]
mod security_tests {
    use super::{authenticate_peer, secure_socket_directory, secure_socket_file};
    use crate::{handler, state::VhsmState};
    use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};
    use kms_core::hsm::peer::{HsmPeerPolicy, HsmPeerRole, PeerIdentity, peer_credentials};
    use kms_core::hsm::protocol::{HsmRequest, HsmResponse};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    #[tokio::test]
    async fn real_uds_peer_credentials_enforce_uid_and_gid_role_identity() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let socket_path = temp.path().join("vhsm.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind test socket");
        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect test socket");
        let (server, _) = listener.accept().await.expect("accept test peer");
        let actual = peer_credentials(&server).expect("kernel peer credentials");
        let policy = HsmPeerPolicy::new(
            PeerIdentity {
                uid: actual.uid,
                gid: actual.gid,
            },
            PeerIdentity {
                uid: actual.uid.wrapping_add(1),
                gid: actual.gid,
            },
        )
        .expect("distinct configured identities");
        let (_, role) = authenticate_peer(&server, &policy).unwrap();
        assert_eq!(role, HsmPeerRole::Kms);
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(VhsmState::new()));
        assert!(matches!(
            handler::handle_authenticated_request(
                HsmRequest::Status,
                std::sync::Arc::clone(&state),
                role,
            )
            .await,
            HsmResponse::StatusInfo { .. }
        ));
        assert!(matches!(
            handler::handle_authenticated_request(
                HsmRequest::GenerateCeremony {
                    threshold: 2,
                    total_shares: 3,
                },
                std::sync::Arc::clone(&state),
                role,
            )
            .await,
            HsmResponse::Error { code: 403, message }
                if message.contains("not permitted")
        ));
        assert!(state.read().await.pending_master_keys.is_empty());

        let spoofed_request: HsmRequest = serde_json::from_slice(
            br#"{"GenerateCeremony":{"threshold":2,"total_shares":3,"peer_uid":10001,"peer_role":"Kms"}}"#,
        )
        .expect("protocol ignores untrusted extra fields");
        assert!(matches!(
            handler::handle_authenticated_request(
                spoofed_request,
                std::sync::Arc::clone(&state),
                role,
            )
            .await,
            HsmResponse::Error { code: 403, message }
                if message.contains("not permitted")
        ));

        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 1;
            guard.master_key = Some(zeroize::Zeroizing::new(vec![0x42; 32]));
        }
        let context = CiphertextContext::new(EncryptionPurpose::ApplicationData, "uds-test");
        let ciphertext = match handler::handle_authenticated_request(
            HsmRequest::Encrypt {
                key_id: "master_key".into(),
                key_version: None,
                context: context.clone(),
                plaintext: b"runtime-ciphertext-test".to_vec(),
            },
            std::sync::Arc::clone(&state),
            role,
        )
        .await
        {
            HsmResponse::Encrypted { ciphertext, .. } => ciphertext,
            other => panic!("KMS Encrypt should succeed after unseal: {other:?}"),
        };
        assert!(matches!(
            handler::handle_authenticated_request(
                HsmRequest::Decrypt {
                    key_id: "master_key".into(),
                    key_version: None,
                    context,
                    ciphertext,
                },
                std::sync::Arc::clone(&state),
                role,
            )
            .await,
            HsmResponse::Decrypted { plaintext, .. }
                if plaintext == b"runtime-ciphertext-test"
        ));
        drop(server);
        drop(client);

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect UID test");
        let (server, _) = listener.accept().await.expect("accept UID test");
        let other_uid = actual.uid.wrapping_add(1);
        let policy = HsmPeerPolicy::new(
            PeerIdentity {
                uid: other_uid,
                gid: actual.gid,
            },
            PeerIdentity {
                uid: other_uid.wrapping_add(1),
                gid: actual.gid,
            },
        )
        .expect("distinct UIDs");
        assert_eq!(
            authenticate_peer(&server, &policy).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        drop(server);
        drop(client);

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect GID test");
        let (server, _) = listener.accept().await.expect("accept GID test");
        let other_gid = actual.gid.wrapping_add(1);
        let policy = HsmPeerPolicy::new(
            PeerIdentity {
                uid: actual.uid,
                gid: other_gid,
            },
            PeerIdentity {
                uid: actual.uid.wrapping_add(1),
                gid: other_gid,
            },
        )
        .expect("distinct UIDs");
        assert_eq!(
            authenticate_peer(&server, &policy).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        let actual_again = peer_credentials(&server).expect("kernel credentials");
        assert_eq!(policy.role_for(actual_again.identity()), None);
        drop(server);
        drop(client);

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect operator test");
        let (server, _) = listener.accept().await.expect("accept operator test");
        let actual = peer_credentials(&server).expect("kernel credentials");
        let policy = HsmPeerPolicy::new(
            PeerIdentity {
                uid: actual.uid.wrapping_add(1),
                gid: actual.gid,
            },
            PeerIdentity {
                uid: actual.uid,
                gid: actual.gid,
            },
        )
        .expect("distinct configured identities");
        let (_, role) = authenticate_peer(&server, &policy).expect("operator role");
        assert_eq!(role, HsmPeerRole::Operator);
        let operator_state = std::sync::Arc::new(tokio::sync::RwLock::new(VhsmState::new()));
        assert!(matches!(
            handler::handle_authenticated_request(
                HsmRequest::GenerateCeremony {
                    threshold: 2,
                    total_shares: 3,
                },
                std::sync::Arc::clone(&operator_state),
                role,
            )
            .await,
            HsmResponse::PendingMasterKeyGenerated { .. }
        ));
        let response = handler::handle_authenticated_request(
            HsmRequest::GenerateKek {
                algorithm: "AES256GCM".into(),
            },
            std::sync::Arc::clone(&operator_state),
            role,
        )
        .await;
        assert!(matches!(
            response,
            HsmResponse::Error { code: 403, message }
                if message.contains("not permitted")
        ));
        assert!(!operator_state.read().await.initialized);
    }

    #[test]
    fn socket_permissions_and_group_are_reapplied_after_recreation() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let directory = temp.path();
        secure_socket_directory(directory).expect("secure socket directory");
        let socket_path = directory.join("vhsm.sock");
        let expected_gid = unsafe { libc::getegid() };

        for _ in 0..2 {
            let listener = UnixListener::bind(&socket_path).expect("bind socket");
            secure_socket_file(&socket_path, expected_gid).expect("secure socket file");
            let metadata = std::fs::symlink_metadata(&socket_path).expect("socket metadata");
            assert_eq!(metadata.mode() & 0o777, 0o660);
            assert_eq!(metadata.gid(), expected_gid);
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))
                .expect("simulate loose mode");
            secure_socket_file(&socket_path, expected_gid).expect("restore socket policy");
            assert_eq!(
                std::fs::symlink_metadata(&socket_path)
                    .expect("secured metadata")
                    .mode()
                    & 0o777,
                0o660
            );
            drop(listener);
            std::fs::remove_file(&socket_path).expect("remove socket for restart");
        }
    }
}
