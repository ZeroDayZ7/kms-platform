use anyhow::Context;
use chrono::Utc;
use clap::{Parser, Subcommand};
use kms_core::hsm::{
    client::send_hsm_request,
    protocol::{HsmRequest, HsmResponse},
};
use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus};
use kms_service::application::use_cases::rewrap_keys::{RewrapKeysInput, rewrap_keys};
use kms_service::bootstrap::{
    bootstrap_keys, verify_and_preload_existing_keys, wait_for_vhsm_keyring_loaded,
    wait_for_vhsm_unsealed,
};
use kms_service::config;
use kms_service::domain::{
    audit::{
        AuditRepository,
        models::{AuditAction, AuditLog, AuditStatus},
    },
    keys::models::{KeyAlgorithm, ServiceId},
    keys::repository::RootCaRepository,
};
use kms_service::infrastructure::postgres::PgAuditRepository;
use kms_service::server::{self, state::AppState};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(name = "kms-service")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Serve,
    /// Explicitly create missing service keys configured by the ACL (never run by Serve).
    BootstrapKeys,
    Rewrap {
        #[arg(long)]
        target_version: i32,
        #[arg(long, default_value_t = 25)]
        batch_size: usize,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if let Err(_error) = run_command(cli).await {
        eprintln!("❌ KRYTYCZNY BŁĄD: aplikacja nie mogła bezpiecznie się uruchomić.");
        error!(error_type = "startup", "Fatal application error");
        std::process::exit(1);
    }
}

async fn run_command(cli: Cli) -> anyhow::Result<()> {
    let settings = Arc::new(config::load().context("Failed to load configuration")?);
    server::logger::init_logging(&settings.log);
    info!("⚙️ Configuration loaded");

    match cli.command {
        Command::Serve => {
            let shutdown_token = CancellationToken::new();

            // 2. Inicjalizacja połączenia z bazy DB / Redis
            let state = AppState::new(settings.clone(), shutdown_token.clone())
                .await
                .context("Krytyczny błąd inicjalizacji AppState")?;

            let startup_audit = PgAuditRepository::new(state.db.clone());
            prepare_vhsm_for_kms(&state, &startup_audit, &settings.crypto.hsm_socket_path).await?;
            restore_active_root_ca(&state).await?;
            startup_audit
                .record(AuditLog::new(
                    uuid::Uuid::now_v7(),
                    ServiceId("kms-service".to_string()),
                    ServiceId("kms-service".to_string()),
                    AuditAction::SystemStarted,
                    KeyAlgorithm::AES256GCM,
                    AuditStatus::Success,
                    Some("service startup initialized".to_string()),
                    Some(uuid::Uuid::now_v7().to_string()),
                    Some(uuid::Uuid::now_v7().to_string()),
                    Some("instance".to_string()),
                    Some("service_startup".to_string()),
                    Utc::now(),
                ))
                .await
                .context("Failed to record startup audit event")?;

            info!("🧠 Application state initialized");

            // Normal startup is read-only with respect to configured key inventory.
            verify_and_preload_existing_keys(
                &settings.acl,
                state.key_repo.clone(),
                state.crypto_service.clone(),
                state.key_cache.clone(),
            )
            .await
            .context("Required ACL keys are missing or unavailable; run `make bootstrap-keys-dev` explicitly")?;

            let addr: SocketAddr = format!("{}:{}", settings.server.host, settings.server.port)
                .parse()
                .context("Invalid server address")?;

            info!(
                spiffe_enabled = settings.auth.spiffe.enabled,
                tls_cert_path = ?settings.auth.spiffe.tls_cert_path,
                tls_key_path = ?settings.auth.spiffe.tls_key_path,
                trust_bundle_path = ?settings.auth.spiffe.trust_bundle_path,
                "🔍 Weryfikacja parametrów mTLS dla SPIFFE"
            );

            // Spawn a Unix domain socket listener for external KMS clients (plugin).
            // This ensures the socket at /run/kms/kms.sock exists and is accepting
            // connections before SPIRE plugin attempts to connect.
            #[cfg(unix)]
            {
                if !cfg!(target_os = "linux") {
                    anyhow::bail!("KMS UDS peer authentication requires Linux SO_PEERCRED");
                }
                use kms_core::hsm::peer::{parse_allowed_uids, peer_uid};
                use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
                use std::path::Path;
                use tokio::net::UnixListener;
                use tokio::sync::Semaphore;
                use tokio::time::{Duration, timeout};

                const MAX_SPIRE_FRAME_SIZE: usize = 1024 * 1024;
                const SPIRE_IO_TIMEOUT: Duration = Duration::from_secs(5);
                const MAX_SPIRE_CONNECTIONS: usize = 16;

                // Read socket path from env (dev compose sets KMS_GRPC_SOCKET), fallback to /run/kms/kms.sock
                let socket_path = std::env::var("KMS_GRPC_SOCKET")
                    .unwrap_or_else(|_| "/run/kms/kms.sock".to_string());

                if let Some(parent) = Path::new(&socket_path).parent() {
                    tokio::fs::create_dir_all(parent).await.with_context(|| {
                        format!("Failed to create KMS socket directory {}", parent.display())
                    })?;
                    let metadata = std::fs::symlink_metadata(parent)?;
                    if !metadata.file_type().is_dir()
                        || metadata.uid() != unsafe { libc::geteuid() }
                    {
                        anyhow::bail!(
                            "KMS socket directory must be a real directory owned by the KMS UID"
                        );
                    }
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o710))
                        .with_context(|| {
                            format!("Failed to secure KMS socket directory {}", parent.display())
                        })?;
                }

                if Path::new(&socket_path).exists() {
                    let metadata = std::fs::symlink_metadata(&socket_path).with_context(|| {
                        format!("Could not inspect existing KMS socket path {socket_path}")
                    })?;
                    if !metadata.file_type().is_socket() {
                        anyhow::bail!(
                            "Refusing to remove non-socket path at configured KMS socket location"
                        );
                    }
                    tokio::fs::remove_file(&socket_path)
                        .await
                        .with_context(|| {
                            format!("Failed to remove stale KMS socket {socket_path}")
                        })?;
                }

                match UnixListener::bind(&socket_path) {
                    Ok(listener) => {
                        // The peer UID allow-list and socket group restrict SPIRE access; the
                        // socket directory itself is not writable by socket clients.
                        std::fs::set_permissions(
                            &socket_path,
                            std::fs::Permissions::from_mode(0o660),
                        )
                        .with_context(|| format!("Failed to secure KMS socket {socket_path}"))?;
                        let allowed_uids = parse_allowed_uids(
                            std::env::var("KMS_SPIRE_ALLOWED_UIDS").ok().as_deref(),
                            // SAFETY: geteuid has no preconditions and returns the process effective UID.
                            unsafe { libc::geteuid() },
                        )
                        .map_err(anyhow::Error::msg)?;
                        let semaphore = Arc::new(Semaphore::new(MAX_SPIRE_CONNECTIONS));

                        tracing::info!(socket = %socket_path, "KMS UDS listener bound");

                        // Spawn accept loop that handles the simple length-prefixed JSON protocol
                        let state_for_uds = state.clone();
                        tokio::spawn(async move {
                            loop {
                                match listener.accept().await {
                                    Ok((mut stream, _)) => {
                                        let uid = match peer_uid(&stream) {
                                            Ok(uid) if allowed_uids.contains(&uid) => uid,
                                            Ok(uid) => {
                                                tracing::warn!(
                                                    peer_uid = uid,
                                                    "Rejected unauthorized SPIRE UDS peer"
                                                );
                                                continue;
                                            }
                                            Err(error) => {
                                                tracing::warn!(error = %error, "Could not authenticate SPIRE UDS peer; rejecting connection");
                                                continue;
                                            }
                                        };
                                        let permit = match Arc::clone(&semaphore)
                                            .try_acquire_owned()
                                        {
                                            Ok(permit) => permit,
                                            Err(_) => {
                                                tracing::warn!(
                                                    peer_uid = uid,
                                                    "Rejected SPIRE UDS peer: concurrency limit reached"
                                                );
                                                continue;
                                            }
                                        };
                                        let state_conn = state_for_uds.clone();
                                        tokio::spawn(async move {
                                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                                            let _permit = permit;

                                            // Read 4-byte BE length
                                            let mut len_buf = [0u8; 4];
                                            match timeout(
                                                SPIRE_IO_TIMEOUT,
                                                stream.read_exact(&mut len_buf),
                                            )
                                            .await
                                            {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(error)) => {
                                                    tracing::warn!(peer_uid = uid, error = %error, "KMS UDS frame header read failed");
                                                    return;
                                                }
                                                Err(_) => {
                                                    tracing::warn!(
                                                        peer_uid = uid,
                                                        "KMS UDS frame header read timed out"
                                                    );
                                                    return;
                                                }
                                            }
                                            let len = u32::from_be_bytes(len_buf) as usize;
                                            // Limit sanity check
                                            if len > MAX_SPIRE_FRAME_SIZE {
                                                tracing::warn!(
                                                    len,
                                                    "KMS UDS request too large, rejecting"
                                                );
                                                return;
                                            }
                                            let mut payload =
                                                zeroize::Zeroizing::new(vec![0u8; len]);
                                            match timeout(
                                                SPIRE_IO_TIMEOUT,
                                                stream.read_exact(&mut payload),
                                            )
                                            .await
                                            {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(error)) => {
                                                    tracing::warn!(peer_uid = uid, error = %error, "KMS UDS request body read failed");
                                                    return;
                                                }
                                                Err(_) => {
                                                    tracing::warn!(
                                                        peer_uid = uid,
                                                        "KMS UDS request body read timed out"
                                                    );
                                                    return;
                                                }
                                            }

                                            // Try to deserialize plugin KMS sign request
                                            #[derive(serde::Deserialize)]
                                            struct KmsSignRequest {
                                                csr_pem: String,
                                                ca_tag: String,
                                                validity_seconds: u32,
                                            }

                                            #[derive(serde::Serialize)]
                                            struct KmsSignResponse {
                                                certificate_pem: String,
                                                root_certificate_pem: Option<String>,
                                            }

                                            let req: KmsSignRequest =
                                                match serde_json::from_slice(&payload) {
                                                    Ok(r) => r,
                                                    Err(_) => {
                                                        tracing::warn!(
                                                            peer_uid = uid,
                                                            "Rejected malformed KMS signing request"
                                                        );
                                                        return;
                                                    }
                                                };

                                            // Execute SignIntermediateCa use case
                                            let audit_repo =
                                                PgAuditRepository::new(state_conn.db.clone());
                                            let audit_service = Arc::new(
                                                kms_service::domain::audit::service::AuditService::new(
                                                    Arc::new(audit_repo),
                                                ),
                                            );
                                            let usecase = kms_service::application::use_cases::sign_intermediate_ca::SignIntermediateCaUseCase::new(audit_service);

                                            let input = kms_service::application::use_cases::sign_intermediate_ca::SignIntermediateCaInput {
                                                // The OS-protected UDS is dedicated to the SPIRE server. Never
                                                // accept an ACL principal from the request payload.
                                                caller_service: kms_service::domain::keys::models::ServiceId("spire".into()),
                                                ca_tag: req.ca_tag,
                                                csr_pem: req.csr_pem,
                                                validity_seconds: req.validity_seconds,
                                            };

                                            let response = match usecase
                                                .execute(&state_conn, input)
                                                .await
                                            {
                                                Ok(out) => KmsSignResponse {
                                                    certificate_pem: out.certificate_pem,
                                                    root_certificate_pem: Some(
                                                        out.root_certificate_pem,
                                                    ),
                                                },
                                                Err(_err) => {
                                                    tracing::warn!(
                                                        peer_uid = uid,
                                                        "KMS rejected SPIRE CA signing request"
                                                    );
                                                    let err_response =
                                                        kms_core::hsm::protocol::HsmResponse::Error {
                                                            code: 500,
                                                            message: "CA signing request failed".into(),
                                                        };
                                                    if let Ok(err_payload) =
                                                        serde_json::to_vec(&err_response)
                                                    {
                                                        let mut frame = zeroize::Zeroizing::new(
                                                            Vec::with_capacity(
                                                                4 + err_payload.len(),
                                                            ),
                                                        );
                                                        frame.extend_from_slice(
                                                            &(err_payload.len() as u32)
                                                                .to_be_bytes(),
                                                        );
                                                        frame.extend_from_slice(&err_payload);
                                                        let _ = timeout(
                                                            SPIRE_IO_TIMEOUT,
                                                            stream.write_all(&frame),
                                                        )
                                                        .await;
                                                    }
                                                    return;
                                                }
                                            };

                                            // Serialize and respond
                                            let res_payload = match serde_json::to_vec(&response) {
                                                Ok(p) if p.len() <= MAX_SPIRE_FRAME_SIZE => {
                                                    zeroize::Zeroizing::new(p)
                                                }
                                                Ok(_) => {
                                                    tracing::warn!(
                                                        peer_uid = uid,
                                                        "KMS signing response exceeds frame limit"
                                                    );
                                                    return;
                                                }
                                                Err(_) => {
                                                    tracing::error!(
                                                        peer_uid = uid,
                                                        "Could not serialize KMS signing response"
                                                    );
                                                    return;
                                                }
                                            };

                                            let frame_len =
                                                (res_payload.len() as u32).to_be_bytes();
                                            let mut frame = zeroize::Zeroizing::new(
                                                Vec::with_capacity(4 + res_payload.len()),
                                            );
                                            frame.extend_from_slice(&frame_len);
                                            frame.extend_from_slice(&res_payload);
                                            if timeout(SPIRE_IO_TIMEOUT, stream.write_all(&frame))
                                                .await
                                                .is_err()
                                            {
                                                tracing::warn!(
                                                    peer_uid = uid,
                                                    "KMS signing response write failed or timed out"
                                                );
                                            }
                                        });
                                    }
                                    Err(err) => {
                                        tracing::error!(error = ?err, "KMS UDS listener accept error");
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Failed to bind KMS UDS socket at {socket_path}")
                        });
                    }
                }
            }

            if settings.auth.spiffe.enabled
                && !(settings.auth.spiffe.tls_cert_path.is_some()
                    && settings.auth.spiffe.tls_key_path.is_some()
                    && settings.auth.spiffe.trust_bundle_path.is_some())
            {
                error!(
                    cert_missing = settings.auth.spiffe.tls_cert_path.is_none(),
                    key_missing = settings.auth.spiffe.tls_key_path.is_none(),
                    trust_bundle_missing = settings.auth.spiffe.trust_bundle_path.is_none(),
                    "❌ Konfiguracja mTLS jest niekompletna"
                );

                anyhow::bail!(
                    "SPIFFE is enabled but mTLS TLS configuration is incomplete: cert, key, and trust bundle are required"
                );
            }

            let app = server::router(state.clone());
            info!("🚀 Server starting on {}", addr);
            if settings.auth.spiffe.enabled {
                server::http::serve_mtls(
                    app,
                    addr,
                    settings.clone(),
                    settings.server.shutdown_timeout,
                    shutdown_token.clone(),
                )
                .await
                .context("mTLS HTTP server crashed")?;
            } else {
                server::http::serve(
                    app,
                    addr,
                    settings.server.shutdown_timeout,
                    shutdown_token.clone(),
                )
                .await
                .context("HTTP server crashed")?;
            }

            state.shutdown().await;
            info!("✅ Server shutdown complete");
        }
        Command::BootstrapKeys => {
            let shutdown_token = CancellationToken::new();
            let state = AppState::new(settings.clone(), shutdown_token.clone())
                .await
                .context("Could not initialize KMS state for explicit key bootstrap")?;
            let audit_repo = PgAuditRepository::new(state.db.clone());
            prepare_vhsm_for_kms(&state, &audit_repo, &settings.crypto.hsm_socket_path).await?;
            bootstrap_keys(
                &settings.acl,
                state.key_repo.clone(),
                state.crypto_service.clone(),
                state.key_cache.clone(),
            )
            .await
            .context("Explicit ACL key bootstrap failed")?;
            shutdown_token.cancel();
            state.shutdown().await;
            println!(
                "Configured ACL keys are present. No Shamir shares or master keys were generated."
            );
        }
        Command::Rewrap {
            target_version,
            batch_size,
        } => {
            wait_for_vhsm_unsealed(&settings.crypto.hsm_socket_path).await?;

            let state = AppState::new(settings.clone(), CancellationToken::new())
                .await
                .context("Krytyczny błąd inicjalizacji AppState")?;

            let result = rewrap_keys(
                state.key_repo.clone(),
                state.crypto_service.clone(),
                state.audit_service.clone(),
                Arc::new(settings.acl.compile()),
                RewrapKeysInput {
                    target_master_version: target_version,
                    batch_size,
                    // The local command uses a distinct system principal. It must be
                    // explicitly granted RewrapKeys in services_acl.toml.
                    // This local operator command is an explicit kms-cli principal,
                    // separately granted RewrapKeys in services_acl.toml.
                    caller_service: ServiceId("kms-cli".into()),
                    operation_id: uuid::Uuid::now_v7(),
                },
            )
            .await
            .context("Failed to rewrap keys")?;

            info!(
                "✅ Rewrapped {} keys in this run ({} total) to master version {}; completed={}",
                result.rewrapped_this_run, result.total_rewrapped, target_version, result.completed
            );
        }
    }

    Ok(())
}

async fn prepare_vhsm_for_kms(
    state: &AppState,
    audit_repo: &PgAuditRepository,
    hsm_socket_path: &str,
) -> anyhow::Result<()> {
    wait_for_vhsm_keyring_loaded(hsm_socket_path)
        .await
        .context("vHSM has not restored the signed keyring; inspect `make dev-status` and run `make unlock-dev`")?;
    record_unlogged_master_key_activations(state, audit_repo, hsm_socket_path)
        .await
        .context(
            "Could not reconcile master-key activation audit or authorize the signed manifest",
        )?;
    wait_for_vhsm_unsealed(hsm_socket_path)
        .await
        .context("vHSM is not authorized for cryptographic operations")?;
    Ok(())
}

async fn restore_active_root_ca(state: &AppState) -> anyhow::Result<()> {
    let ca_tag = std::env::var("KMS_CA_TAG").unwrap_or_else(|_| "root".to_string());
    match state
        .root_ca_repo
        .active_by_tag(&ca_tag)
        .await
        .context("Could not look up configured active Root CA during startup")?
    {
        Some(_) => {
            state
                .use_cases
                .load_root_ca
                .execute(kms_service::application::use_cases::LoadRootCaInput {
                    caller_service: ServiceId("kms-service".into()),
                    ca_tag: ca_tag.clone(),
                    encrypted_private_key: None,
                })
                .await
                .map_err(|error| {
                    anyhow::anyhow!("Configured Root CA '{ca_tag}' failed startup restore: {error}")
                })?;
            info!(ca_tag = %ca_tag, "Restored the active Root CA into vHSM; no CA was generated");
        }
        None => {
            tracing::warn!(ca_tag = %ca_tag, "No active, unexpired Root CA exists; startup will not generate one");
        }
    }
    Ok(())
}

async fn record_unlogged_master_key_activations(
    state: &AppState,
    audit_repo: &PgAuditRepository,
    hsm_socket_path: &str,
) -> anyhow::Result<()> {
    let manifest_path = std::env::var("KMS_KEYRING_MANIFEST_PATH")
        .unwrap_or_else(|_| "./out/shares/keyring.json".to_string());
    let bytes = tokio::fs::read(&manifest_path)
        .await
        .with_context(|| format!("Cannot read active keyring manifest at {manifest_path}"))?;
    let manifest: KeyringManifest =
        serde_json::from_slice(&bytes).context("Keyring manifest is invalid JSON")?;
    match send_hsm_request(
        hsm_socket_path,
        &HsmRequest::VerifyCurrentKeyringManifest {
            manifest: manifest.clone(),
        },
        None,
    )
    .await
    .context("Could not verify keyring manifest with vHSM")?
    {
        HsmResponse::KeyringManifestVerified => {}
        HsmResponse::Error { code, message } => {
            anyhow::bail!("vHSM rejected startup audit manifest [{code}]: {message}");
        }
        _ => anyhow::bail!("Unexpected vHSM response while verifying audit manifest"),
    }
    let active_version = manifest
        .active_version
        .ok_or_else(|| anyhow::anyhow!("Keyring manifest has no explicitly Active version"))?;
    if manifest
        .versions
        .iter()
        .filter(|entry| entry.key_status == MasterKeyStatus::Active)
        .count()
        != 1
        || !manifest.versions.iter().any(|entry| {
            entry.key_version == active_version && entry.key_status == MasterKeyStatus::Active
        })
    {
        anyhow::bail!("Keyring manifest active version/status is inconsistent");
    }

    let recorded_activation_ids: Vec<String> = sqlx::query_scalar(
        "SELECT operation_id FROM audit_logs WHERE action = 'MasterKeyActivated' AND operation_id IS NOT NULL",
    )
    .fetch_all(&state.db)
    .await
    .context("Failed to read previously recorded master-key activations")?;
    let manifest_ceremony_ids: std::collections::HashSet<String> = manifest
        .versions
        .iter()
        .filter(|entry| entry.key_status != MasterKeyStatus::Pending)
        .map(|entry| entry.ceremony_id.to_string())
        .collect();
    if recorded_activation_ids
        .iter()
        .any(|operation_id| !manifest_ceremony_ids.contains(operation_id))
    {
        anyhow::bail!(
            "Keyring manifest is stale or incomplete relative to the durable activation audit history"
        );
    }

    for version in manifest
        .versions
        .iter()
        .filter(|entry| entry.key_status != MasterKeyStatus::Pending)
    {
        let operation_id = version.ceremony_id.to_string();
        let already_recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE operation_id = $1 AND action = 'MasterKeyActivated')",
        )
        .bind(&operation_id)
        .fetch_one(&state.db)
        .await
        .context("Failed to check activation audit history")?;
        if already_recorded {
            continue;
        }

        let metadata = serde_json::json!({
            "keyring_id": manifest.keyring_id,
            "manifest_generation": manifest.generation,
            "key_version": version.key_version,
            "algorithm_id": version.algorithm_id,
            "key_purpose": version.key_purpose,
            "wrapped_key_format": version.wrapped_key_format,
            "status": format!("{:?}", version.key_status),
        })
        .to_string();
        audit_repo
            .record_once(AuditLog::new(
                uuid::Uuid::now_v7(),
                ServiceId("kms-ceremony-cli".to_string()),
                ServiceId("keyring".to_string()),
                AuditAction::MasterKeyActivated,
                KeyAlgorithm::AES256GCM,
                AuditStatus::Success,
                None,
                Some(operation_id.clone()),
                Some(operation_id),
                Some(version.key_version.to_string()),
                Some(metadata),
                Utc::now(),
            ))
            .await
            .with_context(|| {
                format!(
                    "Failed to record activation of master-key version {}",
                    version.key_version
                )
            })?;
    }
    match send_hsm_request(
        hsm_socket_path,
        &HsmRequest::AuthorizeKeyringOperations { manifest },
        None,
    )
    .await
    .context("Could not authorize the audited keyring for cryptographic operations")?
    {
        HsmResponse::KeyringOperationsAuthorized => {}
        HsmResponse::Error { code, message } => {
            anyhow::bail!("vHSM refused to authorize audited keyring [{code}]: {message}");
        }
        _ => anyhow::bail!("Unexpected vHSM response while authorizing keyring operations"),
    }
    Ok(())
}
