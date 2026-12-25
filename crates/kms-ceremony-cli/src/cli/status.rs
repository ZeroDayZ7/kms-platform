use anyhow::{Context, Result, bail};
use kms_core::hsm::{
    client::send_hsm_request,
    protocol::{HsmRequest, HsmResponse},
};
use kms_core::keyring_manifest::MasterKeyStatus;
use std::{collections::HashSet, path::PathBuf};
use tokio::fs;

use crate::storage::files::{load_keyring_manifest, load_share_directory};

pub async fn handle_status(
    socket_path: String,
    shares_dir: PathBuf,
    require_kms_startable: bool,
) -> Result<()> {
    let manifest = load_keyring_manifest(&shares_dir)
        .await
        .context("Could not inspect signed keyring manifest")?;
    let Some(manifest) = manifest else {
        let directory_exists = fs::try_exists(&shares_dir).await.with_context(|| {
            format!(
                "Could not inspect shares directory {}",
                shares_dir.display()
            )
        })?;
        let has_files = if directory_exists {
            let mut entries = fs::read_dir(&shares_dir).await.with_context(|| {
                format!(
                    "Could not inspect shares directory {}",
                    shares_dir.display()
                )
            })?;
            entries.next_entry().await?.is_some()
        } else {
            false
        };
        let state = if has_files {
            "SIGNED_MANIFEST_MISSING"
        } else {
            "NOT_INITIALIZED"
        };
        println!("STATE: {state}");
        if has_files {
            println!(
                "Files exist in the shares directory, but no signed keyring manifest was found. Do not create replacement key material; restore the matching signed manifest and original shares."
            );
        } else {
            println!(
                "No keyring manifest or shares exist. Initial ceremony is required: make init-dev"
            );
        }
        match send_hsm_request(&socket_path, &HsmRequest::Status, None).await {
            Ok(HsmResponse::StatusInfo {
                initialized,
                keyring_loaded,
                active_key_version,
                pending_key_versions,
            }) => {
                println!(
                    "vHSM memory state: keyring_loaded={keyring_loaded}, authorized={initialized}, active_version={active_key_version}, pending_versions={pending_key_versions:?}"
                );
                if keyring_loaded {
                    println!(
                        "Do not restart the vHSM or initialize replacement key material until the matching signed manifest is restored."
                    );
                }
            }
            Ok(HsmResponse::Error { code, message }) => {
                println!("vHSM status query failed [{code}]: {message}");
            }
            Ok(_) => println!("vHSM returned an unexpected response to its status query."),
            Err(error) => println!("vHSM is unavailable: {error:#}"),
        }
        if require_kms_startable {
            bail!("vHSM is not ready: {state}");
        }
        return Ok(());
    };

    if manifest.integrity.is_none() {
        bail!(
            "INVALID_MANIFEST: the keyring manifest has no integrity proof; refusing to continue"
        );
    }
    if let Some(active_version) = manifest.active_version {
        let active_entries: Vec<_> = manifest
            .versions
            .iter()
            .filter(|entry| entry.key_status == MasterKeyStatus::Active)
            .collect();
        if active_entries.len() != 1 || active_entries[0].key_version != active_version {
            println!("STATE: KEYRING_MISMATCH");
            bail!(
                "Signed manifest active version/status is inconsistent; do not modify or re-sign it"
            );
        }
    }

    let directory_exists = fs::try_exists(&shares_dir).await.with_context(|| {
        format!(
            "Could not inspect shares directory {}",
            shares_dir.display()
        )
    })?;
    let share_records = if directory_exists {
        load_share_directory(&shares_dir)
            .await
            .context("Could not validate persisted share files")?
    } else {
        Vec::new()
    };
    let incomplete_versions: Vec<u32> = manifest
        .versions
        .iter()
        .filter_map(|version| {
            let matching: Vec<_> = share_records
                .iter()
                .filter(|record| {
                    record.master_key_version == version.key_version
                        && record.ceremony_id == version.ceremony_id
                        && record.threshold == version.threshold
                        && record.total_shares == version.total_shares
                        && record.index > 0
                        && record.index <= version.total_shares
                })
                .collect();
            let distinct_indices: HashSet<u8> =
                matching.iter().map(|record| record.index).collect();
            (distinct_indices.len() < version.threshold as usize).then_some(version.key_version)
        })
        .collect();
    if !incomplete_versions.is_empty() {
        println!("STATE: INCOMPLETE_KEYRING");
        println!(
            "Persisted shares do not meet the signed manifest threshold for version(s): {incomplete_versions:?}. Restore the original share files; do not generate replacements."
        );
        if require_kms_startable {
            bail!("vHSM keyring is incomplete");
        }
        return Ok(());
    }

    let status = match send_hsm_request(&socket_path, &HsmRequest::Status, None).await {
        Ok(status) => status,
        Err(error) if !require_kms_startable => {
            println!("STATE: VHSM_UNAVAILABLE");
            println!("vHSM status query failed: {error:#}");
            return Ok(());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Could not query vHSM status at {socket_path}"));
        }
    };
    let HsmResponse::StatusInfo {
        initialized,
        keyring_loaded,
        active_key_version,
        ..
    } = status
    else {
        bail!("vHSM returned an unexpected status response");
    };

    if manifest.active_version.is_none() {
        println!("STATE: ACTIVATION_REQUIRED");
        println!(
            "The signed manifest contains only Pending key versions. Restore it with make unlock-dev, then explicitly activate the approved version with make activate-master-key-dev."
        );
        if require_kms_startable {
            bail!("the signed keyring has no Active master-key version");
        }
        return Ok(());
    }

    let Some(expected_active) = manifest.active_version else {
        bail!("Signed manifest has no active version; explicit key activation is required")
    };
    if !keyring_loaded {
        println!("STATE: WAITING_FOR_UNSEAL");
        println!(
            "The signed manifest and threshold shares are present. Restore the keyring with make unlock-dev."
        );
        if require_kms_startable {
            bail!("vHSM keyring has not been restored");
        }
        return Ok(());
    }
    if active_key_version != expected_active {
        println!("STATE: KEYRING_MISMATCH");
        bail!(
            "vHSM reports active version {active_key_version}, but the signed manifest selects {expected_active}; refusing to continue"
        );
    }
    if !initialized {
        println!("STATE: AWAITING_AUTHORIZATION");
        println!(
            "The keyring is restored but KMS has not authorized it yet. Start kms-service after migrations; it verifies the activation audit and authorizes the manifest."
        );
        return Ok(());
    }

    match send_hsm_request(
        &socket_path,
        &HsmRequest::VerifyCurrentKeyringManifest {
            manifest: manifest.clone(),
        },
        None,
    )
    .await?
    {
        HsmResponse::KeyringManifestVerified => {}
        HsmResponse::Error { .. } => {
            println!("STATE: KEYRING_MISMATCH");
            bail!("vHSM rejected the local signed manifest; do not replace or re-sign it");
        }
        _ => bail!("vHSM returned an unexpected manifest verification response"),
    }

    println!("STATE: READY");
    println!(
        "Signed manifest, threshold shares, active version, vHSM authorization, and manifest verification are consistent."
    );
    Ok(())
}
