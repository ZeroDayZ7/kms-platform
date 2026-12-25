use anyhow::{Context, Result, bail};
use kms_core::hsm::{client::send_hsm_request, protocol::{HsmRequest, HsmResponse}};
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
        let directory_exists = fs::try_exists(&shares_dir)
            .await
            .with_context(|| format!("Could not inspect shares directory {}", shares_dir.display()))?;
        let has_shares = if directory_exists {
            !load_share_directory(&shares_dir).await?.is_empty()
        } else {
            false
        };
        let state = if has_shares {
            "SIGNED_MANIFEST_MISSING"
        } else {
            "NOT_INITIALIZED"
        };
        println!("STATE: {state}");
        if has_shares {
            println!("Share files exist, but no signed keyring manifest was found. Do not recreate shares; restore the matching signed manifest.");
        } else {
            println!("No keyring manifest or shares exist. Initial ceremony is required: make init-dev");
        }
        return require_kms_startable
            .then(|| bail!("vHSM is not ready: {state}"))
            .unwrap_or(Ok(()));
    };

    if manifest.integrity.is_none() {
        bail!("INVALID_MANIFEST: the keyring manifest has no integrity proof; refusing to continue");
    }

    let directory_exists = fs::try_exists(&shares_dir)
        .await
        .with_context(|| format!("Could not inspect shares directory {}", shares_dir.display()))?;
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
                })
                .collect();
            let distinct_indices: HashSet<u8> = matching.iter().map(|record| record.index).collect();
            (distinct_indices.len() < version.threshold as usize).then_some(version.key_version)
        })
        .collect();
    if !incomplete_versions.is_empty() {
        println!("STATE: INCOMPLETE_KEYRING");
        println!("Persisted shares do not meet the signed manifest threshold for version(s): {incomplete_versions:?}. Restore the original share files; do not generate replacements.");
        return require_kms_startable
            .then(|| bail!("vHSM keyring is incomplete"))
            .unwrap_or(Ok(()));
    }

    let status = match send_hsm_request(&socket_path, &HsmRequest::Status, None).await {
        Ok(status) => status,
        Err(error) if !require_kms_startable => {
            println!("STATE: VHSM_UNAVAILABLE");
            println!("vHSM status query failed: {error:#}");
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("Could not query vHSM status at {socket_path}"));
        }
    };
    let HsmResponse::StatusInfo {
        initialized,
        keyring_loaded,
        active_key_version,
    } = status
    else {
        bail!("vHSM returned an unexpected status response");
    };

    if manifest.active_version.is_none() {
        println!("STATE: ACTIVATION_REQUIRED");
        println!("The signed manifest contains only Pending key versions. Restore it with make unlock-dev, then explicitly activate the approved version with make activate-master-key-dev.");
        return require_kms_startable
            .then(|| bail!("the signed keyring has no Active master-key version"))
            .unwrap_or(Ok(()));
    }

    let Some(expected_active) = manifest.active_version else {
        bail!("Signed manifest has no active version; explicit key activation is required")
    };
    if !keyring_loaded {
        println!("STATE: WAITING_FOR_UNSEAL");
        println!("The signed manifest and threshold shares are present. Restore the keyring with make unlock-dev.");
        return require_kms_startable
            .then(|| bail!("vHSM keyring has not been restored"))
            .unwrap_or(Ok(()));
    }
    if active_key_version != expected_active {
        println!("STATE: KEYRING_MISMATCH");
        bail!("vHSM reports active version {active_key_version}, but the signed manifest selects {expected_active}; refusing to continue");
    }
    if !initialized {
        println!("STATE: AWAITING_AUTHORIZATION");
        println!("The keyring is restored but KMS has not authorized it yet. Start kms-service after migrations; it verifies the activation audit and authorizes the manifest.");
        println!("KMS authorization is pending; starting kms-service will reconcile the activation audit and authorize the manifest.");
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
    println!("Signed manifest, threshold shares, active version, vHSM authorization, and manifest verification are consistent.");
    Ok(())
}
