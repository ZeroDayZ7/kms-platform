use anyhow::{Context, Result, bail};
use dialoguer::{Confirm, Password};
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf};
use tokio::fs;
use zeroize::{Zeroize, Zeroizing};

use kms_core::{
    crypto::aes::{decrypt_bytes_with_password, encrypt_bytes_with_password},
    crypto::envelope::{
        CiphertextContext, ENVELOPE_FORMAT_NAME, EncryptionPurpose, EnvelopeMetadata,
    },
    hsm::{
        client::send_hsm_request,
        protocol::{HsmRequest, HsmResponse, MasterKeyShares},
    },
    keyring_manifest::{KeyringManifest, MasterKeyStatus, MasterKeyVersionMetadata},
};

use crate::storage::files::{
    ShareFileRecord, load_keyring_manifest, load_share_directory, write_activation_manifest,
    write_keyring_manifest, write_share_file,
};

fn share_envelope_metadata(record: &ShareFileRecord) -> EnvelopeMetadata {
    EnvelopeMetadata::new(
        "ceremony-share-password",
        record.master_key_version,
        CiphertextContext::new(
            EncryptionPurpose::CeremonyShare,
            format!("ceremony:{}:share:{}", record.ceremony_id, record.index),
        ),
    )
}

fn next_manifest_generation(current: Option<u64>) -> Result<u64> {
    current
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Keyring manifest generation counter is exhausted"))
}

#[derive(Default)]
struct SecretShareStrings(Vec<(u8, String)>);

impl Drop for SecretShareStrings {
    fn drop(&mut self) {
        for (_, share) in &mut self.0 {
            share.zeroize();
        }
    }
}

pub async fn handle_interactive_ceremony(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
) -> Result<()> {
    handle_master_key_ceremony(socket_path, shares_count, threshold, output_dir, false).await
}

/// Creates and durably verifies a Pending key. Activation is a separate explicit command.
pub async fn handle_rotate_master_key(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
) -> Result<()> {
    handle_master_key_ceremony(socket_path, shares_count, threshold, output_dir, true).await
}

async fn handle_master_key_ceremony(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
    rotate: bool,
) -> Result<()> {
    if threshold < 2 || threshold > shares_count {
        bail!("Threshold must be at least 2 and no greater than total shares.");
    }

    let share_dir = output_dir.join("shares");
    fs::create_dir_all(&share_dir).await?;
    let previous_manifest = load_keyring_manifest(&share_dir).await?;
    if rotate
        != previous_manifest
            .as_ref()
            .is_some_and(|m| m.active_version.is_some())
    {
        bail!(
            "The existing signed keyring manifest does not match the requested initial/rotation ceremony."
        );
    }
    // Preflight generation before creating any pending key in vHSM or writing share files.
    let manifest_generation = next_manifest_generation(
        previous_manifest
            .as_ref()
            .map(|manifest| manifest.generation),
    )?;

    let request = if rotate {
        HsmRequest::GenerateMasterKeyVersion {
            threshold,
            total_shares: shares_count,
        }
    } else {
        HsmRequest::GenerateCeremony {
            threshold,
            total_shares: shares_count,
        }
    };
    let response = send_hsm_request(&socket_path, &request, None)
        .await
        .context("Could not connect to vHSM")?;
    let (ceremony_id, shares) = match response {
        HsmResponse::PendingMasterKeyGenerated {
            ceremony_id,
            shares,
        } => (ceremony_id, shares),
        HsmResponse::Error { code, message } => bail!("vHSM [{code}]: {message}"),
        _ => bail!("Unexpected vHSM response while generating pending key"),
    };
    let version = shares.version;

    let preparation = persist_verify_and_commit_pending(
        &socket_path,
        &share_dir,
        PendingCeremony {
            version,
            ceremony_id,
            threshold,
            total_shares: shares_count,
            shares,
            previous_manifest,
            manifest_generation,
        },
    )
    .await;
    if let Err(error) = preparation {
        let manifest_is_durable = load_keyring_manifest(&share_dir)
            .await
            .ok()
            .flatten()
            .is_some_and(|manifest| {
                manifest.versions.iter().any(|entry| {
                    entry.key_version == version
                        && entry.ceremony_id == ceremony_id
                        && entry.key_status == MasterKeyStatus::Pending
                })
            });
        if !manifest_is_durable {
            match send_hsm_request(
                &socket_path,
                &HsmRequest::CancelUncommittedPendingMasterKey {
                    version,
                    ceremony_id,
                },
                None,
            )
            .await
            {
                Ok(HsmResponse::PendingMasterKeyCeremonyCancelled) => {
                    if let Err(cleanup_error) =
                        remove_orphaned_share_files(&share_dir, version).await
                    {
                        eprintln!(
                            "Pending key was cancelled but orphaned share cleanup failed: {cleanup_error:#}"
                        );
                    }
                }
                cancel_result => eprintln!(
                    "Could not cancel uncommitted Pending key; existing active key remains unchanged: {cancel_result:?}"
                ),
            }
        }
        return Err(error);
    }
    println!(
        "Key version {version} is verified and durably recorded as Pending. Run activate-master-key only after explicit approval."
    );
    Ok(())
}

struct PendingCeremony {
    version: u32,
    ceremony_id: uuid::Uuid,
    threshold: u8,
    total_shares: u8,
    shares: MasterKeyShares,
    previous_manifest: Option<KeyringManifest>,
    manifest_generation: u64,
}

async fn persist_verify_and_commit_pending(
    socket_path: &str,
    share_dir: &std::path::Path,
    ceremony: PendingCeremony,
) -> Result<()> {
    let PendingCeremony {
        version,
        ceremony_id,
        threshold,
        total_shares,
        shares,
        previous_manifest,
        manifest_generation,
    } = ceremony;
    if shares.version != version
        || shares.threshold != threshold
        || shares.total_shares != total_shares
    {
        bail!("vHSM returned share metadata inconsistent with the ceremony request");
    }
    let mut passwords = BTreeMap::<u8, Zeroizing<String>>::new();
    for (index, raw_share) in &shares.shares {
        println!("Officer {index}: protect this share.");
        let password = Zeroizing::new(
            Password::new()
                .with_prompt(format!("Set password/PIN for share {index}"))
                .interact()?,
        );
        let confirm = Zeroizing::new(Password::new().with_prompt("Confirm password").interact()?);
        if *password != *confirm {
            bail!("Share passwords do not match.");
        }
        let metadata = EnvelopeMetadata::new(
            "ceremony-share-password",
            version,
            CiphertextContext::new(
                EncryptionPurpose::CeremonyShare,
                format!("ceremony:{ceremony_id}:share:{index}"),
            ),
        );
        let container = encrypt_bytes_with_password(&password, raw_share.as_bytes(), &metadata)?;
        let path = write_share_file(
            share_dir,
            version,
            ceremony_id,
            *index,
            threshold,
            total_shares,
            container,
        )
        .await?;
        passwords.insert(*index, password);
        println!("Saved encrypted share to {}", path.display());
    }

    let stored_records = load_share_directory(share_dir).await?;
    let mut persisted_shares = SecretShareStrings::default();
    for record in stored_records
        .iter()
        .filter(|record| record.master_key_version == version)
    {
        if record.ceremony_id != ceremony_id
            || record.threshold != threshold
            || record.total_shares != total_shares
        {
            bail!("Stored share metadata does not match this pending ceremony.");
        }
        let password = passwords
            .get(&record.index)
            .ok_or_else(|| anyhow::anyhow!("Unexpected stored share index {}", record.index))?;
        let metadata = share_envelope_metadata(record);
        let mut bytes = decrypt_bytes_with_password(password, &record.container, &metadata)?;
        let share = Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *bytes))
                .context("Stored share is not valid UTF-8")?,
        );
        persisted_shares.0.push((record.index, share.to_string()));
    }
    if persisted_shares.0.len() != total_shares as usize {
        bail!("Not all expected shares were durably written; activation is blocked.");
    }

    match send_hsm_request(
        socket_path,
        &HsmRequest::VerifyPendingMasterKeyShares {
            ceremony_id,
            shares: MasterKeyShares {
                version,
                threshold,
                total_shares,
                shares: std::mem::take(&mut persisted_shares.0),
            },
        },
        None,
    )
    .await?
    {
        HsmResponse::PendingMasterKeyVerified => {}
        HsmResponse::Error { code, message } => {
            bail!("Stored-share verification failed [{code}]: {message}")
        }
        _ => bail!("Unexpected response while verifying stored shares"),
    }

    let mut manifest = match previous_manifest {
        Some(mut existing) => {
            existing.generation = manifest_generation;
            existing.versions.push(version_metadata(
                version,
                ceremony_id,
                threshold,
                total_shares,
                MasterKeyStatus::Pending,
            ));
            existing
        }
        None => KeyringManifest {
            format_version: 1,
            keyring_id: uuid::Uuid::now_v7(),
            generation: manifest_generation,
            active_version: None,
            versions: vec![version_metadata(
                version,
                ceremony_id,
                threshold,
                total_shares,
                MasterKeyStatus::Pending,
            )],
            integrity: None,
        },
    };
    manifest.integrity = None;
    let manifest = authenticate_manifest(socket_path, manifest, version).await?;
    write_keyring_manifest(share_dir, &manifest).await?;
    match send_hsm_request(
        socket_path,
        &HsmRequest::CommitPendingMasterKeyManifest {
            manifest: manifest.clone(),
        },
        None,
    )
    .await?
    {
        HsmResponse::PendingMasterKeyManifestCommitted => Ok(()),
        HsmResponse::Error { code, message } => bail!(
            "Pending manifest is durable but vHSM did not acknowledge it [{code}]: {message}; retry activation"
        ),
        _ => bail!("Pending manifest is durable but vHSM returned an unexpected commit response"),
    }
}

async fn remove_orphaned_share_files(share_dir: &std::path::Path, version: u32) -> Result<()> {
    let prefix = format!("master_key_v{version}_share_");
    let mut entries = fs::read_dir(share_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(&prefix))
        {
            fs::remove_file(path).await?;
        }
    }
    Ok(())
}

pub async fn handle_activate_master_key(socket_path: String, shares_dir: PathBuf) -> Result<()> {
    let mut manifest = load_keyring_manifest(&shares_dir)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Signed keyring manifest is missing"))?;
    let pending_versions: Vec<u32> = manifest
        .versions
        .iter()
        .filter(|entry| entry.key_status == MasterKeyStatus::Pending)
        .map(|entry| entry.key_version)
        .collect();
    if pending_versions.len() != 1 {
        if pending_versions.is_empty()
            && let Some(active_version) = manifest.active_version
        {
            let finalized = send_hsm_request(
                &socket_path,
                &HsmRequest::FinalizeMasterKeyActivation {
                    manifest: manifest.clone(),
                },
                None,
            )
            .await;
            if matches!(finalized, Ok(HsmResponse::MasterKeyInitialized)) {
                if let Some(entry) = manifest
                    .versions
                    .iter()
                    .find(|entry| entry.key_version == active_version)
                {
                    if let Err(error) =
                        record_activation_audit(&manifest, active_version, entry.ceremony_id).await
                    {
                        eprintln!(
                            "Activation was committed; audit remains pending for retry: {error:#}"
                        );
                    } else {
                        authorize_keyring(&socket_path, &manifest).await?;
                        let _ = fs::remove_file(shares_dir.join("keyring-activation.json")).await;
                    }
                }
                println!(
                    "Previously prepared activation for version {active_version} was finalized."
                );
                return Ok(());
            }
            let status = send_hsm_request(&socket_path, &HsmRequest::Status, None).await?;
            if matches!(status, HsmResponse::StatusInfo { keyring_loaded: true, active_key_version, .. } if active_key_version == active_version)
            {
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
                    HsmResponse::Error { code, message } => {
                        bail!("Active manifest failed vHSM verification [{code}]: {message}")
                    }
                    _ => bail!("Unexpected active-manifest verification response"),
                }
                if let Some(entry) = manifest
                    .versions
                    .iter()
                    .find(|entry| entry.key_version == active_version)
                {
                    if let Err(error) =
                        record_activation_audit(&manifest, active_version, entry.ceremony_id).await
                    {
                        eprintln!(
                            "Active keyring is healthy, but audit registration remains pending: {error:#}"
                        );
                    } else {
                        authorize_keyring(&socket_path, &manifest).await?;
                        let _ = fs::remove_file(shares_dir.join("keyring-activation.json")).await;
                    }
                }
                println!("Manifest-selected active version {active_version} is already loaded.");
                return Ok(());
            }
        }
        bail!(
            "Exactly one Pending version is required for activation; found {}",
            pending_versions.len()
        );
    }
    // Check the next generation before any share recovery or vHSM request in the activation path.
    let activation_generation = next_manifest_generation(Some(manifest.generation))?;
    let target = pending_versions[0];
    if !Confirm::new()
        .with_prompt(format!("Explicitly activate master-key version {target}?"))
        .default(false)
        .interact()?
    {
        bail!("Activation cancelled. The key remains Pending.");
    }
    let records = load_share_directory(&shares_dir).await?;
    let versions = recover_all_manifest_shares(&manifest, records).await?;
    let ceremony_id = manifest
        .versions
        .iter()
        .find(|entry| entry.key_version == target)
        .expect("pending version came from this manifest")
        .ceremony_id;
    let pending_shares = versions
        .iter()
        .find(|entry| entry.version == target)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!("Recovered shares for Pending version {target} are missing")
        })?;
    match send_hsm_request(
        &socket_path,
        &HsmRequest::VerifyPendingMasterKeyShares {
            ceremony_id,
            shares: pending_shares,
        },
        None,
    )
    .await?
    {
        HsmResponse::PendingMasterKeyVerified => {}
        HsmResponse::Error { code, message } => {
            bail!("Pending share verification failed [{code}]: {message}")
        }
        _ => bail!("Unexpected response while verifying Pending shares"),
    }
    match send_hsm_request(
        &socket_path,
        &HsmRequest::CommitPendingMasterKeyManifest {
            manifest: manifest.clone(),
        },
        None,
    )
    .await?
    {
        HsmResponse::PendingMasterKeyManifestCommitted => {}
        HsmResponse::Error { code, message } => {
            bail!("Pending manifest could not be resumed [{code}]: {message}")
        }
        _ => bail!("Unexpected response while resuming Pending manifest"),
    }
    let target_entry = manifest
        .versions
        .iter_mut()
        .find(|entry| entry.key_version == target)
        .expect("pending version came from this manifest");
    target_entry.key_status = MasterKeyStatus::Active;
    for entry in &mut manifest.versions {
        if Some(entry.key_version) == manifest.active_version {
            entry.key_status = MasterKeyStatus::Retired;
        }
    }
    manifest.active_version = Some(target);
    manifest.generation = activation_generation;
    manifest.integrity = None;
    let manifest = authenticate_manifest(&socket_path, manifest, target).await?;

    // Persist an activation authorization first; key operations still use the old ring until finalize.
    write_activation_manifest(&shares_dir, &manifest).await?;
    match send_hsm_request(
        &socket_path,
        &HsmRequest::ActivateMasterKeyVersion {
            manifest: manifest.clone(),
            versions,
        },
        None,
    )
    .await?
    {
        HsmResponse::MasterKeyActivationPrepared => {
            if let Err(error) = write_keyring_manifest(&shares_dir, &manifest).await {
                let _ = send_hsm_request(
                    &socket_path,
                    &HsmRequest::CancelPreparedMasterKeyActivation { ceremony_id },
                    None,
                )
                .await;
                return Err(error).context("Could not persist Active manifest; keyring activation was cancelled or remains safely uncommitted");
            }
            match send_hsm_request(
                &socket_path,
                &HsmRequest::FinalizeMasterKeyActivation {
                    manifest: manifest.clone(),
                },
                None,
            )
            .await?
            {
                HsmResponse::MasterKeyInitialized => {
                    if let Err(error) =
                        record_activation_audit(&manifest, target, ceremony_id).await
                    {
                        eprintln!(
                            "Activation committed; audit registration deferred to KMS startup reconciliation: {error:#}"
                        );
                    } else {
                        authorize_keyring(&socket_path, &manifest).await?;
                        let _ = fs::remove_file(shares_dir.join("keyring-activation.json")).await;
                    }
                    println!(
                        "Master-key version {target} is active; earlier versions remain available for decryption."
                    );
                    Ok(())
                }
                HsmResponse::Error { code, message } => bail!(
                    "Active manifest is durable but vHSM finalization failed [{code}]: {message}; retry activation or restart and unseal"
                ),
                _ => bail!(
                    "Active manifest is durable but vHSM returned an unexpected finalization response; retry activation or restart and unseal"
                ),
            }
        }
        HsmResponse::Error { code, message } => bail!("Activation failed [{code}]: {message}"),
        _ => bail!("Unexpected response while activating master key"),
    }
}

async fn authorize_keyring(socket_path: &str, manifest: &KeyringManifest) -> Result<()> {
    match send_hsm_request(
        socket_path,
        &HsmRequest::AuthorizeKeyringOperations {
            manifest: manifest.clone(),
        },
        None,
    )
    .await?
    {
        HsmResponse::KeyringOperationsAuthorized => Ok(()),
        HsmResponse::Error { code, message } => {
            bail!("vHSM refused to authorize audited keyring [{code}]: {message}")
        }
        _ => bail!("Unexpected vHSM response while authorizing keyring operations"),
    }
}

#[derive(Serialize)]
struct ActivationAuditRequest {
    operation: &'static str,
    ceremony_id: uuid::Uuid,
    algorithm: &'static str,
    status: &'static str,
    metadata: serde_json::Value,
}

async fn record_activation_audit(
    manifest: &KeyringManifest,
    version: u32,
    ceremony_id: uuid::Uuid,
) -> Result<()> {
    let config = crate::cli::hmac::resolve_cli_config(None, None, None)?;
    let body = serde_json::to_vec(&ActivationAuditRequest {
        operation: "MasterKeyActivated",
        ceremony_id,
        algorithm: "AES-256-GCM",
        status: "SUCCESS",
        metadata: serde_json::json!({
            "keyring_id": manifest.keyring_id,
            "manifest_generation": manifest.generation,
            "key_version": version,
        }),
    })?;
    let path = "/api/v1/ceremonies";
    let headers = crate::cli::hmac::build_signed_request_headers_with_body(
        &config,
        "POST",
        path,
        Some(&body),
    )?;
    let response = reqwest::Client::new()
        .post(format!(
            "{}{}",
            config.service_url.trim_end_matches('/'),
            path
        ))
        .headers(headers)
        .body(body)
        .send()
        .await?;
    if !response.status().is_success() {
        bail!(
            "KMS audit endpoint returned {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        );
    }
    Ok(())
}

async fn authenticate_manifest(
    socket_path: &str,
    manifest: KeyringManifest,
    signer_key_version: u32,
) -> Result<KeyringManifest> {
    match send_hsm_request(
        socket_path,
        &HsmRequest::AuthenticateKeyringManifest {
            manifest,
            signer_key_version,
        },
        None,
    )
    .await?
    {
        HsmResponse::KeyringManifestAuthenticated { manifest } => Ok(manifest),
        HsmResponse::Error { code, message } => {
            bail!("vHSM rejected keyring manifest [{code}]: {message}")
        }
        _ => bail!("Unexpected response while authenticating keyring manifest"),
    }
}

fn version_metadata(
    version: u32,
    ceremony_id: uuid::Uuid,
    threshold: u8,
    total_shares: u8,
    status: MasterKeyStatus,
) -> MasterKeyVersionMetadata {
    MasterKeyVersionMetadata {
        key_version: version,
        algorithm_id: "AES-256-GCM".into(),
        key_purpose: "master_key".into(),
        key_status: status,
        parameters: BTreeMap::from([
            ("key_bits".into(), "256".into()),
            ("nonce_bits".into(), "96".into()),
            ("tag_bits".into(), "128".into()),
        ]),
        ceremony_id,
        threshold,
        total_shares,
        wrapped_key_format: ENVELOPE_FORMAT_NAME.into(),
    }
}

pub(crate) async fn recover_all_manifest_shares(
    manifest: &KeyringManifest,
    records: Vec<ShareFileRecord>,
) -> Result<Vec<MasterKeyShares>> {
    let mut result = Vec::with_capacity(manifest.versions.len());
    for metadata in &manifest.versions {
        let version_records: Vec<_> = records
            .iter()
            .filter(|record| record.master_key_version == metadata.key_version)
            .collect();
        if version_records.len() < metadata.threshold as usize {
            bail!(
                "Insufficient persisted shares for required master-key version {}",
                metadata.key_version
            );
        }
        if version_records.len() > metadata.total_shares as usize {
            bail!(
                "Too many persisted shares for version {}",
                metadata.key_version
            );
        }
        if version_records.iter().any(|record| {
            record.ceremony_id != metadata.ceremony_id
                || record.threshold != metadata.threshold
                || record.total_shares != metadata.total_shares
        }) {
            bail!(
                "Persisted shares conflict with manifest metadata for version {}",
                metadata.key_version
            );
        }
        let mut all_indices = std::collections::HashSet::new();
        if version_records.iter().any(|record| {
            record.index == 0
                || record.index > metadata.total_shares
                || !all_indices.insert(record.index)
        }) {
            bail!(
                "Invalid or duplicate share index for version {}",
                metadata.key_version
            );
        }
        let mut shares = SecretShareStrings(Vec::with_capacity(metadata.threshold as usize));
        for record in version_records {
            let password = Zeroizing::new(
                Password::new()
                    .with_prompt(format!(
                        "Password for officer {} (master-key version {})",
                        record.index, metadata.key_version
                    ))
                    .allow_empty_password(false)
                    .interact()?,
            );
            let share_metadata = share_envelope_metadata(record);
            let mut bytes =
                decrypt_bytes_with_password(&password, &record.container, &share_metadata)
                    .with_context(|| {
                        format!(
                            "Could not decrypt share {} for version {}",
                            record.index, metadata.key_version
                        )
                    })?;
            let share = Zeroizing::new(
                String::from_utf8(std::mem::take(&mut *bytes))
                    .context("Decrypted share is not UTF-8")?,
            );
            shares.0.push((record.index, share.to_string()));
            if shares.0.len() == metadata.threshold as usize {
                break;
            }
        }
        if shares.0.len() != metadata.threshold as usize {
            bail!(
                "Could not recover threshold shares for version {}",
                metadata.key_version
            );
        }
        result.push(MasterKeyShares {
            version: metadata.key_version,
            threshold: metadata.threshold,
            total_shares: metadata.total_shares,
            shares: std::mem::take(&mut shares.0),
        });
    }
    Ok(result)
}

#[cfg(test)]
mod generation_tests {
    use super::*;

    fn manifest(generation: u64) -> KeyringManifest {
        KeyringManifest {
            format_version: 1,
            keyring_id: uuid::Uuid::now_v7(),
            generation,
            active_version: None,
            versions: Vec::new(),
            integrity: None,
        }
    }

    #[test]
    fn manifest_generation_increments_safely() {
        assert_eq!(next_manifest_generation(None).unwrap(), 1);
        assert_eq!(next_manifest_generation(Some(41)).unwrap(), 42);
    }

    #[test]
    fn exhausted_manifest_generation_is_an_error_without_mutating_manifest() {
        let unchanged_manifest = manifest(u64::MAX);
        let original = unchanged_manifest.clone();
        let error = next_manifest_generation(Some(unchanged_manifest.generation)).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("generation counter is exhausted")
        );
        assert_eq!(unchanged_manifest.generation, original.generation);
        assert_eq!(unchanged_manifest.keyring_id, original.keyring_id);
        assert_eq!(unchanged_manifest.versions, original.versions);
    }
}
