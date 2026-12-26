use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use tokio::fs;

use kms_core::hsm::{
    client::send_hsm_request,
    protocol::{HsmRequest, HsmResponse},
};

use crate::{
    cli::ceremony::recover_all_manifest_shares,
    storage::files::{
        ShareFileRecord, load_keyring_manifest, load_share_directory, validate_share_record,
    },
};

pub async fn handle_unseal_hsm(
    socket_path: String,
    _threshold: u8,
    shares_dir: PathBuf,
    share_files: Vec<PathBuf>,
) -> Result<()> {
    let manifest = load_keyring_manifest(&shares_dir)
        .await?
        .ok_or_else(|| anyhow::anyhow!("A signed keyring manifest is required for unseal"))?;
    match send_hsm_request(&socket_path, &HsmRequest::Status, None).await? {
        HsmResponse::StatusInfo {
            initialized,
            keyring_loaded: true,
            active_key_version,
            ..
        } => {
            if manifest.active_version != Some(active_key_version) {
                bail!(
                    "Loaded vHSM active version does not match the signed manifest; refusing to replace the loaded keyring"
                );
            }
            if initialized {
                match send_hsm_request(
                    &socket_path,
                    &HsmRequest::VerifyCurrentKeyringManifest {
                        manifest: manifest.clone(),
                    },
                    None,
                )
                .await?
                {
                    HsmResponse::KeyringManifestVerified => {
                        println!(
                            "Signed keyring manifest is already loaded, authorized, and verified; no unseal action was needed."
                        );
                        return Ok(());
                    }
                    HsmResponse::Error { .. } => {
                        bail!(
                            "Loaded vHSM keyring does not match the signed manifest; refusing to continue"
                        )
                    }
                    _ => bail!("Unexpected vHSM response while checking the loaded manifest"),
                }
            }
            println!(
                "Keyring is loaded but awaiting KMS authorization; do not generate or replace shares."
            );
            return Ok(());
        }
        HsmResponse::StatusInfo { .. } => {}
        HsmResponse::Error { code, message } => {
            bail!("Could not inspect vHSM before unseal [{code}]: {message}")
        }
        _ => bail!("Unexpected vHSM status response before unseal"),
    }
    let records = if share_files.is_empty() {
        load_share_directory(&shares_dir).await?
    } else {
        let mut records = Vec::with_capacity(share_files.len());
        for path in share_files {
            let text = fs::read_to_string(&path)
                .await
                .with_context(|| format!("Cannot read share file {}", path.display()))?;
            let record: ShareFileRecord = serde_json::from_str(&text)
                .with_context(|| format!("Invalid share file {}", path.display()))?;
            validate_share_record(&record)
                .with_context(|| format!("Share integrity check failed for {}", path.display()))?;
            records.push(record);
        }
        records
    };
    let versions = recover_all_manifest_shares(&manifest, records).await?;
    let active_version = manifest.active_version;

    match send_hsm_request(
        &socket_path,
        &HsmRequest::LoadMasterKeyring { manifest, versions },
        None,
    )
    .await?
    {
        HsmResponse::MasterKeyInitialized => {
            if let Some(version) = active_version {
                println!(
                    "Shamir threshold satisfied; signed keyring restored. Manifest-selected active version: {version}."
                );
            } else {
                println!(
                    "Pending keyring restored without activation. Explicit approval and activation are still required."
                );
            }
            Ok(())
        }
        HsmResponse::Error { code, message } => bail!("vHSM rejected keyring [{code}]: {message}"),
        _ => bail!("Unexpected vHSM response while restoring keyring"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::hsm::protocol::MasterKeyShares;

    fn parse_versioned_share_lines(input: &str, threshold: u8) -> Result<Vec<MasterKeyShares>> {
        let mut grouped = std::collections::BTreeMap::<u32, Vec<(u8, String)>>::new();
        for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let mut fields = line.splitn(3, ':');
            let version = fields.next().context("missing version")?.parse::<u32>()?;
            let index = fields.next().context("missing index")?.parse::<u8>()?;
            let share = fields.next().context("missing share")?.to_string();
            grouped.entry(version).or_default().push((index, share));
        }
        grouped
            .into_iter()
            .map(|(version, shares)| {
                if shares.len() < threshold as usize {
                    bail!("Not enough shares for version {version}");
                }
                let mut indices = std::collections::HashSet::new();
                if shares.iter().any(|(index, _)| !indices.insert(*index)) {
                    bail!("Duplicate share index");
                }
                Ok(MasterKeyShares {
                    version,
                    threshold,
                    total_shares: shares.len() as u8,
                    shares,
                })
            })
            .collect()
    }

    #[test]
    fn noninteractive_shares_are_grouped_by_version() -> Result<()> {
        let versions = parse_versioned_share_lines("1:1:a\n1:2:b\n3:1:c\n3:2:d\n", 2)?;
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, 1);
        assert_eq!(versions[1].version, 3);
        assert!(parse_versioned_share_lines("1:1:a\n1:1:b\n", 2).is_err());
        Ok(())
    }
}
