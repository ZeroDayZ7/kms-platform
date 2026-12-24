use anyhow::{Context, Result, bail};
use dialoguer::Password;
use std::collections::{BTreeMap, HashSet};
use std::io::{IsTerminal, stdin};
use std::path::PathBuf;
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

use kms_core::crypto::aes::decrypt_bytes_with_password;
use kms_core::hsm::client::send_hsm_request;
use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};

use crate::storage::files::{ShareFileRecord, load_share_directory};

pub async fn handle_unseal_hsm(
    socket_path: String,
    threshold: u8,
    shares_dir: PathBuf,
    share_files: Vec<PathBuf>,
) -> Result<()> {
    if threshold == 0 {
        bail!("The share threshold must be greater than zero");
    }

    let versions = if stdin().is_terminal() {
        let records = if share_files.is_empty() {
            load_share_directory(&shares_dir).await?
        } else {
            let mut records = Vec::with_capacity(share_files.len());
            for path in share_files {
                if !path.is_file() {
                    bail!("Share file does not exist: {}", path.display());
                }
                let content = tokio::fs::read_to_string(&path)
                    .await
                    .with_context(|| format!("Cannot read share file: {}", path.display()))?;
                records.push(
                    serde_json::from_str::<ShareFileRecord>(&content)
                        .with_context(|| format!("Invalid share JSON: {}", path.display()))?,
                );
            }
            records
        };
        recover_share_records(records).await?
    } else {
        let mut input = String::new();
        if let Ok(env_shares) = std::env::var("UNSEAL_SHARES") {
            input = env_shares;
        } else {
            tokio::io::stdin().read_to_string(&mut input).await?;
        }
        parse_versioned_share_lines(&input, threshold)?
    };

    if versions.is_empty() {
        bail!("No versioned master-key shares were supplied");
    }
    let active_version = versions
        .iter()
        .map(|entry| entry.version)
        .max()
        .ok_or_else(|| anyhow::anyhow!("No active master key version was selected"))?;
    let request = HsmRequest::LoadMasterKeyring {
        active_version,
        versions,
    };

    match send_hsm_request(&socket_path, &request, None).await? {
        HsmResponse::MasterKeyInitialized => {
            println!("vHSM keyring loaded with active master-key version {active_version}.");
            Ok(())
        }
        HsmResponse::Error { code, message } => bail!("vHSM rejected keyring [{code}]: {message}"),
        _ => bail!("Unexpected response while loading vHSM keyring"),
    }
}

async fn recover_share_records(mut records: Vec<ShareFileRecord>) -> Result<Vec<MasterKeyShares>> {
    if records.is_empty() {
        bail!("No share files were found");
    }
    records.sort_by_key(|record| (record.master_key_version, record.index));
    let mut groups: BTreeMap<u32, Vec<ShareFileRecord>> = BTreeMap::new();
    for record in records {
        if record.master_key_version == 0 || record.threshold == 0 {
            bail!("Share metadata has an invalid version or threshold");
        }
        groups
            .entry(record.master_key_version)
            .or_default()
            .push(record);
    }

    let mut recovered_versions = Vec::with_capacity(groups.len());
    for (version, version_records) in groups {
        let threshold = version_records
            .first()
            .map(|record| record.threshold)
            .ok_or_else(|| anyhow::anyhow!("Empty share group for version {version}"))?;
        if version_records
            .iter()
            .any(|record| record.threshold != threshold || record.total_shares == 0)
        {
            bail!("Inconsistent share metadata for master-key version {version}");
        }
        let mut indices = HashSet::new();
        let mut recovered = Vec::with_capacity(threshold as usize);
        println!("Recovering master-key version {version} from {threshold} officers.");
        for record in version_records {
            if !indices.insert(record.index) {
                bail!(
                    "Duplicate share index {} for version {version}",
                    record.index
                );
            }
            if recovered.len() == threshold as usize {
                break;
            }

            for attempt in 1..=3 {
                let password = Zeroizing::new(
                    Password::new()
                        .with_prompt(format!(
                            "PIN/password for officer {} (version {version}, attempt {attempt}/3)",
                            record.index
                        ))
                        .allow_empty_password(false)
                        .interact()?,
                );
                match decrypt_bytes_with_password(&password, &record.container) {
                    Ok(share_bytes) => {
                        let share_bytes = Zeroizing::new(share_bytes);
                        let share = Zeroizing::new(
                            String::from_utf8(share_bytes.to_vec())
                                .context("Decrypted share is not valid UTF-8")?,
                        );
                        recovered.push((record.index, share.to_string()));
                        break;
                    }
                    Err(error) if attempt == 3 => {
                        eprintln!("Could not decrypt officer {} share: {error}", record.index);
                    }
                    Err(_) => {}
                }
            }
        }
        if recovered.len() < threshold as usize {
            bail!("Not enough valid shares for master-key version {version}");
        }
        recovered_versions.push(MasterKeyShares {
            version,
            threshold,
            shares: recovered,
        });
    }
    Ok(recovered_versions)
}

fn parse_versioned_share_lines(input: &str, threshold: u8) -> Result<Vec<MasterKeyShares>> {
    let mut grouped: BTreeMap<u32, Vec<(u8, String)>> = BTreeMap::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let mut fields = line.splitn(3, ':');
        let version = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("Expected version:index:share"))?
            .parse::<u32>()
            .context("Invalid master-key version")?;
        let index = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("Expected version:index:share"))?
            .parse::<u8>()
            .context("Invalid share index")?;
        let share = fields
            .next()
            .filter(|share| !share.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Expected non-empty share in version:index:share"))?;
        if version == 0 || index == 0 {
            bail!("Master-key versions and share indices must be greater than zero");
        }
        grouped
            .entry(version)
            .or_default()
            .push((index, share.to_string()));
    }

    let mut versions = Vec::with_capacity(grouped.len());
    for (version, shares) in grouped {
        if shares.len() < threshold as usize {
            bail!("Not enough shares supplied for master-key version {version}");
        }
        let mut seen = HashSet::new();
        for (index, _) in &shares {
            if !seen.insert(*index) {
                bail!("Duplicate share index {index} for version {version}");
            }
        }
        versions.push(MasterKeyShares {
            version,
            threshold,
            shares: shares.into_iter().take(threshold as usize).collect(),
        });
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;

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
