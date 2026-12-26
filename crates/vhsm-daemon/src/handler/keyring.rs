use std::collections::{BTreeMap, HashSet};

use kms_core::{
    crypto::envelope::ENVELOPE_FORMAT_NAME,
    hsm::protocol::MasterKeyShares,
    keyring_manifest::{KeyringManifest, MasterKeyStatus},
};
use zeroize::Zeroizing;

use crate::{crypto, state::PendingMasterKey};

pub(super) type ReconstructedKeyring = (
    Option<(u32, Zeroizing<Vec<u8>>)>,
    BTreeMap<u32, Zeroizing<Vec<u8>>>,
    BTreeMap<u32, PendingMasterKey>,
);

pub(super) fn reconstruct_manifest_keyring(
    manifest: &KeyringManifest,
    versions: &[MasterKeyShares],
) -> Result<ReconstructedKeyring, String> {
    if manifest.format_version != 1 || manifest.keyring_id.is_nil() || manifest.generation == 0 {
        return Err("Invalid or unsupported keyring manifest header".into());
    }
    if versions.len() != manifest.versions.len() || versions.is_empty() {
        return Err("Supplied key versions do not match the manifest".into());
    }

    let mut metadata_by_version = BTreeMap::new();
    let mut active_count = 0usize;
    for metadata in &manifest.versions {
        if metadata.key_version == 0
            || metadata.key_version > i32::MAX as u32
            || metadata.ceremony_id.is_nil()
            || metadata.threshold < 2
            || metadata.total_shares < metadata.threshold
            || metadata.algorithm_id != "AES-256-GCM"
            || metadata.key_purpose != "master_key"
            || metadata.wrapped_key_format != ENVELOPE_FORMAT_NAME
            || metadata.parameters.get("key_bits").map(String::as_str) != Some("256")
            || metadata.parameters.get("nonce_bits").map(String::as_str) != Some("96")
            || metadata.parameters.get("tag_bits").map(String::as_str) != Some("128")
        {
            return Err(format!(
                "Invalid metadata for master key version {}",
                metadata.key_version
            ));
        }
        if metadata.key_status == MasterKeyStatus::Active {
            active_count += 1;
        }
        if metadata_by_version
            .insert(metadata.key_version, metadata)
            .is_some()
        {
            return Err(format!(
                "Duplicate manifest version {}",
                metadata.key_version
            ));
        }
    }
    match manifest.active_version {
        Some(version)
            if active_count == 1
                && metadata_by_version
                    .get(&version)
                    .is_some_and(|metadata| metadata.key_status == MasterKeyStatus::Active) => {}
        None if active_count == 0
            && metadata_by_version
                .values()
                .all(|metadata| metadata.key_status == MasterKeyStatus::Pending) => {}
        _ => return Err("Manifest active version and per-version status disagree".into()),
    }
    if manifest
        .versions
        .windows(2)
        .any(|pair| pair[0].key_version >= pair[1].key_version)
    {
        return Err("Manifest key versions must be strictly increasing".into());
    }

    let mut keys = BTreeMap::new();
    for entry in versions {
        let Some(metadata) = metadata_by_version.get(&entry.version) else {
            return Err(format!("Unexpected master key version {}", entry.version));
        };
        if entry.threshold != metadata.threshold
            || entry.total_shares != metadata.total_shares
            || entry.shares.len() < metadata.threshold as usize
            || entry.shares.len() > metadata.total_shares as usize
        {
            return Err(format!(
                "Share threshold/count mismatch for version {}",
                entry.version
            ));
        }
        let mut indices = HashSet::new();
        if entry.shares.iter().any(|(index, _)| {
            *index == 0 || *index > metadata.total_shares || !indices.insert(*index)
        }) {
            return Err(format!(
                "Invalid or duplicate share index for version {}",
                entry.version
            ));
        }
        let key = crypto::reconstruct_master_key(&entry.shares)?;
        if keys.insert(entry.version, key).is_some() {
            return Err(format!(
                "Duplicate supplied master key version {}",
                entry.version
            ));
        }
    }

    let integrity = manifest
        .integrity
        .as_ref()
        .ok_or_else(|| "Keyring manifest has no integrity proof".to_string())?;
    let signer = keys
        .get(&integrity.signer_key_version)
        .ok_or_else(|| "Manifest signer version is missing from the keyring".to_string())?;
    manifest.verify(signer.as_slice(), integrity.signer_key_version)?;

    let mut active = None;
    let mut retired = BTreeMap::new();
    let mut pending = BTreeMap::new();
    for (version, key) in keys {
        let metadata = metadata_by_version[&version];
        match metadata.key_status {
            MasterKeyStatus::Active => active = Some((version, key)),
            MasterKeyStatus::Retired => {
                retired.insert(version, key);
            }
            MasterKeyStatus::Pending => {
                pending.insert(
                    version,
                    PendingMasterKey {
                        key,
                        ceremony_id: metadata.ceremony_id,
                        threshold: metadata.threshold,
                        total_shares: metadata.total_shares,
                        verified: true,
                    },
                );
            }
        }
    }
    Ok((active, retired, pending))
}

pub(super) fn validate_manifest_transition(
    current: Option<&KeyringManifest>,
    next: &KeyringManifest,
    signer_version: u32,
    pending_keys: &BTreeMap<u32, PendingMasterKey>,
) -> Result<(), String> {
    let Some(signer) = pending_keys.get(&signer_version) else {
        return Err("Only a pending key can authenticate a ceremony manifest".into());
    };
    if !signer.verified {
        return Err("Pending shares must be verified before manifest authentication".into());
    }
    let signed_entry = next
        .versions
        .iter()
        .find(|metadata| metadata.key_version == signer_version)
        .ok_or_else(|| "Manifest does not include the signing key version".to_string())?;
    if signed_entry.ceremony_id != signer.ceremony_id
        || signed_entry.threshold != signer.threshold
        || signed_entry.total_shares != signer.total_shares
    {
        return Err("Manifest pending-key metadata does not match the ceremony".into());
    }

    match current {
        None => {
            if next.generation != 1
                || next.active_version.is_some()
                || next.versions.len() != 1
                || signed_entry.key_status != MasterKeyStatus::Pending
            {
                return Err("Initial ceremony manifest must contain only one Pending key".into());
            }
        }
        Some(current) => {
            if next.keyring_id != current.keyring_id
                || current.generation.checked_add(1) != Some(next.generation)
            {
                return Err("Keyring identity or manifest generation is invalid".into());
            }
            let is_activation = signed_entry.key_status == MasterKeyStatus::Active;
            if is_activation && next.active_version != Some(signer_version) {
                return Err("Activation manifest does not select the pending key".into());
            }
            if !is_activation && next.active_version != current.active_version {
                return Err("Pending manifest cannot change the active key version".into());
            }
            if next.versions.len() != current.versions.len() + usize::from(!is_activation) {
                return Err(
                    "Manifest transition dropped or added an unexpected key version".into(),
                );
            }
            for old in &current.versions {
                let updated = next
                    .versions
                    .iter()
                    .find(|entry| entry.key_version == old.key_version)
                    .ok_or_else(|| {
                        format!("Manifest dropped required key version {}", old.key_version)
                    })?;
                let mut expected = old.clone();
                if is_activation && old.key_version == signer_version {
                    expected.key_status = MasterKeyStatus::Active;
                } else if is_activation && current.active_version == Some(old.key_version) {
                    expected.key_status = MasterKeyStatus::Retired;
                }
                if *updated != expected {
                    return Err(format!(
                        "Unexpected metadata change for key version {}",
                        old.key_version
                    ));
                }
            }
            if is_activation {
                if next
                    .versions
                    .iter()
                    .any(|entry| entry.key_status == MasterKeyStatus::Pending)
                {
                    return Err("Another pending ceremony prevents activation".into());
                }
            } else if signed_entry.key_status != MasterKeyStatus::Pending
                || !current
                    .versions
                    .iter()
                    .all(|old| next.versions.iter().any(|entry| entry == old))
            {
                return Err("Pending manifest must preserve the existing keyring".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::keyring_manifest::MasterKeyVersionMetadata;

    #[test]
    fn manifest_generation_overflow_is_rejected_without_wrapping() {
        let ceremony_id = uuid::Uuid::now_v7();
        let keyring_id = uuid::Uuid::now_v7();
        let entry = MasterKeyVersionMetadata {
            key_version: 1,
            algorithm_id: "AES-256-GCM".into(),
            key_purpose: "master_key".into(),
            key_status: MasterKeyStatus::Pending,
            parameters: BTreeMap::from([
                ("key_bits".into(), "256".into()),
                ("nonce_bits".into(), "96".into()),
                ("tag_bits".into(), "128".into()),
            ]),
            ceremony_id,
            threshold: 2,
            total_shares: 3,
            wrapped_key_format: ENVELOPE_FORMAT_NAME.into(),
        };
        let current = KeyringManifest {
            format_version: 1,
            keyring_id,
            generation: u64::MAX,
            active_version: None,
            versions: Vec::new(),
            integrity: None,
        };
        let next = KeyringManifest {
            generation: 0,
            versions: vec![entry],
            ..current.clone()
        };
        let pending = BTreeMap::from([(
            1,
            PendingMasterKey {
                key: Zeroizing::new(vec![1; 32]),
                ceremony_id,
                threshold: 2,
                total_shares: 3,
                verified: true,
            },
        )]);

        assert!(validate_manifest_transition(Some(&current), &next, 1, &pending).is_err());
    }
}
