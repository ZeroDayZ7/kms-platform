use std::sync::Arc;

use kms_core::{
    hsm::protocol::{HsmResponse, MasterKeyShares},
    keyring_manifest::{KeyringManifest, MasterKeyStatus},
};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::state::{PendingMasterKey, PreparedMasterKeyring, VhsmState};

use super::{reconstruct_manifest_keyring, validate_manifest_transition};

pub(super) async fn generate_ceremony(
    state: Arc<RwLock<VhsmState>>,
    threshold: u8,
    total_shares: u8,
) -> HsmResponse {
    let guard = state.read().await;
    if guard.initialized || !guard.pending_master_keys.is_empty() {
        return HsmResponse::Error {
            code: 400,
            message: "A keyring or pending ceremony already exists.".to_string(),
        };
    }
    drop(guard);

    match crate::crypto::generate_and_split_master_key(total_shares, threshold) {
        Ok((raw_master_key, shares)) => {
            let mut guard = state.write().await;
            if guard.initialized || !guard.pending_master_keys.is_empty() {
                return HsmResponse::Error {
                    code: 409,
                    message: "A keyring or pending ceremony already exists".to_string(),
                };
            }
            let ceremony_id = uuid::Uuid::now_v7();
            guard.pending_master_keys.insert(
                1,
                PendingMasterKey {
                    key: raw_master_key,
                    ceremony_id,
                    threshold,
                    total_shares,
                    verified: false,
                },
            );
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id,
                shares: MasterKeyShares {
                    version: 1,
                    threshold,
                    total_shares,
                    shares: shares
                        .into_iter()
                        .map(|share| (share.index, share.value.to_string()))
                        .collect(),
                },
            }
        }
        Err(message) => HsmResponse::Error { code: 500, message },
    }
}

pub(super) async fn load_keyring(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
    versions: Vec<MasterKeyShares>,
) -> HsmResponse {
    let (active, retired, pending) = match reconstruct_manifest_keyring(&manifest, &versions) {
        Ok(recovered) => recovered,
        Err(message) => return HsmResponse::Error { code: 422, message },
    };
    let mut guard = state.write().await;
    if guard.initialized || guard.prepared_keyring.is_some() {
        return HsmResponse::Error {
            code: 409,
            message: "vHSM keyring is initialized or a keyring activation is prepared".to_string(),
        };
    }
    guard.master_key = active.map(|(_, key)| key);
    guard.retired_master_keys = retired;
    guard.pending_master_keys = pending;
    guard.active_key_version = manifest.active_version.unwrap_or(0);
    guard.initialized = false;
    guard.keyring_manifest = Some(manifest);
    HsmResponse::MasterKeyInitialized
}

pub(super) async fn verify_pending_shares(
    state: Arc<RwLock<VhsmState>>,
    ceremony_id: uuid::Uuid,
    shares: MasterKeyShares,
) -> HsmResponse {
    let version = shares.version;
    let threshold = shares.threshold;
    let total_shares = shares.total_shares;
    let guard = state.read().await;
    let Some(pending) = guard.pending_master_keys.get(&version) else {
        return HsmResponse::Error {
            code: 404,
            message: format!("Pending master key version {version} was not found"),
        };
    };
    if pending.ceremony_id != ceremony_id
        || pending.threshold != threshold
        || pending.total_shares != total_shares
        || shares.shares.len() < threshold as usize
        || shares.shares.len() > total_shares as usize
    {
        return HsmResponse::Error {
            code: 409,
            message: "Pending ceremony metadata or share count does not match".into(),
        };
    }
    let expected = pending.key.clone();
    drop(guard);
    let reconstructed = match crate::crypto::reconstruct_master_key(&shares.shares) {
        Ok(key) => key,
        Err(message) => return HsmResponse::Error { code: 422, message },
    };
    if expected
        .as_slice()
        .ct_eq(reconstructed.as_slice())
        .unwrap_u8()
        != 1
    {
        return HsmResponse::Error {
            code: 422,
            message: "Persisted shares do not reconstruct the pending master key".into(),
        };
    }
    let mut guard = state.write().await;
    let Some(pending) = guard.pending_master_keys.get_mut(&version) else {
        return HsmResponse::Error {
            code: 409,
            message: "Pending ceremony changed during share verification".into(),
        };
    };
    if pending.ceremony_id != ceremony_id {
        return HsmResponse::Error {
            code: 409,
            message: "Pending ceremony changed during share verification".into(),
        };
    }
    pending.verified = true;
    HsmResponse::PendingMasterKeyVerified
}

pub(super) async fn authenticate_manifest(
    state: Arc<RwLock<VhsmState>>,
    mut manifest: KeyringManifest,
    signer_key_version: u32,
) -> HsmResponse {
    let guard = state.read().await;
    let Some(signer) = guard.pending_master_keys.get(&signer_key_version) else {
        return HsmResponse::Error {
            code: 404,
            message: format!("Manifest signing key version {signer_key_version} is unavailable"),
        };
    };
    if manifest.format_version != 1 || manifest.versions.is_empty() {
        return HsmResponse::Error {
            code: 400,
            message: "Unsupported or empty keyring manifest".into(),
        };
    }
    if let Err(message) = validate_manifest_transition(
        guard.keyring_manifest.as_ref(),
        &manifest,
        signer_key_version,
        &guard.pending_master_keys,
    ) {
        return HsmResponse::Error { code: 409, message };
    }
    if let Err(message) = manifest.sign(signer.key.as_slice(), signer_key_version) {
        return HsmResponse::Error { code: 422, message };
    }
    HsmResponse::KeyringManifestAuthenticated { manifest }
}

pub(super) async fn commit_pending_manifest(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
) -> HsmResponse {
    let Some(integrity) = manifest.integrity.as_ref() else {
        return HsmResponse::Error {
            code: 422,
            message: "Pending manifest has no integrity proof".into(),
        };
    };
    let signer_version = integrity.signer_key_version;
    let mut guard = state.write().await;
    let Some(signer) = guard.pending_master_keys.get(&signer_version) else {
        return HsmResponse::Error {
            code: 404,
            message: "Manifest signer is not a pending master key".into(),
        };
    };
    if !signer.verified
        || manifest
            .versions
            .iter()
            .find(|entry| entry.key_version == signer_version)
            .is_none_or(|entry| entry.key_status != MasterKeyStatus::Pending)
    {
        return HsmResponse::Error {
            code: 409,
            message: "Only a verified Pending ceremony manifest can be committed".into(),
        };
    }
    if let Err(message) = manifest.verify(signer.key.as_slice(), signer_version) {
        return HsmResponse::Error { code: 422, message };
    }
    if guard.keyring_manifest.as_ref() != Some(&manifest)
        && let Err(message) = validate_manifest_transition(
            guard.keyring_manifest.as_ref(),
            &manifest,
            signer_version,
            &guard.pending_master_keys,
        )
    {
        return HsmResponse::Error { code: 409, message };
    }
    guard.keyring_manifest = Some(manifest);
    HsmResponse::PendingMasterKeyManifestCommitted
}

pub(super) async fn cancel_uncommitted_pending(
    state: Arc<RwLock<VhsmState>>,
    version: u32,
    ceremony_id: uuid::Uuid,
) -> HsmResponse {
    let mut guard = state.write().await;
    if guard.keyring_manifest.as_ref().is_some_and(|manifest| {
        manifest
            .versions
            .iter()
            .any(|entry| entry.key_version == version)
    }) {
        return HsmResponse::Error {
            code: 409,
            message: "A key version in the durable keyring manifest cannot be cancelled".into(),
        };
    }
    match guard.pending_master_keys.get(&version) {
        Some(pending) if pending.ceremony_id == ceremony_id => {
            guard.pending_master_keys.remove(&version);
            HsmResponse::PendingMasterKeyCeremonyCancelled
        }
        None => HsmResponse::PendingMasterKeyCeremonyCancelled,
        Some(_) => HsmResponse::Error {
            code: 409,
            message: "Cancellation ceremony ID does not match pending key".into(),
        },
    }
}

pub(super) async fn generate_master_key_version(
    state: Arc<RwLock<VhsmState>>,
    threshold: u8,
    total_shares: u8,
) -> HsmResponse {
    if threshold == 0 || total_shares == 0 || threshold > total_shares {
        return HsmResponse::Error {
            code: 400,
            message: "Invalid share threshold or total share count".to_string(),
        };
    }
    let (new_key, shares) =
        match crate::crypto::generate_and_split_master_key(total_shares, threshold) {
            Ok(result) => result,
            Err(message) => return HsmResponse::Error { code: 500, message },
        };
    let mut guard = state.write().await;
    if !guard.initialized {
        return HsmResponse::Error {
            code: 403,
            message: "vHSM must be unsealed before master key rotation".to_string(),
        };
    }
    let Some(version) = guard
        .active_key_version
        .checked_add(1)
        .filter(|version| *version <= i32::MAX as u32)
    else {
        return HsmResponse::Error {
            code: 500,
            message: "Master key version counter exhausted".to_string(),
        };
    };
    if !guard.pending_master_keys.is_empty() {
        return HsmResponse::Error {
            code: 409,
            message: "A pending master-key ceremony must be resolved first".into(),
        };
    }
    if guard.master_key.is_none() {
        return HsmResponse::Error {
            code: 500,
            message: "Initialized vHSM has no active master key".to_string(),
        };
    }
    let ceremony_id = uuid::Uuid::now_v7();
    guard.pending_master_keys.insert(
        version,
        PendingMasterKey {
            key: new_key,
            ceremony_id,
            threshold,
            total_shares,
            verified: false,
        },
    );
    HsmResponse::PendingMasterKeyGenerated {
        ceremony_id,
        shares: MasterKeyShares {
            version,
            threshold,
            total_shares,
            shares: shares
                .into_iter()
                .map(|share| (share.index, share.value.to_string()))
                .collect(),
        },
    }
}

pub(super) async fn prepare_activation(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
    versions: Vec<MasterKeyShares>,
) -> HsmResponse {
    let (active, retired, pending) = match reconstruct_manifest_keyring(&manifest, &versions) {
        Ok(recovered) => recovered,
        Err(message) => return HsmResponse::Error { code: 422, message },
    };
    let Some(active_version) = manifest.active_version else {
        return HsmResponse::Error {
            code: 409,
            message: "Activation manifest must identify an active version".into(),
        };
    };
    let mut guard = state.write().await;
    if let Some(prepared) = guard.prepared_keyring.as_ref() {
        return if prepared.manifest == manifest {
            HsmResponse::MasterKeyActivationPrepared
        } else {
            HsmResponse::Error {
                code: 409,
                message: "Another keyring activation is already prepared".into(),
            }
        };
    }
    if let Err(message) = validate_manifest_transition(
        guard.keyring_manifest.as_ref(),
        &manifest,
        active_version,
        &guard.pending_master_keys,
    ) {
        return HsmResponse::Error { code: 409, message };
    }
    if guard
        .pending_master_keys
        .get(&active_version)
        .is_none_or(|pending| !pending.verified)
    {
        return HsmResponse::Error {
            code: 409,
            message: "The target key must be generated and verified before activation".into(),
        };
    }
    let Some(pending_key) = guard.pending_master_keys.get(&active_version) else {
        return HsmResponse::Error {
            code: 409,
            message: "The target version is not pending in vHSM state".into(),
        };
    };
    let active_metadata = manifest
        .versions
        .iter()
        .find(|metadata| metadata.key_version == active_version);
    if active_metadata.is_none_or(|metadata| {
        metadata.ceremony_id != pending_key.ceremony_id
            || metadata.threshold != pending_key.threshold
            || metadata.total_shares != pending_key.total_shares
    }) {
        return HsmResponse::Error {
            code: 409,
            message: "Activation manifest does not match the verified pending ceremony".into(),
        };
    }
    let Some((recovered_version, active_key)) = active else {
        return HsmResponse::Error {
            code: 422,
            message: "Activation manifest has no active master key".into(),
        };
    };
    if recovered_version != active_version {
        return HsmResponse::Error {
            code: 409,
            message: "Recovered active version does not match the manifest".into(),
        };
    }
    if pending_key
        .key
        .as_slice()
        .ct_eq(active_key.as_slice())
        .unwrap_u8()
        != 1
    {
        return HsmResponse::Error {
            code: 422,
            message: "Saved shares reconstruct a different key than the pending key".into(),
        };
    }
    guard.prepared_keyring = Some(PreparedMasterKeyring {
        active_key_version: active_version,
        active_key,
        retired_keys: retired,
        pending_keys: pending,
        manifest,
    });
    HsmResponse::MasterKeyActivationPrepared
}

pub(super) async fn finalize_activation(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
) -> HsmResponse {
    let mut guard = state.write().await;
    let Some(prepared) = guard.prepared_keyring.as_ref() else {
        return HsmResponse::Error {
            code: 409,
            message: "No verified master-key activation is prepared".into(),
        };
    };
    if prepared.manifest != manifest {
        return HsmResponse::Error {
            code: 409,
            message: "Finalized manifest differs from the prepared activation".into(),
        };
    }
    let prepared = guard.prepared_keyring.take().expect("prepared checked");
    guard.master_key = Some(prepared.active_key);
    guard.retired_master_keys = prepared.retired_keys;
    guard.pending_master_keys = prepared.pending_keys;
    guard
        .pending_master_keys
        .remove(&prepared.active_key_version);
    guard.active_key_version = prepared.active_key_version;
    guard.initialized = false;
    guard.keyring_manifest = Some(prepared.manifest);
    HsmResponse::MasterKeyInitialized
}

pub(super) async fn cancel_prepared_activation(
    state: Arc<RwLock<VhsmState>>,
    ceremony_id: uuid::Uuid,
) -> HsmResponse {
    let mut guard = state.write().await;
    let Some(prepared) = guard.prepared_keyring.as_ref() else {
        return HsmResponse::MasterKeyActivationCancelled;
    };
    let target_matches = prepared.manifest.versions.iter().any(|entry| {
        entry.key_status == MasterKeyStatus::Active && entry.ceremony_id == ceremony_id
    });
    if !target_matches {
        return HsmResponse::Error {
            code: 409,
            message: "Cancellation ceremony ID does not match prepared activation".into(),
        };
    }
    guard.prepared_keyring = None;
    HsmResponse::MasterKeyActivationCancelled
}

pub(super) async fn verify_current_manifest(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
) -> HsmResponse {
    let guard = state.read().await;
    if guard.master_key.is_some()
        && guard.keyring_manifest.as_ref() == Some(&manifest)
        && manifest.active_version == Some(guard.active_key_version)
    {
        HsmResponse::KeyringManifestVerified
    } else {
        HsmResponse::Error {
            code: 409,
            message: "Supplied manifest is not the active vHSM keyring manifest".into(),
        }
    }
}

pub(super) async fn authorize_operations(
    state: Arc<RwLock<VhsmState>>,
    manifest: KeyringManifest,
) -> HsmResponse {
    let mut guard = state.write().await;
    if guard.keyring_manifest.as_ref() != Some(&manifest)
        || guard.master_key.is_none()
        || manifest.active_version != Some(guard.active_key_version)
    {
        return HsmResponse::Error {
            code: 409,
            message: "Audit authorization does not match the fully restored active keyring".into(),
        };
    }
    guard.initialized = true;
    HsmResponse::KeyringOperationsAuthorized
}
