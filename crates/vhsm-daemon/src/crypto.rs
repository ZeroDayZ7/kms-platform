#[cfg(any(unix, test))]
use std::collections::HashSet;

#[cfg(any(unix, test))]
use kms_core::crypto::sss::{SecretShare, combine_shares, split_shares};

#[cfg(any(unix, test))]
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(unix, test))]
use kms_core::crypto::{
    aes,
    envelope::{EnvelopeMetadata, inspect_envelope},
};

#[cfg(any(unix, test))]
pub fn encrypt_key(
    key: &[u8],
    metadata: &EnvelopeMetadata,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    aes::seal(key, metadata, plaintext).map_err(|error| error.to_string())
}

#[cfg(any(unix, test))]
pub fn decrypt_key(
    key: &[u8],
    metadata: &EnvelopeMetadata,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    aes::open(key, metadata, envelope).map_err(|error| error.to_string())
}

#[cfg(any(unix, test))]
pub fn inspect_key_envelope(envelope: &[u8]) -> Result<EnvelopeMetadata, String> {
    inspect_envelope(envelope).map_err(|error| error.to_string())
}

#[cfg(any(unix, test))]
pub(crate) type GeneratedMasterKey = (Zeroizing<Vec<u8>>, Vec<(u8, String)>);

#[cfg(any(unix, test))]
pub(crate) fn generate_and_split_master_key(
    total: u8,
    threshold: u8,
) -> Result<GeneratedMasterKey, String> {
    let master_key = kms_core::crypto::keys::generate_master_key();
    let raw_bytes = Zeroizing::new(master_key.as_bytes().to_vec());
    let shares = split_shares(&master_key, total, threshold)
        .map_err(|error| format!("Failed to split master key: {error}"))?;
    Ok((raw_bytes, shares))
}

#[cfg(any(unix, test))]
pub fn reconstruct_master_key(shares: &[(u8, String)]) -> Result<Zeroizing<Vec<u8>>, String> {
    if shares.is_empty() {
        return Err("At least one share is required".to_string());
    }

    let mut seen_indices = HashSet::with_capacity(shares.len());
    for (index, _) in shares {
        if !seen_indices.insert(index) {
            return Err(format!("Duplicate share index detected: {index}"));
        }
    }

    let mut secret_shares = shares
        .iter()
        .map(|(index, value)| SecretShare {
            index: *index,
            value: Zeroizing::new(value.clone()),
        })
        .collect::<Vec<_>>();

    let recovered_raw = combine_shares(&secret_shares)
        .map_err(|error| format!("Failed to reconstruct master key from shares: {error}"));
    secret_shares
        .iter_mut()
        .for_each(|share| share.value.zeroize());

    let recovered = Zeroizing::new(recovered_raw?);
    if recovered.len() != 32 {
        return Err("Recovered master key must be 32 bytes".to_string());
    }
    Ok(recovered)
}
