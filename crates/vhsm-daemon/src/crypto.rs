#[cfg(any(unix, test))]
use std::collections::HashSet;

#[cfg(any(unix, test))]
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, rand_core::RngCore},
};

#[cfg(any(unix, test))]
use kms_core::crypto::sss::{SecretShare, combine_shares, split_shares};

#[cfg(any(unix, test))]
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(unix, test))]
#[allow(dead_code, clippy::type_complexity)]
pub fn generate_and_split_master_key(
    total: u8,
    threshold: u8,
) -> Result<(Zeroizing<Vec<u8>>, Vec<(u8, String)>), String> {
    let master_key = kms_core::crypto::keys::generate_master_key();
    let raw_bytes = Zeroizing::new(master_key.as_bytes().to_vec());

    let shares = split_shares(&master_key, total, threshold)
        .map_err(|e| format!("Failed to split master key: {e}"))?;

    Ok((raw_bytes, shares))
}

#[cfg(any(unix, test))]
#[allow(dead_code)]
pub fn reconstruct_master_key(shares: &[(u8, String)]) -> Result<Zeroizing<Vec<u8>>, String> {
    if shares.is_empty() {
        return Err("At least one share is required".to_string());
    }

    // Sprawdzenie unikalności indeksów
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
        .map_err(|err| format!("Failed to reconstruct master key from shares: {err}"));

    // Zerowanie udziałów w pamięci po scaleniu
    secret_shares.iter_mut().for_each(|s| s.value.zeroize());

    let recovered = Zeroizing::new(recovered_raw?);

    if recovered.len() != 32 {
        return Err("Recovered master key must be 32 bytes".to_string());
    }

    Ok(recovered)
}

#[cfg(any(unix, test))]
#[allow(dead_code)]
pub fn encrypt_bytes(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;

    let mut nonce_bytes = Zeroizing::new([0u8; 12]);
    OsRng.fill_bytes(nonce_bytes.as_mut());

    let nonce = Nonce::from_slice(nonce_bytes.as_ref());

    let mut ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|err| format!("Encryption failed: {err}"))?;

    let mut payload = nonce_bytes.to_vec();
    payload.append(&mut ciphertext);

    Ok(payload)
}

#[cfg(unix)]
pub fn encrypt_versioned_bytes(
    key: &[u8],
    key_version: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    if key_version == 0 {
        return Err("Master key version must be greater than zero".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
    let version = key_version.to_be_bytes();
    let mut aad = b"VKMS".to_vec();
    aad.extend_from_slice(&version);

    let mut nonce_bytes = Zeroizing::new([0u8; 12]);
    OsRng.fill_bytes(nonce_bytes.as_mut());
    let nonce = Nonce::from_slice(nonce_bytes.as_ref());
    let ciphertext = cipher
        .encrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|err| format!("Encryption failed: {err}"))?;

    let mut payload = aad;
    payload.extend_from_slice(nonce_bytes.as_ref());
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

#[cfg(unix)]
pub fn decrypt_versioned_bytes(
    key: &[u8],
    expected_version: Option<u32>,
    payload: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, u32), String> {
    const HEADER_LEN: usize = 8;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    if payload.len() < HEADER_LEN + NONCE_LEN + TAG_LEN || &payload[..4] != b"VKMS" {
        return Err("Invalid versioned ciphertext envelope".to_string());
    }

    let version = u32::from_be_bytes(
        payload[4..HEADER_LEN]
            .try_into()
            .map_err(|_| "Invalid master key version header".to_string())?,
    );
    if version == 0 || expected_version.is_some_and(|expected| expected != version) {
        return Err("Ciphertext master key version mismatch".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
    let (aad, rest) = payload.split_at(HEADER_LEN);
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|err| format!("Decryption failed: {err}"))?;
    Ok((Zeroizing::new(plaintext), version))
}

#[cfg(unix)]
pub fn version_from_envelope(payload: &[u8]) -> Result<u32, String> {
    if payload.len() < 8 || &payload[..4] != b"VKMS" {
        return Err("Invalid versioned ciphertext envelope".to_string());
    }
    let version = u32::from_be_bytes(
        payload[4..8]
            .try_into()
            .map_err(|_| "Invalid master key version header".to_string())?,
    );
    if version == 0 {
        return Err("Master key version must be greater than zero".to_string());
    }
    Ok(version)
}

#[cfg(any(unix, test))]
#[allow(dead_code)]
pub fn decrypt_bytes(key: &[u8], payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if payload.len() < 12 {
        return Err("Ciphertext payload too short".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;

    let (nonce_bytes, raw_ciphertext) = payload.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, raw_ciphertext)
        .map_err(|err| format!("Decryption failed: {err}"))?;

    Ok(Zeroizing::new(plaintext))
}
