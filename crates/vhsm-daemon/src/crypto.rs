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

#[cfg(any(unix, test))]
pub fn encrypt_versioned_bytes(
    key: &[u8],
    key_version: u32,
    key_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    const FORMAT_VERSION: u8 = 2;
    const AES_256_GCM_ID: u8 = 1;
    const AAD_PURPOSE: &[u8] = b"kms-wrapped-key";
    if key_version == 0 || key_id.is_empty() || key_id.len() > u16::MAX as usize {
        return Err("Master key version and key identifier must be valid".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
    let mut header = b"VKMS".to_vec();
    header.push(FORMAT_VERSION);
    header.extend_from_slice(&key_version.to_be_bytes());
    header.push(AES_256_GCM_ID);
    header.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    header.extend_from_slice(key_id.as_bytes());
    let mut aad = header.clone();
    aad.extend_from_slice(AAD_PURPOSE);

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

    let mut payload = header;
    payload.extend_from_slice(nonce_bytes.as_ref());
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

#[cfg(any(unix, test))]
pub fn decrypt_versioned_bytes(
    key: &[u8],
    expected_version: Option<u32>,
    expected_key_id: &str,
    payload: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, u32), String> {
    const FIXED_HEADER_LEN: usize = 12;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    const FORMAT_VERSION: u8 = 2;
    const AES_256_GCM_ID: u8 = 1;
    const AAD_PURPOSE: &[u8] = b"kms-wrapped-key";
    if payload.len() < FIXED_HEADER_LEN + NONCE_LEN + TAG_LEN || &payload[..4] != b"VKMS" {
        return Err("Invalid versioned ciphertext envelope".to_string());
    }
    if payload[4] != FORMAT_VERSION || payload[9] != AES_256_GCM_ID {
        return Err("Unsupported ciphertext format or algorithm".to_string());
    }

    let version = u32::from_be_bytes(
        payload[5..9]
            .try_into()
            .map_err(|_| "Invalid master key version header".to_string())?,
    );
    if version == 0 || expected_version.is_some_and(|expected| expected != version) {
        return Err("Ciphertext master key version mismatch".to_string());
    }
    let key_id_len = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    let header_len = FIXED_HEADER_LEN + key_id_len;
    if key_id_len == 0 || payload.len() < header_len + NONCE_LEN + TAG_LEN {
        return Err("Invalid ciphertext key identifier length".to_string());
    }
    let envelope_key_id = std::str::from_utf8(&payload[FIXED_HEADER_LEN..header_len])
        .map_err(|_| "Ciphertext key identifier is not valid UTF-8".to_string())?;
    if envelope_key_id != expected_key_id {
        return Err("Ciphertext key identifier does not match the requested key".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
    let (header, rest) = payload.split_at(header_len);
    let mut aad = header.to_vec();
    aad.extend_from_slice(AAD_PURPOSE);
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|err| format!("Decryption failed: {err}"))?;
    Ok((Zeroizing::new(plaintext), version))
}

#[cfg(any(unix, test))]
pub fn version_from_envelope(payload: &[u8]) -> Result<u32, String> {
    if payload.len() < 12 || &payload[..4] != b"VKMS" || payload[4] != 2 || payload[9] != 1 {
        return Err("Invalid versioned ciphertext envelope".to_string());
    }
    let version = u32::from_be_bytes(
        payload[5..9]
            .try_into()
            .map_err(|_| "Invalid master key version header".to_string())?,
    );
    if version == 0 {
        return Err("Master key version must be greater than zero".to_string());
    }
    let key_id_len = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    if key_id_len == 0 || payload.len() < 12 + key_id_len + 12 + 16 {
        return Err("Invalid ciphertext key identifier length".to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_envelope_authenticates_format_version_key_id_and_payload() {
        let key = [0x5a; 32];
        let payload =
            encrypt_versioned_bytes(&key, 7, "tenant-a:key-42", b"private bytes").expect("encrypt");
        assert_eq!(version_from_envelope(&payload).expect("version"), 7);
        let (plaintext, version) =
            decrypt_versioned_bytes(&key, Some(7), "tenant-a:key-42", &payload).expect("decrypt");
        assert_eq!(version, 7);
        assert_eq!(plaintext.as_slice(), b"private bytes");
        assert!(decrypt_versioned_bytes(&key, Some(7), "tenant-b:key-42", &payload).is_err());

        let mut changed = payload.clone();
        changed[4] ^= 1;
        assert!(decrypt_versioned_bytes(&key, None, "tenant-a:key-42", &changed).is_err());
        let mut changed = payload;
        *changed.last_mut().expect("tag exists") ^= 1;
        assert!(decrypt_versioned_bytes(&key, None, "tenant-a:key-42", &changed).is_err());
    }
}
