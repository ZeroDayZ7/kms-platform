use crate::crypto::envelope::{
    AES_256_GCM_KEY_SIZE, AES_GCM_NONCE_SIZE, CiphertextContext, EncryptionPurpose,
    EnvelopeMetadata, KeyDerivation, ParsedEnvelope, encode_header, inspect_envelope,
    parse_envelope,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Result, anyhow};
use argon2::{Algorithm, Argon2, Params, Version};
use getrandom::getrandom;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EncryptedContainer {
    pub envelope: Vec<u8>,
}

const ARGON2_M_COST: u32 = 65536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;
const ARGON2_SALT_SIZE: usize = 16;

fn derive_password_key(
    password: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; AES_256_GCM_KEY_SIZE]>> {
    if salt.len() != ARGON2_SALT_SIZE {
        return Err(anyhow!("Invalid Argon2id salt length"));
    }
    let params = Params::new(
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(AES_256_GCM_KEY_SIZE),
    )
    .map_err(|error| anyhow!("Invalid Argon2id parameters: {error}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; AES_256_GCM_KEY_SIZE]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|error| anyhow!("Argon2id key derivation failed: {error}"))?;
    Ok(key)
}

fn encrypt_aes_gcm(
    key: &[u8],
    nonce_bytes: &[u8; AES_GCM_NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|error| anyhow!("Invalid AES-256-GCM key: {error}"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))
}

fn decrypt_aes_gcm(key: &[u8], parsed: &ParsedEnvelope<'_>) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|error| anyhow!("Invalid AES-256-GCM key: {error}"))?;
    let nonce = Nonce::from_slice(parsed.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: parsed.ciphertext_and_tag,
                aad: parsed.header,
            },
        )
        .map_err(|_| anyhow!("Ciphertext authentication failed"))?;
    Ok(Zeroizing::new(plaintext))
}

fn seal_with_derivation(
    key: &[u8],
    metadata: &EnvelopeMetadata,
    derivation: KeyDerivation,
    salt: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let header = encode_header(metadata, derivation, salt)?;
    let mut nonce = Zeroizing::new([0u8; AES_GCM_NONCE_SIZE]);
    getrandom(nonce.as_mut()).map_err(|error| anyhow!("Nonce generation failed: {error}"))?;
    let ciphertext = encrypt_aes_gcm(key, &nonce, &header, plaintext)?;

    let mut envelope = Vec::with_capacity(header.len() + nonce.len() + ciphertext.len());
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(nonce.as_ref());
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Encrypt with an already-derived 256-bit key. The complete serialized envelope header is AAD.
pub fn seal(key: &[u8], metadata: &EnvelopeMetadata, plaintext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != AES_256_GCM_KEY_SIZE {
        return Err(anyhow!("AES-256-GCM requires a 32-byte key"));
    }
    seal_with_derivation(key, metadata, KeyDerivation::RawKey, &[], plaintext)
}

/// Decrypt only an envelope whose complete metadata matches the expected values.
pub fn open(
    key: &[u8],
    expected: &EnvelopeMetadata,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != AES_256_GCM_KEY_SIZE {
        return Err(anyhow!("AES-256-GCM requires a 32-byte key"));
    }
    let parsed = parse_envelope(envelope)?;
    if parsed.derivation != KeyDerivation::RawKey {
        return Err(anyhow!(
            "Ciphertext envelope uses an unexpected key derivation"
        ));
    }
    if &parsed.metadata != expected {
        return Err(anyhow!(
            "Ciphertext envelope metadata does not match the expected context"
        ));
    }
    decrypt_aes_gcm(key, &parsed)
}

/// Encrypt a ceremony/bootstrap secret using Argon2id and the canonical AES-GCM envelope.
pub fn encrypt_bytes_with_password(
    password: &str,
    data: &[u8],
    metadata: &EnvelopeMetadata,
) -> Result<EncryptedContainer> {
    let mut salt = Zeroizing::new([0u8; ARGON2_SALT_SIZE]);
    getrandom(salt.as_mut()).map_err(|error| anyhow!("Salt generation failed: {error}"))?;
    let key = derive_password_key(password, salt.as_ref())?;
    let envelope = seal_with_derivation(
        key.as_ref(),
        metadata,
        KeyDerivation::Argon2id,
        salt.as_ref(),
        data,
    )?;
    Ok(EncryptedContainer { envelope })
}

/// Decrypt only a password-protected envelope with the expected typed purpose and binding.
pub fn decrypt_bytes_with_password(
    password: &str,
    container: &EncryptedContainer,
    expected: &EnvelopeMetadata,
) -> Result<Zeroizing<Vec<u8>>> {
    let parsed = parse_envelope(&container.envelope)?;
    if parsed.derivation != KeyDerivation::Argon2id {
        return Err(anyhow!("Ciphertext envelope is not password-derived"));
    }
    if &parsed.metadata != expected {
        return Err(anyhow!(
            "Ciphertext envelope metadata does not match the expected context"
        ));
    }
    let key = derive_password_key(password, parsed.salt)?;
    decrypt_aes_gcm(key.as_ref(), &parsed)
}

/// Decrypt a password-protected canonical envelope from an external bootstrap producer.
pub fn decrypt_bootstrap_envelope(password: &str, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let metadata = inspect_envelope(envelope)?;
    if metadata.key_version != 1 {
        return Err(anyhow!("Unsupported bootstrap envelope key version"));
    }
    let expected = EnvelopeMetadata::new(
        "bootstrap-passphrase",
        1,
        CiphertextContext::new(EncryptionPurpose::BootstrapImport, "bootstrap-import-v1"),
    );
    let container = EncryptedContainer {
        envelope: envelope.to_vec(),
    };
    decrypt_bytes_with_password(password, &container, &expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::{AES_GCM_NONCE_SIZE, ENVELOPE_FORMAT_VERSION, inspect_envelope};

    fn test_metadata() -> EnvelopeMetadata {
        EnvelopeMetadata::new(
            "master_key",
            7,
            CiphertextContext::new(
                EncryptionPurpose::ApplicationData,
                "service:alpha:target:beta",
            ),
        )
    }

    fn encrypted_test_payload() -> (Vec<u8>, EnvelopeMetadata) {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let metadata = test_metadata();
        let envelope = seal(&key, &metadata, b"authenticated secret").expect("seal");
        (envelope, metadata)
    }

    #[test]
    fn raw_key_envelope_round_trips_and_reports_authenticated_key_version() {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let (envelope, metadata) = encrypted_test_payload();
        let plaintext = open(&key, &metadata, &envelope).expect("open");
        assert_eq!(plaintext.as_slice(), b"authenticated secret");
        assert_eq!(inspect_envelope(&envelope).expect("inspect"), metadata);
    }

    #[test]
    fn ciphertext_tag_and_nonce_tampering_are_rejected() {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let (envelope, metadata) = encrypted_test_payload();
        let header_len = 17 + metadata.key_id.len() + metadata.context.binding.len();

        let mut changed_ciphertext = envelope.clone();
        changed_ciphertext[header_len + AES_GCM_NONCE_SIZE] ^= 1;
        assert!(open(&key, &metadata, &changed_ciphertext).is_err());

        let mut changed_tag = envelope.clone();
        *changed_tag.last_mut().expect("tag byte") ^= 1;
        assert!(open(&key, &metadata, &changed_tag).is_err());

        let mut changed_nonce = envelope;
        changed_nonce[header_len] ^= 1;
        assert!(open(&key, &metadata, &changed_nonce).is_err());
    }

    #[test]
    fn authenticated_header_context_and_purpose_cannot_be_changed_or_reused() {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let (envelope, metadata) = encrypted_test_payload();

        let mut changed_header = envelope.clone();
        changed_header[10] ^= 1;
        let mut changed_version = metadata.clone();
        changed_version.key_version ^= 1;
        assert!(open(&key, &changed_version, &changed_header).is_err());

        let mut changed_context_header = envelope.clone();
        let context_start = 17 + metadata.key_id.len();
        changed_context_header[context_start] ^= 1;
        let mut changed_context = metadata.clone();
        let mut binding = changed_context.context.binding.into_bytes();
        binding[0] ^= 1;
        changed_context.context.binding = String::from_utf8(binding).expect("ASCII binding");
        assert!(open(&key, &changed_context, &changed_context_header).is_err());

        let mut changed_purpose_header = envelope.clone();
        changed_purpose_header[11] = EncryptionPurpose::WrappedDek as u8;
        let changed_purpose = EnvelopeMetadata::new(
            "master_key",
            7,
            CiphertextContext::new(
                EncryptionPurpose::WrappedDek,
                metadata.context.binding.clone(),
            ),
        );
        assert!(open(&key, &changed_purpose, &changed_purpose_header).is_err());

        let wrong_binding = EnvelopeMetadata::new(
            "master_key",
            7,
            CiphertextContext::new(
                EncryptionPurpose::ApplicationData,
                "service:other:target:beta",
            ),
        );
        assert!(open(&key, &wrong_binding, &envelope).is_err());

        let wrong_purpose = EnvelopeMetadata::new(
            "master_key",
            7,
            CiphertextContext::new(EncryptionPurpose::WrappedDek, "service:alpha:target:beta"),
        );
        assert!(open(&key, &wrong_purpose, &envelope).is_err());
    }

    #[test]
    fn unsupported_format_algorithm_and_truncated_envelopes_fail_closed() {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let (envelope, metadata) = encrypted_test_payload();

        let mut unsupported_format = envelope.clone();
        unsupported_format[4] = ENVELOPE_FORMAT_VERSION + 1;
        assert!(open(&key, &metadata, &unsupported_format).is_err());

        let mut unknown_algorithm = envelope.clone();
        unknown_algorithm[5] = 0xff;
        assert!(open(&key, &metadata, &unknown_algorithm).is_err());

        let mut unknown_purpose = envelope.clone();
        unknown_purpose[11] = 0xff;
        assert!(open(&key, &metadata, &unknown_purpose).is_err());

        assert!(open(&key, &metadata, &envelope[..16]).is_err());
        let truncated_tag = &envelope[..envelope.len() - 1];
        assert!(open(&key, &metadata, truncated_tag).is_err());
    }

    #[test]
    fn wrong_key_version_and_key_identifier_are_rejected() {
        let key = [0x5a; AES_256_GCM_KEY_SIZE];
        let (envelope, metadata) = encrypted_test_payload();
        let wrong_version = EnvelopeMetadata::new("master_key", 8, metadata.context.clone());
        assert!(open(&key, &wrong_version, &envelope).is_err());
        let wrong_key = EnvelopeMetadata::new("other_key", 7, metadata.context);
        assert!(open(&key, &wrong_key, &envelope).is_err());
    }

    #[test]
    fn password_encryption_uses_the_canonical_authenticated_envelope() {
        let context =
            CiphertextContext::new(EncryptionPurpose::CeremonyShare, "ceremony:7:share:2");
        let metadata = EnvelopeMetadata::new("ceremony-share-password", 7, context);
        let encrypted =
            encrypt_bytes_with_password("passphrase", b"secret share", &metadata).expect("encrypt");
        let plaintext =
            decrypt_bytes_with_password("passphrase", &encrypted, &metadata).expect("decrypt");
        assert_eq!(plaintext.as_slice(), b"secret share");
        assert_eq!(
            inspect_envelope(&encrypted.envelope).expect("metadata"),
            metadata
        );
    }

    #[test]
    fn password_encryption_rejects_wrong_context() {
        let metadata = EnvelopeMetadata::new(
            "ceremony-share-password",
            7,
            CiphertextContext::new(EncryptionPurpose::CeremonyShare, "ceremony:7:share:2"),
        );
        let encrypted =
            encrypt_bytes_with_password("passphrase", b"secret share", &metadata).expect("encrypt");
        let wrong = EnvelopeMetadata::new(
            "ceremony-share-password",
            7,
            CiphertextContext::new(EncryptionPurpose::CeremonyShare, "ceremony:7:share:3"),
        );
        assert!(decrypt_bytes_with_password("passphrase", &encrypted, &wrong).is_err());
    }
}
