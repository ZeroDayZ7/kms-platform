use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

pub const ENVELOPE_FORMAT_VERSION: u8 = 3;
pub const ENVELOPE_FORMAT_NAME: &str = "VKMS-v3";
pub const AES_256_GCM_ALGORITHM_ID: u8 = 1;
pub const AES_256_GCM_KEY_SIZE: usize = 32;
pub const AES_GCM_NONCE_SIZE: usize = 12;
pub const AES_GCM_TAG_SIZE: usize = 16;
pub(crate) const ENVELOPE_MAGIC: &[u8; 4] = b"VKMS";
pub(crate) const RAW_KEY_DERIVATION_ID: u8 = 0;
pub(crate) const ARGON2ID_DERIVATION_ID: u8 = 1;

const FIXED_HEADER_SIZE: usize = 17;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EncryptionPurpose {
    #[default]
    ApplicationData = 1,
    AsymmetricPrivateKey = 2,
    SymmetricKey = 3,
    WrappedDek = 4,
    WrappedKek = 5,
    ConnectionString = 6,
    DatabaseCredential = 7,
    ProvisionedCredential = 8,
    RootCaPrivateKey = 9,
    CredentialPassword = 10,
    CeremonyShare = 11,
    BootstrapImport = 12,
}

impl TryFrom<u8> for EncryptionPurpose {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::ApplicationData),
            2 => Ok(Self::AsymmetricPrivateKey),
            3 => Ok(Self::SymmetricKey),
            4 => Ok(Self::WrappedDek),
            5 => Ok(Self::WrappedKek),
            6 => Ok(Self::ConnectionString),
            7 => Ok(Self::DatabaseCredential),
            8 => Ok(Self::ProvisionedCredential),
            9 => Ok(Self::RootCaPrivateKey),
            10 => Ok(Self::CredentialPassword),
            11 => Ok(Self::CeremonyShare),
            12 => Ok(Self::BootstrapImport),
            _ => Err(anyhow!("Unsupported ciphertext purpose")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiphertextContext {
    pub purpose: EncryptionPurpose,
    pub binding: String,
}

impl CiphertextContext {
    pub fn new(purpose: EncryptionPurpose, binding: impl Into<String>) -> Self {
        Self {
            purpose,
            binding: binding.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvelopeMetadata {
    pub key_id: String,
    pub key_version: u32,
    pub context: CiphertextContext,
}

impl EnvelopeMetadata {
    pub fn new(key_id: impl Into<String>, key_version: u32, context: CiphertextContext) -> Self {
        Self {
            key_id: key_id.into(),
            key_version,
            context,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyDerivation {
    RawKey,
    Argon2id,
}

impl KeyDerivation {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::RawKey => RAW_KEY_DERIVATION_ID,
            Self::Argon2id => ARGON2ID_DERIVATION_ID,
        }
    }

    fn from_id(value: u8) -> Result<Self> {
        match value {
            RAW_KEY_DERIVATION_ID => Ok(Self::RawKey),
            ARGON2ID_DERIVATION_ID => Ok(Self::Argon2id),
            _ => Err(anyhow!("Unsupported envelope key derivation")),
        }
    }
}

pub(crate) struct ParsedEnvelope<'a> {
    pub metadata: EnvelopeMetadata,
    pub derivation: KeyDerivation,
    pub salt: &'a [u8],
    pub header: &'a [u8],
    pub nonce: &'a [u8],
    pub ciphertext_and_tag: &'a [u8],
}

/// Parse envelope metadata for key selection only; integrity is verified by `aes::open`.
pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeMetadata> {
    Ok(parse_envelope(envelope)?.metadata)
}

pub(crate) fn encode_header(
    metadata: &EnvelopeMetadata,
    derivation: KeyDerivation,
    salt: &[u8],
) -> Result<Vec<u8>> {
    validate_metadata(metadata)?;
    if salt.len() > u8::MAX as usize {
        return Err(anyhow!("Envelope KDF salt is too long"));
    }
    if matches!(derivation, KeyDerivation::RawKey) && !salt.is_empty() {
        return Err(anyhow!("Raw-key envelopes cannot contain a KDF salt"));
    }
    if matches!(derivation, KeyDerivation::Argon2id) && salt.is_empty() {
        return Err(anyhow!("Argon2id envelopes require a salt"));
    }

    let key_id = metadata.key_id.as_bytes();
    let binding = metadata.context.binding.as_bytes();
    let key_id_len: u16 = key_id
        .len()
        .try_into()
        .map_err(|_| anyhow!("Envelope key identifier is too long"))?;
    let binding_len: u16 = binding
        .len()
        .try_into()
        .map_err(|_| anyhow!("Envelope context binding is too long"))?;

    let mut header =
        Vec::with_capacity(FIXED_HEADER_SIZE + key_id.len() + binding.len() + salt.len());
    header.extend_from_slice(ENVELOPE_MAGIC);
    header.push(ENVELOPE_FORMAT_VERSION);
    header.push(AES_256_GCM_ALGORITHM_ID);
    header.push(derivation.id());
    header.extend_from_slice(&metadata.key_version.to_be_bytes());
    header.push(metadata.context.purpose as u8);
    header.extend_from_slice(&key_id_len.to_be_bytes());
    header.extend_from_slice(&binding_len.to_be_bytes());
    header.push(salt.len() as u8);
    header.extend_from_slice(key_id);
    header.extend_from_slice(binding);
    header.extend_from_slice(salt);
    Ok(header)
}

pub(crate) fn parse_envelope(envelope: &[u8]) -> Result<ParsedEnvelope<'_>> {
    if envelope.len() < FIXED_HEADER_SIZE + AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE {
        return Err(anyhow!("Ciphertext envelope is truncated"));
    }
    if envelope.get(..4) != Some(ENVELOPE_MAGIC.as_slice()) {
        return Err(anyhow!("Invalid ciphertext envelope magic"));
    }
    if envelope[4] != ENVELOPE_FORMAT_VERSION {
        return Err(anyhow!("Unsupported ciphertext envelope version"));
    }
    if envelope[5] != AES_256_GCM_ALGORITHM_ID {
        return Err(anyhow!("Unsupported ciphertext algorithm"));
    }

    let derivation = KeyDerivation::from_id(envelope[6])?;
    let key_version = u32::from_be_bytes(
        envelope[7..11]
            .try_into()
            .map_err(|_| anyhow!("Invalid key version in envelope"))?,
    );
    if key_version == 0 {
        return Err(anyhow!("Envelope key version must be greater than zero"));
    }
    let purpose = EncryptionPurpose::try_from(envelope[11])?;
    let key_id_len = u16::from_be_bytes([envelope[12], envelope[13]]) as usize;
    let binding_len = u16::from_be_bytes([envelope[14], envelope[15]]) as usize;
    let salt_len = envelope[16] as usize;
    let variable_len = key_id_len
        .checked_add(binding_len)
        .and_then(|length| length.checked_add(salt_len))
        .ok_or_else(|| anyhow!("Ciphertext envelope header length overflow"))?;
    let header_len = FIXED_HEADER_SIZE
        .checked_add(variable_len)
        .ok_or_else(|| anyhow!("Ciphertext envelope header length overflow"))?;
    let minimum_len = header_len
        .checked_add(AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE)
        .ok_or_else(|| anyhow!("Ciphertext envelope length overflow"))?;
    if envelope.len() < minimum_len {
        return Err(anyhow!("Ciphertext envelope is truncated"));
    }
    if key_id_len == 0 {
        return Err(anyhow!("Envelope key identifier is empty"));
    }
    match derivation {
        KeyDerivation::RawKey if salt_len != 0 => {
            return Err(anyhow!("Raw-key envelope contains an unexpected salt"));
        }
        KeyDerivation::Argon2id if salt_len == 0 => {
            return Err(anyhow!("Argon2id envelope has no salt"));
        }
        _ => {}
    }

    let key_id_start = FIXED_HEADER_SIZE;
    let binding_start = key_id_start + key_id_len;
    let salt_start = binding_start + binding_len;
    let key_id = std::str::from_utf8(&envelope[key_id_start..binding_start])
        .map_err(|_| anyhow!("Envelope key identifier is not valid UTF-8"))?;
    let binding = std::str::from_utf8(&envelope[binding_start..salt_start])
        .map_err(|_| anyhow!("Envelope context binding is not valid UTF-8"))?;
    let nonce_start = header_len;
    let ciphertext_start = nonce_start + AES_GCM_NONCE_SIZE;

    let metadata = EnvelopeMetadata::new(
        key_id,
        key_version,
        CiphertextContext::new(purpose, binding),
    );
    validate_metadata(&metadata)?;

    Ok(ParsedEnvelope {
        metadata,
        derivation,
        salt: &envelope[salt_start..header_len],
        header: &envelope[..header_len],
        nonce: &envelope[nonce_start..ciphertext_start],
        ciphertext_and_tag: &envelope[ciphertext_start..],
    })
}

fn validate_metadata(metadata: &EnvelopeMetadata) -> Result<()> {
    if metadata.key_version == 0 {
        return Err(anyhow!("Envelope key version must be greater than zero"));
    }
    if metadata.key_id.is_empty() || metadata.key_id.len() > u16::MAX as usize {
        return Err(anyhow!(
            "Envelope key identifier must be non-empty and at most 65535 bytes"
        ));
    }
    if metadata.context.binding.len() > u16::MAX as usize {
        return Err(anyhow!("Envelope context binding is too long"));
    }
    Ok(())
}
