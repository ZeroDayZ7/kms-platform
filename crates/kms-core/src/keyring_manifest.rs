use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::Zeroizing;

const MANIFEST_DOMAIN: &[u8] = b"kms-platform/keyring-manifest/v1\0";

type HmacSha256 = Hmac<Sha256>;

fn derive_manifest_mac_key(master_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"kms-platform/keyring-manifest/v1"), master_key);
    let mut derived = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"manifest-authentication", derived.as_mut())
        .map_err(|_| "Could not derive keyring manifest authentication key".to_string())?;
    Ok(derived)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterKeyStatus {
    Pending,
    Active,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterKeyVersionMetadata {
    pub key_version: u32,
    pub algorithm_id: String,
    pub key_purpose: String,
    pub key_status: MasterKeyStatus,
    pub parameters: BTreeMap<String, String>,
    pub ceremony_id: Uuid,
    pub threshold: u8,
    pub total_shares: u8,
    pub wrapped_key_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestIntegrity {
    pub algorithm_id: String,
    pub signer_key_version: u32,
    pub tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringManifest {
    pub format_version: u16,
    pub keyring_id: Uuid,
    pub generation: u64,
    pub active_version: Option<u32>,
    pub versions: Vec<MasterKeyVersionMetadata>,
    pub integrity: Option<ManifestIntegrity>,
}

impl KeyringManifest {
    pub fn sign(&mut self, key: &[u8], signer_key_version: u32) -> Result<(), String> {
        if signer_key_version == 0 {
            return Err("Manifest signer key version must be greater than zero".into());
        }
        self.integrity = None;
        let mac_key = derive_manifest_mac_key(key)?;
        let mut mac = HmacSha256::new_from_slice(mac_key.as_ref())
            .map_err(|_| "Invalid manifest HMAC key length".to_string())?;
        mac.update(MANIFEST_DOMAIN);
        mac.update(&serde_json::to_vec(self).map_err(|e| e.to_string())?);
        self.integrity = Some(ManifestIntegrity {
            algorithm_id: "HMAC-SHA-256".into(),
            signer_key_version,
            tag: hex::encode(mac.finalize().into_bytes()),
        });
        Ok(())
    }

    pub fn verify(&self, key: &[u8], expected_signer_version: u32) -> Result<(), String> {
        let integrity = self
            .integrity
            .as_ref()
            .ok_or_else(|| "Keyring manifest has no integrity proof".to_string())?;
        if integrity.algorithm_id != "HMAC-SHA-256"
            || integrity.signer_key_version != expected_signer_version
        {
            return Err("Unsupported or mismatched keyring manifest integrity metadata".into());
        }
        let expected = hex::decode(&integrity.tag)
            .map_err(|_| "Invalid keyring manifest integrity tag".to_string())?;
        let mut unsigned = self.clone();
        unsigned.integrity = None;
        let mac_key = derive_manifest_mac_key(key)?;
        let mut mac = HmacSha256::new_from_slice(mac_key.as_ref())
            .map_err(|_| "Invalid manifest HMAC key length".to_string())?;
        mac.update(MANIFEST_DOMAIN);
        mac.update(&serde_json::to_vec(&unsigned).map_err(|e| e.to_string())?);
        mac.verify_slice(&expected)
            .map_err(|_| "Keyring manifest integrity verification failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::ENVELOPE_FORMAT_NAME;

    #[test]
    fn manifest_mac_detects_tampering() {
        let mut manifest = KeyringManifest {
            format_version: 1,
            keyring_id: Uuid::new_v4(),
            generation: 1,
            active_version: Some(1),
            versions: vec![MasterKeyVersionMetadata {
                key_version: 1,
                algorithm_id: "AES-256-GCM".into(),
                key_purpose: "master_key".into(),
                key_status: MasterKeyStatus::Active,
                parameters: BTreeMap::new(),
                ceremony_id: Uuid::new_v4(),
                threshold: 2,
                total_shares: 3,
                wrapped_key_format: ENVELOPE_FORMAT_NAME.into(),
            }],
            integrity: None,
        };
        manifest.sign(&[7; 32], 1).unwrap();
        assert!(manifest.verify(&[7; 32], 1).is_ok());
        manifest.generation += 1;
        assert!(manifest.verify(&[7; 32], 1).is_err());
    }
}
