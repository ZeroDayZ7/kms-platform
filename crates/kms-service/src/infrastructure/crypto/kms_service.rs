use ed25519_dalek::{SigningKey, pkcs8::EncodePublicKey};
use pkcs8::LineEnding;
use rand::RngCore;
use rand::rngs::OsRng;
use std::sync::Arc;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    application::use_cases::KeyringAuthorization,
    domain::crypto::{
        EncryptedEnvelope, GeneratedDataKey, GeneratedRootCa, KeyAlgorithm,
        KmsCryptoService as KmsCryptoServiceTrait, RawKeyPair, SecretBytes,
    },
    errors::{AppError, AppResult},
    infrastructure::crypto::vhsm_client::VhsmClient,
};
use kms_core::crypto::envelope::CiphertextContext;
use kms_core::keyring_manifest::KeyringManifest;

pub struct VhsmCryptoService {
    client: Arc<VhsmClient>,
}

impl VhsmCryptoService {
    //#region new
    pub fn new(client: Arc<VhsmClient>) -> Self {
        Self { client }
    }

    pub async fn generate_credential(
        &self,
        password_length: usize,
    ) -> AppResult<(String, Zeroizing<String>, Vec<u8>, i32)> {
        let (credential_id, password_b64, wrapped, key_version) =
            self.client.generate_credential(password_length).await?;
        Ok((credential_id, password_b64, wrapped, key_version as i32))
    }

    pub async fn decrypt_bytes(
        &self,
        ciphertext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        let plaintext = self.client.decrypt(ciphertext, context).await?;
        Ok(plaintext)
    }
}

#[async_trait::async_trait]
impl KeyringAuthorization for VhsmCryptoService {
    async fn verify_current_manifest(&self, manifest: &KeyringManifest) -> AppResult<()> {
        self.client.verify_current_keyring_manifest(manifest).await
    }

    async fn authorize_operations(&self, manifest: &KeyringManifest) -> AppResult<()> {
        self.client.authorize_keyring_operations(manifest).await
    }
}

#[async_trait::async_trait]
impl KmsCryptoServiceTrait for VhsmCryptoService {
    //#region generate_ed25519_keypair
    fn generate_ed25519_keypair(&self) -> AppResult<RawKeyPair> {
        let mut rng = OsRng;
        let signing_key = SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();

        let public_key_pem = verifying_key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| {
                AppError::crypto_error_with_source(
                    format!("Failed to encode Ed25519 public key to PEM: {e}"),
                    e,
                )
            })?;

        let private_key_bytes = Zeroizing::new(signing_key.to_bytes());
        Ok(RawKeyPair {
            public_key_pem,
            private_key_bytes: SecretBytes::new(private_key_bytes.to_vec()),
        })
    }

    //#region generate_x25519_keypair
    fn generate_x25519_keypair(&self) -> AppResult<RawKeyPair> {
        let rng = OsRng;
        let secret = StaticSecret::random_from_rng(rng);
        let public = X25519PublicKey::from(&secret);

        let public_key_pem = pem::encode(&pem::Pem::new(
            "X25519 PUBLIC KEY",
            public.as_bytes().to_vec(),
        ));

        let private_key_bytes = Zeroizing::new(secret.to_bytes());
        Ok(RawKeyPair {
            public_key_pem,
            private_key_bytes: SecretBytes::new(private_key_bytes.to_vec()),
        })
    }

    //#region generate_symmetric_key
    fn generate_symmetric_key(&self) -> AppResult<RawKeyPair> {
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        let mut rng = OsRng;

        rng.try_fill_bytes(key_bytes.as_mut())
            .map_err(|e| AppError::crypto_error_with_source(format!("RNG error: {e}"), e))?;

        Ok(RawKeyPair {
            public_key_pem: String::new(),
            private_key_bytes: SecretBytes::new(key_bytes.to_vec()),
        })
    }

    async fn generate_data_key(
        &self,
        algorithm: KeyAlgorithm,
        context: CiphertextContext,
    ) -> AppResult<GeneratedDataKey> {
        if algorithm != KeyAlgorithm::AES256GCM {
            return Err(AppError::ValidationError(
                "Only AES256GCM is supported for GenerateDataKey".to_string(),
            ));
        }

        let mut key_bytes = Zeroizing::new([0u8; 32]);
        let mut rng = OsRng;
        rng.try_fill_bytes(key_bytes.as_mut())
            .map_err(|e| AppError::crypto_error_with_source(format!("RNG error: {e}"), e))?;

        let plaintext = SecretBytes::new(key_bytes.to_vec());
        let (wrapped, version) = self
            .client
            .encrypt_with_version(plaintext.as_bytes(), context)
            .await?;

        Ok(GeneratedDataKey {
            algorithm,
            plaintext,
            wrapped,
            master_key_version: version,
        })
    }

    async fn generate_root_ca(
        &self,
        ca_tag: &str,
        algorithm: &str,
        not_after_unix: i64,
    ) -> AppResult<GeneratedRootCa> {
        let (encrypted_private_key, public_key, master_key_version, algorithm, certificate_pem) =
            self.client
                .generate_root_ca(ca_tag, algorithm, not_after_unix)
                .await?;
        Ok(GeneratedRootCa {
            encrypted_private_key: encrypted_private_key.to_vec(),
            public_key: public_key.to_vec(),
            master_key_version,
            algorithm,
            certificate_pem,
        })
    }

    async fn load_root_ca(
        &self,
        ca_tag: &str,
        encrypted_private_key: &[u8],
        certificate_pem: &str,
    ) -> AppResult<()> {
        self.client
            .load_root_ca(ca_tag, encrypted_private_key, certificate_pem)
            .await
    }

    async fn encrypt(
        &self,
        plaintext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<EncryptedEnvelope> {
        let (ciphertext, master_key_version) =
            self.client.encrypt_with_version(plaintext, context).await?;

        Ok(EncryptedEnvelope {
            ciphertext,
            master_key_version,
        })
    }

    async fn decrypt(
        &self,
        encrypted: &EncryptedEnvelope,
        context: CiphertextContext,
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        let (plaintext, decrypted_version) = self
            .client
            .decrypt_with_version(
                &encrypted.ciphertext,
                Some(encrypted.master_key_version),
                context,
            )
            .await?;
        if decrypted_version != encrypted.master_key_version {
            return Err(AppError::crypto_error(
                "vHSM decrypted with an unexpected master key version",
            ));
        }
        Ok(plaintext)
    }

    //#region current_master_key_version
    async fn current_master_key_version(&self) -> AppResult<i32> {
        let version = self.client.status().await?;
        Ok(version as i32)
    }

    async fn restored_master_key_version(&self) -> AppResult<i32> {
        let version = self.client.restored_keyring_version().await?;
        Ok(version as i32)
    }
}
