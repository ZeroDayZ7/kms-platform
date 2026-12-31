use crate::errors::{AppError, AppResult};
use kms_core::crypto::envelope::CiphertextContext;
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};
use kms_core::keyring_manifest::KeyringManifest;
use zeroize::Zeroizing;

/// The vHSM boundary uses a local Unix domain socket. Linux kernel peer credentials are checked
/// on both ends and the daemon applies operation permissions from the authenticated UID/GID role;
/// no caller identity is trusted from the serialized request payload.
#[allow(dead_code)]
#[derive(Clone)]
pub struct VhsmClient {
    socket_path: String,
    timeout_secs: u64,
}

impl VhsmClient {
    //#region new
    pub fn new(socket_path: impl Into<String>, timeout_secs: u64) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout_secs,
        }
    }

    #[cfg(unix)]
    async fn send_request(&self, request: HsmRequest) -> AppResult<HsmResponse> {
        kms_core::hsm::client::send_hsm_request_owned(
            &self.socket_path,
            request,
            Some(std::time::Duration::from_secs(self.timeout_secs)),
        )
        .await
        .map_err(Into::into)
    }

    #[cfg(not(unix))]
    async fn send_request(&self, _request: HsmRequest) -> AppResult<HsmResponse> {
        Err(AppError::RuntimeError(
            "vHSM Unix Domain Sockets są wspierane wyłącznie na systemach Unix/Linux.".to_string(),
        ))
    }

    pub async fn generate_root_ca(
        &self,
        ca_tag: &str,
        algorithm: &str,
        not_after_unix: i64,
    ) -> AppResult<(
        Zeroizing<Vec<u8>>,
        Zeroizing<Vec<u8>>,
        u32,
        String,
        Option<String>,
    )> {
        kms_core::hsm::client::generate_root_ca_via_hsm(
            &self.socket_path,
            ca_tag,
            algorithm,
            not_after_unix,
            Some(std::time::Duration::from_secs(self.timeout_secs)),
        )
        .await
        .map_err(Into::into)
    }

    pub async fn load_root_ca(
        &self,
        ca_tag: &str,
        encrypted_private_key: &[u8],
        certificate_pem: &str,
    ) -> AppResult<()> {
        kms_core::hsm::client::load_root_ca_via_hsm(
            &self.socket_path,
            ca_tag,
            encrypted_private_key,
            certificate_pem,
            Some(std::time::Duration::from_secs(self.timeout_secs)),
        )
        .await
        .map_err(Into::into)
    }

    pub async fn status(&self) -> AppResult<u32> {
        match self.send_request(HsmRequest::Status).await? {
            HsmResponse::StatusInfo {
                initialized: true,
                active_key_version,
                ..
            } if active_key_version > 0 => Ok(active_key_version),
            HsmResponse::StatusInfo { .. } => Err(AppError::crypto_error(
                "vHSM keyring is sealed or has not been authorized for operations",
            )),
            HsmResponse::Error { .. } => {
                Err(AppError::crypto_error("vHSM status operation failed"))
            }
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error("Unexpected vHSM status response"))
            }
        }
    }

    /// Reads the active version after vHSM has restored a keyring but before
    /// `AuthorizeKeyringOperations` enables cryptographic requests.
    pub async fn restored_keyring_version(&self) -> AppResult<u32> {
        match self.send_request(HsmRequest::Status).await? {
            HsmResponse::StatusInfo {
                keyring_loaded: true,
                active_key_version,
                ..
            } if active_key_version > 0 => Ok(active_key_version),
            HsmResponse::StatusInfo { .. } => Err(AppError::crypto_error(
                "vHSM has no restored active keyring",
            )),
            HsmResponse::Error { .. } => {
                Err(AppError::crypto_error("vHSM status operation failed"))
            }
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error("Unexpected vHSM status response"))
            }
        }
    }

    pub async fn verify_current_keyring_manifest(
        &self,
        manifest: &KeyringManifest,
    ) -> AppResult<()> {
        match self
            .send_request(HsmRequest::VerifyCurrentKeyringManifest {
                manifest: manifest.clone(),
            })
            .await?
        {
            HsmResponse::KeyringManifestVerified => Ok(()),
            HsmResponse::Error { .. } => Err(AppError::crypto_error(
                "vHSM rejected the current keyring manifest",
            )),
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error(
                    "Unexpected vHSM keyring verification response",
                ))
            }
        }
    }

    pub async fn authorize_keyring_operations(&self, manifest: &KeyringManifest) -> AppResult<()> {
        match self
            .send_request(HsmRequest::AuthorizeKeyringOperations {
                manifest: manifest.clone(),
            })
            .await?
        {
            HsmResponse::KeyringOperationsAuthorized => Ok(()),
            HsmResponse::Error { .. } => {
                Err(AppError::crypto_error("vHSM refused keyring authorization"))
            }
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error(
                    "Unexpected vHSM keyring authorization response",
                ))
            }
        }
    }

    pub async fn is_ready(&self) -> bool {
        match self.send_request(HsmRequest::Status).await {
            Ok(HsmResponse::StatusInfo { initialized, .. }) => initialized,
            Ok(mut unexpected) => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                false
            }
            _ => false,
        }
    }

    pub async fn encrypt(
        &self,
        plaintext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<Vec<u8>> {
        self.encrypt_with_version(plaintext, context)
            .await
            .map(|(ciphertext, _)| ciphertext)
    }

    pub async fn encrypt_with_version(
        &self,
        plaintext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<(Vec<u8>, i32)> {
        let req = HsmRequest::Encrypt {
            key_id: "master_key".to_string(),
            key_version: None,
            context,
            plaintext: plaintext.to_vec(),
        };

        match self.send_request(req).await? {
            HsmResponse::Encrypted {
                ciphertext,
                key_version,
            } if key_version > 0 => Ok((ciphertext, key_version as i32)),
            HsmResponse::Encrypted { .. } => Err(AppError::crypto_error(
                "vHSM returned an invalid master key version",
            )),
            HsmResponse::Error { .. } => Err(AppError::crypto_error("vHSM encryption failed")),
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error(
                    "Unexpected vHSM encryption response",
                ))
            }
        }
    }

    pub async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        self.decrypt_with_version(ciphertext, None, context)
            .await
            .map(|(plaintext, _)| plaintext)
    }

    pub async fn decrypt_with_version(
        &self,
        ciphertext: &[u8],
        expected_version: Option<i32>,
        context: CiphertextContext,
    ) -> AppResult<(Zeroizing<Vec<u8>>, i32)> {
        let expected_version = expected_version
            .map(|version| {
                u32::try_from(version)
                    .ok()
                    .filter(|version| *version > 0)
                    .ok_or_else(|| AppError::ValidationError("Invalid master key version".into()))
            })
            .transpose()?;
        let req = HsmRequest::Decrypt {
            key_id: "master_key".to_string(),
            key_version: expected_version,
            context,
            ciphertext: ciphertext.to_vec(),
        };

        match self.send_request(req).await? {
            HsmResponse::Decrypted {
                plaintext,
                key_version,
            } => {
                let plaintext = Zeroizing::new(plaintext);
                if key_version > 0
                    && expected_version.is_none_or(|expected| expected == key_version)
                {
                    Ok((plaintext, key_version as i32))
                } else {
                    Err(AppError::crypto_error(
                        "vHSM returned a mismatched master key version",
                    ))
                }
            }
            HsmResponse::Error { .. } => Err(AppError::crypto_error("vHSM decryption failed")),
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error(
                    "Unexpected vHSM decryption response",
                ))
            }
        }
    }

    pub async fn generate_credential(
        &self,
        password_length: usize,
    ) -> AppResult<(String, Zeroizing<String>, Vec<u8>, u32)> {
        let req = HsmRequest::GenerateCredential { password_length };

        match self.send_request(req).await? {
            HsmResponse::CredentialGenerated {
                credential_id,
                password,
                wrapped_password,
                key_version,
            } => Ok((
                credential_id,
                Zeroizing::new(password),
                wrapped_password,
                key_version,
            )),
            HsmResponse::Error { .. } => {
                Err(AppError::crypto_error("vHSM credential generation failed"))
            }
            mut unexpected => {
                kms_core::hsm::protocol::zeroize_sensitive_response(&mut unexpected);
                Err(AppError::crypto_error(
                    "Unexpected vHSM credential response",
                ))
            }
        }
    }
}
