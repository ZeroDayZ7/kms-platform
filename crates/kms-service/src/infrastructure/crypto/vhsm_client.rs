use crate::errors::{AppError, AppResult};
use kms_core::crypto::envelope::CiphertextContext;
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};
use zeroize::Zeroizing;

/// vHSM boundary is a local Unix domain socket trust boundary. The socket path is not an
/// authenticated channel; it relies on filesystem permissions and process confinement. We keep
/// this boundary explicit here to avoid accidentally treating the socket as a remote network
/// trust boundary or embedding caller identity into the protocol before cryptographic
/// authentication is established.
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
    async fn send_request(&self, request: &HsmRequest) -> AppResult<HsmResponse> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;
        use tokio::time::timeout;

        let payload =
            serde_json::to_vec(request).map_err(|e| AppError::SerializationError(e.to_string()))?;

        let len_header = (payload.len() as u32).to_be_bytes();

        let mut stream = timeout(
            std::time::Duration::from_secs(self.timeout_secs),
            UnixStream::connect(&self.socket_path),
        )
        .await
        .map_err(|_| {
            AppError::RuntimeError(format!(
                "Timeout connecting to vHSM at {}",
                self.socket_path
            ))
        })?
        .map_err(|e| {
            AppError::RuntimeError(format!(
                "Nie udało się połączyć z vhsm-daemon pod ścieżką {}: {e}",
                self.socket_path
            ))
        })?;

        timeout(
            std::time::Duration::from_secs(self.timeout_secs),
            stream.write_all(&len_header),
        )
        .await
        .map_err(|_| AppError::RuntimeError("Timeout writing header to vHSM".to_string()))?
        .map_err(|e| AppError::RuntimeError(format!("Błąd zapisu nagłówka do vHSM: {e}")))?;

        timeout(
            std::time::Duration::from_secs(self.timeout_secs),
            stream.write_all(&payload),
        )
        .await
        .map_err(|_| AppError::RuntimeError("Timeout writing payload to vHSM".to_string()))?
        .map_err(|e| AppError::RuntimeError(format!("Błąd zapisu ładunku do vHSM: {e}")))?;

        let mut header_buf = [0u8; 4];
        timeout(
            std::time::Duration::from_secs(self.timeout_secs),
            stream.read_exact(&mut header_buf),
        )
        .await
        .map_err(|_| AppError::RuntimeError("Timeout reading header from vHSM".to_string()))?
        .map_err(|e| {
            AppError::RuntimeError(format!("Błąd odczytu nagłówka odpowiedzi z vHSM: {e}"))
        })?;

        let response_len = u32::from_be_bytes(header_buf) as usize;
        let mut response_buf = vec![0u8; response_len];

        timeout(
            std::time::Duration::from_secs(self.timeout_secs),
            stream.read_exact(&mut response_buf),
        )
        .await
        .map_err(|_| AppError::RuntimeError("Timeout reading body from vHSM".to_string()))?
        .map_err(|e| {
            AppError::RuntimeError(format!("Błąd odczytu treści odpowiedzi z vHSM: {e}"))
        })?;

        let response: HsmResponse = serde_json::from_slice(&response_buf)
            .map_err(|e| AppError::SerializationError(e.to_string()))?;

        Ok(response)
    }

    #[cfg(not(unix))]
    async fn send_request(&self, _request: &HsmRequest) -> AppResult<HsmResponse> {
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
        let req = HsmRequest::Status;
        match self.send_request(&req).await? {
            HsmResponse::StatusInfo {
                initialized: true,
                active_key_version,
                ..
            } if active_key_version > 0 => Ok(active_key_version),
            HsmResponse::StatusInfo { .. } => Err(AppError::crypto_error(
                "vHSM keyring is sealed or has not been authorized for operations",
            )),
            HsmResponse::Error { message, .. } => Err(AppError::crypto_error(format!(
                "vHSM status error: {message}"
            ))),
            _ => Err(AppError::crypto_error(
                "Nieoczekiwana odpowiedź vHSM dla status",
            )),
        }
    }

    /// Reads the active version after vHSM has restored a keyring but before
    /// `AuthorizeKeyringOperations` enables cryptographic requests.
    pub async fn restored_keyring_version(&self) -> AppResult<u32> {
        match self.send_request(&HsmRequest::Status).await? {
            HsmResponse::StatusInfo {
                keyring_loaded: true,
                active_key_version,
                ..
            } if active_key_version > 0 => Ok(active_key_version),
            HsmResponse::StatusInfo { .. } => Err(AppError::crypto_error(
                "vHSM has no restored active keyring",
            )),
            HsmResponse::Error { message, .. } => Err(AppError::crypto_error(format!(
                "vHSM status error: {message}"
            ))),
            _ => Err(AppError::crypto_error(
                "Unexpected vHSM response for restored keyring status",
            )),
        }
    }

    pub async fn is_ready(&self) -> bool {
        let req = HsmRequest::Status;
        match self.send_request(&req).await {
            Ok(HsmResponse::StatusInfo { initialized, .. }) => initialized,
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

        match self.send_request(&req).await? {
            HsmResponse::Encrypted {
                ciphertext,
                key_version,
            } if key_version > 0 => Ok((ciphertext, key_version as i32)),
            HsmResponse::Encrypted { .. } => Err(AppError::crypto_error(
                "vHSM returned an invalid master key version",
            )),
            HsmResponse::Error { message, .. } => {
                Err(AppError::crypto_error(format!("vHSM błąd: {message}")))
            }
            _ => Err(AppError::crypto_error("Nieoczekiwana odpowiedź vHSM")),
        }
    }

    pub async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: CiphertextContext,
    ) -> AppResult<Vec<u8>> {
        self.decrypt_with_version(ciphertext, None, context)
            .await
            .map(|(plaintext, _)| plaintext)
    }

    pub async fn decrypt_with_version(
        &self,
        ciphertext: &[u8],
        expected_version: Option<i32>,
        context: CiphertextContext,
    ) -> AppResult<(Vec<u8>, i32)> {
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

        match self.send_request(&req).await? {
            HsmResponse::Decrypted {
                plaintext,
                key_version,
            } if key_version > 0
                && expected_version.is_none_or(|expected| expected == key_version) =>
            {
                Ok((plaintext, key_version as i32))
            }
            HsmResponse::Decrypted { .. } => Err(AppError::crypto_error(
                "vHSM returned a mismatched master key version",
            )),
            HsmResponse::Error { message, .. } => {
                Err(AppError::crypto_error(format!("vHSM błąd: {message}")))
            }
            _ => Err(AppError::crypto_error("Nieoczekiwana odpowiedź vHSM")),
        }
    }

    pub async fn generate_credential(
        &self,
        password_length: usize,
    ) -> AppResult<(String, String, Vec<u8>, u32)> {
        let req = HsmRequest::GenerateCredential { password_length };

        match self.send_request(&req).await? {
            HsmResponse::CredentialGenerated {
                credential_id,
                password,
                wrapped_password,
                key_version,
            } => Ok((credential_id, password, wrapped_password, key_version)),
            HsmResponse::Error { message, .. } => {
                Err(AppError::crypto_error(format!("vHSM błąd: {message}")))
            }
            _ => Err(AppError::crypto_error("Nieoczekiwana odpowiedź vHSM")),
        }
    }
}
