//crates/kms-core/src/hsm/client.rs

use crate::crypto::envelope::CiphertextContext;
#[cfg(unix)]
use crate::hsm::protocol::zeroize_sensitive_request;
use crate::hsm::protocol::{HsmRequest, HsmResponse};
#[cfg(any(unix, test))]
use std::io::{self, Write};
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum HsmClientError {
    #[error("connection to HSM failed")]
    Io {
        #[source]
        source: std::io::Error,
    },
    #[error("HSM request timed out")]
    Timeout,
    #[error("HSM frame is invalid")]
    InvalidFrame,
    #[error("HSM response was invalid")]
    InvalidResponse,
    #[error("HSM peer identity could not be verified")]
    PeerAuthentication,
    #[error("serializing HSM request failed")]
    Serialization {
        #[source]
        source: serde_json::Error,
    },
    #[error("HSM returned an error: {0}")]
    Remote(String),
    #[error("Unix domain sockets are not available on this platform")]
    PlatformNotSupported,
}

pub type HsmResult<T> = Result<T, HsmClientError>;

#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub const HSM_SOCKET_DEFAULT_PATH: &str = "/run/vhsm/vhsm.sock";

#[cfg(any(unix, test))]
pub const MAX_HSM_FRAME_SIZE: usize = 64 * 1024;

#[cfg(any(unix, test))]
struct BoundedJsonWriter {
    bytes: Zeroizing<Vec<u8>>,
    exceeded_limit: bool,
}

#[cfg(any(unix, test))]
impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(new_len) = self.bytes.len().checked_add(bytes.len()) else {
            self.exceeded_limit = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        };
        if new_len > MAX_HSM_FRAME_SIZE {
            self.exceeded_limit = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(any(unix, test))]
pub fn serialize_hsm_message<T: serde::Serialize>(message: &T) -> HsmResult<Zeroizing<Vec<u8>>> {
    let mut writer = BoundedJsonWriter {
        bytes: Zeroizing::new(Vec::new()),
        exceeded_limit: false,
    };
    if let Err(source) = serde_json::to_writer(&mut writer, message) {
        return if writer.exceeded_limit {
            Err(HsmClientError::InvalidFrame)
        } else {
            Err(HsmClientError::Serialization { source })
        };
    }
    Ok(writer.bytes)
}

#[cfg(any(unix, test))]
//#region framed_message
pub fn framed_message(payload: &[u8]) -> HsmResult<Vec<u8>> {
    if payload.len() > MAX_HSM_FRAME_SIZE {
        return Err(HsmClientError::InvalidFrame);
    }

    let len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| HsmClientError::InvalidFrame)?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

#[cfg(unix)]
async fn read_frame_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
) -> HsmResult<Zeroizing<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| HsmClientError::Timeout)?
        .map_err(|err| HsmClientError::Io { source: err })?;

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_HSM_FRAME_SIZE {
        return Err(HsmClientError::InvalidFrame);
    }

    let mut payload = Zeroizing::new(vec![0u8; len]);
    tokio::time::timeout(timeout, stream.read_exact(&mut payload))
        .await
        .map_err(|_| HsmClientError::Timeout)?
        .map_err(|err| HsmClientError::Io { source: err })?;

    Ok(payload)
}

#[cfg(unix)]
pub async fn send_hsm_request(
    socket_path: &str,
    req: &HsmRequest,
    timeout: Option<Duration>,
) -> HsmResult<HsmResponse> {
    let payload = serialize_hsm_message(req)?;
    send_serialized_request(socket_path, payload, timeout).await
}

#[cfg(unix)]
pub async fn send_hsm_request_owned(
    socket_path: &str,
    mut req: HsmRequest,
    timeout: Option<Duration>,
) -> HsmResult<HsmResponse> {
    let payload_result = serialize_hsm_message(&req);
    zeroize_sensitive_request(&mut req);
    let payload = payload_result?;
    send_serialized_request(socket_path, payload, timeout).await
}

#[cfg(unix)]
async fn send_serialized_request(
    socket_path: &str,
    payload: Zeroizing<Vec<u8>>,
    timeout: Option<Duration>,
) -> HsmResult<HsmResponse> {
    let timeout = timeout.unwrap_or_else(|| Duration::from_secs(5));
    let expected_server = crate::hsm::peer::expected_server_identity_from_env()
        .map_err(|_| HsmClientError::PeerAuthentication)?;

    let socket = socket_path.trim();
    let path = if socket.is_empty() {
        HSM_SOCKET_DEFAULT_PATH
    } else {
        socket
    };

    let mut stream = tokio::time::timeout(timeout, UnixStream::connect(path))
        .await
        .map_err(|_| HsmClientError::Timeout)?
        .map_err(|err| HsmClientError::Io { source: err })?;

    let actual_server = crate::hsm::peer::peer_credentials(&stream)
        .map_err(|_| HsmClientError::PeerAuthentication)?;
    crate::hsm::peer::verify_peer_identity(actual_server, expected_server)
        .map_err(|_| HsmClientError::PeerAuthentication)?;

    let frame = framed_message(&payload)?;

    // Zeroize the frame after writing
    let frame_z = Zeroizing::new(frame);
    tokio::time::timeout(timeout, stream.write_all(&*frame_z))
        .await
        .map_err(|_| HsmClientError::Timeout)?
        .map_err(|err| HsmClientError::Io { source: err })?;

    let response_bytes = read_frame_with_timeout(&mut stream, timeout).await?;

    // Zeroize raw response bytes after deserialization
    let response_z = Zeroizing::new(response_bytes);
    let response: HsmResponse = serde_json::from_slice(&*response_z)
        .map_err(|err| HsmClientError::Serialization { source: err })?;

    let mut response = response;
    match &response {
        HsmResponse::Error { code, .. } => {
            let error = HsmClientError::Remote(format!("HSM returned error code {code}"));
            crate::hsm::protocol::zeroize_sensitive_response(&mut response);
            Err(error)
        }
        _ => Ok(response),
    }
}

#[cfg(not(unix))]
pub async fn send_hsm_request(
    _socket_path: &str,
    _req: &HsmRequest,
    _timeout: Option<Duration>,
) -> HsmResult<HsmResponse> {
    Err(HsmClientError::PlatformNotSupported)
}

#[cfg(not(unix))]
pub async fn send_hsm_request_owned(
    _socket_path: &str,
    _req: HsmRequest,
    _timeout: Option<Duration>,
) -> HsmResult<HsmResponse> {
    Err(HsmClientError::PlatformNotSupported)
}

pub async fn encrypt_via_hsm(
    socket_path: &str,
    key_id: &str,
    key_version: Option<u32>,
    context: CiphertextContext,
    plaintext: &[u8],
    timeout: Option<Duration>,
) -> HsmResult<Vec<u8>> {
    let requested = key_version;
    let req = HsmRequest::Encrypt {
        key_id: key_id.to_string(),
        key_version,
        context,
        plaintext: plaintext.to_vec(),
    };

    match send_hsm_request_owned(socket_path, req, timeout).await? {
        HsmResponse::Encrypted {
            ciphertext,
            key_version: resp_version,
        } => {
            // Validate returned key version against requested version to prevent downgrade
            validate_key_version(requested, resp_version)?;
            if resp_version == 0 {
                return Err(HsmClientError::InvalidResponse);
            }
            Ok(ciphertext)
        }
        mut other => {
            crate::hsm::protocol::zeroize_sensitive_response(&mut other);
            Err(HsmClientError::InvalidResponse)
        }
    }
}

pub async fn decrypt_via_hsm(
    socket_path: &str,
    key_id: &str,
    key_version: Option<u32>,
    context: CiphertextContext,
    ciphertext: &[u8],
    timeout: Option<Duration>,
) -> HsmResult<Zeroizing<Vec<u8>>> {
    let requested = key_version;
    let req = HsmRequest::Decrypt {
        key_id: key_id.to_string(),
        key_version,
        context,
        ciphertext: ciphertext.to_vec(),
    };

    match send_hsm_request(socket_path, &req, timeout).await? {
        HsmResponse::Decrypted {
            plaintext,
            key_version: resp_version,
        } => {
            let plaintext = Zeroizing::new(plaintext);
            // Validate returned key version against requested version to prevent downgrade
            validate_key_version(requested, resp_version)?;
            if resp_version == 0 {
                return Err(HsmClientError::InvalidResponse);
            }
            Ok(plaintext)
        }
        mut other => {
            crate::hsm::protocol::zeroize_sensitive_response(&mut other);
            Err(HsmClientError::InvalidResponse)
        }
    }
}

/// Load an encrypted root CA blob into vHSM memory. Returns Ok(()) on success.
pub async fn load_root_ca_via_hsm(
    socket_path: &str,
    ca_tag: &str,
    encrypted_private_key: &[u8],
    certificate_pem: &str,
    timeout: Option<Duration>,
) -> HsmResult<()> {
    let req = HsmRequest::LoadRootCa {
        ca_tag: ca_tag.to_string(),
        encrypted_private_key: encrypted_private_key.to_vec(),
        certificate_pem: certificate_pem.to_string(),
    };

    match send_hsm_request(socket_path, &req, timeout).await? {
        HsmResponse::MasterKeyInitialized => Ok(()),
        HsmResponse::Error { code, .. } => Err(HsmClientError::Remote(format!(
            "HSM returned error code {code}"
        ))),
        mut other => {
            crate::hsm::protocol::zeroize_sensitive_response(&mut other);
            Err(HsmClientError::InvalidResponse)
        }
    }
}

//#region generate_random_bytes_via_hsm
/// Wywołuje vHSM przez UDS w celu wygenerowania bezpiecznych losowych bajtów (entropii/poświadczenia).
pub async fn generate_random_bytes_via_hsm(
    socket_path: &str,
    length: usize,
    timeout: Option<Duration>,
) -> HsmResult<Zeroizing<Vec<u8>>> {
    let req = HsmRequest::GenerateRandomBytes { length };

    match send_hsm_request(socket_path, &req, timeout).await? {
        HsmResponse::RandomBytesGenerated { random_bytes } => {
            if random_bytes.len() != length {
                let mut response = HsmResponse::RandomBytesGenerated { random_bytes };
                crate::hsm::protocol::zeroize_sensitive_response(&mut response);
                return Err(HsmClientError::InvalidResponse);
            }
            Ok(Zeroizing::new(random_bytes))
        }
        HsmResponse::Error { code, .. } => Err(HsmClientError::Remote(format!(
            "HSM returned error code {code}"
        ))),
        mut other => {
            crate::hsm::protocol::zeroize_sensitive_response(&mut other);
            Err(HsmClientError::InvalidResponse)
        }
    }
}

pub async fn generate_root_ca_via_hsm(
    socket_path: &str,
    ca_tag: &str,
    algorithm: &str,
    not_after_unix: i64,
    timeout: Option<Duration>,
) -> HsmResult<(
    Zeroizing<Vec<u8>>,
    Zeroizing<Vec<u8>>,
    u32,
    String,
    Option<String>,
)> {
    let req = init_root_ca_request(ca_tag, algorithm, not_after_unix);

    match send_hsm_request(socket_path, &req, timeout).await? {
        HsmResponse::RootCaKeyGenerated {
            encrypted_private_key,
            public_key,
            master_key_version,
            algorithm,
            certificate_pem,
        } => Ok((
            Zeroizing::new(encrypted_private_key),
            Zeroizing::new(public_key),
            master_key_version,
            algorithm,
            certificate_pem,
        )),
        HsmResponse::Error { code, .. } => Err(HsmClientError::Remote(format!(
            "HSM returned error code {code}"
        ))),
        mut other => {
            crate::hsm::protocol::zeroize_sensitive_response(&mut other);
            Err(HsmClientError::InvalidResponse)
        }
    }
}

fn init_root_ca_request(ca_tag: &str, algorithm: &str, not_after_unix: i64) -> HsmRequest {
    HsmRequest::InitRootCa {
        ca_tag: ca_tag.to_string(),
        common_name: format!("kms-root-ca-{ca_tag}"),
        not_after_unix,
        algorithm: algorithm.to_string(),
    }
}

// Helper to validate key version consistency and detect downgrade attacks.
fn validate_key_version(requested: Option<u32>, response_version: u32) -> HsmResult<()> {
    if let Some(req_v) = requested {
        if response_version < req_v {
            return Err(HsmClientError::Remote(format!(
                "Downgrade detected: response version {} < requested {}",
                response_version, req_v
            )));
        }
        if response_version != req_v {
            return Err(HsmClientError::InvalidResponse);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    //#region framed_message_has_length_prefix
    fn framed_message_has_length_prefix() {
        let msg = framed_message(b"abc").unwrap();
        assert_eq!(msg.len(), 7);
        assert_eq!(&msg[..4], &[0, 0, 0, 3]);
        assert_eq!(&msg[4..], b"abc");
    }

    #[test]
    fn framed_message_accepts_exact_limit_and_rejects_oversize() {
        assert!(framed_message(&vec![0; MAX_HSM_FRAME_SIZE]).is_ok());
        assert!(matches!(
            framed_message(&vec![0; MAX_HSM_FRAME_SIZE + 1]),
            Err(HsmClientError::InvalidFrame)
        ));
    }

    #[test]
    fn json_serialization_is_bounded_at_the_frame_limit() {
        let empty_error = serde_json::to_vec(&HsmResponse::Error {
            code: 400,
            message: String::new(),
        })
        .expect("serialize empty error response");
        let at_limit = HsmResponse::Error {
            code: 400,
            message: "a".repeat(MAX_HSM_FRAME_SIZE - empty_error.len()),
        };
        assert!(serialize_hsm_message(&at_limit).is_ok());

        let over_limit = HsmResponse::Error {
            code: 400,
            message: "a".repeat(MAX_HSM_FRAME_SIZE),
        };
        assert!(matches!(
            serialize_hsm_message(&over_limit),
            Err(HsmClientError::InvalidFrame)
        ));
    }

    #[test]
    //#region framed_message_rejects_payloads_above_limit
    fn framed_message_rejects_payloads_above_limit() {
        let oversized = vec![0u8; MAX_HSM_FRAME_SIZE + 1];
        let err = framed_message(&oversized).unwrap_err();
        assert!(matches!(err, HsmClientError::InvalidFrame));
    }

    #[test]
    fn framed_message_accepts_empty_and_exact_limit_payloads() {
        assert_eq!(framed_message(&[]).unwrap(), [0, 0, 0, 0]);
        let payload = vec![0x5a; MAX_HSM_FRAME_SIZE];
        assert_eq!(
            framed_message(&payload).unwrap().len(),
            MAX_HSM_FRAME_SIZE + 4
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn frame_reader_accepts_empty_and_exact_limit_frames() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(&[0, 0, 0, 0]).await.unwrap();
        assert!(
            read_frame_with_timeout(&mut reader, Duration::from_secs(1))
                .await
                .unwrap()
                .is_empty()
        );

        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let payload = vec![0x33; MAX_HSM_FRAME_SIZE];
        writer
            .write_all(&framed_message(&payload).unwrap())
            .await
            .unwrap();
        let response = read_frame_with_timeout(&mut reader, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(response.len(), MAX_HSM_FRAME_SIZE);
        assert!(response.iter().all(|byte| *byte == 0x33));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn frame_reader_rejects_oversize_truncated_and_slow_frames() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer
            .write_all(&((MAX_HSM_FRAME_SIZE as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        assert!(matches!(
            read_frame_with_timeout(&mut reader, Duration::from_secs(1)).await,
            Err(HsmClientError::InvalidFrame)
        ));

        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(&[0, 0, 0, 3, b'a']).await.unwrap();
        drop(writer);
        assert!(matches!(
            read_frame_with_timeout(&mut reader, Duration::from_secs(1)).await,
            Err(HsmClientError::Io { .. })
        ));

        let (_writer, mut reader) = UnixStream::pair().unwrap();
        assert!(matches!(
            read_frame_with_timeout(&mut reader, Duration::from_millis(1)).await,
            Err(HsmClientError::Timeout)
        ));
    }

    #[test]
    fn validate_key_version_accepts_none() {
        assert!(validate_key_version(None, 1).is_ok());
    }

    #[test]
    fn validate_key_version_rejects_downgrade() {
        let res = validate_key_version(Some(5), 4);
        assert!(res.is_err());
    }

    #[test]
    fn validate_key_version_rejects_mismatch() {
        let res = validate_key_version(Some(3), 4);
        assert!(res.is_err());
    }

    #[test]
    fn init_root_ca_request_preserves_the_requested_ca_tag() {
        assert!(matches!(
            init_root_ca_request("tenant-ca", "ECDSA_P256", 1_900_000_000),
            HsmRequest::InitRootCa { ca_tag, .. } if ca_tag == "tenant-ca"
        ));
    }
}
