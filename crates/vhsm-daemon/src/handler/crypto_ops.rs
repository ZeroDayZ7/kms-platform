use std::sync::Arc;

use base64::Engine as _;
use kms_core::{
    crypto::envelope::{CiphertextContext, EncryptionPurpose, EnvelopeMetadata},
    hsm::protocol::{HsmRequest, HsmResponse},
};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::state::VhsmState;

use super::{BASE64_STANDARD, crypto};

pub(super) async fn dispatch(request: HsmRequest, state: Arc<RwLock<VhsmState>>) -> HsmResponse {
    match request {
        HsmRequest::GenerateKek { algorithm } => {
            let guard = state.read().await;
            let root_key = match guard.master_key.as_ref() {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first.".into(),
                    };
                }
            };
            let root_key_version = guard.active_key_version;
            let algorithm_name = algorithm.trim();
            if algorithm_name != "AES256GCM" {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported KEK algorithm. Only AES256GCM is supported.".into(),
                };
            }
            let mut kek = Zeroizing::new([0u8; 32]);
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(kek.as_mut());
            let kek_version = 1u32;
            let metadata = EnvelopeMetadata::new(
                "master_key",
                root_key_version,
                CiphertextContext::new(EncryptionPurpose::WrappedKek, format!("kek:{kek_version}")),
            );
            let wrapped_kek = match crypto::encrypt_key(root_key.as_ref(), &metadata, kek.as_ref())
            {
                Ok(value) => value,
                Err(message) => return HsmResponse::Error { code: 500, message },
            };
            HsmResponse::KekGenerated {
                wrapped_kek,
                kek_version,
                root_key_version,
                algorithm: algorithm_name.to_string(),
            }
        }
        HsmRequest::GenerateDataKey {
            wrapped_kek,
            kek_version,
            algorithm,
        } => {
            let guard = state.read().await;
            let metadata = match crypto::inspect_key_envelope(&wrapped_kek) {
                Ok(metadata) => metadata,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if metadata.key_id != "master_key"
                || metadata.context
                    != CiphertextContext::new(EncryptionPurpose::WrappedKek, "kek:1")
            {
                return HsmResponse::Error {
                    code: 422,
                    message: "Ciphertext is not a wrapped KEK envelope".into(),
                };
            }
            let root_key = match guard.master_key_for_version(metadata.key_version) {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first.".into(),
                    };
                }
            };
            let root_key_version = metadata.key_version;
            let expected_kek_version = 1u32;
            if kek_version.is_some_and(|requested| requested != expected_kek_version) {
                return HsmResponse::Error {
                    code: 409,
                    message: format!(
                        "Requested KEK version {} does not match active KEK version {}",
                        kek_version.unwrap_or_default(),
                        expected_kek_version
                    ),
                };
            }
            if algorithm.trim() != "AES256GCM" {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported DEK algorithm. Only AES256GCM is supported.".into(),
                };
            }
            let kek = match crypto::decrypt_key(root_key.as_ref(), &metadata, &wrapped_kek) {
                Ok(value) => value,
                Err(message) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: format!("Failed to unwrap KEK: {message}"),
                    };
                }
            };
            let mut dek = Zeroizing::new([0u8; 32]);
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(dek.as_mut());
            let dek_metadata = EnvelopeMetadata::new(
                format!("kek:{expected_kek_version}"),
                expected_kek_version,
                CiphertextContext::new(EncryptionPurpose::WrappedDek, "generated-data-key"),
            );
            let wrapped_dek = match crypto::encrypt_key(kek.as_ref(), &dek_metadata, dek.as_ref()) {
                Ok(value) => value,
                Err(message) => return HsmResponse::Error { code: 500, message },
            };
            HsmResponse::DataKeyGenerated {
                plaintext_dek: dek.as_ref().to_vec(),
                wrapped_dek,
                kek_version: expected_kek_version,
                root_key_version,
            }
        }
        HsmRequest::GenerateRandomBytes { length } => {
            if length == 0 || length > 4096 {
                return HsmResponse::Error {
                    code: 400,
                    message: "Invalid random bytes length".into(),
                };
            }
            let mut random_bytes = vec![0u8; length];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut random_bytes);
            HsmResponse::RandomBytesGenerated { random_bytes }
        }
        HsmRequest::GenerateCredential { password_length } => {
            let (root_key, key_version) = {
                let guard = state.read().await;
                let Some(key) = guard.master_key.as_ref() else {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first.".into(),
                    };
                };
                (key.clone(), guard.active_key_version)
            };
            if password_length == 0 || password_length > 1024 {
                return HsmResponse::Error {
                    code: 400,
                    message: "Invalid password length".into(),
                };
            }
            let mut id_bytes = [0u8; 16];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut id_bytes);
            let credential_id = hex::encode(id_bytes);
            let mut password_bytes = Zeroizing::new(vec![0u8; password_length]);
            rand::rngs::OsRng.fill_bytes(password_bytes.as_mut());
            let metadata = EnvelopeMetadata::new(
                "master_key",
                key_version,
                CiphertextContext::new(
                    EncryptionPurpose::CredentialPassword,
                    format!("credential:{credential_id}"),
                ),
            );
            let wrapped_password =
                match crypto::encrypt_key(root_key.as_ref(), &metadata, password_bytes.as_ref()) {
                    Ok(value) => value,
                    Err(message) => return HsmResponse::Error { code: 500, message },
                };
            HsmResponse::CredentialGenerated {
                credential_id,
                password: BASE64_STANDARD.encode(&password_bytes[..]),
                wrapped_password,
                key_version,
            }
        }
        HsmRequest::Encrypt {
            key_id,
            key_version,
            context,
            plaintext,
        } => {
            if key_id != "master_key" {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Unknown key id: {key_id}"),
                };
            }
            let guard = state.read().await;
            let Some(root_key) = guard.master_key.as_ref() else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".into(),
                };
            };
            if let Some(requested_version) = key_version
                && requested_version != guard.active_key_version
            {
                return HsmResponse::Error {
                    code: 409,
                    message: format!(
                        "Requested key version {requested_version} does not match active key version {}",
                        guard.active_key_version
                    ),
                };
            }
            let version = guard.active_key_version;
            let metadata = EnvelopeMetadata::new(key_id, version, context);
            match crypto::encrypt_key(root_key.as_ref(), &metadata, &plaintext) {
                Ok(ciphertext) => HsmResponse::Encrypted {
                    ciphertext,
                    key_version: version,
                },
                Err(message) => HsmResponse::Error { code: 500, message },
            }
        }
        HsmRequest::Decrypt {
            key_id,
            key_version,
            context,
            ciphertext,
        } => {
            if key_id != "master_key" {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Unknown key id: {key_id}"),
                };
            }
            let metadata = match crypto::inspect_key_envelope(&ciphertext) {
                Ok(metadata) => metadata,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if metadata.key_id != key_id || metadata.context != context {
                return HsmResponse::Error {
                    code: 422,
                    message: "Ciphertext envelope purpose or binding does not match the request"
                        .into(),
                };
            }
            let version = metadata.key_version;
            if key_version.is_some_and(|requested| requested != version) {
                return HsmResponse::Error {
                    code: 409,
                    message: "Requested master key version does not match ciphertext envelope"
                        .into(),
                };
            }
            let guard = state.read().await;
            let Some(root_key) = guard.master_key_for_version(version) else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Master key version {version} is not loaded"),
                };
            };
            match crypto::decrypt_key(root_key.as_ref(), &metadata, &ciphertext) {
                Ok(plaintext) => HsmResponse::Decrypted {
                    plaintext: plaintext.to_vec(),
                    key_version: version,
                },
                Err(message) => HsmResponse::Error { code: 500, message },
            }
        }
        _ => HsmResponse::Error {
            code: 400,
            message: "Request is not a vHSM data/cryptographic operation".into(),
        },
    }
}
