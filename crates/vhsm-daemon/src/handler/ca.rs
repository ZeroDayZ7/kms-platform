use std::sync::Arc;

use kms_core::{
    crypto::envelope::{CiphertextContext, EncryptionPurpose, EnvelopeMetadata},
    hsm::protocol::{HsmRequest, HsmResponse},
};
use tokio::sync::RwLock;
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::state::VhsmState;

use super::crypto;

pub(super) async fn dispatch(request: HsmRequest, state: Arc<RwLock<VhsmState>>) -> HsmResponse {
    match request {
        HsmRequest::InitRootCa {
            ca_tag,
            common_name,
            not_after_unix,
            algorithm,
        } => {
            if algorithm.trim() != "ECDSA_P256" {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported algorithm for InitRootCa".into(),
                };
            }
            let (private_bytes, public_key, cert_pem) =
                match super::build_root_ca_certificate_pem(&ca_tag, &common_name, not_after_unix) {
                    Ok(material) => material,
                    Err(message) => return HsmResponse::Error { code: 500, message },
                };
            let private_bytes = Zeroizing::new(private_bytes);
            let guard = state.read().await;
            let Some(root_key) = guard.master_key.as_ref() else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".into(),
                };
            };
            let version = guard.active_key_version;
            let metadata = EnvelopeMetadata::new(
                "master_key",
                version,
                CiphertextContext::new(EncryptionPurpose::RootCaPrivateKey, format!("ca:{ca_tag}")),
            );
            let encrypted_private_key =
                match crypto::encrypt_key(root_key.as_ref(), &metadata, private_bytes.as_ref()) {
                    Ok(value) => value,
                    Err(message) => return HsmResponse::Error { code: 500, message },
                };
            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key,
                public_key,
                master_key_version: version,
                algorithm,
                certificate_pem: Some(cert_pem),
            }
        }
        HsmRequest::LoadRootCa {
            ca_tag,
            encrypted_private_key,
            certificate_pem,
        } => {
            let metadata = match crypto::inspect_key_envelope(&encrypted_private_key) {
                Ok(metadata) => metadata,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if metadata.key_id != "master_key"
                || metadata.context
                    != CiphertextContext::new(
                        EncryptionPurpose::RootCaPrivateKey,
                        format!("ca:{ca_tag}"),
                    )
            {
                return HsmResponse::Error {
                    code: 422,
                    message:
                        "Ciphertext is not a wrapped Root CA private-key envelope for this CA tag"
                            .into(),
                };
            }
            let guard = state.read().await;
            let Some(root_key) = guard.master_key_for_version(metadata.key_version) else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".into(),
                };
            };
            let decrypted =
                match crypto::decrypt_key(root_key.as_ref(), &metadata, &encrypted_private_key) {
                    Ok(value) => value,
                    Err(message) => {
                        return HsmResponse::Error {
                            code: 422,
                            message: format!("Failed to decrypt provided CA blob: {message}"),
                        };
                    }
                };
            drop(guard);
            if let Err(message) = super::validate_loaded_root_ca_certificate(
                &ca_tag,
                &certificate_pem,
                decrypted.as_ref(),
            ) {
                return HsmResponse::Error { code: 422, message };
            }
            state.write().await.active_ca_keys.insert(ca_tag, decrypted);
            HsmResponse::MasterKeyInitialized
        }
        HsmRequest::SignIntermediateCa {
            ca_tag,
            csr_pem,
            root_certificate_pem,
            validity_seconds,
        } => {
            let guard = state.read().await;
            let key = guard.active_ca_keys.get(&ca_tag).cloned();
            drop(guard);
            let Some(key) = key else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("CA with tag '{ca_tag}' not loaded"),
                };
            };
            let csr_der = match super::parse_pem_to_der(&csr_pem) {
                Ok(der) => der,
                Err(message) => return HsmResponse::Error { code: 400, message },
            };
            match x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der) {
                Ok((_, csr)) => {
                    if csr.verify_signature().is_err() {
                        return HsmResponse::Error {
                            code: 422,
                            message: "CSR signature verification failed".into(),
                        };
                    }
                    match super::build_and_sign_certificate(
                        &key,
                        &csr_der,
                        &root_certificate_pem,
                        validity_seconds,
                    ) {
                        Ok(certificate_pem) => HsmResponse::SignedIntermediate { certificate_pem },
                        Err(message) => HsmResponse::Error { code: 500, message },
                    }
                }
                Err(_) => HsmResponse::Error {
                    code: 400,
                    message: "Failed to parse CSR as PKCS#10".into(),
                },
            }
        }
        HsmRequest::GenerateRootCaKey { algorithm } => {
            let guard = state.read().await;
            let Some(root_key) = guard.master_key.as_ref() else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".into(),
                };
            };
            let algorithm = algorithm.trim().to_string();
            if algorithm != "ECDSA_P256" {
                return HsmResponse::Error {
                    code: 400,
                    message: format!("Unsupported algorithm: {algorithm}"),
                };
            }
            let (private_bytes, public_key, cert_pem) = match super::build_root_ca_certificate_pem(
                "root",
                "kms-root-ca",
                (time::OffsetDateTime::now_utc() + time::Duration::days(365 * 20)).unix_timestamp(),
            ) {
                Ok(material) => material,
                Err(message) => return HsmResponse::Error { code: 500, message },
            };
            let private_bytes = Zeroizing::new(private_bytes);
            let version = guard.active_key_version;
            let metadata = EnvelopeMetadata::new(
                "master_key",
                version,
                CiphertextContext::new(EncryptionPurpose::RootCaPrivateKey, "ca:root"),
            );
            let encrypted_private_key =
                match crypto::encrypt_key(root_key.as_ref(), &metadata, private_bytes.as_ref()) {
                    Ok(value) => value,
                    Err(message) => return HsmResponse::Error { code: 500, message },
                };
            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key,
                public_key,
                master_key_version: version,
                algorithm,
                certificate_pem: Some(cert_pem),
            }
        }
        HsmRequest::SignWithCaKey {
            ca_tag,
            algorithm,
            tbs,
        } => {
            let guard = state.read().await;
            let key = guard.active_ca_keys.get(&ca_tag).cloned();
            drop(guard);
            let Some(key) = key else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("CA with tag '{ca_tag}' not loaded"),
                };
            };
            if !matches!(
                algorithm.as_str(),
                "ECDSA_P256" | "ECDSA_P256_SHA256" | "ECDSA_P256-SHA256"
            ) {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported signing algorithm".into(),
                };
            }
            let sk_array: [u8; 32] = match key.as_slice().try_into() {
                Ok(value) => value,
                Err(_) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: "Invalid CA private key length".into(),
                    };
                }
            };
            let signing_key = match p256::ecdsa::SigningKey::from_bytes(&sk_array) {
                Ok(key) => key,
                Err(_) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: "Failed to construct signing key".into(),
                    };
                }
            };
            use p256::ecdsa::signature::DigestSigner;
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            hasher.update(&tbs);
            let signature = signing_key.sign_digest(hasher);
            HsmResponse::Signature {
                signature: signature.to_der().as_bytes().to_vec(),
            }
        }
        _ => HsmResponse::Error {
            code: 400,
            message: "Request is not a CA operation".into(),
        },
    }
}
