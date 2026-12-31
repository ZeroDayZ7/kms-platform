use crate::crypto::envelope::CiphertextContext;
use crate::keyring_manifest::KeyringManifest;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKeyShares {
    pub version: u32,
    pub threshold: u8,
    pub total_shares: u8,
    pub shares: Vec<(u8, String)>,
}

impl fmt::Debug for MasterKeyShares {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MasterKeyShares")
            .field("version", &self.version)
            .field("threshold", &self.threshold)
            .field("share_count", &self.shares.len())
            .field("shares", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub enum HsmRequest {
    Ping,
    Status,
    // Nowe żądanie: demon generuje klucz i zwraca udziały
    GenerateCeremony {
        threshold: u8,
        total_shares: u8,
    },
    LoadMasterKeyring {
        manifest: KeyringManifest,
        versions: Vec<MasterKeyShares>,
    },
    VerifyPendingMasterKeyShares {
        ceremony_id: uuid::Uuid,
        shares: MasterKeyShares,
    },
    AuthenticateKeyringManifest {
        manifest: KeyringManifest,
        signer_key_version: u32,
    },
    CommitPendingMasterKeyManifest {
        manifest: KeyringManifest,
    },
    CancelUncommittedPendingMasterKey {
        version: u32,
        ceremony_id: uuid::Uuid,
    },
    ActivateMasterKeyVersion {
        manifest: KeyringManifest,
        versions: Vec<MasterKeyShares>,
    },
    FinalizeMasterKeyActivation {
        manifest: KeyringManifest,
    },
    CancelPreparedMasterKeyActivation {
        ceremony_id: uuid::Uuid,
    },
    VerifyCurrentKeyringManifest {
        manifest: KeyringManifest,
    },
    AuthorizeKeyringOperations {
        manifest: KeyringManifest,
    },
    GenerateMasterKeyVersion {
        threshold: u8,
        total_shares: u8,
    },
    GenerateKek {
        algorithm: String,
    },
    GenerateDataKey {
        wrapped_kek: Vec<u8>,
        kek_version: Option<u32>,
        algorithm: String,
    },
    GenerateRandomBytes {
        length: usize,
    },
    GenerateCredential {
        password_length: usize,
    },
    /// Initialize a Root CA fully inside vHSM: generate keypair, build & sign self-signed cert,
    /// encrypt private key with master/root key and return encrypted blob + public cert material.
    InitRootCa {
        ca_tag: String,
        common_name: String,
        not_after_unix: i64,
        algorithm: String,
    },
    /// Load an encrypted Root CA private key into vHSM RAM (after unseal). The encrypted blob
    /// must have been produced by `InitRootCa` or a compatible wrapping operation.
    LoadRootCa {
        ca_tag: String,
        encrypted_private_key: Vec<u8>,
        certificate_pem: String,
    },
    /// Sign an intermediate CSR using a loaded Root CA identified by `ca_tag`.
    SignIntermediateCa {
        ca_tag: String,
        csr_pem: String,
        root_certificate_pem: String,
        validity_seconds: u32,
    },
    /// Sign arbitrary TBS bytes with a loaded CA key inside vHSM. The signature bytes
    /// are returned. This is an internal operation used by KMS when the TBS is
    /// constructed outside of vHSM but signing must occur inside.
    SignWithCaKey {
        ca_tag: String,
        algorithm: String,
        tbs: Vec<u8>,
    },
    /// Generate a Root CA private/public keypair inside vHSM. Returns only encrypted private key and public data.
    GenerateRootCaKey {
        algorithm: String,
    },
    Encrypt {
        key_id: String,
        key_version: Option<u32>,
        context: CiphertextContext,
        plaintext: Vec<u8>,
    },
    Decrypt {
        key_id: String,
        key_version: Option<u32>,
        context: CiphertextContext,
        ciphertext: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Clone)]
pub enum HsmResponse {
    Pong,
    StatusInfo {
        initialized: bool,
        keyring_loaded: bool,
        active_key_version: u32,
        pending_key_versions: Vec<u32>,
    },
    PendingMasterKeyGenerated {
        ceremony_id: uuid::Uuid,
        shares: MasterKeyShares,
    },
    PendingMasterKeyVerified,
    MasterKeyActivationPrepared,
    MasterKeyActivationCancelled,
    KeyringManifestVerified,
    KeyringOperationsAuthorized,
    KeyringManifestAuthenticated {
        manifest: KeyringManifest,
    },
    PendingMasterKeyManifestCommitted,
    PendingMasterKeyCeremonyCancelled,
    MasterKeyInitialized,
    KekGenerated {
        wrapped_kek: Vec<u8>,
        kek_version: u32,
        root_key_version: u32,
        algorithm: String,
    },
    DataKeyGenerated {
        plaintext_dek: Vec<u8>,
        wrapped_dek: Vec<u8>,
        kek_version: u32,
        root_key_version: u32,
    },
    RandomBytesGenerated {
        random_bytes: Vec<u8>,
    },
    Encrypted {
        ciphertext: Vec<u8>,
        key_version: u32,
    },
    Decrypted {
        plaintext: Vec<u8>,
        key_version: u32,
    },
    CredentialGenerated {
        credential_id: String,
        password: String,
        wrapped_password: Vec<u8>,
        key_version: u32,
    },
    /// Response when a Root CA key was generated inside vHSM.
    RootCaKeyGenerated {
        encrypted_private_key: Vec<u8>,
        public_key: Vec<u8>,
        master_key_version: u32,
        algorithm: String,
        certificate_pem: Option<String>,
    },
    /// Signed intermediate certificate PEM produced by a CA key loaded into vHSM
    SignedIntermediate {
        certificate_pem: String,
    },
    /// Response for SignWithCaKey returning raw signature bytes (ASN.1/DER or raw depending on algorithm)
    Signature {
        signature: Vec<u8>,
    },
    Error {
        code: u16,
        message: String,
    },
}

impl fmt::Debug for HsmRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HsmRequest([REDACTED])")
    }
}

impl fmt::Debug for HsmResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HsmResponse([REDACTED])")
    }
}

pub fn zeroize_sensitive_response(response: &mut HsmResponse) {
    match response {
        HsmResponse::PendingMasterKeyGenerated { shares, .. } => {
            shares.zeroize();
        }
        HsmResponse::Decrypted { plaintext, .. } => plaintext.zeroize(),
        HsmResponse::DataKeyGenerated { plaintext_dek, .. } => plaintext_dek.zeroize(),
        HsmResponse::RandomBytesGenerated { random_bytes } => random_bytes.zeroize(),
        HsmResponse::CredentialGenerated { password, .. } => password.zeroize(),
        HsmResponse::Error { message, .. } => message.zeroize(),
        _ => {}
    }
}

pub fn zeroize_sensitive_request(request: &mut HsmRequest) {
    match request {
        HsmRequest::Encrypt { plaintext, .. } => plaintext.zeroize(),
        HsmRequest::LoadMasterKeyring { versions, .. }
        | HsmRequest::ActivateMasterKeyVersion { versions, .. } => versions.zeroize(),
        HsmRequest::VerifyPendingMasterKeyShares { shares, .. } => shares.zeroize(),
        _ => {}
    }
}

#[cfg(test)]
mod secret_handling_tests {
    use super::{
        HsmRequest, HsmResponse, MasterKeyShares, zeroize_sensitive_request,
        zeroize_sensitive_response,
    };
    use crate::crypto::envelope::{CiphertextContext, EncryptionPurpose};

    #[test]
    fn hsm_debug_output_redacts_secret_fields() {
        let request = HsmRequest::Encrypt {
            key_id: "master_key".into(),
            key_version: None,
            context: CiphertextContext::new(EncryptionPurpose::ApplicationData, "test"),
            plaintext: b"plaintext-secret-marker".to_vec(),
        };
        let response = HsmResponse::CredentialGenerated {
            credential_id: "credential-id".into(),
            password: "password-secret-marker".into(),
            wrapped_password: Vec::new(),
            key_version: 1,
        };

        assert!(!format!("{request:?}").contains("plaintext-secret-marker"));
        assert!(!format!("{response:?}").contains("password-secret-marker"));
    }

    #[test]
    fn hsm_plaintext_request_buffer_is_scrubbed() {
        let mut request = HsmRequest::Encrypt {
            key_id: "master_key".into(),
            key_version: None,
            context: CiphertextContext::new(EncryptionPurpose::ApplicationData, "test"),
            plaintext: b"plaintext-secret-marker".to_vec(),
        };
        zeroize_sensitive_request(&mut request);
        assert!(
            matches!(&request, HsmRequest::Encrypt { plaintext, .. } if plaintext.iter().all(|byte| *byte == 0))
        );
    }

    #[test]
    fn all_secret_response_payloads_are_scrubbed() {
        let mut responses = [
            HsmResponse::Decrypted {
                plaintext: b"plaintext".to_vec(),
                key_version: 1,
            },
            HsmResponse::DataKeyGenerated {
                plaintext_dek: b"dek".to_vec(),
                wrapped_dek: Vec::new(),
                kek_version: 1,
                root_key_version: 1,
            },
            HsmResponse::RandomBytesGenerated {
                random_bytes: b"random".to_vec(),
            },
            HsmResponse::CredentialGenerated {
                credential_id: "id".into(),
                password: "password".into(),
                wrapped_password: Vec::new(),
                key_version: 1,
            },
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id: uuid::Uuid::nil(),
                shares: MasterKeyShares {
                    version: 1,
                    threshold: 2,
                    total_shares: 3,
                    shares: vec![(1, "share-secret".into())],
                },
            },
            HsmResponse::Error {
                code: 500,
                message: "diagnostic-secret-marker".into(),
            },
        ];

        for response in &mut responses {
            zeroize_sensitive_response(response);
        }
        assert!(
            matches!(&responses[0], HsmResponse::Decrypted { plaintext, .. } if plaintext.iter().all(|byte| *byte == 0))
        );
        assert!(
            matches!(&responses[1], HsmResponse::DataKeyGenerated { plaintext_dek, .. } if plaintext_dek.iter().all(|byte| *byte == 0))
        );
        assert!(
            matches!(&responses[2], HsmResponse::RandomBytesGenerated { random_bytes } if random_bytes.iter().all(|byte| *byte == 0))
        );
        assert!(
            matches!(&responses[3], HsmResponse::CredentialGenerated { password, .. } if password.is_empty())
        );
        assert!(matches!(
            &responses[4],
            HsmResponse::PendingMasterKeyGenerated { shares, .. }
                if shares.shares.is_empty()
        ));
        assert!(matches!(
            &responses[5],
            HsmResponse::Error { message, .. } if message.is_empty()
        ));
    }
}
