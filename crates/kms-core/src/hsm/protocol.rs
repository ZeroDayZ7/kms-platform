use crate::crypto::envelope::CiphertextContext;
use crate::keyring_manifest::KeyringManifest;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::ZeroizeOnDrop;

#[derive(Serialize, Deserialize, Clone, ZeroizeOnDrop)]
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

#[derive(Debug, Serialize, Deserialize, Clone)]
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

#[derive(Debug, Serialize, Deserialize, Clone)]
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
