// crates/kms-service/src/hsm/client.rs
use kms_core::crypto::envelope::CiphertextContext;
use kms_core::hsm::client::{
    decrypt_via_hsm as core_decrypt, encrypt_via_hsm as core_encrypt,
    load_root_ca_via_hsm as core_load_root_ca, send_hsm_request as core_send,
};
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};

use crate::errors::AppResult;
use std::time::Duration;

pub async fn send_hsm_request(
    socket_path: &str,
    req: &HsmRequest,
    timeout: Option<Duration>,
) -> AppResult<HsmResponse> {
    core_send(socket_path, req, timeout)
        .await
        .map_err(Into::into)
}

pub async fn encrypt_via_hsm(
    socket_path: &str,
    key_id: &str,
    key_version: Option<u32>,
    context: CiphertextContext,
    plaintext: &[u8],
    timeout: Option<Duration>,
) -> AppResult<Vec<u8>> {
    core_encrypt(
        socket_path,
        key_id,
        key_version,
        context,
        plaintext,
        timeout,
    )
    .await
    .map_err(Into::into)
}

pub async fn decrypt_via_hsm(
    socket_path: &str,
    key_id: &str,
    key_version: Option<u32>,
    context: CiphertextContext,
    ciphertext: &[u8],
    timeout: Option<Duration>,
) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
    core_decrypt(
        socket_path,
        key_id,
        key_version,
        context,
        ciphertext,
        timeout,
    )
    .await
    .map_err(Into::into)
}

pub async fn load_root_ca(
    socket_path: &str,
    ca_tag: &str,
    encrypted_private_key: &[u8],
    certificate_pem: &str,
    timeout: Option<Duration>,
) -> AppResult<()> {
    core_load_root_ca(
        socket_path,
        ca_tag,
        encrypted_private_key,
        certificate_pem,
        timeout,
    )
    .await
    .map_err(Into::into)
}
