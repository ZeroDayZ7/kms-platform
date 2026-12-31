use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use kms_core::crypto::envelope::inspect_envelope;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::hmac::{build_signed_request_headers_with_body, resolve_cli_config};

const ENCRYPT_PATH: &str = "/api/v1/encrypt";
const DECRYPT_PATH: &str = "/api/v1/decrypt";
const CLI_TARGET: &str = "kms-cli";

#[derive(Serialize)]
struct EncryptRequest<'a> {
    target_service: &'static str,
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct EncryptResponse {
    ciphertext: String,
    master_key_version: i32,
}

#[derive(Serialize)]
struct DecryptRequest<'a> {
    target_service: &'static str,
    ciphertext: &'a str,
    master_key_version: i32,
}

#[derive(Deserialize)]
struct DecryptResponse {
    plaintext: Zeroizing<String>,
}

async fn post_signed_json<T: Serialize, R: for<'de> Deserialize<'de>>(
    path: &str,
    payload: &T,
) -> Result<R> {
    let config = resolve_cli_config(None, None, None)?;
    let request_body = Zeroizing::new(
        serde_json::to_vec(payload).context("Could not serialize KMS crypto request")?,
    );
    let headers =
        build_signed_request_headers_with_body(&config, "POST", path, Some(&request_body))?;
    let url = format!("{}{}", config.service_url.trim_end_matches('/'), path);
    let response = reqwest::Client::new()
        .post(url)
        .headers(headers)
        .body(request_body.to_vec())
        .send()
        .await
        .context("KMS crypto request failed")?;
    if !response.status().is_success() {
        bail!(
            "KMS crypto request failed with HTTP status {}",
            response.status()
        );
    }
    let response_body = Zeroizing::new(response.bytes().await?.to_vec());
    serde_json::from_slice(&response_body).context("KMS returned an invalid crypto response")
}

pub async fn handle_encrypt(_socket_path: String, plaintext: String) -> Result<()> {
    let plaintext = Zeroizing::new(plaintext.into_bytes());
    let encoded_plaintext = Zeroizing::new(BASE64.encode(&*plaintext));
    let response: EncryptResponse = post_signed_json(
        ENCRYPT_PATH,
        &EncryptRequest {
            target_service: CLI_TARGET,
            plaintext: &encoded_plaintext,
        },
    )
    .await?;
    let ciphertext = BASE64
        .decode(response.ciphertext)
        .context("KMS returned invalid base64 ciphertext")?;
    println!("Ciphertext (HEX): {}", hex::encode(ciphertext));
    println!("Master key version: {}", response.master_key_version);
    Ok(())
}

pub async fn handle_decrypt(_socket_path: String, ciphertext_hex: String) -> Result<()> {
    let ciphertext = hex::decode(ciphertext_hex.trim()).context("Invalid ciphertext HEX")?;
    let metadata = inspect_envelope(&ciphertext).context("Invalid ciphertext envelope")?;
    let master_key_version = i32::try_from(metadata.key_version)
        .context("Ciphertext master key version is out of range")?;
    let encoded_ciphertext = Zeroizing::new(BASE64.encode(ciphertext));
    let response: DecryptResponse = post_signed_json(
        DECRYPT_PATH,
        &DecryptRequest {
            target_service: CLI_TARGET,
            ciphertext: &encoded_ciphertext,
            master_key_version,
        },
    )
    .await?;
    let mut plaintext = Zeroizing::new(
        BASE64
            .decode(response.plaintext.as_bytes())
            .context("KMS returned invalid base64 plaintext")?,
    );
    match String::from_utf8(std::mem::take(&mut *plaintext)) {
        Ok(text) => {
            let text = Zeroizing::new(text);
            println!("Plaintext: {}", text.as_str());
            Ok(())
        }
        Err(error) => {
            let mut bytes = error.into_bytes();
            use zeroize::Zeroize;
            bytes.zeroize();
            bail!("Decrypted text is not valid UTF-8")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DecryptRequest, EncryptRequest};
    use serde_json::json;

    #[test]
    fn interactive_crypto_requests_use_a_fixed_acl_target() {
        let encrypt = serde_json::to_value(EncryptRequest {
            target_service: "kms-cli",
            plaintext: "c2VjcmV0",
        })
        .unwrap();
        assert_eq!(
            encrypt,
            json!({"target_service":"kms-cli","plaintext":"c2VjcmV0"})
        );

        let decrypt = serde_json::to_value(DecryptRequest {
            target_service: "kms-cli",
            ciphertext: "Y2lwaGVydGV4dA==",
            master_key_version: 1,
        })
        .unwrap();
        assert_eq!(
            decrypt,
            json!({"target_service":"kms-cli","ciphertext":"Y2lwaGVydGV4dA==","master_key_version":1})
        );
    }
}
