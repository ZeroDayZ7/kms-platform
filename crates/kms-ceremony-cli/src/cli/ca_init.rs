use anyhow::Result;
use serde::Serialize;

// CLI is thin: no DB access. The service will perform DB transaction and locking.

#[derive(Serialize)]
struct CaInitManifest {
    ca_tag: String,
    algorithm: &'static str,
}

pub async fn handle_ca_init(
    _socket_path: String,
    ca_tag: String,
    service_url: Option<String>,
    service_id: Option<String>,
    secret: Option<String>,
) -> Result<()> {
    let manifest = CaInitManifest {
        ca_tag: ca_tag.clone(),
        algorithm: "ECDSA_P256",
    };

    let cfg = crate::cli::hmac::resolve_cli_config(service_url, service_id, secret)?;

    let client = reqwest::Client::new();
    let path = "/api/v1/ca/init";
    let body = serde_json::to_vec(&manifest)?;
    let headers =
        crate::cli::hmac::build_signed_request_headers_with_body(&cfg, "POST", path, Some(&body))?;

    let url = format!("{}{}", cfg.service_url.trim_end_matches('/'), path);
    let req = client.post(&url).headers(headers).body(body).build()?;
    let resp = client.execute(req).await?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "kms-service returned error: {}",
            resp.text().await.unwrap_or_default()
        )
    }

    println!("Root CA '{}' initialization completed.", ca_tag);
    Ok(())
}
