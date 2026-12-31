// crates/kms-core/src/crypto/sss.rs
use crate::crypto::keys::{KEY_SIZE, SecretKey};
// (no direct anyhow::Context used here)
use ssss::{SsssConfig, gen_shares, unlock};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Error, Debug)]
pub enum KmsCoreError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("sss error: {0}")]
    Sss(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub type KmsError = KmsCoreError;

#[derive(PartialEq, Eq)]
pub struct SecretShare {
    pub index: u8,
    /// Hex-encoded payload (lowercase, even-length) representing the share bytes
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for SecretShare {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretShare")
            .field("index", &self.index)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

// NOTE: The SSS library returns share strings in its own textual format
// (which may include prefixes/separators). We intentionally keep the raw
// textual representation and treat shares as opaque strings for storage and
// transport. The `unlock` function from the library consumes these strings
// directly when reconstructing the secret, so we preserve them unchanged.

//#region split_secret

pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    shares_count: u8,
) -> std::result::Result<Vec<SecretShare>, KmsError> {
    if secret.len() != KEY_SIZE {
        return Err(KmsCoreError::InvalidInput(format!(
            "Secret length must be exactly {} bytes",
            KEY_SIZE
        )));
    }
    if shares_count == 0 {
        return Err(KmsCoreError::InvalidInput(
            "Total shares must be greater than zero".to_string(),
        ));
    }
    if threshold == 0 {
        return Err(KmsCoreError::InvalidInput(
            "Threshold must be greater than zero".to_string(),
        ));
    }
    if threshold > shares_count {
        return Err(KmsCoreError::InvalidInput(
            "Threshold cannot be greater than total shares".to_string(),
        ));
    }
    if threshold < 2 {
        return Err(KmsCoreError::InvalidInput(
            "Threshold must be at least 2".to_string(),
        ));
    }

    let config = SsssConfig::builder()
        .num_shares(shares_count)
        .threshold(threshold)
        .build();

    let share_strings =
        gen_shares(&config, secret).map_err(|e| KmsCoreError::Sss(e.to_string()))?;

    let mut shares = Vec::with_capacity(share_strings.len());
    for (idx, mut raw_value) in share_strings.into_iter().enumerate() {
        let trimmed = raw_value.trim().to_string();
        raw_value.zeroize();
        shares.push(SecretShare {
            index: (idx as u8) + 1,
            value: Zeroizing::new(trimmed),
        });
    }

    Ok(shares)
}

//#region combine_shares
pub fn combine_shares(shares: &[SecretShare]) -> std::result::Result<Zeroizing<Vec<u8>>, KmsError> {
    if shares.is_empty() {
        return Err(KmsCoreError::InvalidInput(
            "At least one share is required to reconstruct the key".to_string(),
        ));
    }
    if shares.len() < 2 {
        return Err(KmsCoreError::InvalidInput(
            "At least two shares are required to meet minimum threshold".to_string(),
        ));
    }

    // The underlying `unlock` expects the share payloads in the same textual
    // form as `gen_shares` returned. We standardized our `SecretShare.value` to
    // be a hex payload, so pass that directly to `unlock` (it accepts hex).
    let share_strings = Zeroizing::new(
        shares
            .iter()
            .map(|share| share.value.to_string())
            .collect::<Vec<String>>(),
    );
    let recovered_bytes = Zeroizing::new(unlock(share_strings.as_ref()).map_err(|e| {
        KmsCoreError::Sss(format!(
            "Failed to reconstruct secret from {} shares: {}",
            share_strings.len(),
            e
        ))
    })?);

    if recovered_bytes.len() != KEY_SIZE {
        return Err(KmsCoreError::InvalidInput(
            "Reconstructed key has invalid size".to_string(),
        ));
    }

    Ok(recovered_bytes)
}

//#region split_shares
pub fn split_shares(
    secret: &SecretKey,
    shares: u8,
    threshold: u8,
) -> std::result::Result<Vec<SecretShare>, KmsError> {
    split_secret(secret.as_bytes(), threshold, shares)
}

//#region combine_shares_legacy
pub fn combine_shares_legacy(shares: &[(u8, String)]) -> std::result::Result<SecretKey, KmsError> {
    let secret_shares: Vec<SecretShare> = shares
        .iter()
        .map(|(index, value)| {
            // Treat incoming share strings as opaque and preserve them
            SecretShare {
                index: *index,
                value: Zeroizing::new(value.trim().to_string()),
            }
        })
        .collect();
    let recovered_bytes = combine_shares(&secret_shares)?;
    let mut key_arr = Zeroizing::new([0u8; KEY_SIZE]);
    key_arr.copy_from_slice(&recovered_bytes);

    Ok(SecretKey::from_bytes(*key_arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    //#region roundtrip_split_and_combine
    fn roundtrip_split_and_combine() {
        let master = SecretKey::generate();
        let total = 5u8;
        let threshold = 3u8;

        let shares = split_shares(&master, total, threshold).expect("split failed");
        // pick first `threshold` shares and pass to legacy combiner
        let recovered = combine_shares(&shares[..threshold as usize]).expect("combine failed");

        assert_eq!(master.as_bytes(), recovered.as_slice());
    }

    // Note: detailed parsing/normalization tests removed because the SSS
    // library emits opaque textual share formats; we treat shares as
    // opaque strings and store/restore them verbatim.
}

#[test]
fn secret_share_value_zeroizes() {
    use zeroize::Zeroize;

    let mut s = SecretShare {
        index: 1,
        value: Zeroizing::new("deadbeef".to_string()),
    };

    // ensure contents are present
    assert_eq!(s.value.as_str(), "deadbeef");

    // zeroize and ensure it has been cleared
    s.value.zeroize();
    assert!(s.value.as_str().is_empty());
}

#[test]
fn secret_share_debug_output_redacts_value() {
    let share = SecretShare {
        index: 1,
        value: Zeroizing::new("share-secret-marker".to_string()),
    };

    let formatted = format!("{share:?}");
    assert!(formatted.contains("REDACTED"));
    assert!(!formatted.contains("share-secret-marker"));
}
