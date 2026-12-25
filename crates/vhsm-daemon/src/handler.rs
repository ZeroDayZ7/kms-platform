#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unused_variables)]
#![allow(clippy::type_complexity)]
#![allow(clippy::items_after_test_module)]
#![allow(clippy::needless_return)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::redundant_locals)]
#![allow(clippy::too_many_lines)]

#[cfg(any(unix, test))]
use base64::Engine;
#[cfg(any(unix, test))]
use std::sync::Arc;

#[cfg(any(unix, test))]
use tokio::sync::RwLock;

#[cfg(any(unix, test))]
use crate::state::{PendingMasterKey, PreparedMasterKeyring};
#[cfg(any(unix, test))]
use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};
#[cfg(any(unix, test))]
use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus, MasterKeyVersionMetadata};
#[cfg(any(unix, test))]
use subtle::ConstantTimeEq;
#[cfg(any(unix, test))]
use zeroize::Zeroizing;

#[cfg(any(unix, test))]
mod local_crypto {
    #[cfg(not(test))]
    pub use crate::crypto::*;

    #[cfg(test)]
    pub mod test_impl {
        use aes_gcm::{
            Aes256Gcm, KeyInit, Nonce,
            aead::{Aead, OsRng, rand_core::RngCore},
        };
        use kms_core::crypto::sss::{SecretShare, combine_shares, split_shares};
        use std::collections::HashSet;
        use zeroize::{Zeroize, Zeroizing};

        pub fn generate_and_split_master_key(
            total: u8,
            threshold: u8,
        ) -> Result<(Zeroizing<Vec<u8>>, Vec<(u8, String)>), String> {
            let master_key = kms_core::crypto::keys::generate_master_key();
            let raw_bytes = Zeroizing::new(master_key.as_bytes().to_vec());

            let shares = split_shares(&master_key, total, threshold)
                .map_err(|e| format!("Failed to split master key: {e}"))?;

            Ok((raw_bytes, shares))
        }

        pub fn reconstruct_master_key(
            shares: &[(u8, String)],
        ) -> Result<Zeroizing<Vec<u8>>, String> {
            if shares.is_empty() {
                return Err("At least one share is required".to_string());
            }

            let mut seen_indices = HashSet::with_capacity(shares.len());
            for (index, _) in shares {
                if !seen_indices.insert(index) {
                    return Err(format!("Duplicate share index detected: {index}"));
                }
            }

            let mut secret_shares = shares
                .iter()
                .map(|(index, value)| SecretShare {
                    index: *index,
                    value: Zeroizing::new(value.clone()),
                })
                .collect::<Vec<_>>();

            let recovered_raw = combine_shares(&secret_shares)
                .map_err(|err| format!("Failed to reconstruct master key from shares: {err}"));

            secret_shares.iter_mut().for_each(|s| s.value.zeroize());

            let recovered = Zeroizing::new(recovered_raw?);

            if recovered.len() != 32 {
                return Err("Recovered master key must be 32 bytes".to_string());
            }

            Ok(recovered)
        }

        pub fn encrypt_bytes(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;

            let mut nonce_bytes = Zeroizing::new([0u8; 12]);
            OsRng.fill_bytes(nonce_bytes.as_mut());

            let nonce = Nonce::from_slice(nonce_bytes.as_ref());

            let mut ciphertext = cipher
                .encrypt(nonce, plaintext)
                .map_err(|err| format!("Encryption failed: {err}"))?;

            let mut payload = nonce_bytes.to_vec();
            payload.append(&mut ciphertext);

            Ok(payload)
        }

        pub fn encrypt_versioned_bytes(
            key: &[u8],
            key_version: u32,
            key_id: &str,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, String> {
            if key_version == 0 || key_id.is_empty() || key_id.len() > u16::MAX as usize {
                return Err("Master key version and key identifier must be valid".to_string());
            }
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
            let mut header = b"VKMS".to_vec();
            header.push(2);
            header.extend_from_slice(&key_version.to_be_bytes());
            header.push(1);
            header.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
            header.extend_from_slice(key_id.as_bytes());
            let mut aad = header.clone();
            aad.extend_from_slice(b"kms-wrapped-key");
            let mut nonce_bytes = Zeroizing::new([0u8; 12]);
            OsRng.fill_bytes(nonce_bytes.as_mut());
            let nonce = Nonce::from_slice(nonce_bytes.as_ref());
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    aes_gcm::aead::Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|err| format!("Encryption failed: {err}"))?;
            let mut payload = header;
            payload.extend_from_slice(nonce_bytes.as_ref());
            payload.extend_from_slice(&ciphertext);
            Ok(payload)
        }

        pub fn decrypt_versioned_bytes(
            key: &[u8],
            expected_version: Option<u32>,
            expected_key_id: &str,
            payload: &[u8],
        ) -> Result<(Zeroizing<Vec<u8>>, u32), String> {
            if payload.len() < 40 || &payload[..4] != b"VKMS" || payload[4] != 2 || payload[9] != 1
            {
                return Err("Invalid versioned ciphertext envelope".to_string());
            }
            let version = u32::from_be_bytes(
                payload[5..9]
                    .try_into()
                    .map_err(|_| "Invalid master key version header".to_string())?,
            );
            if version == 0 || expected_version.is_some_and(|expected| expected != version) {
                return Err("Ciphertext master key version mismatch".to_string());
            }
            let key_id_len = u16::from_be_bytes([payload[10], payload[11]]) as usize;
            let header_len = 12 + key_id_len;
            if key_id_len == 0 || payload.len() < header_len + 28 {
                return Err("Invalid ciphertext key identifier length".to_string());
            }
            let key_id = std::str::from_utf8(&payload[12..header_len])
                .map_err(|_| "Ciphertext key identifier is not valid UTF-8".to_string())?;
            if key_id != expected_key_id {
                return Err("Ciphertext key identifier mismatch".to_string());
            }
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
            let (header, rest) = payload.split_at(header_len);
            let mut aad = header.to_vec();
            aad.extend_from_slice(b"kms-wrapped-key");
            let (nonce_bytes, ciphertext) = rest.split_at(12);
            let nonce = Nonce::from_slice(nonce_bytes);
            let plaintext = cipher
                .decrypt(
                    nonce,
                    aes_gcm::aead::Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|err| format!("Decryption failed: {err}"))?;
            Ok((Zeroizing::new(plaintext), version))
        }

        pub fn version_from_envelope(payload: &[u8]) -> Result<u32, String> {
            if payload.len() < 12 || &payload[..4] != b"VKMS" || payload[4] != 2 || payload[9] != 1
            {
                return Err("Invalid versioned ciphertext envelope".to_string());
            }
            let version = u32::from_be_bytes(
                payload[5..9]
                    .try_into()
                    .map_err(|_| "Invalid master key version header".to_string())?,
            );
            if version == 0 {
                return Err("Master key version must be greater than zero".to_string());
            }
            let key_id_len = u16::from_be_bytes([payload[10], payload[11]]) as usize;
            if key_id_len == 0 || payload.len() < 12 + key_id_len + 28 {
                return Err("Invalid ciphertext key identifier length".to_string());
            }
            Ok(version)
        }

        pub fn decrypt_bytes(key: &[u8], payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
            if payload.len() < 12 {
                return Err("Ciphertext payload too short".to_string());
            }

            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;

            let (nonce_bytes, raw_ciphertext) = payload.split_at(12);
            let nonce = Nonce::from_slice(nonce_bytes);

            let plaintext = cipher
                .decrypt(nonce, raw_ciphertext)
                .map_err(|err| format!("Decryption failed: {err}"))?;

            Ok(Zeroizing::new(plaintext))
        }
    }

    #[cfg(test)]
    pub use test_impl::*;
}
#[cfg(any(unix, test))]
use local_crypto as crypto;

#[cfg(any(unix, test))]
use crate::state::VhsmState;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use p256::ecdsa::signature::DigestSigner;
use sha2::Digest;
use x509_parser::prelude::FromDer;

// --- Minimal helpers for PEM/DER and cert building without external x509 crates ---
#[allow(dead_code)]
fn parse_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    match pem::parse(pem) {
        Ok(block) => Ok(block.contents().to_vec()),
        Err(e) => Err(format!("PEM parse error: {}", e)),
    }
}

#[allow(dead_code)]
fn build_root_ca_certificate_pem(
    _ca_tag: &str,
    common_name: &str,
    validity_days: u32,
) -> Result<(Vec<u8>, Vec<u8>, String), String> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::DecodePrivateKey;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
    };

    let mut params = CertificateParams::new(vec![common_name.to_string()]);
    params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = params.not_before + time::Duration::days(validity_days as i64);
    params.serial_number = Some(rand::random::<u64>());
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name.to_string());

    let cert = Certificate::from_params(params)
        .map_err(|err| format!("Failed to build self-signed Root CA certificate: {err}"))?;
    let cert_pem = cert
        .serialize_pem()
        .map_err(|err| format!("Failed to serialize Root CA certificate: {err}"))?;

    let private_key_der = cert.serialize_private_key_der();
    let secret_key = p256::SecretKey::from_pkcs8_der(&private_key_der)
        .map_err(|err| format!("Failed to parse generated CA private key: {err}"))?;
    let private_key_bytes = secret_key.to_be_bytes().to_vec();
    let public_key_sec1 = secret_key
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();

    Ok((private_key_bytes.to_vec(), public_key_sec1, cert_pem))
}

// Deprecated: heuristic extraction removed. Use x509-parser to parse CSRs.
// extract_spki_from_csr was removed to avoid fragile byte-scanning heuristics.

#[allow(dead_code)]
fn build_and_sign_certificate(
    _ca_sk_bytes: &[u8],
    _csr_der_or_spki: &[u8],
    _validity_days: u32,
    _is_csr: bool,
) -> Result<String, String> {
    // Implement a minimal TBSCertificate builder for two modes:
    // - Root self-signed certificate when _is_csr == false: _csr_der_or_spki is ignored
    // - Intermediate when _is_csr == true: _csr_der_or_spki is the SPKI raw bytes
    use yasna::models::ObjectIdentifier;

    // For now we will construct a minimal TBSCertificate for Root: subject==issuer,
    // basicConstraints CA:true, keyUsage keyCertSign|cRLSign, and subjectPublicKeyInfo
    // constructed from the provided public key bytes (for Root we must derive from CA public key)

    // Since _ca_sk_bytes contains the private scalar, derive public key SEC1 point
    use p256::ecdsa::SigningKey;

    // Build public key from private scalar
    let sk_arr: [u8; 32] = match <[u8; 32]>::try_from(_ca_sk_bytes) {
        Ok(a) => a,
        Err(_) => return Err("Invalid CA private key length".to_string()),
    };
    let signing_key = match SigningKey::from_bytes(&sk_arr) {
        Ok(k) => k,
        Err(_) => return Err("Failed to construct signing key".to_string()),
    };
    let verifying_key = signing_key.verifying_key();
    let public_point = verifying_key.to_encoded_point(false);
    let spki_bytes = public_point.as_bytes();
    // Prepare SubjectPublicKeyInfo DER to embed into TBSCertificate.
    // If issuing from a CSR, extract SPKI from CSR DER; otherwise construct SPKI from CA public key.
    let subject_spki_der: Vec<u8> = if _is_csr {
        match x509_parser::certification_request::X509CertificationRequest::from_der(
            _csr_der_or_spki,
        ) {
            Ok((_, csr)) => csr.certification_request_info.subject_pki.raw.to_vec(),
            Err(_) => return Err("Failed to parse CSR to extract SubjectPublicKeyInfo".to_string()),
        }
    } else {
        let public_point_bytes = public_point.as_bytes();
        yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_sequence(|writer| {
                    writer
                        .next()
                        .write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 2, 1]));
                    writer
                        .next()
                        .write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 3, 1, 7]));
                });
                writer
                    .next()
                    .write_bitvec_bytes(public_point_bytes, 8 * public_point_bytes.len());
            });
        })
    };

    // TBSCertificate DER construction
    let tbs_der = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            // version [0] EXPLICIT v3
            writer
                .next()
                .write_tagged(yasna::Tag::context(0), |writer| {
                    writer.write_u8(2);
                });
            // serialNumber (use random 64-bit)
            use rand::RngCore;
            let mut serial = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut serial);
            writer.next().write_u64(u64::from_be_bytes(serial));
            // signature AlgorithmIdentifier (ecdsa-with-SHA256 OID 1.2.840.10045.4.3.2)
            let oid = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]);
            writer.next().write_sequence(|writer| {
                writer.next().write_oid(&oid);
            });
            // issuer (use commonName = kms-root-ca)
            writer.next().write_sequence(|writer| {
                writer.next().write_set(|writer| {
                    writer.next().write_sequence(|writer| {
                        // OID for commonName
                        writer
                            .next()
                            .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 4, 3]));
                        writer.next().write_utf8_string("kms-root-ca");
                    });
                });
            });
            // validity
            use time::Duration as TimeDuration;
            use time::OffsetDateTime;
            use yasna::models::UTCTime;
            // Truncate subseconds: yasna's UTCTime cannot express non-zero nanoseconds
            let now_tmp = OffsetDateTime::now_utc();
            let not_before: OffsetDateTime =
                OffsetDateTime::from_unix_timestamp(now_tmp.unix_timestamp()).unwrap_or(now_tmp);
            let not_after: OffsetDateTime = not_before + TimeDuration::days(_validity_days as i64);
            writer.next().write_sequence(|writer| {
                let nb_t = UTCTime::from_datetime(not_before);
                let na_t = UTCTime::from_datetime(not_after);
                writer.next().write_utctime(&nb_t);
                writer.next().write_utctime(&na_t);
                let _ = Ok::<(), ()>(());
            });
            // subject (same as issuer)
            writer.next().write_sequence(|writer| {
                writer.next().write_set(|writer| {
                    writer.next().write_sequence(|writer| {
                        writer
                            .next()
                            .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 4, 3]));
                        writer.next().write_utf8_string("kms-root-ca");
                    });
                });
            });
            // subjectPublicKeyInfo: embed precomputed SubjectPublicKeyInfo DER
            writer.next().write_der(&subject_spki_der);
            // extensions [3]
            writer
                .next()
                .write_tagged(yasna::Tag::context(3), |writer| {
                    writer.write_sequence(|writer| {
                        // basicConstraints (OID 2.5.29.19) critical true, cA:true
                        writer.next().write_sequence(|writer| {
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 19]));
                            writer.next().write_bool(true);
                            let bc = yasna::construct_der(|writer| {
                                writer.write_sequence(|writer| {
                                    writer.next().write_bool(true);
                                });
                            });
                            writer.next().write_bytes(&bc);
                        });
                        // keyUsage (OID 2.5.29.15) critical true, bits keyCertSign(5) + cRLSign(6)
                        writer.next().write_sequence(|writer| {
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 15]));
                            writer.next().write_bool(true);
                            let ku = yasna::construct_der(|writer| {
                                // Construct a BIT STRING where bit positions follow X.509 spec:
                                // bit 0 = digitalSignature, 1 = nonRepudiation, 2 = keyEncipherment,
                                // 3 = dataEncipherment, 4 = keyAgreement, 5 = keyCertSign, 6 = cRLSign
                                // We need bits 5 and 6 set => first octet 0b01100000
                                // Write 8 bits (one octet) with bits 5 and 6 set.
                                // Set bits 5 (keyCertSign) and 6 (cRLSign).
                                // For DER BIT STRING (MSB-first) the highest set bit index is 6,
                                // so we need 7 meaningful bits (bit_len = 7) and 1 unused bit in final octet.
                                // In that 7-bit field, bit indexes 5 and 6 correspond to the two least-significant
                                // bits of the 7-bit sequence -> data byte 0x03 (0b00000011) with bit_len=7.
                                // This produces an OCTET STRING content: [unused_bits=1][0x03].
                                // Correct: set keyCertSign (bit 5 -> 0x04) and cRLSign (bit 6 -> 0x02)
                                // Combined value = 0x06 (0b00000110).
                                // Encode as a full octet (8 bits) to avoid unused-bits handling complexity.
                                writer.write_bitvec_bytes(&[0x06], 8);
                            });
                            writer.next().write_bytes(&ku);
                        });
                    });
                });
        });
    });

    // Now request vHSM to sign the TBS using existing SignWithCaKey (we are inside vHSM, so call handler directly)
    // For the self-signed Root case we can sign using the local key material directly without RPC.
    // Use SHA-256 and ECDSA P-256 signing; produce ASN.1 DER signature
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::ecdsa::signature::DigestSigner;
    use sha2::Sha256;

    let signing_key2 = match P256SigningKey::from_bytes(&sk_arr) {
        Ok(k) => k,
        Err(_) => return Err("Failed to construct signing key for final signing".to_string()),
    };
    let mut hasher = Sha256::new();
    hasher.update(&tbs_der);
    let sig = signing_key2.sign_digest(hasher);
    let der_sig = sig.to_der().as_bytes().to_vec();

    // Assemble final certificate: SEQUENCE { tbsCert, signatureAlgorithm, signatureValue }
    let cert_der = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_der(&tbs_der);
            // signatureAlgorithm
            let oid = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]);
            writer.next().write_sequence(|writer| {
                writer.next().write_oid(&oid);
            });
            // signature BIT STRING
            writer
                .next()
                .write_bitvec_bytes(&der_sig, der_sig.len() * 8);
        });
    });

    // PEM encode manually
    let b64 = BASE64_STANDARD.encode(&cert_der);
    let mut pem_str = String::new();
    pem_str.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem_str.push_str(std::str::from_utf8(chunk).unwrap());
        pem_str.push('\n');
    }
    pem_str.push_str("-----END CERTIFICATE-----\n");
    // For debugging: if this was an intermediate signed from a CSR, write PEM to /tmp for inspection.
    if _is_csr {
        let _ = std::fs::write("/tmp/vhsm_signed_intermediate.pem", &pem_str);
    }
    Ok(pem_str)
}

#[cfg(any(unix, test))]
fn reconstruct_manifest_keyring(
    manifest: &KeyringManifest,
    versions: &[MasterKeyShares],
) -> Result<
    (
        Option<(u32, Zeroizing<Vec<u8>>)>,
        std::collections::BTreeMap<u32, Zeroizing<Vec<u8>>>,
        std::collections::BTreeMap<u32, PendingMasterKey>,
    ),
    String,
> {
    use std::collections::{BTreeMap, HashSet};

    if manifest.format_version != 1 || manifest.keyring_id.is_nil() || manifest.generation == 0 {
        return Err("Invalid or unsupported keyring manifest header".into());
    }
    if versions.len() != manifest.versions.len() || versions.is_empty() {
        return Err("Supplied key versions do not match the manifest".into());
    }

    let mut metadata_by_version = BTreeMap::new();
    let mut active_count = 0usize;
    for metadata in &manifest.versions {
        if metadata.key_version == 0
            || metadata.key_version > i32::MAX as u32
            || metadata.ceremony_id.is_nil()
            || metadata.threshold < 2
            || metadata.total_shares < metadata.threshold
            || metadata.algorithm_id != "AES-256-GCM"
            || metadata.key_purpose != "master_key"
            || metadata.wrapped_key_format != "VKMS-v2"
            || metadata.parameters.get("key_bits").map(String::as_str) != Some("256")
            || metadata.parameters.get("nonce_bits").map(String::as_str) != Some("96")
            || metadata.parameters.get("tag_bits").map(String::as_str) != Some("128")
        {
            return Err(format!(
                "Invalid metadata for master key version {}",
                metadata.key_version
            ));
        }
        if metadata.key_status == MasterKeyStatus::Active {
            active_count += 1;
        }
        if metadata_by_version
            .insert(metadata.key_version, metadata)
            .is_some()
        {
            return Err(format!(
                "Duplicate manifest version {}",
                metadata.key_version
            ));
        }
    }
    match manifest.active_version {
        Some(version)
            if active_count == 1
                && metadata_by_version
                    .get(&version)
                    .is_some_and(|metadata| metadata.key_status == MasterKeyStatus::Active) => {}
        None if active_count == 0
            && metadata_by_version
                .values()
                .all(|metadata| metadata.key_status == MasterKeyStatus::Pending) => {}
        _ => return Err("Manifest active version and per-version status disagree".into()),
    }
    if manifest
        .versions
        .windows(2)
        .any(|pair| pair[0].key_version >= pair[1].key_version)
    {
        return Err("Manifest key versions must be strictly increasing".into());
    }

    let mut keys = BTreeMap::new();
    for entry in versions {
        let Some(metadata) = metadata_by_version.get(&entry.version) else {
            return Err(format!("Unexpected master key version {}", entry.version));
        };
        if entry.threshold != metadata.threshold
            || entry.total_shares != metadata.total_shares
            || entry.shares.len() < metadata.threshold as usize
            || entry.shares.len() > metadata.total_shares as usize
        {
            return Err(format!(
                "Share threshold/count mismatch for version {}",
                entry.version
            ));
        }
        let mut indices = HashSet::new();
        if entry.shares.iter().any(|(index, _)| {
            *index == 0 || *index > metadata.total_shares || !indices.insert(*index)
        }) {
            return Err(format!(
                "Invalid or duplicate share index for version {}",
                entry.version
            ));
        }
        let key = crypto::reconstruct_master_key(&entry.shares)?;
        if keys.insert(entry.version, key).is_some() {
            return Err(format!(
                "Duplicate supplied master key version {}",
                entry.version
            ));
        }
    }

    let integrity = manifest
        .integrity
        .as_ref()
        .ok_or_else(|| "Keyring manifest has no integrity proof".to_string())?;
    let signer = keys
        .get(&integrity.signer_key_version)
        .ok_or_else(|| "Manifest signer version is missing from the keyring".to_string())?;
    manifest.verify(signer.as_slice(), integrity.signer_key_version)?;

    let mut active = None;
    let mut retired = BTreeMap::new();
    let mut pending = BTreeMap::new();
    for (version, key) in keys {
        let metadata = metadata_by_version[&version];
        match metadata.key_status {
            MasterKeyStatus::Active => active = Some((version, key)),
            MasterKeyStatus::Retired => {
                retired.insert(version, key);
            }
            MasterKeyStatus::Pending => {
                pending.insert(
                    version,
                    PendingMasterKey {
                        key,
                        ceremony_id: metadata.ceremony_id,
                        threshold: metadata.threshold,
                        total_shares: metadata.total_shares,
                        verified: true,
                    },
                );
            }
        }
    }
    Ok((active, retired, pending))
}

#[cfg(any(unix, test))]
fn validate_manifest_transition(
    current: Option<&KeyringManifest>,
    next: &KeyringManifest,
    signer_version: u32,
    pending_keys: &std::collections::BTreeMap<u32, PendingMasterKey>,
) -> Result<(), String> {
    let Some(signer) = pending_keys.get(&signer_version) else {
        return Err("Only a pending key can authenticate a ceremony manifest".into());
    };
    if !signer.verified {
        return Err("Pending shares must be verified before manifest authentication".into());
    }
    let signed_entry = next
        .versions
        .iter()
        .find(|metadata| metadata.key_version == signer_version)
        .ok_or_else(|| "Manifest does not include the signing key version".to_string())?;
    if signed_entry.ceremony_id != signer.ceremony_id
        || signed_entry.threshold != signer.threshold
        || signed_entry.total_shares != signer.total_shares
    {
        return Err("Manifest pending-key metadata does not match the ceremony".into());
    }

    match current {
        None => {
            if next.generation != 1
                || next.active_version.is_some()
                || next.versions.len() != 1
                || signed_entry.key_status != MasterKeyStatus::Pending
            {
                return Err("Initial ceremony manifest must contain only one Pending key".into());
            }
        }
        Some(current) => {
            if next.keyring_id != current.keyring_id || next.generation != current.generation + 1 {
                return Err("Keyring identity or manifest generation is invalid".into());
            }
            let is_activation = signed_entry.key_status == MasterKeyStatus::Active;
            if is_activation && next.active_version != Some(signer_version) {
                return Err("Activation manifest does not select the pending key".into());
            }
            if !is_activation && next.active_version != current.active_version {
                return Err("Pending manifest cannot change the active key version".into());
            }
            if next.versions.len() != current.versions.len() + usize::from(!is_activation) {
                return Err(
                    "Manifest transition dropped or added an unexpected key version".into(),
                );
            }
            for old in &current.versions {
                let updated = next
                    .versions
                    .iter()
                    .find(|entry| entry.key_version == old.key_version)
                    .ok_or_else(|| {
                        format!("Manifest dropped required key version {}", old.key_version)
                    })?;
                let mut expected = old.clone();
                if is_activation && old.key_version == signer_version {
                    expected.key_status = MasterKeyStatus::Active;
                } else if is_activation && current.active_version == Some(old.key_version) {
                    expected.key_status = MasterKeyStatus::Retired;
                }
                if *updated != expected {
                    return Err(format!(
                        "Unexpected metadata change for key version {}",
                        old.key_version
                    ));
                }
            }
            if is_activation {
                if next
                    .versions
                    .iter()
                    .any(|entry| entry.key_status == MasterKeyStatus::Pending)
                {
                    return Err("Another pending ceremony prevents activation".into());
                }
            } else if signed_entry.key_status != MasterKeyStatus::Pending
                || !current
                    .versions
                    .iter()
                    .all(|old| next.versions.iter().any(|entry| entry == old))
            {
                return Err("Pending manifest must preserve the existing keyring".into());
            }
        }
    }
    Ok(())
}

#[cfg(any(unix, test))]
pub async fn handle_request(request: HsmRequest, state: Arc<RwLock<VhsmState>>) -> HsmResponse {
    let is_pre_authorization_request = matches!(
        &request,
        HsmRequest::Ping
            | HsmRequest::Status
            | HsmRequest::GenerateCeremony { .. }
            | HsmRequest::LoadMasterKeyring { .. }
            | HsmRequest::VerifyPendingMasterKeyShares { .. }
            | HsmRequest::AuthenticateKeyringManifest { .. }
            | HsmRequest::CommitPendingMasterKeyManifest { .. }
            | HsmRequest::CancelUncommittedPendingMasterKey { .. }
            | HsmRequest::ActivateMasterKeyVersion { .. }
            | HsmRequest::FinalizeMasterKeyActivation { .. }
            | HsmRequest::CancelPreparedMasterKeyActivation { .. }
            | HsmRequest::VerifyCurrentKeyringManifest { .. }
            | HsmRequest::AuthorizeKeyringOperations { .. }
            | HsmRequest::GenerateMasterKeyVersion { .. }
    );
    if !is_pre_authorization_request && !state.read().await.initialized {
        return HsmResponse::Error {
            code: 403,
            message: "vHSM keyring is not authorized for cryptographic operations".into(),
        };
    }

    match request {
        HsmRequest::Ping => HsmResponse::Pong,

        HsmRequest::Status => {
            let guard = state.read().await;

            HsmResponse::StatusInfo {
                initialized: guard.initialized,
                keyring_loaded: guard.master_key.is_some(),
                active_key_version: guard.active_key_version,
                pending_key_versions: guard.pending_master_keys.keys().copied().collect(),
            }
        }

        HsmRequest::GenerateCeremony {
            threshold,
            total_shares,
        } => {
            let guard = state.read().await;

            if guard.initialized || !guard.pending_master_keys.is_empty() {
                return HsmResponse::Error {
                    code: 400,
                    message: "A keyring or pending ceremony already exists.".to_string(),
                };
            }

            drop(guard);

            match crypto::generate_and_split_master_key(total_shares, threshold) {
                Ok((raw_master_key, shares)) => {
                    let mut guard = state.write().await;

                    if guard.initialized || !guard.pending_master_keys.is_empty() {
                        return HsmResponse::Error {
                            code: 409,
                            message: "A keyring or pending ceremony already exists".to_string(),
                        };
                    }
                    let ceremony_id = uuid::Uuid::now_v7();
                    guard.pending_master_keys.insert(
                        1,
                        PendingMasterKey {
                            key: raw_master_key,
                            ceremony_id,
                            threshold,
                            total_shares,
                            verified: false,
                        },
                    );
                    HsmResponse::PendingMasterKeyGenerated {
                        ceremony_id,
                        shares: MasterKeyShares {
                            version: 1,
                            threshold,
                            total_shares,
                            shares,
                        },
                    }
                }

                Err(msg) => HsmResponse::Error {
                    code: 500,
                    message: msg,
                },
            }
        }

        HsmRequest::LoadMasterKeyring { manifest, versions } => {
            let (active, retired, pending) =
                match reconstruct_manifest_keyring(&manifest, &versions) {
                    Ok(recovered) => recovered,
                    Err(message) => return HsmResponse::Error { code: 422, message },
                };
            let mut guard = state.write().await;
            if guard.initialized {
                return HsmResponse::Error {
                    code: 409,
                    message: "vHSM keyring is already initialized".to_string(),
                };
            }
            guard.master_key = active.map(|(_, key)| key);
            guard.retired_master_keys = retired;
            guard.pending_master_keys = pending;
            guard.active_key_version = manifest.active_version.unwrap_or(0);
            guard.initialized = false;
            guard.keyring_manifest = Some(manifest);
            guard.cancel_unseal_timer();
            HsmResponse::MasterKeyInitialized
        }

        HsmRequest::VerifyPendingMasterKeyShares {
            ceremony_id,
            shares,
        } => {
            let version = shares.version;
            let threshold = shares.threshold;
            let total_shares = shares.total_shares;
            let guard = state.read().await;
            let Some(pending) = guard.pending_master_keys.get(&version) else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Pending master key version {version} was not found"),
                };
            };
            if pending.ceremony_id != ceremony_id
                || pending.threshold != threshold
                || pending.total_shares != total_shares
                || shares.shares.len() < threshold as usize
                || shares.shares.len() > total_shares as usize
            {
                return HsmResponse::Error {
                    code: 409,
                    message: "Pending ceremony metadata or share count does not match".into(),
                };
            }
            let expected = pending.key.clone();
            drop(guard);
            let reconstructed = match crypto::reconstruct_master_key(&shares.shares) {
                Ok(key) => key,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if expected
                .as_slice()
                .ct_eq(reconstructed.as_slice())
                .unwrap_u8()
                != 1
            {
                return HsmResponse::Error {
                    code: 422,
                    message: "Persisted shares do not reconstruct the pending master key".into(),
                };
            }
            let mut guard = state.write().await;
            let Some(pending) = guard.pending_master_keys.get_mut(&version) else {
                return HsmResponse::Error {
                    code: 409,
                    message: "Pending ceremony changed during share verification".into(),
                };
            };
            if pending.ceremony_id != ceremony_id {
                return HsmResponse::Error {
                    code: 409,
                    message: "Pending ceremony changed during share verification".into(),
                };
            }
            pending.verified = true;
            HsmResponse::PendingMasterKeyVerified
        }

        HsmRequest::AuthenticateKeyringManifest {
            mut manifest,
            signer_key_version,
        } => {
            let guard = state.read().await;
            let Some(signer) = guard.pending_master_keys.get(&signer_key_version) else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!(
                        "Manifest signing key version {signer_key_version} is unavailable"
                    ),
                };
            };
            if manifest.format_version != 1 || manifest.versions.is_empty() {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported or empty keyring manifest".into(),
                };
            }
            if let Err(message) = validate_manifest_transition(
                guard.keyring_manifest.as_ref(),
                &manifest,
                signer_key_version,
                &guard.pending_master_keys,
            ) {
                return HsmResponse::Error { code: 409, message };
            }
            if let Err(message) = manifest.sign(signer.key.as_slice(), signer_key_version) {
                return HsmResponse::Error { code: 422, message };
            }
            HsmResponse::KeyringManifestAuthenticated { manifest }
        }

        HsmRequest::CommitPendingMasterKeyManifest { manifest } => {
            let Some(integrity) = manifest.integrity.as_ref() else {
                return HsmResponse::Error {
                    code: 422,
                    message: "Pending manifest has no integrity proof".into(),
                };
            };
            let signer_version = integrity.signer_key_version;
            let mut guard = state.write().await;
            let Some(signer) = guard.pending_master_keys.get(&signer_version) else {
                return HsmResponse::Error {
                    code: 404,
                    message: "Manifest signer is not a pending master key".into(),
                };
            };
            if !signer.verified
                || manifest
                    .versions
                    .iter()
                    .find(|entry| entry.key_version == signer_version)
                    .is_none_or(|entry| entry.key_status != MasterKeyStatus::Pending)
            {
                return HsmResponse::Error {
                    code: 409,
                    message: "Only a verified Pending ceremony manifest can be committed".into(),
                };
            }
            if let Err(message) = manifest.verify(signer.key.as_slice(), signer_version) {
                return HsmResponse::Error { code: 422, message };
            }
            if guard.keyring_manifest.as_ref() != Some(&manifest)
                && let Err(message) = validate_manifest_transition(
                    guard.keyring_manifest.as_ref(),
                    &manifest,
                    signer_version,
                    &guard.pending_master_keys,
                )
            {
                return HsmResponse::Error { code: 409, message };
            }
            guard.keyring_manifest = Some(manifest);
            HsmResponse::PendingMasterKeyManifestCommitted
        }

        HsmRequest::CancelUncommittedPendingMasterKey {
            version,
            ceremony_id,
        } => {
            let mut guard = state.write().await;
            if guard.keyring_manifest.as_ref().is_some_and(|manifest| {
                manifest
                    .versions
                    .iter()
                    .any(|entry| entry.key_version == version)
            }) {
                return HsmResponse::Error {
                    code: 409,
                    message: "A key version in the durable keyring manifest cannot be cancelled"
                        .into(),
                };
            }
            match guard.pending_master_keys.get(&version) {
                Some(pending) if pending.ceremony_id == ceremony_id => {
                    guard.pending_master_keys.remove(&version);
                    HsmResponse::PendingMasterKeyCeremonyCancelled
                }
                None => HsmResponse::PendingMasterKeyCeremonyCancelled,
                Some(_) => HsmResponse::Error {
                    code: 409,
                    message: "Cancellation ceremony ID does not match pending key".into(),
                },
            }
        }

        HsmRequest::GenerateMasterKeyVersion {
            threshold,
            total_shares,
        } => {
            if threshold == 0 || total_shares == 0 || threshold > total_shares {
                return HsmResponse::Error {
                    code: 400,
                    message: "Invalid share threshold or total share count".to_string(),
                };
            }
            let (new_key, shares) =
                match crypto::generate_and_split_master_key(total_shares, threshold) {
                    Ok(result) => result,
                    Err(message) => return HsmResponse::Error { code: 500, message },
                };
            let mut guard = state.write().await;
            if !guard.initialized {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM must be unsealed before master key rotation".to_string(),
                };
            }
            let Some(version) = guard
                .active_key_version
                .checked_add(1)
                .filter(|version| *version <= i32::MAX as u32)
            else {
                return HsmResponse::Error {
                    code: 500,
                    message: "Master key version counter exhausted".to_string(),
                };
            };
            if !guard.pending_master_keys.is_empty() {
                return HsmResponse::Error {
                    code: 409,
                    message: "A pending master-key ceremony must be resolved first".into(),
                };
            }
            if guard.master_key.is_none() {
                return HsmResponse::Error {
                    code: 500,
                    message: "Initialized vHSM has no active master key".to_string(),
                };
            }
            let ceremony_id = uuid::Uuid::now_v7();
            guard.pending_master_keys.insert(
                version,
                PendingMasterKey {
                    key: new_key,
                    ceremony_id,
                    threshold,
                    total_shares,
                    verified: false,
                },
            );
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id,
                shares: MasterKeyShares {
                    version,
                    threshold,
                    total_shares,
                    shares,
                },
            }
        }

        HsmRequest::ActivateMasterKeyVersion { manifest, versions } => {
            let (active, retired, pending) =
                match reconstruct_manifest_keyring(&manifest, &versions) {
                    Ok(recovered) => recovered,
                    Err(message) => return HsmResponse::Error { code: 422, message },
                };
            let Some(active_version) = manifest.active_version else {
                return HsmResponse::Error {
                    code: 409,
                    message: "Activation manifest must identify an active version".into(),
                };
            };
            let mut guard = state.write().await;
            if let Some(prepared) = guard.prepared_keyring.as_ref() {
                return if prepared.manifest == manifest {
                    HsmResponse::MasterKeyActivationPrepared
                } else {
                    HsmResponse::Error {
                        code: 409,
                        message: "Another keyring activation is already prepared".into(),
                    }
                };
            }
            if let Err(message) = validate_manifest_transition(
                guard.keyring_manifest.as_ref(),
                &manifest,
                active_version,
                &guard.pending_master_keys,
            ) {
                return HsmResponse::Error { code: 409, message };
            }
            if guard
                .pending_master_keys
                .get(&active_version)
                .is_none_or(|pending| !pending.verified)
            {
                return HsmResponse::Error {
                    code: 409,
                    message: "The target key must be generated and verified before activation"
                        .into(),
                };
            }
            let Some(pending_key) = guard.pending_master_keys.get(&active_version) else {
                return HsmResponse::Error {
                    code: 409,
                    message: "The target version is not pending in vHSM state".into(),
                };
            };
            let active_metadata = manifest
                .versions
                .iter()
                .find(|metadata| metadata.key_version == active_version);
            if active_metadata.is_none_or(|metadata| {
                metadata.ceremony_id != pending_key.ceremony_id
                    || metadata.threshold != pending_key.threshold
                    || metadata.total_shares != pending_key.total_shares
            }) {
                return HsmResponse::Error {
                    code: 409,
                    message: "Activation manifest does not match the verified pending ceremony"
                        .into(),
                };
            }
            let Some((recovered_version, active_key)) = active else {
                return HsmResponse::Error {
                    code: 422,
                    message: "Activation manifest has no active master key".into(),
                };
            };
            if recovered_version != active_version {
                return HsmResponse::Error {
                    code: 409,
                    message: "Recovered active version does not match the manifest".into(),
                };
            }
            if pending_key
                .key
                .as_slice()
                .ct_eq(active_key.as_slice())
                .unwrap_u8()
                != 1
            {
                return HsmResponse::Error {
                    code: 422,
                    message: "Saved shares reconstruct a different key than the pending key".into(),
                };
            }
            guard.prepared_keyring = Some(PreparedMasterKeyring {
                active_key_version: active_version,
                active_key,
                retired_keys: retired,
                pending_keys: pending,
                manifest,
            });
            HsmResponse::MasterKeyActivationPrepared
        }

        HsmRequest::FinalizeMasterKeyActivation { manifest } => {
            let mut guard = state.write().await;
            let Some(prepared) = guard.prepared_keyring.as_ref() else {
                return HsmResponse::Error {
                    code: 409,
                    message: "No verified master-key activation is prepared".into(),
                };
            };
            if prepared.manifest != manifest {
                return HsmResponse::Error {
                    code: 409,
                    message: "Finalized manifest differs from the prepared activation".into(),
                };
            }
            let prepared = guard.prepared_keyring.take().expect("prepared checked");
            guard.master_key = Some(prepared.active_key);
            guard.retired_master_keys = prepared.retired_keys;
            guard.pending_master_keys = prepared.pending_keys;
            guard
                .pending_master_keys
                .remove(&prepared.active_key_version);
            guard.active_key_version = prepared.active_key_version;
            guard.initialized = false;
            guard.keyring_manifest = Some(prepared.manifest);
            guard.cancel_unseal_timer();
            HsmResponse::MasterKeyInitialized
        }

        HsmRequest::CancelPreparedMasterKeyActivation { ceremony_id } => {
            let mut guard = state.write().await;
            let Some(prepared) = guard.prepared_keyring.as_ref() else {
                return HsmResponse::MasterKeyActivationCancelled;
            };
            let target_matches = prepared.manifest.versions.iter().any(|entry| {
                entry.key_status == MasterKeyStatus::Active && entry.ceremony_id == ceremony_id
            });
            if !target_matches {
                return HsmResponse::Error {
                    code: 409,
                    message: "Cancellation ceremony ID does not match prepared activation".into(),
                };
            }
            guard.prepared_keyring = None;
            HsmResponse::MasterKeyActivationCancelled
        }

        HsmRequest::VerifyCurrentKeyringManifest { manifest } => {
            let guard = state.read().await;
            if guard.master_key.is_some()
                && guard.keyring_manifest.as_ref() == Some(&manifest)
                && manifest.active_version == Some(guard.active_key_version)
            {
                HsmResponse::KeyringManifestVerified
            } else {
                HsmResponse::Error {
                    code: 409,
                    message: "Supplied manifest is not the active vHSM keyring manifest".into(),
                }
            }
        }

        HsmRequest::AuthorizeKeyringOperations { manifest } => {
            let mut guard = state.write().await;
            if guard.keyring_manifest.as_ref() != Some(&manifest)
                || guard.master_key.is_none()
                || manifest.active_version != Some(guard.active_key_version)
            {
                return HsmResponse::Error {
                    code: 409,
                    message: "Audit authorization does not match the fully restored active keyring"
                        .into(),
                };
            }
            guard.initialized = true;
            HsmResponse::KeyringOperationsAuthorized
        }

        HsmRequest::GenerateKek { algorithm } => {
            let guard = state.read().await;
            let root_key = match guard.master_key.as_ref() {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            let root_key_version = guard.active_key_version;
            let algorithm_name = algorithm.trim();
            if !matches!(algorithm_name, "AES256GCM") {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported KEK algorithm. Only AES256GCM is supported.".to_string(),
                };
            }

            let mut kek = Zeroizing::new([0u8; 32]);
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(kek.as_mut());

            let wrapped_kek = match crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                root_key_version,
                "wrapped-kek",
                kek.as_ref(),
            ) {
                Ok(value) => value,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            let kek_version = 1u32;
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
            let wrapped_kek_version = match crypto::version_from_envelope(&wrapped_kek) {
                Ok(version) => version,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            let root_key = match guard.master_key_for_version(wrapped_kek_version) {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            let root_key_version = guard.active_key_version;
            let expected_kek_version = 1u32;
            if let Some(requested_version) = kek_version {
                if requested_version != expected_kek_version {
                    return HsmResponse::Error {
                        code: 409,
                        message: format!(
                            "Requested KEK version {requested_version} does not match active KEK version {expected_kek_version}"
                        ),
                    };
                }
            }

            if !matches!(algorithm.trim(), "AES256GCM") {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported DEK algorithm. Only AES256GCM is supported.".to_string(),
                };
            }

            let kek = match crypto::decrypt_versioned_bytes(
                root_key.as_ref(),
                Some(wrapped_kek_version),
                "wrapped-kek",
                &wrapped_kek,
            ) {
                Ok((value, _)) => value,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: format!("Failed to unwrap KEK: {msg}"),
                    };
                }
            };

            let mut dek = Zeroizing::new([0u8; 32]);
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(dek.as_mut());

            let wrapped_dek = match crypto::encrypt_bytes(kek.as_ref(), dek.as_ref()) {
                Ok(value) => value,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            // Boundary conversion: the serialized HSM protocol returns Vec<u8> for response payloads;
            // the secret material itself remains protected by Zeroizing until this point.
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
                    message: "Invalid random bytes length".to_string(),
                };
            }

            let mut random_bytes = vec![0u8; length];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut random_bytes);

            HsmResponse::RandomBytesGenerated { random_bytes }
        }

        HsmRequest::InitRootCa {
            ca_tag,
            common_name,
            validity_days,
            algorithm,
        } => {
            if algorithm.trim() != "ECDSA_P256" {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported algorithm for InitRootCa".to_string(),
                };
            }

            use p256::ecdsa::SigningKey;
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            use rand::rngs::OsRng;

            let signing_key = SigningKey::random(&mut OsRng);
            let private_bytes = signing_key.to_bytes();
            let private_vec = Zeroizing::new(private_bytes.to_vec());
            let verifying_key = signing_key.verifying_key();
            let public_key_sec1 = verifying_key.to_encoded_point(false).as_bytes().to_vec();

            let cert_material =
                match build_root_ca_certificate_pem(&ca_tag, &common_name, validity_days) {
                    Ok(material) => material,
                    Err(msg) => {
                        return HsmResponse::Error {
                            code: 500,
                            message: msg,
                        };
                    }
                };
            let (cert_private_bytes, cert_public_key, cert_pem) = cert_material;
            let cert_private_vec = Zeroizing::new(cert_private_bytes);
            let cert_public_key = cert_public_key;
            let cert_pem = cert_pem;

            let guard2 = state.read().await;
            let Some(root_key) = guard2.master_key.as_ref() else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".to_string(),
                };
            };
            let version = guard2.active_key_version;
            let wrapped = match crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                version,
                &format!("root-ca:{ca_tag}"),
                private_vec.as_ref(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            let encrypted_private_key = match crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                version,
                &format!("root-ca:{ca_tag}"),
                cert_private_vec.as_ref(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key,
                public_key: cert_public_key,
                master_key_version: version,
                algorithm: algorithm.clone(),
                certificate_pem: Some(cert_pem),
            }
        }

        HsmRequest::LoadRootCa {
            ca_tag,
            encrypted_private_key,
        } => {
            // Ensure unsealed
            let blob_version = match crypto::version_from_envelope(&encrypted_private_key) {
                Ok(version) => version,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            let guard = state.read().await;
            let root_key = match guard.master_key_for_version(blob_version) {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            // Decrypt the encrypted_private_key into RAM (Zeroizing)
            let decrypted = match crypto::decrypt_versioned_bytes(
                root_key.as_ref(),
                Some(blob_version),
                &format!("root-ca:{ca_tag}"),
                &encrypted_private_key,
            ) {
                Ok((z, _)) => z,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 422,
                        message: format!("Failed to decrypt provided CA blob: {}", msg),
                    };
                }
            };

            // Store loaded key in state.active_ca_keys
            drop(guard);
            let mut guard_w = state.write().await;
            guard_w
                .active_ca_keys
                .insert(ca_tag.clone(), Zeroizing::new(decrypted.to_vec()));

            HsmResponse::MasterKeyInitialized
        }

        HsmRequest::SignIntermediateCa {
            ca_tag,
            csr_pem,
            validity_days,
        } => {
            // Ensure CA is loaded
            let guard = state.read().await;
            let key_opt = guard.active_ca_keys.get(&ca_tag).cloned();
            drop(guard);

            let sk_bytes = match key_opt {
                Some(z) => z,
                None => {
                    return HsmResponse::Error {
                        code: 404,
                        message: format!("CA with tag '{}' not loaded", ca_tag),
                    };
                }
            };

            // Parse CSR PEM/DER using x509-parser and verify signature
            let csr_der = match parse_pem_to_der(&csr_pem) {
                Ok(d) => d,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 400,
                        message: msg,
                    };
                }
            };

            // Use x509-parser to parse CSR and verify signature, then build & sign intermediate
            match x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der) {
                Ok((_, csr)) => {
                    // Verify CSR signature (requires x509-parser 'verify' feature)
                    if let Err(_e) = csr.verify_signature() {
                        return HsmResponse::Error {
                            code: 422,
                            message: "CSR signature verification failed".to_string(),
                        };
                    }

                    // Pass full CSR DER to builder which will extract subject and SPKI
                    let cert_pem = match build_and_sign_certificate(
                        &sk_bytes,
                        &csr_der,
                        validity_days,
                        true,
                    ) {
                        Ok(pem) => pem,
                        Err(msg) => {
                            return HsmResponse::Error {
                                code: 500,
                                message: msg,
                            };
                        }
                    };

                    HsmResponse::SignedIntermediate {
                        certificate_pem: cert_pem,
                    }
                }
                Err(_e) => {
                    return HsmResponse::Error {
                        code: 400,
                        message: "Failed to parse CSR as PKCS#10".to_string(),
                    };
                }
            }
        }

        HsmRequest::GenerateCredential { password_length } => {
            let (root_key, key_version) = {
                let guard = state.read().await;
                let key = match guard.master_key.as_ref() {
                    Some(k) => k.clone(), // Klonujemy referencję/zawartość Zeroizing (lub trzymamy klucz)
                    None => {
                        return HsmResponse::Error {
                            code: 403,
                            message: "vHSM is locked. Master key must be initialized first."
                                .to_string(),
                        };
                    }
                };
                (key, guard.active_key_version)
            };

            if password_length == 0 || password_length > 1024 {
                return HsmResponse::Error {
                    code: 400,
                    message: "Invalid password length".to_string(),
                };
            }

            // Generate credential_id (non-secret, unpredictable)
            let mut id_bytes = [0u8; 16];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut id_bytes);
            let credential_id = hex::encode(id_bytes);

            // Generate password bytes securely and keep in Zeroizing
            let mut password_bytes = Zeroizing::new(vec![0u8; password_length]);
            rand::rngs::OsRng.fill_bytes(password_bytes.as_mut());

            // Encrypt (wrap) the raw password bytes with the root key
            let wrapped = match crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                key_version,
                &format!("credential:{credential_id}"),
                password_bytes.as_ref(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    // ensure zeroize of password happens automatically
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            // Convert password to a safe string representation (base64) for transport
            let password_b64 = BASE64_STANDARD.encode(&password_bytes[..]);

            HsmResponse::CredentialGenerated {
                credential_id,
                password: password_b64,
                wrapped_password: wrapped,
                key_version,
            }
        }

        HsmRequest::Encrypt {
            key_id,
            key_version,
            plaintext,
        } => {
            if key_id != "master_key" {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Unknown key id: {key_id}"),
                };
            }

            let guard = state.read().await;
            let root_key = match guard.master_key.as_ref() {
                Some(k) => k,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            if let Some(req_ver) = key_version {
                if req_ver != guard.active_key_version {
                    return HsmResponse::Error {
                        code: 409,
                        message: format!(
                            "Requested key version {req_ver} does not match active key version {}",
                            guard.active_key_version
                        ),
                    };
                }
            }

            let version = guard.active_key_version;
            let res = crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                guard.active_key_version,
                &key_id,
                plaintext.as_ref(),
            );

            match res {
                Ok(ciphertext) => HsmResponse::Encrypted {
                    ciphertext,
                    key_version: version,
                },
                Err(msg) => HsmResponse::Error {
                    code: 500,
                    message: msg,
                },
            }
        }

        HsmRequest::GenerateRootCaKey { algorithm } => {
            let guard = state.read().await;
            let root_key = match guard.master_key.as_ref() {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            let alg = algorithm.trim().to_string();

            if alg != "ECDSA_P256" {
                return HsmResponse::Error {
                    code: 400,
                    message: format!("Unsupported algorithm: {}", alg),
                };
            }

            use p256::ecdsa::SigningKey;
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            use rand::rngs::OsRng;

            let signing_key = SigningKey::random(&mut OsRng);
            let private_bytes = signing_key.to_bytes();
            let private_vec = Zeroizing::new(private_bytes.to_vec());
            let verifying_key = signing_key.verifying_key();
            let public_key_sec1 = verifying_key.to_encoded_point(false).as_bytes().to_vec();
            let cert_material = match build_root_ca_certificate_pem("root", "kms-root-ca", 365 * 20)
            {
                Ok(material) => material,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };
            let (cert_private_bytes, cert_public_key, cert_pem) = cert_material;
            let cert_private_vec = Zeroizing::new(cert_private_bytes);

            let wrapped = match crypto::encrypt_versioned_bytes(
                root_key.as_ref(),
                guard.active_key_version,
                "root-ca:root",
                cert_private_vec.as_ref(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
            };

            let version = guard.active_key_version;

            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key: wrapped,
                public_key: cert_public_key,
                master_key_version: version,
                algorithm: alg,
                certificate_pem: Some(cert_pem),
            }
        }

        HsmRequest::Decrypt {
            key_id,
            key_version,
            ciphertext,
        } => {
            if key_id != "master_key" {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Unknown key id: {key_id}"),
                };
            }

            let version = match crypto::version_from_envelope(&ciphertext) {
                Ok(version) => version,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if key_version.is_some_and(|requested| requested != version) {
                return HsmResponse::Error {
                    code: 409,
                    message: "Requested master key version does not match ciphertext envelope"
                        .to_string(),
                };
            }

            let guard = state.read().await;
            let Some(root_key) = guard.master_key_for_version(version) else {
                return HsmResponse::Error {
                    code: 404,
                    message: format!("Master key version {version} is not loaded"),
                };
            };
            let res = crypto::decrypt_versioned_bytes(
                root_key.as_ref(),
                Some(version),
                &key_id,
                &ciphertext,
            );

            match res {
                Ok((plaintext, _)) => {
                    // Boundary conversion: protocol response needs Vec<u8> for JSON serialization,
                    // while secret material remains protected by Zeroizing inside vHSM until here.
                    HsmResponse::Decrypted {
                        plaintext: plaintext.to_vec(),
                        key_version: version,
                    }
                }
                Err(msg) => HsmResponse::Error {
                    code: 500,
                    message: msg,
                },
            }
        }

        HsmRequest::SignWithCaKey {
            ca_tag,
            algorithm,
            tbs,
        } => {
            // Ensure CA is loaded in RAM
            let guard = state.read().await;
            let key_opt = guard.active_ca_keys.get(&ca_tag).cloned();
            drop(guard);

            let sk_bytes = match key_opt {
                Some(z) => z,
                None => {
                    return HsmResponse::Error {
                        code: 404,
                        message: format!("CA with tag '{}' not loaded", ca_tag),
                    };
                }
            };

            // Only support ECDSA P-256 + SHA-256 for now
            if !matches!(
                algorithm.as_str(),
                "ECDSA_P256" | "ECDSA_P256_SHA256" | "ECDSA_P256-SHA256"
            ) {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported signing algorithm".to_string(),
                };
            }

            // Construct SigningKey from raw scalar bytes kept in memory (Zeroizing)
            use p256::ecdsa::SigningKey;
            use sha2::Sha256;

            let sk_vec: &Vec<u8> = sk_bytes.as_ref();
            let sk_arr: [u8; 32] = match sk_vec.as_slice().try_into() {
                Ok(a) => a,
                Err(_) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: "Invalid CA private key length".to_string(),
                    };
                }
            };

            let signing_key = match SigningKey::from_bytes(&sk_arr) {
                Ok(k) => k,
                Err(_) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: "Failed to construct signing key".to_string(),
                    };
                }
            };

            // Sign the TBS using SHA-256 digest (sign_digest performs the correct pre-hash signing)
            let mut hasher = Sha256::new();
            hasher.update(&tbs);
            let signature = signing_key.sign_digest(hasher);

            // Convert signature to ASN.1 DER (r,s) sequence bytes
            let der_sig = signature.to_der().as_bytes().to_vec();

            // Clear any temporary sensitive material by dropping Zeroizing guard when out of scope
            HsmResponse::Signature { signature: der_sig }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::handle_request;
    use crate::handler::BASE64_STANDARD;
    use crate::handler::crypto;
    use crate::state::VhsmState;
    use base64::Engine;
    use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};
    use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus, MasterKeyVersionMetadata};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use zeroize::Zeroizing;

    async fn run_ceremony(
        state: Arc<RwLock<VhsmState>>,
        prior: Option<KeyringManifest>,
        mut versions: Vec<MasterKeyShares>,
        activate: bool,
    ) -> (KeyringManifest, MasterKeyShares, Vec<MasterKeyShares>) {
        let generated = handle_request(
            if prior.is_some() {
                HsmRequest::GenerateMasterKeyVersion {
                    threshold: 2,
                    total_shares: 3,
                }
            } else {
                HsmRequest::GenerateCeremony {
                    threshold: 2,
                    total_shares: 3,
                }
            },
            state.clone(),
        )
        .await;
        let (version, ceremony_id, shares) = match generated {
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id,
                shares,
            } => (shares.version, ceremony_id, shares.shares.clone()),
            other => panic!("unexpected generated-key response: {other:?}"),
        };
        assert!(matches!(
            handle_request(
                HsmRequest::VerifyPendingMasterKeyShares {
                    ceremony_id,
                    shares: MasterKeyShares {
                        version,
                        threshold: 2,
                        total_shares: 3,
                        shares: shares.clone(),
                    },
                },
                state.clone(),
            )
            .await,
            HsmResponse::PendingMasterKeyVerified
        ));

        let metadata = MasterKeyVersionMetadata {
            key_version: version,
            algorithm_id: "AES-256-GCM".into(),
            key_purpose: "master_key".into(),
            key_status: MasterKeyStatus::Pending,
            parameters: BTreeMap::from([
                ("key_bits".into(), "256".into()),
                ("nonce_bits".into(), "96".into()),
                ("tag_bits".into(), "128".into()),
            ]),
            ceremony_id,
            threshold: 2,
            total_shares: 3,
            wrapped_key_format: "VKMS-v2".into(),
        };
        let mut pending_manifest = prior.unwrap_or_else(|| KeyringManifest {
            format_version: 1,
            keyring_id: uuid::Uuid::now_v7(),
            generation: 0,
            active_version: None,
            versions: Vec::new(),
            integrity: None,
        });
        pending_manifest.generation += 1;
        pending_manifest.versions.push(metadata);
        let pending_manifest = match handle_request(
            HsmRequest::AuthenticateKeyringManifest {
                manifest: pending_manifest,
                signer_key_version: version,
            },
            state.clone(),
        )
        .await
        {
            HsmResponse::KeyringManifestAuthenticated { manifest } => manifest,
            other => panic!("unexpected pending manifest response: {other:?}"),
        };
        let committed = handle_request(
            HsmRequest::CommitPendingMasterKeyManifest {
                manifest: pending_manifest.clone(),
            },
            state.clone(),
        )
        .await;
        assert!(matches!(
            committed,
            HsmResponse::PendingMasterKeyManifestCommitted
        ));

        let mut active_manifest = pending_manifest;
        active_manifest.generation += 1;
        for item in &mut active_manifest.versions {
            if item.key_version == active_manifest.active_version.unwrap_or(0) {
                item.key_status = MasterKeyStatus::Retired;
            }
            if item.key_version == version {
                item.key_status = MasterKeyStatus::Active;
            }
        }
        active_manifest.active_version = Some(version);
        active_manifest.integrity = None;
        let active_manifest = match handle_request(
            HsmRequest::AuthenticateKeyringManifest {
                manifest: active_manifest,
                signer_key_version: version,
            },
            state.clone(),
        )
        .await
        {
            HsmResponse::KeyringManifestAuthenticated { manifest } => manifest,
            other => panic!("unexpected active manifest response: {other:?}"),
        };
        let new_version = MasterKeyShares {
            version,
            threshold: 2,
            total_shares: 3,
            shares,
        };
        versions.push(new_version.clone());
        if activate {
            let activated = handle_request(
                HsmRequest::ActivateMasterKeyVersion {
                    manifest: active_manifest.clone(),
                    versions: versions.clone(),
                },
                state.clone(),
            )
            .await;
            assert!(
                matches!(activated, HsmResponse::MasterKeyActivationPrepared),
                "{activated:?}"
            );
            let finalized = handle_request(
                HsmRequest::FinalizeMasterKeyActivation {
                    manifest: active_manifest.clone(),
                },
                state.clone(),
            )
            .await;
            assert!(
                matches!(finalized, HsmResponse::MasterKeyInitialized),
                "{finalized:?}"
            );
            let authorized = handle_request(
                HsmRequest::AuthorizeKeyringOperations {
                    manifest: active_manifest.clone(),
                },
                state.clone(),
            )
            .await;
            assert!(
                matches!(authorized, HsmResponse::KeyringOperationsAuthorized),
                "{authorized:?}"
            );
        }
        (active_manifest, new_version, versions)
    }

    #[tokio::test]
    async fn rotation_retains_old_key_and_decrypts_by_envelope_version() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (manifest_one, version_one_shares, _) =
            run_ceremony(state.clone(), None, Vec::new(), true).await;
        let version_one = version_one_shares.version;

        let old_ciphertext = match handle_request(
            HsmRequest::Encrypt {
                key_id: "master_key".into(),
                key_version: None,
                plaintext: b"wrapped by v1".to_vec(),
            },
            state.clone(),
        )
        .await
        {
            HsmResponse::Encrypted {
                ciphertext,
                key_version,
            } => {
                assert_eq!(key_version, version_one);
                ciphertext
            }
            other => panic!("unexpected encrypt response: {other:?}"),
        };

        let (manifest_two, version_two_shares, _) = run_ceremony(
            state.clone(),
            Some(manifest_one),
            vec![version_one_shares.clone()],
            true,
        )
        .await;

        let new_ciphertext = match handle_request(
            HsmRequest::Encrypt {
                key_id: "master_key".into(),
                key_version: None,
                plaintext: b"wrapped by v2".to_vec(),
            },
            state.clone(),
        )
        .await
        {
            HsmResponse::Encrypted {
                ciphertext,
                key_version,
            } => {
                assert_eq!(key_version, 2);
                ciphertext
            }
            other => panic!("unexpected encrypt response: {other:?}"),
        };

        for (ciphertext, expected_version, expected_plaintext) in [
            (&old_ciphertext, 1, b"wrapped by v1".as_slice()),
            (&new_ciphertext, 2, b"wrapped by v2".as_slice()),
        ] {
            match handle_request(
                HsmRequest::Decrypt {
                    key_id: "master_key".into(),
                    key_version: Some(expected_version),
                    ciphertext: ciphertext.clone(),
                },
                state.clone(),
            )
            .await
            {
                HsmResponse::Decrypted {
                    plaintext,
                    key_version,
                } => {
                    assert_eq!(key_version, expected_version);
                    assert_eq!(plaintext, expected_plaintext);
                }
                other => panic!("unexpected decrypt response: {other:?}"),
            }
        }

        let guard = state.read().await;
        assert!(guard.retired_master_keys.contains_key(&1));
        assert_eq!(guard.active_key_version, 2);
        drop(guard);

        let restore_state = Arc::new(RwLock::new(VhsmState::new()));
        let load = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest: manifest_two.clone(),
                versions: vec![version_one_shares, version_two_shares],
            },
            restore_state.clone(),
        )
        .await;
        assert!(matches!(load, HsmResponse::MasterKeyInitialized));
        let authorized = handle_request(
            HsmRequest::AuthorizeKeyringOperations {
                manifest: manifest_two,
            },
            restore_state.clone(),
        )
        .await;
        assert!(matches!(
            authorized,
            HsmResponse::KeyringOperationsAuthorized
        ));

        match handle_request(
            HsmRequest::Decrypt {
                key_id: "master_key".into(),
                key_version: Some(1),
                ciphertext: old_ciphertext,
            },
            restore_state,
        )
        .await
        {
            HsmResponse::Decrypted {
                plaintext,
                key_version,
            } => {
                assert_eq!(key_version, 1);
                assert_eq!(plaintext, b"wrapped by v1");
            }
            other => panic!("unexpected restored decrypt response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generated_key_remains_pending_until_shares_are_verified_and_activation_is_committed() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let generated = handle_request(
            HsmRequest::GenerateCeremony {
                threshold: 2,
                total_shares: 3,
            },
            state.clone(),
        )
        .await;
        assert!(matches!(
            generated,
            HsmResponse::PendingMasterKeyGenerated { shares, .. } if shares.version == 1
        ));
        {
            let guard = state.read().await;
            assert!(!guard.initialized);
            assert!(guard.master_key.is_none());
            assert!(guard.pending_master_keys.contains_key(&1));
        }
        let encrypt = handle_request(
            HsmRequest::Encrypt {
                key_id: "master_key".into(),
                key_version: None,
                plaintext: b"no active key".to_vec(),
            },
            state.clone(),
        )
        .await;
        assert!(matches!(encrypt, HsmResponse::Error { code: 403, .. }));

        let premature = handle_request(
            HsmRequest::AuthenticateKeyringManifest {
                manifest: KeyringManifest {
                    format_version: 1,
                    keyring_id: uuid::Uuid::now_v7(),
                    generation: 1,
                    active_version: None,
                    versions: Vec::new(),
                    integrity: None,
                },
                signer_key_version: 1,
            },
            state.clone(),
        )
        .await;
        assert!(matches!(premature, HsmResponse::Error { .. }));
        assert!(!state.read().await.initialized);
    }

    #[tokio::test]
    async fn restart_restores_pending_version_without_activating_it_and_allows_explicit_resume() {
        let generated_state = Arc::new(RwLock::new(VhsmState::new()));
        let generated = handle_request(
            HsmRequest::GenerateCeremony {
                threshold: 2,
                total_shares: 3,
            },
            generated_state.clone(),
        )
        .await;
        let (version, ceremony_id, shares) = match generated {
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id,
                shares,
            } => (shares.version, ceremony_id, shares.shares.clone()),
            other => panic!("unexpected generation response: {other:?}"),
        };
        assert!(matches!(
            handle_request(
                HsmRequest::VerifyPendingMasterKeyShares {
                    ceremony_id,
                    shares: MasterKeyShares {
                        version,
                        threshold: 2,
                        total_shares: 3,
                        shares: shares.clone(),
                    },
                },
                generated_state.clone(),
            )
            .await,
            HsmResponse::PendingMasterKeyVerified
        ));
        let pending_manifest = KeyringManifest {
            format_version: 1,
            keyring_id: uuid::Uuid::now_v7(),
            generation: 1,
            active_version: None,
            versions: vec![MasterKeyVersionMetadata {
                key_version: version,
                algorithm_id: "AES-256-GCM".into(),
                key_purpose: "master_key".into(),
                key_status: MasterKeyStatus::Pending,
                parameters: BTreeMap::from([
                    ("key_bits".into(), "256".into()),
                    ("nonce_bits".into(), "96".into()),
                    ("tag_bits".into(), "128".into()),
                ]),
                ceremony_id,
                threshold: 2,
                total_shares: 3,
                wrapped_key_format: "VKMS-v2".into(),
            }],
            integrity: None,
        };
        let pending_manifest = match handle_request(
            HsmRequest::AuthenticateKeyringManifest {
                manifest: pending_manifest,
                signer_key_version: version,
            },
            generated_state.clone(),
        )
        .await
        {
            HsmResponse::KeyringManifestAuthenticated { manifest } => manifest,
            other => panic!("unexpected manifest response: {other:?}"),
        };
        let master_key_shares = MasterKeyShares {
            version,
            threshold: 2,
            total_shares: 3,
            shares,
        };

        let restarted = Arc::new(RwLock::new(VhsmState::new()));
        let loaded = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest: pending_manifest.clone(),
                versions: vec![master_key_shares.clone()],
            },
            restarted.clone(),
        )
        .await;
        assert!(matches!(loaded, HsmResponse::MasterKeyInitialized));
        {
            let guard = restarted.read().await;
            assert!(!guard.initialized);
            assert!(guard.master_key.is_none());
            assert!(guard.pending_master_keys.contains_key(&version));
        }

        let mut active_manifest = pending_manifest;
        active_manifest.generation += 1;
        active_manifest.active_version = Some(version);
        active_manifest.versions[0].key_status = MasterKeyStatus::Active;
        active_manifest.integrity = None;
        let active_manifest = match handle_request(
            HsmRequest::AuthenticateKeyringManifest {
                manifest: active_manifest,
                signer_key_version: version,
            },
            restarted.clone(),
        )
        .await
        {
            HsmResponse::KeyringManifestAuthenticated { manifest } => manifest,
            other => panic!("unexpected activation manifest response: {other:?}"),
        };
        let prepared = handle_request(
            HsmRequest::ActivateMasterKeyVersion {
                manifest: active_manifest.clone(),
                versions: vec![master_key_shares],
            },
            restarted.clone(),
        )
        .await;
        assert!(matches!(prepared, HsmResponse::MasterKeyActivationPrepared));
        assert!(!restarted.read().await.initialized);
        let finalized = handle_request(
            HsmRequest::FinalizeMasterKeyActivation {
                manifest: active_manifest.clone(),
            },
            restarted.clone(),
        )
        .await;
        assert!(matches!(finalized, HsmResponse::MasterKeyInitialized));
        assert!(!restarted.read().await.initialized);
        let authorized = handle_request(
            HsmRequest::AuthorizeKeyringOperations {
                manifest: active_manifest,
            },
            restarted.clone(),
        )
        .await;
        assert!(matches!(
            authorized,
            HsmResponse::KeyringOperationsAuthorized
        ));
        assert!(restarted.read().await.initialized);
    }

    #[tokio::test]
    async fn unseal_rejects_modified_manifest_and_missing_versions() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (manifest, version_one, versions) = run_ceremony(state, None, Vec::new(), true).await;

        let mut modified = manifest.clone();
        modified.generation += 1;
        let modified_result = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest: modified,
                versions: versions.clone(),
            },
            Arc::new(RwLock::new(VhsmState::new())),
        )
        .await;
        assert!(matches!(modified_result, HsmResponse::Error { .. }));

        let mut mismatched_versions = versions.clone();
        mismatched_versions[0].shares[0].1.push_str("tampered");
        let mismatched_result = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest: manifest.clone(),
                versions: mismatched_versions,
            },
            Arc::new(RwLock::new(VhsmState::new())),
        )
        .await;
        assert!(matches!(mismatched_result, HsmResponse::Error { .. }));

        let incomplete_result = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest,
                versions: Vec::new(),
            },
            Arc::new(RwLock::new(VhsmState::new())),
        )
        .await;
        assert!(matches!(incomplete_result, HsmResponse::Error { .. }));
        assert_eq!(version_one.version, 1);
    }

    #[tokio::test]
    async fn incomplete_activation_preserves_previous_active_keyring() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (manifest_one, shares_one, _) =
            run_ceremony(state.clone(), None, Vec::new(), true).await;
        let (manifest_two, _, mut versions) =
            run_ceremony(state.clone(), Some(manifest_one), vec![shares_one], false).await;
        versions.pop();
        let response = handle_request(
            HsmRequest::ActivateMasterKeyVersion {
                manifest: manifest_two,
                versions,
            },
            state.clone(),
        )
        .await;
        assert!(matches!(response, HsmResponse::Error { .. }));
        let guard = state.read().await;
        assert!(guard.initialized);
        assert_eq!(guard.active_key_version, 1);
        assert!(guard.prepared_keyring.is_none());
    }

    #[tokio::test]
    async fn uncommitted_pending_key_can_be_cancelled_after_share_write_failure() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (manifest, old_shares, _) = run_ceremony(state.clone(), None, Vec::new(), true).await;
        let generated = handle_request(
            HsmRequest::GenerateMasterKeyVersion {
                threshold: 2,
                total_shares: 3,
            },
            state.clone(),
        )
        .await;
        let (version, ceremony_id) = match generated {
            HsmResponse::PendingMasterKeyGenerated {
                ceremony_id,
                shares,
            } => (shares.version, ceremony_id),
            other => panic!("unexpected pending key response: {other:?}"),
        };
        let cancelled = handle_request(
            HsmRequest::CancelUncommittedPendingMasterKey {
                version,
                ceremony_id,
            },
            state.clone(),
        )
        .await;
        assert!(matches!(
            cancelled,
            HsmResponse::PendingMasterKeyCeremonyCancelled
        ));
        let guard = state.read().await;
        assert!(guard.initialized);
        assert_eq!(guard.active_key_version, old_shares.version);
        assert_eq!(guard.keyring_manifest.as_ref(), Some(&manifest));
        assert!(guard.pending_master_keys.is_empty());
    }

    #[tokio::test]
    async fn concurrent_activation_requests_commit_at_most_once() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (manifest_one, shares_one, _) =
            run_ceremony(state.clone(), None, Vec::new(), true).await;
        let (manifest_two, _, versions) =
            run_ceremony(state.clone(), Some(manifest_one), vec![shares_one], false).await;
        let request = || HsmRequest::ActivateMasterKeyVersion {
            manifest: manifest_two.clone(),
            versions: versions.clone(),
        };
        let (first, second) = tokio::join!(
            handle_request(request(), state.clone()),
            handle_request(request(), state.clone()),
        );
        let successes = usize::from(matches!(first, HsmResponse::MasterKeyActivationPrepared))
            + usize::from(matches!(second, HsmResponse::MasterKeyActivationPrepared));
        assert_eq!(successes, 2, "same prepared activation must be idempotent");
        let finalize = || HsmRequest::FinalizeMasterKeyActivation {
            manifest: manifest_two.clone(),
        };
        let (first, second) = tokio::join!(
            handle_request(finalize(), state.clone()),
            handle_request(finalize(), state.clone()),
        );
        let commits = usize::from(matches!(first, HsmResponse::MasterKeyInitialized))
            + usize::from(matches!(second, HsmResponse::MasterKeyInitialized));
        assert_eq!(commits, 1, "concurrent finalization must commit once");
        assert_eq!(state.read().await.active_key_version, 2);
    }

    #[tokio::test]
    async fn encrypt_returns_active_key_version() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 7;
            guard.master_key = Some(Zeroizing::new(vec![0u8; 32]));
        }

        let result = handle_request(
            HsmRequest::Encrypt {
                key_id: "master_key".to_string(),
                key_version: None,
                plaintext: b"hello".to_vec(),
            },
            state,
        )
        .await;

        match result {
            HsmResponse::Encrypted { key_version, .. } => assert_eq!(key_version, 7),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_root_ca_key_returns_encrypted_only_and_respects_sealed_state() {
        let state = Arc::new(RwLock::new(VhsmState::new()));

        // When sealed -> should return 403
        let resp_sealed = handle_request(
            HsmRequest::GenerateRootCaKey {
                algorithm: "TESTALG".to_string(),
            },
            state.clone(),
        )
        .await;

        match resp_sealed {
            HsmResponse::Error { code, .. } => assert_eq!(code, 403),
            other => panic!("unexpected response when sealed: {other:?}"),
        }

        // Unseal
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 42;
            guard.master_key = Some(Zeroizing::new(vec![3u8; 32]));
        }

        let resp = handle_request(
            HsmRequest::GenerateRootCaKey {
                algorithm: "ECDSA_P256".to_string(),
            },
            state.clone(),
        )
        .await;

        match resp {
            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key,
                public_key,
                master_key_version,
                algorithm,
                certificate_pem: _,
            } => {
                assert!(!encrypted_private_key.is_empty());
                assert!(!public_key.is_empty());
                assert_eq!(master_key_version, 42);
                assert_eq!(algorithm, "ECDSA_P256");
                // Ensure encrypted payload is not equal to public blob
                assert_ne!(encrypted_private_key, public_key);

                // Now decrypt encrypted_private_key using master key and verify the keypair math
                let guard = state.read().await;
                let root = guard.master_key.as_ref().unwrap();
                let (decrypted, version) = crypto::decrypt_versioned_bytes(
                    root.as_ref(),
                    Some(42),
                    "root-ca:root",
                    &encrypted_private_key,
                )
                .expect("decrypt should succeed");
                assert_eq!(version, 42);

                // Reconstruct SigningKey from bytes
                use p256::EncodedPoint;
                use p256::ecdsa::SigningKey;

                // decrypted is Zeroizing<Vec<u8>> -> Vec<u8>
                let sk_vec: &Vec<u8> = decrypted.as_ref();
                let sk_bytes: [u8; 32] = sk_vec
                    .as_slice()
                    .try_into()
                    .expect("private key length must be 32 bytes");

                let signing_key = SigningKey::from_bytes(&sk_bytes).expect("create signing key");

                // Build verifying key and compare to returned public_key
                let verifying_key = signing_key.verifying_key();
                let expected_pub = verifying_key.to_encoded_point(false);
                let got_pub = EncodedPoint::from_bytes(&public_key).expect("parse public key");
                assert_eq!(expected_pub.as_bytes(), got_pub.as_bytes());

                // Test signing and verifying
                use p256::ecdsa::{Signature, signature::Signer, signature::Verifier};
                let msg = b"test message";
                let sig: Signature = signing_key.sign(msg);
                assert!(verifying_key.verify(msg, &sig).is_ok());
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn init_root_ca_returns_valid_certificate_pem() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 42;
            guard.master_key = Some(Zeroizing::new(vec![7u8; 32]));
        }

        let resp = handle_request(
            HsmRequest::InitRootCa {
                ca_tag: "root".to_string(),
                common_name: "kms-root-ca".to_string(),
                validity_days: 365,
                algorithm: "ECDSA_P256".to_string(),
            },
            state,
        )
        .await;

        match resp {
            HsmResponse::RootCaKeyGenerated {
                encrypted_private_key,
                public_key,
                certificate_pem,
                ..
            } => {
                assert!(!encrypted_private_key.is_empty());
                assert!(!public_key.is_empty());
                let cert = certificate_pem.expect("certificate_pem should be present");
                assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
                let parsed = pem::parse(cert.as_str()).expect("valid PEM certificate");
                assert!(!parsed.contents().is_empty());
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn encrypt_rejects_mismatched_key_version() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 9;
            guard.master_key = Some(Zeroizing::new(vec![0u8; 32]));
        }

        let result = handle_request(
            HsmRequest::Encrypt {
                key_id: "master_key".to_string(),
                key_version: Some(2),
                plaintext: b"hello".to_vec(),
            },
            state,
        )
        .await;

        match result {
            HsmResponse::Error { code, .. } => assert_eq!(code, 409),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_kek_returns_wrapped_material_only() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 3;
            guard.master_key = Some(Zeroizing::new(vec![0u8; 32]));
        }

        let response = handle_request(
            HsmRequest::GenerateKek {
                algorithm: "AES256GCM".to_string(),
            },
            state,
        )
        .await;

        match response {
            HsmResponse::KekGenerated {
                wrapped_kek,
                kek_version,
                root_key_version,
                algorithm,
            } => {
                assert!(!wrapped_kek.is_empty());
                assert_eq!(kek_version, 1);
                assert_eq!(root_key_version, 3);
                assert_eq!(algorithm, "AES256GCM");
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_data_key_returns_dek_without_exposing_kek() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 5;
            guard.master_key = Some(Zeroizing::new(vec![42u8; 32]));
        }

        let kek_response = handle_request(
            HsmRequest::GenerateKek {
                algorithm: "AES256GCM".to_string(),
            },
            state.clone(),
        )
        .await;
        let kek_wrap = match kek_response {
            HsmResponse::KekGenerated { wrapped_kek, .. } => wrapped_kek,
            other => panic!("unexpected KEK response: {other:?}"),
        };

        let result = handle_request(
            HsmRequest::GenerateDataKey {
                wrapped_kek: kek_wrap,
                kek_version: Some(1),
                algorithm: "AES256GCM".to_string(),
            },
            state,
        )
        .await;

        match result {
            HsmResponse::DataKeyGenerated {
                plaintext_dek,
                wrapped_dek,
                kek_version,
                root_key_version,
            } => {
                assert_eq!(plaintext_dek.len(), 32);
                assert!(!wrapped_dek.is_empty());
                assert_eq!(kek_version, 1);
                assert_eq!(root_key_version, 5);
            }
            other => panic!("unexpected data key response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_credential_happy_path_and_unwrap() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 11;
            guard.master_key = Some(Zeroizing::new(vec![7u8; 32]));
        }

        let resp = handle_request(
            HsmRequest::GenerateCredential {
                password_length: 32,
            },
            state.clone(),
        )
        .await;

        match resp {
            HsmResponse::CredentialGenerated {
                credential_id,
                password,
                wrapped_password,
                key_version,
            } => {
                assert!(!credential_id.is_empty());
                let pwd_bytes = BASE64_STANDARD.decode(&password).expect("base64 decode");
                assert_eq!(pwd_bytes.len(), 32);
                assert!(!wrapped_password.is_empty());
                assert_eq!(key_version, 11);

                // Ensure wrapped_password is not plaintext
                assert_ne!(wrapped_password, pwd_bytes);

                // Decrypt wrapped_password using master key
                let guard = state.read().await;
                let root = guard.master_key.as_ref().unwrap();
                let (decrypted, version) = crypto::decrypt_versioned_bytes(
                    root.as_ref(),
                    Some(11),
                    &format!("credential:{credential_id}"),
                    &wrapped_password,
                )
                .expect("decrypt should succeed");
                assert_eq!(version, 11);
                let dec_vec: &Vec<u8> = decrypted.as_ref();
                assert_eq!(dec_vec.as_slice(), pwd_bytes.as_slice());

                // V2 layout: fixed header + key identifier, then 12-byte nonce.
                let nonce_start = 12 + format!("credential:{credential_id}").len();
                assert!(wrapped_password.len() > nonce_start + 12);
                let nonce = &wrapped_password[nonce_start..nonce_start + 12];
                assert!(nonce.iter().any(|b| *b != 0));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_credential_uniqueness_and_locked_rejection() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 4;
            guard.master_key = Some(Zeroizing::new(vec![9u8; 32]));
        }

        let r1 = handle_request(
            HsmRequest::GenerateCredential {
                password_length: 16,
            },
            state.clone(),
        )
        .await;

        let r2 = handle_request(
            HsmRequest::GenerateCredential {
                password_length: 16,
            },
            state.clone(),
        )
        .await;

        let (id1, pwd1) = match r1 {
            HsmResponse::CredentialGenerated {
                credential_id,
                password,
                ..
            } => (credential_id, password),
            other => panic!("unexpected: {other:?}"),
        };

        let (id2, pwd2) = match r2 {
            HsmResponse::CredentialGenerated {
                credential_id,
                password,
                ..
            } => (credential_id, password),
            other => panic!("unexpected: {other:?}"),
        };

        assert_ne!(id1, id2);
        assert_ne!(pwd1, pwd2);

        // Now test locked rejection
        let state_locked = Arc::new(RwLock::new(VhsmState::new()));
        let resp = handle_request(
            HsmRequest::GenerateCredential { password_length: 8 },
            state_locked,
        )
        .await;

        match resp {
            HsmResponse::Error { code, .. } => assert_eq!(code, 403),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn generate_credential_not_logged() {
        use std::io::{self, Write};
        use std::sync::{Arc as StdArc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        // Shared buffer for logs
        let buf = StdArc::new(Mutex::new(Vec::new()));

        struct SharedWriter(StdArc<Mutex<Vec<u8>>>);
        impl<'a> MakeWriter<'a> for SharedWriter {
            type Writer = SharedGuardWriter;
            fn make_writer(&'a self) -> Self::Writer {
                SharedGuardWriter(self.0.clone())
            }
        }

        struct SharedGuardWriter(StdArc<Mutex<Vec<u8>>>);
        impl Write for SharedGuardWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let mut guard = self.0.lock().unwrap();
                guard.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let writer = SharedWriter(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);

        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 2;
            guard.master_key = Some(Zeroizing::new(vec![3u8; 32]));
        }

        let resp = handle_request(
            HsmRequest::GenerateCredential {
                password_length: 12,
            },
            state,
        )
        .await;

        let pwd_b64 = match resp {
            HsmResponse::CredentialGenerated { password, .. } => password,
            other => panic!("unexpected: {other:?}"),
        };

        // Inspect captured logs to ensure password not present
        let logs = buf.lock().unwrap();
        let logs_str = String::from_utf8_lossy(&logs);
        assert!(!logs_str.contains(&pwd_b64));
    }
}
