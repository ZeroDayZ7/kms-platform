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
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};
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
            plaintext: &[u8],
        ) -> Result<Vec<u8>, String> {
            if key_version == 0 {
                return Err("Master key version must be greater than zero".to_string());
            }
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
            let mut aad = b"VKMS".to_vec();
            aad.extend_from_slice(&key_version.to_be_bytes());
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
            let mut payload = aad;
            payload.extend_from_slice(nonce_bytes.as_ref());
            payload.extend_from_slice(&ciphertext);
            Ok(payload)
        }

        pub fn decrypt_versioned_bytes(
            key: &[u8],
            expected_version: Option<u32>,
            payload: &[u8],
        ) -> Result<(Zeroizing<Vec<u8>>, u32), String> {
            if payload.len() < 36 || &payload[..4] != b"VKMS" {
                return Err("Invalid versioned ciphertext envelope".to_string());
            }
            let version = u32::from_be_bytes(
                payload[4..8]
                    .try_into()
                    .map_err(|_| "Invalid master key version header".to_string())?,
            );
            if version == 0 || expected_version.is_some_and(|expected| expected != version) {
                return Err("Ciphertext master key version mismatch".to_string());
            }
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|err| format!("Failed to initialize AES-GCM: {err}"))?;
            let (aad, rest) = payload.split_at(8);
            let (nonce_bytes, ciphertext) = rest.split_at(12);
            let nonce = Nonce::from_slice(nonce_bytes);
            let plaintext = cipher
                .decrypt(
                    nonce,
                    aes_gcm::aead::Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|err| format!("Decryption failed: {err}"))?;
            Ok((Zeroizing::new(plaintext), version))
        }

        pub fn version_from_envelope(payload: &[u8]) -> Result<u32, String> {
            if payload.len() < 8 || &payload[..4] != b"VKMS" {
                return Err("Invalid versioned ciphertext envelope".to_string());
            }
            let version = u32::from_be_bytes(
                payload[4..8]
                    .try_into()
                    .map_err(|_| "Invalid master key version header".to_string())?,
            );
            if version == 0 {
                return Err("Master key version must be greater than zero".to_string());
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
pub async fn handle_request(request: HsmRequest, state: Arc<RwLock<VhsmState>>) -> HsmResponse {
    match request {
        HsmRequest::Ping => HsmResponse::Pong,

        HsmRequest::Status => {
            let guard = state.read().await;

            HsmResponse::StatusInfo {
                initialized: guard.initialized,
                active_key_version: guard.active_key_version,
            }
        }

        HsmRequest::GenerateCeremony {
            threshold,
            total_shares,
        } => {
            let guard = state.read().await;

            if guard.initialized {
                return HsmResponse::Error {
                    code: 400,
                    message: "vHSM is already initialized. Reset required to re-run ceremony."
                        .to_string(),
                };
            }

            drop(guard);

            match crypto::generate_and_split_master_key(total_shares, threshold) {
                Ok((raw_master_key, shares)) => {
                    let mut guard = state.write().await;

                    if guard.initialized {
                        return HsmResponse::Error {
                            code: 409,
                            message: "vHSM keyring is already initialized".to_string(),
                        };
                    }

                    guard.master_key = Some(raw_master_key);
                    guard.initialized = true;
                    guard.active_key_version = 1;
                    guard.cancel_unseal_timer();

                    // LOGI DIAGNOSTYCZNE
                    tracing::info!("vHSM wygenerował wewnątrz nowy Master Key i podzielił go SSS.");

                    HsmResponse::CeremonyGenerated { version: 1, shares }
                }

                Err(msg) => HsmResponse::Error {
                    code: 500,
                    message: msg,
                },
            }
        }

        HsmRequest::LoadMasterKeyring {
            active_version,
            versions,
        } => {
            if active_version == 0 || versions.is_empty() {
                return HsmResponse::Error {
                    code: 400,
                    message: "A non-empty keyring and active version are required".to_string(),
                };
            }
            let mut keyring = std::collections::BTreeMap::new();
            for entry in versions {
                if entry.version == 0 || entry.threshold == 0 {
                    return HsmResponse::Error {
                        code: 400,
                        message: "Master key versions and thresholds must be positive".to_string(),
                    };
                }
                if entry.shares.len() < entry.threshold as usize {
                    return HsmResponse::Error {
                        code: 422,
                        message: format!(
                            "Insufficient shares for master key version {}",
                            entry.version
                        ),
                    };
                }
                let recovered = match crypto::reconstruct_master_key(&entry.shares) {
                    Ok(key) => key,
                    Err(msg) => {
                        return HsmResponse::Error {
                            code: 422,
                            message: msg,
                        };
                    }
                };
                if keyring.insert(entry.version, recovered).is_some() {
                    return HsmResponse::Error {
                        code: 400,
                        message: format!("Duplicate master key version {}", entry.version),
                    };
                }
            }
            if keyring
                .keys()
                .next_back()
                .is_some_and(|version| *version != active_version)
            {
                return HsmResponse::Error {
                    code: 409,
                    message: "The active master key must be the highest loaded version".to_string(),
                };
            }
            let Some(active_key) = keyring.remove(&active_version) else {
                return HsmResponse::Error {
                    code: 422,
                    message: "Active master key version is not present in the keyring".to_string(),
                };
            };
            let mut guard = state.write().await;
            if guard.initialized {
                return HsmResponse::Error {
                    code: 409,
                    message: "vHSM keyring is already initialized".to_string(),
                };
            }
            guard.master_key = Some(active_key);
            guard.retired_master_keys = keyring;
            guard.active_key_version = active_version;
            guard.initialized = true;
            guard.cancel_unseal_timer();
            HsmResponse::MasterKeyInitialized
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
            let Some(version) = guard.active_key_version.checked_add(1) else {
                return HsmResponse::Error {
                    code: 500,
                    message: "Master key version counter exhausted".to_string(),
                };
            };
            let Some(old_active) = guard.master_key.take() else {
                return HsmResponse::Error {
                    code: 500,
                    message: "Initialized vHSM has no active master key".to_string(),
                };
            };
            let old_version = guard.active_key_version;
            guard.retired_master_keys.insert(old_version, old_active);
            guard.master_key = Some(new_key);
            guard.active_key_version = version;
            HsmResponse::MasterKeyVersionGenerated { version, shares }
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
            let res =
                crypto::decrypt_versioned_bytes(root_key.as_ref(), Some(version), &ciphertext);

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
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn rotation_retains_old_key_and_decrypts_by_envelope_version() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let first = handle_request(
            HsmRequest::GenerateCeremony {
                threshold: 2,
                total_shares: 3,
            },
            state.clone(),
        )
        .await;
        let (version_one_shares, version_one) = match first {
            HsmResponse::CeremonyGenerated { version, shares } => {
                assert_eq!(version, 1);
                (shares, version)
            }
            other => panic!("unexpected ceremony response: {other:?}"),
        };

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

        let new_shares = match handle_request(
            HsmRequest::GenerateMasterKeyVersion {
                threshold: 2,
                total_shares: 3,
            },
            state.clone(),
        )
        .await
        {
            HsmResponse::MasterKeyVersionGenerated { version, shares } => {
                assert_eq!(version, 2);
                shares
            }
            other => panic!("unexpected rotation response: {other:?}"),
        };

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
                active_version: 2,
                versions: vec![
                    MasterKeyShares {
                        version: 1,
                        threshold: 2,
                        shares: version_one_shares,
                    },
                    MasterKeyShares {
                        version: 2,
                        threshold: 2,
                        shares: new_shares,
                    },
                ],
            },
            restore_state.clone(),
        )
        .await;
        assert!(matches!(load, HsmResponse::MasterKeyInitialized));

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
                let (decrypted, version) =
                    crypto::decrypt_versioned_bytes(root.as_ref(), Some(11), &wrapped_password)
                        .expect("decrypt should succeed");
                assert_eq!(version, 11);
                let dec_vec: &Vec<u8> = decrypted.as_ref();
                assert_eq!(dec_vec.as_slice(), pwd_bytes.as_slice());

                // Nonce should be present (first 12 bytes) and non-zero
                assert!(wrapped_password.len() > 12);
                let nonce = &wrapped_password[8..20];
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
