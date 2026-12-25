#[cfg(any(unix, test))]
use std::sync::Arc;

#[cfg(any(unix, test))]
mod master_key;

#[cfg(any(unix, test))]
mod keyring;

#[cfg(any(unix, test))]
use tokio::sync::RwLock;

#[cfg(any(unix, test))]
use crate::state::PendingMasterKey;
#[cfg(any(unix, test))]
use kms_core::crypto::envelope::{
    CiphertextContext, ENVELOPE_FORMAT_NAME, EncryptionPurpose, EnvelopeMetadata,
};
#[cfg(any(unix, test))]
use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};
#[cfg(any(unix, test))]
use kms_core::keyring_manifest::KeyringManifest;
#[cfg(any(unix, test))]
use zeroize::Zeroizing;

#[cfg(any(unix, test))]
use crate::crypto;

#[cfg(any(unix, test))]
use crate::state::VhsmState;

#[cfg(any(unix, test))]
use base64::Engine as _;
#[cfg(any(unix, test))]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(any(unix, test))]
use sha2::Digest;
#[cfg(any(unix, test))]
use x509_parser::prelude::FromDer;

// --- Minimal helpers for PEM/DER and cert building without external x509 crates ---
#[cfg(any(unix, test))]
fn parse_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    match pem::parse(pem) {
        Ok(block) => Ok(block.contents().to_vec()),
        Err(e) => Err(format!("PEM parse error: {}", e)),
    }
}

#[cfg(any(unix, test))]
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

#[cfg(any(unix, test))]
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
type ReconstructedKeyring = keyring::ReconstructedKeyring;

#[cfg(any(unix, test))]
fn reconstruct_manifest_keyring(
    manifest: &KeyringManifest,
    versions: &[MasterKeyShares],
) -> Result<ReconstructedKeyring, String> {
    keyring::reconstruct_manifest_keyring(manifest, versions)
}

#[cfg(any(unix, test))]
fn validate_manifest_transition(
    current: Option<&KeyringManifest>,
    next: &KeyringManifest,
    signer_version: u32,
    pending_keys: &std::collections::BTreeMap<u32, PendingMasterKey>,
) -> Result<(), String> {
    keyring::validate_manifest_transition(current, next, signer_version, pending_keys)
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
        } => master_key::generate_ceremony(state.clone(), threshold, total_shares).await,

        HsmRequest::LoadMasterKeyring { manifest, versions } => {
            master_key::load_keyring(state.clone(), manifest, versions).await
        }

        HsmRequest::VerifyPendingMasterKeyShares {
            ceremony_id,
            shares,
        } => master_key::verify_pending_shares(state.clone(), ceremony_id, shares).await,

        HsmRequest::AuthenticateKeyringManifest {
            manifest,
            signer_key_version,
        } => master_key::authenticate_manifest(state.clone(), manifest, signer_key_version).await,

        HsmRequest::CommitPendingMasterKeyManifest { manifest } => {
            master_key::commit_pending_manifest(state.clone(), manifest).await
        }

        HsmRequest::CancelUncommittedPendingMasterKey {
            version,
            ceremony_id,
        } => master_key::cancel_uncommitted_pending(state.clone(), version, ceremony_id).await,

        HsmRequest::GenerateMasterKeyVersion {
            threshold,
            total_shares,
        } => master_key::generate_master_key_version(state.clone(), threshold, total_shares).await,

        HsmRequest::ActivateMasterKeyVersion { manifest, versions } => {
            master_key::prepare_activation(state.clone(), manifest, versions).await
        }

        HsmRequest::FinalizeMasterKeyActivation { manifest } => {
            master_key::finalize_activation(state.clone(), manifest).await
        }

        HsmRequest::CancelPreparedMasterKeyActivation { ceremony_id } => {
            master_key::cancel_prepared_activation(state.clone(), ceremony_id).await
        }

        HsmRequest::VerifyCurrentKeyringManifest { manifest } => {
            master_key::verify_current_manifest(state.clone(), manifest).await
        }

        HsmRequest::AuthorizeKeyringOperations { manifest } => {
            master_key::authorize_operations(state.clone(), manifest).await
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

            let kek_version = 1u32;
            let metadata = EnvelopeMetadata::new(
                "master_key",
                root_key_version,
                CiphertextContext::new(EncryptionPurpose::WrappedKek, format!("kek:{kek_version}")),
            );
            let wrapped_kek = match crypto::encrypt_key(root_key.as_ref(), &metadata, kek.as_ref())
            {
                Ok(value) => value,
                Err(msg) => {
                    return HsmResponse::Error {
                        code: 500,
                        message: msg,
                    };
                }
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
            let wrapped_kek_metadata = match crypto::inspect_key_envelope(&wrapped_kek) {
                Ok(metadata) => metadata,
                Err(message) => return HsmResponse::Error { code: 422, message },
            };
            if wrapped_kek_metadata.key_id != "master_key"
                || wrapped_kek_metadata.context
                    != CiphertextContext::new(EncryptionPurpose::WrappedKek, "kek:1")
            {
                return HsmResponse::Error {
                    code: 422,
                    message: "Ciphertext is not a wrapped KEK envelope".into(),
                };
            }
            let root_key = match guard.master_key_for_version(wrapped_kek_metadata.key_version) {
                Some(key) => key,
                None => {
                    return HsmResponse::Error {
                        code: 403,
                        message: "vHSM is locked. Master key must be initialized first."
                            .to_string(),
                    };
                }
            };

            let root_key_version = wrapped_kek_metadata.key_version;
            let expected_kek_version = 1u32;
            if let Some(requested_version) = kek_version
                && requested_version != expected_kek_version
            {
                return HsmResponse::Error {
                    code: 409,
                    message: format!(
                        "Requested KEK version {requested_version} does not match active KEK version {expected_kek_version}"
                    ),
                };
            }

            if !matches!(algorithm.trim(), "AES256GCM") {
                return HsmResponse::Error {
                    code: 400,
                    message: "Unsupported DEK algorithm. Only AES256GCM is supported.".to_string(),
                };
            }

            let kek =
                match crypto::decrypt_key(root_key.as_ref(), &wrapped_kek_metadata, &wrapped_kek) {
                    Ok(value) => value,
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

            let dek_metadata = EnvelopeMetadata::new(
                format!("kek:{expected_kek_version}"),
                expected_kek_version,
                CiphertextContext::new(EncryptionPurpose::WrappedDek, "generated-data-key"),
            );
            let wrapped_dek = match crypto::encrypt_key(kek.as_ref(), &dek_metadata, dek.as_ref()) {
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

            let guard2 = state.read().await;
            let Some(root_key) = guard2.master_key.as_ref() else {
                return HsmResponse::Error {
                    code: 403,
                    message: "vHSM is locked. Master key must be initialized first.".to_string(),
                };
            };
            let version = guard2.active_key_version;

            let metadata = EnvelopeMetadata::new(
                "master_key",
                version,
                CiphertextContext::new(EncryptionPurpose::RootCaPrivateKey, format!("ca:{ca_tag}")),
            );
            let encrypted_private_key = match crypto::encrypt_key(
                root_key.as_ref(),
                &metadata,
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
            let root_key = match guard.master_key_for_version(metadata.key_version) {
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
            let decrypted =
                match crypto::decrypt_key(root_key.as_ref(), &metadata, &encrypted_private_key) {
                    Ok(z) => z,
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
                Err(_e) => HsmResponse::Error {
                    code: 400,
                    message: "Failed to parse CSR as PKCS#10".to_string(),
                },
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
            let metadata = EnvelopeMetadata::new(
                "master_key",
                key_version,
                CiphertextContext::new(
                    EncryptionPurpose::CredentialPassword,
                    format!("credential:{credential_id}"),
                ),
            );
            let wrapped =
                match crypto::encrypt_key(root_key.as_ref(), &metadata, password_bytes.as_ref()) {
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

            if let Some(req_ver) = key_version
                && req_ver != guard.active_key_version
            {
                return HsmResponse::Error {
                    code: 409,
                    message: format!(
                        "Requested key version {req_ver} does not match active key version {}",
                        guard.active_key_version
                    ),
                };
            }

            let version = guard.active_key_version;
            let metadata = EnvelopeMetadata::new(key_id, guard.active_key_version, context);
            let res = crypto::encrypt_key(root_key.as_ref(), &metadata, plaintext.as_ref());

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

            let metadata = EnvelopeMetadata::new(
                "master_key",
                guard.active_key_version,
                CiphertextContext::new(EncryptionPurpose::RootCaPrivateKey, "ca:root"),
            );
            let wrapped = match crypto::encrypt_key(
                root_key.as_ref(),
                &metadata,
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
            let res = crypto::decrypt_key(root_key.as_ref(), &metadata, &ciphertext);

            match res {
                Ok(plaintext) => {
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
            use p256::ecdsa::signature::DigestSigner;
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
    use super::{ENVELOPE_FORMAT_NAME, handle_request};
    use crate::handler::BASE64_STANDARD;
    use crate::handler::crypto;
    use crate::state::VhsmState;
    use base64::Engine;
    use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};
    use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};
    use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus, MasterKeyVersionMetadata};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use zeroize::Zeroizing;

    fn test_ciphertext_context() -> CiphertextContext {
        CiphertextContext::new(EncryptionPurpose::ApplicationData, "vhsm-test")
    }

    #[tokio::test]
    async fn restored_keyring_is_observable_before_crypto_authorization() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.master_key = Some(Zeroizing::new(vec![7u8; 32]));
            guard.active_key_version = 4;
            guard.initialized = false;
        }

        assert!(matches!(
            handle_request(HsmRequest::Status, state.clone()).await,
            HsmResponse::StatusInfo {
                initialized: false,
                keyring_loaded: true,
                active_key_version: 4,
                ..
            }
        ));
        assert!(matches!(
            handle_request(
                HsmRequest::Encrypt {
                    key_id: "master_key".into(),
                    key_version: None,
                    context: test_ciphertext_context(),
                    plaintext: b"must remain blocked".to_vec(),
                },
                state,
            )
            .await,
            HsmResponse::Error { code: 403, .. }
        ));
    }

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
            wrapped_key_format: ENVELOPE_FORMAT_NAME.into(),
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
                context: test_ciphertext_context(),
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
                context: test_ciphertext_context(),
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
                    context: test_ciphertext_context(),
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
                context: test_ciphertext_context(),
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
                context: test_ciphertext_context(),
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
                wrapped_key_format: ENVELOPE_FORMAT_NAME.into(),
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
        drop(guard);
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
                context: test_ciphertext_context(),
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
                let metadata =
                    crypto::inspect_key_envelope(&encrypted_private_key).expect("inspect envelope");
                assert_eq!(metadata.key_version, 42);
                assert_eq!(
                    metadata.context.purpose,
                    EncryptionPurpose::RootCaPrivateKey
                );
                let decrypted =
                    crypto::decrypt_key(root.as_ref(), &metadata, &encrypted_private_key)
                        .expect("decrypt should succeed");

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
    async fn root_ca_envelope_load_requires_the_exact_initialization_tag() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        {
            let mut guard = state.write().await;
            guard.initialized = true;
            guard.active_key_version = 42;
            guard.master_key = Some(Zeroizing::new(vec![7u8; 32]));
        }

        for ca_tag in ["root", "tenant-ca"] {
            let generated = handle_request(
                HsmRequest::InitRootCa {
                    ca_tag: ca_tag.into(),
                    common_name: "kms-root-ca".into(),
                    validity_days: 365,
                    algorithm: "ECDSA_P256".into(),
                },
                state.clone(),
            )
            .await;
            let encrypted_private_key = match generated {
                HsmResponse::RootCaKeyGenerated {
                    encrypted_private_key,
                    ..
                } => encrypted_private_key,
                other => panic!("unexpected Root CA generation response: {other:?}"),
            };

            assert!(matches!(
                handle_request(
                    HsmRequest::LoadRootCa {
                        ca_tag: ca_tag.into(),
                        encrypted_private_key: encrypted_private_key.clone(),
                    },
                    state.clone(),
                )
                .await,
                HsmResponse::MasterKeyInitialized
            ));
            assert!(matches!(
                handle_request(
                    HsmRequest::LoadRootCa {
                        ca_tag: format!("{ca_tag}-wrong"),
                        encrypted_private_key,
                    },
                    state.clone(),
                )
                .await,
                HsmResponse::Error { code: 422, .. }
            ));
            assert!(state.read().await.active_ca_keys.contains_key(ca_tag));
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
                context: test_ciphertext_context(),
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
                let metadata = crypto::inspect_key_envelope(&wrapped_dek)
                    .expect("wrapped DEK is a canonical envelope");
                assert_eq!(metadata.key_id, "kek:1");
                assert_eq!(metadata.key_version, 1);
                assert_eq!(metadata.context.purpose, EncryptionPurpose::WrappedDek);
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
                let metadata =
                    crypto::inspect_key_envelope(&wrapped_password).expect("inspect envelope");
                assert_eq!(metadata.key_version, 11);
                assert_eq!(
                    metadata.context.purpose,
                    EncryptionPurpose::CredentialPassword
                );
                let decrypted = crypto::decrypt_key(root.as_ref(), &metadata, &wrapped_password)
                    .expect("decrypt should succeed");
                let dec_vec: &Vec<u8> = decrypted.as_ref();
                assert_eq!(dec_vec.as_slice(), pwd_bytes.as_slice());

                assert_eq!(metadata.key_id, "master_key");
                assert_eq!(
                    metadata.context.binding,
                    format!("credential:{credential_id}")
                );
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
