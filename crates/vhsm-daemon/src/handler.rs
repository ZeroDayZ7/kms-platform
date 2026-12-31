#[cfg(any(unix, test))]
use std::sync::Arc;

#[cfg(any(unix, test))]
mod ca;
#[cfg(any(unix, test))]
mod keyring;
#[cfg(any(unix, test))]
mod master_key;

#[cfg(any(unix, test))]
mod crypto_ops;

#[cfg(any(unix, test))]
use tokio::sync::RwLock;

#[cfg(any(unix, test))]
use crate::state::PendingMasterKey;
#[cfg(any(unix, test))]
use kms_core::crypto::envelope::ENVELOPE_FORMAT_NAME;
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
type GeneratedRootCaMaterial = (Zeroizing<Vec<u8>>, Vec<u8>, String);

#[cfg(any(unix, test))]
fn parse_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let mut blocks = pem::parse_many(pem).map_err(|error| format!("PEM parse error: {error}"))?;
    if blocks.len() != 1 {
        return Err("Expected exactly one PEM block".into());
    }
    Ok(blocks.remove(0).into_contents())
}

#[cfg(any(unix, test))]
fn build_root_ca_certificate_pem(
    ca_tag: &str,
    _common_name: &str,
    not_after_unix: i64,
) -> Result<GeneratedRootCaMaterial, String> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::DecodePrivateKey;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
        KeyUsagePurpose,
    };
    use zeroize::Zeroizing;

    let expected_cn = format!("kms-root-ca-{ca_tag}");
    let mut params = CertificateParams::new(vec![expected_cn.clone()]);
    params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = time::OffsetDateTime::now_utc();
    let not_after = time::OffsetDateTime::from_unix_timestamp(not_after_unix)
        .map_err(|err| format!("Invalid Root CA expiration timestamp: {err}"))?;
    if not_after <= now {
        return Err("Root CA expiration must be in the future".into());
    }
    params.not_before = now - time::Duration::hours(1);
    params.not_after = not_after;
    params.serial_number = Some(rand::random::<u64>().max(1));
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, expected_cn);

    let cert = Certificate::from_params(params)
        .map_err(|err| format!("Failed to build self-signed Root CA certificate: {err}"))?;
    let cert_pem = cert
        .serialize_pem()
        .map_err(|err| format!("Failed to serialize Root CA certificate: {err}"))?;

    let private_key_der = Zeroizing::new(cert.serialize_private_key_der());
    let secret_key = p256::SecretKey::from_pkcs8_der(&private_key_der)
        .map_err(|err| format!("Failed to parse generated CA private key: {err}"))?;
    let private_key_bytes = Zeroizing::new(secret_key.to_be_bytes().as_slice().to_vec());
    let public_key_sec1 = secret_key
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();

    Ok((private_key_bytes, public_key_sec1, cert_pem))
}

#[cfg(any(unix, test))]
fn validate_loaded_root_ca_certificate(
    ca_tag: &str,
    certificate_pem: &str,
    private_key_bytes: &[u8],
) -> Result<(), String> {
    let cert_der = parse_pem_to_der(certificate_pem)?;
    let (remaining, certificate) = x509_parser::certificate::X509Certificate::from_der(&cert_der)
        .map_err(|_| "Root CA certificate is invalid DER".to_string())?;
    if !remaining.is_empty() {
        return Err("Root CA certificate contains trailing DER data".into());
    }
    if certificate.subject() != certificate.issuer()
        || !certificate.is_ca()
        || !certificate.validity().is_valid()
        || certificate.verify_signature(None).is_err()
    {
        return Err("Root CA certificate failed self-signed CA validation".into());
    }
    certificate
        .extensions_map()
        .map_err(|_| "Root CA certificate contains duplicate or invalid extensions".to_string())?;
    let constraints = certificate
        .basic_constraints()
        .map_err(|_| "Root CA basicConstraints is invalid".to_string())?
        .ok_or_else(|| "Root CA certificate has no basicConstraints".to_string())?;
    if !constraints.value.ca {
        return Err("Root CA certificate does not grant CA capability".into());
    }
    let usage = certificate
        .key_usage()
        .map_err(|_| "Root CA keyUsage is invalid".to_string())?
        .ok_or_else(|| "Root CA certificate has no keyUsage".to_string())?;
    if !usage.value.key_cert_sign() || !usage.value.crl_sign() {
        return Err("Root CA keyUsage does not permit CA signing".into());
    }
    let expected_cn = format!("kms-root-ca-{ca_tag}");
    let common_names: Vec<_> = certificate.subject().iter_common_name().collect();
    if common_names.len() != 1
        || common_names[0]
            .as_str()
            .map_err(|_| "Root CA common name is invalid")?
            != expected_cn
    {
        return Err("Root CA certificate subject does not match the requested CA tag".into());
    }
    let private_key: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        private_key_bytes
            .try_into()
            .map_err(|_| "Invalid Root CA private key length".to_string())?,
    );
    let signing_key = p256::ecdsa::SigningKey::from_bytes(private_key.as_ref())
        .map_err(|_| "Invalid Root CA private key scalar".to_string())?;
    if certificate.public_key().subject_public_key.data
        != signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
    {
        return Err("Root CA private key does not match its certificate".into());
    }
    Ok(())
}

// Deprecated: heuristic extraction removed. Use x509-parser to parse CSRs.
// extract_spki_from_csr was removed to avoid fragile byte-scanning heuristics.

#[cfg(any(unix, test))]
fn build_and_sign_certificate(
    ca_sk_bytes: &[u8],
    csr_der: &[u8],
    root_certificate_pem: &str,
    validity_seconds: u32,
) -> Result<String, String> {
    use p256::ecdsa::SigningKey;
    use rand::RngCore;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use yasna::models::ObjectIdentifier;
    use zeroize::Zeroizing;

    let sk_arr = Zeroizing::new(match <[u8; 32]>::try_from(ca_sk_bytes) {
        Ok(bytes) => bytes,
        Err(_) => return Err("Invalid CA private key length".to_string()),
    });
    let signing_key = match SigningKey::from_bytes(&*sk_arr) {
        Ok(k) => k,
        Err(_) => return Err("Failed to construct signing key".to_string()),
    };
    let csr = match x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
    {
        Ok(([], csr)) => csr,
        _ => return Err("Failed to parse complete PKCS#10 CSR".into()),
    };
    csr.verify_signature()
        .map_err(|_| "CSR signature verification failed".to_string())?;
    if csr.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.2" {
        return Err("CSR signature algorithm must be ECDSA with SHA-256".into());
    }
    csr.certification_request_info
        .attributes_map()
        .map_err(|_| "CSR contains duplicate attributes".to_string())?;
    for attribute in csr.certification_request_info.iter_attributes() {
        if attribute.oid.to_id_string() != "1.2.840.113549.1.9.14" {
            return Err("CSR contains an unsupported request attribute".into());
        }
    }
    let subject_attributes: Vec<_> = csr
        .certification_request_info
        .subject
        .iter_attributes()
        .collect();
    if subject_attributes.len() != 1
        || subject_attributes[0].attr_type().to_id_string() != "2.5.4.3"
        || subject_attributes[0]
            .as_str()
            .map_err(|_| "CSR common name is invalid".to_string())?
            .trim()
            .is_empty()
        || subject_attributes[0]
            .as_str()
            .map_err(|_| "CSR common name is invalid".to_string())?
            .len()
            > 255
    {
        return Err(
            "CSR subject must contain exactly one non-empty commonName (maximum 255 bytes)".into(),
        );
    }
    let subject_key = &csr.certification_request_info.subject_pki;
    if subject_key.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
        || subject_key
            .algorithm
            .parameters
            .as_ref()
            .is_none_or(|parameters| {
                parameters.as_bytes() != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
            })
    {
        return Err("CSR public key must use the NIST P-256 curve".into());
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&subject_key.subject_public_key.data)
        .map_err(|_| "CSR contains an invalid P-256 public key".to_string())?;

    let mut uri_sans = Vec::new();
    let mut saw_san = false;
    if let Some(requested_extensions) = csr.requested_extensions() {
        for extension in requested_extensions {
            match extension {
                ParsedExtension::SubjectAlternativeName(san) => {
                    if saw_san {
                        return Err("CSR contains duplicate subjectAltName extensions".into());
                    }
                    saw_san = true;
                    if san.general_names.is_empty() {
                        return Err("CSR subjectAltName must not be empty".into());
                    }
                    for name in &san.general_names {
                        let GeneralName::URI(uri) = name else {
                            return Err(
                                "Only SPIFFE URI subjectAltName values are permitted".into()
                            );
                        };
                        if uri.len() > 2048 || !is_permitted_spiffe_uri(uri) {
                            return Err("CSR contains an invalid or non-SPIFFE URI SAN".into());
                        }
                        if uri_sans.iter().any(|existing| existing == uri) {
                            return Err("CSR contains duplicate URI SAN values".into());
                        }
                        uri_sans.push(*uri);
                        if uri_sans.len() > 8 {
                            return Err("CSR contains too many URI SAN values".into());
                        }
                    }
                }
                _ => {
                    return Err("CSR requested an extension outside the SPIRE CA profile".into());
                }
            }
        }
    }

    let root_der = parse_pem_to_der(root_certificate_pem)?;
    let (root_remaining, root_certificate) =
        x509_parser::certificate::X509Certificate::from_der(&root_der)
            .map_err(|_| "Stored Root CA certificate is invalid".to_string())?;
    if !root_remaining.is_empty()
        || root_certificate.subject() != root_certificate.issuer()
        || !root_certificate.is_ca()
        || !root_certificate.validity().is_valid()
        || root_certificate.verify_signature(None).is_err()
    {
        return Err("Stored Root CA certificate failed integrity checks".into());
    }
    let root_key_usage = root_certificate
        .key_usage()
        .map_err(|_| "Stored Root CA keyUsage is invalid".to_string())?
        .ok_or_else(|| "Stored Root CA has no keyUsage".to_string())?;
    if !root_key_usage.value.key_cert_sign() || !root_key_usage.value.crl_sign() {
        return Err("Stored Root CA cannot sign certificates".into());
    }
    let root_constraints = root_certificate
        .basic_constraints()
        .map_err(|_| "Stored Root CA basicConstraints is invalid".to_string())?
        .ok_or_else(|| "Stored Root CA has no basicConstraints".to_string())?;
    if !root_constraints.value.ca {
        return Err("Stored Root CA is not authorized to sign certificates".into());
    }
    if root_certificate.public_key().subject_public_key.data
        != signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
    {
        return Err("Loaded Root CA key does not match the Root CA certificate".into());
    }

    if validity_seconds == 0 {
        return Err("Intermediate CA validity must be positive".into());
    }
    let now = time::OffsetDateTime::now_utc();
    let not_before = time::OffsetDateTime::from_unix_timestamp(now.unix_timestamp())
        .map_err(|_| "Current time is outside the X.509 range".to_string())?;
    let requested_seconds = i64::from(validity_seconds.min(365 * 86_400));
    let requested_not_after = not_before + time::Duration::seconds(requested_seconds);
    let root_not_after = time::OffsetDateTime::from_unix_timestamp(
        root_certificate.validity().not_after.timestamp(),
    )
    .map_err(|_| "Root CA expiration is outside the X.509 range".to_string())?;
    let not_after = std::cmp::min(requested_not_after, root_not_after);
    if not_after <= not_before {
        return Err("Root CA expires before the requested intermediate validity".into());
    }

    let mut serial = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    let serial = u64::from_be_bytes(serial).max(1);
    let signature_oid = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]);
    let san_der = if uri_sans.is_empty() {
        None
    } else {
        Some(yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                for uri in &uri_sans {
                    writer
                        .next()
                        .write_tagged_implicit(yasna::Tag::context(6), |writer| {
                            writer.write_bytes(uri.as_bytes());
                        });
                }
            });
        }))
    };

    let tbs_der = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer
                .next()
                .write_tagged(yasna::Tag::context(0), |writer| {
                    writer.write_u8(2);
                });
            writer.next().write_u64(serial);
            writer.next().write_sequence(|writer| {
                writer.next().write_oid(&signature_oid);
            });
            use yasna::models::UTCTime;
            writer.next().write_der(root_certificate.subject().as_raw());
            writer.next().write_sequence(|writer| {
                let nb_t = UTCTime::from_datetime(not_before);
                let na_t = UTCTime::from_datetime(not_after);
                writer.next().write_utctime(&nb_t);
                writer.next().write_utctime(&na_t);
            });
            writer
                .next()
                .write_der(csr.certification_request_info.subject.as_raw());
            writer
                .next()
                .write_der(csr.certification_request_info.subject_pki.raw);
            writer
                .next()
                .write_tagged(yasna::Tag::context(3), |writer| {
                    writer.write_sequence(|writer| {
                        writer.next().write_sequence(|writer| {
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 19]));
                            writer.next().write_bool(true);
                            let bc = yasna::construct_der(|writer| {
                                writer.write_sequence(|writer| {
                                    writer.next().write_bool(true);
                                    writer.next().write_u8(0);
                                });
                            });
                            writer.next().write_bytes(&bc);
                        });
                        writer.next().write_sequence(|writer| {
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 15]));
                            writer.next().write_bool(true);
                            let ku = yasna::construct_der(|writer| {
                                writer.write_bitvec_bytes(&[0x06], 7);
                            });
                            writer.next().write_bytes(&ku);
                        });
                        if let Some(san_der) = &san_der {
                            writer.next().write_sequence(|writer| {
                                writer
                                    .next()
                                    .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 17]));
                                let san = yasna::construct_der(|writer| writer.write_der(san_der));
                                writer.next().write_bytes(&san);
                            });
                        }
                    });
                });
        });
    });

    use p256::ecdsa::signature::DigestSigner;
    use sha2::Sha256;

    let mut hasher = Sha256::new();
    hasher.update(&tbs_der);
    let sig = signing_key.sign_digest(hasher);
    let der_sig = sig.to_der().as_bytes().to_vec();

    let cert_der = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_der(&tbs_der);
            writer.next().write_sequence(|writer| {
                writer.next().write_oid(&signature_oid);
            });
            writer
                .next()
                .write_bitvec_bytes(&der_sig, der_sig.len() * 8);
        });
    });

    let b64 = BASE64_STANDARD.encode(&cert_der);
    let mut pem_str = String::new();
    pem_str.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem_str.push_str(std::str::from_utf8(chunk).unwrap());
        pem_str.push('\n');
    }
    pem_str.push_str("-----END CERTIFICATE-----\n");
    let (remaining, issued) = x509_parser::certificate::X509Certificate::from_der(&cert_der)
        .map_err(|_| "Generated intermediate certificate is invalid DER".to_string())?;
    if !remaining.is_empty()
        || issued.subject().as_raw() != csr.certification_request_info.subject.as_raw()
        || issued.tbs_certificate.subject_pki.raw != csr.certification_request_info.subject_pki.raw
        || issued.issuer() != root_certificate.subject()
        || !issued.is_ca()
        || issued
            .verify_signature(Some(&root_certificate.tbs_certificate.subject_pki))
            .is_err()
    {
        return Err("Generated intermediate certificate failed post-signing validation".into());
    }
    Ok(pem_str)
}

#[cfg(any(unix, test))]
fn is_permitted_spiffe_uri(uri: &str) -> bool {
    if !uri.is_ascii() || !uri.starts_with("spiffe://") || uri.contains(['?', '#', '\\', '%']) {
        return false;
    }
    let Some(authority_and_path) = uri.strip_prefix("spiffe://") else {
        return false;
    };
    let Some((authority, path)) = authority_and_path.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.len() > 253
        || path.is_empty()
        || authority.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return false;
    }
    !path.split('/').any(|segment| {
        segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.bytes().any(|byte| byte.is_ascii_control())
    })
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
pub async fn handle_authenticated_request(
    request: HsmRequest,
    state: Arc<RwLock<VhsmState>>,
    role: kms_core::hsm::peer::HsmPeerRole,
) -> HsmResponse {
    let role = match role {
        kms_core::hsm::peer::HsmPeerRole::Kms => DispatchRole::Kms,
        kms_core::hsm::peer::HsmPeerRole::Operator => DispatchRole::Operator,
    };
    handle_request_for_role(request, state, role).await
}

#[cfg(any(unix, test))]
async fn handle_request_for_role(
    mut request: HsmRequest,
    state: Arc<RwLock<VhsmState>>,
    role: DispatchRole,
) -> HsmResponse {
    if !request_allowed_for_role(&request, role) {
        kms_core::hsm::protocol::zeroize_sensitive_request(&mut request);
        return HsmResponse::Error {
            code: 403,
            message: "vHSM operation is not permitted for this IPC peer role".into(),
        };
    }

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
        kms_core::hsm::protocol::zeroize_sensitive_request(&mut request);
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
        } => master_key::generate_ceremony(state, threshold, total_shares).await,
        HsmRequest::LoadMasterKeyring { manifest, versions } => {
            master_key::load_keyring(state, manifest, versions).await
        }
        HsmRequest::VerifyPendingMasterKeyShares {
            ceremony_id,
            shares,
        } => master_key::verify_pending_shares(state, ceremony_id, shares).await,
        HsmRequest::AuthenticateKeyringManifest {
            manifest,
            signer_key_version,
        } => master_key::authenticate_manifest(state, manifest, signer_key_version).await,
        HsmRequest::CommitPendingMasterKeyManifest { manifest } => {
            master_key::commit_pending_manifest(state, manifest).await
        }
        HsmRequest::CancelUncommittedPendingMasterKey {
            version,
            ceremony_id,
        } => master_key::cancel_uncommitted_pending(state, version, ceremony_id).await,
        HsmRequest::GenerateMasterKeyVersion {
            threshold,
            total_shares,
        } => master_key::generate_master_key_version(state, threshold, total_shares).await,
        HsmRequest::ActivateMasterKeyVersion { manifest, versions } => {
            master_key::prepare_activation(state, manifest, versions).await
        }
        HsmRequest::FinalizeMasterKeyActivation { manifest } => {
            master_key::finalize_activation(state, manifest).await
        }
        HsmRequest::CancelPreparedMasterKeyActivation { ceremony_id } => {
            master_key::cancel_prepared_activation(state, ceremony_id).await
        }
        HsmRequest::VerifyCurrentKeyringManifest { manifest } => {
            master_key::verify_current_manifest(state, manifest).await
        }
        HsmRequest::AuthorizeKeyringOperations { manifest } => {
            master_key::authorize_operations(state, manifest).await
        }
        request @ (HsmRequest::GenerateKek { .. }
        | HsmRequest::GenerateDataKey { .. }
        | HsmRequest::GenerateRandomBytes { .. }
        | HsmRequest::GenerateCredential { .. }
        | HsmRequest::Encrypt { .. }
        | HsmRequest::Decrypt { .. }) => crypto_ops::dispatch(request, state).await,
        request @ (HsmRequest::InitRootCa { .. }
        | HsmRequest::LoadRootCa { .. }
        | HsmRequest::SignIntermediateCa { .. }
        | HsmRequest::GenerateRootCaKey { .. }
        | HsmRequest::SignWithCaKey { .. }) => ca::dispatch(request, state).await,
    }
}

#[cfg(any(unix, test))]
#[derive(Clone, Copy)]
enum DispatchRole {
    Kms,
    Operator,
    #[cfg(test)]
    Test,
}

#[cfg(any(unix, test))]
fn request_allowed_for_role(request: &HsmRequest, role: DispatchRole) -> bool {
    match role {
        DispatchRole::Kms => matches!(
            request,
            HsmRequest::Ping
                | HsmRequest::Status
                | HsmRequest::VerifyCurrentKeyringManifest { .. }
                | HsmRequest::AuthorizeKeyringOperations { .. }
                | HsmRequest::GenerateKek { .. }
                | HsmRequest::GenerateDataKey { .. }
                | HsmRequest::GenerateRandomBytes { .. }
                | HsmRequest::GenerateCredential { .. }
                | HsmRequest::InitRootCa { .. }
                | HsmRequest::LoadRootCa { .. }
                | HsmRequest::SignIntermediateCa { .. }
                | HsmRequest::Encrypt { .. }
                | HsmRequest::Decrypt { .. }
        ),
        DispatchRole::Operator => matches!(
            request,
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
                | HsmRequest::GenerateMasterKeyVersion { .. }
        ),
        #[cfg(test)]
        DispatchRole::Test => true,
    }
}

#[cfg(test)]
pub async fn handle_request(request: HsmRequest, state: Arc<RwLock<VhsmState>>) -> HsmResponse {
    handle_request_for_role(request, state, DispatchRole::Test).await
}

#[cfg(test)]
mod tests {
    use super::{ENVELOPE_FORMAT_NAME, handle_authenticated_request, handle_request};
    use crate::handler::BASE64_STANDARD;
    use crate::handler::crypto;
    use crate::state::VhsmState;
    use base64::Engine;
    use kms_core::crypto::envelope::{CiphertextContext, EncryptionPurpose};
    use kms_core::hsm::peer::HsmPeerRole;
    use kms_core::hsm::protocol::{HsmRequest, HsmResponse, MasterKeyShares};
    use kms_core::keyring_manifest::{KeyringManifest, MasterKeyStatus, MasterKeyVersionMetadata};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use zeroize::Zeroizing;

    fn ca_csr(common_name: &str, san: Option<&str>) -> Vec<u8> {
        use rcgen::{Certificate, CertificateParams, DistinguishedName, DnType, SanType};

        let mut params = CertificateParams::new(Vec::<String>::new());
        params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        if let Some(san) = san {
            params.subject_alt_names.push(SanType::URI(san.to_owned()));
        }
        Certificate::from_params(params)
            .expect("CSR key generation")
            .serialize_request_der()
            .expect("CSR serialization")
    }

    #[tokio::test]
    async fn ipc_roles_separate_runtime_crypto_from_lifecycle_and_authorization() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        assert!(matches!(
            handle_authenticated_request(HsmRequest::Ping, Arc::clone(&state), HsmPeerRole::Kms)
                .await,
            HsmResponse::Pong
        ));
        assert!(matches!(
            handle_authenticated_request(
                HsmRequest::GenerateCeremony {
                    threshold: 2,
                    total_shares: 3,
                },
                Arc::clone(&state),
                HsmPeerRole::Kms,
            )
            .await,
            HsmResponse::Error { code: 403, .. }
        ));
        assert!(state.read().await.pending_master_keys.is_empty());
        assert!(matches!(
            handle_authenticated_request(
                HsmRequest::AuthorizeKeyringOperations {
                    manifest: KeyringManifest {
                        format_version: 1,
                        keyring_id: uuid::Uuid::nil(),
                        generation: 0,
                        active_version: None,
                        versions: Vec::new(),
                        integrity: None,
                    },
                },
                Arc::clone(&state),
                HsmPeerRole::Operator,
            )
            .await,
            HsmResponse::Error { code: 403, .. }
        ));
        assert!(matches!(
            handle_authenticated_request(
                HsmRequest::Decrypt {
                    key_id: "master_key".into(),
                    key_version: None,
                    context: CiphertextContext::new(
                        EncryptionPurpose::ApplicationData,
                        "operator-test",
                    ),
                    ciphertext: Vec::new(),
                },
                Arc::clone(&state),
                HsmPeerRole::Operator,
            )
            .await,
            HsmResponse::Error { code: 403, .. }
        ));
        assert!(!state.read().await.initialized);
    }

    fn csr_requesting_ca_capability() -> Vec<u8> {
        use p256::ecdsa::SigningKey;
        use p256::ecdsa::signature::DigestSigner;
        use p256::pkcs8::EncodePublicKey;
        use sha2::Digest;
        use sha2::Sha256;
        use yasna::models::ObjectIdentifier;

        let signing_key = SigningKey::from_bytes(&[7u8; 32]).expect("P-256 test key");
        let subject_der = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_set(|writer| {
                    writer.next().write_sequence(|writer| {
                        writer
                            .next()
                            .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 4, 3]));
                        writer.next().write_utf8_string("spire-ca-request");
                    });
                });
            });
        });
        let public_key_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("SPKI serialization");
        let basic_constraints_der = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| writer.next().write_bool(true));
        });
        let attribute_der = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_oid(&ObjectIdentifier::from_slice(&[
                    1, 2, 840, 113549, 1, 9, 14,
                ]));
                writer.next().write_set(|writer| {
                    writer.next().write_sequence(|writer| {
                        writer.next().write_sequence(|writer| {
                            writer
                                .next()
                                .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 29, 19]));
                            writer.next().write_bytes(&basic_constraints_der);
                        });
                    });
                });
            });
        });
        let certification_request_info = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_u8(0);
                writer.next().write_der(&subject_der);
                writer.next().write_der(public_key_der.as_bytes());
                writer
                    .next()
                    .write_tagged(yasna::Tag::context(0), |writer| {
                        writer.write_set(|writer| writer.next().write_der(&attribute_der));
                    });
            });
        });
        let mut digest = Sha256::new();
        digest.update(&certification_request_info);
        let signature = signing_key.sign_digest(digest).to_der();
        yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_der(&certification_request_info);
                writer.next().write_sequence(|writer| {
                    writer
                        .next()
                        .write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]));
                });
                writer
                    .next()
                    .write_bitvec_bytes(signature.as_bytes(), signature.as_bytes().len() * 8);
            });
        })
    }

    fn test_ciphertext_context() -> CiphertextContext {
        CiphertextContext::new(EncryptionPurpose::ApplicationData, "vhsm-test")
    }

    #[test]
    fn decrypted_response_payload_is_scrubbed_after_serialization() {
        let mut response = HsmResponse::Decrypted {
            plaintext: b"sensitive plaintext".to_vec(),
            key_version: 3,
        };
        let serialized = serde_json::to_vec(&response).unwrap();
        let decoded: HsmResponse = serde_json::from_slice(&serialized).unwrap();
        kms_core::hsm::protocol::zeroize_sensitive_response(&mut response);

        assert!(matches!(
            decoded,
            HsmResponse::Decrypted { plaintext, key_version: 3 }
                if plaintext == b"sensitive plaintext"
        ));
        match response {
            HsmResponse::Decrypted { plaintext, .. } => {
                assert!(plaintext.iter().all(|byte| *byte == 0));
            }
            _ => unreachable!("response variant remains Decrypted"),
        }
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
    async fn loading_keyring_cannot_replace_a_prepared_activation() {
        let state = Arc::new(RwLock::new(VhsmState::new()));
        let (activation_manifest, _, shares) =
            run_ceremony(state.clone(), None, Vec::new(), false).await;
        {
            let mut guard = state.write().await;
            guard.prepared_keyring = Some(crate::state::PreparedMasterKeyring {
                active_key_version: activation_manifest.active_version.unwrap(),
                active_key: Zeroizing::new(vec![9u8; 32]),
                retired_keys: Default::default(),
                pending_keys: Default::default(),
                manifest: activation_manifest.clone(),
            });
            guard.initialized = false;
        }
        let prior_manifest = state.read().await.keyring_manifest.clone();

        let response = handle_request(
            HsmRequest::LoadMasterKeyring {
                manifest: activation_manifest,
                versions: shares,
            },
            state.clone(),
        )
        .await;
        assert!(matches!(response, HsmResponse::Error { code: 409, .. }));
        let guard = state.read().await;
        assert!(guard.prepared_keyring.is_some());
        assert_eq!(guard.keyring_manifest, prior_manifest);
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
            let not_after_unix = time::OffsetDateTime::now_utc().unix_timestamp() + 86_400;
            let generated = handle_request(
                HsmRequest::InitRootCa {
                    ca_tag: ca_tag.into(),
                    common_name: format!("kms-root-ca-{ca_tag}"),
                    not_after_unix,
                    algorithm: "ECDSA_P256".into(),
                },
                state.clone(),
            )
            .await;
            let (encrypted_private_key, certificate_pem) = match generated {
                HsmResponse::RootCaKeyGenerated {
                    encrypted_private_key,
                    certificate_pem: Some(certificate_pem),
                    ..
                } => (encrypted_private_key, certificate_pem),
                other => panic!("unexpected Root CA generation response: {other:?}"),
            };

            assert!(matches!(
                handle_request(
                    HsmRequest::LoadRootCa {
                        ca_tag: ca_tag.into(),
                        encrypted_private_key: encrypted_private_key.clone(),
                        certificate_pem: certificate_pem.clone(),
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
                        certificate_pem,
                    },
                    state.clone(),
                )
                .await,
                HsmResponse::Error { code: 422, .. }
            ));
            assert!(state.read().await.active_ca_keys.contains_key(ca_tag));
        }
    }

    #[test]
    fn intermediate_certificate_preserves_approved_csr_fields_and_verifies() {
        use x509_parser::extensions::GeneralName;
        use x509_parser::prelude::FromDer;

        let now = time::OffsetDateTime::now_utc();
        let (root_private_key, _, root_pem) = super::build_root_ca_certificate_pem(
            "root",
            "ignored",
            (now + time::Duration::days(365)).unix_timestamp(),
        )
        .expect("Root CA generation");
        let csr_der = ca_csr("spire-server", Some("spiffe://example.org/spire/server"));
        let csr = x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der)
            .expect("parse CSR")
            .1;

        let issued_pem =
            super::build_and_sign_certificate(&root_private_key, &csr_der, &root_pem, 3600)
                .expect("issue intermediate");
        let issued_der = super::parse_pem_to_der(&issued_pem).expect("issued DER");
        let (_, issued) = x509_parser::certificate::X509Certificate::from_der(&issued_der)
            .expect("parse issued certificate");
        let root_der = super::parse_pem_to_der(&root_pem).expect("root DER");
        let (_, root) = x509_parser::certificate::X509Certificate::from_der(&root_der)
            .expect("parse root certificate");

        assert_eq!(
            issued.subject().as_raw(),
            csr.certification_request_info.subject.as_raw()
        );
        assert_eq!(
            issued.tbs_certificate.subject_pki.raw,
            csr.certification_request_info.subject_pki.raw
        );
        assert_eq!(issued.issuer(), root.subject());
        assert!(
            issued
                .verify_signature(Some(&root.tbs_certificate.subject_pki))
                .is_ok()
        );
        assert!(issued.is_ca());
        assert!(
            issued
                .basic_constraints()
                .expect("basicConstraints parse")
                .expect("basicConstraints present")
                .value
                .ca
        );
        assert!(
            issued
                .key_usage()
                .expect("keyUsage parse")
                .expect("keyUsage present")
                .value
                .key_cert_sign()
        );
        let san = issued
            .subject_alternative_name()
            .expect("SAN parse")
            .expect("SAN present");
        assert!(san.value.general_names.iter().any(|name| matches!(
            name,
            GeneralName::URI(uri) if *uri == "spiffe://example.org/spire/server"
        )));
        assert!(issued.validity().not_after.timestamp() <= now.unix_timestamp() + 3600);
    }

    #[test]
    fn intermediate_signing_rejects_bad_signature_ca_extensions_and_non_spiffe_san() {
        let now = time::OffsetDateTime::now_utc();
        let (root_private_key, _, root_pem) = super::build_root_ca_certificate_pem(
            "root",
            "ignored",
            (now + time::Duration::days(365)).unix_timestamp(),
        )
        .expect("Root CA generation");

        let mut invalid_signature = ca_csr("spire-server", None);
        let last = invalid_signature.len() - 1;
        invalid_signature[last] ^= 1;
        assert!(
            super::build_and_sign_certificate(
                &root_private_key,
                &invalid_signature,
                &root_pem,
                3600
            )
            .is_err()
        );

        let ca_request = csr_requesting_ca_capability();
        assert!(
            super::build_and_sign_certificate(&root_private_key, &ca_request, &root_pem, 3600)
                .is_err()
        );

        let dns_san_csr = ca_csr("spire-server", Some("not-a-spiffe-id"));
        assert!(
            super::build_and_sign_certificate(&root_private_key, &dns_san_csr, &root_pem, 3600)
                .is_err()
        );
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
