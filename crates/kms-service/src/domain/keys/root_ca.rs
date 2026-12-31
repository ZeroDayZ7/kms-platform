use chrono::{DateTime, Utc};
use x509_parser::{extensions::ParsedExtension, prelude::FromDer};

use super::repository::RootCaRecord;

pub fn is_valid_ca_tag(ca_tag: &str) -> bool {
    !ca_tag.is_empty()
        && ca_tag.len() <= 128
        && ca_tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && ca_tag != "."
        && ca_tag != ".."
}

/// Validates the persisted Root CA record against the actual signed X.509 certificate.
/// The result is derived only after all stored metadata matches the certificate.
pub fn validate_root_ca_record(record: &RootCaRecord) -> Result<(), String> {
    if !record.status.eq_ignore_ascii_case("ACTIVE") {
        return Err("Root CA record is not ACTIVE".into());
    }
    if record.algorithm != "ECDSA_P256" {
        return Err("Root CA record has an unsupported algorithm".into());
    }

    let (certificate_serial, certificate_expiry) = inspect_root_ca_certificate(
        &record.ca_tag,
        &record.algorithm,
        &record.public_key,
        &record.certificate_pem,
    )?;
    if certificate_serial != record.serial_number {
        return Err("Root CA serial metadata does not match the certificate".into());
    }
    let stored_expiry = record
        .expires_at
        .ok_or_else(|| "Root CA record has no expiration metadata".to_string())?;
    if certificate_expiry.timestamp() != stored_expiry.timestamp() {
        return Err("Root CA expiration metadata does not match the certificate".into());
    }
    Ok(())
}

pub fn inspect_root_ca_certificate(
    ca_tag: &str,
    algorithm: &str,
    public_key: &[u8],
    certificate_pem: &str,
) -> Result<(String, DateTime<Utc>), String> {
    if !is_valid_ca_tag(ca_tag) {
        return Err("Root CA tag is invalid".into());
    }
    if algorithm != "ECDSA_P256" {
        return Err("Root CA certificate algorithm is unsupported".into());
    }

    let mut blocks = pem::parse_many(certificate_pem)
        .map_err(|error| format!("Root CA certificate PEM is invalid: {error}"))?;
    if blocks.len() != 1 {
        return Err("Root CA PEM must contain exactly one certificate".into());
    }
    let block = blocks.remove(0);
    if block.tag() != "CERTIFICATE" {
        return Err("Root CA PEM block is not a CERTIFICATE".into());
    }
    let (remaining, certificate) =
        x509_parser::certificate::X509Certificate::from_der(block.contents())
            .map_err(|error| format!("Root CA certificate DER is invalid: {error}"))?;
    if !remaining.is_empty() {
        return Err("Root CA certificate has trailing DER data".into());
    }

    if certificate.subject() != certificate.issuer() {
        return Err("Root CA certificate is not self-issued".into());
    }
    let subject_key = &certificate.tbs_certificate.subject_pki;
    if certificate.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.2"
        || subject_key.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
        || subject_key
            .algorithm
            .parameters
            .as_ref()
            .is_none_or(|parameters| {
                parameters.as_bytes() != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
            })
        || subject_key.subject_public_key.data.len() != 65
        || subject_key.subject_public_key.data[0] != 0x04
    {
        return Err("Root CA certificate does not use ECDSA P-256 with SHA-256".into());
    }
    let expected_cn = format!("kms-root-ca-{ca_tag}");
    let common_names: Vec<_> = certificate.subject().iter_common_name().collect();
    if common_names.len() != 1
        || common_names[0]
            .as_str()
            .map_err(|_| "Root CA common name is not valid UTF-8")?
            != expected_cn
    {
        return Err("Root CA certificate subject does not match its CA tag".into());
    }

    if !certificate.is_ca() {
        return Err("Root CA certificate does not grant CA capability".into());
    }
    let basic_constraints = certificate
        .basic_constraints()
        .map_err(|error| format!("Root CA basicConstraints is invalid: {error}"))?
        .ok_or_else(|| "Root CA certificate has no basicConstraints".to_string())?;
    if !basic_constraints.value.ca {
        return Err("Root CA basicConstraints CA flag is false".into());
    }
    let key_usage = certificate
        .key_usage()
        .map_err(|error| format!("Root CA keyUsage is invalid: {error}"))?
        .ok_or_else(|| "Root CA certificate has no keyUsage".to_string())?;
    if !key_usage.value.key_cert_sign() || !key_usage.value.crl_sign() {
        return Err("Root CA keyUsage does not permit certificate and CRL signing".into());
    }
    certificate
        .extensions_map()
        .map_err(|error| format!("Root CA has duplicate or invalid extensions: {error}"))?;
    if certificate.extensions().iter().any(|extension| {
        matches!(
            extension.parsed_extension(),
            ParsedExtension::ParseError { .. }
        ) || (extension.critical
            && matches!(
                extension.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. }
            ))
    }) {
        return Err("Root CA contains an invalid or unsupported critical extension".into());
    }

    let certificate_public_key = certificate.public_key().subject_public_key.data.as_ref();
    if certificate_public_key != public_key {
        return Err("Root CA public key does not match the persisted public key".into());
    }
    if certificate.verify_signature(None).is_err() {
        return Err("Root CA self-signature verification failed".into());
    }

    let certificate_not_before =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_before.timestamp(), 0)
            .ok_or_else(|| "Root CA certificate start time is out of range".to_string())?;
    if certificate_not_before > Utc::now() {
        return Err("Root CA certificate is not yet valid".into());
    }
    let certificate_expiry =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .ok_or_else(|| "Root CA certificate expiry is out of range".to_string())?;
    if certificate_expiry <= Utc::now() {
        return Err("Root CA certificate has expired".into());
    }

    Ok((certificate.raw_serial_as_string(), certificate_expiry))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_record() -> RootCaRecord {
        use rcgen::{
            BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
            KeyUsagePurpose,
        };

        let ca_tag = "root";
        let mut params = CertificateParams::new(Vec::<String>::new());
        params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "kms-root-ca-root");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(30);
        let certificate = Certificate::from_params(params).expect("test Root CA");
        let certificate_pem = certificate.serialize_pem().expect("Root CA PEM");
        let block = pem::parse(&certificate_pem).expect("parse PEM");
        let (_, parsed) =
            x509_parser::certificate::X509Certificate::from_der(block.contents()).expect("DER");

        RootCaRecord {
            id: uuid::Uuid::now_v7(),
            ca_tag: ca_tag.into(),
            algorithm: "ECDSA_P256".into(),
            public_key: parsed.public_key().subject_public_key.data.to_vec(),
            encrypted_private_key: vec![1, 2, 3],
            certificate_pem,
            serial_number: parsed.raw_serial_as_string(),
            status: "ACTIVE".into(),
            expires_at: Some(
                DateTime::<Utc>::from_timestamp(parsed.validity().not_after.timestamp(), 0)
                    .expect("certificate expiry"),
            ),
        }
    }

    #[test]
    fn rejects_empty_or_inconsistent_root_ca_record() {
        let record = RootCaRecord {
            id: uuid::Uuid::now_v7(),
            ca_tag: "root".into(),
            algorithm: "ECDSA_P256".into(),
            public_key: Vec::new(),
            encrypted_private_key: Vec::new(),
            certificate_pem: String::new(),
            serial_number: String::new(),
            status: "ACTIVE".into(),
            expires_at: None,
        };
        assert!(validate_root_ca_record(&record).is_err());
    }

    #[test]
    fn accepts_root_ca_when_certificate_and_persisted_metadata_match() {
        assert!(validate_root_ca_record(&valid_record()).is_ok());
    }

    #[test]
    fn rejects_mismatched_root_ca_metadata_and_certificate_signature() {
        let mut record = valid_record();
        record.serial_number.push('1');
        assert!(validate_root_ca_record(&record).is_err());

        let mut record = valid_record();
        record.expires_at = Some(record.expires_at.expect("expiry") + chrono::Duration::seconds(1));
        assert!(validate_root_ca_record(&record).is_err());

        let mut record = valid_record();
        record.public_key[1] ^= 1;
        assert!(validate_root_ca_record(&record).is_err());

        let mut record = valid_record();
        record.ca_tag = "other".into();
        assert!(validate_root_ca_record(&record).is_err());

        let mut record = valid_record();
        record.algorithm = "ECDSA_P384".into();
        assert!(validate_root_ca_record(&record).is_err());

        let mut record = valid_record();
        let block = pem::parse(&record.certificate_pem).expect("parse certificate");
        let mut contents = block.into_contents();
        let last = contents.len() - 1;
        contents[last] ^= 1;
        record.certificate_pem = pem::encode(&pem::Pem::new("CERTIFICATE", contents));
        assert!(validate_root_ca_record(&record).is_err());
    }
}
