// src/domain/keys/repository.rs
use crate::{
    domain::keys::models::{KeyAlgorithm, KeyPairEntity, KeyStatus, ServiceId},
    errors::AppResult,
};

use chrono::DateTime;
use chrono::Utc;
use uuid::Uuid;

use crate::domain::audit::models::AuditLog;
use crate::domain::crypto::EncryptedEnvelope;

#[derive(Debug, Clone)]
pub struct RootCaRegistration {
    pub id: Uuid,
    pub ca_tag: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub encrypted_private_key: Vec<u8>,
    pub certificate_pem: String,
    pub serial_number: String,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct RootCaRecord {
    pub id: Uuid,
    pub ca_tag: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub encrypted_private_key: Vec<u8>,
    pub certificate_pem: String,
    pub serial_number: String,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Persistence operations required by Root CA initialization and loading.
/// Implementations keep the CA row and its creation audit event atomic.
pub trait RootCaRepository: Send + Sync {
    fn exists_by_tag(
        &self,
        ca_tag: &str,
    ) -> impl std::future::Future<Output = AppResult<bool>> + Send;

    fn active_by_tag(
        &self,
        ca_tag: &str,
    ) -> impl std::future::Future<Output = AppResult<Option<RootCaRecord>>> + Send;

    fn create_with_audit(
        &self,
        registration: RootCaRegistration,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<()>> + Send;
}

pub trait KeyRepository: Send + Sync {
    fn get_authoritative_master_key_version(
        &self,
    ) -> impl std::future::Future<Output = AppResult<i32>> + Send;

    fn save_key_with_audit(
        &self,
        key: &KeyPairEntity,
        revoke_existing: bool,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<()>> + Send;
    //#region get_active_key
    fn get_active_key(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
    ) -> impl std::future::Future<Output = AppResult<Option<KeyPairEntity>>> + Send;
    //#region get_key_by_version
    fn get_key_by_version(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
        version: u32,
    ) -> impl std::future::Future<Output = AppResult<Option<KeyPairEntity>>> + Send;
    //#region get_all_active_public_keys
    fn get_all_active_public_keys(
        &self,
    ) -> impl std::future::Future<Output = AppResult<Vec<KeyPairEntity>>> + Send;
    //#region get_all_active_keys
    fn get_all_active_keys(
        &self,
    ) -> impl std::future::Future<Output = AppResult<Vec<KeyPairEntity>>> + Send;
    fn update_key_status_with_audit(
        &self,
        key_id: &Uuid,
        status: KeyStatus,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<()>> + Send;

    //#region rotate_active_key
    fn rotate_active_key(
        &self,
        service_id: &ServiceId,
        algorithm: KeyAlgorithm,
        new_key: &crate::domain::keys::models::KeyPairEntity,
        deprecated_until: Option<DateTime<Utc>>,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<bool>> + Send;

    //#region get_deprecated_keys_expired
    fn get_deprecated_keys_expired(
        &self,
        now: DateTime<Utc>,
    ) -> impl std::future::Future<Output = AppResult<Vec<KeyPairEntity>>> + Send;

    //#region get_active_or_valid_deprecated_key
    fn get_active_or_valid_deprecated_key(
        &self,
        service_id: &ServiceId,
        algo: KeyAlgorithm,
        now: DateTime<Utc>,
    ) -> impl std::future::Future<Output = AppResult<Option<KeyPairEntity>>> + Send;

    //#region get_all_keys
    fn get_all_keys(
        &self,
    ) -> impl std::future::Future<Output = AppResult<Vec<KeyPairEntity>>> + Send;
}

#[derive(Debug, Clone)]
pub struct RewrapKeyUpdate {
    pub id: Uuid,
    pub expected_master_key_version: i32,
    pub expected_ciphertext: Vec<u8>,
    pub encrypted: EncryptedEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewrapJobClaim {
    Acquired {
        last_key_id: Option<Uuid>,
        processed_count: u64,
    },
    Completed {
        processed_count: u64,
    },
    Busy,
}

pub trait RewrapRepository: Send + Sync {
    fn claim_rewrap_job(
        &self,
        target_master_version: i32,
        owner: Uuid,
        caller_service: &ServiceId,
        operation_id: Uuid,
    ) -> impl std::future::Future<Output = AppResult<RewrapJobClaim>> + Send;

    fn renew_rewrap_lease(
        &self,
        target_master_version: i32,
        owner: Uuid,
    ) -> impl std::future::Future<Output = AppResult<bool>> + Send;

    fn get_rewrap_batch(
        &self,
        target_master_version: i32,
        after_id: Option<Uuid>,
        limit: usize,
    ) -> impl std::future::Future<Output = AppResult<Vec<KeyPairEntity>>> + Send;

    fn commit_rewrap_batch(
        &self,
        target_master_version: i32,
        owner: Uuid,
        last_key_id: Uuid,
        updates: Vec<RewrapKeyUpdate>,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<usize>> + Send;

    fn finish_or_restart_rewrap(
        &self,
        target_master_version: i32,
        owner: Uuid,
        audit: AuditLog,
    ) -> impl std::future::Future<Output = AppResult<bool>> + Send;

    fn release_rewrap_lease(
        &self,
        target_master_version: i32,
        owner: Uuid,
    ) -> impl std::future::Future<Output = AppResult<()>> + Send;
}
