pub mod audit;
pub mod credential_provisioning;
pub mod keys;
pub mod root_ca;

pub use audit::PgAuditRepository;
pub use credential_provisioning::PgCredentialProvisioningRepository;
pub use keys::PgKeyRepository;
pub use root_ca::PgRootCaRepository;

use crate::errors::{AppError, AppResult};
use kms_db::{PgPool, connect};

pub async fn init_postgres(db_set: &crate::config::DatabaseConfig) -> AppResult<PgPool> {
    connect(db_set)
        .await
        .map_err(|err| AppError::ConfigError(format!("Błędne połączenie z PostgreSQL: {}", err)))
}
