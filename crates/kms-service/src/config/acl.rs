// region: Imports
use crate::domain::crypto::SecretBytes;
use crate::domain::keys::models::{KeyAlgorithm, ServiceId};
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
// endregion

fn deserialize_secret<'de, D>(deserializer: D) -> Result<SecretBytes, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    Ok(SecretBytes::new(value.into_bytes()))
}

// region: Enums & Models
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAccessLevel {
    PrivateKey,
    PublicKey,
    #[serde(alias = "SecretKey")]
    SymmetricKey,
    GenerateDataKey,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoOperation {
    Encrypt,
    Decrypt,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Hash)]
pub struct CryptoAccessRule {
    pub target_service: ServiceId,
    pub operation: CryptoOperation,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AccessRule {
    pub target_service: ServiceId,
    pub algorithm: KeyAlgorithm,
    pub access_level: KeyAccessLevel,
    #[serde(default)]
    pub preload: bool,
}

#[derive(Debug, Deserialize)]
pub struct ServiceConfig {
    #[serde(alias = "service-id")]
    pub service_id: ServiceId,
    #[serde(deserialize_with = "deserialize_secret")]
    pub secret: SecretBytes,
    pub allowed_access: Vec<AccessRule>,
    #[serde(default)]
    pub allowed_crypto: Vec<CryptoAccessRule>,
    pub allowed_actions: Option<Vec<ControlAction>>,
}

impl Clone for ServiceConfig {
    //#region clone
    fn clone(&self) -> Self {
        Self {
            service_id: self.service_id.clone(),
            secret: SecretBytes::new(self.secret.as_bytes().to_vec()),
            allowed_access: self.allowed_access.clone(),
            allowed_crypto: self.allowed_crypto.clone(),
            allowed_actions: self.allowed_actions.clone(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Hash)]
pub enum ControlAction {
    GenerateKeys,
    RotateOwnKeys,
    RotateAllKeys,
    RevokeKeys,
    #[serde(alias = "AuditVerify")]
    AuditVerify,
    #[serde(alias = "AuditRead")]
    AuditRead,
    #[serde(alias = "BootstrapImport")]
    BootstrapImport,
    RewrapKeys,
    CaInitialize,
    CaLoad,
    MasterKeyActivate,
    #[serde(alias = "CA_SIGN_INTERMEDIATE")]
    CaSignIntermediate,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct AclSettings {
    pub services: HashMap<String, ServiceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessRuleKey {
    pub caller: ServiceId,
    pub target: ServiceId,
    pub algorithm: KeyAlgorithm,
    pub access_level: KeyAccessLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PreloadKey {
    pub target: ServiceId,
    pub algorithm: KeyAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CryptoAccessRuleKey {
    pub caller: ServiceId,
    pub target: ServiceId,
    pub operation: CryptoOperation,
}

#[derive(Debug, Default, Clone)]
pub struct CompiledAcl {
    pub access: HashSet<AccessRuleKey>,
    pub crypto: HashSet<CryptoAccessRuleKey>,
    pub preload: HashSet<PreloadKey>,
    pub actions: HashMap<String, HashSet<ControlAction>>,
}

impl CompiledAcl {
    //#region is_allowed
    pub fn is_allowed(
        &self,
        caller: &ServiceId,
        target: &ServiceId,
        algorithm: KeyAlgorithm,
        requested_access: KeyAccessLevel,
    ) -> bool {
        self.access.contains(&AccessRuleKey {
            caller: caller.clone(),
            target: target.clone(),
            algorithm,
            access_level: requested_access,
        })
    }

    //#region should_preload_for
    pub fn should_preload_for(&self, target: &ServiceId, algorithm: KeyAlgorithm) -> bool {
        self.preload.contains(&PreloadKey {
            target: target.clone(),
            algorithm,
        })
    }

    pub fn is_crypto_allowed(
        &self,
        caller: &ServiceId,
        target: &ServiceId,
        operation: CryptoOperation,
    ) -> bool {
        self.crypto.contains(&CryptoAccessRuleKey {
            caller: caller.clone(),
            target: target.clone(),
            operation,
        })
    }

    //#region has_control_action
    pub fn has_control_action(&self, caller: &ServiceId, action: &ControlAction) -> bool {
        self.actions
            .get(&caller.0)
            .is_some_and(|actions| actions.contains(action))
    }
}

//#region authorize_key_access
pub fn authorize_key_access(
    policy: &CompiledAcl,
    caller: &ServiceId,
    target: &ServiceId,
    algorithm: KeyAlgorithm,
    access: KeyAccessLevel,
) -> bool {
    policy.is_allowed(caller, target, algorithm, access)
}

pub fn authorize_crypto_operation(
    policy: &CompiledAcl,
    caller: &ServiceId,
    target: &ServiceId,
    operation: CryptoOperation,
) -> bool {
    policy.is_crypto_allowed(caller, target, operation)
}

//#region authorize_control_action
pub fn authorize_control_action(
    policy: &CompiledAcl,
    caller: &ServiceId,
    action: &ControlAction,
) -> bool {
    policy.has_control_action(caller, action)
}
// endregion

// region: Implementation
impl AclSettings {
    //#region compile
    pub fn compile(&self) -> CompiledAcl {
        let mut access = HashSet::new();
        let mut crypto = HashSet::new();
        let mut preload = HashSet::new();
        let mut actions = HashMap::new();

        for service_cfg in self.services.values() {
            let service_actions = service_cfg
                .allowed_actions
                .iter()
                .flatten()
                .cloned()
                .collect::<HashSet<_>>();
            actions.insert(service_cfg.service_id.0.clone(), service_actions);

            for rule in &service_cfg.allowed_crypto {
                crypto.insert(CryptoAccessRuleKey {
                    caller: service_cfg.service_id.clone(),
                    target: rule.target_service.clone(),
                    operation: rule.operation,
                });
            }

            for rule in &service_cfg.allowed_access {
                access.insert(AccessRuleKey {
                    caller: service_cfg.service_id.clone(),
                    target: rule.target_service.clone(),
                    algorithm: rule.algorithm,
                    access_level: rule.access_level,
                });

                if rule.preload {
                    preload.insert(PreloadKey {
                        target: rule.target_service.clone(),
                        algorithm: rule.algorithm,
                    });
                }
            }
        }

        CompiledAcl {
            access,
            crypto,
            preload,
            actions,
        }
    }

    //#region is_allowed
    pub fn is_allowed(
        &self,
        caller: &ServiceId,
        target: &ServiceId,
        algorithm: KeyAlgorithm,
        requested_access: &KeyAccessLevel,
    ) -> bool {
        let Some(service_cfg) = self.services.get(&caller.0) else {
            return false;
        };

        service_cfg.allowed_access.iter().any(|rule| {
            rule.target_service == *target
                && rule.algorithm == algorithm
                && rule.access_level == *requested_access
        })
    }

    //#region should_preload_for
    pub fn should_preload_for(&self, target: &ServiceId, algorithm: KeyAlgorithm) -> bool {
        self.services.values().any(|service_cfg| {
            service_cfg.allowed_access.iter().any(|rule| {
                rule.target_service == *target && rule.algorithm == algorithm && rule.preload
            })
        })
    }

    //#region has_control_action
    pub fn has_control_action(&self, caller: &ServiceId, action: &ControlAction) -> bool {
        let Some(service_cfg) = self.services.get(&caller.0) else {
            return false;
        };

        service_cfg
            .allowed_actions
            .as_ref()
            .is_some_and(|actions| actions.contains(action))
    }
}

#[cfg(test)]
mod tests {
    use super::{AclSettings, CryptoOperation};
    use crate::domain::keys::models::ServiceId;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct AclFile {
        acl: AclSettings,
    }

    #[test]
    fn configured_crypto_grants_are_caller_target_and_operation_scoped() {
        let parsed: AclFile =
            toml::from_str(include_str!("../../config/services_acl.toml")).unwrap();
        let acl = parsed.acl.compile();

        let docs = ServiceId("citizen-docs-service".into());
        let driver_license = ServiceId("docs-driver-license".into());
        let other_resource = ServiceId("unconfigured-docs-resource".into());
        let identity = ServiceId("identity-service".into());

        assert!(acl.is_crypto_allowed(&docs, &driver_license, CryptoOperation::Encrypt));
        assert!(acl.is_crypto_allowed(&docs, &driver_license, CryptoOperation::Decrypt));
        assert!(!acl.is_crypto_allowed(&docs, &other_resource, CryptoOperation::Encrypt));
        assert!(!acl.is_crypto_allowed(&identity, &driver_license, CryptoOperation::Decrypt));
    }

    #[test]
    fn ceremony_cli_crypto_grants_are_limited_to_its_own_target() {
        let parsed: AclFile =
            toml::from_str(include_str!("../../config/services_acl.toml")).unwrap();
        let acl = parsed.acl.compile();
        let cli = ServiceId("kms-cli".into());
        let other = ServiceId("unconfigured-target".into());

        assert!(acl.is_crypto_allowed(&cli, &cli, CryptoOperation::Encrypt));
        assert!(acl.is_crypto_allowed(&cli, &cli, CryptoOperation::Decrypt));
        assert!(!acl.is_crypto_allowed(&cli, &other, CryptoOperation::Encrypt));
        assert!(!acl.is_crypto_allowed(&cli, &other, CryptoOperation::Decrypt));
    }
}
// endregion
