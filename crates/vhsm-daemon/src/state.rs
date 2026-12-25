use kms_core::keyring_manifest::KeyringManifest;
use std::collections::BTreeMap;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhsmLifecycleState {
    WaitingForInitialization,
    InitializationReceived,
    KeyringRestored,
    Unsealed,
}

impl VhsmLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitingForInitialization => "WAITING_FOR_INITIALIZATION",
            Self::InitializationReceived => "INITIALIZATION_RECEIVED",
            Self::KeyringRestored => "KEYRING_RESTORED_AWAITING_AUTHORIZATION",
            Self::Unsealed => "UNSEALED",
        }
    }
}

#[allow(dead_code)]
pub struct PendingMasterKey {
    pub key: Zeroizing<Vec<u8>>,
    pub ceremony_id: uuid::Uuid,
    pub threshold: u8,
    pub total_shares: u8,
    pub verified: bool,
}

#[allow(dead_code)]
pub struct PreparedMasterKeyring {
    pub active_key_version: u32,
    pub active_key: Zeroizing<Vec<u8>>,
    pub retired_keys: BTreeMap<u32, Zeroizing<Vec<u8>>>,
    pub pending_keys: BTreeMap<u32, PendingMasterKey>,
    pub manifest: KeyringManifest,
}

pub struct VhsmState {
    pub initialized: bool,
    pub active_key_version: u32,
    /// Active master key; retired versions remain in `retired_master_keys` until explicit removal.
    pub master_key: Option<Zeroizing<Vec<u8>>>,
    pub retired_master_keys: BTreeMap<u32, Zeroizing<Vec<u8>>>,
    pub pending_master_keys: BTreeMap<u32, PendingMasterKey>,
    pub keyring_manifest: Option<KeyringManifest>,
    #[allow(dead_code)]
    pub prepared_keyring: Option<PreparedMasterKeyring>,
    pub unseal_started_at: Option<Instant>,
    /// Map of loaded CA private keys held encrypted in RAM (Zeroizing) keyed by ca_tag
    pub active_ca_keys: std::collections::HashMap<String, Zeroizing<Vec<u8>>>,
}

impl VhsmState {
    //#region new
    pub fn new() -> Self {
        Self {
            initialized: false,
            active_key_version: 0,
            master_key: None,
            retired_master_keys: BTreeMap::new(),
            pending_master_keys: BTreeMap::new(),
            keyring_manifest: None,
            prepared_keyring: None,
            unseal_started_at: None,
            active_ca_keys: std::collections::HashMap::new(),
        }
    }

    pub fn lifecycle_state(&self) -> VhsmLifecycleState {
        if self.initialized && self.master_key.is_some() {
            VhsmLifecycleState::Unsealed
        } else if self.master_key.is_some() {
            VhsmLifecycleState::KeyringRestored
        } else if !self.pending_master_keys.is_empty() {
            VhsmLifecycleState::InitializationReceived
        } else {
            VhsmLifecycleState::WaitingForInitialization
        }
    }

    /// Rozpoczyna stoper 15 minut dla procedury Unseal (jeśli jeszcze nie ruszył)
    #[allow(dead_code)]
    //#region start_unseal_timer
    pub fn start_unseal_timer(&mut self) {
        if self.unseal_started_at.is_none() {
            self.unseal_started_at = Some(Instant::now());
        }
    }

    /// Anuluje stoper Unsealu po pomyślnym odblokowaniu vHSM
    #[allow(dead_code)]
    //#region cancel_unseal_timer
    pub fn cancel_unseal_timer(&mut self) {
        self.unseal_started_at = None;
    }

    /// Bezpieczne czyszczenie klucza w pamięci RAM
    //#region zeroize_key
    pub fn zeroize_key(&mut self) {
        let had_keyring = self.master_key.is_some() || !self.retired_master_keys.is_empty();
        let had_pending_keys = !self.pending_master_keys.is_empty();
        if let Some(mut key) = self.master_key.take() {
            key.zeroize();
        }
        for key in self.retired_master_keys.values_mut() {
            key.zeroize();
        }
        self.retired_master_keys.clear();
        for pending in self.pending_master_keys.values_mut() {
            pending.key.zeroize();
        }
        self.pending_master_keys.clear();
        self.prepared_keyring = None;
        self.keyring_manifest = None;
        self.initialized = false;
        self.active_key_version = 0;
        self.unseal_started_at = None;
        // zeroize loaded CA keys
        for (_k, mut v) in self.active_ca_keys.drain() {
            v.zeroize();
        }
        if had_keyring || had_pending_keys {
            tracing::warn!(
                state = "SEALED",
                "vHSM key material was cleared from memory"
            );
        }
    }

    #[cfg(any(unix, test))]
    pub fn master_key_for_version(&self, version: u32) -> Option<&Zeroizing<Vec<u8>>> {
        if version == self.active_key_version {
            self.master_key.as_ref()
        } else {
            self.retired_master_keys.get(&version)
        }
    }
}

impl Default for VhsmState {
    //#region default
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VhsmState {
    //#region drop
    fn drop(&mut self) {
        self.zeroize_key();
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::{PendingMasterKey, VhsmLifecycleState, VhsmState};
    use zeroize::Zeroizing;

    #[test]
    fn lifecycle_state_reflects_existing_authoritative_state() {
        let mut state = VhsmState::new();
        assert_eq!(
            state.lifecycle_state(),
            VhsmLifecycleState::WaitingForInitialization
        );

        state.pending_master_keys.insert(
            1,
            PendingMasterKey {
                key: Zeroizing::new(vec![0u8; 32]),
                ceremony_id: uuid::Uuid::now_v7(),
                threshold: 3,
                total_shares: 5,
                verified: false,
            },
        );
        assert_eq!(
            state.lifecycle_state(),
            VhsmLifecycleState::InitializationReceived
        );

        state.pending_master_keys.clear();
        state.master_key = Some(Zeroizing::new(vec![0u8; 32]));
        assert_eq!(state.lifecycle_state(), VhsmLifecycleState::KeyringRestored);

        state.initialized = true;
        assert_eq!(state.lifecycle_state(), VhsmLifecycleState::Unsealed);
        state.initialized = false;
        state.master_key = None;
        assert_eq!(
            state.lifecycle_state(),
            VhsmLifecycleState::WaitingForInitialization
        );
    }
}
