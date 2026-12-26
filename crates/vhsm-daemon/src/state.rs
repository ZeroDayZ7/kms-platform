use kms_core::keyring_manifest::KeyringManifest;
use std::collections::BTreeMap;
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

#[cfg(any(unix, test))]
pub struct PendingMasterKey {
    pub key: Zeroizing<Vec<u8>>,
    pub ceremony_id: uuid::Uuid,
    pub threshold: u8,
    pub total_shares: u8,
    pub verified: bool,
}

#[cfg(any(unix, test))]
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
    #[cfg(any(unix, test))]
    pub pending_master_keys: BTreeMap<u32, PendingMasterKey>,
    pub keyring_manifest: Option<KeyringManifest>,
    #[cfg(any(unix, test))]
    pub prepared_keyring: Option<PreparedMasterKeyring>,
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
            #[cfg(any(unix, test))]
            pending_master_keys: BTreeMap::new(),
            keyring_manifest: None,
            #[cfg(any(unix, test))]
            prepared_keyring: None,
            active_ca_keys: std::collections::HashMap::new(),
        }
    }

    pub fn lifecycle_state(&self) -> VhsmLifecycleState {
        if self.initialized && self.master_key.is_some() {
            VhsmLifecycleState::Unsealed
        } else if self.master_key.is_some() {
            VhsmLifecycleState::KeyringRestored
        } else if self.has_pending_master_keys() {
            VhsmLifecycleState::InitializationReceived
        } else {
            VhsmLifecycleState::WaitingForInitialization
        }
    }

    #[cfg(any(unix, test))]
    fn has_pending_master_keys(&self) -> bool {
        !self.pending_master_keys.is_empty()
    }

    #[cfg(not(any(unix, test)))]
    const fn has_pending_master_keys(&self) -> bool {
        false
    }

    /// Bezpieczne czyszczenie klucza w pamięci RAM
    //#region zeroize_key
    pub fn zeroize_key(&mut self) {
        let had_keyring = self.master_key.is_some() || !self.retired_master_keys.is_empty();
        #[cfg(any(unix, test))]
        let had_pending_keys = !self.pending_master_keys.is_empty();
        #[cfg(not(any(unix, test)))]
        let had_pending_keys = false;
        if let Some(mut key) = self.master_key.take() {
            key.zeroize();
        }
        for key in self.retired_master_keys.values_mut() {
            key.zeroize();
        }
        self.retired_master_keys.clear();
        #[cfg(any(unix, test))]
        {
            for pending in self.pending_master_keys.values_mut() {
                pending.key.zeroize();
            }
            self.pending_master_keys.clear();
            self.prepared_keyring = None;
        }
        self.keyring_manifest = None;
        self.initialized = false;
        self.active_key_version = 0;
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
