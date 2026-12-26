pub mod audit;
pub mod ceremony;
pub mod crypto;
pub mod hsm;
pub mod keyring_manifest;

#[cfg(test)]
mod tests {
    #[test]
    //#region sanity
    fn sanity() {
        // basic compile-time check for modules
        let _ = crate::crypto::keys::KEY_SIZE;
    }
}
