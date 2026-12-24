use anyhow::{Context, Result};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use tokio::{fs, io::AsyncWriteExt};
use uuid::Uuid;

// Importujemy EncryptedContainer z kms-core
use kms_core::crypto::aes::EncryptedContainer;

pub use kms_core::ceremony::ShareFileRecord;
use kms_core::keyring_manifest::KeyringManifest;

pub async fn load_keyring_manifest(dir: &Path) -> Result<Option<KeyringManifest>> {
    let path = dir.join("keyring.json");
    match fs::read(&path).await {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
            format!("Invalid keyring manifest: {}", path.display())
        })?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Cannot read {}", path.display())),
    }
}

pub async fn write_keyring_manifest(dir: &Path, manifest: &KeyringManifest) -> Result<PathBuf> {
    write_keyring_manifest_named(dir, "keyring.json", manifest).await
}

pub async fn write_activation_manifest(dir: &Path, manifest: &KeyringManifest) -> Result<PathBuf> {
    write_keyring_manifest_named(dir, "keyring-activation.json", manifest).await
}

async fn write_keyring_manifest_named(
    dir: &Path,
    file_name: &str,
    manifest: &KeyringManifest,
) -> Result<PathBuf> {
    fs::create_dir_all(dir).await?;
    let target = dir.join(file_name);
    let bytes = serde_json::to_vec_pretty(manifest)?;
    let directory = dir.to_path_buf();
    let target_for_blocking = target.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::Write;
        let mut temp = tempfile::NamedTempFile::new_in(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(&target_for_blocking)
            .map_err(|error| error.error)?;
        #[cfg(unix)]
        std::fs::File::open(&directory)?.sync_all()?;
        Ok(())
    })
    .await??;
    Ok(target)
}

//#region compute_sha256_hex
pub fn compute_sha256_hex(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    format!("{:x}", hasher.finalize())
}

//#region write_share_file
pub async fn write_share_file(
    dir: &Path,
    master_key_version: u32,
    ceremony_id: Uuid,
    index: u8,
    threshold: u8,
    total_shares: u8,
    container: EncryptedContainer,
) -> Result<PathBuf> {
    let file_path = dir.join(format!(
        "master_key_v{master_key_version}_share_{index}.json"
    ));
    let created_at = Utc::now();

    let container_json = serde_json::to_string(&container)?;
    let sha256 = compute_share_record_sha256(
        master_key_version,
        ceremony_id,
        index,
        threshold,
        total_shares,
        &container_json,
    );

    let record = ShareFileRecord {
        master_key_version,
        ceremony_id,
        index,
        threshold,
        total_shares,
        container,
        share_sha256: sha256,
        created_at,
    };

    let json = serde_json::to_string_pretty(&record)?;
    let temp_path = dir.join(format!(".share-{}.tmp", Uuid::new_v4()));
    let write_result = async {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temp_path).await?;
        file.write_all(json.as_bytes()).await?;
        file.sync_all().await?;
        fs::hard_link(&temp_path, &file_path).await?;
        fs::remove_file(&temp_path).await?;
        Ok::<(), std::io::Error>(())
    }
    .await;
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path).await;
        return Err(error).with_context(|| {
            format!(
                "Failed to atomically write share file {}",
                file_path.display()
            )
        });
    }

    Ok(file_path)
}

#[allow(dead_code)]
//#region load_share_directory
pub async fn load_share_directory(dir: &Path) -> Result<Vec<ShareFileRecord>> {
    let mut records = Vec::new();
    let mut entries = fs::read_dir(dir).await?;

    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if !path.is_file()
            || path.extension().and_then(|v| v.to_str()) != Some("json")
            || !path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("master_key_v") && name.contains("_share_"))
        {
            continue;
        }

        let content = fs::read_to_string(&path).await?;
        let record: ShareFileRecord = serde_json::from_str(&content)
            .with_context(|| format!("Uszkodzona struktura JSON w pliku: {}", path.display()))?;

        // --- WERYFIKACJA HASHA SHA-256 ---
        validate_share_record(&record).with_context(|| {
            format!(
                "Share record failed integrity validation: {}",
                path.display()
            )
        })?;

        records.push(record);
    }

    Ok(records)
}

pub fn validate_share_record(record: &ShareFileRecord) -> Result<()> {
    let container_json = serde_json::to_string(&record.container)?;
    let expected_sha256 = compute_share_record_sha256(
        record.master_key_version,
        record.ceremony_id,
        record.index,
        record.threshold,
        record.total_shares,
        &container_json,
    );
    let record_bytes = record.share_sha256.as_bytes();
    let expected_bytes = expected_sha256.as_bytes();
    if record_bytes.len() != expected_bytes.len()
        || record_bytes.ct_eq(expected_bytes).unwrap_u8() == 0
    {
        anyhow::bail!("Share record checksum mismatch");
    }
    Ok(())
}

fn compute_share_record_sha256(
    master_key_version: u32,
    ceremony_id: Uuid,
    index: u8,
    threshold: u8,
    total_shares: u8,
    container_json: &str,
) -> String {
    compute_sha256_hex(&format!(
        "{master_key_version}:{ceremony_id}:{index}:{threshold}:{total_shares}:{container_json}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use subtle::ConstantTimeEq;

    fn test_container(ciphertext: &str) -> EncryptedContainer {
        EncryptedContainer {
            salt: "salt".into(),
            nonce: "nonce".into(),
            ciphertext: ciphertext.into(),
        }
    }

    #[test]
    fn constant_time_compare_behaves() {
        let a = "abcdef0123456789".to_string();
        let b = "abcdef0123456789".to_string();
        let c = "abcdef0123456780".to_string();

        assert_eq!(a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8(), 1u8);
        assert_eq!(a.as_bytes().ct_eq(c.as_bytes()).unwrap_u8(), 0u8);
    }

    #[tokio::test]
    async fn share_write_is_atomic_non_overwriting_and_readback_verified() {
        let directory = tempfile::tempdir().expect("temp directory");
        let ceremony_id = Uuid::now_v7();
        let path = write_share_file(
            directory.path(),
            1,
            ceremony_id,
            1,
            2,
            3,
            test_container("first"),
        )
        .await
        .expect("write first share");
        let original = fs::read(&path).await.expect("read written share");
        let duplicate = write_share_file(
            directory.path(),
            1,
            ceremony_id,
            1,
            2,
            3,
            test_container("replacement"),
        )
        .await;
        assert!(duplicate.is_err());
        assert_eq!(fs::read(&path).await.expect("read original"), original);
        let loaded = load_share_directory(directory.path())
            .await
            .expect("validated readback");
        assert_eq!(loaded.len(), 1);

        let mut record: ShareFileRecord = serde_json::from_slice(&original).expect("record JSON");
        record.container.ciphertext = "tampered".into();
        assert!(validate_share_record(&record).is_err());
    }

    #[tokio::test]
    async fn keyring_manifest_replacement_is_atomic_and_persisted() {
        let directory = tempfile::tempdir().expect("temp directory");
        let mut manifest = KeyringManifest {
            format_version: 1,
            keyring_id: Uuid::now_v7(),
            generation: 1,
            active_version: None,
            versions: Vec::new(),
            integrity: None,
        };
        write_keyring_manifest(directory.path(), &manifest)
            .await
            .expect("write first manifest");
        manifest.generation = 2;
        write_keyring_manifest(directory.path(), &manifest)
            .await
            .expect("replace manifest");
        let loaded = load_keyring_manifest(directory.path())
            .await
            .expect("read manifest")
            .expect("manifest exists");
        assert_eq!(loaded.generation, 2);
    }
}
