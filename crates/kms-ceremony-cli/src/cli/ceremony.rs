use anyhow::{Context, Result, bail};
use dialoguer::Password;
use std::path::PathBuf;
use tokio::fs;
use zeroize::Zeroizing;

use kms_core::crypto::aes::encrypt_bytes_with_password;
use kms_core::hsm::client::send_hsm_request;
use kms_core::hsm::protocol::{HsmRequest, HsmResponse};

use crate::storage::files::write_share_file;

pub async fn handle_interactive_ceremony(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
) -> Result<()> {
    handle_master_key_ceremony(socket_path, shares_count, threshold, output_dir, false).await
}

pub async fn handle_rotate_master_key(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
) -> Result<()> {
    handle_master_key_ceremony(socket_path, shares_count, threshold, output_dir, true).await
}

async fn handle_master_key_ceremony(
    socket_path: String,
    shares_count: u8,
    threshold: u8,
    output_dir: PathBuf,
    rotate: bool,
) -> Result<()> {
    if shares_count == 0 || threshold == 0 {
        bail!("Liczba udziałów i próg muszą być większe od zera.");
    }
    if threshold > shares_count {
        bail!("Próg nie może być większy niż całkowita liczba udziałów.");
    }

    println!("[INFO] Łączenie z vHSM ({socket_path}) w celu wygenerowania Master Key...");

    let request = if rotate {
        HsmRequest::GenerateMasterKeyVersion {
            threshold,
            total_shares: shares_count,
        }
    } else {
        HsmRequest::GenerateCeremony {
            threshold,
            total_shares: shares_count,
        }
    };

    let response = send_hsm_request(&socket_path, &request, None)
        .await
        .context("Nie udało się połączyć z daemonem vHSM")?;

    let (master_key_version, raw_shares) = match response {
        HsmResponse::CeremonyGenerated { version, shares }
        | HsmResponse::MasterKeyVersionGenerated { version, shares } => (version, shares),
        HsmResponse::Error { code, message } => bail!("Błąd HSM [{code}]: {message}"),
        _ => bail!("Otrzymano nieoczekiwaną odpowiedź z vHSM"),
    };

    fs::create_dir_all(&output_dir).await?;
    let share_dir = output_dir.join("shares");
    fs::create_dir_all(&share_dir).await?;

    println!("\n[CEREMONY] vHSM wygenerował Master Key w pamięci RAM!");
    println!(
        "[CEREMONY] Rozpoczynamy zabezpieczanie {} udziałów dla Oficerów Bezpieczeństwa.\n",
        raw_shares.len()
    );

    for (index, raw_share_str) in raw_shares {
        println!("--------------------------------------------------");
        println!("Oficerze nr {index}, podejmij swój udział.");

        let password = Zeroizing::new(
            Password::new()
                .with_prompt(format!(
                    "Podaj hasło/PIN do zaszyfrowania Udziału nr {index}"
                ))
                .interact()?,
        );

        let confirm = Zeroizing::new(Password::new().with_prompt("Potwierdź hasło").interact()?);

        if password != confirm {
            bail!("Hasła się nie zgadzają! Przerwano ceremonię.");
        }

        // Pobieramy surowe bajty z wartości SSS zwrócenie z vHSM (bez dekodowania z HEX)
        let raw_share_str = Zeroizing::new(raw_share_str);
        let share_bytes = raw_share_str.as_bytes();

        // Szyfrowanie udziału SSS hasłem Oficera
        let encrypted_container = encrypt_bytes_with_password(&password, share_bytes)?;

        // Zapis kontenera do pliku
        let file_path = write_share_file(
            &share_dir,
            master_key_version,
            index,
            threshold,
            shares_count,
            encrypted_container,
        )
        .await?;

        println!(
            "[OK] Udział nr {index} został zaszyfrowany i zapisany w {}",
            file_path.display()
        );
    }

    println!("\n[SUCCESS] Ceremonia zakończona! vHSM jest gotowy do pracy.");
    Ok(())
}
