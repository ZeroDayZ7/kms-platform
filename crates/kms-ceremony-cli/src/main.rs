use anyhow::Result;
use clap::Parser;
use kms_ceremony_cli::cli::args::{CliArgs, Commands};
use kms_ceremony_cli::cli::ca_init::handle_ca_init;
use kms_ceremony_cli::cli::ca_load::handle_ca_load;
use kms_ceremony_cli::cli::ceremony::{
    handle_activate_master_key, handle_interactive_ceremony, handle_rotate_master_key,
};
use kms_ceremony_cli::cli::crypto_ops::{handle_decrypt, handle_encrypt};
use kms_ceremony_cli::cli::import_bootstrap::handle_import_bootstrap;
use kms_ceremony_cli::cli::status::handle_status;
use kms_ceremony_cli::cli::unseal::handle_unseal_hsm;
use kms_ceremony_cli::cli::verify_audit::handle_verify_audit;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = CliArgs::parse();

    match cli.command {
        Commands::Interactive {
            socket_path,
            shares,
            threshold,
            output_dir,
        } => {
            handle_interactive_ceremony(socket_path, shares, threshold, output_dir).await?;
        }

        Commands::RotateMasterKey {
            socket_path,
            shares,
            threshold,
            output_dir,
        } => {
            handle_rotate_master_key(socket_path, shares, threshold, output_dir).await?;
        }

        Commands::ActivateMasterKey {
            socket_path,
            shares_dir,
        } => {
            handle_activate_master_key(socket_path, shares_dir).await?;
        }

        Commands::Unseal {
            socket_path,
            threshold,
            shares_dir,
            share_files,
        } => {
            handle_unseal_hsm(socket_path, threshold, shares_dir, share_files).await?;
        }

        Commands::Status {
            socket_path,
            shares_dir,
            require_kms_startable,
        } => {
            handle_status(socket_path, shares_dir, require_kms_startable).await?;
        }

        Commands::Encrypt {
            socket_path,
            plaintext,
        } => {
            handle_encrypt(socket_path, plaintext).await?;
        }

        Commands::Decrypt {
            socket_path,
            ciphertext_hex,
        } => {
            handle_decrypt(socket_path, ciphertext_hex).await?;
        }

        Commands::VerifyAuditChain {
            service_url,
            limit,
            full,
        } => {
            handle_verify_audit(service_url, None, limit, full).await?;
        }
        Commands::ImportBootstrap { file, service_url } => {
            handle_import_bootstrap(file, service_url).await?;
        }
        Commands::CaInit {
            socket_path,
            ca_tag,
        } => {
            // Read optional auth flags from env for simplicity in Makefile
            let service_url = std::env::var("KMS_CLI__SERVICE_URL").ok();
            let service_id = std::env::var("KMS_CLI__SERVICE_ID").ok();
            let secret = std::env::var("KMS_CLI__SECRET").ok();
            handle_ca_init(socket_path, ca_tag, service_url, service_id, secret).await?;
        }
        Commands::CaLoad {
            socket_path,
            ca_tag,
            encrypted_b64,
        } => {
            let service_url = std::env::var("KMS_CLI__SERVICE_URL").ok();
            let service_id = std::env::var("KMS_CLI__SERVICE_ID").ok();
            let secret = std::env::var("KMS_CLI__SECRET").ok();
            handle_ca_load(
                socket_path,
                ca_tag,
                encrypted_b64,
                service_url,
                service_id,
                secret,
            )
            .await?;
        }
    }

    Ok(())
}
