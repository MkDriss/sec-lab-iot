use clap::{Parser, Subcommand};

use std::path::PathBuf;
use std::process::ExitCode;

use lab_ca::intermediate::init_intermediate;
use lab_ca::root::init_root;

/// Autorité de certification du labo sec-lab-iot
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Génère la CA racine (clé P-256 + certificat auto-signé). À exécuter HORS LIGNE.
    InitRoot {
        /// Où écrire la clé privée de la racine (support hors ligne, hors dépôt Git).
        #[arg(long)]
        key_out: PathBuf,
        /// Où écrire le certificat racine (public, sera distribué aux vérificateurs).
        #[arg(long)]
        cert_out: PathBuf,
    },

    /// Génère la CA intermediare (clé P-256 + certificat signé par la racine).
    InitIntermediate {
        /// Où se trouve le certificat de la racine.
        #[arg(long)]
        root_cert: PathBuf,
        /// Où se trouve la clé privée de la racine.
        #[arg(long)]
        root_key: PathBuf,

        /// Où écrire la clé privée de l'intermédiaire (hors dépôt Git).
        #[arg(long)]
        key_out: PathBuf,
        /// Où écrire le certificat intermédiaire (public, sera distribué aux vérificateurs).
        #[arg(long)]
        cert_out: PathBuf,
    },
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::InitRoot { key_out, cert_out } => init_root(&key_out, &cert_out)?,
        Command::InitIntermediate {
            root_key,
            root_cert,
            key_out,
            cert_out,
        } => init_intermediate(&root_key, &root_cert, &key_out, &cert_out)?,
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
