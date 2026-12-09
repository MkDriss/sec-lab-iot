use clap::{Parser, Subcommand};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    IsCa::Ca,
    KeyPair,
    KeyUsagePurpose::{CrlSign, KeyCertSign},
    PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use ring::digest;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::{fs::OpenOptions, path::PathBuf};
use std::{io::Write, process::ExitCode};
use time::{Duration, OffsetDateTime};

const ROOT_VALIDITY_DAYS: i64 = 365 * 5;
const CN_ROOT: &str = "sec-lab-iot Root CA";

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
}

struct GeneratedRoot {
    keys: KeyPair,
    certificate: Certificate,
    serial_bytes: [u8; 16],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

fn generate_root(now: OffsetDateTime) -> Result<GeneratedRoot, Box<dyn std::error::Error>> {
    let now = now.truncate_to_second();
    // Génération de la paire de cles
    let keys = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

    // Création des paramètres du certificat avec les params par defaut
    let mut certificate_params = CertificateParams::default();

    // Création du Distinguished Name
    let mut distinguished_name = DistinguishedName::new();

    distinguished_name.push(DnType::CommonName, CN_ROOT);

    // Affectation du DN aux paramètres
    certificate_params.distinguished_name = distinguished_name;
    certificate_params.not_before = now;
    // Politique : validité fixe de 1825 jours (~5 ans)
    // la fin peut précéder d'un jour la date anniversaire
    certificate_params.not_after = now + Duration::days(ROOT_VALIDITY_DAYS);

    let mut serial_bytes: [u8; 16] = [0; 16];

    getrandom::fill(&mut serial_bytes)?;

    serial_bytes[0] &= 0x7f;

    certificate_params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));

    certificate_params.is_ca = Ca(BasicConstraints::Constrained(1));
    certificate_params.key_usages = vec![KeyCertSign, CrlSign];

    // Génération du certificat auto-signé
    let certificate = certificate_params.self_signed(&keys)?;

    Ok(GeneratedRoot {
        keys,
        certificate,
        serial_bytes,
        not_before: certificate_params.not_before,
        not_after: certificate_params.not_after,
    })
}

fn write_new_file(path: &Path, contents: &str, mode: u32) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;

    file.write_all(contents.as_bytes())?;
    Ok(())
}

fn ensure_outside_git_repo(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let parent_path = match path.parent() {
        None => {
            return Err(format!("{} n'a pas de dossier parent", path.display()).into());
        }
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) => Path::new("."),
    };

    let full_path = std::fs::canonicalize(parent_path)?;

    for ancestor in full_path.ancestors() {
        if std::fs::exists(ancestor.join(".git"))? {
            return Err(format!(
                "{} est dans le dépôt Git {} : refus d'y écrire une clé privée",
                path.display(),
                ancestor.display()
            )
            .into());
        }
    }

    Ok(())
}

fn init_root(key_out: &Path, cert_out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    ensure_outside_git_repo(key_out)?;

    for path in [key_out, cert_out] {
        if std::fs::exists(path)? {
            let message = format!(
                "Can't overwrite an existing CA : File {} already exists",
                path.display()
            );
            return Err(message.into());
        }
    }

    let generated_root: GeneratedRoot = generate_root(OffsetDateTime::now_utc())?;

    write_new_file(key_out, &generated_root.keys.serialize_pem(), 0o600)?;
    write_new_file(cert_out, &generated_root.certificate.pem(), 0o644)?;

    let digest_value = digest::digest(&digest::SHA256, generated_root.certificate.der()); // 32 octets
    let fingerprint = to_hex(digest_value.as_ref());

    eprintln!("CA racine générée");
    eprintln!("  sujet        : {}", CN_ROOT);
    eprintln!("  numéro série : {}", to_hex(&generated_root.serial_bytes));
    eprintln!("  valide du    : {}", generated_root.not_before);
    eprintln!("  valide au    : {}", generated_root.not_after);
    eprintln!("  SHA-256      : {fingerprint}");
    eprintln!(
        "  clé privée   : {} (0600) — à garder HORS LIGNE",
        key_out.display()
    );
    eprintln!("  certificat   : {}", cert_out.display());

    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<String>>()
        .join(":")
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::InitRoot { key_out, cert_out } => init_root(&key_out, &cert_out)?,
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

#[cfg(test)]
mod tests {

    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use x509_parser::oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256,
    };

    /// 2026-12-07 12:00:00 UTC
    const FIXED_NOW: i64 = 1_796_644_800;

    /// Génère une racine à une date fixe et connue, pour des tests reproductibles.
    fn root_at_fixed_date() -> GeneratedRoot {
        let now = OffsetDateTime::from_unix_timestamp(FIXED_NOW)
            .expect("Failed to convert timestamp to OffsetDateTime");
        generate_root(now).expect("Failed to generate the certificate")
    }

    /// Returns the permission bits (rwx for owner, group, others) of a file.
    fn permission_bits(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("file metadata must be readable")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn bytes_are_zero_padded_and_colon_separated() {
        assert_eq!(to_hex(&[0x00, 0xAB, 0xFF]), "00:AB:FF");
    }

    #[test]
    fn single_byte_has_no_separator() {
        assert_eq!(to_hex(&[0xAB]), "AB");
    }

    #[test]
    fn empty_slice_returns_empty_string() {
        assert_eq!(to_hex(&[]), "");
    }

    #[test]
    fn basic_critical_constraints_ca_true_and_pathlen_at_one() {
        let generated_root = root_at_fixed_date();
        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");
        let basic_constraints = certif
            .basic_constraints()
            .expect("basicConstraints not in the certificate")
            .expect("Invalid basic extension");
        assert!(basic_constraints.critical);
        assert!(basic_constraints.value.ca);
        assert_eq!(basic_constraints.value.path_len_constraint, Some(1));
    }

    #[test]
    fn validity_spans_1825_days_from_injected_date() {
        let not_before: i64 = FIXED_NOW; // 2026-12-07 12:00:00.0
        let not_after: i64 = 1954324800; // 2031-12-06 12:00:00.0

        let generated_root = root_at_fixed_date();

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");

        assert_eq!(certif.validity().not_before.timestamp(), not_before);
        assert_eq!(certif.validity().not_after.timestamp(), not_after);
    }

    #[test]
    fn fractional_seconds_are_truncated_everywhere() {
        let not_before: i64 = FIXED_NOW; // 2026-12-07 12:00:00.0
        let not_after: i64 = 1954324800; // 2031-12-06 12:00:00.0

        let expected_not_before = OffsetDateTime::from_unix_timestamp(not_before)
            .expect("Failed to convert timestamp to OffsetDateTime");

        let expected_not_after = OffsetDateTime::from_unix_timestamp(not_after)
            .expect("Failed to convert timestamp to OffsetDateTime");

        let generated_root: GeneratedRoot =
            generate_root(expected_not_before + Duration::nanoseconds(999_999_999))
                .expect("Failed to generate root certificate");

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");

        assert_eq!(generated_root.not_before, expected_not_before);
        assert_eq!(certif.validity().not_before.timestamp(), not_before);

        assert_eq!(generated_root.not_after, expected_not_after);
        assert_eq!(certif.validity().not_after.timestamp(), not_after);
    }

    #[test]
    fn root_ca_key_usage_setup() {
        let generated_root = root_at_fixed_date();

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");
        let key_usage = certif
            .key_usage()
            .expect("Failed to extract key usage")
            .expect("Invalid basis extension");

        assert!(key_usage.value.key_cert_sign());
        assert!(key_usage.value.crl_sign());
        assert!(!key_usage.value.digital_signature());
        assert!(key_usage.critical)
    }

    #[test]
    fn correct_algorithm_used() {
        let generated_root = root_at_fixed_date();

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");

        assert_eq!(
            certif.signature_algorithm.algorithm,
            OID_SIG_ECDSA_WITH_SHA256
        );
        assert_eq!(
            certif.public_key().algorithm.algorithm,
            OID_KEY_TYPE_EC_PUBLIC_KEY
        );

        let curve = certif
            .public_key()
            .algorithm
            .parameters // un champ (pas une méthode) : Option<…>
            .as_ref() // emprunter le contenu de l'Option sans le déplacer
            .expect("Can't find curve")
            .as_oid() // interpréter le paramètre comme un OID
            .expect("curve param must be an OID");
        assert_eq!(curve, OID_EC_P256);
    }

    #[test]
    fn verify_self_signed_cn() {
        let generated_root = root_at_fixed_date();

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");

        assert_eq!(certif.subject(), certif.issuer());

        // Le CN est exactement celui attendu.
        let cn = certif
            .subject()
            .iter_common_name()
            .next() // le premier CN du nom
            .expect("Subject must contain a CN")
            .as_str() // sa valeur sous forme de texte
            .expect("CN must be a valid text");
        assert_eq!(cn, CN_ROOT);
    }

    #[test]
    fn verify_validity_of_the_signature() {
        let generated_root = root_at_fixed_date();

        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("Invalid Certificate");

        certif
            .verify_signature(None)
            .expect("Self signed certificate must be valid");
    }

    #[test]
    fn tampered_certificate_is_rejected() {
        let generated_root = root_at_fixed_date();

        let mut der = generated_root.certificate.der().to_vec();

        // windows(n) parcourt toutes les fenêtres de n octets consécutifs ;
        // position(...) renvoie l'indice de la première qui correspond.
        // Cette première occurrence est le nom de l'ÉMETTEUR, qui précède le sujet.
        let needle = b"sec-lab-iot";
        let position = der
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("CA's name must be in the certificate");

        // Falsification d'un seul octet : « s » devient « S ».
        der[position] = b'S';

        // Le certificat falsifié reste lisible : seule sa signature ne correspond plus.
        let (_, tampered) = x509_parser::parse_x509_certificate(&der)
            .expect("le certificat falsifié doit rester lisible");

        assert!(
            tampered.verify_signature(None).is_err(),
            "un certificat modifié après signature doit être rejeté"
        );
    }

    #[test]
    fn serial_is_positive_and_at_most_16_bytes() {
        let generated_root = root_at_fixed_date();
        let (_, certif) = x509_parser::parse_x509_certificate(generated_root.certificate.der())
            .expect("le certificat doit être lisible");

        let serial = certif.raw_serial(); // les octets du numéro, tels qu'encodés
        assert!(
            serial.len() <= 16,
            "16 octets au maximum, sans octet de bourrage"
        );
        assert_eq!(
            serial[0] & 0x80,
            0,
            "bit de poids fort à 0 : entier positif"
        );
    }

    #[test]
    fn write_new_file_sets_requested_permissions() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let path = dir.path().join("secret.pem");

        write_new_file(&path, "secret", 0o600).expect("a new file must be written");

        assert_eq!(
            permission_bits(&path),
            0o600,
            "only the owner may read or write a private key"
        );
    }

    #[test]
    fn write_new_file_refuses_existing_file_and_keeps_its_content() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let path = dir.path().join("root.key.pem");
        std::fs::write(&path, "original").expect("setup file must be written");

        let err = write_new_file(&path, "replacement", 0o600)
            .expect_err("an existing file must never be overwritten");

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read_to_string(&path).expect("file must still be readable"),
            "original",
            "the original content must be left untouched"
        );
    }

    #[test]
    fn key_inside_git_directory_repository_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        std::fs::create_dir(repo.path().join(".git")).expect(".git directory must be created");
        std::fs::create_dir(repo.path().join("sub")).expect("subdirectory must be created");
        let key = repo.path().join("sub").join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a key inside a Git repository must be refused");

        // The production error message is in French.
        assert!(
            err.to_string().contains("dépôt Git"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn key_inside_gitfile_repository_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        // Submodules and worktrees use a plain `.git` FILE pointing to the real repository.
        std::fs::write(repo.path().join(".git"), "gitdir: /somewhere/else")
            .expect(".git file must be written");
        let key = repo.path().join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a key inside a gitfile repository must be refused");

        assert!(
            err.to_string().contains("dépôt Git"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn key_outside_any_repository_is_accepted() {
        // Assumes the system temporary directory is not itself inside a Git repository.
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let key = dir.path().join("root.key.pem");

        ensure_outside_git_repo(&key).expect("a key outside any repository must be accepted");
    }

    #[test]
    fn symlink_into_a_repository_subdirectory_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        std::fs::create_dir(repo.path().join(".git")).expect(".git directory must be created");
        std::fs::create_dir(repo.path().join("sub")).expect("subdirectory must be created");

        // The link lives OUTSIDE the repository but points INSIDE it.
        let elsewhere = tempfile::tempdir().expect("temporary directory must be created");
        let link = elsewhere.path().join("shortcut");
        std::os::unix::fs::symlink(repo.path().join("sub"), &link)
            .expect("symbolic link must be created");
        let key = link.join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a symlink leading into a repository must be refused");

        assert!(
            err.to_string().contains("dépôt Git"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn init_root_writes_once_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let key = dir.path().join("root.key.pem");
        let cert = dir.path().join("root.crt.pem");

        init_root(&key, &cert).expect("the first generation must succeed");
        assert_eq!(permission_bits(&key), 0o600, "the root key must be private");
        assert!(cert.exists(), "the root certificate must be written");
        let original_key = std::fs::read(&key).expect("key must be readable");

        let err = init_root(&key, &cert).expect_err("a second generation must be refused");

        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&key).expect("key must still be readable"),
            original_key,
            "the existing root key must be left untouched"
        );
    }
}
