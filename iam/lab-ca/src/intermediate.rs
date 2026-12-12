use std::{error::Error, path::Path};

use rcgen::{Certificate, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};

use crate::format::{sha256_fingerprint, to_hex};
use crate::profile::{build_ca_params, random_serial};
use crate::root::CN_ROOT;
use crate::storage::{ensure_new_files, ensure_outside_git_repo, write_new_file};
use time::{Duration, OffsetDateTime};
use x509_parser::{pem::parse_x509_pem, time::ASN1Time};

const CN_INTERMEDIAIRE: &str = "sec-lab-iot Intermediate CA";
const INTERMEDIATE_VALIDITY_DAYS: i64 = 730; // 365*2

/// Racine chargée depuis le disque et validée : prête à signer l'intermédiaire.
pub(crate) struct LoadedRoot {
    pub(crate) key: KeyPair,
    pub(crate) certificate_pem: String,
    pub(crate) not_after: OffsetDateTime,
}

impl LoadedRoot {
    fn new(
        certificate_pem: String,
        key: KeyPair,
        now: OffsetDateTime,
    ) -> Result<Self, Box<dyn Error>> {
        let (_, pem) = parse_x509_pem(certificate_pem.as_bytes())
            .map_err(|e| format!("Certificate is not a PEM certificate : {e}"))?;

        let not_after = validate_root(&pem.contents, &key, now)?;
        Ok(LoadedRoot {
            key,
            certificate_pem,
            not_after,
        })
    }
}

pub(crate) struct GeneratedIntermediate {
    pub(crate) keys: KeyPair,
    pub(crate) certificate: Certificate,
    serial_bytes: [u8; 16],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    validity_shortened: bool,
}

/// Vérifie qu'un certificat et une clé peuvent servir de racine pour signer.
/// Fail-closed : au moindre doute, refuse. Renvoie la date de fin de validité de la racine.
pub(crate) fn validate_root(
    cert_der: &[u8],
    key: &KeyPair,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, Box<dyn Error>> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("certificat racine illisible : {e}"))?;

    // 1. Le certificat est une CA, autorisée à signer des certificats.
    let is_ca = matches!(cert.basic_constraints()?, Some(bc) if bc.value.ca);
    if !is_ca {
        return Err("The given certificate isn't a CA (basicConstraints CA:TRUE missing)".into());
    }
    let can_sign_certs = matches!(cert.key_usage()?, Some(ku) if ku.value.key_cert_sign());
    if !can_sign_certs {
        return Err("The given certificate can't sign certificates (keyCertSign missing)".into());
    }

    // 2. La clé privée correspond à la clé publique du certificat.
    if key.subject_public_key_info().as_slice() != cert.public_key().raw {
        return Err("Private key does not match root certificate".into());
    }

    // 3. La racine est valide à la date donnée.
    let now_asn1 = ASN1Time::from_timestamp(now.unix_timestamp())?;
    if !cert.validity().is_valid_at(now_asn1) {
        return Err(format!(
            "Root is invalid for this date (valid from {} to {})",
            cert.validity().not_before,
            cert.validity().not_after
        )
        .into());
    }

    Ok(OffsetDateTime::from_unix_timestamp(
        cert.validity().not_after.timestamp(),
    )?)
}

/// Lit le certificat et la clé de la racine, puis les valide.
pub(crate) fn load_root(
    key_path: &Path,
    cert_path: &Path,
    now: OffsetDateTime,
) -> Result<LoadedRoot, Box<dyn Error>> {
    let certificate_pem = std::fs::read_to_string(cert_path)
        .map_err(|e| format!("Failed to read file {} : {e}", cert_path.display()))?;

    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("Failed to read file {} : {e}", key_path.display()))?;
    let key = KeyPair::from_pem(&key_pem)
        .map_err(|e| format!("{} is not a PEM private key : {e}", key_path.display()))?;

    LoadedRoot::new(certificate_pem, key, now)
}

pub(crate) fn generate_intermediate(
    now: OffsetDateTime,
    root: &LoadedRoot,
) -> Result<GeneratedIntermediate, Box<dyn Error>> {
    let now = now.truncate_to_second();
    // Génération de la paire de cles
    let keys = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let wanted_not_after = now + Duration::days(INTERMEDIATE_VALIDITY_DAYS);

    let not_after = std::cmp::min(root.not_after, wanted_not_after);

    if now >= not_after {
        return Err(format!(
            "the root expires on {not_after}: no intermediate can be issued on {now}"
        )
        .into());
    }

    let serial_bytes = random_serial()?;

    let mut certificate_params = build_ca_params(CN_INTERMEDIAIRE, now, not_after, serial_bytes, 0);

    certificate_params.use_authority_key_identifier_extension = true;

    let issuer = Issuer::from_ca_cert_pem(&root.certificate_pem, &root.key)?;
    let certificate = certificate_params.signed_by(&keys, &issuer)?;

    Ok(GeneratedIntermediate {
        keys,
        certificate,
        serial_bytes,
        not_before: certificate_params.not_before,
        not_after: certificate_params.not_after,
        validity_shortened: certificate_params.not_after < wanted_not_after,
    })
}

pub fn init_intermediate(
    root_key: &Path,
    root_cert: &Path,
    key_out: &Path,
    cert_out: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_outside_git_repo(key_out)?;
    ensure_new_files(&[key_out, cert_out])?;

    let now = OffsetDateTime::now_utc();
    let loaded_root = load_root(root_key, root_cert, now)?;
    let genereted_intermediate: GeneratedIntermediate = generate_intermediate(now, &loaded_root)?;

    write_new_file(key_out, &genereted_intermediate.keys.serialize_pem(), 0o600)?;
    write_new_file(cert_out, &genereted_intermediate.certificate.pem(), 0o644)?;

    let fingerprint = sha256_fingerprint(genereted_intermediate.certificate.der());

    eprintln!("CA intermediaire générée");
    eprintln!("  sujet        : {}", CN_INTERMEDIAIRE);
    eprintln!(
        "  numéro série : {}",
        to_hex(&genereted_intermediate.serial_bytes)
    );
    eprintln!("  valide du    : {}", genereted_intermediate.not_before);
    eprint!("  valide au    : {} ", genereted_intermediate.not_after);
    let content = if genereted_intermediate.validity_shortened {
        "(valeur tronquée pour ne pas dépasser la CA Root)"
    } else {
        ""
    };
    eprintln!("{content}");
    eprintln!("  SHA-256      : {fingerprint}");
    eprintln!("  clé privée   : {} (0600)", key_out.display());
    eprintln!("émetteur : {}", CN_ROOT);
    eprintln!("  certificat   : {}", cert_out.display());
    eprintln!("\nla clé racine n'est plus nécessaire : éjecte le support hors ligne\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::init_root;
    use crate::root::{ROOT_VALIDITY_DAYS, generate_root};
    use rcgen::CertificateParams;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use time::Duration;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::extensions::ParsedExtension;

    /// 2026-12-07 12:00:00 UTC
    const FIXED_NOW: i64 = 1_796_644_800;

    fn fixed_now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(FIXED_NOW)
            .expect("Failed to convert timestamp to an OffsetDateTime")
    }

    /// Generates a root at the fixed date and loads it at `load_at`.
    /// Returns the root certificate (DER, owned) and the loaded root, ready to sign.
    fn root_loaded_at(load_at: OffsetDateTime) -> (Vec<u8>, LoadedRoot) {
        let root = generate_root(fixed_now()).expect("root generation must succeed");
        let root_der = root.certificate.der().to_vec();
        let loaded = LoadedRoot::new(root.certificate.pem(), root.keys, load_at)
            .expect("a genuine root must load");
        (root_der, loaded)
    }

    /// Subject Key Identifier of a certificate, if present.
    fn subject_key_id(cert: &X509Certificate) -> Option<Vec<u8>> {
        cert.extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0.to_vec()),
                _ => None,
            })
    }

    /// Authority Key Identifier (key identifier part) of a certificate, if present.
    fn authority_key_id(cert: &X509Certificate) -> Option<Vec<u8>> {
        cert.extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    aki.key_identifier.as_ref().map(|id| id.0.to_vec())
                }
                _ => None,
            })
    }

    // ---------- validate_root (7b) ----------

    #[test]
    fn genuine_root_is_accepted() {
        let root = generate_root(fixed_now()).expect("root generation must succeed");
        validate_root(root.certificate.der(), &root.keys, fixed_now())
            .expect("a genuine root with its own key must be accepted");
    }

    #[test]
    fn non_ca_certificate_is_refused() {
        let key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key generation must succeed");
        let not_a_ca = CertificateParams::default()
            .self_signed(&key)
            .expect("certificate generation must succeed");

        let err = validate_root(not_a_ca.der(), &key, fixed_now())
            .expect_err("a certificate that is not a CA must be refused");

        assert!(
            err.to_string()
                .contains("The given certificate isn't a CA (basicConstraints CA:TRUE missing)"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn key_of_another_root_is_refused() {
        let root1 = generate_root(fixed_now()).expect("root generation must succeed");
        let root2 = generate_root(fixed_now()).expect("root generation must succeed");

        let err = validate_root(root1.certificate.der(), &root2.keys, fixed_now())
            .expect_err("a certificate and a key from different roots must be refused");
        assert!(
            err.to_string()
                .contains("Private key does not match root certificate"),
            "unexpected error: {err}"
        );

        let err = validate_root(root2.certificate.der(), &root1.keys, fixed_now())
            .expect_err("a certificate and a key from different roots must be refused");
        assert!(
            err.to_string()
                .contains("Private key does not match root certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn expired_root_is_refused() {
        let root = generate_root(fixed_now()).expect("root generation must succeed");
        let err = validate_root(
            root.certificate.der(),
            &root.keys,
            fixed_now() + Duration::days(ROOT_VALIDITY_DAYS + 1),
        )
        .expect_err("an expired root must be refused");

        assert!(
            err.to_string().contains("Root is invalid for this date"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn not_yet_valid_root_is_refused() {
        let root = generate_root(fixed_now() + Duration::days(ROOT_VALIDITY_DAYS + 1))
            .expect("root generation must succeed");
        let err = validate_root(root.certificate.der(), &root.keys, fixed_now())
            .expect_err("a root that is not valid yet must be refused");

        assert!(
            err.to_string().contains("Root is invalid for this date"),
            "unexpected error: {err}"
        );
    }

    // ---------- generate_intermediate (7c) ----------

    #[test]
    fn intermediate_is_issued_and_signed_by_the_root() {
        let (root_der, loaded) = root_loaded_at(fixed_now());
        let intermediate = generate_intermediate(fixed_now(), &loaded)
            .expect("the intermediate must be generated");

        let (_, root_cert) =
            x509_parser::parse_x509_certificate(&root_der).expect("root certificate must parse");
        let (_, inter_cert) = x509_parser::parse_x509_certificate(intermediate.certificate.der())
            .expect("intermediate certificate must parse");

        // Issued by the root: its issuer name is the root's subject name.
        assert_eq!(inter_cert.issuer(), root_cert.subject());

        // Signed by the root: the root public key verifies the signature...
        inter_cert
            .verify_signature(Some(root_cert.public_key()))
            .expect("the root public key must verify the intermediate signature");

        // ...and the intermediate is NOT self-signed.
        assert!(
            inter_cert.verify_signature(None).is_err(),
            "the intermediate must not be self-signed"
        );
    }

    #[test]
    fn intermediate_aki_matches_root_ski() {
        let (root_der, loaded) = root_loaded_at(fixed_now());
        let intermediate = generate_intermediate(fixed_now(), &loaded)
            .expect("the intermediate must be generated");

        let (_, root_cert) =
            x509_parser::parse_x509_certificate(&root_der).expect("root certificate must parse");
        let (_, inter_cert) = x509_parser::parse_x509_certificate(intermediate.certificate.der())
            .expect("intermediate certificate must parse");

        let root_ski = subject_key_id(&root_cert).expect("the root must have a SKI");
        let inter_aki = authority_key_id(&inter_cert).expect("the intermediate must have an AKI");
        assert_eq!(inter_aki, root_ski, "the AKI must point to the root key");
    }

    #[test]
    fn intermediate_profile_is_a_ca_with_pathlen_zero() {
        let (_, loaded) = root_loaded_at(fixed_now());
        let intermediate = generate_intermediate(fixed_now(), &loaded)
            .expect("the intermediate must be generated");
        let (_, cert) = x509_parser::parse_x509_certificate(intermediate.certificate.der())
            .expect("intermediate certificate must parse");

        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .expect("the subject must contain a CN")
            .as_str()
            .expect("the CN must be valid text");
        assert_eq!(cn, CN_INTERMEDIAIRE);

        let basic_constraints = cert
            .basic_constraints()
            .expect("basicConstraints must be well-formed")
            .expect("basicConstraints must be present");
        assert!(basic_constraints.critical);
        assert!(basic_constraints.value.ca);
        assert_eq!(
            basic_constraints.value.path_len_constraint,
            Some(0),
            "the intermediate may only sign end-entity certificates"
        );

        let key_usage = cert
            .key_usage()
            .expect("keyUsage must be well-formed")
            .expect("keyUsage must be present");
        assert!(key_usage.critical);
        assert!(key_usage.value.key_cert_sign());
        assert!(key_usage.value.crl_sign());
        assert!(!key_usage.value.digital_signature());
    }

    #[test]
    fn normal_validity_is_730_days() {
        let (_, loaded) = root_loaded_at(fixed_now());
        let intermediate = generate_intermediate(fixed_now(), &loaded)
            .expect("the intermediate must be generated");
        let (_, cert) = x509_parser::parse_x509_certificate(intermediate.certificate.der())
            .expect("intermediate certificate must parse");

        let validity = cert.validity();
        assert_eq!(validity.not_before.timestamp(), FIXED_NOW);
        assert_eq!(
            validity.not_after.timestamp() - validity.not_before.timestamp(),
            730 * 86_400,
            "far from the root expiry, the full 730-day policy applies"
        );
        assert!(!intermediate.validity_shortened);
    }

    #[test]
    fn validity_is_capped_at_root_expiry() {
        // 100 days before the end of the root.
        let late = fixed_now() + Duration::days(ROOT_VALIDITY_DAYS - 100);
        let (_, loaded) = root_loaded_at(late);
        let intermediate =
            generate_intermediate(late, &loaded).expect("the intermediate must be generated");
        let (_, cert) = x509_parser::parse_x509_certificate(intermediate.certificate.der())
            .expect("intermediate certificate must parse");

        assert_eq!(
            cert.validity().not_after.timestamp(),
            loaded.not_after.unix_timestamp(),
            "the intermediate must expire exactly with the root"
        );
        assert!(intermediate.validity_shortened);
    }

    #[test]
    fn issuing_after_root_expiry_is_refused() {
        // The root is loaded while it is still valid...
        let (_, loaded) = root_loaded_at(fixed_now());

        // ...but the intermediate is requested after the root has expired.
        let after_expiry = fixed_now() + Duration::days(ROOT_VALIDITY_DAYS + 1);
        let err = generate_intermediate(after_expiry, &loaded)
            .err()
            .expect("issuing after the root expiry must be refused");

        assert!(
            err.to_string().contains("no intermediate can be issued"),
            "unexpected error: {err}"
        );
    }

    // ---------- init_intermediate (7d) ----------

    /// Returns the permission bits (rwx for owner, group, others) of a file.
    fn permission_bits(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("file metadata must be readable")
            .permissions()
            .mode()
            & 0o777
    }

    /// Creates a root CA with `init_root` inside `dir`, using `name` as a file prefix.
    /// Returns the paths of its key and certificate.
    fn root_files(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let key = dir.join(format!("{name}.key.pem"));
        let cert = dir.join(format!("{name}.crt.pem"));
        init_root(&key, &cert).expect("root creation must succeed");
        (key, cert)
    }

    #[test]
    fn init_intermediate_writes_key_and_certificate() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let (root_key, root_cert) = root_files(dir.path(), "root");
        let key_out = dir.path().join("intermediate.key.pem");
        let cert_out = dir.path().join("intermediate.crt.pem");

        init_intermediate(&root_key, &root_cert, &key_out, &cert_out)
            .expect("an intermediate signed by a valid root must be created");

        assert_eq!(
            permission_bits(&key_out),
            0o600,
            "the intermediate key must be private"
        );
        assert!(
            cert_out.exists(),
            "the intermediate certificate must be written"
        );
    }

    #[test]
    fn init_intermediate_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let (root_key, root_cert) = root_files(dir.path(), "root");
        let key_out = dir.path().join("intermediate.key.pem");
        let cert_out = dir.path().join("intermediate.crt.pem");

        init_intermediate(&root_key, &root_cert, &key_out, &cert_out)
            .expect("the first generation must succeed");
        let original_key = std::fs::read(&key_out).expect("key must be readable");

        let err = init_intermediate(&root_key, &root_cert, &key_out, &cert_out)
            .expect_err("a second generation must be refused");

        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&key_out).expect("key must still be readable"),
            original_key,
            "the existing intermediate key must be left untouched"
        );
    }

    #[test]
    fn mismatched_root_is_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let (_, cert_a) = root_files(dir.path(), "root-a");
        let (key_b, _) = root_files(dir.path(), "root-b");
        let key_out = dir.path().join("intermediate.key.pem");
        let cert_out = dir.path().join("intermediate.crt.pem");

        // Certificate of root A, private key of root B.
        let err = init_intermediate(&key_b, &cert_a, &key_out, &cert_out)
            .expect_err("a key that does not match the root certificate must be refused");

        assert!(
            err.to_string().contains("does not match"),
            "unexpected error: {err}"
        );
        assert!(
            !key_out.exists(),
            "no intermediate key may be written on refusal"
        );
        assert!(
            !cert_out.exists(),
            "no intermediate certificate may be written on refusal"
        );
    }
}
