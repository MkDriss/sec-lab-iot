use rcgen::{Certificate, KeyPair, PKCS_ECDSA_P256_SHA256};
use std::path::Path;
use time::{Duration, OffsetDateTime};

use crate::format::{sha256_fingerprint, to_hex};
use crate::profile::{build_ca_params, random_serial};

use crate::storage::{ensure_new_files, ensure_outside_git_repo, write_new_file};

pub(crate) const ROOT_VALIDITY_DAYS: i64 = 365 * 5;
pub(crate) const CN_ROOT: &str = "sec-lab-iot Root CA";

pub(crate) struct GeneratedRoot {
    pub(crate) keys: KeyPair,
    pub(crate) certificate: Certificate,
    serial_bytes: [u8; 16],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

pub(crate) fn generate_root(
    now: OffsetDateTime,
) -> Result<GeneratedRoot, Box<dyn std::error::Error>> {
    let now = now.truncate_to_second();
    // Génération de la paire de cles
    let keys = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

    // Création des paramètres du certificat avec les params par defaut
    // let mut certificate_params = CertificateParams::default();

    let not_after = now + Duration::days(ROOT_VALIDITY_DAYS);

    let serial_bytes = random_serial()?;
    let certificate_params = build_ca_params(CN_ROOT, now, not_after, serial_bytes, 1);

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

pub fn init_root(key_out: &Path, cert_out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    ensure_outside_git_repo(key_out)?;
    ensure_new_files(&[key_out, cert_out])?;

    let generated_root: GeneratedRoot = generate_root(OffsetDateTime::now_utc())?;

    write_new_file(key_out, &generated_root.keys.serialize_pem(), 0o600)?;
    write_new_file(cert_out, &generated_root.certificate.pem(), 0o644)?;

    let fingerprint: String = sha256_fingerprint(generated_root.certificate.der());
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
