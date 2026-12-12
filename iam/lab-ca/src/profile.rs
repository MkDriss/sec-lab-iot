use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType,
    IsCa::Ca,
    KeyUsagePurpose::{CrlSign, KeyCertSign},
    SerialNumber,
};
use time::OffsetDateTime;

pub(crate) fn random_serial() -> Result<[u8; 16], Box<dyn std::error::Error>> {
    let mut serial_bytes: [u8; 16] = [0; 16];

    getrandom::fill(&mut serial_bytes)?;

    serial_bytes[0] &= 0x7f;

    Ok(serial_bytes)
}

pub(crate) fn build_ca_params(
    cn_name: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    serial_bytes: [u8; 16],
    path_length: u8,
) -> CertificateParams {
    // Création des paramètres du certificat avec les params par defaut
    let mut certificate_params = CertificateParams::default();

    // Création du Distinguished Name
    let mut distinguished_name = DistinguishedName::new();

    distinguished_name.push(DnType::CommonName, cn_name);

    // Affectation du DN aux paramètres
    certificate_params.distinguished_name = distinguished_name;
    certificate_params.not_before = not_before;
    certificate_params.not_after = not_after;

    certificate_params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));

    certificate_params.is_ca = Ca(BasicConstraints::Constrained(path_length));
    certificate_params.key_usages = vec![KeyCertSign, CrlSign];

    certificate_params
}
