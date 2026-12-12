use ring::digest;

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<String>>()
        .join(":")
}

pub(crate) fn sha256_fingerprint(data: &[u8]) -> String {
    let digest_value = digest::digest(&digest::SHA256, data); // 32 octets
    to_hex(digest_value.as_ref())
}

#[cfg(test)]
mod tests {

    use super::*;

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
    fn sha256_fingerprint_test() {
        assert_eq!(
            sha256_fingerprint("abc".as_bytes()),
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
    }
}
