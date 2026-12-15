use serde::Deserialize;
use std::{collections::HashSet, net::IpAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entity {
    cn: String,
    role: Role,
    san_ip: Option<IpAddr>,
    expected_ip: Option<IpAddr>,
    expected_mac: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    entity: Vec<Entity>,
}

fn parse_inventory(text: &str) -> Result<Inventory, Box<dyn std::error::Error>> {
    let inventory: Inventory =
        toml::from_str(text).map_err(|e| format!("invalid inventory: {e}"))?;
    inventory.validate()?;
    Ok(inventory)
}

impl Inventory {
    /// Vérifie les règles globales de l'inventaire. Fail-closed : la première
    /// règle violée arrête la lecture, avec un message qui nomme l'entité fautive.
    fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        // Règle 5 : un inventaire vide est plus probablement une erreur qu'un choix.
        if self.entity.is_empty() {
            return Err("Invalid inventory: no entity declared".into());
        }
        let mut cn_list: HashSet<String> = HashSet::new();

        for entity in &self.entity {
            if !cn_list.insert(entity.cn.clone()) {
                return Err(format!("Duplicate found in CN entity {}", &entity.cn).into());
            }

            validate_cn_format(&entity.cn)?;
            validate_server_and_ip_san_consistency(&entity.cn, entity.role, entity.san_ip)?;
            validate_mac_address(&entity.cn, entity.expected_mac.as_deref())?;
        }

        Ok(())
    }
}

fn validate_cn_format(cn: &str) -> Result<(), Box<dyn std::error::Error>> {
    let size: usize = cn.len();
    if !(1..=23).contains(&size) {
        return Err(format!(
            "Invalid CN format. CN's length must be between 1 and 23 : {}",
            cn
        )
        .into());
    } else if !cn
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(format!(
            "Invalid CN format. All characters must be ascii chars in lowercase : {}",
            cn
        )
        .into());
    }
    Ok(())
}

fn validate_mac_address(
    cn: &str,
    mac_address: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    match mac_address {
        Some(expected_mac) => {
            let splited: Vec<&str> = expected_mac.split(":").collect();

            if splited.len() != 6 {
                return Err(
                    format!("Invalid expected mac address: {expected_mac} (cn: {cn})").into(),
                );
            }

            for byte in splited {
                if byte.len() != 2 || !byte.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
                    return Err(format!(
                        "Invalid expected mac address (lowercase hexadecimal only): {expected_mac} (cn: {cn})"
                    ).into());
                }
            }

            Ok(())
        }
        None => Ok(()),
    }
}

fn validate_server_and_ip_san_consistency(
    cn: &str,
    role: Role,
    san_ip: Option<IpAddr>,
) -> Result<(), Box<dyn std::error::Error>> {
    if role == Role::Server && san_ip.is_none() {
        return Err(format!("Server entity must have a san ip : {cn}").into());
    } else if role == Role::Client && san_ip.is_some() {
        return Err(format!("Client entity can't have a san ip : {cn}").into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const VALID_CONF: &str = r#"
[[entity]]
cn = "broker"
role = "server"
san_ip = "192.168.60.1"

[[entity]]
cn = "actionneur01"
role = "client"
expected_ip = "192.168.60.124"
expected_mac = "20:50:0d:29:e1:f0"
"#;

    #[test]
    fn valid_inventory_is_successfully_parsed() {
        let inventory: Inventory =
            parse_inventory(VALID_CONF).expect("Failed to parse simple inventory");
        assert_eq!(inventory.entity.len(), 2);
        assert_eq!(inventory.entity[0].cn, "broker");
        assert_eq!(inventory.entity[0].role, Role::Server);
        assert_eq!(
            inventory.entity[0].san_ip,
            Some(IpAddr::V4(Ipv4Addr::from_octets([192, 168, 60, 1])))
        );
        assert_eq!(inventory.entity[0].expected_mac, None);
        assert_eq!(inventory.entity[0].expected_ip, None);

        assert_eq!(inventory.entity[1].cn, "actionneur01");
        assert_eq!(inventory.entity[1].role, Role::Client);
        assert_eq!(
            inventory.entity[1].expected_ip,
            Some(IpAddr::V4(Ipv4Addr::from_octets([192, 168, 60, 124])))
        );
        assert_eq!(inventory.entity[1].san_ip, None);
        assert_eq!(
            inventory.entity[1].expected_mac.as_deref(),
            Some("20:50:0d:29:e1:f0")
        );
    }

    #[test]
    fn invalid_inventory_from_unknown_field() {
        let invalid_inventory = VALID_CONF.replace("expected_mac", "expected_mak");
        let err = parse_inventory(&invalid_inventory)
            .expect_err("Should trigger unknown and missing field");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_inventory_from_unknown_variant() {
        let invalid_inventory = VALID_CONF.replace("client", "client_");
        let err = parse_inventory(&invalid_inventory).expect_err("Should trigger invalid role");
        assert!(
            err.to_string().contains("unknown variant"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_inventory_ip() {
        // out of range address
        let mut invalid_inventory = VALID_CONF.replace("192.168.60.124", "192.168.60.392");
        let mut err = parse_inventory(&invalid_inventory).expect_err("Should trigger invalid ip");
        assert!(
            err.to_string().contains("invalid IP address syntax"),
            "unexpected error: {err}"
        );

        // adding one byte
        invalid_inventory = VALID_CONF.replace("192.168.60.124", "192.168.60.124.4");

        err = parse_inventory(&invalid_inventory).expect_err("Should trigger invalid ip");
        assert!(
            err.to_string().contains("invalid IP address syntax"),
            "unexpected error: {err}"
        );

        // missing one byte
        invalid_inventory = VALID_CONF.replace("192.168.60.124", "192.168.60");
        err = parse_inventory(&invalid_inventory).expect_err("Should trigger invalid ip");
        assert!(
            err.to_string().contains("invalid IP address syntax"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn duplicate_entity_cn_found() {
        let mut invalid_conf: String = String::from(VALID_CONF);
        invalid_conf.push_str(VALID_CONF);
        let err = parse_inventory(&invalid_conf).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Duplicate found in CN entity"),
            "unexpected error: {err}"
        )
    }

    #[test]
    fn server_have_a_san_ip() {
        const INVALID_CONF: &str = r#"
[[entity]]
cn = "broker"
role = "server"
"#;
        let err = parse_inventory(INVALID_CONF).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Server entity must have a san ip"),
            "unexpected error: {err}"
        );
    }
    #[test]
    fn client_dont_have_a_san_ip() {
        const INVALID_CONF: &str = r#"
[[entity]]
cn = "broker"
role = "client"
san_ip = "192.168.60.1"
"#;
        let err = parse_inventory(INVALID_CONF).expect_err("Failed to validate inventory");

        assert!(
            err.to_string()
                .contains("Client entity can't have a san ip"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_expected_mac_address() {
        let invalid_conf: &str = r#"
[[entity]]
cn = "broker"
role = "client"
expected_mac = "20:50:0d:29:e1:f0:"
"#;

        let mut err = parse_inventory(invalid_conf).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Invalid expected mac address"),
            "unexpected error: {err}"
        );

        let binding = &invalid_conf.replace("20:50:0d:29:e1:f0:", "20:50:0d:29:e1:fz");

        err = parse_inventory(binding).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Invalid expected mac address (lowercase hexadecimal only)"),
            "unexpected error: {err}"
        );

        let binding = &invalid_conf.replace("20:50:0d:29:e1:f0:", "20:50:0d:29:e1");

        err = parse_inventory(binding).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Invalid expected mac address"),
            "unexpected error: {err}"
        );

        let binding = &invalid_conf.replace("20:50:0d:29:e1:f0:", "20:50:0D:29:E1:F0");

        err = parse_inventory(binding).expect_err("Failed to validate inventory");

        assert!(
            err.to_string().contains("Invalid expected mac address (lowercase hexadecimal only)"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_cn() {
        let invalid_conf: &str = r#"
[[entity]]
cn = ""
role = "client"
"#;

        let mut err = parse_inventory(invalid_conf).expect_err("Failed to validate inventory");

        assert!(
            err.to_string()
                .contains("Invalid CN format. CN's length must be between 1 and 23 :"),
            "unexpected error: {err}"
        );

        let binding = &invalid_conf.replace(r#"cn = """#, r#"cn = "BROKER""#);

        err = parse_inventory(binding).expect_err("Failed to validate inventory");

        assert!(
            err.to_string()
                .contains("Invalid CN format. All characters must be ascii chars in lowercase :"),
            "unexpected error: {err}"
        );

        let binding = &invalid_conf.replace(r#"cn = """#, r#"cn = "actionneur-01""#);

        err = parse_inventory(binding).expect_err("Failed to validate inventory");

        assert!(
            err.to_string()
                .contains("Invalid CN format. All characters must be ascii chars in lowercase :"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn valid_cn_format() {
        assert!(validate_cn_format("actionneur01").is_ok());
        assert!(validate_cn_format("broker").is_ok());
        assert!(validate_cn_format("123456").is_ok());
    }

    #[test]
    fn invalid_cn_format() {
        assert!(validate_cn_format("actionneur-01").is_err());
        assert!(validate_cn_format("Actionneur01").is_err());
        assert!(validate_cn_format("actionneur_01").is_err());
        assert!(validate_cn_format("").is_err());
    }

    #[test]
    fn invalid_cn_length() {
        assert!(validate_cn_format("a".repeat(24).as_str()).is_err());
    }

    #[test]
    fn empty_inventory() {
        let err = parse_inventory("entity = []").expect_err("Failed to validate invetory");

        assert!(
            err.to_string()
                .contains("Invalid inventory: no entity declared"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn empty_file() {
        let err = parse_inventory("").expect_err("Failed to validate invetory");

        assert!(
            err.to_string().contains("missing field"),
            "unexpected error: {err}"
        );
    }
}
