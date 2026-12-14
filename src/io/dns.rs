//! Shared DNS presentation vocabulary.
/// DNS record type numbers used by the resolver.
pub mod rtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const OPT: u16 = 41;
    pub const DNAME: u16 = 39;
    pub const ANY: u16 = 255;
}

/// DNS class number for Internet.
pub const CLASS_IN: u16 = 1;

#[derive(Debug, thiserror::Error)]
pub enum TypeError {
    #[error("unknown type: {0}")]
    UnknownType(String),
}
/// Parse a record type token (mnemonic or numeric).
///
/// # Errors
/// Returns [`TypeError::UnknownType`] for an unrecognised token.
pub fn type_from_str(token: &str) -> Result<u16, TypeError> {
    let upper = token.trim().to_ascii_uppercase();
    let known = match upper.as_str() {
        "A" => Some(rtype::A),
        "NS" => Some(rtype::NS),
        "CNAME" => Some(rtype::CNAME),
        "SOA" => Some(rtype::SOA),
        "PTR" => Some(rtype::PTR),
        "MX" => Some(rtype::MX),
        "TXT" => Some(rtype::TXT),
        "AAAA" => Some(rtype::AAAA),
        "SRV" => Some(rtype::SRV),
        "DNAME" => Some(rtype::DNAME),
        "OPT" => Some(rtype::OPT),
        "ANY" => Some(rtype::ANY),
        _ => None,
    };
    if let Some(value) = known {
        return Ok(value);
    }
    upper
        .strip_prefix("TYPE")
        .unwrap_or(&upper)
        .parse::<u16>()
        .map_err(|_| TypeError::UnknownType(token.to_owned()))
}

/// Render a record type number as its mnemonic where one is known.
#[must_use]
pub fn type_to_str(value: u16) -> String {
    match value {
        rtype::A => "A".to_owned(),
        rtype::NS => "NS".to_owned(),
        rtype::CNAME => "CNAME".to_owned(),
        rtype::SOA => "SOA".to_owned(),
        rtype::PTR => "PTR".to_owned(),
        rtype::MX => "MX".to_owned(),
        rtype::TXT => "TXT".to_owned(),
        rtype::AAAA => "AAAA".to_owned(),
        rtype::SRV => "SRV".to_owned(),
        rtype::OPT => "OPT".to_owned(),
        rtype::DNAME => "DNAME".to_owned(),
        rtype::ANY => "ANY".to_owned(),
        other => format!("TYPE{other}"),
    }
}
