//! Hand-written argv parser (plan section 6: no clap; size).

use std::collections::BTreeMap;

/// Parsed argv: subcommand, flags, positional arguments.
#[derive(Debug, Clone, Default)]
pub struct Args {
    /// Subcommand ("status", "zone", ...).
    pub command: String,
    /// Sub-subcommand ("list", "put", ...).
    pub subcommand: Option<String>,
    /// Positional arguments in order.
    pub positionals: Vec<String>,
    /// Long flags with optional values (--flag value).
    pub flags: BTreeMap<String, String>,
    /// Flags given without a value.
    pub bare_flags: Vec<String>,
}

/// Flags that carry no value.
const VALUELESS: [&str; 2] = ["authoritative", "lenient"];

/// Parses argv (without the program name).
///
/// # Errors
/// Returns a usage error string for malformed input.
pub fn parse(argv: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut iter = argv.iter();
    if let Some(first) = iter.next() {
        out.command = first.clone();
    } else {
        return Err("missing command".into());
    }
    let mut pending_flag: Option<String> = None;
    for arg in iter {
        if let Some(flag) = pending_flag.take() {
            out.flags.insert(flag, arg.clone());
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            if out.flags.contains_key(long) {
                return Err(format!("flag --{long} repeated"));
            }
            out.bare_flags.push(long.to_owned());
            if VALUELESS.contains(&long) {
                // Boolean flags consume no value.
                continue;
            }
            pending_flag = Some(long.to_owned());
            continue;
        }
        if !matches!(out.command.as_str(), "query" | "import-dnsmasq")
            && out.subcommand.is_none()
            && out.positionals.is_empty()
        {
            out.subcommand = Some(arg.clone());
            continue;
        }
        out.positionals.push(arg.clone());
    }
    if let Some(flag) = pending_flag {
        return Err(format!("flag --{flag} needs a value"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn parses_subcommand_positionals_and_flags() {
        let args =
            parse(&words("record put www.example.lan a 192.168.1.9 --ttl 300")).expect("argv");
        assert_eq!(args.command, "record");
        assert_eq!(args.subcommand.as_deref(), Some("put"));
        assert_eq!(args.positionals.len(), 3, "name type value");
        assert_eq!(args.flags.get("ttl").map(String::as_str), Some("300"));
    }

    #[test]
    fn positional_commands_keep_their_first_argument() {
        let query = parse(&words("query query AAAA")).expect("query");
        assert_eq!(query.positionals, ["query", "AAAA"]);
        let import = parse(&words("import-dnsmasq --lenient dnsmasq.conf")).expect("import");
        assert!(import.subcommand.is_none());
        assert_eq!(import.positionals, ["dnsmasq.conf"]);
    }

    #[test]
    fn missing_flag_value_is_an_error() {
        let err = parse(&words("status --socket")).expect_err("dangling flag");
        assert!(err.contains("needs a value"), "error text: {err}");
    }
}
