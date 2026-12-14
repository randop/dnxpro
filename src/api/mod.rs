//! HTTP REST edge for the dnxpro control protocol.
//!
//! The `dnxapi` binary is a stateless translation layer: it never opens the
//! database and never binds the DNS port. See [`server`] for the HTTP limits
//! and [`token`] for offline bearer-token management.
//!
//! The default build enables the optional JSON codec (`api-json`). A build
//! without that feature serves `application/x-protobuf` only and rejects JSON
//! request bodies with `415 Unsupported Media Type`.

use std::path::PathBuf;
use std::time::Duration;

pub mod json;
pub mod problem;
pub mod server;
pub mod token;

pub use server::{serve, ApiConfig};

/// Run the `dnxapi` command line.
///
/// Supported forms:
/// - `dnxapi [--listen ADDR] [--control-socket PATH] [--tokens PATH] [--allow-remote]`
/// - `dnxapi token {create,list,revoke} ...`
///
/// # Errors
/// Returns a message for usage errors; the caller prints it and exits.
pub fn parse_args(args: &[String]) -> Result<Invocation, String> {
    if args.first().map(String::as_str) == Some("token") {
        return Ok(Invocation::Token(args[1..].to_vec()));
    }
    let mut config = ApiConfig::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--listen" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--listen requires an address".to_owned())?;
                config.listen = value
                    .parse()
                    .map_err(|_| format!("invalid listen address {value:?}"))?;
                index += 2;
            }
            "--control-socket" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--control-socket requires a path".to_owned())?;
                config.control_socket = PathBuf::from(value);
                index += 2;
            }
            "--tokens" | "--token-file" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--tokens requires a path".to_owned())?;
                config.tokens_file = PathBuf::from(value);
                index += 2;
            }
            "--allow-remote" => {
                config.allow_remote = true;
                index += 1;
            }
            "--max-connections" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--max-connections requires a number".to_owned())?;
                config.max_connections = value
                    .parse()
                    .map_err(|_| "--max-connections must be an integer".to_owned())?;
                index += 2;
            }
            "--control-timeout" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--control-timeout requires seconds".to_owned())?;
                let seconds = value
                    .parse::<u64>()
                    .map_err(|_| "--control-timeout must be an integer".to_owned())?;
                config.control_timeout = Duration::from_secs(seconds.clamp(1, 60));
                index += 2;
            }
            "--help" | "-h" => return Ok(Invocation::Help),
            "--version" | "-V" => return Ok(Invocation::Version),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    config.validate()?;
    Ok(Invocation::Serve(config))
}

/// Parsed command line.
#[derive(Debug)]
pub enum Invocation {
    /// Serve HTTP.
    Serve(ApiConfig),
    /// Manage the token file.
    Token(Vec<String>),
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// Usage text.
#[must_use]
pub fn usage() -> String {
    format!(
        "dnxapi {} — HTTP REST edge for dnxpro\n\
         \n\
         Usage: dnxapi [OPTIONS]\n\
                dnxapi token {{create,list,revoke}} [OPTIONS]\n\
         \n\
         Options:\n\
           --listen ADDR            bind address (default {})\n\
           --control-socket PATH    dnxpro control socket\n\
           --tokens PATH            bearer-token file (mode 0600)\n\
           --allow-remote           remote access requires an authenticated encrypted tunnel to loopback\n\
           --max-connections N      concurrent connections (1..={})\n\
           --control-timeout SECS   control-call timeout (1..=60)\n\
         \n\
         Token management:\n\
           dnxapi token create --name NAME --scope read|admin [--rate N] [--tokens PATH]\n\
           dnxapi token list [--tokens PATH]\n\
           dnxapi token revoke ID|NAME [--tokens PATH]",
        env!("CARGO_PKG_VERSION"),
        server::DEFAULT_LISTEN,
        server::MAX_CONNECTIONS
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_serve_flags() {
        let args: Vec<String> = ["--listen", "127.0.0.1:9999", "--allow-remote"]
            .iter()
            .map(ToString::to_string)
            .collect();
        match parse_args(&args).expect("parse") {
            Invocation::Serve(config) => {
                assert_eq!(config.listen.port(), 9999);
                assert!(config.allow_remote);
            }
            other => panic!("unexpected invocation {other:?}"),
        }
    }

    #[test]
    fn rejects_remote_bind_without_flag() {
        let args: Vec<String> = ["--listen", "0.0.0.0:8080"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(parse_args(&args).is_err());
    }

    #[test]
    fn recognizes_token_subcommand() {
        let args: Vec<String> = ["token", "list"].iter().map(ToString::to_string).collect();
        assert!(matches!(
            parse_args(&args).expect("parse"),
            Invocation::Token(_)
        ));
    }
}
