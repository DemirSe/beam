//! `beam generate-v2`: Beam v2 identity generation (`[[v2.users]]` + `beam2://` link).

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;

use anyhow::{Context, Result, bail};
use beam_core::config::is_plausible_dns_name;
use beam_core::v2::auth::{encode_key_base64url, generate_key};
use beam_core::v2::link::BeamV2Link;
use beam_core::v2::{DEFAULT_SNI, DEFAULT_TEST_PORT, MAX_NAME_LEN};
use clap::{Args, ValueEnum};
use zeroize::Zeroizing;

/// Output selection for `beam generate-v2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum GenerateV2Format {
    /// Emit the delimited `[[v2.users]]` TOML snippet followed by the `beam2://` link.
    #[default]
    All,
    /// Emit only the `[[v2.users]]` TOML snippet.
    ServerToml,
    /// Emit only the `beam2://` client link.
    ClientLink,
}

const SERVER_CONFIG_BEGIN: &str = "# --- BEGIN BEAM V2 USER ---";
const SERVER_CONFIG_END: &str = "# --- END BEAM V2 USER ---";

/// Generates a random Beam v2 identity key, TOML snippet, and `beam2://` link.
#[derive(Debug, Args)]
pub struct GenerateV2Args {
    /// Hostname or IPv4 address the client connects to.
    #[arg(long, value_parser = parse_host)]
    host: String,

    /// TCP port the client connects to (defaults to the v2 test port 8443).
    #[arg(long, default_value_t = DEFAULT_TEST_PORT, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,

    /// TLS SNI hostname (defaults to `whatsapp.net`).
    #[arg(long, default_value = DEFAULT_SNI, value_parser = parse_sni)]
    sni: String,

    /// Identity label stored in `[[v2.users]].name` and the `beam2://` link.
    #[arg(long, default_value = "phone", value_parser = parse_name)]
    name: String,

    /// Optional SHA-256 certificate pin (43-char unpadded base64url from server startup log).
    #[arg(long, value_parser = parse_pin)]
    pin: Option<String>,

    /// Output format: `all` (default), `server-toml`, or `client-link`.
    #[arg(long, value_enum, default_value_t = GenerateV2Format::All)]
    format: GenerateV2Format,
}

fn loose_regular_stdout(is_regular_file: bool, mode: u32) -> bool {
    is_regular_file && mode & 0o077 != 0
}

fn check_stdout_mode() -> Result<()> {
    let metadata = std::fs::metadata("/proc/self/fd/1")
        .context("could not inspect stdout; use umask 077 and redirect to a mode 0600 file")?;
    if loose_regular_stdout(metadata.file_type().is_file(), metadata.mode()) {
        bail!(
            "refusing to write a secret to stdout: the regular file has group or other \
             permissions; use `(umask 077; beam generate-v2 ... > v2-identity.txt)` so the file is 0600"
        );
    }
    Ok(())
}

/// Generates a Beam v2 identity and writes it to standard output.
pub fn run(args: &GenerateV2Args) -> Result<()> {
    check_stdout_mode()?;
    let key = generate_key().context("failed to generate Beam v2 identity key")?;
    let encoded_key = encode_key_base64url(&key);
    let link = Zeroizing::new(
        BeamV2Link {
            key,
            host: args.host.clone(),
            port: args.port,
            sni: args.sni.clone(),
            name: args.name.clone(),
            pin: args.pin.clone(),
        }
        .to_link_string()
        .context("failed to build beam2:// link")?,
    );

    let rendered = render_with_format(args.format, &args.name, encoded_key.as_str(), link.as_str());
    std::io::stdout().lock().write_all(rendered.as_bytes())?;
    let _ = std::io::stderr().write_all(
        b"warning: this output contains a Beam v2 shared key; keep the config mode 0600, \
          and never commit or paste it\n",
    );
    Ok(())
}

fn render_with_format(
    format: GenerateV2Format,
    name: &str,
    encoded_key: &str,
    link: &str,
) -> Zeroizing<String> {
    let escaped_name = escape_toml_basic_string(name);
    let snippet = Zeroizing::new(format!(
        "[[v2.users]]\nname = \"{escaped_name}\"\nkey = \"{encoded_key}\"\n"
    ));
    match format {
        GenerateV2Format::All => Zeroizing::new(format!(
            "{SERVER_CONFIG_BEGIN}\n{}{SERVER_CONFIG_END}\n\n{link}\n",
            snippet.as_str()
        )),
        GenerateV2Format::ServerToml => snippet,
        GenerateV2Format::ClientLink => Zeroizing::new(format!("{link}\n")),
    }
}

fn escape_toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn parse_host(raw: &str) -> std::result::Result<String, String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if ip.is_unspecified() {
            return Err("host must not be an unspecified IPv4 address (0.0.0.0)".to_owned());
        }
        return Ok(host.to_owned());
    }
    if is_plausible_dns_name(host) {
        return Ok(host.to_owned());
    }
    Err("host must be a canonical IPv4 address or plausible DNS name (omit scheme/port)".to_owned())
}

fn parse_sni(raw: &str) -> std::result::Result<String, String> {
    let sni = raw.trim();
    if is_plausible_dns_name(sni) {
        Ok(sni.to_owned())
    } else {
        Err("sni must be a plausible DNS name".to_owned())
    }
}

fn parse_name(raw: &str) -> std::result::Result<String, String> {
    if raw.is_empty() {
        return Err("name must not be empty".to_owned());
    }
    if raw.len() > MAX_NAME_LEN {
        return Err(format!("name must be at most {MAX_NAME_LEN} bytes"));
    }
    if raw.chars().any(char::is_control) {
        return Err("name must not contain control characters".to_owned());
    }
    Ok(raw.to_owned())
}

fn parse_pin(raw: &str) -> std::result::Result<String, String> {
    let pin = raw.trim();
    beam_core::v2::link::validate_pin(pin)
        .map(|()| pin.to_owned())
        .map_err(|_| "pin must be a 43-char unpadded base64url SHA-256 fingerprint".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_accepts_ipv4_and_dns_and_rejects_bad_inputs() {
        assert_eq!(parse_host("203.0.113.10").unwrap(), "203.0.113.10");
        assert_eq!(parse_host("vpn.example.test").unwrap(), "vpn.example.test");
        assert!(parse_host("").is_err());
        assert!(parse_host("https://vpn.example.test").is_err());
        assert!(parse_host("203.0.113.10:8443").is_err());
        assert!(parse_host("::1").is_err());
    }

    #[test]
    fn parse_name_rejects_empty_oversized_and_control_chars() {
        assert_eq!(parse_name("phone").unwrap(), "phone");
        assert!(parse_name("").is_err());
        assert!(parse_name("a\nb").is_err());
        assert!(parse_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn render_escapes_quotes_and_backslashes_in_toml_snippet() {
        let key = "AQIDBAUGBwgJCgsMDQ4PEBESEhead00000000000000";
        let rendered = render_with_format(
            GenerateV2Format::ServerToml,
            "my\"phone\\1",
            key,
            "beam2://ignored",
        );
        assert!(rendered.contains("name = \"my\\\"phone\\\\1\""));
        assert!(rendered.contains(&format!("key = \"{key}\"")));
    }

    #[test]
    fn loose_regular_stdout_checks_group_and_other_bits() {
        assert!(!loose_regular_stdout(false, 0o644));
        assert!(!loose_regular_stdout(true, 0o600));
        assert!(loose_regular_stdout(true, 0o640));
        assert!(loose_regular_stdout(true, 0o644));
    }

    #[test]
    fn parse_pin_validates_unpadded_sha256_pin() {
        let valid = "ERERERERERERERERERERERERERERERERERERERERERE";
        assert_eq!(parse_pin(valid).unwrap(), valid);
        assert!(parse_pin("too-short").is_err());
        assert!(parse_pin(&format!("{valid}=")).is_err());
    }
}
