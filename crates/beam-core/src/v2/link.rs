//! Strict `beam2://` link parser and formatter.
//!
//! A link carries one identity's shared key, server host and port, TLS SNI,
//! and optional display name:
//!
//! `beam2://<base64url-nopad-key>@<host>:<port>?sni=<sni>&name=<percent-encoded-label>`
//!
//! Every input byte is treated as hostile. Parsing checks the total input
//! length first, bounds every allocation, and never panics. The shared key is
//! kept in [`Zeroizing`] memory and redacted from `Debug` output. Errors carry
//! only static descriptions, never the raw key or link.

use std::fmt;
use std::net::Ipv4Addr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{AUTH_KEY_LEN, DEFAULT_SNI, MAX_NAME_LEN, MAX_TARGET_LEN};

/// Maximum accepted `beam2://` link length in bytes.
pub const MAX_LINK_LEN: usize = 1024;

/// Maximum length of one DNS label in bytes.
const MAX_DNS_LABEL_LEN: usize = 63;

/// Upper bound for the base64url key text before decoding.
const MAX_KEY_TEXT_LEN: usize = AUTH_KEY_LEN.div_ceil(3) * 4;

/// Maximum raw bytes in a percent-encoded name of at most [`MAX_NAME_LEN`]
/// decoded bytes (every decoded byte is either one raw byte or `%XX`).
const MAX_ENCODED_NAME_LEN: usize = MAX_NAME_LEN * 3;

const SCHEME: &str = "beam2://";

/// Reasons a `beam2://` link is rejected.
///
/// Errors never embed input bytes, so a malformed link cannot leak its key
/// through an error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LinkError {
    /// The link is longer than [`MAX_LINK_LEN`].
    #[error("beam2 link exceeds {MAX_LINK_LEN} bytes")]
    TooLong,

    /// The link does not start with `beam2://`.
    #[error("beam2 link must start with beam2://")]
    Scheme,

    /// The link contains whitespace, a control byte, or a non-ASCII byte.
    #[error("beam2 link contains an invalid character")]
    IllegalCharacter,

    /// The `key@host:port` part is missing or has extra `@` separators.
    #[error("beam2 link has a malformed authority")]
    Authority,

    /// The key is not canonical unpadded base64url for a non-weak
    /// [`AUTH_KEY_LEN`]-byte key.
    #[error("beam2 link has an invalid authentication key")]
    Key,

    /// The host is empty, oversized, malformed, or an IPv6 literal.
    #[error("beam2 link has an invalid host")]
    Host,

    /// The port is missing, non-numeric, zero, or greater than 65535.
    #[error("beam2 link has an invalid port")]
    Port,

    /// The SNI is not a valid DNS hostname.
    #[error("beam2 link has an invalid SNI")]
    Sni,

    /// The name is oversized or contains a control character.
    #[error("beam2 link has an invalid name")]
    Name,

    /// The query is empty or a parameter is missing `=`.
    #[error("beam2 link has a malformed query")]
    Query,

    /// A percent escape is truncated, non-hexadecimal, or not valid UTF-8.
    #[error("beam2 link has an invalid percent escape")]
    PercentEncoding,

    /// The query contains a parameter other than `sni` or `name`.
    #[error("beam2 link has an unknown query parameter")]
    UnknownParameter,

    /// The query repeats `sni`, `name`, or `pin`.
    #[error("beam2 link repeats a query parameter")]
    DuplicateParameter,

    /// The `pin` parameter is not canonical unpadded base64url for 32 bytes.
    #[error("beam2 link has an invalid certificate pin")]
    Pin,
}

/// A validated `beam2://` link.
pub struct BeamV2Link {
    /// Shared authentication key for one v2 identity.
    pub key: Zeroizing<[u8; AUTH_KEY_LEN]>,
    /// Server hostname or canonical IPv4 address.
    pub host: String,
    /// Server TCP port.
    pub port: u16,
    /// TLS SNI hostname. Defaults to [`DEFAULT_SNI`] when omitted.
    pub sni: String,
    /// Optional display label. Empty when omitted.
    pub name: String,
    /// Optional SHA-256 certificate pin (canonical unpadded base64url, 32 bytes).
    pub pin: Option<String>,
}

impl fmt::Debug for BeamV2Link {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BeamV2Link")
            .field("key", &"<redacted>")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("name", &self.name)
            .field("pin", &self.pin)
            .finish()
    }
}

impl BeamV2Link {
    /// Validates this link and renders its canonical `beam2://` form.
    ///
    /// The query always carries both `sni` and `name`, even when they are the
    /// defaults, and appends `pin` when present. Validation runs before
    /// formatting so a weak key or invalid field cannot produce a link.
    pub fn to_link_string(&self) -> Result<String, LinkError> {
        validate_key(&self.key)?;
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(LinkError::Port);
        }
        validate_sni(&self.sni)?;
        validate_name(&self.name)?;
        if let Some(pin) = &self.pin {
            validate_pin(pin)?;
        }

        let encoded_key = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.key.as_slice()));
        let encoded_name = encode_component(&self.name);
        let mut link = Zeroizing::new(format!(
            "{SCHEME}{}@{}:{}?sni={}&name={encoded_name}",
            encoded_key.as_str(),
            self.host,
            self.port,
            self.sni,
        ));
        if let Some(pin) = &self.pin {
            link.push_str("&pin=");
            link.push_str(pin);
        }
        if link.len() > MAX_LINK_LEN {
            return Err(LinkError::TooLong);
        }
        Ok(std::mem::take(&mut *link))
    }
}

/// Parses and validates a `beam2://` link.
///
/// Omitted `sni` defaults to [`DEFAULT_SNI`], an omitted or empty `name`
/// becomes the empty string, and `pin` is optional. Unknown, duplicate, or
/// malformed query parameters are rejected.
pub fn parse(input: &str) -> Result<BeamV2Link, LinkError> {
    if input.len() > MAX_LINK_LEN {
        return Err(LinkError::TooLong);
    }

    let rest = input.strip_prefix(SCHEME).ok_or(LinkError::Scheme)?;
    if rest.is_empty() || rest.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(LinkError::IllegalCharacter);
    }

    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => {
            if query.contains('?') {
                return Err(LinkError::Query);
            }
            (authority, Some(query))
        }
        None => (rest, None),
    };

    let (key_text, host_port) = authority.split_once('@').ok_or(LinkError::Authority)?;
    if host_port.contains('@') {
        return Err(LinkError::Authority);
    }

    let key = parse_key(key_text)?;
    let (host, port) = parse_host_port(host_port)?;

    let mut sni = None;
    let mut name = String::new();
    let mut pin = None;
    let mut seen_sni = false;
    let mut seen_name = false;
    let mut seen_pin = false;

    if let Some(query) = query {
        if query.is_empty() {
            return Err(LinkError::Query);
        }
        for pair in query.split('&') {
            let (parameter, value) = pair.split_once('=').ok_or(LinkError::Query)?;
            match parameter {
                "sni" => {
                    if seen_sni {
                        return Err(LinkError::DuplicateParameter);
                    }
                    validate_sni(value)?;
                    sni = Some(value.to_owned());
                    seen_sni = true;
                }
                "name" => {
                    if seen_name {
                        return Err(LinkError::DuplicateParameter);
                    }
                    name = decode_name(value)?;
                    seen_name = true;
                }
                "pin" => {
                    if seen_pin {
                        return Err(LinkError::DuplicateParameter);
                    }
                    validate_pin(value)?;
                    pin = Some(value.to_owned());
                    seen_pin = true;
                }
                "" => return Err(LinkError::Query),
                _ => return Err(LinkError::UnknownParameter),
            }
        }
    }

    let sni = match sni {
        Some(sni) => sni,
        None => DEFAULT_SNI.to_owned(),
    };

    Ok(BeamV2Link {
        key,
        host,
        port,
        sni,
        name,
        pin,
    })
}

/// Validates a canonical unpadded base64url SHA-256 certificate pin (32 bytes / 43 chars).
pub fn validate_pin(encoded: &str) -> Result<(), LinkError> {
    if encoded.len() != 43 || encoded.contains('=') {
        return Err(LinkError::Pin);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| LinkError::Pin)?;
    if decoded.len() != 32 {
        return Err(LinkError::Pin);
    }
    Ok(())
}

/// Decodes a base64url unpadded key and rejects wrong lengths and weak keys.
fn parse_key(encoded: &str) -> Result<Zeroizing<[u8; AUTH_KEY_LEN]>, LinkError> {
    if encoded.is_empty() || encoded.len() > MAX_KEY_TEXT_LEN {
        return Err(LinkError::Key);
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map(Zeroizing::new)
        .map_err(|_| LinkError::Key)?;
    if decoded.len() != AUTH_KEY_LEN {
        return Err(LinkError::Key);
    }

    let mut key = Zeroizing::new([0u8; AUTH_KEY_LEN]);
    for (destination, source) in key.iter_mut().zip(decoded.as_slice()) {
        *destination = *source;
    }
    validate_key(&key)?;
    Ok(key)
}

/// Rejects all-zero and all-same-byte keys in constant time.
fn validate_key(key: &[u8; AUTH_KEY_LEN]) -> Result<(), LinkError> {
    use subtle::{Choice, ConstantTimeEq};
    let Some(&first) = key.first() else {
        return Err(LinkError::Key);
    };
    let mut all_same = Choice::from(1u8);
    for byte in &key[1..] {
        all_same &= byte.ct_eq(&first);
    }
    if bool::from(all_same) {
        return Err(LinkError::Key);
    }
    Ok(())
}

/// Splits and validates `host:port`. IPv6 literals are rejected.
fn parse_host_port(input: &str) -> Result<(String, u16), LinkError> {
    let (host, port_text) = input.rsplit_once(':').ok_or(LinkError::Port)?;
    if host.contains(':') || host.contains(['[', ']']) {
        return Err(LinkError::Host);
    }
    validate_host(host)?;
    let port = parse_port(port_text)?;
    Ok((host.to_owned(), port))
}

/// Parses a digit-only port in `1..=65535`.
fn parse_port(text: &str) -> Result<u16, LinkError> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(LinkError::Port);
    }
    let port: u16 = text.parse().map_err(|_| LinkError::Port)?;
    if port == 0 {
        return Err(LinkError::Port);
    }
    Ok(port)
}

/// Accepts a DNS hostname or a canonical IPv4 address.
///
/// Brackets, colons, whitespace, userinfo, paths, and other URI delimiters
/// cannot pass the hostname character set, so they are all rejected.
fn validate_host(host: &str) -> Result<(), LinkError> {
    if host.is_empty() || host.len() > MAX_TARGET_LEN {
        return Err(LinkError::Host);
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if looks_like_numeric_host(host) || !is_dns_hostname(host) {
        return Err(LinkError::Host);
    }
    Ok(())
}

/// Accepts only a DNS hostname (never an IP literal) for TLS SNI.
fn validate_sni(sni: &str) -> Result<(), LinkError> {
    if !is_dns_hostname(sni) || looks_like_numeric_host(sni) {
        return Err(LinkError::Sni);
    }
    Ok(())
}

/// Returns `true` for dot-separated LDH labels within [`MAX_TARGET_LEN`].
fn is_dns_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_TARGET_LEN {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_DNS_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// Returns `true` when every label looks numeric (decimal, octal, or `0x` hex).
///
/// Such hosts are rejected unless they parsed as canonical [`Ipv4Addr`],
/// because resolvers may interpret shorthand or hexadecimal forms as IPv4
/// literals instead of DNS names.
fn looks_like_numeric_host(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            if let Some(hex) = label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
            {
                !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            } else {
                !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit())
            }
        })
}

/// Validates an optional label: at most [`MAX_NAME_LEN`] bytes, no controls.
fn validate_name(name: &str) -> Result<(), LinkError> {
    if name.len() > MAX_NAME_LEN {
        return Err(LinkError::Name);
    }
    if name.chars().any(|character| character.is_control()) {
        return Err(LinkError::Name);
    }
    Ok(())
}

/// Percent-decodes a canonical query value into a validated display label.
///
/// Raw bytes must be RFC 3986 unreserved; everything else must be `%XX`.
/// Decoded bytes must be valid UTF-8, within [`MAX_NAME_LEN`], and free of
/// control characters.
fn decode_name(input: &str) -> Result<String, LinkError> {
    if input.len() > MAX_ENCODED_NAME_LEN {
        return Err(LinkError::Name);
    }

    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes
                .get(index + 1)
                .copied()
                .and_then(hex_value)
                .ok_or(LinkError::PercentEncoding)?;
            let low = bytes
                .get(index + 2)
                .copied()
                .and_then(hex_value)
                .ok_or(LinkError::PercentEncoding)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            if !is_unreserved(bytes[index]) {
                return Err(LinkError::Name);
            }
            decoded.push(bytes[index]);
            index += 1;
        }
    }

    let name = String::from_utf8(decoded).map_err(|_| LinkError::PercentEncoding)?;
    validate_name(&name)?;
    Ok(name)
}

/// Percent-encodes a label, leaving only RFC 3986 unreserved bytes literal.
fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len().saturating_mul(3));
    for &byte in value.as_bytes() {
        if is_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(hex_digit(byte >> 4));
            encoded.push(hex_digit(byte & 0x0f));
        }
    }
    encoded
}

/// Returns `true` for an RFC 3986 unreserved byte.
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Converts a nibble in `0..=15` into an uppercase hexadecimal character.
fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'A' + (nibble - 10)),
    }
}

/// Returns the value of one ASCII hexadecimal digit.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> Zeroizing<[u8; AUTH_KEY_LEN]> {
        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        Zeroizing::new(key)
    }

    fn sample_link() -> BeamV2Link {
        BeamV2Link {
            key: sample_key(),
            host: "beam.example.com".to_owned(),
            port: 443,
            sni: DEFAULT_SNI.to_owned(),
            name: "my server".to_owned(),
            pin: None,
        }
    }

    fn key_text() -> String {
        URL_SAFE_NO_PAD.encode(sample_key().as_slice())
    }

    #[test]
    fn formats_canonical_link() {
        let link = sample_link();
        let rendered = link.to_link_string().expect("valid link");
        assert_eq!(
            rendered,
            format!(
                "beam2://{}@beam.example.com:443?sni=whatsapp.net&name=my%20server",
                key_text()
            )
        );
    }

    #[test]
    fn round_trips_unicode_spaces_and_defaults() {
        let cases = [
            ("my server", "whatsapp.net"),
            ("café ☕ 服务器", "whatsapp.net"),
            ("100% & more=yes", "cdn.example.com"),
            ("nul\u{0000}not-allowed", "whatsapp.net"),
        ];

        for (name, sni) in cases {
            let mut link = sample_link();
            link.name = name.to_owned();
            link.sni = sni.to_owned();

            if name.contains('\u{0000}') {
                assert_eq!(link.to_link_string().err(), Some(LinkError::Name));
                continue;
            }

            let rendered = link.to_link_string().expect("valid link");
            assert!(rendered.is_ascii());
            assert!(
                !rendered.contains(' '),
                "spaces must be percent-encoded: {rendered}"
            );
            assert_eq!(
                rendered.matches("%C3%A9").count(),
                usize::from(name.contains('é'))
            );

            let parsed = parse(&rendered).expect("formatted link must parse");
            assert!(parsed.key.as_slice() == link.key.as_slice());
            assert_eq!(parsed.host, link.host);
            assert_eq!(parsed.port, link.port);
            assert_eq!(parsed.sni, link.sni);
            assert_eq!(parsed.name, link.name);
        }
    }

    #[test]
    fn defaults_sni_and_name_when_omitted() {
        let base = format!("beam2://{}@203.0.113.10:8443", key_text());

        let no_query = parse(&base).expect("query is optional");
        assert_eq!(no_query.key.as_slice(), sample_key().as_slice());
        assert_eq!(no_query.host, "203.0.113.10");
        assert_eq!(no_query.port, 8443);
        assert_eq!(no_query.sni, DEFAULT_SNI);
        assert_eq!(no_query.name, "");

        let name_only = parse(&format!("{base}?name=node%201")).expect("sni defaults");
        assert_eq!(name_only.sni, DEFAULT_SNI);
        assert_eq!(name_only.name, "node 1");

        let sni_only = parse(&format!("{base}?sni=cdn.example.com")).expect("name defaults");
        assert_eq!(sni_only.sni, "cdn.example.com");
        assert_eq!(sni_only.name, "");

        let empty_name = parse(&format!("{base}?sni=cdn.example.com&name="))
            .expect("empty explicit name is valid");
        assert_eq!(empty_name.name, "");

        let rendered = empty_name.to_link_string().expect("format empty name");
        assert!(rendered.ends_with("?sni=cdn.example.com&name="));
        assert_eq!(parse(&rendered).expect("reparse").name, "");
    }

    #[test]
    fn accepts_reversed_query_order_and_max_port() {
        let input = format!(
            "beam2://{}@beam.example.com:65535?name=box&sni=whatsapp.net",
            key_text()
        );
        let link = parse(&input).expect("valid link");
        assert_eq!(link.port, 65535);
        assert_eq!(link.name, "box");
        assert_eq!(link.sni, DEFAULT_SNI);
    }

    #[test]
    fn rejects_invalid_scheme_and_illegal_characters() {
        for input in [
            "",
            "https://example.com",
            "beam://example.com",
            "beam2:/example.com",
            "BEAM2://example.com",
            "vless://example.com",
        ] {
            assert_eq!(parse(input).err(), Some(LinkError::Scheme), "{input}");
        }
        assert_eq!(
            parse("beam2://key@host:443\n").err(),
            Some(LinkError::IllegalCharacter)
        );
        assert_eq!(
            parse("beam2://key@host:443 ").err(),
            Some(LinkError::IllegalCharacter)
        );
        assert_eq!(
            parse("beam2://key@host:443?name=café").err(),
            Some(LinkError::IllegalCharacter)
        );
    }

    #[test]
    fn rejects_wrong_and_weak_keys() {
        let host = "beam.example.com:443?sni=whatsapp.net&name=";
        let bad_keys = [
            String::new(),
            URL_SAFE_NO_PAD.encode([0x11u8; AUTH_KEY_LEN - 1]),
            URL_SAFE_NO_PAD.encode([0x11u8; AUTH_KEY_LEN + 1]),
            URL_SAFE_NO_PAD.encode([0u8; AUTH_KEY_LEN]),
            URL_SAFE_NO_PAD.encode([0xaa_u8; AUTH_KEY_LEN]),
            format!("{}=", URL_SAFE_NO_PAD.encode([0x11u8; AUTH_KEY_LEN])),
            "not_base64!".to_owned(),
        ];

        for key in &bad_keys {
            let input = format!("beam2://{key}@{host}");
            assert_eq!(parse(&input).err(), Some(LinkError::Key), "{key}");
        }

        for weak in [[0u8; AUTH_KEY_LEN], [0x5au8; AUTH_KEY_LEN]] {
            let mut link = sample_link();
            link.key = Zeroizing::new(weak);
            assert_eq!(link.to_link_string().err(), Some(LinkError::Key));
        }
    }

    #[test]
    fn rejects_bad_authority_and_malformed_query() {
        let base = format!("beam2://{}@beam.example.com:443", key_text());
        for (input, expected) in [
            (
                format!("beam2://{}beam.example.com:443", key_text()),
                LinkError::Authority,
            ),
            (format!("{base}@extra"), LinkError::Authority),
            (format!("{base}?"), LinkError::Query),
            (format!("{base}?sni=whatsapp.net&"), LinkError::Query),
            (format!("{base}?&&name=x"), LinkError::Query),
            (format!("{base}?=x"), LinkError::Query),
            (format!("{base}?sni"), LinkError::Query),
            (format!("{base}?sni=whatsapp.net?extra"), LinkError::Query),
        ] {
            assert_eq!(parse(&input).err(), Some(expected), "{input}");
        }
    }

    #[test]
    fn rejects_duplicate_and_unknown_query_parameters() {
        let base = format!("beam2://{}@beam.example.com:443", key_text());
        let cases = [
            (
                "?sni=whatsapp.net&sni=cdn.example.com",
                LinkError::DuplicateParameter,
            ),
            ("?name=one&name=two", LinkError::DuplicateParameter),
            (
                "?sni=whatsapp.net&name=one&name=two",
                LinkError::DuplicateParameter,
            ),
            ("?sni=whatsapp.net&unknown=1", LinkError::UnknownParameter),
            ("?SNI=whatsapp.net", LinkError::UnknownParameter),
            (
                "?sni=whatsapp.net&name=one&foo=bar",
                LinkError::UnknownParameter,
            ),
        ];
        for (suffix, expected) in cases {
            let input = format!("{base}{suffix}");
            assert_eq!(parse(&input).err(), Some(expected), "{input}");
        }
    }

    #[test]
    fn rejects_bad_ports_and_oversized_values() {
        let key = key_text();
        for (authority, expected) in [
            ("beam.example.com:0", LinkError::Port),
            ("beam.example.com:65536", LinkError::Port),
            ("beam.example.com:99999", LinkError::Port),
            ("beam.example.com:999999999999999999999", LinkError::Port),
            ("beam.example.com:", LinkError::Port),
            ("beam.example.com:abc", LinkError::Port),
            ("beam.example.com:+443", LinkError::Port),
            ("beam.example.com", LinkError::Port),
        ] {
            let input = format!("beam2://{key}@{authority}");
            assert_eq!(parse(&input).err(), Some(expected), "{input}");
        }

        let mut link = sample_link();
        link.port = 0;
        assert_eq!(link.to_link_string().err(), Some(LinkError::Port));
    }

    #[test]
    fn rejects_ipv6_and_malformed_hosts() {
        let key = key_text();
        for (host, expected) in [
            ("[::1]", LinkError::Host),
            ("[2001:db8::1]", LinkError::Host),
            ("2001:db8::1", LinkError::Host),
            ("::1", LinkError::Host),
            ("", LinkError::Host),
            (" ", LinkError::IllegalCharacter),
            ("beam example.com", LinkError::IllegalCharacter),
            ("beam\texample.com", LinkError::IllegalCharacter),
            ("beam.example.com/path", LinkError::Host),
            ("beam.example.com\\path", LinkError::Host),
            ("user@beam.example.com", LinkError::Authority),
            ("beam.example.com?x", LinkError::Port),
            ("beam.example.com#x", LinkError::Host),
            ("bad_host.example.com", LinkError::Host),
            ("-bad.example.com", LinkError::Host),
            ("bad-.example.com", LinkError::Host),
            ("bad..example.com", LinkError::Host),
            ("bad.example.com.", LinkError::Host),
            ("127.1", LinkError::Host),
            ("0x7f000001", LinkError::Host),
            ("0177.0.0.1", LinkError::Host),
            ("999.999.999.999", LinkError::Host),
        ] {
            let input = format!("beam2://{key}@{host}:443");
            assert_eq!(parse(&input).err(), Some(expected), "{host:?}");
        }

        let long_host = format!("{}.com", "a".repeat(MAX_TARGET_LEN));
        let input = format!("beam2://{key}@{long_host}:443");
        assert_eq!(parse(&input).err(), Some(LinkError::Host));

        for host in [
            "[::1]".to_owned(),
            "2001:db8::1".to_owned(),
            String::new(),
            "bad host".to_owned(),
            "bad/host".to_owned(),
            "bad_host".to_owned(),
            long_host,
        ] {
            let mut link = sample_link();
            link.host = host;
            assert_eq!(link.to_link_string().err(), Some(LinkError::Host));
        }
    }

    #[test]
    fn rejects_invalid_sni() {
        let key = key_text();
        for sni in [
            "",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "bad_host.example.com",
            "example.com:443",
            "203.0.113.10",
            "2001:db8::1",
            "whatsapp.net/path",
            "%.example.com",
        ] {
            let input = format!("beam2://{key}@beam.example.com:443?sni={sni}&name=");
            assert_eq!(parse(&input).err(), Some(LinkError::Sni), "{sni:?}");
        }
        let long_sni = format!("{}.com", "a".repeat(MAX_TARGET_LEN));
        let input = format!("beam2://{key}@beam.example.com:443?sni={long_sni}");
        assert_eq!(parse(&input).err(), Some(LinkError::Sni));

        let mut link = sample_link();
        link.sni = "bad_sni.example.com".to_owned();
        assert_eq!(link.to_link_string().err(), Some(LinkError::Sni));
    }

    #[test]
    fn rejects_invalid_names_and_percent_escapes() {
        let base = format!(
            "beam2://{}@beam.example.com:443?sni=whatsapp.net&name=",
            key_text()
        );
        let cases = [
            ("bad%", LinkError::PercentEncoding),
            ("bad%2", LinkError::PercentEncoding),
            ("bad%ZZ", LinkError::PercentEncoding),
            ("%FF", LinkError::PercentEncoding),
            ("%00", LinkError::Name),
            ("%0A", LinkError::Name),
            ("%7F", LinkError::Name),
            ("%C2%85", LinkError::Name),
            ("bad+plus", LinkError::Name),
            ("bad/slash", LinkError::Name),
            ("bad#hash", LinkError::Name),
            ("bad space", LinkError::IllegalCharacter),
        ];
        for (value, expected) in cases {
            let input = format!("{base}{value}");
            assert_eq!(parse(&input).err(), Some(expected), "{value}");
        }
        let decoded = parse(&format!("{base}raw%20space%20ok")).expect("valid encoded name");
        assert_eq!(decoded.name, "raw space ok");

        let sixty_five = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(
            parse(&format!("{base}{sixty_five}")).err(),
            Some(LinkError::Name)
        );

        let sixty_four = "a".repeat(MAX_NAME_LEN);
        assert_eq!(
            parse(&format!("{base}{sixty_four}"))
                .expect("max size")
                .name,
            sixty_four
        );

        let encoded_over = "%C3%A9".repeat(MAX_NAME_LEN / 2 + 2);
        assert_eq!(
            parse(&format!("{base}{encoded_over}")).err(),
            Some(LinkError::Name)
        );

        let mut link = sample_link();
        link.name = "line\nbreak".to_owned();
        assert_eq!(link.to_link_string().err(), Some(LinkError::Name));
        link.name = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(link.to_link_string().err(), Some(LinkError::Name));
    }

    #[test]
    fn rejects_oversized_input() {
        let mut input = sample_link().to_link_string().expect("valid link");
        assert!(parse(&input).is_ok());
        input.push_str(&"a".repeat(MAX_LINK_LEN));
        assert_eq!(parse(&input).err(), Some(LinkError::TooLong));

        let mut huge_host = sample_link();
        huge_host.host = "a".repeat(MAX_TARGET_LEN + 1);
        assert_eq!(huge_host.to_link_string().err(), Some(LinkError::Host));
    }

    #[test]
    fn debug_redacts_key_and_errors_do_not_embed_input() {
        let link = sample_link();
        let debug = format!("{link:?}");
        assert!(debug.contains("key: \"<redacted>\""), "{debug}");
        assert!(!debug.contains(&key_text()), "{debug}");
        assert!(debug.contains("my server"), "{debug}");

        let secret_looking_key = URL_SAFE_NO_PAD.encode([0x42u8; AUTH_KEY_LEN]);
        let input = format!("beam2://{secret_looking_key}@beam.example.com:443");
        let error = parse(&input).expect_err("weak key must fail");
        for rendered in [format!("{error}"), format!("{error:?}")] {
            assert!(!rendered.contains(&secret_looking_key), "{rendered}");
            assert!(!rendered.contains("beam2://"), "{rendered}");
        }
    }

    #[test]
    fn round_trips_and_validates_optional_pin() {
        let pin = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let mut link = sample_link();
        link.pin = Some(pin.clone());
        let formatted = link.to_link_string().expect("link with pin formats");
        assert!(formatted.contains(&format!("&pin={pin}")), "{formatted}");
        let parsed = parse(&formatted).expect("link with pin parses");
        assert_eq!(parsed.pin.as_deref(), Some(pin.as_str()));

        let without_pin = sample_link().to_link_string().expect("link without pin");
        assert!(!without_pin.contains("&pin="));
        assert_eq!(parse(&without_pin).expect("parses").pin, None);

        // Invalid pins: short, padded, non-base64url char, duplicate.
        let padded = format!("{pin}=");
        for bad in [
            "short",
            padded.as_str(),
            "bad!char!0000000000000000000000000000000000",
        ] {
            let mut bad_link = sample_link();
            bad_link.pin = Some(bad.to_owned());
            assert_eq!(bad_link.to_link_string().err(), Some(LinkError::Pin));
            let raw = format!("beam2://{}@beam.example.com:443?pin={bad}", key_text());
            assert_eq!(parse(&raw).err(), Some(LinkError::Pin));
        }

        let dup = format!(
            "beam2://{}@beam.example.com:443?pin={pin}&pin={pin}",
            key_text()
        );
        assert_eq!(parse(&dup).err(), Some(LinkError::DuplicateParameter));
    }
}
