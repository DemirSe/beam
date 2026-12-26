//! Pure bounded line protocol for client diagnostic and settings IPC commands.
//!
//! Grammar:
//!
//! ```text
//! STATUS
//! CONNECT
//! DISCONNECT
//! RESTART
//! GET_SETTINGS
//! SET_DNS <https-url>
//! SET_BYPASS on|off
//! DEBUG_LOG <0..=15>
//! ```
//!
//! A line is at most [`MAX_LINE_BYTES`] bytes including an optional single
//! terminator (`\n`, `\r\n`, or `\r`). Errors carry only static codes and
//! messages, and [`Command`] debug output redacts the DNS URL, so a URL query
//! token or embedded credential cannot leak through diagnostics.

use std::fmt;

/// Maximum IPC line length in bytes.
pub const MAX_LINE_BYTES: usize = 4095;
/// Maximum `DEBUG_LOG` window in minutes.
pub const MAX_DEBUG_LOG_MINUTES: u8 = 15;
/// Maximum DNS URL length so `SET_DNS <url>\r\n` fits in [`MAX_LINE_BYTES`].
pub const MAX_DNS_URL_BYTES: usize = MAX_LINE_BYTES - "SET_DNS ".len() - 2;

const MAX_ERROR_CODE_CHARS: usize = 32;
const MAX_ERROR_MESSAGE_BYTES: usize = 512;
const MAX_REPLY_KEY_CHARS: usize = 32;
const MAX_REPLY_VALUE_CHARS: usize = 256;

/// A static, sanitized protocol error ready for [`format_err_reply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    /// Short machine-readable error code.
    pub code: &'static str,
    /// Human-readable message; never contains input data.
    pub message: &'static str,
}

impl ProtocolError {
    const fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code;
        let message = self.message;
        write!(f, "{code}: {message}")
    }
}

impl std::error::Error for ProtocolError {}

/// A validated HTTPS DNS URL.
///
/// The raw URL is only exposed through [`DnsUrl::as_str`]. `Debug` always
/// prints `[redacted]` so logging a parsed command cannot leak credentials or
/// query tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct DnsUrl(String);

impl DnsUrl {
    /// Returns the validated URL text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DnsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DnsUrl([redacted])")
    }
}

/// A validated `DEBUG_LOG` duration in minutes (`0..=15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DebugLogMinutes(u8);

impl DebugLogMinutes {
    /// Minimum accepted `DEBUG_LOG` minutes.
    pub const MIN: u8 = 0;
    /// Maximum accepted `DEBUG_LOG` minutes.
    pub const MAX: u8 = MAX_DEBUG_LOG_MINUTES;

    /// Creates a bounded duration, rejecting values above 15.
    pub fn new(minutes: u8) -> Result<Self, ProtocolError> {
        if minutes > MAX_DEBUG_LOG_MINUTES {
            return Err(ProtocolError::new(
                "debug_log_out_of_range",
                "DEBUG_LOG minutes must be between 0 and 15",
            ));
        }
        Ok(Self(minutes))
    }

    /// Returns the duration in minutes.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// One parsed IPC command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Report client status.
    Status,
    /// Connect the tunnel.
    Connect,
    /// Disconnect the tunnel.
    Disconnect,
    /// Restart the tunnel.
    Restart,
    /// Read sanitized client settings.
    GetSettings,
    /// Set the DNS-over-HTTPS URL (redacted in `Debug`).
    SetDns(DnsUrl),
    /// Enable or disable bypass routing.
    SetBypass(bool),
    /// Enable debug logging for `0..=15` minutes.
    DebugLog(DebugLogMinutes),
}

/// Parses one bounded command line.
///
/// Accepts at most one trailing `\n`, `\r\n`, or `\r`. The error returned is
/// always static and never echoes the input line.
pub fn parse_command(line: &[u8]) -> Result<Command, ProtocolError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::new(
            "too_long",
            "command line is longer than the 4095 byte limit",
        ));
    }
    let body = strip_line_terminator(line);
    if body.iter().any(|byte| *byte == b'\r' || *byte == b'\n') {
        return Err(ProtocolError::new(
            "bad_request",
            "command line must contain exactly one line",
        ));
    }
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(_) => {
            return Err(ProtocolError::new(
                "bad_request",
                "command line is not valid UTF-8",
            ));
        }
    };
    if text.chars().any(char::is_control) {
        return Err(ProtocolError::new(
            "bad_request",
            "command line must not contain control characters",
        ));
    }

    match text {
        "" => Err(ProtocolError::new("empty_command", "command line is empty")),
        "STATUS" => Ok(Command::Status),
        "CONNECT" => Ok(Command::Connect),
        "DISCONNECT" => Ok(Command::Disconnect),
        "RESTART" => Ok(Command::Restart),
        "GET_SETTINGS" => Ok(Command::GetSettings),
        _ => parse_argument_command(text),
    }
}

fn parse_argument_command(text: &str) -> Result<Command, ProtocolError> {
    if let Some(arg) = text.strip_prefix("SET_DNS ") {
        return parse_dns_url(arg).map(Command::SetDns);
    }
    if text == "SET_DNS" {
        return Err(ProtocolError::new(
            "missing_dns_url",
            "SET_DNS requires an https URL",
        ));
    }

    if let Some(arg) = text.strip_prefix("SET_BYPASS ") {
        return match arg {
            "on" => Ok(Command::SetBypass(true)),
            "off" => Ok(Command::SetBypass(false)),
            _ => Err(ProtocolError::new(
                "bad_bypass",
                "SET_BYPASS expects on or off",
            )),
        };
    }
    if text == "SET_BYPASS" {
        return Err(ProtocolError::new(
            "missing_bypass_mode",
            "SET_BYPASS expects on or off",
        ));
    }

    if let Some(arg) = text.strip_prefix("DEBUG_LOG ") {
        return parse_debug_minutes(arg).map(Command::DebugLog);
    }
    if text == "DEBUG_LOG" {
        return Err(ProtocolError::new(
            "missing_minutes",
            "DEBUG_LOG requires a minute value between 0 and 15",
        ));
    }

    Err(ProtocolError::new("unknown_command", "unknown command"))
}

/// Validates an HTTPS DNS URL without echoing it in any error.
pub fn parse_dns_url(raw: &str) -> Result<DnsUrl, ProtocolError> {
    if raw.is_empty() {
        return Err(ProtocolError::new(
            "missing_dns_url",
            "SET_DNS requires an https URL",
        ));
    }
    if raw.len() > MAX_DNS_URL_BYTES {
        return Err(ProtocolError::new(
            "dns_url_too_long",
            "DNS URL is longer than the line limit allows",
        ));
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(ProtocolError::new(
            "bad_dns_url",
            "DNS URL must not contain whitespace or control characters",
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(ProtocolError::new(
            "bad_dns_url",
            "DNS URL must start with https://",
        ));
    };
    let authority_end = match rest.find(['/', '?', '#']) {
        Some(index) => index,
        None => rest.len(),
    };
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() {
        return Err(ProtocolError::new(
            "bad_dns_url",
            "DNS URL must include a host",
        ));
    }
    if authority.contains('@') {
        return Err(ProtocolError::new(
            "bad_dns_url",
            "DNS URL must not contain userinfo credentials",
        ));
    }
    validate_dns_authority(authority)?;
    Ok(DnsUrl(raw.to_owned()))
}

fn validate_dns_authority(authority: &str) -> Result<(), ProtocolError> {
    let bad = || ProtocolError::new("bad_dns_url", "DNS URL authority is malformed");

    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((addr, rest)) = bracketed.split_once(']') else {
            return Err(bad());
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        if rest.is_empty() {
            return Ok(());
        }
        let Some(port) = rest.strip_prefix(':') else {
            return Err(bad());
        };
        validate_dns_port(port).map_err(|_| bad())
    } else {
        if authority.contains(['[', ']']) {
            return Err(bad());
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        validate_dns_host(host).map_err(|_| bad())?;
        if let Some(port) = port {
            validate_dns_port(port).map_err(|_| bad())?;
        }
        Ok(())
    }
}

fn validate_dns_host(host: &str) -> Result<(), ()> {
    if host.is_empty() || host.len() > 253 {
        return Err(());
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(());
        }
    }
    Ok(())
}

fn validate_dns_port(port: &str) -> Result<(), ()> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    if port.starts_with('0') {
        return Err(());
    }
    let value: u16 = port.parse().map_err(|_| ())?;
    if value == 0 {
        return Err(());
    }
    Ok(())
}

fn parse_debug_minutes(arg: &str) -> Result<DebugLogMinutes, ProtocolError> {
    if arg.is_empty() {
        return Err(ProtocolError::new(
            "missing_minutes",
            "DEBUG_LOG requires a minute value between 0 and 15",
        ));
    }
    if arg.len() > 2 || !arg.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProtocolError::new(
            "bad_minutes",
            "DEBUG_LOG minutes must be an integer between 0 and 15",
        ));
    }
    if arg.len() > 1 && arg.starts_with('0') {
        return Err(ProtocolError::new(
            "bad_minutes",
            "DEBUG_LOG minutes must not have leading zeros",
        ));
    }
    let mut value: u8 = 0;
    for byte in arg.bytes() {
        value = value * 10 + (byte - b'0');
    }
    DebugLogMinutes::new(value)
}

/// Formats a command as its canonical single line without a trailing newline.
///
/// The result is bounded to [`MAX_LINE_BYTES`] by construction: the only
/// variable-length argument is a validated [`DnsUrl`].
pub fn format_command(command: &Command) -> String {
    match command {
        Command::Status => String::from("STATUS"),
        Command::Connect => String::from("CONNECT"),
        Command::Disconnect => String::from("DISCONNECT"),
        Command::Restart => String::from("RESTART"),
        Command::GetSettings => String::from("GET_SETTINGS"),
        Command::SetDns(url) => {
            let url = url.as_str();
            format!("SET_DNS {url}")
        }
        Command::SetBypass(true) => String::from("SET_BYPASS on"),
        Command::SetBypass(false) => String::from("SET_BYPASS off"),
        Command::DebugLog(minutes) => {
            let minutes = minutes.get();
            format!("DEBUG_LOG {minutes}")
        }
    }
}

/// Formats a bounded `OK` reply line without a trailing newline.
///
/// Keys and values are sanitized to single-line tokens and fields that would
/// exceed [`MAX_LINE_BYTES`] are skipped.
pub fn format_ok_reply(fields: &[(&str, &str)]) -> String {
    let mut reply = String::from("OK");
    for (key, value) in fields {
        let key = wire_token(key, MAX_REPLY_KEY_CHARS);
        let value = wire_token(value, MAX_REPLY_VALUE_CHARS);
        if key.is_empty() {
            continue;
        }
        let added = 1 + key.len() + 1 + value.len();
        if reply.len() + added > MAX_LINE_BYTES {
            continue;
        }
        reply.push(' ');
        reply.push_str(&key);
        reply.push('=');
        reply.push_str(&value);
    }
    reply
}

/// Formats a bounded `ERR` reply line without a trailing newline.
///
/// Error text is sanitized to a single line; parser errors never contain input
/// data, so no URL or secret is echoed.
pub fn format_err_reply(error: ProtocolError) -> String {
    let code = wire_token(error.code, MAX_ERROR_CODE_CHARS);
    let code = if code.is_empty() {
        String::from("error")
    } else {
        code
    };
    let prefix = format!("ERR code={code} msg=");
    let budget = MAX_LINE_BYTES
        .saturating_sub(prefix.len())
        .min(MAX_ERROR_MESSAGE_BYTES);
    let message = sanitize_message(error.message, budget);
    let mut reply = prefix;
    reply.push_str(&message);
    reply
}

fn strip_line_terminator(line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_suffix(b"\r\n") {
        return rest;
    }
    if let Some(rest) = line.strip_suffix(b"\n") {
        return rest;
    }
    if let Some(rest) = line.strip_suffix(b"\r") {
        return rest;
    }
    line
}

fn wire_token(value: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars));
    for ch in value.chars().take(max_chars) {
        out.push(if ch.is_control() || ch.is_whitespace() {
            '_'
        } else {
            ch
        });
    }
    out
}

fn sanitize_message(value: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_bytes));
    for ch in value.chars() {
        let rendered = if ch.is_control() { ' ' } else { ch };
        if out.len() + rendered.len_utf8() > max_bytes {
            break;
        }
        out.push(rendered);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Command, ProtocolError> {
        parse_command(line.as_bytes())
    }

    fn expect_dns(line: &str) -> DnsUrl {
        match parse(line) {
            Ok(Command::SetDns(url)) => url,
            _ => DnsUrl(String::new()),
        }
    }

    fn expect_err(line: &str) -> ProtocolError {
        match parse(line) {
            Err(err) => err,
            Ok(_) => ProtocolError {
                code: "unexpected_ok",
                message: "expected parse error",
            },
        }
    }

    #[test]
    fn parses_all_supported_commands() {
        assert_eq!(parse("STATUS"), Ok(Command::Status));
        assert_eq!(parse("CONNECT"), Ok(Command::Connect));
        assert_eq!(parse("DISCONNECT"), Ok(Command::Disconnect));
        assert_eq!(parse("RESTART"), Ok(Command::Restart));
        assert_eq!(parse("GET_SETTINGS"), Ok(Command::GetSettings));

        assert_eq!(
            expect_dns("SET_DNS https://dns.example/dns-query").as_str(),
            "https://dns.example/dns-query"
        );
        assert_eq!(parse("SET_BYPASS on"), Ok(Command::SetBypass(true)));
        assert_eq!(parse("SET_BYPASS off"), Ok(Command::SetBypass(false)));
        assert_eq!(
            parse("DEBUG_LOG 0"),
            Ok(Command::DebugLog(DebugLogMinutes(0)))
        );
        assert_eq!(
            parse("DEBUG_LOG 15"),
            Ok(Command::DebugLog(DebugLogMinutes(15)))
        );
    }

    #[test]
    fn accepts_one_line_terminator() {
        assert_eq!(parse("STATUS\n"), Ok(Command::Status));
        assert_eq!(parse("STATUS\r\n"), Ok(Command::Status));
        assert_eq!(parse("STATUS\r"), Ok(Command::Status));
        assert_eq!(
            parse("DEBUG_LOG 5\n"),
            Ok(Command::DebugLog(DebugLogMinutes(5)))
        );
        assert_eq!(
            parse("STATUS\n\n"),
            Err(ProtocolError {
                code: "bad_request",
                message: "command line must contain exactly one line",
            })
        );
        assert_eq!(
            parse("STATUS\nRESTART"),
            Err(ProtocolError {
                code: "bad_request",
                message: "command line must contain exactly one line",
            })
        );
    }

    #[test]
    fn rejects_bad_lines_and_unknown_commands() {
        assert_eq!(expect_err("").code, "empty_command");
        assert_eq!(expect_err("  STATUS").code, "unknown_command");
        assert_eq!(expect_err("STATUS ").code, "unknown_command");
        assert_eq!(expect_err("status").code, "unknown_command");
        assert_eq!(
            expect_err("IMPORT_LINK vless://secret").code,
            "unknown_command"
        );
        assert_eq!(expect_err("UNKNOWN").code, "unknown_command");

        let non_utf8 = [0xff, 0xfe];
        assert_eq!(
            parse_command(&non_utf8).err().map(|err| err.code),
            Some("bad_request")
        );
        assert_eq!(expect_err("STATUS\x07").code, "bad_request");
        assert_eq!(expect_err("STATUS\t").code, "bad_request");

        let too_long = vec![b'A'; MAX_LINE_BYTES + 1];
        assert_eq!(
            parse_command(&too_long).err().map(|err| err.code),
            Some("too_long")
        );
    }

    #[test]
    fn set_dns_requires_bounded_https_url() {
        assert_eq!(expect_err("SET_DNS").code, "missing_dns_url");
        assert_eq!(expect_err("SET_DNS ").code, "missing_dns_url");
        assert_eq!(
            expect_err("SET_DNS http://dns.example/q").code,
            "bad_dns_url"
        );
        assert_eq!(expect_err("SET_DNS https://").code, "bad_dns_url");
        assert_eq!(expect_err("SET_DNS https:///path").code, "bad_dns_url");
        assert_eq!(
            expect_err("SET_DNS https://dns.example/a b").code,
            "bad_dns_url"
        );
        assert_eq!(
            expect_err("SET_DNS  https://dns.example").code,
            "bad_dns_url"
        );

        let overlong = format!("https://{}", "a".repeat(MAX_DNS_URL_BYTES));
        assert_eq!(
            parse_dns_url(&overlong).err().map(|err| err.code),
            Some("dns_url_too_long")
        );

        let max_url = format!(
            "https://dns.example/{}",
            "a".repeat(MAX_DNS_URL_BYTES - "https://dns.example/".len())
        );
        let command = format!("SET_DNS {max_url}");
        assert_eq!(command.len(), MAX_LINE_BYTES - 2);
        assert_eq!(expect_dns(&command).as_str().len(), MAX_DNS_URL_BYTES);
        let with_crlf = format!("{command}\r\n");
        assert_eq!(with_crlf.len(), MAX_LINE_BYTES);
        assert_eq!(parse_command(with_crlf.as_bytes()).err(), None);
    }

    #[test]
    fn set_bypass_only_accepts_on_or_off() {
        assert_eq!(expect_err("SET_BYPASS").code, "missing_bypass_mode");
        assert_eq!(expect_err("SET_BYPASS ").code, "bad_bypass");
        assert_eq!(expect_err("SET_BYPASS yes").code, "bad_bypass");
        assert_eq!(expect_err("SET_BYPASS ON").code, "bad_bypass");
        assert_eq!(expect_err("SET_BYPASS on off").code, "bad_bypass");
        assert_eq!(expect_err("SET_BYPASS on ").code, "bad_bypass");
    }

    #[test]
    fn debug_log_accepts_only_zero_through_fifteen() {
        assert_eq!(expect_err("DEBUG_LOG").code, "missing_minutes");
        assert_eq!(expect_err("DEBUG_LOG ").code, "missing_minutes");
        assert_eq!(expect_err("DEBUG_LOG 16").code, "debug_log_out_of_range");
        assert_eq!(expect_err("DEBUG_LOG 99").code, "debug_log_out_of_range");
        assert_eq!(expect_err("DEBUG_LOG 01").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG 00").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG -1").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG +1").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG 1.5").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG abc").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG 100").code, "bad_minutes");
        assert_eq!(expect_err("DEBUG_LOG 1 2").code, "bad_minutes");

        assert_eq!(
            DebugLogMinutes::new(16).err().map(|err| err.code),
            Some("debug_log_out_of_range")
        );
        assert_eq!(DebugLogMinutes::new(0).map(DebugLogMinutes::get), Ok(0));
        assert_eq!(DebugLogMinutes::new(15).map(DebugLogMinutes::get), Ok(15));
        assert_eq!(DebugLogMinutes::MIN, 0);
        assert_eq!(DebugLogMinutes::MAX, 15);
    }

    #[test]
    fn format_command_round_trips_and_stays_bounded() {
        let commands = [
            Command::Status,
            Command::Connect,
            Command::Disconnect,
            Command::Restart,
            Command::GetSettings,
            Command::SetBypass(true),
            Command::SetBypass(false),
            Command::DebugLog(DebugLogMinutes(0)),
            Command::DebugLog(DebugLogMinutes(15)),
        ];
        for command in &commands {
            let line = format_command(command);
            assert!(line.len() <= MAX_LINE_BYTES);
            assert!(!line.contains('\n'));
            assert_eq!(parse_command(line.as_bytes()), Ok(command.clone()));
        }

        let url = parse_dns_url("https://dns.example/dns-query?token=abc").ok();
        let url = match url {
            Some(url) => url,
            None => DnsUrl(String::from("https://fallback.example")),
        };
        let command = Command::SetDns(url);
        let line = format_command(&command);
        assert_eq!(line, "SET_DNS https://dns.example/dns-query?token=abc");
        assert_eq!(parse_command(line.as_bytes()), Ok(command));
    }

    #[test]
    fn debug_and_errors_redact_urls_and_secrets() {
        let secret = "super-secret-token";
        let url = format!("https://dns.example/q?token={secret}");
        let command = match parse(&format!("SET_DNS {url}")) {
            Ok(command) => command,
            Err(_) => Command::Status,
        };
        let debug = format!("{command:?}");
        assert!(debug.contains("DnsUrl([redacted])"));
        assert!(!debug.contains(secret));
        assert!(!debug.contains("dns.example"));
        assert!(!debug.contains(&url));

        let bad = parse(&format!("SET_DNS http://dns.example/?token={secret}"));
        let error = match bad {
            Err(err) => err,
            Ok(_) => ProtocolError {
                code: "unexpected_ok",
                message: "test",
            },
        };
        assert_eq!(error.code, "bad_dns_url");
        let rendered = format!("{error:?} {error} {}", format_err_reply(error));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("http://"));
    }

    #[test]
    fn replies_are_bounded_and_single_line() {
        let fields: Vec<(String, String)> = (0..200)
            .map(|index| {
                (
                    format!("key_{index}"),
                    format!("value_{index}_with_some_extra_text"),
                )
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let reply = format_ok_reply(&borrowed);
        assert!(reply.starts_with("OK"));
        assert!(reply.len() <= MAX_LINE_BYTES);
        assert!(!reply.contains('\n'));
        assert!(!reply.contains('\r'));

        let sanitized = format_ok_reply(&[("key\n", "value\r\nmore")]);
        assert_eq!(sanitized, "OK key_=value__more");

        let error = ProtocolError {
            code: "bad\ncode",
            message: "line one\nline two\r\nline three",
        };
        let err_reply = format_err_reply(error);
        assert_eq!(
            err_reply,
            "ERR code=bad_code msg=line one line two  line three"
        );
        assert!(err_reply.len() <= MAX_LINE_BYTES);
        assert!(!err_reply.contains('\n'));
        assert!(!err_reply.contains('\r'));

        let long_error = ProtocolError {
            code: "",
            message: "",
        };
        assert_eq!(format_err_reply(long_error), "ERR code=error msg=");
    }

    #[test]
    fn rejects_dns_url_userinfo() {
        let secret = "super-secret-pass";
        let line = format!("SET_DNS https://user:{secret}@dns.example/dns-query\n");
        let error = parse_command(line.as_bytes()).expect_err("userinfo must be rejected");
        assert_eq!(error.code, "bad_dns_url");
        let rendered = format!("{error:?} {error} {}", format_err_reply(error));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("user:"));
    }

    #[test]
    fn rejects_malformed_dns_authority() {
        for url in [
            "https://:443",
            "https://[]",
            "https://example.com:99999",
            "https://example.com:0",
            "https://a..b/",
            "https://foo-.bar.com/",
            "https://foo.-bar.com/",
            "https://[::1",
            "https://[::1]x",
            "https://[127.0.0.1]",
            "https://[::1]:",
            "https://example.com:+443",
            "https://example.com:0443",
        ] {
            let error = parse_dns_url(url).expect_err("malformed authority must be rejected");
            assert_eq!(error.code, "bad_dns_url", "url: {url}");
        }

        let host = parse_dns_url("https://dns.example.com/dns-query")
            .expect("valid hostname DNS URL must pass");
        assert_eq!(host.as_str(), "https://dns.example.com/dns-query");
        let ipv6 = parse_dns_url("https://[::1]:8443/dns-query")
            .expect("valid bracketed IPv6 DNS URL must pass");
        assert_eq!(ipv6.as_str(), "https://[::1]:8443/dns-query");
    }
}
