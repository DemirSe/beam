//! One-shot `beam2://` probe for `beam-client --probe-v2`.
//!
//! Reads one bounded link from stdin (never argv, so the shared key cannot
//! appear in a process listing), authenticates one TLS 1.3 control session,
//! measures one ping RTT, and prints non-secret JSON. Error strings are static
//! and never echo the link, key, certificate pin, or payload bytes.

use std::io::Read;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beam_core::v2::client::{V2ClientError, V2Session};
use beam_core::v2::frame::ChannelKind;
use beam_core::v2::link::{self, MAX_LINK_LEN};

/// Outer deadline for TCP connect, TLS handshake, and authentication.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Deadline for the Ping/Pong round trip.
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Outer deadline for a clean TLS shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Raw stdin cap: one 1024-byte link plus at most a trailing CRLF.
const STDIN_READ_LIMIT: u64 = MAX_LINK_LEN as u64 + 2;

const ERR_READ: &str = "cannot read beam2 link from stdin";
const ERR_EMPTY: &str = "no beam2 link on stdin";
const ERR_TOO_LONG: &str = "beam2 link exceeds 1024 bytes";
const ERR_INVALID_LINK: &str = "invalid beam2 link";

struct ProbeReport {
    host: String,
    port: u16,
    sni: String,
    rtt_ms: u64,
}

/// Runs `--probe-v2`: reads the link from stdin, probes it, and prints JSON.
pub(crate) fn run() -> ExitCode {
    match read_link_from(std::io::stdin().lock()).and_then(|link| run_probe(&link)) {
        Ok(report) => {
            println!(
                "{}",
                success_json(&report.host, report.port, &report.sni, report.rtt_ms)
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", error_json(error));
            ExitCode::from(1)
        }
    }
}

/// Reads and trims one bounded `beam2://` link from `reader`.
fn read_link_from<R: Read>(reader: R) -> Result<String, &'static str> {
    let raw = beam_core::bounded_read::read_bounded_text_from(reader, STDIN_READ_LIMIT, ERR_READ)
        .map_err(|_| ERR_READ)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ERR_EMPTY);
    }
    if trimmed.len() > MAX_LINK_LEN {
        return Err(ERR_TOO_LONG);
    }
    Ok(trimmed.to_owned())
}

fn run_probe(link_text: &str) -> Result<ProbeReport, &'static str> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "failed to initialize runtime")?;
    runtime.block_on(probe_link_text(link_text))
}

async fn probe_link_text(link_text: &str) -> Result<ProbeReport, &'static str> {
    let link_text = link_text.trim();
    if link_text.is_empty() {
        return Err(ERR_EMPTY);
    }
    let parsed = link::parse(link_text).map_err(|_| ERR_INVALID_LINK)?;

    let connect = tokio::time::timeout(
        CONNECT_TIMEOUT,
        V2Session::connect_from_link(&parsed, ChannelKind::Control),
    )
    .await
    .map_err(|_| "connect timed out")?;
    let mut session = connect.map_err(|error| connect_error_label(&error))?;

    let nonce = ping_nonce();
    let started = tokio::time::Instant::now();
    let ping = session.ping(nonce, PING_TIMEOUT).await;
    let elapsed = started.elapsed();

    match ping {
        Ok(echoed) if echoed == nonce => {
            let rtt_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
            match tokio::time::timeout(SHUTDOWN_TIMEOUT, session.shutdown()).await {
                Ok(Ok(())) => Ok(ProbeReport {
                    host: parsed.host,
                    port: parsed.port,
                    sni: parsed.sni,
                    rtt_ms,
                }),
                Ok(Err(error)) => Err(shutdown_error_label(&error)),
                Err(_) => Err("shutdown timed out"),
            }
        }
        Ok(_) => {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, session.shutdown()).await;
            Err("unexpected ping reply")
        }
        Err(error) => {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, session.shutdown()).await;
            Err(ping_error_label(&error))
        }
    }
}

fn ping_nonce() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(1)
}

fn connect_error_label(error: &V2ClientError) -> &'static str {
    match error {
        V2ClientError::VersionMismatch { .. } => "server rejected protocol version",
        V2ClientError::AuthRejected => "server rejected authentication",
        V2ClientError::Timeout => "connect timed out",
        V2ClientError::UnexpectedFrame => "unexpected handshake frame from server",
        V2ClientError::Frame(_) => "invalid handshake frame from server",
        V2ClientError::Io(_) => "connection failed",
        V2ClientError::InvalidSni => "beam2 link has an invalid sni",
        V2ClientError::MissingPin => "beam2 link is missing a certificate pin",
        V2ClientError::InvalidPin => "beam2 link has an invalid certificate pin",
    }
}

fn ping_error_label(error: &V2ClientError) -> &'static str {
    match error {
        V2ClientError::Timeout => "ping timed out",
        V2ClientError::UnexpectedFrame => "unexpected frame while awaiting pong",
        V2ClientError::Io(_) | V2ClientError::Frame(_) => "connection error during ping",
        _ => "ping failed",
    }
}

fn shutdown_error_label(error: &V2ClientError) -> &'static str {
    match error {
        V2ClientError::Timeout => "shutdown timed out",
        _ => "shutdown failed",
    }
}

fn success_json(host: &str, port: u16, sni: &str, rtt_ms: u64) -> String {
    format!(
        "{{\"ok\":true,\"host\":\"{}\",\"port\":{},\"sni\":\"{}\",\"rtt_ms\":{}}}",
        json_escape(host),
        port,
        json_escape(sni),
        rtt_ms
    )
}

fn error_json(error: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(error))
}

fn json_escape(input: &str) -> String {
    use std::fmt::Write as _;

    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\u{08}' => escaped.push_str("\\b"),
            '\u{0c}' => escaped.push_str("\\f"),
            ch if u32::from(ch) < 0x20 => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(ch));
            }
            ch => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn stdin_reader_rejects_empty_and_whitespace_only() {
        assert_eq!(read_link_from(Cursor::new(b"")).err(), Some(ERR_EMPTY));
        assert_eq!(
            read_link_from(Cursor::new(b" \r\n\t ")).err(),
            Some(ERR_EMPTY)
        );
    }

    #[test]
    fn stdin_reader_rejects_oversized_input() {
        let over_trimmed_limit = vec![b'a'; MAX_LINK_LEN + 1];
        assert_eq!(
            read_link_from(Cursor::new(over_trimmed_limit)).err(),
            Some(ERR_TOO_LONG)
        );
        let over_read_limit = vec![b'a'; MAX_LINK_LEN + 4];
        assert_eq!(
            read_link_from(Cursor::new(over_read_limit)).err(),
            Some(ERR_READ)
        );
    }

    #[test]
    fn stdin_reader_trims_surrounding_whitespace() {
        let input = b" \r\n\tbeam2://key@example.com:443?sni=example.com&name=test \n";
        assert_eq!(
            read_link_from(Cursor::new(input)),
            Ok("beam2://key@example.com:443?sni=example.com&name=test".to_owned())
        );
        let max_link = "a".repeat(MAX_LINK_LEN);
        let padded = format!("{max_link}\r\n");
        assert_eq!(read_link_from(Cursor::new(padded)), Ok(max_link));
    }

    #[test]
    fn success_json_has_expected_non_secret_fields() {
        let json = success_json("example.com", 443, "whatsapp.net", 17);
        assert_eq!(
            json,
            r#"{"ok":true,"host":"example.com","port":443,"sni":"whatsapp.net","rtt_ms":17}"#
        );
        assert!(!json.contains("beam2://"));
        assert!(!json.contains("key"));
        assert!(!json.contains("pin"));
    }

    #[test]
    fn error_json_escapes_and_carries_static_text() {
        assert_eq!(
            error_json("invalid beam2 link"),
            r#"{"ok":false,"error":"invalid beam2 link"}"#
        );
        assert_eq!(
            error_json("quote \" and slash \\"),
            r#"{"ok":false,"error":"quote \" and slash \\"}"#
        );
    }

    #[tokio::test]
    async fn invalid_link_error_never_echoes_input_or_key() {
        let secret = "beam2://SUPERSECRETKEY@example.com:443?sni=example.com&pin=SECRETPIN";
        let result = probe_link_text(secret).await;
        assert!(matches!(&result, Err(ERR_INVALID_LINK)));
        let json = match result {
            Err(error) => error_json(error),
            Ok(_) => String::new(),
        };
        assert_eq!(json, r#"{"ok":false,"error":"invalid beam2 link"}"#);
        assert!(!json.contains("SUPERSECRETKEY"));
        assert!(!json.contains("SECRETPIN"));
        assert!(!json.contains("beam2://"));
    }
}
