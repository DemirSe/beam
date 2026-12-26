//! Pure desktop-settings state and bounded config patchers.
//!
//! Everything in this module is pure (no I/O, no clock, no OS calls), so the
//! unit tests run on every host. Errors carry only static diagnostics and never
//! echo a URL, a TOML source line, or a credential.

use std::fmt;

use crate::ipc_protocol::MAX_DNS_URL_BYTES;

/// Maximum settings TOML size accepted, matching the client config load bound.
pub const MAX_SETTINGS_TOML_BYTES: usize = 256 * 1024;

/// Canonical comment inserted when the bounded debug-log window is disabled.
pub const DEBUG_DISABLED_NOTE: &str =
    "# beam-client: debug logging disabled (bounded window elapsed)";

const DNS_SECTION: &str = "dns";
const DNS_URL_KEY: &str = "doh_url";

/// Static, sanitized settings errors. No variant carries input text, so a
/// rejected URL or malformed TOML document cannot leak through diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    /// The DNS URL was empty.
    #[error("DNS URL is empty")]
    EmptyDnsUrl,
    /// The DNS URL exceeded [`MAX_DNS_URL_BYTES`].
    #[error("DNS URL exceeds the maximum length")]
    DnsUrlTooLong,
    /// The DNS URL did not start with `https://`.
    #[error("DNS URL must start with https://")]
    DnsUrlNotHttps,
    /// The DNS URL contained whitespace or a control character.
    #[error("DNS URL must not contain whitespace or control characters")]
    DnsUrlBadCharacters,
    /// The DNS URL had no authority host.
    #[error("DNS URL must include a host")]
    DnsUrlMissingHost,
    /// The DNS URL embedded `userinfo@`, which could carry credentials.
    #[error("DNS URL must not contain userinfo credentials")]
    DnsUrlUserInfo,
    /// The TOML document exceeded [`MAX_SETTINGS_TOML_BYTES`].
    #[error("configuration exceeds the maximum size")]
    ConfigTooLarge,
    /// The TOML document did not parse.
    #[error("configuration is not valid TOML")]
    InvalidToml,
    /// The TOML document shapes `[dns]` in a way the safe line patcher rejects.
    #[error("configuration uses an unsupported [dns] layout")]
    UnsupportedDnsLayout,
}

impl SettingsError {
    /// Stable short code suitable for IPC replies and structured logs.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyDnsUrl => "empty_dns_url",
            Self::DnsUrlTooLong => "dns_url_too_long",
            Self::DnsUrlNotHttps => "dns_url_not_https",
            Self::DnsUrlBadCharacters => "dns_url_bad_characters",
            Self::DnsUrlMissingHost => "dns_url_missing_host",
            Self::DnsUrlUserInfo => "dns_url_userinfo",
            Self::ConfigTooLarge => "config_too_large",
            Self::InvalidToml => "invalid_toml",
            Self::UnsupportedDnsLayout => "unsupported_dns_layout",
        }
    }
}

/// Non-secret desktop settings shown to the operator.
///
/// `dns_host` holds only a host name, never a full DoH URL path or query token.
/// `Debug` still prints `[redacted]` in place of the host so diagnostics cannot
/// accidentally identify a private resolver or leak a malformed value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SettingsSnapshot {
    /// Configured DNS host (no scheme, path, query, or credentials).
    pub dns_host: Option<String>,
    /// Whether bypass routing is enabled.
    pub bypass_enabled: bool,
    /// Seconds left in the bounded debug-log window (`0` when disabled).
    pub debug_remaining_secs: u64,
    /// Whether the client starts automatically at login/boot.
    pub autostart_enabled: bool,
}

impl fmt::Debug for SettingsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dns_host = self.dns_host.as_ref().map(|_| "[redacted]");
        f.debug_struct("SettingsSnapshot")
            .field("dns_host", &dns_host)
            .field("bypass_enabled", &self.bypass_enabled)
            .field("debug_remaining_secs", &self.debug_remaining_secs)
            .field("autostart_enabled", &self.autostart_enabled)
            .finish()
    }
}

/// Validates a DoH URL before it enters settings or a config file.
///
/// Enforces the same byte bound as `SET_DNS` IPC, requires lowercase
/// `https://`, rejects whitespace/control characters, requires a non-empty
/// authority host, and rejects any `user@`/`user:pass@` userinfo so embedded
/// credentials are never accepted.
pub fn validate_https_dns_url(url: &str) -> Result<(), SettingsError> {
    if url.is_empty() {
        return Err(SettingsError::EmptyDnsUrl);
    }
    if url.len() > MAX_DNS_URL_BYTES {
        return Err(SettingsError::DnsUrlTooLong);
    }
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(SettingsError::DnsUrlBadCharacters);
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(SettingsError::DnsUrlNotHttps);
    };
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len())
        .min(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() {
        return Err(SettingsError::DnsUrlMissingHost);
    }
    if authority.contains('@') {
        return Err(SettingsError::DnsUrlUserInfo);
    }
    Ok(())
}

/// Replaces or inserts `doh_url` inside `[dns]` while preserving every
/// unrelated section, key, blank line, and comment byte-for-byte.
///
/// When `[dns]` is missing, a new section is appended. The result is reparsed
/// and verified to carry the validated URL before being returned.
pub fn patch_dns_url_in_toml(toml: &str, url: &str) -> Result<String, SettingsError> {
    validate_https_dns_url(url)?;
    check_config_size(toml)?;

    let _parsed: toml::Table = toml::from_str(toml).map_err(|_| SettingsError::InvalidToml)?;
    let quoted = toml_basic_string(url);

    let lines = split_lines(toml);
    let metas = analyze_lines(&lines);
    let dns_header = metas.iter().position(|meta| {
        meta.header
            .is_some_and(|header| !header.array && header.name == DNS_SECTION)
    });

    let Some(header_idx) = dns_header else {
        // Allow appending when there is no explicit `[dns]` header (including
        // when `[dns.sub]` created an implicit table). An inline `dns = {...}`
        // or array table makes the appended header invalid; the reparsed
        // verification below rejects it as an unsupported layout.
        let key_line = format!("{DNS_URL_KEY} = {quoted}");
        let updated = append_dns_section(toml, &key_line);
        verify_dns_patch(&updated, url)?;
        return Ok(updated);
    };

    let section_end = metas
        .iter()
        .enumerate()
        .skip(header_idx.saturating_add(1))
        .find_map(|(idx, meta)| meta.header.map(|_| idx))
        .unwrap_or(lines.len());

    let existing_key = ((header_idx.saturating_add(1))..section_end).find_map(|idx| {
        let meta = metas.get(idx)?;
        if meta.starts_in_multiline || meta.header.is_some() {
            return None;
        }
        let line = lines.get(idx)?;
        find_doh_url_key_line(line.content).map(|(key_start, eq_idx)| (idx, key_start, eq_idx))
    });

    let updated = match existing_key {
        Some((key_idx, key_start, eq_idx)) => {
            let line = lines
                .get(key_idx)
                .ok_or(SettingsError::UnsupportedDnsLayout)?;
            let indent = line.content.get(..key_start).unwrap_or("");
            let mut replacement = format!("{indent}{DNS_URL_KEY} = {quoted}");

            let multiline = skip_horizontal_ws(line.content, eq_idx.saturating_add(1))
                .and_then(|value_start| multiline_delimiter_kind(line.content, value_start));

            if let Some(basic) = multiline {
                let value_start = skip_horizontal_ws(line.content, eq_idx.saturating_add(1))
                    .ok_or(SettingsError::UnsupportedDnsLayout)?;
                let (close_idx, close_end) =
                    find_multiline_end(&lines, key_idx, value_start, basic)
                        .ok_or(SettingsError::UnsupportedDnsLayout)?;
                let close_line = lines
                    .get(close_idx)
                    .ok_or(SettingsError::UnsupportedDnsLayout)?;
                if let Some(comment) =
                    trailing_comment(close_line.content.get(close_end..).unwrap_or(""))
                {
                    replacement.push(' ');
                    replacement.push_str(comment);
                }
                let ending = close_line.ending;
                replace_line_range(&lines, key_idx, close_idx, &replacement, ending)
            } else {
                if let Some(comment_start) =
                    find_rhs_comment_start(line.content, eq_idx.saturating_add(1))
                    && let Some(comment) = line.content.get(comment_start..)
                {
                    replacement.push(' ');
                    replacement.push_str(comment.trim_end());
                }
                replace_line_range(&lines, key_idx, key_idx, &replacement, line.ending)
            }
        }
        None => {
            let key_line = format!("{DNS_URL_KEY} = {quoted}");
            insert_after_line(&lines, header_idx, &key_line, newline_style(toml))
                .ok_or(SettingsError::UnsupportedDnsLayout)?
        }
    };

    verify_dns_patch(&updated, url)?;
    Ok(updated)
}

/// Ensures the canonical debug-disabled note is present exactly once, leaving
/// every other config line and comment intact.
///
/// Idempotent: re-running produces byte-identical output. Invalid TOML is
/// rejected without echoing source text.
pub fn patch_debug_disabled_note(toml: &str) -> Result<String, SettingsError> {
    check_config_size(toml)?;
    let _: toml::Table = toml::from_str(toml).map_err(|_| SettingsError::InvalidToml)?;

    let style = newline_style(toml);
    let lines = split_lines(toml);
    let mut out = String::with_capacity(
        toml.len()
            .saturating_add(DEBUG_DISABLED_NOTE.len())
            .saturating_add(style.len()),
    );
    out.push_str(DEBUG_DISABLED_NOTE);
    out.push_str(style);
    for line in &lines {
        if line.content.trim() == DEBUG_DISABLED_NOTE {
            continue;
        }
        out.push_str(line.content);
        out.push_str(line.ending);
    }
    check_config_size(&out)?;
    Ok(out)
}

fn check_config_size(toml: &str) -> Result<(), SettingsError> {
    if toml.len() > MAX_SETTINGS_TOML_BYTES {
        Err(SettingsError::ConfigTooLarge)
    } else {
        Ok(())
    }
}

fn verify_dns_patch(updated: &str, url: &str) -> Result<(), SettingsError> {
    check_config_size(updated)?;
    let parsed: toml::Table =
        toml::from_str(updated).map_err(|_| SettingsError::UnsupportedDnsLayout)?;
    let actual = parsed
        .get(DNS_SECTION)
        .and_then(toml::Value::as_table)
        .and_then(|dns| dns.get(DNS_URL_KEY))
        .and_then(toml::Value::as_str);
    if actual != Some(url) {
        return Err(SettingsError::UnsupportedDnsLayout);
    }
    Ok(())
}

fn toml_basic_string(value: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(ch));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Copy)]
struct Line<'a> {
    content: &'a str,
    ending: &'a str,
}

#[derive(Clone, Copy)]
struct TableHeader<'a> {
    name: &'a str,
    array: bool,
}

#[derive(Clone, Copy)]
struct LineMeta<'a> {
    header: Option<TableHeader<'a>>,
    starts_in_multiline: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MultiString {
    None,
    Basic,
    Literal,
}

fn split_lines(input: &str) -> Vec<Line<'_>> {
    let bytes = input.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\n') {
            let (content_end, ending_start) =
                if i > start && bytes.get(i.saturating_sub(1)) == Some(&b'\r') {
                    (i.saturating_sub(1), i.saturating_sub(1))
                } else {
                    (i, i)
                };
            if let (Some(content), Some(ending)) =
                (input.get(start..content_end), input.get(ending_start..=i))
            {
                lines.push(Line { content, ending });
            }
            start = i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    if start < bytes.len()
        && let Some(content) = input.get(start..)
    {
        lines.push(Line {
            content,
            ending: "",
        });
    }
    lines
}

fn analyze_lines<'a>(lines: &[Line<'a>]) -> Vec<LineMeta<'a>> {
    let mut state = MultiString::None;
    let mut metas = Vec::with_capacity(lines.len());
    for line in lines {
        let starts_in_multiline = state != MultiString::None;
        let header = if starts_in_multiline {
            None
        } else {
            parse_table_header(line.content)
        };
        metas.push(LineMeta {
            header,
            starts_in_multiline,
        });
        advance_multiline_state(line.content, &mut state);
    }
    metas
}

fn parse_table_header(line: &str) -> Option<TableHeader<'_>> {
    let trimmed = line.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let array = bytes.get(1) == Some(&b'[');
    let open_len = if array { 2 } else { 1 };
    let (close_idx, close_len) = if array {
        find_byte_pair(bytes, open_len, b']', b']')?
    } else {
        let idx = find_byte(bytes, open_len, b']')?;
        (idx, 1)
    };
    let inner = trimmed.get(open_len..close_idx)?;
    let after = trimmed.get(close_idx.saturating_add(close_len)..)?;
    let after_trimmed = after.trim_start();
    if !after_trimmed.is_empty() && !after_trimmed.starts_with('#') {
        return None;
    }
    Some(TableHeader {
        name: strip_header_quotes(inner.trim()),
        array,
    })
}

fn find_byte(bytes: &[u8], from: usize, needle: u8) -> Option<usize> {
    let mut i = from;
    while let Some(byte) = bytes.get(i) {
        if *byte == needle {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_byte_pair(bytes: &[u8], from: usize, first: u8, second: u8) -> Option<(usize, usize)> {
    let mut i = from;
    while let (Some(a), Some(b)) = (bytes.get(i), bytes.get(i.saturating_add(1))) {
        if *a == first && *b == second {
            return Some((i, 2));
        }
        i = i.saturating_add(1);
    }
    None
}

fn strip_header_quotes(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() < 2 {
        return name;
    }
    let first = bytes.first().copied().unwrap_or_default();
    let last = bytes.last().copied().unwrap_or_default();
    if ((first == b'"' && last == b'"') || (first == b'\'' && last == b'\''))
        && let Some(inner) = name.get(1..name.len().saturating_sub(1))
        && !inner.contains('\\')
        && !inner.as_bytes().contains(&first)
    {
        return inner;
    }
    name
}

fn advance_multiline_state(line: &str, state: &mut MultiString) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while let Some(byte) = bytes.get(i).copied() {
        match *state {
            MultiString::Basic => {
                if byte == b'\\' {
                    i = i.saturating_add(2);
                } else if starts_with_bytes_at(bytes, i, b"\"\"\"") {
                    *state = MultiString::None;
                    i = i.saturating_add(3);
                } else {
                    i = i.saturating_add(1);
                }
            }
            MultiString::Literal => {
                if starts_with_bytes_at(bytes, i, b"'''") {
                    *state = MultiString::None;
                    i = i.saturating_add(3);
                } else {
                    i = i.saturating_add(1);
                }
            }
            MultiString::None => match byte {
                b'#' => break,
                b'"' => {
                    if starts_with_bytes_at(bytes, i, b"\"\"\"") {
                        *state = MultiString::Basic;
                        i = i.saturating_add(3);
                    } else {
                        i = skip_single_line_basic(bytes, i.saturating_add(1));
                    }
                }
                b'\'' => {
                    if starts_with_bytes_at(bytes, i, b"'''") {
                        *state = MultiString::Literal;
                        i = i.saturating_add(3);
                    } else {
                        i = skip_single_line_literal(bytes, i.saturating_add(1));
                    }
                }
                _ => i = i.saturating_add(1),
            },
        }
    }
}

fn skip_single_line_basic(bytes: &[u8], mut i: usize) -> usize {
    while let Some(byte) = bytes.get(i).copied() {
        if byte == b'\\' {
            i = i.saturating_add(2);
        } else if byte == b'"' {
            return i.saturating_add(1);
        } else {
            i = i.saturating_add(1);
        }
    }
    i
}

fn skip_single_line_literal(bytes: &[u8], mut i: usize) -> usize {
    while let Some(byte) = bytes.get(i).copied() {
        if byte == b'\'' {
            return i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    i
}

fn find_doh_url_key_line(content: &str) -> Option<(usize, usize)> {
    let bytes = content.as_bytes();
    let start = content.len().saturating_sub(content.trim_start().len());
    let mut i = start;
    let first = bytes.get(i).copied()?;
    let (key_start, key_end) = if first == b'"' || first == b'\'' {
        let quote = first;
        i = i.saturating_add(1);
        let key_start = i;
        let mut key_end = None;
        while let Some(byte) = bytes.get(i).copied() {
            if byte == b'\\' {
                return None;
            }
            if byte == quote {
                key_end = Some(i);
                i = i.saturating_add(1);
                break;
            }
            i = i.saturating_add(1);
        }
        (key_start, key_end?)
    } else if is_bare_key_byte(first) {
        let key_start = i;
        while bytes.get(i).is_some_and(|byte| is_bare_key_byte(*byte)) {
            i = i.saturating_add(1);
        }
        (key_start, i)
    } else {
        return None;
    };

    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i = i.saturating_add(1);
    }
    if bytes.get(i) != Some(&b'=') {
        return None;
    }
    if content.get(key_start..key_end)? != DNS_URL_KEY {
        return None;
    }
    Some((start, i))
}

fn is_bare_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn skip_horizontal_ws(content: &str, from: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut i = from;
    bytes.get(i)?;
    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i = i.saturating_add(1);
    }
    Some(i)
}

fn multiline_delimiter_kind(content: &str, value_start: usize) -> Option<bool> {
    let bytes = content.as_bytes();
    if starts_with_bytes_at(bytes, value_start, b"\"\"\"") {
        Some(true)
    } else if starts_with_bytes_at(bytes, value_start, b"'''") {
        Some(false)
    } else {
        None
    }
}

fn starts_with_bytes_at(bytes: &[u8], at: usize, needle: &[u8]) -> bool {
    let Some(end) = at.checked_add(needle.len()) else {
        return false;
    };
    bytes.get(at..end) == Some(needle)
}

fn find_multiline_end(
    lines: &[Line<'_>],
    start_line: usize,
    value_start: usize,
    basic: bool,
) -> Option<(usize, usize)> {
    let delimiter: &[u8] = if basic { b"\"\"\"" } else { b"'''" };
    let mut line_idx = start_line;
    let mut start = value_start.checked_add(3)?;
    loop {
        let content = lines.get(line_idx)?.content;
        let bytes = content.as_bytes();
        let mut i = start;
        while i < bytes.len() {
            if basic && bytes.get(i) == Some(&b'\\') {
                i = i.saturating_add(2);
                continue;
            }
            if starts_with_bytes_at(bytes, i, delimiter) {
                return Some((line_idx, i.saturating_add(3)));
            }
            i = i.saturating_add(1);
        }
        line_idx = line_idx.checked_add(1)?;
        start = 0;
    }
}

fn find_rhs_comment_start(content: &str, from: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut i = from;
    while let Some(byte) = bytes.get(i).copied() {
        match byte {
            b'#' => return Some(i),
            b'"' => {
                if starts_with_bytes_at(bytes, i, b"\"\"\"") {
                    i = i.saturating_add(3);
                    while let Some(inner) = bytes.get(i).copied() {
                        if inner == b'\\' {
                            i = i.saturating_add(2);
                        } else if starts_with_bytes_at(bytes, i, b"\"\"\"") {
                            i = i.saturating_add(3);
                            break;
                        } else {
                            i = i.saturating_add(1);
                        }
                    }
                } else {
                    i = skip_single_line_basic(bytes, i.saturating_add(1));
                }
            }
            b'\'' => {
                if starts_with_bytes_at(bytes, i, b"'''") {
                    i = i.saturating_add(3);
                    while !starts_with_bytes_at(bytes, i, b"'''") {
                        if bytes.get(i).is_none() {
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    if starts_with_bytes_at(bytes, i, b"'''") {
                        i = i.saturating_add(3);
                    }
                } else {
                    i = skip_single_line_literal(bytes, i.saturating_add(1));
                }
            }
            _ => i = i.saturating_add(1),
        }
    }
    None
}

fn trailing_comment(after: &str) -> Option<&str> {
    let trimmed = after.trim_start_matches([' ', '\t']);
    if trimmed.starts_with('#') {
        Some(trimmed.trim_end())
    } else {
        None
    }
}

fn newline_style(input: &str) -> &'static str {
    if input.contains("\r\n") { "\r\n" } else { "\n" }
}

fn replace_line_range(
    lines: &[Line<'_>],
    start: usize,
    end_inclusive: usize,
    new_content: &str,
    new_ending: &str,
) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx == start {
            out.push_str(new_content);
            out.push_str(new_ending);
        } else if idx > start && idx <= end_inclusive {
            continue;
        } else {
            out.push_str(line.content);
            out.push_str(line.ending);
        }
    }
    out
}

fn insert_after_line(
    lines: &[Line<'_>],
    index: usize,
    new_content: &str,
    fallback_newline: &str,
) -> Option<String> {
    if index >= lines.len() {
        return None;
    }
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        out.push_str(line.content);
        out.push_str(line.ending);
        if idx == index {
            if line.ending.is_empty() {
                out.push_str(fallback_newline);
                out.push_str(new_content);
            } else {
                out.push_str(new_content);
                out.push_str(line.ending);
            }
        }
    }
    Some(out)
}

fn append_dns_section(toml: &str, key_line: &str) -> String {
    let style = newline_style(toml);
    let mut out = String::new();
    if toml.is_empty() {
        out.push_str("[dns]");
        out.push_str(style);
        out.push_str(key_line);
        out.push_str(style);
        return out;
    }
    out.push_str(toml);
    if !out.ends_with('\n') {
        out.push_str(style);
    }
    let ends_blank = out.ends_with("\n\n") || out.ends_with("\r\n\r\n");
    if !ends_blank {
        out.push_str(style);
    }
    out.push_str("[dns]");
    out.push_str(style);
    out.push_str(key_line);
    out.push_str(style);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_table(text: &str) -> Option<toml::Table> {
        toml::from_str(text).ok()
    }

    fn parsed_doh_url(text: &str) -> Option<String> {
        parse_table(text)?
            .get("dns")?
            .as_table()?
            .get("doh_url")?
            .as_str()
            .map(str::to_owned)
    }

    #[test]
    fn snapshot_debug_redacts_dns_host_and_keeps_non_secret_fields() {
        let secret = "profile-secret-987654";
        let snapshot = SettingsSnapshot {
            dns_host: Some(format!("{secret}.dns.example")),
            bypass_enabled: true,
            debug_remaining_secs: 321,
            autostart_enabled: false,
        };
        let rendered = format!("{snapshot:?}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(!rendered.contains("dns.example"), "{rendered}");
        assert!(rendered.contains("bypass_enabled: true"), "{rendered}");
        assert!(rendered.contains("debug_remaining_secs: 321"), "{rendered}");
        assert!(rendered.contains("autostart_enabled: false"), "{rendered}");

        let empty = SettingsSnapshot::default();
        let rendered = format!("{empty:?}");
        assert!(rendered.contains("dns_host: None"), "{rendered}");
        assert!(!rendered.contains("[redacted]"), "{rendered}");
        assert_eq!(empty.debug_remaining_secs, 0);
        assert!(!empty.bypass_enabled);
        assert!(!empty.autostart_enabled);
    }

    #[test]
    fn validates_bounded_https_dns_urls() {
        for good in [
            "https://1.1.1.1/dns-query",
            "https://dns.nextdns.io/abc123",
            "https://[2606:4700::1111]/dns-query",
            "https://dns.example/q?a=b#frag",
        ] {
            assert_eq!(validate_https_dns_url(good), Ok(()), "{good}");
        }

        let max_url = format!(
            "https://{}",
            "a".repeat(MAX_DNS_URL_BYTES.saturating_sub("https://".len()))
        );
        assert_eq!(max_url.len(), MAX_DNS_URL_BYTES);
        assert_eq!(validate_https_dns_url(&max_url), Ok(()));

        let overlong = format!("{max_url}a");
        assert_eq!(
            validate_https_dns_url(&overlong),
            Err(SettingsError::DnsUrlTooLong)
        );
    }

    #[test]
    fn rejects_malformed_dns_urls_without_echoing_input() {
        let cases = [
            ("", SettingsError::EmptyDnsUrl),
            ("http://dns.example/q", SettingsError::DnsUrlNotHttps),
            ("HTTPS://dns.example/q", SettingsError::DnsUrlNotHttps),
            ("https://", SettingsError::DnsUrlMissingHost),
            ("https:///dns-query", SettingsError::DnsUrlMissingHost),
            ("https://?q=1", SettingsError::DnsUrlMissingHost),
            (
                "https://dns.example/a b",
                SettingsError::DnsUrlBadCharacters,
            ),
            ("https://dns.example/\n", SettingsError::DnsUrlBadCharacters),
            (
                "https://dns.example/\u{7f}",
                SettingsError::DnsUrlBadCharacters,
            ),
            (" https://dns.example/q", SettingsError::DnsUrlBadCharacters),
            (
                "https://user:super-secret-pass@dns.example/q?token=secret-token",
                SettingsError::DnsUrlUserInfo,
            ),
            (
                "https://user@dns.example/q?token=secret-token",
                SettingsError::DnsUrlUserInfo,
            ),
            (
                "https://@dns.example/q?token=secret-token",
                SettingsError::DnsUrlUserInfo,
            ),
        ];

        for (url, expected) in cases {
            let err = validate_https_dns_url(url).expect_err("must reject");
            assert_eq!(err, expected, "{url}");
            let rendered = format!("{err} {err:?} {}", err.code());
            assert!(!rendered.contains("super-secret-pass"), "{rendered}");
            assert!(!rendered.contains("secret-token"), "{rendered}");
            assert!(!rendered.contains("dns.example"), "{rendered}");
            assert!(!rendered.contains("http://"), "{rendered}");
        }
    }

    #[test]
    fn patch_dns_updates_existing_key_and_preserves_comments_and_sections() {
        let config = r#"# top-level operator note
[server]
address = "203.0.113.10:443"
# keep this credential comment
sni = "whatsapp.net"
public_key = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"
short_id = "0123456789abcdef"
user_id = "00000000-0000-0000-0000-000000000000"

[dns]
enabled = true
# DoH target comment must survive
upstream = "https://dns.example/dns-query"
doh_url = "https://old.example/q?token=old-secret#frag" # inline note
cache_size = 1024

[limits]
max_tcp_connections = 128 # cap
# end comment
"#;
        let new_url = "https://new.example/dns-query?token=new-secret#frag";
        let updated = patch_dns_url_in_toml(config, new_url).expect("patch succeeds");

        assert!(!updated.contains("old-secret"), "{updated}");
        assert!(updated.contains("# top-level operator note"));
        assert!(updated.contains("# keep this credential comment"));
        assert!(updated.contains("# DoH target comment must survive"));
        assert!(updated.contains("# inline note"));
        assert!(updated.contains("# cap"));
        assert!(updated.contains("# end comment"));
        assert!(updated.contains("public_key = \"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo\""));
        assert!(updated.contains(&format!("doh_url = \"{new_url}\" # inline note")));
        assert_eq!(updated.matches("[dns]").count(), 1);

        let parsed = parse_table(&updated).expect("updated TOML parses");
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(new_url));
        let dns = parsed
            .get("dns")
            .and_then(toml::Value::as_table)
            .expect("dns table");
        assert_eq!(
            dns.get("upstream").and_then(toml::Value::as_str),
            Some("https://dns.example/dns-query")
        );
        assert_eq!(
            dns.get("cache_size").and_then(toml::Value::as_integer),
            Some(1024)
        );
        let limits = parsed
            .get("limits")
            .and_then(toml::Value::as_table)
            .expect("limits table");
        assert_eq!(
            limits
                .get("max_tcp_connections")
                .and_then(toml::Value::as_integer),
            Some(128)
        );
    }

    #[test]
    fn patch_dns_inserts_key_into_existing_dns_section() {
        let config = r#"[server]
address = "203.0.113.10:443"

[dns] # section comment
# describes the upstream
upstream = "https://1.1.1.1/dns-query"

[log]
level = "info"
"#;
        let url = "https://dns.example/dns-query";
        let updated = patch_dns_url_in_toml(config, url).expect("insert succeeds");
        assert!(updated.contains(&format!(
            "[dns] # section comment\ndoh_url = \"{url}\"\n# describes the upstream\n"
        )));
        assert!(updated.contains(&format!("doh_url = \"{url}\"\n")));
        assert_eq!(updated.matches("doh_url").count(), 1);
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));
        assert_eq!(
            parse_table(&updated).and_then(|t| t
                .get("log")
                .and_then(toml::Value::as_table)
                .and_then(|l| l.get("level"))
                .and_then(toml::Value::as_str)
                .map(str::to_owned)),
            Some("info".to_owned())
        );
    }

    #[test]
    fn patch_dns_appends_section_when_missing() {
        let config = "[server]\naddress = \"203.0.113.10:443\" # keep\n# trailing comment\n";
        let url = "https://dns.example/dns-query";
        let updated = patch_dns_url_in_toml(config, url).expect("append succeeds");
        assert!(updated.starts_with(config));
        assert!(updated.contains("\n\n[dns]\n"));
        assert!(updated.contains(&format!("doh_url = \"{url}\"\n")));
        assert_eq!(updated.matches("[dns]").count(), 1);
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));

        let from_empty = patch_dns_url_in_toml("", url).expect("empty config patches");
        assert_eq!(from_empty, format!("[dns]\ndoh_url = \"{url}\"\n"));

        let no_trailing_newline = "[server]\naddress = \"203.0.113.10:443\"";
        let updated = patch_dns_url_in_toml(no_trailing_newline, url).expect("append succeeds");
        assert!(updated.starts_with(no_trailing_newline));
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));

        // An implicit table created by a subtable does not stop appending `[dns]`.
        let subtable = "[dns.sub]\nvalue = 1\n";
        let updated = patch_dns_url_in_toml(subtable, url).expect("implicit table append");
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));
        assert!(
            parse_table(&updated).and_then(|t| t
                .get("dns")
                .and_then(toml::Value::as_table)
                .and_then(|d| d.get("sub"))
                .and_then(toml::Value::as_table)
                .and_then(|s| s.get("value"))
                .and_then(toml::Value::as_integer))
                == Some(1)
        );
    }

    #[test]
    fn patch_dns_ignores_headers_in_comments_and_multiline_strings() {
        let config = r#"# [dns]
[server]
address = "203.0.113.10:443"
note = """
[dns]
doh_url = "https://fake.example/should-stay-in-note"
"""
"#;
        let url = "https://real.example/dns-query";
        let updated = patch_dns_url_in_toml(config, url).expect("patch succeeds");
        assert!(updated.contains("https://fake.example/should-stay-in-note"));
        assert!(updated.contains("# [dns]\n"));
        assert!(updated.ends_with(&format!("\n[dns]\ndoh_url = \"{url}\"\n")));
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));
        assert_eq!(
            parse_table(&updated).and_then(|t| t
                .get("server")
                .and_then(toml::Value::as_table)
                .and_then(|s| s.get("note"))
                .and_then(toml::Value::as_str)
                .map(str::to_owned)),
            Some("[dns]\ndoh_url = \"https://fake.example/should-stay-in-note\"\n".to_owned())
        );
    }

    #[test]
    fn patch_dns_handles_crlf_and_multiline_existing_value() {
        let config = "[dns]\r\nupstream = \"https://1.1.1.1/dns-query\"\r\ndoh_url = \"\"\"\r\nhttps://old.example/secret\r\n\"\"\" # keep note\r\n[log]\r\nlevel = \"info\"\r\n";
        let url = "https://new.example/dns-query";
        let updated = patch_dns_url_in_toml(config, url).expect("multiline patch succeeds");
        assert!(!updated.contains("old.example"), "{updated}");
        assert!(!updated.contains("secret"), "{updated}");
        assert!(updated.contains("# keep note\r\n"), "{updated}");
        assert!(updated.contains("upstream = \"https://1.1.1.1/dns-query\"\r\n"));
        assert!(updated.contains("level = \"info\"\r\n"));
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));
    }

    #[test]
    fn patch_dns_escapes_url_as_toml_string() {
        let url = "https://dns.example/q\"uote\\slash?x=1";
        let updated = patch_dns_url_in_toml("[dns]\n", url).expect("escaped URL patches");
        assert!(updated.contains("\\\""), "{updated}");
        assert!(updated.contains("\\\\"), "{updated}");
        assert_eq!(parsed_doh_url(&updated).as_deref(), Some(url));
    }

    #[test]
    fn patch_dns_rejects_bad_urls_and_configs_without_echoing_secrets() {
        let secret_config = "[dns]\nupstream = \"https://1.1.1.1/dns-query\"\nthis is not toml secret-config-token\n";
        let err = patch_dns_url_in_toml(secret_config, "https://dns.example/q")
            .expect_err("malformed TOML rejected");
        assert_eq!(err, SettingsError::InvalidToml);
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("secret-config-token"), "{rendered}");
        assert!(!rendered.contains("1.1.1.1"), "{rendered}");

        let credential_url = "https://user:leak-me@dns.example/q?token=leak-token";
        let err =
            patch_dns_url_in_toml("[dns]\n", credential_url).expect_err("credential URL rejected");
        assert_eq!(err, SettingsError::DnsUrlUserInfo);
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("leak-me"), "{rendered}");
        assert!(!rendered.contains("leak-token"), "{rendered}");
        assert!(!rendered.contains("dns.example"), "{rendered}");

        let inline_table = "dns = { upstream = \"https://old.example/secret-token\" }\n";
        let err = patch_dns_url_in_toml(inline_table, "https://new.example/q")
            .expect_err("inline [dns] layout rejected");
        assert_eq!(err, SettingsError::UnsupportedDnsLayout);
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("secret-token"), "{rendered}");

        let oversized = format!("#{}", "a".repeat(MAX_SETTINGS_TOML_BYTES));
        assert_eq!(
            patch_dns_url_in_toml(&oversized, "https://dns.example/q"),
            Err(SettingsError::ConfigTooLarge)
        );
    }

    #[test]
    fn patch_debug_disabled_note_is_idempotent_and_preserves_config() {
        let config = "# operator note\n[log]\nlevel = \"debug\"\n\n[server]\naddress = \"203.0.113.10:443\" # keep\n";
        let patched = patch_debug_disabled_note(config).expect("note patches");
        assert!(patched.starts_with(&format!("{DEBUG_DISABLED_NOTE}\n")));
        assert!(patched.ends_with(config));
        assert_eq!(patched.matches(DEBUG_DISABLED_NOTE).count(), 1);
        assert!(parse_table(&patched).is_some());

        let again = patch_debug_disabled_note(&patched).expect("second patch succeeds");
        assert_eq!(again, patched);

        let with_existing = format!("# top\n[log]\nlevel = \"info\"\n{DEBUG_DISABLED_NOTE}\n");
        let patched = patch_debug_disabled_note(&with_existing).expect("dedupes note");
        assert_eq!(patched.matches(DEBUG_DISABLED_NOTE).count(), 1);
        assert!(patched.starts_with(&format!("{DEBUG_DISABLED_NOTE}\n# top\n")));
        assert!(patched.contains("[log]\nlevel = \"info\"\n"));
        assert_eq!(
            patch_debug_disabled_note(&patched).expect("stable after dedupe"),
            patched
        );

        let empty = patch_debug_disabled_note("").expect("empty note patches");
        assert_eq!(empty, format!("{DEBUG_DISABLED_NOTE}\n"));
        assert_eq!(
            patch_debug_disabled_note(&empty).expect("empty stable"),
            empty
        );
    }

    #[test]
    fn patch_debug_disabled_note_rejects_bad_or_oversized_config() {
        let bad = "[log]\nlevel = \"debug\"\nnot toml secret-note-token\n";
        let err = patch_debug_disabled_note(bad).expect_err("invalid TOML rejected");
        assert_eq!(err, SettingsError::InvalidToml);
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("secret-note-token"), "{rendered}");

        let oversized = format!("#{}", "b".repeat(MAX_SETTINGS_TOML_BYTES + 1));
        assert_eq!(
            patch_debug_disabled_note(&oversized),
            Err(SettingsError::ConfigTooLarge)
        );
    }
}
