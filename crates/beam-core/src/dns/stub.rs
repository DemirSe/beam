//! Native async UDP/TCP DNS stub resolver.
//!
//! Replaces blocking `getaddrinfo(3)` on Unix hosts with a bounded, cancellable
//! async stub resolver that reads `/etc/hosts` and `/etc/resolv.conf`, queries
//! `A` and `AAAA` records in parallel, falls back to TCP on truncation (`TC=1`),
//! and returns actual DNS record TTLs so the unified cache can honor them.

use std::borrow::Cow;
#[cfg(any(unix, test))]
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::sync::RwLock;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant as StdInstant, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

/// Minimum cached TTL clamp for positive DNS answers.
pub(crate) const MIN_RECORD_TTL: Duration = Duration::from_secs(5);

/// Maximum cached TTL clamp for positive DNS answers.
pub(crate) const MAX_RECORD_TTL: Duration = Duration::from_secs(300);

/// Default TTL when a lookup source provides no TTL (e.g. `/etc/hosts` or
/// `getaddrinfo` fallback).
pub(crate) const DEFAULT_RECORD_TTL: Duration = Duration::from_secs(30);

const DNS_HEADER_LEN: usize = 12;
#[cfg(any(unix, test))]
const DNS_PORT: u16 = 53;
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const RCODE_MASK: u16 = 0x000f;
const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;

const MAX_UDP_PACKET_LEN: usize = 1500;
const MAX_TCP_PACKET_LEN: usize = 16 * 1024;
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_JUMPS: usize = 16;
const MAX_PARSED_RECORDS: usize = 64;
const MAX_NAMESERVERS: usize = 4;
#[cfg(any(unix, test))]
const MAX_SEARCH_DOMAINS: usize = 6;
const MAX_ATTEMPTS: usize = 3;
#[cfg(unix)]
const MAX_ETC_HOSTS_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const MAX_RESOLV_CONF_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const CONFIG_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// Grace for the slower address family after the first family returns a
/// non-empty answer: long enough for a healthy resolver (both families
/// answer within one RTT) to merge both families for Happy Eyeballs, short
/// enough that a blackholed second family cannot stall the lookup to the
/// per-attempt timeout.
const FAMILY_RACE_GRACE: Duration = Duration::from_millis(25);

/// Grace for the other nameserver lanes after a negative answer (NXDOMAIN
/// or empty NODATA) arrives: only a non-empty answer may win immediately,
/// so a fast stale negative from one server cannot abort a slower valid
/// answer from another. The grace bounds the wait when the remaining
/// lanes are blackholed; on expiry the recorded negative is returned.
const NEGATIVE_ANSWER_GRACE: Duration = Duration::from_millis(75);

/// Outcome of a resolved domain lookup, including the clamped positive TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedIps {
    pub(crate) ips: Vec<IpAddr>,
    pub(crate) ttl: Duration,
}

/// Parsed `/etc/resolv.conf` configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvConfig {
    pub(crate) nameservers: Vec<SocketAddr>,
    pub(crate) search: Vec<String>,
    pub(crate) ndots: usize,
    pub(crate) timeout: Duration,
    pub(crate) attempts: usize,
}

impl Default for ResolvConfig {
    fn default() -> Self {
        Self {
            nameservers: Vec::new(),
            search: Vec::new(),
            ndots: 1,
            timeout: DEFAULT_PER_ATTEMPT_TIMEOUT,
            attempts: 2,
        }
    }
}

/// Parses `/etc/resolv.conf` content into a bounded [`ResolvConfig`].
#[cfg(any(unix, test))]
pub(crate) fn parse_resolv_conf(contents: &str) -> ResolvConfig {
    let mut cfg = ResolvConfig::default();
    for raw_line in contents.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        match keyword {
            "nameserver" => {
                if cfg.nameservers.len() >= MAX_NAMESERVERS {
                    continue;
                }
                if let Some(ip_str) = parts.next() {
                    // Skip scoped IPv6 link-local nameservers (e.g. `fe80::1%eth0`):
                    // stripping `%zone` yields an unscoped address that fails with EINVAL.
                    if ip_str.contains('%') {
                        continue;
                    }
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        let addr = SocketAddr::new(ip, DNS_PORT);
                        if !cfg.nameservers.contains(&addr) {
                            cfg.nameservers.push(addr);
                        }
                    }
                }
            }
            "search" | "domain" => {
                cfg.search.clear();
                for domain in parts.take(MAX_SEARCH_DOMAINS) {
                    let trimmed = domain.trim_end_matches('.');
                    if !trimmed.is_empty() && trimmed.len() <= MAX_NAME_LEN {
                        cfg.search.push(trimmed.to_ascii_lowercase());
                    }
                }
            }
            "options" => {
                for opt in parts {
                    if let Some(val) = opt.strip_prefix("ndots:")
                        && let Ok(n) = val.parse::<usize>()
                    {
                        cfg.ndots = n.min(15);
                    } else if let Some(val) = opt.strip_prefix("timeout:")
                        && let Ok(secs) = val.parse::<u64>()
                    {
                        cfg.timeout = Duration::from_secs(secs.clamp(1, 10));
                    } else if let Some(val) = opt.strip_prefix("attempts:")
                        && let Ok(n) = val.parse::<usize>()
                    {
                        cfg.attempts = n.clamp(1, MAX_ATTEMPTS);
                    }
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Parses `/etc/hosts` content into a lowercase-hostname -> IP list map.
#[cfg(any(unix, test))]
pub(crate) fn parse_etc_hosts(contents: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let ip_clean = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = ip_clean.parse::<IpAddr>() else {
            continue;
        };
        for alias in parts {
            if alias.len() > MAX_NAME_LEN {
                continue;
            }
            let key = alias.trim_end_matches('.').to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let entry = map.entry(key).or_default();
            if entry.len() < 16 && !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }
    map
}

#[cfg(unix)]
struct CachedFile<T> {
    value: T,
    mtime: Option<SystemTime>,
    len: u64,
    last_checked: StdInstant,
}

/// Reloads `slot` from `path` when its stamp changed.
///
/// A failed read keeps the previous value (or `default_value` on first load)
/// with `mtime: None`, so the next reload interval retries instead of
/// treating the empty fallback as the file's current contents. An oversize
/// file stores `default_value` with its real stamp: the file is unchanged
/// and still oversize, so the fast path stays correct.
#[cfg(unix)]
fn refresh_cached_file<T, F>(
    slot: &mut Option<CachedFile<T>>,
    path: &std::path::Path,
    max_bytes: u64,
    now: StdInstant,
    default_value: T,
    load: F,
) where
    T: Clone,
    F: FnOnce(&std::path::Path) -> io::Result<T>,
{
    let meta = std::fs::metadata(path).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = meta.as_ref().map_or(0, std::fs::Metadata::len);
    if let Some(cached) = slot.as_mut()
        && cached.mtime == mtime
        && cached.len == len
    {
        cached.last_checked = now;
        return;
    }
    if len > max_bytes {
        *slot = Some(CachedFile {
            value: default_value,
            mtime,
            len,
            last_checked: now,
        });
        return;
    }
    match load(path) {
        Ok(value) => {
            *slot = Some(CachedFile {
                value,
                mtime,
                len,
                last_checked: now,
            });
        }
        Err(_) => {
            let value = slot
                .as_ref()
                .map_or(default_value, |cached| cached.value.clone());
            *slot = Some(CachedFile {
                value,
                mtime: None,
                len,
                last_checked: now,
            });
        }
    }
}

fn load_resolv_config() -> Arc<ResolvConfig> {
    #[cfg(not(unix))]
    {
        static DEFAULT: OnceLock<Arc<ResolvConfig>> = OnceLock::new();
        Arc::clone(DEFAULT.get_or_init(|| Arc::new(ResolvConfig::default())))
    }
    #[cfg(unix)]
    {
        static CACHE: OnceLock<RwLock<Option<CachedFile<Arc<ResolvConfig>>>>> = OnceLock::new();
        let lock = CACHE.get_or_init(|| RwLock::new(None));
        let now = StdInstant::now();

        // Hot path: a fresh entry needs only a shared lock, so concurrent
        // lookups do not serialize behind a reload check.
        {
            let guard = lock.read().unwrap_or_else(|p| p.into_inner());
            if let Some(cached) = guard.as_ref()
                && now.saturating_duration_since(cached.last_checked) < CONFIG_RELOAD_INTERVAL
            {
                return Arc::clone(&cached.value);
            }
        }

        let mut guard = lock.write().unwrap_or_else(|p| p.into_inner());
        let now = StdInstant::now();
        // Double-check after the write lock: another task may have refreshed
        // the entry while this one waited for exclusive access.
        if let Some(cached) = guard.as_ref()
            && now.saturating_duration_since(cached.last_checked) < CONFIG_RELOAD_INTERVAL
        {
            return Arc::clone(&cached.value);
        }
        refresh_cached_file(
            &mut guard,
            std::path::Path::new("/etc/resolv.conf"),
            MAX_RESOLV_CONF_BYTES as u64,
            now,
            Arc::new(ResolvConfig::default()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_resolv_conf(&text))),
        );
        guard.as_ref().map_or_else(
            || Arc::new(ResolvConfig::default()),
            |cached| Arc::clone(&cached.value),
        )
    }
}

/// Returns the `/etc/hosts` lookup key: no trailing dot, lowercase, and
/// borrowed when the host needs no change.
fn host_lookup_key(host: &str) -> Option<Cow<'_, str>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Some(Cow::Owned(trimmed.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(trimmed))
    }
}

/// Checks `/etc/hosts` (and built-in `localhost` fallback) for static entries.
pub(crate) fn lookup_etc_hosts(host: &str) -> Option<Vec<IpAddr>> {
    let key = host_lookup_key(host)?;

    #[cfg(unix)]
    {
        if let Some(ips) = lookup_cached_hosts(key.as_ref()) {
            return Some(ips);
        }
    }

    if key == "localhost" {
        return Some(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
    }
    None
}

/// Looks one host up in the reload-checked `/etc/hosts` cache.
#[cfg(unix)]
fn lookup_cached_hosts(key: &str) -> Option<Vec<IpAddr>> {
    type HostsMap = HashMap<String, Vec<IpAddr>>;
    static HOSTS_CACHE: OnceLock<RwLock<Option<CachedFile<Arc<HostsMap>>>>> = OnceLock::new();
    let lock = HOSTS_CACHE.get_or_init(|| RwLock::new(None));
    let now = StdInstant::now();

    // Hot path: a fresh entry needs only a shared lock. A miss inside the
    // reload interval never touches the file or takes the write lock.
    {
        let guard = lock.read().unwrap_or_else(|p| p.into_inner());
        if let Some(cached) = guard.as_ref()
            && now.saturating_duration_since(cached.last_checked) < CONFIG_RELOAD_INTERVAL
        {
            return cached.value.get(key).filter(|ips| !ips.is_empty()).cloned();
        }
    }

    let mut guard = lock.write().unwrap_or_else(|p| p.into_inner());
    let now = StdInstant::now();
    // Double-check after the write lock: another task may have reloaded while
    // this one waited for exclusive access.
    if let Some(cached) = guard.as_ref()
        && now.saturating_duration_since(cached.last_checked) < CONFIG_RELOAD_INTERVAL
    {
        return cached.value.get(key).filter(|ips| !ips.is_empty()).cloned();
    }
    refresh_cached_file(
        &mut guard,
        std::path::Path::new("/etc/hosts"),
        MAX_ETC_HOSTS_BYTES as u64,
        now,
        Arc::new(HashMap::new()),
        |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_etc_hosts(&text))),
    );
    guard
        .as_ref()
        .and_then(|cached| cached.value.get(key))
        .filter(|ips| !ips.is_empty())
        .cloned()
}

/// Encodes a standard recursive DNS query (`RD=1`, `QDCOUNT=1`) for `domain`
/// and `qtype` (`A` or `AAAA`). The query carries one EDNS0 OPT record
/// (`ARCOUNT=1`) that advertises a 1232-byte UDP payload, so a resolver can
/// answer without the truncation that forces a TCP retry.
pub(crate) fn encode_query(id: u16, domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS hostname length",
        ));
    }
    // Header + wire name + question (4) + OPT record (11).
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + trimmed.len() + 2 + 4 + 11);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    let mut wire_name_len = 1usize; // root NUL label
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label length",
            ));
        }
        wire_name_len = wire_name_len.saturating_add(1 + label.len());
        if wire_name_len > MAX_NAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS wire name exceeds 255 bytes",
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root label
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    // EDNS0 OPT record: root name, type 41, class = sender UDP payload size
    // (1232 bytes), TTL 0 (no extension flags), RDLEN 0 (no options).
    out.push(0);
    out.extend_from_slice(&41u16.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParsedResponse {
    Answers {
        ips: Vec<IpAddr>,
        min_ttl: Option<u32>,
    },
    Truncated,
    NxDomain,
    ServerError(u16),
}

/// Walks a DNS wire name (handling compression pointers safely with a jump
/// cap). When `collect_labels` is set, returns the lowercased labels;
/// otherwise it only skips. Returns the labels (if collected) plus the next
/// offset after the name in `packet`.
fn walk_dns_name(
    packet: &[u8],
    start: usize,
    collect_labels: bool,
) -> Option<(Option<Vec<String>>, usize)> {
    let mut offset = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut seen_bytes = 0usize;
    let mut labels = collect_labels.then(Vec::new);

    loop {
        let len = usize::from(*packet.get(offset)?);
        if len == 0 {
            return Some((labels, end_offset.unwrap_or(offset + 1)));
        }
        match len & 0xc0 {
            0xc0 => {
                // Compression pointer (2 bytes).
                let second = usize::from(*packet.get(offset + 1)?);
                let target = ((len & 0x3f) << 8) | second;
                if target >= packet.len() {
                    return None;
                }
                jumps += 1;
                if jumps > MAX_NAME_JUMPS {
                    return None;
                }
                if end_offset.is_none() {
                    end_offset = Some(offset + 2);
                }
                offset = target;
            }
            0x00 => {
                if len > MAX_LABEL_LEN {
                    return None;
                }
                seen_bytes = seen_bytes.saturating_add(len + 1);
                if seen_bytes > MAX_NAME_LEN {
                    return None;
                }
                if let Some(labels) = labels.as_mut() {
                    let label_bytes = packet.get(offset + 1..offset + 1 + len)?;
                    let label = std::str::from_utf8(label_bytes).ok()?.to_ascii_lowercase();
                    labels.push(label);
                }
                offset = offset.checked_add(1 + len)?;
                if offset > packet.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Skips a DNS wire name and returns the next offset after the name.
fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize> {
    walk_dns_name(packet, start, false).map(|(_, end)| end)
}

/// Decodes a DNS wire name into its lowercased labels plus the offset just
/// past the name at `start`. Labels stay separate so a dot inside one label
/// can never masquerade as a label boundary.
fn decode_dns_name(packet: &[u8], start: usize) -> Option<(Vec<String>, usize)> {
    let (labels, end) = walk_dns_name(packet, start, true)?;
    Some((labels?, end))
}

/// Parses a DNS response packet, validating the transaction id and that the
/// single question matches `expected_name`/`expected_qtype` before trusting
/// `TC`, the rcode, or any answer record.
pub(crate) fn parse_response(
    packet: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> io::Result<ParsedResponse> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response shorter than header",
        ));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response transaction id mismatch",
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & FLAG_QR) == 0 || (flags & FLAG_OPCODE_MASK) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS packet is not a standard response",
        ));
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if qdcount != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response question count is not 1",
        ));
    }
    // Clamp rather than reject above the bound: the question binding below
    // is the security check, and a resolver returning more than 64 answers
    // previously yielded the first 64 usable answers. The loop below parses
    // at most MAX_PARSED_RECORDS records, so the work stays bounded.
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));

    // Bind the response to the query before trusting flags or records: a
    // missing or mismatched question is a rejection, never a TC/rcode answer.
    let (question_name, after_name) = decode_dns_name(packet, DNS_HEADER_LEN)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed DNS question name"))?;
    let question_header = packet
        .get(after_name..after_name + 4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS question"))?;
    let question_qtype = u16::from_be_bytes([question_header[0], question_header[1]]);
    let question_qclass = u16::from_be_bytes([question_header[2], question_header[3]]);
    let expected_name = expected_name.trim_end_matches('.').to_ascii_lowercase();
    let expected_labels: Vec<String> = if expected_name.is_empty() {
        Vec::new()
    } else {
        expected_name.split('.').map(str::to_owned).collect()
    };
    if question_name != expected_labels
        || question_qtype != expected_qtype
        || question_qclass != QCLASS_IN
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response question does not match query",
        ));
    }
    let mut offset = after_name + 4;

    if (flags & FLAG_TC) != 0 {
        return Ok(ParsedResponse::Truncated);
    }
    let rcode = flags & RCODE_MASK;
    if rcode == RCODE_NXDOMAIN {
        return Ok(ParsedResponse::NxDomain);
    }
    if rcode != RCODE_NOERROR {
        return Ok(ParsedResponse::ServerError(rcode));
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount.min(MAX_PARSED_RECORDS) {
        offset = skip_dns_name(packet, offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed DNS answer name")
        })?;
        let rr_header = packet.get(offset..offset + 10).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated DNS answer header")
        })?;
        let rtype = u16::from_be_bytes([rr_header[0], rr_header[1]]);
        let rclass = u16::from_be_bytes([rr_header[2], rr_header[3]]);
        let ttl = u32::from_be_bytes([rr_header[4], rr_header[5], rr_header[6], rr_header[7]]);
        let rdlength = usize::from(u16::from_be_bytes([rr_header[8], rr_header[9]]));
        offset += 10;

        let rdata = packet.get(offset..offset + rdlength).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated DNS answer rdata")
        })?;
        offset += rdlength;

        if rclass != QCLASS_IN || rtype != expected_qtype {
            continue;
        }
        let ip = match (rtype, rdata.len()) {
            (QTYPE_A, 4) => IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
            (QTYPE_AAAA, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => continue,
        };
        if !ips.contains(&ip) && ips.len() < 16 {
            ips.push(ip);
        }
        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
    }

    Ok(ParsedResponse::Answers { ips, min_ttl })
}

async fn query_tcp(
    nameserver: SocketAddr,
    query: &[u8],
    id: u16,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<ParsedResponse> {
    let len_prefix = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query too large"))?;
    let mut stream = timeout_at(deadline, TcpStream::connect(nameserver))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timed out"))??;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len_prefix.to_be_bytes());
    framed.extend_from_slice(query);
    timeout_at(deadline, stream.write_all(&framed))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP write timed out"))??;

    let mut len_buf = [0u8; 2];
    timeout_at(deadline, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP read timed out"))??;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if !(DNS_HEADER_LEN..=MAX_TCP_PACKET_LEN).contains(&resp_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS TCP response length out of bounds",
        ));
    }
    let mut resp = vec![0u8; resp_len];
    timeout_at(deadline, stream.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP body timed out"))??;
    parse_response(&resp, id, domain, qtype)
}

async fn query_single_ns(
    nameserver: SocketAddr,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<ParsedResponse> {
    let mut id_bytes = [0u8; 2];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut id_bytes)
        .map_err(|_| io::Error::other("DNS transaction ID RNG failed"))?;
    let id = u16::from_be_bytes(id_bytes);
    let query = encode_query(id, domain, qtype)?;

    let bind_addr: SocketAddr = match nameserver {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(nameserver).await?;
    timeout_at(deadline, socket.send(&query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP send timed out"))??;

    let mut buf = [0u8; MAX_UDP_PACKET_LEN];
    let n = timeout_at(deadline, socket.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP recv timed out"))??;

    match parse_response(&buf[..n], id, domain, qtype)? {
        ParsedResponse::Truncated => {
            query_tcp(nameserver, &query, id, domain, qtype, deadline).await
        }
        other => Ok(other),
    }
}

/// Outcome of one family query: `(ips, min_ttl_secs, is_nxdomain)`.
type FamilyQueryResult = io::Result<(Vec<IpAddr>, Option<u32>, bool)>;

/// Queries one qtype across the configured nameservers.
///
/// Within each attempt all nameservers (bounded to [`MAX_NAMESERVERS`]) are
/// raced in parallel against a shared attempt deadline: the first validated
/// non-empty answer wins and the losing sockets are aborted. A negative
/// answer (NXDOMAIN or empty NODATA) never wins immediately; it is recorded
/// as the fallback and returned only when every lane finished or the
/// [`NEGATIVE_ANSWER_GRACE`] expired, so a fast stale negative cannot abort
/// a slower valid answer. Lane failures (transport errors, malformed or
/// forged packets rejected by [`parse_response`], `SERVFAIL`-class rcodes,
/// still-truncated TCP answers) never win the race; they only take effect
/// when every lane of the attempt failed and no negative was recorded.
async fn query_qtype(
    config: &ResolvConfig,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> FamilyQueryResult {
    let mut last_err: Option<io::Error> = None;
    let attempts = config.attempts.clamp(1, MAX_ATTEMPTS);
    let nameservers = &config.nameservers[..config.nameservers.len().min(MAX_NAMESERVERS)];

    for _ in 0..attempts {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS lookup deadline elapsed",
            ));
        }
        // One attempt deadline shared by all raced nameservers: a resolver
        // answering slightly beyond `timeout` on every attempt now fails
        // the lookup instead of succeeding in a later server's own window
        // (the previous sequential semantics). This matches the
        // `resolv.conf` per-attempt reading and bounds total work.
        let attempt_deadline = (now + config.timeout).min(deadline);

        // Single-nameserver fast path: nothing to race, avoid spawning a task.
        if nameservers.len() == 1 {
            match query_single_ns(nameservers[0], domain, qtype, attempt_deadline).await {
                Ok(ParsedResponse::Answers { ips, min_ttl }) => {
                    return Ok((ips, min_ttl, false));
                }
                Ok(ParsedResponse::NxDomain) => {
                    return Ok((Vec::new(), None, true));
                }
                Ok(ParsedResponse::Truncated) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DNS TCP response remained truncated",
                    ));
                }
                Ok(ParsedResponse::ServerError(rcode)) => {
                    last_err = Some(io::Error::other(format!("DNS server error rcode={rcode}")));
                }
                Err(error) => {
                    last_err = Some(error);
                }
            }
            continue;
        }

        let mut in_flight: JoinSet<io::Result<ParsedResponse>> = JoinSet::new();
        for &ns in nameservers {
            let domain = domain.to_owned();
            in_flight
                .spawn(async move { query_single_ns(ns, &domain, qtype, attempt_deadline).await });
        }
        // First negative outcome of this attempt (empty answers or
        // NXDOMAIN), kept as fallback while the other lanes may still
        // produce a non-empty answer. `negative_until` bounds that wait.
        let mut negative: Option<(Vec<IpAddr>, Option<u32>, bool)> = None;
        let mut negative_until: Option<Instant> = None;
        while !in_flight.is_empty() {
            tokio::select! {
                biased;
                joined = in_flight.join_next() => {
                    let Some(joined) = joined else { break };
                    match joined {
                        Ok(Ok(ParsedResponse::Answers { ips, min_ttl })) if !ips.is_empty() => {
                            in_flight.abort_all();
                            return Ok((ips, min_ttl, false));
                        }
                        Ok(Ok(ParsedResponse::Answers { ips, min_ttl })) => {
                            if negative.is_none() {
                                negative = Some((ips, min_ttl, false));
                                negative_until = Some(
                                    (Instant::now() + NEGATIVE_ANSWER_GRACE).min(attempt_deadline),
                                );
                            }
                        }
                        Ok(Ok(ParsedResponse::NxDomain)) => {
                            if negative.is_none() {
                                negative = Some((Vec::new(), None, true));
                                negative_until = Some(
                                    (Instant::now() + NEGATIVE_ANSWER_GRACE).min(attempt_deadline),
                                );
                            }
                        }
                        Ok(Ok(ParsedResponse::Truncated)) => {
                            last_err = Some(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DNS TCP response remained truncated",
                            ));
                        }
                        Ok(Ok(ParsedResponse::ServerError(rcode))) => {
                            last_err =
                                Some(io::Error::other(format!("DNS server error rcode={rcode}")));
                        }
                        Ok(Err(error)) => {
                            last_err = Some(error);
                        }
                        Err(error) => {
                            last_err = Some(io::Error::other(error.to_string()));
                        }
                    }
                }
                () = sleep_until(negative_until.unwrap_or(attempt_deadline)),
                    if negative_until.is_some() => {
                    in_flight.abort_all();
                    // `negative` is set whenever `negative_until` is.
                    return Ok(negative.unwrap_or_default());
                }
            }
        }
        if let Some(negative) = negative {
            return Ok(negative);
        }
        // Every lane of this attempt failed; retry all nameservers.
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("no DNS nameservers configured")))
}

/// Whether a finished family query produced at least one address.
fn family_result_has_ips(res: &FamilyQueryResult) -> bool {
    matches!(res, Ok((ips, _, _)) if !ips.is_empty())
}

/// Resolves `host` against an explicit [`ResolvConfig`] using native async
/// UDP/TCP queries (`A` + `AAAA` raced), returning combined IPs and the
/// clamped minimum record TTL.
///
/// The first family to return a non-empty answer starts a bounded
/// [`FAMILY_RACE_GRACE`] window for the other family to merge its addresses;
/// a slower family is then dropped instead of stalling the lookup to its
/// own timeout. Empty, NXDOMAIN, and error results never start the grace
/// window: the other family still decides the outcome, and an empty
/// candidate falls through to the next search suffix exactly as before.
pub(crate) async fn resolve_with_config(
    config: &ResolvConfig,
    host: &str,
    deadline: Instant,
) -> io::Result<ResolvedIps> {
    if config.nameservers.is_empty() {
        return Err(io::Error::other("no DNS nameservers configured"));
    }

    // Build candidate FQDNs honoring `ndots` and `search`.
    let trimmed = host.trim_end_matches('.');
    let dot_count = trimmed.bytes().filter(|&b| b == b'.').count();
    let mut candidates = Vec::new();
    if host.ends_with('.') || dot_count >= config.ndots {
        candidates.push(trimmed.to_owned());
        if !host.ends_with('.') {
            for suffix in &config.search {
                let candidate = format!("{trimmed}.{suffix}");
                if candidate.len() <= MAX_NAME_LEN {
                    candidates.push(candidate);
                }
            }
        }
    } else {
        for suffix in &config.search {
            let candidate = format!("{trimmed}.{suffix}");
            if candidate.len() <= MAX_NAME_LEN {
                candidates.push(candidate);
            }
        }
        candidates.push(trimmed.to_owned());
    }

    let mut last_err: Option<io::Error> = None;
    for candidate in candidates {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS lookup deadline elapsed",
            ));
        }
        // Race the families. `None` below means the grace window expired
        // while that family was still pending; its future (and sockets) are
        // dropped, which can only happen when the other family already
        // produced addresses.
        let mut a_fut = Box::pin(query_qtype(config, &candidate, QTYPE_A, deadline));
        let mut aaaa_fut = Box::pin(query_qtype(config, &candidate, QTYPE_AAAA, deadline));
        let mut a_res: Option<FamilyQueryResult> = None;
        let mut aaaa_res: Option<FamilyQueryResult> = None;
        let mut grace_until: Option<Instant> = None;
        while a_res.is_none() || aaaa_res.is_none() {
            if let Some(grace) = grace_until
                && Instant::now() >= grace
            {
                break;
            }
            tokio::select! {
                biased;
                res = &mut a_fut, if a_res.is_none() => {
                    let has_ips = family_result_has_ips(&res);
                    a_res = Some(res);
                    if has_ips && aaaa_res.is_none() && grace_until.is_none() {
                        grace_until = Some((Instant::now() + FAMILY_RACE_GRACE).min(deadline));
                    }
                }
                res = &mut aaaa_fut, if aaaa_res.is_none() => {
                    let has_ips = family_result_has_ips(&res);
                    aaaa_res = Some(res);
                    if has_ips && a_res.is_none() && grace_until.is_none() {
                        grace_until = Some((Instant::now() + FAMILY_RACE_GRACE).min(deadline));
                    }
                }
                () = sleep_until(grace_until.unwrap_or(deadline)), if grace_until.is_some() => {
                    break;
                }
            }
        }
        drop(a_fut);
        drop(aaaa_fut);

        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        let mut any_ok = false;
        let mut both_nxdomain = true;
        // A family still pending at grace expiry is dropped (`None` below).
        // The surviving single-family answer must not be cached for its
        // full record TTL, or a consistently slower family disappears for
        // minutes; clamp such results to [`DEFAULT_RECORD_TTL`] so the
        // next refresh re-merges. (The merge also always concatenates A
        // before AAAA, so stub-resolved names prefer IPv4 downstream.)
        let dropped_pending = a_res.is_none() || aaaa_res.is_none();

        match a_res {
            Some(Ok((a_ips, a_ttl, nx))) => {
                any_ok = true;
                both_nxdomain &= nx;
                ips.extend(a_ips);
                if let Some(ttl) = a_ttl {
                    min_ttl = Some(min_ttl.map_or(ttl, |c| c.min(ttl)));
                }
            }
            Some(Err(e)) => {
                both_nxdomain = false;
                last_err = Some(e);
            }
            None => {
                both_nxdomain = false;
            }
        }
        match aaaa_res {
            Some(Ok((aaaa_ips, aaaa_ttl, nx))) => {
                any_ok = true;
                both_nxdomain &= nx;
                ips.extend(aaaa_ips);
                if let Some(ttl) = aaaa_ttl {
                    min_ttl = Some(min_ttl.map_or(ttl, |c| c.min(ttl)));
                }
            }
            Some(Err(e)) => {
                both_nxdomain = false;
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
            None => {
                both_nxdomain = false;
            }
        }

        if !ips.is_empty() {
            let ttl = min_ttl
                .map(|secs| {
                    Duration::from_secs(u64::from(secs)).clamp(MIN_RECORD_TTL, MAX_RECORD_TTL)
                })
                .unwrap_or(DEFAULT_RECORD_TTL);
            let ttl = if dropped_pending {
                ttl.min(DEFAULT_RECORD_TTL)
            } else {
                ttl
            };
            return Ok(ResolvedIps { ips, ttl });
        }
        if any_ok && both_nxdomain {
            last_err = Some(io::Error::new(io::ErrorKind::NotFound, "DNS NXDOMAIN"));
        } else if any_ok {
            // NODATA: try next search candidate if any.
            last_err = Some(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS query returned no A or AAAA records",
            ));
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS lookup failed")))
}

/// Returns the host's current `/etc/resolv.conf` configuration if it contains
/// at least one usable nameserver.
pub(crate) fn system_resolv_config() -> Option<Arc<ResolvConfig>> {
    let cfg = load_resolv_config();
    (!cfg.nameservers.is_empty()).then_some(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_lookup_keys_are_case_insensitive_and_mostly_borrowed() {
        // A lowercase host keeps the caller's buffer; only an uppercase host
        // pays for a lowercase copy.
        assert!(matches!(
            host_lookup_key("mixbox.local"),
            Some(Cow::Borrowed("mixbox.local"))
        ));
        assert!(matches!(
            host_lookup_key("mixbox.local."),
            Some(Cow::Borrowed("mixbox.local"))
        ));
        assert!(matches!(
            host_lookup_key("MixBox.Local."),
            Some(Cow::Owned(_))
        ));
        assert_eq!(
            host_lookup_key("MixBox.Local.").as_deref(),
            Some("mixbox.local")
        );
        assert_eq!(host_lookup_key(""), None);
        assert_eq!(host_lookup_key("."), None);

        // The parsed map and the lookup key normalize the same way.
        let hosts = parse_etc_hosts("10.1.2.3 MixBox.Local mixbox.local.\n");
        let key = host_lookup_key("MIXBOX.local.").expect("valid host");
        assert_eq!(
            hosts.get(key.as_ref()),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))])
        );
    }

    #[test]
    fn etc_hosts_lookup_ignores_case_and_trailing_dot() {
        let lower = lookup_etc_hosts("localhost");
        assert!(lower.is_some());
        assert_eq!(lookup_etc_hosts("LOCALHOST"), lower);
        assert_eq!(lookup_etc_hosts("LocalHost."), lower);
    }

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        if !name.is_empty() {
            for label in name.trim_end_matches('.').split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
        out
    }

    fn a_answer(ip: [u8; 4]) -> Vec<u8> {
        let mut ans = vec![0xc0, 0x0c];
        ans.extend_from_slice(&QTYPE_A.to_be_bytes());
        ans.extend_from_slice(&QCLASS_IN.to_be_bytes());
        ans.extend_from_slice(&300u32.to_be_bytes());
        ans.extend_from_slice(&4u16.to_be_bytes());
        ans.extend_from_slice(&ip);
        ans
    }

    fn response_with_question(
        flags: u16,
        qdcount: u16,
        qname: &str,
        qtype: u16,
        qclass: u16,
        ancount: u16,
        answers: &[u8],
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&qdcount.to_be_bytes());
        pkt.extend_from_slice(&ancount.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        if qdcount > 0 {
            pkt.extend_from_slice(&wire_name(qname));
            pkt.extend_from_slice(&qtype.to_be_bytes());
            pkt.extend_from_slice(&qclass.to_be_bytes());
        }
        pkt.extend_from_slice(answers);
        pkt
    }

    #[test]
    fn parse_response_requires_question_matching_the_query() {
        let answer = a_answer([203, 0, 113, 7]);
        let exact = response_with_question(0x8180, 1, "Example.COM", 1, 1, 1, &answer);
        assert_eq!(
            parse_response(&exact, 7, "example.com.", QTYPE_A).expect("exact match"),
            ParsedResponse::Answers {
                ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
                min_ttl: Some(300),
            }
        );
        let upper_expected = response_with_question(0x8180, 1, "example.com", 1, 1, 1, &answer);
        assert!(parse_response(&upper_expected, 7, "Example.COM.", QTYPE_A).is_ok());

        // Mismatched name, qtype, and qclass are rejected.
        let wrong_name = response_with_question(0x8180, 1, "other.example", 1, 1, 1, &answer);
        assert!(parse_response(&wrong_name, 7, "example.com", QTYPE_A).is_err());
        // One 11-byte label containing a dot is not the two-label name.
        let mut dotted_label = Vec::new();
        dotted_label.extend_from_slice(&7u16.to_be_bytes());
        dotted_label.extend_from_slice(&0x8180u16.to_be_bytes());
        dotted_label.extend_from_slice(&1u16.to_be_bytes());
        dotted_label.extend_from_slice(&1u16.to_be_bytes());
        dotted_label.extend_from_slice(&0u16.to_be_bytes());
        dotted_label.extend_from_slice(&0u16.to_be_bytes());
        dotted_label.push(11);
        dotted_label.extend_from_slice(b"example.com");
        dotted_label.push(0);
        dotted_label.extend_from_slice(&QTYPE_A.to_be_bytes());
        dotted_label.extend_from_slice(&QCLASS_IN.to_be_bytes());
        dotted_label.extend_from_slice(&answer);
        assert!(
            parse_response(&dotted_label, 7, "example.com", QTYPE_A).is_err(),
            "a dot inside one label must not match the two-label query"
        );
        let wrong_qtype =
            response_with_question(0x8180, 1, "example.com", QTYPE_AAAA, 1, 1, &answer);
        assert!(parse_response(&wrong_qtype, 7, "example.com", QTYPE_A).is_err());
        let wrong_qclass = response_with_question(0x8180, 1, "example.com", 1, 3, 1, &answer);
        assert!(parse_response(&wrong_qclass, 7, "example.com", QTYPE_A).is_err());

        // QDCOUNT=0 is rejected even with a well-formed answer section.
        let mut ans0 = wire_name("example.com");
        ans0.extend_from_slice(&QTYPE_A.to_be_bytes());
        ans0.extend_from_slice(&QCLASS_IN.to_be_bytes());
        ans0.extend_from_slice(&300u32.to_be_bytes());
        ans0.extend_from_slice(&4u16.to_be_bytes());
        ans0.extend_from_slice(&[203, 0, 113, 7]);
        let no_question = response_with_question(0x8180, 0, "", 1, 1, 1, &ans0);
        assert!(parse_response(&no_question, 7, "example.com", QTYPE_A).is_err());

        // Validation runs before TC/rcode handling...
        let tc_mismatch = response_with_question(0x8380, 1, "other.example", 1, 1, 0, &[]);
        assert!(parse_response(&tc_mismatch, 7, "example.com", QTYPE_A).is_err());
        let nx_mismatch = response_with_question(0x8183, 1, "other.example", 1, 1, 0, &[]);
        assert!(parse_response(&nx_mismatch, 7, "example.com", QTYPE_A).is_err());
        // ...but matched TC/NXDOMAIN answers still classify normally.
        let tc_ok = response_with_question(0x8380, 1, "example.com", 1, 1, 0, &[]);
        assert_eq!(
            parse_response(&tc_ok, 7, "example.com", QTYPE_A).expect("matched TC"),
            ParsedResponse::Truncated
        );
        let nx_ok = response_with_question(0x8183, 1, "example.com", 1, 1, 0, &[]);
        assert_eq!(
            parse_response(&nx_ok, 7, "example.com", QTYPE_A).expect("matched NXDOMAIN"),
            ParsedResponse::NxDomain
        );
    }

    #[test]
    fn parse_response_clamps_answer_count_to_the_bound() {
        // 65 answers where the 65th carries TTL 1: clamping to the bound
        // parses only the first 64 (TTL 300) and stays usable, instead of
        // failing the whole resolution.
        let mut answers = Vec::new();
        for _ in 0..MAX_PARSED_RECORDS {
            answers.extend_from_slice(&a_answer([203, 0, 113, 7]));
        }
        let mut last = vec![0xc0, 0x0c];
        last.extend_from_slice(&QTYPE_A.to_be_bytes());
        last.extend_from_slice(&QCLASS_IN.to_be_bytes());
        last.extend_from_slice(&1u32.to_be_bytes());
        last.extend_from_slice(&4u16.to_be_bytes());
        last.extend_from_slice(&[203, 0, 113, 9]);
        answers.extend_from_slice(&last);
        let pkt = response_with_question(
            0x8180,
            1,
            "example.com",
            1,
            1,
            (MAX_PARSED_RECORDS + 1) as u16,
            &answers,
        );
        assert_eq!(
            parse_response(&pkt, 7, "example.com", QTYPE_A).expect("clamped answers parse"),
            ParsedResponse::Answers {
                ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
                min_ttl: Some(300),
            },
        );
    }

    #[test]
    fn encode_query_carries_edns0_opt_and_response_parses_with_one() {
        // The query advertises a 1232-byte EDNS0 payload in one OPT record.
        let query = encode_query(0x1234, "example.com", QTYPE_A).expect("encode query");
        assert_eq!(
            u16::from_be_bytes([query[10], query[11]]),
            1,
            "ARCOUNT must carry the OPT record"
        );
        let mut expected_opt = vec![0u8, 0, 41];
        expected_opt.extend_from_slice(&1232u16.to_be_bytes());
        expected_opt.extend_from_slice(&0u32.to_be_bytes());
        expected_opt.extend_from_slice(&0u16.to_be_bytes());
        assert!(
            query.ends_with(&expected_opt),
            "query must end with the EDNS0 OPT record"
        );

        // A response that echoes a 1232-byte OPT in the additional section
        // still yields its answers.
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT
        pkt.extend_from_slice(&wire_name("example.com"));
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&a_answer([203, 0, 113, 7]));
        pkt.extend_from_slice(&expected_opt);
        assert_eq!(
            parse_response(&pkt, 0x1234, "example.com", QTYPE_A).expect("response with OPT"),
            ParsedResponse::Answers {
                ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
                min_ttl: Some(300),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn transient_file_read_error_keeps_previous_cached_value_for_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = StdInstant::now();

        // /etc/hosts flavor: invalid UTF-8 fails `read_to_string`.
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "10.0.0.1 example.test\n").expect("write hosts");
        type HostsSlot = Option<CachedFile<Arc<HashMap<String, Vec<IpAddr>>>>>;
        let mut slot: HostsSlot = None;
        refresh_cached_file(
            &mut slot,
            &hosts_path,
            1024,
            now,
            Arc::new(HashMap::new()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_etc_hosts(&text))),
        );
        let cached = slot.as_ref().expect("hosts cached");
        assert_eq!(
            cached.value.get("example.test"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
        );
        assert!(cached.mtime.is_some());

        std::fs::write(&hosts_path, [0xff, 0xfe]).expect("corrupt hosts");
        refresh_cached_file(
            &mut slot,
            &hosts_path,
            1024,
            now + Duration::from_secs(5),
            Arc::new(HashMap::new()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_etc_hosts(&text))),
        );
        let cached = slot.as_ref().expect("hosts still cached");
        assert_eq!(
            cached.value.get("example.test"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
            "a transient read error must keep the previous value"
        );
        assert_eq!(
            cached.mtime, None,
            "mtime: None forces a retry next interval"
        );

        std::fs::write(&hosts_path, "10.0.0.2 example.test\n").expect("repair hosts");
        refresh_cached_file(
            &mut slot,
            &hosts_path,
            1024,
            now + Duration::from_secs(10),
            Arc::new(HashMap::new()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_etc_hosts(&text))),
        );
        assert_eq!(
            slot.as_ref()
                .expect("hosts reloaded")
                .value
                .get("example.test"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))])
        );

        // /etc/resolv.conf flavor shares the same helper.
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(&resolv_path, "nameserver 1.1.1.1\n").expect("write resolv");
        let mut slot: Option<CachedFile<Arc<ResolvConfig>>> = None;
        refresh_cached_file(
            &mut slot,
            &resolv_path,
            1024,
            now,
            Arc::new(ResolvConfig::default()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_resolv_conf(&text))),
        );
        std::fs::write(&resolv_path, [0xff]).expect("corrupt resolv");
        refresh_cached_file(
            &mut slot,
            &resolv_path,
            1024,
            now + Duration::from_secs(5),
            Arc::new(ResolvConfig::default()),
            |path| std::fs::read_to_string(path).map(|text| Arc::new(parse_resolv_conf(&text))),
        );
        let cached = slot.as_ref().expect("resolv still cached");
        assert_eq!(cached.value.nameservers.len(), 1);
        assert_eq!(cached.mtime, None);
    }

    #[test]
    fn resolv_config_cache_is_reused_between_calls() {
        let first = load_resolv_config();
        let second = load_resolv_config();
        // A fresh entry is handed back as the same allocation, so a hot path
        // neither reparses the file nor clones the configuration.
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(*first, *second);
    }

    // --- Loopback fake-nameserver fixtures for the race tests. ---

    type FakePlan = (Duration, Vec<u8>);

    fn fake_query_qtype(query: &[u8]) -> Option<u16> {
        let mut offset = DNS_HEADER_LEN;
        loop {
            let len = usize::from(*query.get(offset)?);
            offset += 1;
            if len == 0 {
                break;
            }
            offset += len;
        }
        Some(u16::from_be_bytes([
            *query.get(offset)?,
            *query.get(offset + 1)?,
        ]))
    }

    fn fake_answer_rr(qtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut rr = vec![0xc0, 0x0c];
        rr.extend_from_slice(&qtype.to_be_bytes());
        rr.extend_from_slice(&QCLASS_IN.to_be_bytes());
        rr.extend_from_slice(&300u32.to_be_bytes());
        rr.extend_from_slice(
            &u16::try_from(rdata.len())
                .expect("fixture rdata fits")
                .to_be_bytes(),
        );
        rr.extend_from_slice(rdata);
        rr
    }

    fn fake_response(query: &[u8], flags: u16, answers: &[u8], ancount: u16) -> Vec<u8> {
        // Copy only the question section: the query tail now also carries
        // the EDNS0 OPT record, which a resolver does not echo ahead of
        // the answer section.
        let mut offset = DNS_HEADER_LEN;
        while let Some(&len) = query.get(offset) {
            offset += 1;
            if len == 0 {
                break;
            }
            offset += usize::from(len);
        }
        let question_end = (offset + 4).min(query.len());
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&query[0..2]);
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&ancount.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&query[DNS_HEADER_LEN..question_end]);
        pkt.extend_from_slice(answers);
        pkt
    }

    fn fake_answer_for(
        query: &[u8],
        delay: Duration,
        v4: [u8; 4],
        v6: [u8; 16],
    ) -> Option<FakePlan> {
        let qtype = fake_query_qtype(query)?;
        let rdata: &[u8] = match qtype {
            QTYPE_A => &v4,
            QTYPE_AAAA => &v6,
            _ => return None,
        };
        let answers = fake_answer_rr(qtype, rdata);
        Some((delay, fake_response(query, 0x8180, &answers, 1)))
    }

    async fn spawn_fake_nameserver<F>(plan: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(&[u8]) -> Option<FakePlan> + Send + 'static,
    {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fake nameserver");
        let addr = socket.local_addr().expect("fake nameserver addr");
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if let Some((delay, resp)) = plan(&buf[..n]) {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = socket.send_to(&resp, peer).await;
                }
            }
        });
        (addr, handle)
    }

    fn race_test_config(nameservers: Vec<SocketAddr>) -> ResolvConfig {
        ResolvConfig {
            nameservers,
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(2),
            attempts: 1,
        }
    }

    const TEST_V4: [u8; 4] = [192, 0, 2, 1];
    const TEST_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn test_v4_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn test_v6_ip() -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
    }

    #[tokio::test]
    async fn blackholed_first_nameserver_does_not_stall_the_race() {
        let (blackhole, blackhole_task) = spawn_fake_nameserver(|_| None).await;
        let (good, good_task) = spawn_fake_nameserver(|q| {
            fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6)
        })
        .await;
        let config = race_test_config(vec![blackhole, good]);
        let start = Instant::now();
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("second nameserver answers");
        let elapsed = start.elapsed();
        blackhole_task.abort();
        good_task.abort();
        assert!(
            elapsed < Duration::from_secs(1),
            "blackholed NS1 must not stall the race to the 2 s attempt timeout, took {elapsed:?}"
        );
        assert!(resolved.ips.contains(&test_v4_ip()));
        assert!(resolved.ips.contains(&test_v6_ip()));
    }

    #[tokio::test]
    async fn fast_a_answers_within_grace_when_aaaa_is_blackholed() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6),
            _ => None, // AAAA blackholed
        })
        .await;
        let config = race_test_config(vec![only]);
        let start = Instant::now();
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("A answer resolves the lookup");
        let elapsed = start.elapsed();
        task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip()]);
        assert!(
            elapsed >= Duration::from_millis(20),
            "the grace window must be waited out, took only {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "blackholed AAAA must not stall past the grace window, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn both_fast_families_are_merged_within_the_grace_window() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6),
            Some(QTYPE_AAAA) => fake_answer_for(q, Duration::from_millis(15), TEST_V4, TEST_V6),
            _ => None,
        })
        .await;
        let config = race_test_config(vec![only]);
        let start = Instant::now();
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("both families answer");
        let elapsed = start.elapsed();
        task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
        assert!(elapsed < Duration::from_millis(500), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn nxdomain_on_a_falls_back_to_valid_aaaa() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => Some((Duration::from_millis(5), fake_response(q, 0x8183, &[], 0))),
            Some(QTYPE_AAAA) => fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6),
            _ => None,
        })
        .await;
        let config = race_test_config(vec![only]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("AAAA answer survives an A NXDOMAIN");
        task.abort();
        assert_eq!(resolved.ips, vec![test_v6_ip()]);
    }

    #[tokio::test]
    async fn nxdomain_on_both_families_is_not_found() {
        let (only, task) = spawn_fake_nameserver(|q| {
            fake_query_qtype(q)?;
            Some((Duration::from_millis(5), fake_response(q, 0x8183, &[], 0)))
        })
        .await;
        let config = race_test_config(vec![only]);
        let error = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect_err("double NXDOMAIN must fail");
        task.abort();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn forged_txid_from_racing_nameserver_is_rejected() {
        let (forged, forged_task) = spawn_fake_nameserver(|q| {
            let mut plan = fake_answer_for(
                q,
                Duration::ZERO,
                [192, 0, 2, 99],
                [0x20, 0x01, 0x0d, 0xb4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99],
            )?;
            plan.1[0] ^= 0xff;
            plan.1[1] ^= 0xff;
            Some(plan)
        })
        .await;
        let (good, good_task) = spawn_fake_nameserver(|q| {
            fake_answer_for(q, Duration::from_millis(20), TEST_V4, TEST_V6)
        })
        .await;
        let config = race_test_config(vec![forged, good]);
        let start = Instant::now();
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("the valid nameserver wins over the forged answer");
        let elapsed = start.elapsed();
        forged_task.abort();
        good_task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn fast_server_error_does_not_beat_a_valid_answer() {
        let (failing, failing_task) = spawn_fake_nameserver(|q| {
            fake_query_qtype(q)?;
            // SERVFAIL (rcode 2), answered immediately.
            Some((Duration::ZERO, fake_response(q, 0x8182, &[], 0)))
        })
        .await;
        let (good, good_task) = spawn_fake_nameserver(|q| {
            fake_answer_for(q, Duration::from_millis(20), TEST_V4, TEST_V6)
        })
        .await;
        let config = race_test_config(vec![failing, good]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("the valid nameserver wins over a fast SERVFAIL");
        failing_task.abort();
        good_task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
    }

    fn fake_qname(query: &[u8]) -> String {
        let mut offset = DNS_HEADER_LEN;
        let mut name = String::new();
        loop {
            let len = usize::from(query.get(offset).copied().unwrap_or(0));
            offset += 1;
            if len == 0 {
                break;
            }
            if !name.is_empty() {
                name.push('.');
            }
            let end = (offset + len).min(query.len());
            name.push_str(&String::from_utf8_lossy(&query[offset..end]));
            offset += len;
        }
        name.to_ascii_lowercase()
    }

    #[tokio::test]
    async fn fast_nxdomain_does_not_beat_a_slower_valid_answer() {
        let (nx, nx_task) = spawn_fake_nameserver(|q| {
            fake_query_qtype(q)?;
            Some((Duration::from_millis(5), fake_response(q, 0x8183, &[], 0)))
        })
        .await;
        // The fake server answers sequentially, so delay A by 50 ms and
        // AAAA by 5 ms: both valid replies land inside the negative grace.
        let (good, good_task) = spawn_fake_nameserver(|q| {
            let delay = if fake_query_qtype(q) == Some(QTYPE_A) {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(5)
            };
            fake_answer_for(q, delay, TEST_V4, TEST_V6)
        })
        .await;
        let config = race_test_config(vec![nx, good]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("slower valid answer must beat a fast NXDOMAIN");
        nx_task.abort();
        good_task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
    }

    #[tokio::test]
    async fn fast_empty_nodata_does_not_beat_a_slower_valid_answer() {
        let (empty, empty_task) = spawn_fake_nameserver(|q| {
            fake_query_qtype(q)?;
            Some((Duration::from_millis(5), fake_response(q, 0x8180, &[], 0)))
        })
        .await;
        let (good, good_task) = spawn_fake_nameserver(|q| {
            let delay = if fake_query_qtype(q) == Some(QTYPE_A) {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(5)
            };
            fake_answer_for(q, delay, TEST_V4, TEST_V6)
        })
        .await;
        let config = race_test_config(vec![empty, good]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("slower valid answer must beat a fast empty NOERROR");
        empty_task.abort();
        good_task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
    }

    #[tokio::test]
    async fn fast_nxdomain_vs_blackholed_lane_returns_within_grace() {
        let (nx, nx_task) = spawn_fake_nameserver(|q| {
            fake_query_qtype(q)?;
            Some((Duration::from_millis(5), fake_response(q, 0x8183, &[], 0)))
        })
        .await;
        let (blackhole, blackhole_task) = spawn_fake_nameserver(|_| None).await;
        let config = race_test_config(vec![nx, blackhole]);
        let start = Instant::now();
        let error = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect_err("all lanes negative or blackholed must fail");
        let elapsed = start.elapsed();
        nx_task.abort();
        blackhole_task.abort();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            elapsed < Duration::from_millis(500),
            "negative grace must bound the wait, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn all_nxdomain_falls_through_to_next_search_candidate() {
        let (only, task) = spawn_fake_nameserver(|q| {
            let qtype = fake_query_qtype(q)?;
            let _ = qtype;
            if fake_qname(q).starts_with("host.a.test") {
                Some((Duration::from_millis(2), fake_response(q, 0x8183, &[], 0)))
            } else {
                fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6)
            }
        })
        .await;
        let mut config = race_test_config(vec![only]);
        config.search = vec!["a.test".into(), "b.test".into()];
        let resolved =
            resolve_with_config(&config, "host", Instant::now() + Duration::from_secs(5))
                .await
                .expect("second search candidate must resolve");
        task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip(), test_v6_ip()]);
    }

    #[tokio::test]
    async fn empty_a_does_not_start_grace_and_slow_aaaa_wins() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => Some((Duration::from_millis(5), fake_response(q, 0x8180, &[], 0))),
            Some(QTYPE_AAAA) => fake_answer_for(q, Duration::from_millis(150), TEST_V4, TEST_V6),
            _ => None,
        })
        .await;
        let config = race_test_config(vec![only]);
        let start = Instant::now();
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("slow valid AAAA must win over empty A");
        let elapsed = start.elapsed();
        task.abort();
        assert_eq!(resolved.ips, vec![test_v6_ip()]);
        assert!(
            elapsed >= Duration::from_millis(140),
            "empty A must not start the grace window, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn slow_aaaa_past_grace_is_dropped_and_ttl_clamped() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6),
            Some(QTYPE_AAAA) => fake_answer_for(q, Duration::from_millis(150), TEST_V4, TEST_V6),
            _ => None,
        })
        .await;
        let config = race_test_config(vec![only]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("fast A resolves the lookup");
        task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip()], "AAAA past grace drops");
        assert!(
            resolved.ttl <= DEFAULT_RECORD_TTL,
            "dropped-family result must not cache for the full TTL: {:?}",
            resolved.ttl
        );
    }

    #[tokio::test]
    async fn nxdomain_aaaa_inside_grace_does_not_poison_valid_a() {
        let (only, task) = spawn_fake_nameserver(|q| match fake_query_qtype(q) {
            Some(QTYPE_A) => fake_answer_for(q, Duration::from_millis(5), TEST_V4, TEST_V6),
            Some(QTYPE_AAAA) => Some((Duration::from_millis(30), fake_response(q, 0x8183, &[], 0))),
            _ => None,
        })
        .await;
        let config = race_test_config(vec![only]);
        let resolved = resolve_with_config(
            &config,
            "host.example.test",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("valid A survives an in-grace AAAA NXDOMAIN");
        task.abort();
        assert_eq!(resolved.ips, vec![test_v4_ip()]);
    }
}
