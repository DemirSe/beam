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
use std::sync::Arc;
#[cfg(unix)]
use std::sync::{OnceLock, RwLock};
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant as StdInstant, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout_at};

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
#[cfg(any(unix, test))]
const MAX_NAMESERVERS: usize = 4;
#[cfg(any(unix, test))]
const MAX_SEARCH_DOMAINS: usize = 6;
#[cfg(any(unix, test))]
const MAX_ATTEMPTS: usize = 3;
#[cfg(unix)]
const MAX_ETC_HOSTS_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const MAX_RESOLV_CONF_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const CONFIG_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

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
        let path = "/etc/resolv.conf";
        let meta = std::fs::metadata(path).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.as_ref().map_or(0, std::fs::Metadata::len);
        if let Some(cached) = guard.as_mut()
            && cached.mtime == mtime
            && cached.len == len
        {
            cached.last_checked = now;
            return Arc::clone(&cached.value);
        }
        let parsed = if len <= MAX_RESOLV_CONF_BYTES as u64 {
            std::fs::read_to_string(path)
                .map(|text| parse_resolv_conf(&text))
                .unwrap_or_default()
        } else {
            ResolvConfig::default()
        };
        let parsed = Arc::new(parsed);
        *guard = Some(CachedFile {
            value: Arc::clone(&parsed),
            mtime,
            len,
            last_checked: now,
        });
        parsed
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
    let path = "/etc/hosts";
    let meta = std::fs::metadata(path).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = meta.as_ref().map_or(0, std::fs::Metadata::len);
    let unchanged = guard
        .as_ref()
        .is_some_and(|cached| cached.mtime == mtime && cached.len == len);
    if unchanged {
        if let Some(cached) = guard.as_mut() {
            cached.last_checked = now;
        }
    } else {
        let parsed = if len <= MAX_ETC_HOSTS_BYTES as u64 {
            std::fs::read_to_string(path)
                .map(|text| parse_etc_hosts(&text))
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        *guard = Some(CachedFile {
            value: Arc::new(parsed),
            mtime,
            len,
            last_checked: now,
        });
    }
    guard
        .as_ref()
        .and_then(|cached| cached.value.get(key))
        .filter(|ips| !ips.is_empty())
        .cloned()
}

/// Encodes a standard recursive DNS query (`RD=1`, `QDCOUNT=1`) for `domain`
/// and `qtype` (`A` or `AAAA`).
pub(crate) fn encode_query(id: u16, domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS hostname length",
        ));
    }
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + trimmed.len() + 2 + 4);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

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

/// Skips a DNS wire name (handling compression pointers safely with a jump cap)
/// and returns the next offset after the name in `packet`.
fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut seen_bytes = 0usize;

    loop {
        let len = usize::from(*packet.get(offset)?);
        if len == 0 {
            return Some(end_offset.unwrap_or(offset + 1));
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
                offset = offset.checked_add(1 + len)?;
                if offset > packet.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Parses a DNS response packet, validating `expected_id` and extracting
/// matching `A` or `AAAA` records and their minimum TTL.
pub(crate) fn parse_response(
    packet: &[u8],
    expected_id: u16,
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

    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if qdcount > MAX_PARSED_RECORDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response question count exceeds bound",
        ));
    }
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed DNS question name")
        })?;
        // QTYPE (2) + QCLASS (2)
        offset = offset
            .checked_add(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS question overflow"))?;
        if offset > packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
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
    parse_response(&resp, id, qtype)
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

    match parse_response(&buf[..n], id, qtype)? {
        ParsedResponse::Truncated => query_tcp(nameserver, &query, id, qtype, deadline).await,
        other => Ok(other),
    }
}

async fn query_qtype(
    config: &ResolvConfig,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<(Vec<IpAddr>, Option<u32>, bool)> {
    let mut last_err: Option<io::Error> = None;
    let attempts = config.attempts.max(1);

    for _ in 0..attempts {
        for &ns in &config.nameservers {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DNS lookup deadline elapsed",
                ));
            }
            let attempt_deadline = (now + config.timeout).min(deadline);
            match query_single_ns(ns, domain, qtype, attempt_deadline).await {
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
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("no DNS nameservers configured")))
}

/// Resolves `host` against an explicit [`ResolvConfig`] using native async
/// UDP/TCP queries (`A` + `AAAA` in parallel), returning combined IPs and the
/// clamped minimum record TTL.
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
        let (a_res, aaaa_res) = tokio::join!(
            query_qtype(config, &candidate, QTYPE_A, deadline),
            query_qtype(config, &candidate, QTYPE_AAAA, deadline),
        );

        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        let mut any_ok = false;
        let mut both_nxdomain = true;

        match a_res {
            Ok((a_ips, a_ttl, nx)) => {
                any_ok = true;
                both_nxdomain &= nx;
                ips.extend(a_ips);
                if let Some(ttl) = a_ttl {
                    min_ttl = Some(min_ttl.map_or(ttl, |c| c.min(ttl)));
                }
            }
            Err(e) => {
                both_nxdomain = false;
                last_err = Some(e);
            }
        }
        match aaaa_res {
            Ok((aaaa_ips, aaaa_ttl, nx)) => {
                any_ok = true;
                both_nxdomain &= nx;
                ips.extend(aaaa_ips);
                if let Some(ttl) = aaaa_ttl {
                    min_ttl = Some(min_ttl.map_or(ttl, |c| c.min(ttl)));
                }
            }
            Err(e) => {
                both_nxdomain = false;
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }

        if !ips.is_empty() {
            let ttl = min_ttl
                .map(|secs| {
                    Duration::from_secs(u64::from(secs)).clamp(MIN_RECORD_TTL, MAX_RECORD_TTL)
                })
                .unwrap_or(DEFAULT_RECORD_TTL);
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

    #[test]
    fn resolv_config_cache_is_reused_between_calls() {
        let first = load_resolv_config();
        let second = load_resolv_config();
        // A fresh entry is handed back as the same allocation, so a hot path
        // neither reparses the file nor clones the configuration.
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(*first, *second);
    }
}
