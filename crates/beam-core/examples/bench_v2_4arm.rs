#![forbid(unsafe_code)]
//! Process-level 5-arm loopback benchmark over real server and client binaries.
//!
//! Arms:
//!   v1         Beam v1 (REALITY + VLESS + Vision + XUDP)
//!   v2mux      Beam v2 mux (TCP + TLS 1.3 + Bulk channel per flow)
//!   v2auto     Beam v2 production-style shared mux (Control lanes + Direct for heavy)
//!   v2direct   Beam v2 Bulk-Direct (kTLS + splice on Linux, userspace client)
//!   singbox    stock sing-box (VLESS + TLS 1.3 + Vision, userspace TLS both ends)
//!
//! Every arm runs as two processes (server + client) on loopback. The Beam arms
//! use this same binary in `--proxy-config` mode as a SOCKS5 client frontend;
//! the sing-box arm uses `sing-box run` with its built-in `socks` inbound.
//! The driver measures identical SOCKS5-scoped end-to-end journeys for all
//! arms so client/server startup and the SOCKS5 frontend are in scope equally.
//!
//! Metrics per arm run (existing 13 plus real-world additions):
//!   - fresh connection + SOCKS5 CONNECT + 1-byte echo round trip (p50/p95)
//!   - TCP single-flow download 32 MiB and 128 MiB
//!   - TCP 4-flow download (4 x 32 MiB) and 16-flow download (16 x 8 MiB)
//!   - TCP single-flow upload 32 MiB and 4-flow upload (4 x 16 MiB)
//!   - UDP echo through SOCKS5 UDP ASSOCIATE (p50/p95/p99)
//!   - summed server+client peak RSS (VmHWM) and CPU time (user+sys)
//!   - loaded ping p50/p95 during a 64 MiB download
//!   - simultaneous upload+download aggregate MiB/s
//!   - small HTTP/1.0 TTFB including tunnel setup (p50)
//!   - cold/warm DNS-format UDP path latency through the tunnel
//!   - stall recovery (SIGSTOP/SIGCONT server) and attempt count
//!   - optional sustained mixed-load drift, RSS, and throughput halves
//!   - outbound socket leak count from /proc
//!   - CPU efficiency, kTLS deltas, direct kTLS success rate, flow errors
//!
//! Usage (driver):
//!   cargo build --release -p beam-core --example bench_v2_4arm -p beam
//!   target/release/examples/bench_v2_4arm \
//!     --beam-bin target/release/beam \
//!     --sing-box-bin ~/.local/bin/sing-box \
//!     --rounds 5 --out /tmp/beam-4arm.json
//!
//! `--sustained-secs N` adds a mixed-load sustained phase (default 0 skips it).
//! `--eager` runs only the sustained phase (requires `--sustained-secs N`).
//! `--quick` shortens only the new probes for adverse tests.
//! `--keep-tmp` leaves the private configuration directory for debugging. The
//! harness never prints configuration contents, keys, UUIDs, or links.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use beam_core::address::{Address, NetLocation};
use beam_core::client::xudp::{XudpClient, XudpClientConfig, XudpSession};
use beam_core::client::{BeamClientConfig, dial_tcp};
use beam_core::reality::RealityClientConfig;
use beam_core::v2::auth::compute_auth_mac;
use beam_core::v2::client::{V2ClientConfig, V2Session};
use beam_core::v2::direct::{V2DirectTcpStream, open_direct_tcp};
use beam_core::v2::frame::{
    AuthCode, ChannelKind, Frame, MAX_ENCODED_FRAME_LEN, TargetAddr, encode_frame_prefixed,
    read_frame_max, read_frame_with_buf, write_frame,
};
use beam_core::v2::mux::{V2MuxClient, V2MuxError, V2TcpStream as MuxTcpStream, V2UdpStream};
use beam_core::v2::tls::{
    build_client_config_pinned_sha256, cert_fingerprint_sha256, decode_cert_pin, encode_cert_pin,
    generate_self_signed,
};
use beam_core::v2::{AUTH_KEY_LEN, MAX_FRAME_PAYLOAD, NONCE_LEN, PROTOCOL_VERSION};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

const SNI: &str = "whatsapp.net";
const V1_UUID: &str = "11111111-2222-3333-4444-555555555555";
const V1_SHORT_ID: &str = "a1b2c3d4e5f60718";
const V1_PRIVATE_KEY: [u8; 32] = [0x55; 32];

const DL32_BYTES: usize = 32 * 1024 * 1024;
const DL128_BYTES: usize = 128 * 1024 * 1024;
const DL4_FLOWS: usize = 4;
const DL4_FLOW_BYTES: usize = 32 * 1024 * 1024;
const DL16_FLOWS: usize = 16;
const DL16_FLOW_BYTES: usize = 8 * 1024 * 1024;
const UL1_BYTES: usize = 32 * 1024 * 1024;
const UL4_FLOWS: usize = 4;
const UL4_FLOW_BYTES: usize = 16 * 1024 * 1024;

const HANDSHAKE_WARMUPS: usize = 5;
const HANDSHAKE_SAMPLES: usize = 30;
const UDP_WARMUPS: usize = 5;
const UDP_SAMPLES: usize = 200;
const COPY_BUF: usize = 64 * 1024;

const LOADED_DL_BYTES: usize = 64 * 1024 * 1024;
const LOADED_PING_WARMUPS: usize = 3;
const LOADED_PING_INTERVAL_MS: u64 = 20;
const LOADED_PING_MAX_SAMPLES: usize = 400;
const SIMUL_BYTES: usize = 32 * 1024 * 1024;
const TTFB_WARMUPS: usize = 3;
const TTFB_SAMPLES: usize = 20;
const DNS_COLD_SAMPLES: usize = 10;
const DNS_WARM_WARMUPS: usize = 2;
const DNS_WARM_SAMPLES: usize = 20;
const FLAP_STOP_MS: u64 = 3000;
const FLAP_PROBE_INTERVAL_MS: u64 = 100;
const FLAP_RECOVERY_TIMEOUT_MS: u64 = 5000;
const SUSTAIN_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const WARM_HEAVY_BYTES: usize = 320 * 1024;
const DIRECT_UNSUPPORTED_TTL: Duration = Duration::from_secs(60);
const MIB: f64 = 1024.0 * 1024.0;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    V1,
    V2Mux,
    V2Auto,
    V2Direct,
    SingBox,
}

impl Arm {
    const ALL: [Self; 5] = [
        Self::V1,
        Self::V2Mux,
        Self::V2Auto,
        Self::V2Direct,
        Self::SingBox,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2Mux => "v2mux",
            Self::V2Auto => "v2auto",
            Self::V2Direct => "v2direct",
            Self::SingBox => "singbox",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "v1" => Ok(Self::V1),
            "v2mux" => Ok(Self::V2Mux),
            "v2auto" => Ok(Self::V2Auto),
            "v2direct" => Ok(Self::V2Direct),
            "singbox" => Ok(Self::SingBox),
            other => Err(io::Error::other(format!("unknown arm {other}")).into()),
        }
    }

    fn uses_direct(self) -> bool {
        matches!(self, Self::V2Direct | Self::V2Auto)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct RunMetrics {
    hs_p50_ms: f64,
    hs_p95_ms: f64,
    dl32_mibs: f64,
    dl128_mibs: f64,
    dl4_mibs: f64,
    dl16_mibs: f64,
    ul1_mibs: f64,
    ul4_mibs: f64,
    udp_p50_ms: f64,
    udp_p95_ms: f64,
    udp_p99_ms: f64,
    rss_mib: f64,
    server_rss_mib: f64,
    client_rss_mib: f64,
    cpu_ms: f64,
    loaded_ping_p50_ms: f64,
    loaded_ping_p95_ms: f64,
    simul_ul_dl_mibs: f64,
    ttfb_ms: f64,
    dns_cold_ms: f64,
    dns_warm_ms: f64,
    flap_recovery_ms: f64,
    flap_recovery_attempts: f64,
    sustained_drift_pct: f64,
    sustained_rss_start_mib: f64,
    sustained_rss_mid_mib: f64,
    sustained_rss_end_mib: f64,
    sustained_throughput_first_mibs: f64,
    sustained_throughput_second_mibs: f64,
    leak_count: f64,
    cpu_efficiency_mib_per_cpu_s: f64,
    ktls_tx_sw_delta: f64,
    ktls_rx_sw_delta: f64,
    ktls_decrypt_error_delta: f64,
    direct_ktls_success_rate_pct: f64,
    flow_error_count: f64,
    ktls_stat_available: bool,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn v2_test_key() -> [u8; AUTH_KEY_LEN] {
    let mut key = [0u8; AUTH_KEY_LEN];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = 0x11u8.wrapping_add((index as u8).wrapping_mul(7));
    }
    key
}

fn v1_public_key() -> Result<[u8; 32]> {
    let private = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &V1_PRIVATE_KEY,
    )
    .map_err(|_| io::Error::other("x25519 private key"))?;
    let public = private
        .compute_public_key()
        .map_err(|_| io::Error::other("x25519 public key"))?;
    public
        .as_ref()
        .try_into()
        .map_err(|_| io::Error::other("x25519 public key length").into())
}

fn percentiles_ms(samples: &mut [Duration], pcts: &[f64]) -> Vec<f64> {
    samples.sort_unstable();
    if samples.is_empty() {
        return vec![0.0; pcts.len()];
    }
    pcts.iter()
        .map(|pct| {
            let index = ((samples.len() - 1) as f64 * pct).round() as usize;
            samples[index].as_secs_f64() * 1000.0
        })
        .collect()
}

fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

fn median_min_max(values: &[f64]) -> (f64, f64, f64) {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let len = sorted.len();
    if len == 0 {
        return (0.0, 0.0, 0.0);
    }
    let median = if len % 2 == 1 {
        sorted[len / 2]
    } else {
        (sorted[len / 2 - 1] + sorted[len / 2]) / 2.0
    };
    (median, sorted[0], sorted[len - 1])
}

fn free_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

fn restrict_permissions(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_ref())?;
    restrict_permissions(path, 0o600)
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = String::with_capacity(encoded.len() + label.len() + 64);
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

struct TempDir {
    path: PathBuf,
    keep: bool,
}

impl TempDir {
    fn new(keep: bool) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("beam-bench4-{}-{nanos}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        restrict_permissions(&path, 0o700)?;
        Ok(Self { path, keep })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn read_hwm_kib(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn read_cpu_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let mut fields = stat[close + 1..].split_whitespace();
    // After `comm`, token 0 is state (field 3); utime is field 14 (offset 11),
    // stime is field 15 (offset 12).
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    Some(utime.saturating_add(stime))
}

fn read_rss_kib(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn summed_rss_mib(server_pid: u32, client_pid: u32) -> f64 {
    let server = read_rss_kib(server_pid).unwrap_or(0);
    let client = read_rss_kib(client_pid).unwrap_or(0);
    (server + client) as f64 / 1024.0
}

const MAX_PROC_READ_BYTES: u64 = 4 * 1024 * 1024;

fn read_bounded(path: &str, limit: u64) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut contents = String::new();
    file.take(limit.saturating_add(1))
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{path} exceeds {limit} byte bound"),
        ));
    }
    Ok(contents)
}

fn direct_ktls_success_rate_pct(
    arm: Arm,
    ktls_available: bool,
    tx_sw_delta: f64,
    rx_sw_delta: f64,
    decrypt_error_delta: f64,
    flow_errors: u64,
    direct_usage_nonzero: bool,
) -> f64 {
    if !arm.uses_direct() || !ktls_available {
        return -1.0;
    }
    if direct_usage_nonzero
        && flow_errors == 0
        && tx_sw_delta > 0.0
        && rx_sw_delta > 0.0
        && decrypt_error_delta == 0.0
    {
        100.0
    } else {
        0.0
    }
}

fn read_tls_stat() -> Option<(u64, u64, u64)> {
    let contents = fs::read_to_string("/proc/net/tls_stat").ok()?;
    let mut tx_sw = None;
    let mut rx_sw = None;
    let mut decrypt_error = None;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        match name {
            "TlsTxSw" => tx_sw = Some(value),
            "TlsRxSw" => rx_sw = Some(value),
            "TlsDecryptError" => decrypt_error = Some(value),
            _ => {}
        }
    }
    Some((tx_sw?, rx_sw?, decrypt_error?))
}

fn git_rev(arg: &str) -> String {
    Command::new("git")
        .args(["rev-parse", "--short", arg])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn git_base_commit() -> String {
    Command::new("git")
        .args(["merge-base", "HEAD", "main"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .map(|text| text.chars().take(8).collect())
        .unwrap_or_else(|| git_rev("main"))
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn clock_ticks_per_sec() -> f64 {
    if let Ok(output) = Command::new("getconf").arg("CLK_TCK").output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Ok(value) = text.trim().parse::<f64>()
        && value > 0.0
    {
        return value;
    }
    100.0
}

struct ManagedChild {
    child: Child,
    pid: u32,
    name: String,
}

impl ManagedChild {
    fn spawn(mut command: Command, name: &str, log_path: &Path) -> Result<Self> {
        let log = {
            let mut options = fs::OpenOptions::new();
            options.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options.open(log_path)?
        };
        let err_log = log.try_clone()?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err_log));
        let child = command.spawn()?;
        let pid = child.id();
        Ok(Self {
            child,
            pid,
            name: name.to_owned(),
        })
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_port(addr: SocketAddr, child: &mut ManagedChild, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "{} exited before opening {addr}: {status}",
                child.name
            ))
            .into());
        }
        if tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(addr))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "{} did not open {addr} within {timeout:?}",
                child.name
            ))
            .into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

// ---------------------------------------------------------------------------
// Process-level target servers
// ---------------------------------------------------------------------------

struct Target {
    addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    warm_done: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl Drop for Target {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Target {
    async fn wait_warm(&mut self) -> Result<()> {
        let Some(done) = self.warm_done.take() else {
            return Ok(());
        };
        tokio::time::timeout(Duration::from_secs(5), done)
            .await
            .map_err(|_| io::Error::other("warm connection teardown timed out"))?
            .map_err(|_| io::Error::other("warm connection teardown ended early"))?;
        Ok(())
    }
}

async fn spawn_tcp_sender(per_conn_bytes: usize, conns: usize, prewarm: bool) -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (warm_tx, warm_rx) = if prewarm {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let handle = tokio::spawn(async move {
        let mut set = JoinSet::new();
        let mut warm_tx = warm_tx;
        for index in 0..conns + usize::from(prewarm) {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let is_warm = prewarm && index == 0;
            let bytes = if is_warm {
                WARM_HEAVY_BYTES
            } else {
                per_conn_bytes
            };
            let done = if is_warm { warm_tx.take() } else { None };
            set.spawn(async move {
                let chunk = vec![0xab_u8; 64 * 1024];
                let mut remaining = bytes;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if socket.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
                let _ = socket.shutdown().await;
                drop(socket);
                if let Some(done) = done {
                    let _ = done.send(());
                }
            });
        }
        while set.join_next().await.is_some() {}
    });
    Ok(Target {
        addr,
        handle,
        warm_done: warm_rx,
    })
}

async fn spawn_tcp_sink(per_conn_bytes: usize, conns: usize, prewarm: bool) -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (warm_tx, warm_rx) = if prewarm {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let handle = tokio::spawn(async move {
        let mut set = JoinSet::new();
        let mut warm_tx = warm_tx;
        for index in 0..conns + usize::from(prewarm) {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let is_warm = prewarm && index == 0;
            let bytes = if is_warm {
                WARM_HEAVY_BYTES
            } else {
                per_conn_bytes
            };
            let done = if is_warm { warm_tx.take() } else { None };
            set.spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = 0usize;
                while got < bytes {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got += n,
                    }
                }
                let _ = socket.write_all(b"OK").await;
                let _ = socket.shutdown().await;
                drop(socket);
                if let Some(done) = done {
                    let _ = done.send(());
                }
            });
        }
        while set.join_next().await.is_some() {}
    });
    Ok(Target {
        addr,
        handle,
        warm_done: warm_rx,
    })
}

async fn spawn_tcp_echo() -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok(Target {
        addr,
        handle,
        warm_done: None,
    })
}

async fn spawn_udp_echo() -> Result<Target> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok(Target {
        addr,
        handle,
        warm_done: None,
    })
}

async fn spawn_http_target() -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            tokio::spawn(async move {
                let mut request = Vec::with_capacity(512);
                let mut buf = [0u8; 512];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            request.extend_from_slice(&buf[..n]);
                            if request.windows(4).any(|w| w == b"\r\n\r\n") || request.len() >= 8192
                            {
                                break;
                            }
                        }
                    }
                }
                let response = b"HTTP/1.0 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhello, world!";
                let _ = socket.write_all(response).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok(Target {
        addr,
        handle,
        warm_done: None,
    })
}

async fn spawn_dns_responder() -> Result<Target> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if n < 12 {
                continue;
            }
            let mut reply = Vec::with_capacity(n);
            reply.extend_from_slice(&buf[0..2]);
            reply.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            reply.extend_from_slice(&buf[12..n]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    Ok(Target {
        addr,
        handle,
        warm_done: None,
    })
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    query.push(5);
    query.extend_from_slice(b"bench");
    query.push(5);
    query.extend_from_slice(b"local");
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    query
}

fn validate_dns_reply(reply: &[u8], id: u16) -> io::Result<()> {
    if reply.len() < 12 {
        return Err(io::Error::other("short DNS reply"));
    }
    if u16::from_be_bytes([reply[0], reply[1]]) != id {
        return Err(io::Error::other("DNS reply id mismatch"));
    }
    if reply[2] & 0x80 == 0 {
        return Err(io::Error::other("DNS reply QR bit not set"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Driver-side SOCKS5 client
// ---------------------------------------------------------------------------

async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let mut out = Vec::with_capacity(16);
    out.push(atyp[0]);
    match atyp[0] {
        1 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await?;
            out.extend_from_slice(&buf);
        }
        3 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut buf = vec![0u8; usize::from(len[0]) + 2];
            reader.read_exact(&mut buf).await?;
            out.push(len[0]);
            out.extend_from_slice(&buf);
        }
        4 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await?;
            out.extend_from_slice(&buf);
        }
        other => {
            return Err(io::Error::other(format!("unsupported SOCKS ATYP {other}")));
        }
    }
    Ok(out)
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS5 greeting rejected"));
    }
    let mut request = Vec::with_capacity(10);
    request.extend_from_slice(&[5, 1, 0]);
    match target {
        SocketAddr::V4(v4) => {
            request.push(1);
            request.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            request.push(4);
            request.extend_from_slice(&v6.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed with reply {}",
            head[1]
        )));
    }
    let _ = read_socks_addr(&mut stream).await?;
    Ok(stream)
}

struct UdpAssociation {
    control: TcpStream,
    relay: SocketAddr,
}

async fn socks5_udp_associate(proxy: SocketAddr) -> io::Result<UdpAssociation> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS5 greeting rejected"));
    }
    stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 UDP ASSOCIATE failed with reply {}",
            head[1]
        )));
    }
    let addr = read_socks_addr(&mut stream).await?;
    let relay = match addr.first() {
        Some(1) => {
            let ip = Ipv4Addr::new(addr[1], addr[2], addr[3], addr[4]);
            let port = u16::from_be_bytes([addr[5], addr[6]]);
            SocketAddr::from((ip, port))
        }
        _ => {
            return Err(io::Error::other(
                "unsupported SOCKS5 UDP associate bind address",
            ));
        }
    };
    let relay = if relay.ip().is_unspecified() {
        SocketAddr::from((proxy.ip(), relay.port()))
    } else {
        relay
    };
    Ok(UdpAssociation {
        control: stream,
        relay,
    })
}

fn socks_udp_payload_offset(packet: &[u8]) -> Option<usize> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    match packet[3] {
        1 => (packet.len() >= 10).then_some(10),
        3 => {
            let len = usize::from(*packet.get(4)?);
            (packet.len() >= 5 + len + 2).then_some(5 + len + 2)
        }
        4 => (packet.len() >= 22).then_some(22),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Driver metrics
// ---------------------------------------------------------------------------

async fn echo_once(proxy: SocketAddr, echo_target: SocketAddr) -> io::Result<Duration> {
    let started = Instant::now();
    let mut stream = socks5_connect(proxy, echo_target).await?;
    stream.write_all(b"x").await?;
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).await?;
    if reply[0] != b'x' {
        return Err(io::Error::other("echo mismatch"));
    }
    Ok(started.elapsed())
}

async fn measure_handshake(proxy: SocketAddr, echo_target: SocketAddr) -> Result<(f64, f64)> {
    for _ in 0..HANDSHAKE_WARMUPS {
        let _ = tokio::time::timeout(Duration::from_secs(10), echo_once(proxy, echo_target))
            .await
            .map_err(|_| io::Error::other("handshake warmup timed out"))??;
    }
    let mut samples = Vec::with_capacity(HANDSHAKE_SAMPLES);
    for _ in 0..HANDSHAKE_SAMPLES {
        let elapsed = tokio::time::timeout(Duration::from_secs(10), echo_once(proxy, echo_target))
            .await
            .map_err(|_| io::Error::other("handshake sample timed out"))??;
        samples.push(elapsed);
    }
    let p = percentiles_ms(&mut samples, &[0.50, 0.95]);
    Ok((p[0], p[1]))
}

async fn download_flow(proxy: SocketAddr, target: SocketAddr, bytes: usize) -> io::Result<()> {
    let mut stream = socks5_connect(proxy, target).await?;
    let mut buf = vec![0u8; 128 * 1024];
    let mut got = 0usize;
    while got < bytes {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "download stream ended early",
            ));
        }
        got += n;
    }
    Ok(())
}

async fn warm_heavy_download(proxy: SocketAddr, target: &mut Target) -> Result<()> {
    let target_addr = target.addr;
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), socks5_connect(proxy, target_addr))
            .await
            .map_err(|_| io::Error::other("warm download connect timed out"))??;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    while got < WARM_HEAVY_BYTES {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .map_err(|_| io::Error::other("warm download read timed out"))??;
        if n == 0 {
            return Err(io::Error::other("warm download ended early").into());
        }
        got += n;
    }
    target.wait_warm().await
}

async fn warm_heavy_upload(proxy: SocketAddr, target: &mut Target) -> Result<()> {
    let target_addr = target.addr;
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), socks5_connect(proxy, target_addr))
            .await
            .map_err(|_| io::Error::other("warm upload connect timed out"))??;
    let chunk = vec![0x5a_u8; 64 * 1024];
    let mut sent = 0usize;
    while sent < WARM_HEAVY_BYTES {
        let n = (WARM_HEAVY_BYTES - sent).min(chunk.len());
        tokio::time::timeout(Duration::from_secs(5), stream.write_all(&chunk[..n]))
            .await
            .map_err(|_| io::Error::other("warm upload write timed out"))??;
        sent += n;
    }
    target.wait_warm().await
}

async fn measure_download(
    proxy: SocketAddr,
    flows: usize,
    bytes_per_flow: usize,
    prewarm: bool,
) -> Result<f64> {
    let mut target = spawn_tcp_sender(bytes_per_flow, flows, prewarm).await?;
    if prewarm {
        warm_heavy_download(proxy, &mut target).await?;
    }
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(flows);
    for _ in 0..flows {
        tasks.push(tokio::spawn(download_flow(
            proxy,
            target.addr,
            bytes_per_flow,
        )));
    }
    for task in tasks {
        task.await??;
    }
    let elapsed = started.elapsed();
    Ok(mib_per_sec(flows * bytes_per_flow, elapsed))
}

async fn upload_flow(proxy: SocketAddr, target: SocketAddr, bytes: usize) -> io::Result<()> {
    let mut stream = socks5_connect(proxy, target).await?;
    let chunk = vec![0x5a_u8; 64 * 1024];
    let mut sent = 0usize;
    while sent < bytes {
        let n = (bytes - sent).min(chunk.len());
        stream.write_all(&chunk[..n]).await?;
        sent += n;
    }
    let mut ack = [0u8; 2];
    stream.read_exact(&mut ack).await?;
    if &ack != b"OK" {
        return Err(io::Error::other("upload ack mismatch"));
    }
    Ok(())
}

async fn measure_upload(
    proxy: SocketAddr,
    flows: usize,
    bytes_per_flow: usize,
    prewarm: bool,
) -> Result<f64> {
    let mut target = spawn_tcp_sink(bytes_per_flow, flows, prewarm).await?;
    if prewarm {
        warm_heavy_upload(proxy, &mut target).await?;
    }
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(flows);
    for _ in 0..flows {
        tasks.push(tokio::spawn(upload_flow(
            proxy,
            target.addr,
            bytes_per_flow,
        )));
    }
    for task in tasks {
        task.await??;
    }
    let elapsed = started.elapsed();
    Ok(mib_per_sec(flows * bytes_per_flow, elapsed))
}

async fn measure_udp(proxy: SocketAddr) -> Result<(f64, f64, f64)> {
    let echo = spawn_udp_echo().await?;
    let target_port = echo.addr.port();
    let association = tokio::time::timeout(Duration::from_secs(10), socks5_udp_associate(proxy))
        .await
        .map_err(|_| io::Error::other("UDP associate timed out"))??;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut samples = Vec::with_capacity(UDP_SAMPLES);
    for index in 0..(UDP_WARMUPS + UDP_SAMPLES) {
        let payload = format!("probe-{index:04}");
        let mut packet = Vec::with_capacity(10 + payload.len());
        packet.extend_from_slice(&[0, 0, 0, 1]);
        packet.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        packet.extend_from_slice(&target_port.to_be_bytes());
        packet.extend_from_slice(payload.as_bytes());
        let started = Instant::now();
        socket.send_to(&packet, association.relay).await?;
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::other("UDP probe timed out"))??;
        let offset = socks_udp_payload_offset(&buf[..n])
            .ok_or_else(|| io::Error::other("malformed SOCKS5 UDP reply"))?;
        if &buf[offset..n] != payload.as_bytes() {
            return Err(io::Error::other("UDP echo payload mismatch").into());
        }
        if index >= UDP_WARMUPS {
            samples.push(started.elapsed());
        }
    }
    drop(association.control);
    let p = percentiles_ms(&mut samples, &[0.50, 0.95, 0.99]);
    Ok((p[0], p[1], p[2]))
}

async fn ping_stream(stream: &mut TcpStream) -> io::Result<()> {
    stream.write_all(b"x").await?;
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).await?;
    if reply[0] != b'x' {
        return Err(io::Error::other("echo mismatch"));
    }
    Ok(())
}

async fn measure_loaded_ping(
    proxy: SocketAddr,
    download_bytes: usize,
    prewarm: bool,
) -> Result<(f64, f64, u64)> {
    let echo = spawn_tcp_echo().await?;
    let mut sender = spawn_tcp_sender(download_bytes, 1, prewarm).await?;
    if prewarm {
        warm_heavy_download(proxy, &mut sender).await?;
    }
    let mut errors = 0u64;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), socks5_connect(proxy, echo.addr))
        .await
        .map_err(|_| io::Error::other("loaded ping echo connect timed out"))??;
    for _ in 0..LOADED_PING_WARMUPS {
        tokio::time::timeout(Duration::from_secs(5), ping_stream(&mut stream))
            .await
            .map_err(|_| io::Error::other("loaded ping warmup timed out"))??;
    }
    let mut download = tokio::spawn(download_flow(proxy, sender.addr, download_bytes));
    tokio::time::sleep(Duration::from_millis(2)).await;
    let started = Instant::now();
    let mut samples = Vec::new();
    let mut first = true;
    while samples.len() < LOADED_PING_MAX_SAMPLES && started.elapsed() < Duration::from_secs(60) {
        if !first && download.is_finished() {
            break;
        }
        first = false;
        let probe_start = Instant::now();
        match tokio::time::timeout(Duration::from_secs(2), ping_stream(&mut stream)).await {
            Ok(Ok(())) => samples.push(probe_start.elapsed()),
            Ok(Err(_)) | Err(_) => {
                errors = errors.saturating_add(1);
                break;
            }
        }
        if download.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(LOADED_PING_INTERVAL_MS)).await;
    }
    match tokio::time::timeout(Duration::from_secs(120), &mut download).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            return Err(io::Error::other(format!("loaded download failed: {error}")).into());
        }
        Ok(Err(error)) => {
            return Err(io::Error::other(format!("loaded download task failed: {error}")).into());
        }
        Err(_) => {
            download.abort();
            return Err(io::Error::other("loaded download timed out").into());
        }
    }
    if samples.is_empty() {
        return Ok((0.0, 0.0, errors));
    }
    let p = percentiles_ms(&mut samples, &[0.50, 0.95]);
    Ok((p[0], p[1], errors))
}

async fn measure_simul(
    proxy: SocketAddr,
    bytes_per_flow: usize,
    prewarm: bool,
) -> Result<(f64, u64)> {
    let mut dl_target = spawn_tcp_sender(bytes_per_flow, 1, prewarm).await?;
    let mut ul_target = spawn_tcp_sink(bytes_per_flow, 1, prewarm).await?;
    if prewarm {
        warm_heavy_download(proxy, &mut dl_target).await?;
        warm_heavy_upload(proxy, &mut ul_target).await?;
    }
    let started = Instant::now();
    let flows = async {
        tokio::join!(
            download_flow(proxy, dl_target.addr, bytes_per_flow),
            upload_flow(proxy, ul_target.addr, bytes_per_flow)
        )
    };
    match tokio::time::timeout(Duration::from_secs(120), flows).await {
        Ok((Ok(()), Ok(()))) => Ok((mib_per_sec(bytes_per_flow * 2, started.elapsed()), 0)),
        Ok((dl, ul)) => Ok((0.0, u64::from(dl.is_err()) + u64::from(ul.is_err()))),
        Err(_) => Ok((0.0, 1)),
    }
}

async fn ttfb_once(proxy: SocketAddr, target: SocketAddr) -> io::Result<Duration> {
    let started = Instant::now();
    let mut stream = socks5_connect(proxy, target).await?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: bench.local\r\n\r\n")
        .await?;
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] != b'H' {
        return Err(io::Error::other("unexpected HTTP response"));
    }
    Ok(started.elapsed())
}

async fn measure_ttfb(proxy: SocketAddr, quick: bool) -> Result<(f64, u64)> {
    let target = spawn_http_target().await?;
    let warmups = if quick { 1 } else { TTFB_WARMUPS };
    let sample_count = if quick { 6 } else { TTFB_SAMPLES };
    let mut errors = 0u64;
    for _ in 0..warmups {
        match tokio::time::timeout(Duration::from_secs(10), ttfb_once(proxy, target.addr)).await {
            Ok(Ok(_)) => {}
            _ => errors = errors.saturating_add(1),
        }
    }
    let mut samples = Vec::with_capacity(sample_count);
    for _ in 0..sample_count {
        match tokio::time::timeout(Duration::from_secs(10), ttfb_once(proxy, target.addr)).await {
            Ok(Ok(elapsed)) => samples.push(elapsed),
            _ => errors = errors.saturating_add(1),
        }
    }
    if samples.is_empty() {
        return Ok((0.0, errors));
    }
    let p = percentiles_ms(&mut samples, &[0.50]);
    Ok((p[0], errors))
}

async fn udp_request_response(
    socket: &UdpSocket,
    relay: SocketAddr,
    target_port: u16,
    payload: &[u8],
    reply_timeout: Duration,
) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(10 + payload.len());
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, target_port);
    encode_socks_udp_ipv4_header(&target, &mut packet);
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).await?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(reply_timeout, socket.recv_from(&mut buf))
        .await
        .map_err(|_| io::Error::other("UDP reply timed out"))??;
    let offset = socks_udp_payload_offset(&buf[..n])
        .ok_or_else(|| io::Error::other("malformed SOCKS5 UDP reply"))?;
    Ok(buf[offset..n].to_vec())
}

/// Sends one tagged UDP request and drains stale/duplicate replies until the
/// matching payload arrives or the deadline expires. UDP replies can arrive
/// late after a tunnel stall; matching by echoed tag keeps the probe honest
/// without counting FIFO-shifted replies as errors.
async fn udp_request_matching(
    socket: &UdpSocket,
    relay: SocketAddr,
    target_port: u16,
    payload: &[u8],
    reply_timeout: Duration,
) -> io::Result<()> {
    let mut packet = Vec::with_capacity(10 + payload.len());
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, target_port);
    encode_socks_udp_ipv4_header(&target, &mut packet);
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).await?;
    let deadline = tokio::time::Instant::now() + reply_timeout;
    let mut buf = vec![0u8; 2048];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::other("UDP reply timed out"));
        }
        let (n, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::other("UDP reply timed out"))??;
        let offset = socks_udp_payload_offset(&buf[..n])
            .ok_or_else(|| io::Error::other("malformed SOCKS5 UDP reply"))?;
        if &buf[offset..n] == payload {
            return Ok(());
        }
    }
}

async fn measure_dns(proxy: SocketAddr, quick: bool) -> Result<(f64, f64, u64)> {
    let responder = spawn_dns_responder().await?;
    let target_port = responder.addr.port();
    let cold_count = if quick { 3 } else { DNS_COLD_SAMPLES };
    let warm_count = if quick { 6 } else { DNS_WARM_SAMPLES };
    let warm_warmups = if quick { 0 } else { DNS_WARM_WARMUPS };
    let mut errors = 0u64;
    let mut cold_samples = Vec::with_capacity(cold_count);
    for sample in 0..cold_count {
        let id = (sample as u16).wrapping_add(1);
        let started = Instant::now();
        let exchange = async {
            let association = socks5_udp_associate(proxy).await?;
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let reply = udp_request_response(
                &socket,
                association.relay,
                target_port,
                &dns_query(id),
                Duration::from_secs(5),
            )
            .await?;
            validate_dns_reply(&reply, id)?;
            drop(association.control);
            Ok::<(), io::Error>(())
        };
        match tokio::time::timeout(Duration::from_secs(10), exchange).await {
            Ok(Ok(())) => cold_samples.push(started.elapsed()),
            _ => errors = errors.saturating_add(1),
        }
    }
    let mut warm_samples = Vec::with_capacity(warm_count);
    {
        let warm = async {
            let association = socks5_udp_associate(proxy).await?;
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mut next_id: u16 = 0x4000;
            for _ in 0..warm_warmups {
                next_id = next_id.wrapping_add(1);
                let reply = udp_request_response(
                    &socket,
                    association.relay,
                    target_port,
                    &dns_query(next_id),
                    Duration::from_secs(5),
                )
                .await?;
                validate_dns_reply(&reply, next_id)?;
            }
            for _ in 0..warm_count {
                next_id = next_id.wrapping_add(1);
                let exchange_started = Instant::now();
                let reply = udp_request_response(
                    &socket,
                    association.relay,
                    target_port,
                    &dns_query(next_id),
                    Duration::from_secs(5),
                )
                .await?;
                validate_dns_reply(&reply, next_id)?;
                warm_samples.push(exchange_started.elapsed());
            }
            drop(association.control);
            Ok::<(), io::Error>(())
        };
        match tokio::time::timeout(Duration::from_secs(60), warm).await {
            Ok(Ok(())) => {}
            _ => errors = errors.saturating_add(1),
        }
    }
    let cold = if cold_samples.is_empty() {
        0.0
    } else {
        percentiles_ms(&mut cold_samples, &[0.50])[0]
    };
    let warm = if warm_samples.is_empty() {
        0.0
    } else {
        percentiles_ms(&mut warm_samples, &[0.50])[0]
    };
    Ok((cold, warm, errors))
}

fn signal_pid(pid: u32, signal: &str) -> Result<()> {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("kill -{signal} {pid} failed: {status}")).into());
    }
    Ok(())
}

async fn measure_flap_recovery(
    proxy: SocketAddr,
    echo_target: SocketAddr,
    server_pid: u32,
    quick: bool,
) -> Result<(f64, u64)> {
    let mut attempts = 0u64;
    tokio::time::timeout(Duration::from_secs(5), echo_once(proxy, echo_target))
        .await
        .map_err(|_| io::Error::other("flap baseline echo timed out"))??;
    signal_pid(server_pid, "STOP")?;
    let stop_duration = Duration::from_millis(if quick { 1000 } else { FLAP_STOP_MS });
    let stall_start = Instant::now();
    while stall_start.elapsed() < stop_duration {
        attempts = attempts.saturating_add(1);
        let _ =
            tokio::time::timeout(Duration::from_millis(300), echo_once(proxy, echo_target)).await;
        let remaining = stop_duration.saturating_sub(stall_start.elapsed());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(FLAP_PROBE_INTERVAL_MS))).await;
    }
    let resume_at = Instant::now();
    signal_pid(server_pid, "CONT")?;
    let deadline = Instant::now() + Duration::from_millis(FLAP_RECOVERY_TIMEOUT_MS);
    loop {
        attempts = attempts.saturating_add(1);
        let probe =
            tokio::time::timeout(Duration::from_millis(500), echo_once(proxy, echo_target)).await;
        if let Ok(Ok(_)) = probe {
            return Ok((resume_at.elapsed().as_secs_f64() * 1000.0, attempts));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("flap recovery timed out").into());
        }
        tokio::time::sleep(Duration::from_millis(FLAP_PROBE_INTERVAL_MS)).await;
    }
}

struct LeakProbe {
    client_pid: u32,
    socks_addr: SocketAddr,
    server_addr: SocketAddr,
}

impl LeakProbe {
    fn sample(&self) -> Option<u64> {
        count_leaks(self.client_pid, self.socks_addr, self.server_addr).ok()
    }
}

fn socket_inodes(pid: u32) -> io::Result<BTreeSet<u64>> {
    let mut inodes = BTreeSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let Some(text) = target.to_str() else {
            continue;
        };
        let Some(inner) = text
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
        else {
            continue;
        };
        if let Ok(inode) = inner.parse::<u64>() {
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

#[derive(Clone, Copy)]
struct ProcSocket {
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    is_udp: bool,
}

fn parse_proc_addr(token: &str) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = match addr_hex.len() {
        8 => {
            let word = u32::from_str_radix(addr_hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(word.to_le_bytes()))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for (index, chunk) in addr_hex.as_bytes().chunks(8).enumerate() {
                let chunk = std::str::from_utf8(chunk).ok()?;
                let word = u32::from_str_radix(chunk, 16).ok()?;
                bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip, port))
}

fn read_proc_sockets(
    pid: u32,
    file: &str,
    is_udp: bool,
    inodes: &BTreeSet<u64>,
) -> io::Result<Vec<ProcSocket>> {
    let contents = match read_bounded(&format!("/proc/{pid}/net/{file}"), MAX_PROC_READ_BYTES) {
        Ok(contents) => contents,
        Err(_) => read_bounded(&format!("/proc/net/{file}"), MAX_PROC_READ_BYTES)?,
    };
    let mut sockets = Vec::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_addr(fields[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_proc_addr(fields[2]) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        sockets.push(ProcSocket {
            local: SocketAddr::new(local_ip, local_port),
            remote: SocketAddr::new(remote_ip, remote_port),
            state,
            is_udp,
        });
    }
    Ok(sockets)
}

fn count_leaks(
    client_pid: u32,
    socks_addr: SocketAddr,
    server_addr: SocketAddr,
) -> io::Result<u64> {
    let inodes = socket_inodes(client_pid)?;
    if inodes.is_empty() {
        return Ok(0);
    }
    let mut sockets = Vec::new();
    for (file, is_udp) in [
        ("tcp", false),
        ("tcp6", false),
        ("udp", true),
        ("udp6", true),
    ] {
        sockets.extend(read_proc_sockets(client_pid, file, is_udp, &inodes)?);
    }
    let mut leaks = 0u64;
    for socket in sockets {
        if socket.is_udp {
            if socket.remote.port() == 0 || socket.remote == server_addr {
                continue;
            }
            if socket.local.ip().is_loopback() && socket.remote.ip().is_loopback() {
                continue;
            }
            leaks = leaks.saturating_add(1);
            continue;
        }
        if socket.state == 0x0a {
            continue;
        }
        if socket.local.port() == socks_addr.port() && socket.local.ip().is_loopback() {
            continue;
        }
        if socket.remote == server_addr
            || socket.remote.port() == 0
            || socket.remote.ip().is_unspecified()
        {
            continue;
        }
        leaks = leaks.saturating_add(1);
    }
    Ok(leaks)
}

#[derive(Default, Clone, Copy, Debug)]
struct SustainedMetrics {
    drift_pct: f64,
    rss_start_mib: f64,
    rss_mid_mib: f64,
    rss_end_mib: f64,
    throughput_first_mibs: f64,
    throughput_second_mibs: f64,
    total_bytes: u64,
    errors: u64,
}

async fn measure_sustained(
    proxy: SocketAddr,
    server_pid: u32,
    client_pid: u32,
    secs: u64,
    prewarm: bool,
) -> Result<SustainedMetrics> {
    let udp_target = spawn_udp_echo().await?;
    let udp_port = udp_target.addr.port();
    let echo_target = spawn_tcp_echo().await?;
    let echo_addr = echo_target.addr;
    let duration = Duration::from_secs(secs.max(1));
    let start = Instant::now();
    let deadline = start + duration;
    let half = duration / 2;
    let rss_start_mib = summed_rss_mib(server_pid, client_pid);
    let first_half_bytes = Arc::new(AtomicU64::new(0));
    let second_half_bytes = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let mut workers = JoinSet::new();

    for _ in 0..2 {
        let first_half_bytes = Arc::clone(&first_half_bytes);
        let second_half_bytes = Arc::clone(&second_half_bytes);
        let errors = Arc::clone(&errors);
        workers.spawn(async move {
            while Instant::now() < deadline {
                let Ok(mut target) = spawn_tcp_sender(SUSTAIN_CHUNK_BYTES, 1, prewarm).await else {
                    errors.fetch_add(1, Ordering::Relaxed);
                    break;
                };
                if prewarm && warm_heavy_download(proxy, &mut target).await.is_err() {
                    errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    download_flow(proxy, target.addr, SUSTAIN_CHUNK_BYTES),
                )
                .await
                {
                    Ok(Ok(())) => {
                        let bytes = SUSTAIN_CHUNK_BYTES as u64;
                        if start.elapsed() <= half {
                            first_half_bytes.fetch_add(bytes, Ordering::Relaxed);
                        } else {
                            second_half_bytes.fetch_add(bytes, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }
    {
        let first_half_bytes = Arc::clone(&first_half_bytes);
        let second_half_bytes = Arc::clone(&second_half_bytes);
        let errors = Arc::clone(&errors);
        workers.spawn(async move {
            while Instant::now() < deadline {
                let Ok(mut target) = spawn_tcp_sink(SUSTAIN_CHUNK_BYTES, 1, prewarm).await else {
                    errors.fetch_add(1, Ordering::Relaxed);
                    break;
                };
                if prewarm && warm_heavy_upload(proxy, &mut target).await.is_err() {
                    errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    upload_flow(proxy, target.addr, SUSTAIN_CHUNK_BYTES),
                )
                .await
                {
                    Ok(Ok(())) => {
                        let bytes = SUSTAIN_CHUNK_BYTES as u64;
                        if start.elapsed() <= half {
                            first_half_bytes.fetch_add(bytes, Ordering::Relaxed);
                        } else {
                            second_half_bytes.fetch_add(bytes, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }
    {
        let errors = Arc::clone(&errors);
        workers.spawn(async move {
            let association =
                match tokio::time::timeout(Duration::from_secs(5), socks5_udp_associate(proxy))
                    .await
                {
                    Ok(Ok(association)) => association,
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
            let socket = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await {
                Ok(socket) => socket,
                Err(_) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            let mut id: u16 = 1;
            while Instant::now() < deadline {
                let payload = format!("s-{id:04}");
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    udp_request_matching(
                        &socket,
                        association.relay,
                        udp_port,
                        payload.as_bytes(),
                        Duration::from_secs(1),
                    ),
                )
                .await;
                match result {
                    Ok(Ok(())) => {}
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                id = id.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            drop(association.control);
        });
    }
    {
        let errors = Arc::clone(&errors);
        workers.spawn(async move {
            let mut connection: Option<TcpStream> = None;
            while Instant::now() < deadline {
                if connection.is_none() {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        socks5_connect(proxy, echo_addr),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => connection = Some(stream),
                        _ => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    }
                }
                let Some(stream) = connection.as_mut() else {
                    continue;
                };
                match tokio::time::timeout(Duration::from_secs(1), ping_stream(stream)).await {
                    Ok(Ok(())) => {}
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                        connection = None;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }

    tokio::time::sleep(half).await;
    let rss_mid_mib = summed_rss_mib(server_pid, client_pid);
    tokio::time::sleep(duration.saturating_sub(half)).await;
    let rss_end_mib = summed_rss_mib(server_pid, client_pid);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while workers.join_next().await.is_some() {}
    })
    .await;
    workers.abort_all();
    while workers.join_next().await.is_some() {}

    let first_bytes = first_half_bytes.load(Ordering::Relaxed);
    let second_bytes = second_half_bytes.load(Ordering::Relaxed);
    let total_bytes = first_bytes.saturating_add(second_bytes);
    let first_secs = half.as_secs_f64().max(0.001);
    let second_secs = duration.saturating_sub(half).as_secs_f64().max(0.001);
    let first_mibs = (first_bytes as f64 / MIB) / first_secs;
    let second_mibs = (second_bytes as f64 / MIB) / second_secs;
    let drift_pct = if first_mibs > 0.0 {
        (second_mibs - first_mibs) / first_mibs * 100.0
    } else {
        0.0
    };
    Ok(SustainedMetrics {
        drift_pct,
        rss_start_mib,
        rss_mid_mib,
        rss_end_mib,
        throughput_first_mibs: first_mibs,
        throughput_second_mibs: second_mibs,
        total_bytes,
        errors: errors.load(Ordering::Relaxed),
    })
}

// ---------------------------------------------------------------------------
// Driver configuration and process orchestration
// ---------------------------------------------------------------------------

struct BenchContext {
    dir: TempDir,
    beam_bin: PathBuf,
    sing_box_bin: PathBuf,
    cert_der_path: PathBuf,
    key_der_path: PathBuf,
    cert_pem_path: PathBuf,
    key_pem_path: PathBuf,
    v2_pin_b64: String,
    v2_key_b64: String,
    v1_privkey_b64: String,
    v1_pubkey_hex: String,
    v1_user_id_hex: String,
    ticks_per_sec: f64,
}

fn v1_server_toml(listen_port: u16, private_key_b64: &str) -> String {
    format!(
        "[server]\n\
         listen = \"127.0.0.1:{listen_port}\"\n\
         allow_private_egress = true\n\
         \n\
         [user]\n\
         id = \"{V1_UUID}\"\n\
         flow = \"xtls-rprx-vision\"\n\
         \n\
         [reality]\n\
         private_key = \"{private_key_b64}\"\n\
         short_ids = [\"{V1_SHORT_ID}\"]\n\
         server_names = [\"{SNI}\"]\n\
         dest = \"{SNI}:443\"\n\
         \n\
         [log]\n\
         level = \"error\"\n\
         \n\
         [limits]\n\
         max_connections = 1024\n\
         max_udp_destinations = 2048\n\
         handshake_timeout_ms = 60000\n\
         idle_timeout_ms = 1800000\n"
    )
}

fn v2_server_toml(listen_port: u16, cert_path: &Path, key_path: &Path, key_b64: &str) -> String {
    format!(
        "[log]\n\
         level = \"error\"\n\
         \n\
         [limits]\n\
         max_connections = 1024\n\
         max_udp_destinations = 2048\n\
         handshake_timeout_ms = 60000\n\
         idle_timeout_ms = 1800000\n\
         \n\
         [v2]\n\
         listen = \"127.0.0.1:{listen_port}\"\n\
         sni = \"{SNI}\"\n\
         allow_private_egress = true\n\
         cert_path = \"{}\"\n\
         key_path = \"{}\"\n\
         \n\
         [[v2.users]]\n\
         name = \"bench\"\n\
         key = \"{key_b64}\"\n",
        cert_path.display(),
        key_path.display()
    )
}

fn singbox_server_json(listen_port: u16, cert_path: &Path, key_path: &Path) -> String {
    format!(
        "{{\n\
         \"log\": {{\"level\": \"error\", \"timestamp\": false}},\n\
         \"inbounds\": [{{\n\
           \"type\": \"vless\", \"tag\": \"vless-in\",\n\
           \"listen\": \"127.0.0.1\", \"listen_port\": {listen_port},\n\
           \"users\": [{{\"name\": \"bench\", \"uuid\": \"{V1_UUID}\", \"flow\": \"xtls-rprx-vision\"}}],\n\
           \"tls\": {{\"enabled\": true, \"server_name\": \"{SNI}\",\n\
             \"min_version\": \"1.3\", \"max_version\": \"1.3\",\n\
             \"certificate_path\": \"{}\", \"key_path\": \"{}\",\n\
             \"kernel_tx\": false, \"kernel_rx\": false}}\n\
         }}],\n\
         \"outbounds\": [{{\"type\": \"direct\", \"tag\": \"direct\"}}],\n\
         \"route\": {{\"final\": \"direct\"}}\n\
         }}\n",
        cert_path.display(),
        key_path.display()
    )
}

fn singbox_client_json(socks_port: u16, server_port: u16, cert_path: &Path) -> String {
    format!(
        "{{\n\
         \"log\": {{\"level\": \"error\", \"timestamp\": false}},\n\
         \"inbounds\": [{{\"type\": \"socks\", \"tag\": \"socks-in\",\n\
           \"listen\": \"127.0.0.1\", \"listen_port\": {socks_port}}}],\n\
         \"outbounds\": [{{\n\
           \"type\": \"vless\", \"tag\": \"vless-out\",\n\
           \"server\": \"127.0.0.1\", \"server_port\": {server_port},\n\
           \"uuid\": \"{V1_UUID}\", \"flow\": \"xtls-rprx-vision\",\n\
           \"tls\": {{\"enabled\": true, \"server_name\": \"{SNI}\",\n\
             \"min_version\": \"1.3\", \"max_version\": \"1.3\",\n\
             \"certificate_path\": \"{}\",\n\
             \"kernel_tx\": false, \"kernel_rx\": false}}\n\
         }}],\n\
         \"route\": {{\"final\": \"vless-out\"}}\n\
         }}\n",
        cert_path.display()
    )
}

fn proxy_config_text(ctx: &BenchContext, mode: &str, listen_port: u16, server_port: u16) -> String {
    format!(
        "mode={mode}\n\
         listen=127.0.0.1:{listen_port}\n\
         server=127.0.0.1:{server_port}\n\
         sni={SNI}\n\
         v1_pubkey_hex={}\n\
         v1_short_id={V1_SHORT_ID}\n\
         v1_user_id_hex={}\n\
         v2_key_b64={}\n\
         v2_pin_b64={}\n",
        ctx.v1_pubkey_hex, ctx.v1_user_id_hex, ctx.v2_key_b64, ctx.v2_pin_b64
    )
}

async fn run_arm(arm: Arm, round: usize, ctx: &BenchContext, args: &Args) -> Result<RunMetrics> {
    let server_port = free_port()?;
    let socks_port = free_port()?;
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, server_port));
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let tag = format!("{}-r{round}", arm.name());
    let server_log = ctx.dir.path().join(format!("{tag}-server.log"));
    let client_log = ctx.dir.path().join(format!("{tag}-client.log"));

    let mut server_child = match arm {
        Arm::V1 => {
            let cfg_path = ctx.dir.path().join(format!("{tag}-server.toml"));
            write_private(&cfg_path, v1_server_toml(server_port, &ctx.v1_privkey_b64))?;
            let mut command = Command::new(&ctx.beam_bin);
            command.arg("-c").arg(&cfg_path);
            ManagedChild::spawn(command, &format!("{tag}-server"), &server_log)?
        }
        Arm::V2Mux | Arm::V2Auto | Arm::V2Direct => {
            let cfg_path = ctx.dir.path().join(format!("{tag}-server.toml"));
            write_private(
                &cfg_path,
                v2_server_toml(
                    server_port,
                    &ctx.cert_der_path,
                    &ctx.key_der_path,
                    &ctx.v2_key_b64,
                ),
            )?;
            let mut command = Command::new(&ctx.beam_bin);
            command.arg("-c").arg(&cfg_path);
            ManagedChild::spawn(command, &format!("{tag}-server"), &server_log)?
        }
        Arm::SingBox => {
            let cfg_path = ctx.dir.path().join(format!("{tag}-server.json"));
            write_private(
                &cfg_path,
                singbox_server_json(server_port, &ctx.cert_pem_path, &ctx.key_pem_path),
            )?;
            let mut command = Command::new(&ctx.sing_box_bin);
            command.arg("run").arg("-c").arg(&cfg_path);
            ManagedChild::spawn(command, &format!("{tag}-server"), &server_log)?
        }
    };

    let mut client_child = match arm {
        Arm::V1 | Arm::V2Mux | Arm::V2Auto | Arm::V2Direct => {
            let mode = match arm {
                Arm::V1 => "v1",
                Arm::V2Mux => "v2mux",
                Arm::V2Auto => "v2auto",
                Arm::V2Direct => "v2direct",
                Arm::SingBox => unreachable!(),
            };
            let cfg_path = ctx.dir.path().join(format!("{tag}-client.txt"));
            write_private(
                &cfg_path,
                proxy_config_text(ctx, mode, socks_port, server_port),
            )?;
            let exe = std::env::current_exe()?;
            let mut command = Command::new(exe);
            command.arg("--proxy-config").arg(&cfg_path);
            ManagedChild::spawn(command, &format!("{tag}-client"), &client_log)?
        }
        Arm::SingBox => {
            let cfg_path = ctx.dir.path().join(format!("{tag}-client.json"));
            write_private(
                &cfg_path,
                singbox_client_json(socks_port, server_port, &ctx.cert_pem_path),
            )?;
            let mut command = Command::new(&ctx.sing_box_bin);
            command.arg("run").arg("-c").arg(&cfg_path);
            ManagedChild::spawn(command, &format!("{tag}-client"), &client_log)?
        }
    };

    wait_port(server_addr, &mut server_child, Duration::from_secs(10)).await?;
    wait_port(socks_addr, &mut client_child, Duration::from_secs(10)).await?;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let tls_before = read_tls_stat();
    let cpu_start = read_cpu_ticks(server_child.pid)
        .unwrap_or(0)
        .saturating_add(read_cpu_ticks(client_child.pid).unwrap_or(0));

    let loaded_bytes = if args.quick {
        LOADED_DL_BYTES / 4
    } else {
        LOADED_DL_BYTES
    };
    let simul_bytes = if args.quick {
        SIMUL_BYTES / 4
    } else {
        SIMUL_BYTES
    };

    let leak_probe = Arc::new(LeakProbe {
        client_pid: client_child.pid,
        socks_addr,
        server_addr,
    });
    let stop_leaks = Arc::new(AtomicBool::new(false));
    let leak_sampler = tokio::spawn({
        let probe = Arc::clone(&leak_probe);
        let stop = Arc::clone(&stop_leaks);
        async move {
            let mut max_seen: Option<u64> = None;
            let mut scan_failed = false;
            loop {
                match probe.sample() {
                    Some(count) => {
                        max_seen = Some(max_seen.map_or(count, |current| current.max(count)));
                    }
                    None => scan_failed = true,
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if scan_failed { None } else { max_seen }
        }
    });

    let prewarm = arm == Arm::V2Auto;
    let mut metrics = RunMetrics::default();
    let mut flow_errors = 0u64;
    let mut sustained = SustainedMetrics::default();
    let mut throughput_mib = 0.0f64;

    if args.eager {
        let result = measure_sustained(
            socks_addr,
            server_child.pid,
            client_child.pid,
            args.sustained_secs,
            prewarm,
        )
        .await?;
        flow_errors = flow_errors.saturating_add(result.errors);
        throughput_mib += result.total_bytes as f64 / MIB;
        sustained = result;
    } else {
        // 1. Handshake + target-open + echo round trip.
        let echo_target = spawn_tcp_echo().await?;
        let (hs_p50_ms, hs_p95_ms) = measure_handshake(socks_addr, echo_target.addr).await?;
        drop(echo_target);
        metrics.hs_p50_ms = hs_p50_ms;
        metrics.hs_p95_ms = hs_p95_ms;

        // 2. TCP downloads.
        metrics.dl32_mibs = measure_download(socks_addr, 1, DL32_BYTES, prewarm).await?;
        metrics.dl128_mibs = measure_download(socks_addr, 1, DL128_BYTES, prewarm).await?;
        metrics.dl4_mibs = measure_download(socks_addr, DL4_FLOWS, DL4_FLOW_BYTES, prewarm).await?;
        metrics.dl16_mibs =
            measure_download(socks_addr, DL16_FLOWS, DL16_FLOW_BYTES, prewarm).await?;

        // 3. TCP uploads.
        metrics.ul1_mibs = measure_upload(socks_addr, 1, UL1_BYTES, prewarm).await?;
        metrics.ul4_mibs = measure_upload(socks_addr, UL4_FLOWS, UL4_FLOW_BYTES, prewarm).await?;

        // 4. UDP echo latency.
        let (udp_p50_ms, udp_p95_ms, udp_p99_ms) = measure_udp(socks_addr).await?;
        metrics.udp_p50_ms = udp_p50_ms;
        metrics.udp_p95_ms = udp_p95_ms;
        metrics.udp_p99_ms = udp_p99_ms;

        // 5. Real-world additions.
        let (loaded_p50_ms, loaded_p95_ms, loaded_errors) =
            measure_loaded_ping(socks_addr, loaded_bytes, prewarm).await?;
        metrics.loaded_ping_p50_ms = loaded_p50_ms;
        metrics.loaded_ping_p95_ms = loaded_p95_ms;
        flow_errors = flow_errors.saturating_add(loaded_errors);

        let (simul_mibs, simul_errors) = measure_simul(socks_addr, simul_bytes, prewarm).await?;
        metrics.simul_ul_dl_mibs = simul_mibs;
        flow_errors = flow_errors.saturating_add(simul_errors);

        let (ttfb_ms, ttfb_errors) = measure_ttfb(socks_addr, args.quick).await?;
        metrics.ttfb_ms = ttfb_ms;
        flow_errors = flow_errors.saturating_add(ttfb_errors);

        let (dns_cold_ms, dns_warm_ms, dns_errors) = measure_dns(socks_addr, args.quick).await?;
        metrics.dns_cold_ms = dns_cold_ms;
        metrics.dns_warm_ms = dns_warm_ms;
        flow_errors = flow_errors.saturating_add(dns_errors);

        let flap_echo = spawn_tcp_echo().await?;
        let (flap_ms, flap_attempts) =
            measure_flap_recovery(socks_addr, flap_echo.addr, server_child.pid, args.quick).await?;
        drop(flap_echo);
        metrics.flap_recovery_ms = flap_ms;
        metrics.flap_recovery_attempts = flap_attempts as f64;

        let existing_mib = (DL32_BYTES
            + DL128_BYTES
            + DL4_FLOWS * DL4_FLOW_BYTES
            + DL16_FLOWS * DL16_FLOW_BYTES
            + UL1_BYTES
            + UL4_FLOWS * UL4_FLOW_BYTES) as f64
            / MIB;
        throughput_mib += existing_mib + (loaded_bytes + 2 * simul_bytes) as f64 / MIB;

        if args.sustained_secs > 0 {
            let result = measure_sustained(
                socks_addr,
                server_child.pid,
                client_child.pid,
                args.sustained_secs,
                prewarm,
            )
            .await?;
            flow_errors = flow_errors.saturating_add(result.errors);
            throughput_mib += result.total_bytes as f64 / MIB;
            sustained = result;
        }
    }

    let cpu_end = read_cpu_ticks(server_child.pid)
        .unwrap_or(0)
        .saturating_add(read_cpu_ticks(client_child.pid).unwrap_or(0));
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop_leaks.store(true, Ordering::Release);
    let sampled_leak_max = leak_sampler.await.ok().flatten();
    let leak_count = match sampled_leak_max {
        Some(count) => count as f64,
        None => -1.0,
    };
    let tls_after = read_tls_stat();
    let server_hwm = read_hwm_kib(server_child.pid).unwrap_or(0);
    let client_hwm = read_hwm_kib(client_child.pid).unwrap_or(0);

    let server_rss_mib = server_hwm as f64 / 1024.0;
    let client_rss_mib = client_hwm as f64 / 1024.0;
    let rss_mib = server_rss_mib + client_rss_mib;
    let cpu_ms = (cpu_end.saturating_sub(cpu_start)) as f64 * 1000.0 / ctx.ticks_per_sec;

    let (ktls_tx_sw_delta, ktls_rx_sw_delta, ktls_decrypt_error_delta) =
        match (tls_before, tls_after) {
            (
                Some((before_tx, before_rx, before_decrypt)),
                Some((after_tx, after_rx, after_decrypt)),
            ) => (
                after_tx.saturating_sub(before_tx) as f64,
                after_rx.saturating_sub(before_rx) as f64,
                after_decrypt.saturating_sub(before_decrypt) as f64,
            ),
            _ => (-1.0, -1.0, -1.0),
        };
    let ktls_available =
        ktls_tx_sw_delta >= 0.0 && ktls_rx_sw_delta >= 0.0 && ktls_decrypt_error_delta >= 0.0;
    let direct_usage_nonzero = arm.uses_direct() && throughput_mib > 0.0;
    let direct_ktls_success_rate_pct = direct_ktls_success_rate_pct(
        arm,
        ktls_available,
        ktls_tx_sw_delta,
        ktls_rx_sw_delta,
        ktls_decrypt_error_delta,
        flow_errors,
        direct_usage_nonzero,
    );
    let cpu_efficiency_mib_per_cpu_s = if cpu_ms > 0.0 {
        throughput_mib / (cpu_ms / 1000.0)
    } else {
        0.0
    };

    metrics.rss_mib = rss_mib;
    metrics.server_rss_mib = server_rss_mib;
    metrics.client_rss_mib = client_rss_mib;
    metrics.cpu_ms = cpu_ms;
    metrics.sustained_drift_pct = sustained.drift_pct;
    metrics.sustained_rss_start_mib = sustained.rss_start_mib;
    metrics.sustained_rss_mid_mib = sustained.rss_mid_mib;
    metrics.sustained_rss_end_mib = sustained.rss_end_mib;
    metrics.sustained_throughput_first_mibs = sustained.throughput_first_mibs;
    metrics.sustained_throughput_second_mibs = sustained.throughput_second_mibs;
    metrics.leak_count = leak_count;
    metrics.cpu_efficiency_mib_per_cpu_s = cpu_efficiency_mib_per_cpu_s;
    metrics.ktls_tx_sw_delta = ktls_tx_sw_delta;
    metrics.ktls_rx_sw_delta = ktls_rx_sw_delta;
    metrics.ktls_decrypt_error_delta = ktls_decrypt_error_delta;
    metrics.direct_ktls_success_rate_pct = direct_ktls_success_rate_pct;
    metrics.flow_error_count = flow_errors as f64;
    metrics.ktls_stat_available = ktls_available;
    Ok(metrics)
}

fn metric_values(run: &RunMetrics) -> [(&'static str, f64); 36] {
    [
        ("hs_p50_ms", run.hs_p50_ms),
        ("hs_p95_ms", run.hs_p95_ms),
        ("dl32_mibs", run.dl32_mibs),
        ("dl128_mibs", run.dl128_mibs),
        ("dl4_mibs", run.dl4_mibs),
        ("dl16_mibs", run.dl16_mibs),
        ("ul1_mibs", run.ul1_mibs),
        ("ul4_mibs", run.ul4_mibs),
        ("udp_p50_ms", run.udp_p50_ms),
        ("udp_p95_ms", run.udp_p95_ms),
        ("udp_p99_ms", run.udp_p99_ms),
        ("rss_mib", run.rss_mib),
        ("server_rss_mib", run.server_rss_mib),
        ("client_rss_mib", run.client_rss_mib),
        ("cpu_ms", run.cpu_ms),
        ("loaded_ping_p50_ms", run.loaded_ping_p50_ms),
        ("loaded_ping_p95_ms", run.loaded_ping_p95_ms),
        ("simul_ul_dl_mibs", run.simul_ul_dl_mibs),
        ("ttfb_ms", run.ttfb_ms),
        ("dns_cold_ms", run.dns_cold_ms),
        ("dns_warm_ms", run.dns_warm_ms),
        ("flap_recovery_ms", run.flap_recovery_ms),
        ("flap_recovery_attempts", run.flap_recovery_attempts),
        ("sustained_drift_pct", run.sustained_drift_pct),
        ("sustained_rss_start_mib", run.sustained_rss_start_mib),
        ("sustained_rss_mid_mib", run.sustained_rss_mid_mib),
        ("sustained_rss_end_mib", run.sustained_rss_end_mib),
        (
            "sustained_throughput_first_mibs",
            run.sustained_throughput_first_mibs,
        ),
        (
            "sustained_throughput_second_mibs",
            run.sustained_throughput_second_mibs,
        ),
        ("leak_count", run.leak_count),
        (
            "cpu_efficiency_mib_per_cpu_s",
            run.cpu_efficiency_mib_per_cpu_s,
        ),
        ("ktls_tx_sw_delta", run.ktls_tx_sw_delta),
        ("ktls_rx_sw_delta", run.ktls_rx_sw_delta),
        ("ktls_decrypt_error_delta", run.ktls_decrypt_error_delta),
        (
            "direct_ktls_success_rate_pct",
            run.direct_ktls_success_rate_pct,
        ),
        ("flow_error_count", run.flow_error_count),
    ]
}

struct Args {
    rounds: usize,
    out: Option<PathBuf>,
    beam_bin: PathBuf,
    sing_box_bin: PathBuf,
    arms: Vec<Arm>,
    keep_tmp: bool,
    sustained_secs: u64,
    quick: bool,
    eager: bool,
}

fn parse_args() -> Result<Option<Result<Args>>> {
    let mut args = std::env::args().skip(1);
    let mut parsed = Args {
        rounds: 5,
        out: None,
        beam_bin: PathBuf::from("target/release/beam"),
        sing_box_bin: std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".local/bin/sing-box"))
            .unwrap_or_else(|| PathBuf::from("sing-box")),
        arms: Arm::ALL.to_vec(),
        keep_tmp: false,
        sustained_secs: 0,
        quick: false,
        eager: false,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--proxy-config" => return Ok(None),
            "--rounds" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--rounds requires a value"))?;
                parsed.rounds = value
                    .parse::<usize>()
                    .map_err(|_| io::Error::other("invalid --rounds"))?;
                if !(1..=20).contains(&parsed.rounds) {
                    return Err(io::Error::other("--rounds must be 1..=20").into());
                }
            }
            "--out" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--out requires a value"))?;
                parsed.out = Some(PathBuf::from(value));
            }
            "--beam-bin" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--beam-bin requires a value"))?;
                parsed.beam_bin = PathBuf::from(value);
            }
            "--sing-box-bin" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--sing-box-bin requires a value"))?;
                parsed.sing_box_bin = PathBuf::from(value);
            }
            "--arms" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--arms requires a value"))?;
                parsed.arms = value
                    .split(',')
                    .map(Arm::parse)
                    .collect::<Result<Vec<_>>>()?;
                if parsed.arms.is_empty() {
                    return Err(io::Error::other("--arms must not be empty").into());
                }
            }
            "--keep-tmp" => parsed.keep_tmp = true,
            "--sustained-secs" => {
                let value = args
                    .next()
                    .ok_or_else(|| io::Error::other("--sustained-secs requires a value"))?;
                parsed.sustained_secs = value
                    .parse::<u64>()
                    .map_err(|_| io::Error::other("invalid --sustained-secs"))?;
                if parsed.sustained_secs > 86_400 {
                    return Err(io::Error::other("--sustained-secs must be <= 86400").into());
                }
            }
            "--quick" => parsed.quick = true,
            "--eager" => parsed.eager = true,
            "-h" | "--help" => {
                println!(
                    "usage: bench_v2_4arm [--rounds N] [--out PATH] [--beam-bin PATH] \
                     [--sing-box-bin PATH] [--arms v1,v2mux,v2auto,v2direct,singbox] \
                     [--sustained-secs N] [--eager] [--quick] [--keep-tmp]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(io::Error::other(format!("unknown argument {other}")).into());
            }
        }
    }
    if parsed.eager && parsed.sustained_secs == 0 {
        return Err(io::Error::other("--eager requires --sustained-secs N").into());
    }
    Ok(Some(Ok(parsed)))
}

fn build_context(args: &Args) -> Result<BenchContext> {
    if !args.beam_bin.is_file() {
        return Err(io::Error::other(format!(
            "beam binary not found: {}",
            args.beam_bin.display()
        ))
        .into());
    }
    if args.arms.contains(&Arm::SingBox) && !args.sing_box_bin.is_file() {
        return Err(io::Error::other(format!(
            "sing-box binary not found: {}",
            args.sing_box_bin.display()
        ))
        .into());
    }
    let dir = TempDir::new(args.keep_tmp)?;
    if args.keep_tmp {
        eprintln!(
            "keeping private benchmark directory: {}",
            dir.path().display()
        );
    }

    let (cert, key) = generate_self_signed(SNI)?;
    let cert_der_path = dir.path().join("cert.der");
    let key_der_path = dir.path().join("key.der");
    let cert_pem_path = dir.path().join("cert.pem");
    let key_pem_path = dir.path().join("key.pem");
    let cert_der = cert.as_ref().to_vec();
    let key_der = key.secret_der().to_vec();
    write_private(&cert_der_path, &cert_der)?;
    write_private(&key_der_path, &key_der)?;
    write_private(&cert_pem_path, pem_encode("CERTIFICATE", &cert_der))?;
    write_private(&key_pem_path, pem_encode("PRIVATE KEY", &key_der))?;

    let pin = cert_fingerprint_sha256(&cert);
    let v2_pin_b64 = encode_cert_pin(&cert);
    if decode_cert_pin(&v2_pin_b64)? != pin {
        return Err(io::Error::other("certificate pin round trip failed").into());
    }
    let v2_key = v2_test_key();
    let v2_key_b64 = URL_SAFE_NO_PAD.encode(v2_key);

    let v1_privkey_b64 = URL_SAFE_NO_PAD.encode(V1_PRIVATE_KEY);
    let v1_pubkey = v1_public_key()?;
    let v1_pubkey_hex = hex::encode(v1_pubkey);
    let v1_user_uuid = uuid::Uuid::parse_str(V1_UUID)?;
    let v1_user_id_hex = hex::encode(v1_user_uuid.into_bytes());

    Ok(BenchContext {
        dir,
        beam_bin: args.beam_bin.clone(),
        sing_box_bin: args.sing_box_bin.clone(),
        cert_der_path,
        key_der_path,
        cert_pem_path,
        key_pem_path,
        v2_pin_b64,
        v2_key_b64,
        v1_privkey_b64,
        v1_pubkey_hex,
        v1_user_id_hex,
        ticks_per_sec: clock_ticks_per_sec(),
    })
}

fn json_number(value: f64) -> String {
    format!("{value:.4}")
}

fn json_metric_number(name: &str, value: f64) -> String {
    if matches!(
        name,
        "leak_count" | "flow_error_count" | "flap_recovery_attempts"
    ) {
        format!("{}", value.round() as i64)
    } else {
        json_number(value)
    }
}

const METRIC_NAMES: [&str; 36] = [
    "hs_p50_ms",
    "hs_p95_ms",
    "dl32_mibs",
    "dl128_mibs",
    "dl4_mibs",
    "dl16_mibs",
    "ul1_mibs",
    "ul4_mibs",
    "udp_p50_ms",
    "udp_p95_ms",
    "udp_p99_ms",
    "rss_mib",
    "server_rss_mib",
    "client_rss_mib",
    "cpu_ms",
    "loaded_ping_p50_ms",
    "loaded_ping_p95_ms",
    "simul_ul_dl_mibs",
    "ttfb_ms",
    "dns_cold_ms",
    "dns_warm_ms",
    "flap_recovery_ms",
    "flap_recovery_attempts",
    "sustained_drift_pct",
    "sustained_rss_start_mib",
    "sustained_rss_mid_mib",
    "sustained_rss_end_mib",
    "sustained_throughput_first_mibs",
    "sustained_throughput_second_mibs",
    "leak_count",
    "cpu_efficiency_mib_per_cpu_s",
    "ktls_tx_sw_delta",
    "ktls_rx_sw_delta",
    "ktls_decrypt_error_delta",
    "direct_ktls_success_rate_pct",
    "flow_error_count",
];

async fn run_driver(args: Args) -> Result<()> {
    let ctx = build_context(&args)?;
    let mut runs: BTreeMap<&'static str, Vec<RunMetrics>> = BTreeMap::new();
    for arm in &args.arms {
        runs.insert(arm.name(), Vec::with_capacity(args.rounds));
    }

    for round in 1..=args.rounds {
        for arm in &args.arms {
            let metrics = run_arm(*arm, round, &ctx, &args).await.map_err(|error| {
                io::Error::other(format!(
                    "arm {} round {round} failed: {error} (tmp kept={})",
                    arm.name(),
                    args.keep_tmp
                ))
            })?;
            eprintln!(
                "round {round}/{} arm {}: hs={:.3}ms dl128={:.1} MiB/s ul1={:.1} MiB/s udp={:.3}ms rss={:.2}MiB cpu={:.1}ms",
                args.rounds,
                arm.name(),
                metrics.hs_p50_ms,
                metrics.dl128_mibs,
                metrics.ul1_mibs,
                metrics.udp_p50_ms,
                metrics.rss_mib,
                metrics.cpu_ms
            );
            runs.get_mut(arm.name()).expect("arm row").push(metrics);
        }
    }

    let loaded_download_bytes = if args.quick {
        LOADED_DL_BYTES / 4
    } else {
        LOADED_DL_BYTES
    };
    let simul_bytes = if args.quick {
        SIMUL_BYTES / 4
    } else {
        SIMUL_BYTES
    };
    let ttfb_samples = if args.quick { 6 } else { TTFB_SAMPLES };
    let dns_cold_samples = if args.quick { 3 } else { DNS_COLD_SAMPLES };
    let dns_warm_samples = if args.quick { 6 } else { DNS_WARM_SAMPLES };
    let flap_stop_ms = if args.quick { 1000 } else { FLAP_STOP_MS };
    let sustained_run = args.sustained_secs > 0;
    let ktls_stat_available = runs.values().flatten().all(|run| run.ktls_stat_available);

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str(&format!("  \"rounds\": {},\n", args.rounds));
    json.push_str("  \"metadata\": {\n");
    json.push_str(&format!(
        "    \"harness_version\": {},\n",
        json_string("bench_v2_4arm-23metrics-v1")
    ));
    json.push_str(&format!(
        "    \"commit\": {},\n",
        json_string(&git_rev("HEAD"))
    ));
    json.push_str(&format!("    \"base_branch\": {},\n", json_string("main")));
    json.push_str(&format!(
        "    \"base_commit\": {},\n",
        json_string(&git_base_commit())
    ));
    json.push_str(&format!(
        "    \"sustained_secs\": {},\n",
        args.sustained_secs
    ));
    json.push_str(&format!(
        "    \"sustained_run\": {},\n",
        if sustained_run { "true" } else { "false" }
    ));
    json.push_str(&format!(
        "    \"eager\": {},\n",
        if args.eager { "true" } else { "false" }
    ));
    json.push_str(&format!(
        "    \"quick\": {},\n",
        if args.quick { "true" } else { "false" }
    ));
    json.push_str(&format!(
        "    \"ktls_stat_available\": {},\n",
        if ktls_stat_available { "true" } else { "false" }
    ));
    json.push_str(&format!(
        "    \"ktls_stat_caveat\": {},\n",
        json_string(
            "/proc/net/tls_stat is host/netns-wide; official runs must execute in an isolated network namespace (unshare -Urn + ip link set lo up) so per-arm deltas are per-netns and attributable; in a host-wide noisy environment direct_ktls_success_rate_pct is an upper-bound heuristic"
        )
    ));
    json.push_str(&format!(
        "    \"loaded_download_bytes\": {},\n",
        loaded_download_bytes
    ));
    json.push_str(&format!("    \"simul_bytes_per_flow\": {},\n", simul_bytes));
    json.push_str(&format!("    \"ttfb_samples\": {},\n", ttfb_samples));
    json.push_str(&format!(
        "    \"dns_cold_samples\": {},\n",
        dns_cold_samples
    ));
    json.push_str(&format!(
        "    \"dns_warm_samples\": {},\n",
        dns_warm_samples
    ));
    json.push_str(&format!("    \"flap_stop_ms\": {},\n", flap_stop_ms));
    json.push_str(&format!(
        "    \"v2auto_prewarm_bytes\": {},\n",
        WARM_HEAVY_BYTES
    ));
    json.push_str("    \"metric_definitions\": {\n");
    let definitions = [
        (
            "v2auto_routing",
            "shared V2MuxClient per client process; small/interactive flows use the Control lane and destinations marked heavy by the mux tracker use Direct (kTLS); fresh benchmark targets receive a 320 KiB prewarm transfer to model production repeated-destination heavy detection",
        ),
        (
            "loaded_ping",
            "persistent TCP echo over a separate SOCKS5 connection during a 64 MiB download; probes every ~20 ms; 3 warmups excluded; p50/p95 over bounded samples",
        ),
        (
            "simul_ul_dl",
            "one 32 MiB download flow and one 32 MiB upload flow on separate SOCKS5 connections concurrently; aggregate payload MiB/s",
        ),
        (
            "ttfb",
            "ms from start of SOCKS5 CONNECT through sending HTTP/1.0 GET and receiving the first response byte; includes tunnel setup; warmups excluded; p50",
        ),
        (
            "dns",
            "local UDP DNS-format responder through SOCKS5 UDP ASSOCIATE; cold uses a fresh association per sample, warm reuses one association; measures tunnel UDP DNS path latency, NOT the TUN resolver cache",
        ),
        (
            "flap_recovery",
            "SIGSTOP tunnel server process ~3 s while probing new SOCKS echo connections every 100 ms, then SIGCONT; ms from resume to first successful echo; attempts counts stall and recovery probes",
        ),
        (
            "sustained",
            "continuous mixed 2 download + 1 upload + UDP + small TCP ping workers; RSS is server+client VmRSS; throughput halves use completed flow bytes; --sustained-secs 0 skips and reports 0 fields",
        ),
        (
            "leak_count",
            "Linux /proc/<client_pid>/fd socket inodes matched with /proc/<client_pid>/net/{tcp,tcp6,udp,udp6}; each proc file read is bounded to 4 MiB; counts client sockets not connected to the tunnel server, excluding local SOCKS listener/accepted sockets and loopback UDP relay; max over 100 ms samples during and after flows; -1 if /proc is missing, unreadable, or a scan fails or exceeds the bound",
        ),
        (
            "cpu_efficiency",
            "total throughput payload MiB (existing downloads/uploads + simultaneous + loaded download + sustained completed bytes) divided by total server+client CPU seconds (cpu_ms/1000)",
        ),
        (
            "ktls",
            "deltas of TlsTxSw, TlsRxSw, and TlsDecryptError from /proc/net/tls_stat before/after each arm run; -1 when unavailable; /proc/net/tls_stat is host/netns-wide, so official runs must execute in an isolated network namespace (unshare -Urn + ip link set lo up) so deltas are per-netns and attributable",
        ),
        (
            "direct_ktls_success_rate",
            "100 only on v2direct/v2auto when kTLS tx and rx deltas > 0, decrypt error delta == 0, flow_error_count == 0, and the arm completed Direct flows; 0 on those arms when kTLS is inactive or flows/errors fail; -1 for arms that never use kTLS (v1, v2mux, singbox) or when /proc/net/tls_stat is unavailable; in a host-wide noisy environment this is an upper-bound heuristic",
        ),
        (
            "flow_error_count",
            "failed probe or sustained flows in the new measurements; existing core throughput/handshake failures abort the arm run",
        ),
    ];
    for (index, (name, definition)) in definitions.iter().enumerate() {
        json.push_str(&format!(
            "      \"{name}\": {}{}\n",
            json_string(definition),
            if index + 1 == definitions.len() {
                ""
            } else {
                ","
            }
        ));
    }
    json.push_str("    }\n");
    json.push_str("  },\n");
    json.push_str("  \"arms\": {\n");
    for (arm_index, arm) in args.arms.iter().enumerate() {
        let rows = &runs[arm.name()];
        json.push_str(&format!("    \"{}\": {{\n", arm.name()));
        json.push_str("      \"aggregate\": {\n");
        for (index, metric) in METRIC_NAMES.iter().enumerate() {
            let values: Vec<f64> = rows
                .iter()
                .map(|run| {
                    let map: BTreeMap<&str, f64> = metric_values(run).into_iter().collect();
                    map[metric]
                })
                .collect();
            let (median, min, max) = median_min_max(&values);
            json.push_str(&format!(
                "        \"{metric}\": {{\"median\": {}, \"min\": {}, \"max\": {}}}{}\n",
                json_metric_number(metric, median),
                json_metric_number(metric, min),
                json_metric_number(metric, max),
                if index + 1 == METRIC_NAMES.len() {
                    ""
                } else {
                    ","
                }
            ));
        }
        json.push_str("      },\n");
        json.push_str("      \"runs\": [\n");
        for (row_index, run) in rows.iter().enumerate() {
            let map: BTreeMap<&str, f64> = metric_values(run).into_iter().collect();
            json.push_str("        {");
            for (index, metric) in METRIC_NAMES.iter().enumerate() {
                json.push_str(&format!(
                    "\"{metric}\": {}{}",
                    json_metric_number(metric, map[metric]),
                    if index + 1 == METRIC_NAMES.len() {
                        ""
                    } else {
                        ", "
                    }
                ));
            }
            json.push_str(&format!(
                "}}{}\n",
                if row_index + 1 == rows.len() { "" } else { "," }
            ));
        }
        json.push_str("      ]\n");
        json.push_str(&format!(
            "    }}{}\n",
            if arm_index + 1 == args.arms.len() {
                ""
            } else {
                ","
            }
        ));
    }
    json.push_str("  }\n}\n");

    if let Some(out) = &args.out {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out, &json)?;
        println!("wrote {}", out.display());
    } else {
        print!("{json}");
    }

    println!("\nMedians across {} interleaved rounds:", args.rounds);
    println!(
        "{:<10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "arm",
        "hs50ms",
        "hs95ms",
        "dl32MiB",
        "dl128MiB",
        "dl4MiB",
        "dl16MiB",
        "ul1MiB",
        "ul4MiB",
        "udp50ms"
    );
    for arm in &args.arms {
        let rows = &runs[arm.name()];
        let agg = |metric: &str| -> f64 {
            let values: Vec<f64> = rows
                .iter()
                .map(|run| {
                    let map: BTreeMap<&str, f64> = metric_values(run).into_iter().collect();
                    map[metric]
                })
                .collect();
            median_min_max(&values).0
        };
        println!(
            "{:<10} {:>10.3} {:>10.3} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.3}",
            arm.name(),
            agg("hs_p50_ms"),
            agg("hs_p95_ms"),
            agg("dl32_mibs"),
            agg("dl128_mibs"),
            agg("dl4_mibs"),
            agg("dl16_mibs"),
            agg("ul1_mibs"),
            agg("ul4_mibs"),
            agg("udp_p50_ms"),
        );
        println!(
            "{:<10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10.2}",
            "", "", "", "udp95", "udp99", "rssMiB", "srvRSS", "cliRSS", "cpuMs", ""
        );
        println!(
            "{:<10} {:>10} {:>10} {:>10.3} {:>10.3} {:>10.2} {:>10.2} {:>10.2} {:>10.1} {:>10}",
            "",
            "",
            "",
            agg("udp_p95_ms"),
            agg("udp_p99_ms"),
            agg("rss_mib"),
            agg("server_rss_mib"),
            agg("client_rss_mib"),
            agg("cpu_ms"),
            ""
        );
    }

    println!(
        "\n23-metric summary table (medians across {} interleaved rounds):",
        args.rounds
    );
    println!(
        "{:<10} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "arm",
        "hs50ms",
        "hs95ms",
        "dl32",
        "dl128",
        "dl4",
        "dl16",
        "ul1",
        "ul4",
        "udp50",
        "udp95",
        "udp99",
        "rssMiB",
        "cpuMs",
        "load50",
        "load95",
        "simul",
        "ttfb",
        "dnsCold",
        "dnsWarm",
        "flapMs",
        "leak",
        "cpuEff",
        "ktls%"
    );
    for arm in &args.arms {
        let rows = &runs[arm.name()];
        let agg = |metric: &str| -> f64 {
            let values: Vec<f64> = rows
                .iter()
                .map(|run| {
                    let map: BTreeMap<&str, f64> = metric_values(run).into_iter().collect();
                    map[metric]
                })
                .collect();
            median_min_max(&values).0
        };
        println!(
            "{:<10} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.0} {:>9.2} {:>9.1}",
            arm.name(),
            agg("hs_p50_ms"),
            agg("hs_p95_ms"),
            agg("dl32_mibs"),
            agg("dl128_mibs"),
            agg("dl4_mibs"),
            agg("dl16_mibs"),
            agg("ul1_mibs"),
            agg("ul4_mibs"),
            agg("udp_p50_ms"),
            agg("udp_p95_ms"),
            agg("udp_p99_ms"),
            agg("rss_mib"),
            agg("cpu_ms"),
            agg("loaded_ping_p50_ms"),
            agg("loaded_ping_p95_ms"),
            agg("simul_ul_dl_mibs"),
            agg("ttfb_ms"),
            agg("dns_cold_ms"),
            agg("dns_warm_ms"),
            agg("flap_recovery_ms"),
            agg("leak_count"),
            agg("cpu_efficiency_mib_per_cpu_s"),
            agg("direct_ktls_success_rate_pct")
        );
    }
    println!(
        "\nExtended metrics table (medians across {} rounds):",
        args.rounds
    );
    println!(
        "{:<10} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "arm",
        "flapAtt",
        "drift%",
        "rssStart",
        "rssMid",
        "rssEnd",
        "sus1MiB",
        "sus2MiB",
        "ktlsTx",
        "ktlsRx",
        "ktlsErr",
        "flowErr"
    );
    for arm in &args.arms {
        let rows = &runs[arm.name()];
        let agg = |metric: &str| -> f64 {
            let values: Vec<f64> = rows
                .iter()
                .map(|run| {
                    let map: BTreeMap<&str, f64> = metric_values(run).into_iter().collect();
                    map[metric]
                })
                .collect();
            median_min_max(&values).0
        };
        println!(
            "{:<10} {:>9.0} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.0} {:>9.0} {:>9.0} {:>9.0}",
            arm.name(),
            agg("flap_recovery_attempts"),
            agg("sustained_drift_pct"),
            agg("sustained_rss_start_mib"),
            agg("sustained_rss_mid_mib"),
            agg("sustained_rss_end_mib"),
            agg("sustained_throughput_first_mibs"),
            agg("sustained_throughput_second_mibs"),
            agg("ktls_tx_sw_delta"),
            agg("ktls_rx_sw_delta"),
            agg("ktls_decrypt_error_delta"),
            agg("flow_error_count")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Beam SOCKS5 client proxy role
// ---------------------------------------------------------------------------

enum AutoTcpStream {
    Mux(Box<MuxTcpStream>),
    Direct(Box<V2DirectTcpStream>),
}

impl AsyncRead for AutoTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AutoTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

struct AutoProxy {
    mux: tokio::sync::Mutex<Option<Arc<V2MuxClient>>>,
    direct_unsupported_until: Mutex<Option<Instant>>,
}

impl AutoProxy {
    fn new() -> Self {
        Self {
            mux: tokio::sync::Mutex::new(None),
            direct_unsupported_until: Mutex::new(None),
        }
    }

    fn direct_unsupported_active(&self) -> bool {
        let guard = self
            .direct_unsupported_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.is_some_and(|until| Instant::now() < until)
    }

    fn record_direct_unsupported(&self) {
        let mut guard = self
            .direct_unsupported_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Instant::now().checked_add(DIRECT_UNSUPPORTED_TTL);
    }

    async fn shared_mux(&self, state: &ProxyState) -> Result<Arc<V2MuxClient>> {
        let mut guard = self.mux.lock().await;
        if let Some(mux) = guard.as_ref() {
            if !mux.is_closed() {
                return Ok(Arc::clone(mux));
            }
            guard.take();
        }
        let config = state
            .v2
            .as_ref()
            .ok_or_else(|| io::Error::other("missing v2 config"))?;
        let mux = V2MuxClient::connect(state.server, Arc::clone(config))
            .await
            .map_err(io::Error::other)?;
        let mux = Arc::new(mux);
        *guard = Some(Arc::clone(&mux));
        Ok(mux)
    }

    async fn clear_if_same(&self, old: &Arc<V2MuxClient>) {
        let mut guard = self.mux.lock().await;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, old))
        {
            guard.take();
        }
    }
}

#[derive(Clone)]
struct ProxyState {
    mode: Arm,
    server: SocketAddr,
    v1: Option<Arc<BeamClientConfig>>,
    v2: Option<Arc<V2ClientConfig>>,
    auto: Option<Arc<AutoProxy>>,
}

fn parse_proxy_config(path: &Path) -> Result<ProxyState> {
    let text = fs::read_to_string(path)?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    let mode = Arm::parse(
        values
            .get("mode")
            .map(String::as_str)
            .ok_or_else(|| io::Error::other("proxy config missing mode"))?,
    )?;
    let server: SocketAddr = values
        .get("server")
        .ok_or_else(|| io::Error::other("proxy config missing server"))?
        .parse()?;
    let sni = values.get("sni").cloned().unwrap_or_else(|| SNI.to_owned());

    let (v1, v2) = match mode {
        Arm::V1 => {
            let pubkey_hex = values
                .get("v1_pubkey_hex")
                .ok_or_else(|| io::Error::other("proxy config missing v1_pubkey_hex"))?;
            let pubkey_bytes = hex::decode(pubkey_hex)?;
            let pubkey: [u8; 32] = pubkey_bytes
                .try_into()
                .map_err(|_| io::Error::other("v1 public key length"))?;
            let short_id = values
                .get("v1_short_id")
                .ok_or_else(|| io::Error::other("proxy config missing v1_short_id"))?;
            let user_hex = values
                .get("v1_user_id_hex")
                .ok_or_else(|| io::Error::other("proxy config missing v1_user_id_hex"))?;
            let user_bytes = hex::decode(user_hex)?;
            let user_id: [u8; 16] = user_bytes
                .try_into()
                .map_err(|_| io::Error::other("v1 user id length"))?;
            let reality = RealityClientConfig::new(pubkey, short_id, sni)?;
            let config = BeamClientConfig::new(server, reality, user_id);
            (Some(Arc::new(config)), None)
        }
        Arm::V2Mux | Arm::V2Auto | Arm::V2Direct => {
            let key_b64 = values
                .get("v2_key_b64")
                .ok_or_else(|| io::Error::other("proxy config missing v2_key_b64"))?;
            let key_bytes = URL_SAFE_NO_PAD.decode(key_b64)?;
            let key: [u8; AUTH_KEY_LEN] = key_bytes
                .try_into()
                .map_err(|_| io::Error::other("v2 key length"))?;
            let pin_b64 = values
                .get("v2_pin_b64")
                .ok_or_else(|| io::Error::other("proxy config missing v2_pin_b64"))?;
            let pin = decode_cert_pin(pin_b64)?;
            let tls = build_client_config_pinned_sha256(pin)?;
            let config = V2ClientConfig::new(tls, sni, Zeroizing::new(key));
            (None, Some(Arc::new(config)))
        }
        Arm::SingBox => {
            return Err(io::Error::other("singbox does not use the Beam proxy").into());
        }
    };
    let auto = (mode == Arm::V2Auto).then(|| Arc::new(AutoProxy::new()));
    Ok(ProxyState {
        mode,
        server,
        v1,
        v2,
        auto,
    })
}

async fn write_socks_reply(local: &mut TcpStream, reply: u8, bind_port: u16) -> io::Result<()> {
    let mut response = [5u8, reply, 0, 1, 127, 0, 0, 1, 0, 0];
    response[8..10].copy_from_slice(&bind_port.to_be_bytes());
    local.write_all(&response).await
}

async fn read_socks_request_target(
    local: &mut TcpStream,
    atyp: u8,
) -> io::Result<(Address, TargetAddr, u16)> {
    match atyp {
        1 => {
            let mut buf = [0u8; 6];
            local.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((Address::Ipv4(ip), TargetAddr::Ipv4(ip, port), port))
        }
        3 => {
            let mut len = [0u8; 1];
            local.read_exact(&mut len).await?;
            let mut domain = vec![0u8; usize::from(len[0])];
            local.read_exact(&mut domain).await?;
            let mut port = [0u8; 2];
            local.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            let domain =
                String::from_utf8(domain).map_err(|_| io::Error::other("invalid SOCKS domain"))?;
            Ok((
                Address::Domain(domain.clone()),
                TargetAddr::Domain(domain, port),
                port,
            ))
        }
        other => Err(io::Error::other(format!(
            "unsupported SOCKS address type {other}"
        ))),
    }
}

async fn read_socks_udp_target(packet: &[u8]) -> io::Result<(TargetAddr, usize)> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return Err(io::Error::other("malformed SOCKS5 UDP request"));
    }
    match packet[3] {
        1 => {
            if packet.len() < 10 {
                return Err(io::Error::other("truncated SOCKS5 UDP IPv4"));
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Ok((TargetAddr::Ipv4(ip, port), 10))
        }
        3 => {
            if packet.len() < 5 {
                return Err(io::Error::other("truncated SOCKS5 UDP domain"));
            }
            let len = usize::from(packet[4]);
            let end = 5 + len + 2;
            if packet.len() < end {
                return Err(io::Error::other("truncated SOCKS5 UDP domain body"));
            }
            let domain = std::str::from_utf8(&packet[5..5 + len])
                .map_err(|_| io::Error::other("invalid SOCKS5 UDP domain"))?
                .to_owned();
            let port = u16::from_be_bytes([packet[5 + len], packet[6 + len]]);
            Ok((TargetAddr::Domain(domain, port), end))
        }
        other => Err(io::Error::other(format!(
            "unsupported SOCKS5 UDP ATYP {other}"
        ))),
    }
}

fn encode_socks_udp_ipv4_header(target: &TargetAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0, 1]);
    match target {
        TargetAddr::Ipv4(ip, port) => {
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(_, port) => {
            out.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}

async fn copy_halves<R, W>(mut reader: R, mut writer: W, half_close: bool) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            if half_close {
                let _ = writer.shutdown().await;
            }
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
    }
}

async fn relay_stream<S>(local: TcpStream, tunnel: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (local_read, local_write) = tokio::io::split(local);
    let (tunnel_read, tunnel_write) = tokio::io::split(tunnel);
    let up = copy_halves(local_read, tunnel_write, true);
    let down = copy_halves(tunnel_read, local_write, true);
    let _ = tokio::try_join!(up, down);
    Ok(())
}

fn build_v2_auth_hello(key: &[u8; AUTH_KEY_LEN]) -> Result<Frame> {
    let timestamp_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("clock before unix epoch"))?
        .as_secs();
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| io::Error::other("secure random source failed"))?;
    let mac = compute_auth_mac(
        key,
        PROTOCOL_VERSION,
        ChannelKind::Bulk as u8,
        timestamp_secs,
        &nonce,
    );
    Ok(Frame::AuthHello {
        version: PROTOCOL_VERSION,
        channel: ChannelKind::Bulk,
        timestamp_secs,
        nonce,
        mac,
    })
}

async fn v2_mux_handshake(state: &ProxyState, target: TargetAddr) -> Result<TlsStream<TcpStream>> {
    let config = state
        .v2
        .as_ref()
        .ok_or_else(|| io::Error::other("missing v2 config"))?;
    let tcp = TcpStream::connect(state.server).await?;
    tcp.set_nodelay(true)?;
    let server_name = beam_core::v2::tls::server_name_from_str(&config.sni)?;
    let connector = TlsConnector::from(Arc::clone(&config.tls));
    let mut tls = connector.connect(server_name, tcp).await?;
    let hello = build_v2_auth_hello(&config.key)?;
    write_frame(&mut tls, &hello)
        .await
        .map_err(io::Error::other)?;
    let ack = read_frame_max(&mut tls, 1024)
        .await
        .map_err(io::Error::other)?;
    match ack {
        Some(Frame::AuthAck {
            version,
            ok: true,
            code: AuthCode::Ok,
        }) if version == PROTOCOL_VERSION => {}
        other => {
            return Err(io::Error::other(format!("v2 auth failed: {other:?}")).into());
        }
    }
    write_frame(
        &mut tls,
        &Frame::StreamOpen {
            stream_id: 1,
            target,
        },
    )
    .await
    .map_err(io::Error::other)?;
    Ok(tls)
}

async fn relay_v2_mux(local: TcpStream, tls: TlsStream<TcpStream>) -> Result<()> {
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let (mut tls_read, mut tls_write) = tokio::io::split(tls);
    let up = async {
        let result = async {
            let mut buf = vec![0u8; COPY_BUF];
            let mut batch = Vec::with_capacity(COPY_BUF + 64);
            loop {
                let n = local_read.read(&mut buf).await?;
                batch.clear();
                if n == 0 {
                    encode_frame_prefixed(&Frame::StreamHalfClose { stream_id: 1 }, &mut batch)
                        .map_err(io::Error::other)?;
                    tls_write.write_all(&batch).await?;
                    tls_write.flush().await?;
                    return Ok::<(), io::Error>(());
                }
                for chunk in buf[..n].chunks(MAX_FRAME_PAYLOAD) {
                    encode_frame_prefixed(
                        &Frame::StreamData {
                            stream_id: 1,
                            data: Bytes::copy_from_slice(chunk),
                        },
                        &mut batch,
                    )
                    .map_err(io::Error::other)?;
                }
                tls_write.write_all(&batch).await?;
                tls_write.flush().await?;
            }
        }
        .await;
        result.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("local->tunnel stream 1 relay error: {error}"),
            )
        })
    };
    let down = async {
        let result = async {
            let mut body = Vec::with_capacity(MAX_ENCODED_FRAME_LEN);
            loop {
                match read_frame_with_buf(&mut tls_read, &mut body)
                    .await
                    .map_err(io::Error::other)?
                {
                    Some(Frame::StreamData { stream_id: 1, data }) => {
                        local_write.write_all(&data).await?;
                    }
                    Some(Frame::StreamHalfClose { stream_id: 1 }) => {
                        let _ = local_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                    Some(Frame::StreamClose { stream_id: 1, code }) => {
                        eprintln!("v2mux tunnel->local stream 1 closed by peer: code={code:?}");
                        let _ = local_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                    None => {
                        eprintln!(
                            "v2mux tunnel->local stream 1 EOF before StreamHalfClose/StreamClose"
                        );
                        let _ = local_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                    Some(_) => {}
                }
            }
        }
        .await;
        result.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("tunnel->local stream 1 relay error: {error}"),
            )
        })
    };
    if let Err(error) = tokio::try_join!(up, down) {
        eprintln!("v2mux relay failed: {error}");
    }
    Ok(())
}

async fn open_v2auto_tcp(state: &ProxyState, target: TargetAddr) -> Result<AutoTcpStream> {
    let auto = state
        .auto
        .as_ref()
        .ok_or_else(|| io::Error::other("missing v2auto state"))?;
    for attempt in 0..2 {
        let mux = auto.shared_mux(state).await?;
        if mux.is_destination_heavy(&target) && !auto.direct_unsupported_active() {
            match mux.open_direct_tcp(target.clone()).await {
                Ok(stream) => return Ok(AutoTcpStream::Direct(Box::new(stream))),
                Err(error) if error.is_unsupported() => auto.record_direct_unsupported(),
                Err(error) => {
                    return Err(io::Error::other(format!("v2auto direct failed: {error}")).into());
                }
            }
        }
        // Control-first open with tracker recording, matching production
        // destination-aware routing before a heavy destination uses Direct.
        match mux.open_tcp_routed(target.clone()).await {
            Ok((stream, _fresh)) => return Ok(AutoTcpStream::Mux(Box::new(stream))),
            Err(V2MuxError::Closed) if attempt == 0 => auto.clear_if_same(&mux).await,
            Err(error) => {
                return Err(io::Error::other(format!("v2auto control failed: {error}")).into());
            }
        }
    }
    Err(io::Error::other("v2auto open failed").into())
}

async fn serve_v2_udp_socks(
    control: TcpStream,
    state: ProxyState,
    relay_socket: UdpSocket,
) -> Result<()> {
    let config = state
        .v2
        .as_ref()
        .ok_or_else(|| io::Error::other("missing v2 config"))?;
    let mut session = V2Session::connect(state.server, config, ChannelKind::Control).await?;
    let mut control = control;
    let mut cbuf = [0u8; 1];
    let mut buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            biased;
            res = control.read(&mut cbuf) => {
                match res {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            res = relay_socket.recv_from(&mut buf) => {
                let (n, peer) = res?;
                let (target, offset) = read_socks_udp_target(&buf[..n]).await?;
                if offset >= n {
                    continue;
                }
                let payload = &buf[offset..n];
                session
                    .send(&Frame::UdpDatagram {
                        stream_id: 1,
                        target: target.clone(),
                        data: Bytes::copy_from_slice(payload),
                    })
                    .await?;
                loop {
                    match session.recv().await? {
                        Some(Frame::UdpDatagram { data, .. }) => {
                            let mut reply = Vec::with_capacity(10 + data.len());
                            encode_socks_udp_ipv4_header(&target, &mut reply);
                            reply.extend_from_slice(&data);
                            let _ = relay_socket.send_to(&reply, peer).await;
                            break;
                        }
                        Some(_) => {}
                        None => return Ok(()),
                    }
                }
            }
        }
    }
}

async fn serve_v2auto_udp_socks(
    control: TcpStream,
    state: ProxyState,
    relay_socket: UdpSocket,
) -> Result<()> {
    let auto = state
        .auto
        .as_ref()
        .ok_or_else(|| io::Error::other("missing v2auto state"))?
        .clone();
    let mut current: Option<(TargetAddr, V2UdpStream)> = None;
    let mut control = control;
    let mut cbuf = [0u8; 1];
    let mut buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            biased;
            res = control.read(&mut cbuf) => {
                match res {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            res = relay_socket.recv_from(&mut buf) => {
                let (n, peer) = res?;
                let (target, offset) = read_socks_udp_target(&buf[..n]).await?;
                if offset >= n {
                    continue;
                }
                let payload = &buf[offset..n];
                let need_new = current.as_ref().is_none_or(|(existing, _)| existing != &target);
                if need_new {
                    if let Some((_, old)) = current.take() {
                        let _ = old.close().await;
                    }
                    let mux = auto.shared_mux(&state).await?;
                    let stream = mux.open_udp(target.clone()).map_err(io::Error::other)?;
                    current = Some((target.clone(), stream));
                }
                let (_, stream) = current
                    .as_mut()
                    .ok_or_else(|| io::Error::other("v2auto UDP stream missing"))?;
                stream
                    .send(Bytes::copy_from_slice(payload))
                    .map_err(io::Error::other)?;
                match stream.recv().await? {
                    Some(reply) => {
                        let mut packet = Vec::with_capacity(10 + reply.data.len());
                        encode_socks_udp_ipv4_header(&target, &mut packet);
                        packet.extend_from_slice(&reply.data);
                        let _ = relay_socket.send_to(&packet, peer).await;
                    }
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn serve_v1_udp_socks(
    control: TcpStream,
    state: ProxyState,
    relay_socket: UdpSocket,
) -> Result<()> {
    let config = state
        .v1
        .as_ref()
        .ok_or_else(|| io::Error::other("missing v1 config"))?;
    let xudp = XudpClient::connect(config, XudpClientConfig::default()).await?;
    let mut current: Option<(TargetAddr, XudpSession)> = None;
    let mut control = control;
    let mut cbuf = [0u8; 1];
    let mut buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            biased;
            res = control.read(&mut cbuf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = relay_socket.recv_from(&mut buf) => {
                let (n, peer) = res?;
                let (target, offset) = read_socks_udp_target(&buf[..n]).await?;
                if offset >= n {
                    continue;
                }
                let payload = &buf[offset..n];
                let need_new = current.as_ref().is_none_or(|(existing, _)| existing != &target);
                if need_new {
                    let location = match &target {
                        TargetAddr::Ipv4(ip, port) => NetLocation {
                            address: Address::Ipv4(*ip),
                            port: *port,
                        },
                        TargetAddr::Domain(domain, port) => NetLocation {
                            address: Address::Domain(domain.clone()),
                            port: *port,
                        },
                    };
                    let session = xudp.open_session(location)?;
                    current = Some((target.clone(), session));
                }
                let (_, session) = current.as_mut().expect("udp session");
                session.send(payload).await?;
                if let Some(reply) = session.recv().await {
                    let mut packet = Vec::with_capacity(10 + reply.payload.len());
                    encode_socks_udp_ipv4_header(&target, &mut packet);
                    packet.extend_from_slice(&reply.payload);
                    let _ = relay_socket.send_to(&packet, peer).await;
                }
            }
        }
    }
    Ok(())
}

async fn handle_socks_connection(mut local: TcpStream, state: ProxyState) -> Result<()> {
    let mut head = [0u8; 2];
    local.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    local.read_exact(&mut methods).await?;
    local.write_all(&[5, 0]).await?;

    let mut request = [0u8; 4];
    local.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        return Ok(());
    }
    let command = request[1];
    let atyp = request[3];

    match command {
        1 => {
            let (address, target, port) = read_socks_request_target(&mut local, atyp).await?;
            let location = NetLocation {
                address: address.clone(),
                port,
            };
            match state.mode {
                Arm::V1 => {
                    let config = state.v1.as_ref().expect("v1 config");
                    match dial_tcp(config, location).await {
                        Ok(stream) => {
                            write_socks_reply(&mut local, 0, 0).await?;
                            relay_stream(local, stream).await?;
                        }
                        Err(error) => {
                            eprintln!("v1 connect failed: {error}");
                            let _ = write_socks_reply(&mut local, 1, 0).await;
                        }
                    }
                }
                Arm::V2Direct => {
                    let config = state.v2.as_ref().expect("v2 config");
                    match open_direct_tcp(state.server, config, target).await {
                        Ok(stream) => {
                            write_socks_reply(&mut local, 0, 0).await?;
                            relay_stream(local, stream).await?;
                        }
                        Err(error) => {
                            eprintln!("v2direct connect failed: {error}");
                            let _ = write_socks_reply(&mut local, 1, 0).await;
                        }
                    }
                }
                Arm::V2Mux => match v2_mux_handshake(&state, target).await {
                    Ok(tls) => {
                        write_socks_reply(&mut local, 0, 0).await?;
                        relay_v2_mux(local, tls).await?;
                    }
                    Err(error) => {
                        eprintln!("v2mux connect failed: {error}");
                        let _ = write_socks_reply(&mut local, 1, 0).await;
                    }
                },
                Arm::V2Auto => match open_v2auto_tcp(&state, target).await {
                    Ok(stream) => {
                        write_socks_reply(&mut local, 0, 0).await?;
                        relay_stream(local, stream).await?;
                    }
                    Err(error) => {
                        eprintln!("v2auto connect failed: {error}");
                        let _ = write_socks_reply(&mut local, 1, 0).await;
                    }
                },
                Arm::SingBox => {}
            }
        }
        3 => {
            let _ = read_socks_request_target(&mut local, atyp).await?;
            let relay_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let bind_port = relay_socket.local_addr()?.port();
            write_socks_reply(&mut local, 0, bind_port).await?;
            match state.mode {
                Arm::V1 => serve_v1_udp_socks(local, state, relay_socket).await?,
                Arm::V2Mux | Arm::V2Direct => {
                    serve_v2_udp_socks(local, state, relay_socket).await?
                }
                Arm::V2Auto => serve_v2auto_udp_socks(local, state, relay_socket).await?,
                Arm::SingBox => {}
            }
        }
        _ => {
            let _ = write_socks_reply(&mut local, 7, 0).await;
        }
    }
    Ok(())
}

async fn run_proxy(config_path: &Path) -> Result<()> {
    let state = Arc::new(parse_proxy_config(config_path)?);
    let text = fs::read_to_string(config_path)?;
    let listen = text
        .lines()
        .find_map(|line| line.strip_prefix("listen="))
        .ok_or_else(|| io::Error::other("proxy config missing listen"))?
        .trim()
        .parse::<SocketAddr>()?;
    let listener = AsyncTcpListener::bind(listen).await?;
    loop {
        let (socket, _) = listener.accept().await?;
        let _ = socket.set_nodelay(true);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_socks_connection(socket, (*state).clone()).await;
        });
    }
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(Some(Ok(args))) => args,
        Ok(Some(Err(error))) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
        Ok(None) => {
            let mut config_path = None;
            let mut iter = std::env::args().skip(1);
            while let Some(arg) = iter.next() {
                if arg == "--proxy-config" {
                    config_path = iter.next().map(PathBuf::from);
                }
            }
            let Some(config_path) = config_path else {
                eprintln!("--proxy-config requires a path");
                std::process::exit(2);
            };
            if let Err(error) = run_proxy(&config_path).await {
                eprintln!("proxy error: {error}");
                std::process::exit(1);
            }
            return;
        }
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = run_driver(args).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ktls_rate_marks_non_direct_arms_na() {
        for arm in [Arm::V1, Arm::V2Mux, Arm::SingBox] {
            assert_eq!(
                direct_ktls_success_rate_pct(arm, true, 10.0, 20.0, 0.0, 0, true),
                -1.0
            );
        }
    }

    #[test]
    fn ktls_rate_requires_active_clean_direct_flows() {
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, false, -1.0, -1.0, -1.0, 0, true),
            -1.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, true, 10.0, 20.0, 0.0, 0, false),
            0.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, true, 10.0, 20.0, 0.0, 1, true),
            0.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, true, 10.0, 20.0, 1.0, 0, true),
            0.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, true, 0.0, 20.0, 0.0, 0, true),
            0.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Direct, true, 10.0, 20.0, 0.0, 0, true),
            100.0
        );
        assert_eq!(
            direct_ktls_success_rate_pct(Arm::V2Auto, true, 10.0, 20.0, 0.0, 0, true),
            100.0
        );
    }

    #[test]
    fn bounded_read_rejects_missing_and_oversized_files() {
        assert!(read_bounded("/proc/definitely-not-present-bench", 1024).is_err());
        let path = std::env::temp_dir().join(format!("bench-bounded-{}", std::process::id()));
        fs::write(&path, b"0123456789").unwrap();
        let text = path.to_string_lossy().into_owned();
        assert_eq!(read_bounded(&text, 10).unwrap(), "0123456789");
        assert!(read_bounded(&text, 9).is_err());
        let _ = fs::remove_file(&path);
    }
}
