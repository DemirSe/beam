#![forbid(unsafe_code)]
//! Process-level 4-arm loopback benchmark over real server and client binaries.
//!
//! Arms:
//!   v1         Beam v1 (REALITY + VLESS + Vision + XUDP)
//!   v2mux      Beam v2 mux (TCP + TLS 1.3 + Bulk channel per flow)
//!   v2direct   Beam v2 Bulk-Direct (kTLS + splice on Linux, userspace client)
//!   singbox    stock sing-box (VLESS + TLS 1.3 + Vision, userspace TLS both ends)
//!
//! Every arm runs as two processes (server + client) on loopback. The Beam arms
//! use this same binary in `--proxy-config` mode as a SOCKS5 client frontend;
//! the sing-box arm uses `sing-box run` with its built-in `socks` inbound.
//! The driver measures identical SOCKS5-scoped end-to-end journeys for all
//! arms so client/server startup and the SOCKS5 frontend are in scope equally.
//!
//! Metrics per arm run:
//!   - fresh connection + SOCKS5 CONNECT + 1-byte echo round trip (p50/p95)
//!   - TCP single-flow download 32 MiB and 128 MiB
//!   - TCP 4-flow download (4 x 32 MiB) and 16-flow download (16 x 8 MiB)
//!   - TCP single-flow upload 32 MiB and 4-flow upload (4 x 16 MiB)
//!   - UDP echo through SOCKS5 UDP ASSOCIATE (p50/p95/p99)
//!   - summed server+client peak RSS (VmHWM) and CPU time (user+sys)
//!
//! Usage (driver):
//!   cargo build --release -p beam-core --example bench_v2_4arm -p beam
//!   target/release/examples/bench_v2_4arm \
//!     --beam-bin target/release/beam \
//!     --sing-box-bin ~/.local/bin/sing-box \
//!     --rounds 5 --out /tmp/beam-4arm.json
//!
//! `--keep-tmp` leaves the private configuration directory for debugging. The
//! harness never prints configuration contents, keys, UUIDs, or links.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use beam_core::address::{Address, NetLocation};
use beam_core::client::xudp::{XudpClient, XudpClientConfig, XudpSession};
use beam_core::client::{BeamClientConfig, dial_tcp};
use beam_core::reality::RealityClientConfig;
use beam_core::v2::auth::compute_auth_mac;
use beam_core::v2::client::{V2ClientConfig, V2Session};
use beam_core::v2::direct::open_direct_tcp;
use beam_core::v2::frame::{
    AuthCode, ChannelKind, Frame, MAX_ENCODED_FRAME_LEN, TargetAddr, encode_frame_prefixed,
    read_frame_max, read_frame_with_buf, write_frame,
};
use beam_core::v2::tls::{
    build_client_config_pinned_sha256, cert_fingerprint_sha256, decode_cert_pin, encode_cert_pin,
    generate_self_signed,
};
use beam_core::v2::{AUTH_KEY_LEN, MAX_FRAME_PAYLOAD, NONCE_LEN, PROTOCOL_VERSION};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    V1,
    V2Mux,
    V2Direct,
    SingBox,
}

impl Arm {
    const ALL: [Self; 4] = [Self::V1, Self::V2Mux, Self::V2Direct, Self::SingBox];

    fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2Mux => "v2mux",
            Self::V2Direct => "v2direct",
            Self::SingBox => "singbox",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "v1" => Ok(Self::V1),
            "v2mux" => Ok(Self::V2Mux),
            "v2direct" => Ok(Self::V2Direct),
            "singbox" => Ok(Self::SingBox),
            other => Err(io::Error::other(format!("unknown arm {other}")).into()),
        }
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
}

impl Drop for Target {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_tcp_sender(per_conn_bytes: usize, conns: usize) -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut set = JoinSet::new();
        for _ in 0..conns {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            set.spawn(async move {
                let chunk = vec![0xab_u8; 64 * 1024];
                let mut remaining = per_conn_bytes;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if socket.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
                let _ = socket.shutdown().await;
            });
        }
        while set.join_next().await.is_some() {}
    });
    Ok(Target { addr, handle })
}

async fn spawn_tcp_sink(per_conn_bytes: usize, conns: usize) -> Result<Target> {
    let listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut set = JoinSet::new();
        for _ in 0..conns {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            set.spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = 0usize;
                while got < per_conn_bytes {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got += n,
                    }
                }
                let _ = socket.write_all(b"OK").await;
                let _ = socket.shutdown().await;
            });
        }
        while set.join_next().await.is_some() {}
    });
    Ok(Target { addr, handle })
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
    Ok(Target { addr, handle })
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
    Ok(Target { addr, handle })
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

async fn measure_download(proxy: SocketAddr, flows: usize, bytes_per_flow: usize) -> Result<f64> {
    let target = spawn_tcp_sender(bytes_per_flow, flows).await?;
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

async fn measure_upload(proxy: SocketAddr, flows: usize, bytes_per_flow: usize) -> Result<f64> {
    let target = spawn_tcp_sink(bytes_per_flow, flows).await?;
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

async fn run_arm(arm: Arm, round: usize, ctx: &BenchContext) -> Result<RunMetrics> {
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
        Arm::V2Mux | Arm::V2Direct => {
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
        Arm::V1 | Arm::V2Mux | Arm::V2Direct => {
            let mode = match arm {
                Arm::V1 => "v1",
                Arm::V2Mux => "v2mux",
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

    let cpu_start = read_cpu_ticks(server_child.pid)
        .unwrap_or(0)
        .saturating_add(read_cpu_ticks(client_child.pid).unwrap_or(0));

    // 1. Handshake + target-open + echo round trip.
    let echo_target = spawn_tcp_echo().await?;
    let (hs_p50_ms, hs_p95_ms) = measure_handshake(socks_addr, echo_target.addr).await?;
    drop(echo_target);

    // 2. TCP downloads.
    let dl32_mibs = measure_download(socks_addr, 1, DL32_BYTES).await?;
    let dl128_mibs = measure_download(socks_addr, 1, DL128_BYTES).await?;
    let dl4_mibs = measure_download(socks_addr, DL4_FLOWS, DL4_FLOW_BYTES).await?;
    let dl16_mibs = measure_download(socks_addr, DL16_FLOWS, DL16_FLOW_BYTES).await?;

    // 3. TCP uploads.
    let ul1_mibs = measure_upload(socks_addr, 1, UL1_BYTES).await?;
    let ul4_mibs = measure_upload(socks_addr, UL4_FLOWS, UL4_FLOW_BYTES).await?;

    // 4. UDP echo latency.
    let (udp_p50_ms, udp_p95_ms, udp_p99_ms) = measure_udp(socks_addr).await?;

    let cpu_end = read_cpu_ticks(server_child.pid)
        .unwrap_or(0)
        .saturating_add(read_cpu_ticks(client_child.pid).unwrap_or(0));
    let server_hwm = read_hwm_kib(server_child.pid).unwrap_or(0);
    let client_hwm = read_hwm_kib(client_child.pid).unwrap_or(0);

    let server_rss_mib = server_hwm as f64 / 1024.0;
    let client_rss_mib = client_hwm as f64 / 1024.0;
    let rss_mib = server_rss_mib + client_rss_mib;
    let cpu_ms = (cpu_end.saturating_sub(cpu_start)) as f64 * 1000.0 / ctx.ticks_per_sec;

    Ok(RunMetrics {
        hs_p50_ms,
        hs_p95_ms,
        dl32_mibs,
        dl128_mibs,
        dl4_mibs,
        dl16_mibs,
        ul1_mibs,
        ul4_mibs,
        udp_p50_ms,
        udp_p95_ms,
        udp_p99_ms,
        rss_mib,
        server_rss_mib,
        client_rss_mib,
        cpu_ms,
    })
}

fn metric_values(run: &RunMetrics) -> [(&'static str, f64); 15] {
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
    ]
}

struct Args {
    rounds: usize,
    out: Option<PathBuf>,
    beam_bin: PathBuf,
    sing_box_bin: PathBuf,
    arms: Vec<Arm>,
    keep_tmp: bool,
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
            "-h" | "--help" => {
                println!(
                    "usage: bench_v2_4arm [--rounds N] [--out PATH] [--beam-bin PATH] \
                     [--sing-box-bin PATH] [--arms v1,v2mux,v2direct,singbox] [--keep-tmp]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(io::Error::other(format!("unknown argument {other}")).into());
            }
        }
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

async fn run_driver(args: Args) -> Result<()> {
    let ctx = build_context(&args)?;
    let mut runs: BTreeMap<&'static str, Vec<RunMetrics>> = BTreeMap::new();
    for arm in &args.arms {
        runs.insert(arm.name(), Vec::with_capacity(args.rounds));
    }

    for round in 1..=args.rounds {
        for arm in &args.arms {
            let metrics = run_arm(*arm, round, &ctx).await.map_err(|error| {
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

    let metric_names = [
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
    ];

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str(&format!("  \"rounds\": {},\n", args.rounds));
    json.push_str("  \"arms\": {\n");
    for (arm_index, arm) in args.arms.iter().enumerate() {
        let rows = &runs[arm.name()];
        json.push_str(&format!("    \"{}\": {{\n", arm.name()));
        json.push_str("      \"aggregate\": {\n");
        for (index, metric) in metric_names.iter().enumerate() {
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
                json_number(median),
                json_number(min),
                json_number(max),
                if index + 1 == metric_names.len() {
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
            for (index, metric) in metric_names.iter().enumerate() {
                json.push_str(&format!(
                    "\"{metric}\": {}{}",
                    json_number(map[metric]),
                    if index + 1 == metric_names.len() {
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
    Ok(())
}

// ---------------------------------------------------------------------------
// Beam SOCKS5 client proxy role
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProxyState {
    mode: Arm,
    server: SocketAddr,
    v1: Option<Arc<BeamClientConfig>>,
    v2: Option<Arc<V2ClientConfig>>,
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
        Arm::V2Mux | Arm::V2Direct => {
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
    Ok(ProxyState {
        mode,
        server,
        v1,
        v2,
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
    };
    let down = async {
        let mut body = Vec::with_capacity(MAX_ENCODED_FRAME_LEN);
        loop {
            match read_frame_with_buf(&mut tls_read, &mut body)
                .await
                .map_err(io::Error::other)?
            {
                Some(Frame::StreamData { stream_id: 1, data }) => {
                    local_write.write_all(&data).await?;
                }
                Some(Frame::StreamHalfClose { stream_id: 1 })
                | Some(Frame::StreamClose { stream_id: 1, .. })
                | None => {
                    let _ = local_write.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                Some(_) => {}
            }
        }
    };
    let _ = tokio::try_join!(up, down);
    Ok(())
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
