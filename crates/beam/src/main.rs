use std::ffi::OsString;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod generate;
mod generate_v2;

use anyhow::Context;
use beam_core::address::{Address, NetLocation};
use beam_core::admission::IpLimiter;
use beam_core::config::{Config, LogLevel, format_path};
use beam_core::tls::server::COVER_MAX_CONCURRENCY;
use beam_core::tls::{
    MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN, TlsServerConfig, handle_connection_admitted,
};
use beam_core::xudp::{XudpConfig, XudpSessionLimiter};

use clap::{Parser, Subcommand};
use tokio::net::{TcpListener, TcpSocket};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep};

/// Five minutes tolerates ordinary NTP skew while closing the replay window
/// left when the cache expires.
const REALITY_TIMESTAMP_WINDOW: Duration = Duration::from_secs(300);

/// Exact-replay entries remembered per configured authenticated connection.
const REPLAY_CAPACITY_PER_CONNECTION: usize = 128;
const REPLAY_CAPACITY_MIN: usize = 4_096;
const REPLAY_CAPACITY_MAX: usize = 131_072;

/// Accept backoff after a successful accept, and after a failure.
const ACCEPT_BACKOFF_START: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_LIMIT: Duration = Duration::from_secs(1);

/// Upper bound for the UDP idle clock on the XUDP path.
///
/// Xray/sing-box clients close a UDP flow with the TCP stream, not with an `End`
/// frame, so they keep the stream open for their own UDP NAT timeout (sing-box:
/// 300 s). The TCP idle timeout therefore overstates how long a UDP flow is
/// useful, and the permit or session slot it holds outlives the traffic.
const MAX_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Upper bound for UDP bind, resolve, write, and shutdown waits.
const MAX_UDP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Floor that keeps the shortest valid idle timeout from truncating UDP I/O.
const MIN_UDP_IO_TIMEOUT: Duration = Duration::from_secs(1);

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("BEAM_GIT_HASH"), ")");

/// Identity values published in `config.example.toml`.
///
/// Startup and `--check` reject a configuration that still holds them, so a
/// copied sample is never mistaken for a deployment-ready identity. Both
/// values are public test data; the error names fields only.
const SAMPLE_PRIVATE_KEY: [u8; 32] = [0x5a; 32];
const SAMPLE_SHORT_ID: &str = "0123456789abcdef";

/// Default Tokio blocking thread pool size when `BEAM_MAX_BLOCKING_THREADS` is
/// unset or invalid.
const DEFAULT_MAX_BLOCKING_THREADS: usize = 160;
const MIN_MAX_BLOCKING_THREADS: usize = 1;
const MAX_MAX_BLOCKING_THREADS: usize = 512;

/// Resolves the Tokio worker count: the detected parallelism (1 on a 1-vCPU
/// host, where the runtime then uses a single worker thread), else 1.
fn resolve_worker_threads(detected: Option<NonZeroUsize>) -> usize {
    detected.map_or(1, NonZeroUsize::get).max(1)
}

/// Fallback soft pipe-page limit used when `/proc/sys/fs/pipe-user-pages-soft`
/// cannot be read or parsed.
const DEFAULT_PIPE_USER_PAGES_SOFT: u64 = 16_384;

/// Fallback page size used when `sysconf(_SC_PAGESIZE)` fails.
const DEFAULT_PAGE_SIZE: u64 = 4096;

/// Reason `BEAM_MAX_BLOCKING_THREADS` fell back to the default.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockingThreadsFallback {
    NotUtf8,
    Invalid(String),
}

/// Parses `BEAM_MAX_BLOCKING_THREADS` once so runtime creation and startup
/// diagnostics always agree, including on non-UTF-8 values.
fn parse_max_blocking_threads(raw: Option<OsString>) -> (usize, Option<BlockingThreadsFallback>) {
    let Some(raw) = raw else {
        return (DEFAULT_MAX_BLOCKING_THREADS, None);
    };
    let Ok(text) = raw.into_string() else {
        return (
            DEFAULT_MAX_BLOCKING_THREADS,
            Some(BlockingThreadsFallback::NotUtf8),
        );
    };
    match text.parse::<usize>() {
        Ok(value) if (MIN_MAX_BLOCKING_THREADS..=MAX_MAX_BLOCKING_THREADS).contains(&value) => {
            (value, None)
        }
        _ => (
            DEFAULT_MAX_BLOCKING_THREADS,
            Some(BlockingThreadsFallback::Invalid(text)),
        ),
    }
}

/// Computes the effective per-mux XUDP active session cap and identifies which
/// configured limit binds it (`max_xudp_sessions`, `max_udp_destinations`, or
/// `both`).
fn effective_xudp_per_mux_limit(
    max_xudp_sessions: u32,
    max_udp_destinations: u32,
) -> (usize, &'static str) {
    let global_half = (usize::try_from(max_xudp_sessions).unwrap_or(usize::MAX) / 2).max(1);
    let per_mux_table = usize::try_from(max_udp_destinations)
        .unwrap_or(usize::MAX)
        .clamp(1, usize::from(u16::MAX) + 1);
    let effective = global_half.min(per_mux_table);
    let binding = if per_mux_table < global_half {
        "max_udp_destinations"
    } else if global_half < per_mux_table {
        "max_xudp_sessions"
    } else {
        "both"
    };
    (effective, binding)
}

/// Computes the effective pre-auth slot count and per-IP pre-auth cap shared
/// between `--check` and server startup.
fn preauth_limits(max_connections: u32, configured_max_preauth_per_ip: u32) -> (usize, u32) {
    let max_pending_handshakes = (max_connections as usize).clamp(16, 256);
    let effective_max_preauth_per_ip =
        configured_max_preauth_per_ip.min(max_pending_handshakes as u32);
    (max_pending_handshakes, effective_max_preauth_per_ip)
}

/// Computes the observable ceiling on a simultaneous unauthenticated probe
/// burst.
///
/// The pre-auth limiter is checked before a ClientHello is read, so every
/// connection in flight during a burst needs a pre-auth slot, while a relay
/// keeps its cover slot until it ends. A burst above the effective per-source
/// pre-auth cap is therefore dropped at accept and never reaches the cover cap;
/// the ceiling an observer can measure is
/// `min(effective max_preauth_per_ip, COVER_MAX_CONCURRENCY)`. The deployment
/// also needs `clamp(max_connections, 16, 256)` pre-auth slots. A drip is not
/// bounded by this number: pre-auth slots recycle, so it can hold up to the
/// cover cap in relays.
fn cover_ceiling(effective_max_preauth_per_ip: u32) -> u32 {
    effective_max_preauth_per_ip.min(COVER_MAX_CONCURRENCY as u32)
}

/// Resolves the soft pipe-page limit and identifies whether it came from
/// sysctl or the fallback default.
fn resolve_pipe_pages_soft(measured: Option<u64>) -> (u64, &'static str) {
    match measured {
        Some(pages) => (pages, "sysctl"),
        None => (DEFAULT_PIPE_USER_PAGES_SOFT, "fallback"),
    }
}

/// Resolves the kernel page size and identifies whether it came from sysconf
/// or the 4 KiB fallback default.
fn resolve_page_size(measured: Option<u64>) -> (u64, &'static str) {
    match measured {
        Some(size) => (size, "sysconf"),
        None => (DEFAULT_PAGE_SIZE, "fallback"),
    }
}

/// Bounds the exact-replay cache for the configured connection pool.
///
/// The README promises `max_connections * 128` bounded to 4096..131072. A full
/// cache rejects new authenticated handshakes instead of evicting a live id.
fn replay_capacity(max_connections: u32) -> usize {
    usize::try_from(max_connections)
        .unwrap_or(usize::MAX)
        .saturating_mul(REPLAY_CAPACITY_PER_CONNECTION)
        .clamp(REPLAY_CAPACITY_MIN, REPLAY_CAPACITY_MAX)
}

/// Caps the UDP idle clock without changing the TCP relay idle timeout.
fn udp_idle_clock(idle_timeout_ms: u64) -> Duration {
    Duration::from_millis(idle_timeout_ms).min(MAX_UDP_IDLE_TIMEOUT)
}

/// Derives the UDP I/O deadline independently of the TLS handshake deadline.
///
/// 30 s is half the 60 s UDP idle cap, so a stalled I/O wait cannot outlive a
/// usable flow; 1 s is the minimum valid configured idle timeout, so a short
/// idle clock cannot truncate an ordinary UDP send or shutdown.
fn udp_io_timeout(idle_timeout_ms: u64) -> Duration {
    Duration::from_millis(idle_timeout_ms)
        .min(MAX_UDP_IO_TIMEOUT)
        .max(MIN_UDP_IO_TIMEOUT)
}

/// Idle heap trim is due only when no handshake, connection, or XUDP
/// session is active.
fn idle_trim_due(preauth_active: usize, authenticated_active: usize, xudp_active: usize) -> bool {
    preauth_active == 0 && authenticated_active == 0 && xudp_active == 0
}

#[cfg(test)]
mod udp_io_timeout_tests {
    use super::*;

    #[test]
    fn udp_io_timeout_is_bounded_for_small_and_large_idle_clocks() {
        assert_eq!(udp_io_timeout(500), MIN_UDP_IO_TIMEOUT);
        assert_eq!(udp_io_timeout(1_000), Duration::from_secs(1));
        assert_eq!(udp_io_timeout(300_000), MAX_UDP_IO_TIMEOUT);
        assert_eq!(udp_io_timeout(86_400_000), MAX_UDP_IO_TIMEOUT);
    }
}

/// High-performance VLESS + REALITY + Vision server.
#[derive(Debug, Parser)]
#[command(name = "beam", version = VERSION, about, args_conflicts_with_subcommands = true)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "/etc/beam/config.toml")]
    config: PathBuf,

    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a UUID, REALITY keypair, short id, and client VLESS link.
    Generate(generate::GenerateArgs),
    /// Generate a Beam v2 identity key, `[[v2.users]]` snippet, and `beam2://` link.
    GenerateV2(generate_v2::GenerateV2Args),
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(Command::Generate(args)) = &cli.command {
        return generate::run(args);
    }
    if let Some(Command::GenerateV2(args)) = &cli.command {
        return generate_v2::run(args);
    }
    // `BEAM_MAX_BLOCKING_THREADS` sizes Tokio's blocking pool used by DNS
    // resolution and file I/O; Vision `splice(2)` runs asynchronously on
    // Tokio's epoll reactor and does not consume blocking threads.
    let (max_blocking_threads, blocking_threads_fallback) =
        parse_max_blocking_threads(std::env::var_os("BEAM_MAX_BLOCKING_THREADS"));
    let worker_threads = resolve_worker_threads(std::thread::available_parallelism().ok());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(max_blocking_threads)
        .enable_all()
        .build()
        .context("failed to build the Tokio runtime")?;
    let result = runtime.block_on(async_main(
        cli,
        max_blocking_threads,
        blocking_threads_fallback,
        worker_threads,
    ));
    // A blocking DNS lookup (`getaddrinfo`) cannot be aborted once it has
    // started. The shutdown path drains normal connections briefly; this bound
    // is the final backstop so systemd can restart the service promptly. A
    // drain that already hit its deadline skips the extra wait: `async_main`
    // reports it, and the runtime drops background tasks instead.
    if matches!(&result, Ok(true)) {
        runtime.shutdown_background();
    } else {
        runtime.shutdown_timeout(Duration::from_secs(3));
    }
    result.map(|_| ())
}

/// Runs the server. Returns `true` only when the shutdown drain hit its
/// deadline, so `main` can skip the extra bounded-shutdown wait.
async fn async_main(
    cli: Cli,
    max_blocking_threads: usize,
    blocking_threads_fallback: Option<BlockingThreadsFallback>,
    worker_threads: usize,
) -> anyhow::Result<bool> {
    // Install SIGHUP before any blocking startup work so an operator's hangup
    // cannot kill the service mid-start. SIGTERM and SIGINT keep their default
    // disposition until the accept loop can observe them, so a stuck config
    // read stays interruptible instead of swallowing the signal.
    let mut sighup = signal(SignalKind::hangup()).context("failed to watch SIGHUP")?;
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            tracing::warn!("SIGHUP ignored; restart the service to reload configuration");
        }
    });
    let config_path = format_path(&cli.config);
    let config = Config::from_path(&cli.config)
        .with_context(|| format!("failed to load `{config_path}`"))?;

    init_logging(config.log.level);
    tracing::info!(
        worker_threads,
        max_blocking_threads,
        "Tokio runtime threads"
    );
    if let Some(fallback) = &blocking_threads_fallback {
        emit_operator_warning(|| match fallback {
            BlockingThreadsFallback::NotUtf8 => tracing::warn!(
                effective = max_blocking_threads,
                "invalid non-UTF-8 BEAM_MAX_BLOCKING_THREADS; using the default"
            ),
            BlockingThreadsFallback::Invalid(raw) => tracing::warn!(
                value = %raw,
                effective = max_blocking_threads,
                min = MIN_MAX_BLOCKING_THREADS,
                max = MAX_MAX_BLOCKING_THREADS,
                "invalid BEAM_MAX_BLOCKING_THREADS; using the default"
            ),
        });
    }
    // The service unit owns the runtime limit (64K). A user-shell `--check`
    // or a lab install may inherit a smaller soft limit; validate against the
    // deployment floor and make the mismatch visible instead of rejecting a
    // configuration that the service can serve.
    let fd_basis = resolve_fd_limit(beam_sys::open_file_limit());
    match &fd_basis.source {
        FdLimitSource::Floored { observed, floor } => {
            tracing::warn!(
                actual_fd_limit = observed,
                deployment_floor = floor,
                "process soft fd limit is below the deployment floor; validate the service limit"
            );
        }
        FdLimitSource::QueryFailed { error, floor } => {
            tracing::warn!(
                %error,
                deployment_floor = floor,
                "could not query the process fd limit; using the deployment floor"
            );
        }
        FdLimitSource::Observed(_) | FdLimitSource::Unlimited => {}
    }
    config
        .validate_fd_budget(fd_basis.effective)
        .with_context(|| format!("file descriptor budget for `{config_path}`"))?;
    warn_if_config_permissions_are_loose(&cli.config);
    // Fail closed even if a caller constructed a `Config` without validation:
    // a copied example must never start with the published sample identity.
    reject_sample_identity(&config)?;

    let max_connections = config.limits.max_connections as usize;
    // Pre-auth slots bound ClientHello reads, not data-path relays. Keep this
    // small enough that a scanner flood cannot pin every permit, but large
    // enough for a browser's parallel connection burst.
    let (max_pending_handshakes, max_preauth_per_ip) = preauth_limits(
        config.limits.max_connections,
        config.limits.max_preauth_per_ip,
    );
    if config.limits.max_preauth_per_ip != max_preauth_per_ip {
        tracing::warn!(
            configured = config.limits.max_preauth_per_ip,
            effective = max_preauth_per_ip,
            max_pending_handshakes,
            "max_preauth_per_ip clamped to the pre-auth slot count"
        );
    }
    // A pre-auth cap below the cover cap is the observable ceiling: the excess
    // probes are dropped before their ClientHello is read, so the cover is
    // never dialed. Warn because a generated or copied config can set it
    // without the owner knowing it lowers the cover behaviour.
    let effective_cover_ceiling = cover_ceiling(max_preauth_per_ip);
    if effective_cover_ceiling < COVER_MAX_CONCURRENCY as u32 {
        tracing::warn!(
            cover_max_concurrency = COVER_MAX_CONCURRENCY,
            max_preauth_per_ip,
            effective_cover_ceiling,
            "a configured limit lowers the cover ceiling below the cover cap; \
             a probe burst above it is dropped without a cover dial"
        );
    }
    let (xudp_per_mux_limit, xudp_per_mux_binding) = effective_xudp_per_mux_limit(
        config.limits.max_xudp_sessions,
        config.limits.max_udp_destinations,
    );
    let host_somaxconn = beam_sys::tcp_somaxconn();
    if let Some(cap) = host_somaxconn
        && config.limits.listen_backlog > cap
    {
        tracing::warn!(
            requested = config.limits.listen_backlog,
            host_somaxconn = cap,
            "limits.listen_backlog exceeds host net.core.somaxconn; Linux will cap the active queue"
        );
    }

    if cli.check {
        // `validate_limits` covers syntax and scalar bounds; constructing the
        // same runtime configuration catches derived failures (XUDP limits,
        // TLS material) before systemd's ExecStartPre says OK and the
        // real start crash-loops. This performs no bind or network I/O.
        if config.v1().is_some() {
            build_tls_config(&config)
                .with_context(|| format!("invalid runtime configuration in `{config_path}`"))?;
        }
        if let Some(v2) = &config.v2 {
            build_v2_server_config(v2, &config.limits, false)
                .context("invalid [v2] runtime configuration")?;
        }
        let mut stdout = std::io::stdout().lock();
        match (&config.server, &config.v2) {
            (Some(server), _) => writeln!(
                stdout,
                "configuration is valid: {config_path} (beam {VERSION}; listener {} not bound)",
                server.listen
            ),
            (None, Some(v2)) => writeln!(
                stdout,
                "configuration is valid: {config_path} (beam {VERSION}; v2-only listener {} not bound)",
                v2.listen
            ),
            (None, None) => anyhow::bail!("configuration has no listener"),
        }
        .context("could not write configuration check result")?;
        if config.limits.max_preauth_per_ip != max_preauth_per_ip {
            writeln!(
                stdout,
                "effective limits.max_preauth_per_ip: {max_preauth_per_ip} \
                 (configured {}, clamped to {max_pending_handshakes} pre-auth slots)",
                config.limits.max_preauth_per_ip
            )
            .context("could not write configuration check result")?;
        } else {
            writeln!(
                stdout,
                "effective limits.max_preauth_per_ip: {max_preauth_per_ip} \
                 (pre-auth slots: {max_pending_handshakes})"
            )
            .context("could not write configuration check result")?;
        }
        writeln!(
            stdout,
            "effective cover ceiling for a probe burst: {effective_cover_ceiling} \
             (min of limits.max_preauth_per_ip {max_preauth_per_ip} and cover cap {COVER_MAX_CONCURRENCY})"
        )
        .context("could not write configuration check result")?;
        writeln!(stdout, "effective fd budget basis: {}", fd_basis.describe())
            .context("could not write configuration check result")?;
        writeln!(
            stdout,
            "effective xudp per-mux sessions: {xudp_per_mux_limit} \
             (binding limit: {xudp_per_mux_binding}; max_xudp_sessions={}, max_udp_destinations={})",
            config.limits.max_xudp_sessions, config.limits.max_udp_destinations
        )
        .context("could not write configuration check result")?;
        match host_somaxconn {
            Some(cap) if config.limits.listen_backlog > cap => {
                writeln!(
                    stdout,
                    "listen_backlog: requested {} (host net.core.somaxconn cap: {cap}; effective: {cap})",
                    config.limits.listen_backlog
                )
                .context("could not write configuration check result")?;
            }
            Some(cap) => {
                writeln!(
                    stdout,
                    "listen_backlog: requested {} (host net.core.somaxconn cap: {cap})",
                    config.limits.listen_backlog
                )
                .context("could not write configuration check result")?;
            }
            None => {
                writeln!(
                    stdout,
                    "listen_backlog: requested {} (host net.core.somaxconn unreadable)",
                    config.limits.listen_backlog
                )
                .context("could not write configuration check result")?;
            }
        }
        if let Some(v2) = &config.v2 {
            writeln!(
                stdout,
                "v2 listener: {} (sni={}, users={}, replay_window_secs={}, allow_private_egress={}, not bound)",
                v2.listen,
                v2.sni,
                v2.users.len(),
                v2.replay_window_secs,
                v2.allow_private_egress
            )
            .context("could not write configuration check result")?;
        }
        return Ok(false);
    }

    let authenticated = Arc::new(Semaphore::new(max_connections));
    let preauth = Arc::new(IpLimiter::new(max_pending_handshakes, max_preauth_per_ip));
    // Size async splice permits from `max_connections` and the per-uid kernel
    // pipe-page soft budget; directions above this cap use the async copy path.
    let measured_pipe_pages_soft = beam_sys::pipe_user_pages_soft();
    let (pipe_pages_soft, soft_pages_source) = resolve_pipe_pages_soft(measured_pipe_pages_soft);
    if measured_pipe_pages_soft.is_none() {
        tracing::warn!(
            soft_pages = pipe_pages_soft,
            soft_pages_source,
            "could not read /proc/sys/fs/pipe-user-pages-soft; using fallback pipe page budget"
        );
    }
    let measured_page_size = beam_sys::query_page_size();
    let (page_size, page_size_source) = resolve_page_size(measured_page_size);
    if measured_page_size.is_none() {
        tracing::warn!(
            page_size,
            page_size_source,
            "could not query sysconf(_SC_PAGESIZE); using fallback page size"
        );
    }
    let requested_splice_tasks = max_connections.saturating_mul(2);
    let max_splice_tasks = splice_capacity(max_connections, pipe_pages_soft, page_size);
    if max_splice_tasks < requested_splice_tasks {
        // On a stock sysctl the clamp is expected capacity sizing, not a
        // fault. Warn only when the budget was unreadable or left no task.
        if max_splice_tasks > 0 && measured_pipe_pages_soft.is_some() {
            tracing::info!(
                soft_pages = pipe_pages_soft,
                soft_pages_source,
                page_size,
                page_size_source,
                tasks_requested = requested_splice_tasks,
                tasks_used = max_splice_tasks,
                "splice task count clamped by pipe budget"
            );
        } else {
            tracing::warn!(
                soft_pages = pipe_pages_soft,
                soft_pages_source,
                page_size,
                page_size_source,
                tasks_requested = requested_splice_tasks,
                tasks_used = max_splice_tasks,
                "splice task count clamped by pipe budget"
            );
        }
    }
    let splice_permits = Arc::new(Semaphore::new(max_splice_tasks));
    let relay_pipe_size =
        beam_core::relay::pipe_size_for_budget(pipe_pages_soft, max_splice_tasks, page_size);
    tracing::info!(
        soft_pages = pipe_pages_soft,
        soft_pages_source,
        page_size,
        page_size_source,
        splice_tasks = max_splice_tasks,
        pipe_size = relay_pipe_size,
        "relay pipe budget"
    );
    let tls_config = match config.v1() {
        Some(_) => Some(Arc::new(
            build_tls_config(&config)
                .with_context(|| format!("invalid runtime configuration in `{config_path}`"))?
                .with_connection_limiter(Arc::clone(&authenticated))
                .with_splice_limiter(Arc::clone(&splice_permits))
                .with_relay_pipe_size(relay_pipe_size),
        )),
        None => None,
    };
    let (listener, ipv6_only) = match &config.server {
        Some(server) => {
            let listener = bind_listener(server.listen, config.limits.listen_backlog)?;
            let ipv6_only = listener_ipv6_only_label(&listener, server.listen);
            (Some(listener), Some(ipv6_only))
        }
        None => (None, None),
    };
    let (v2_shutdown_tx, v2_shutdown_rx) = tokio::sync::watch::channel(false);
    let v2_task = if let Some(v2) = &config.v2 {
        let v2_cfg = Arc::new(
            build_v2_server_config(v2, &config.limits, true)
                .with_context(|| format!("invalid [v2] runtime configuration in `{config_path}`"))?
                .with_direct_splice_budget(Arc::clone(&splice_permits), relay_pipe_size),
        );
        let v2_listener = bind_listener(v2.listen, config.limits.listen_backlog)?;
        tracing::info!(
            version = VERSION,
            listen = %v2.listen,
            sni = %v2.sni,
            users = v2.users.len(),
            replay_window_secs = v2.replay_window_secs,
            allow_private_egress = v2.allow_private_egress,
            v2_only = config.v1().is_none(),
            "beam v2 listener active"
        );
        let shared_authenticated = Arc::clone(&authenticated);
        let shared_preauth = Arc::clone(&preauth);
        let shared_metrics = tls_config.as_ref().map_or_else(
            || Arc::new(beam_core::metrics::Metrics::default()),
            |tls| tls.metrics(),
        );
        let mut shutdown = v2_shutdown_rx;
        Some(tokio::spawn(async move {
            let mut backoff = ACCEPT_BACKOFF_START;
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    accepted = v2_listener.accept() => accepted,
                };
                let (stream, peer) = match accepted {
                    Ok(accepted) => {
                        backoff = ACCEPT_BACKOFF_START;
                        accepted
                    }
                    Err(error) => {
                        let failure = beam_sys::AcceptError::classify(&error);
                        record_accept_failure(&shared_metrics, failure);
                        tracing::warn!(
                            %error,
                            reason = failure.as_str(),
                            backoff_ms = backoff.as_millis(),
                            "v2 listener accept failed; retrying"
                        );
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            _ = sleep(backoff) => {}
                        }
                        backoff = next_accept_backoff(backoff);
                        continue;
                    }
                };
                let preauth_permit = match shared_preauth.try_acquire(peer.ip()) {
                    Ok(permit) => permit,
                    Err(reject) => {
                        shared_metrics.record_preauth_rejection(reject);
                        tracing::debug!(
                            %peer,
                            ?reject,
                            "pre-auth limit reached; dropping v2 connection"
                        );
                        drop(stream);
                        tokio::task::yield_now().await;
                        continue;
                    }
                };
                let cfg = Arc::clone(&v2_cfg);
                let connection_authenticated = Arc::clone(&shared_authenticated);
                let connection_metrics = Arc::clone(&shared_metrics);
                tokio::spawn(serve_v2_connection(
                    stream,
                    cfg,
                    peer,
                    connection_authenticated,
                    connection_metrics,
                    preauth_permit,
                ));
            }
            drop(v2_listener);
        }))
    } else {
        None
    };
    if let (Some(server), Some(v1_tls)) = (config.server.as_ref(), tls_config.as_ref()) {
        let metrics = v1_tls.metrics();
        let xudp_limiter = v1_tls.xudp_limiter();

        tracing::info!(
            version = VERSION,
            listen = %server.listen,
            ipv6_only = ipv6_only.unwrap_or("n/a"),
            max_connections,
            max_pending_handshakes,
            max_preauth_per_ip,
            max_xudp_sessions = config.limits.max_xudp_sessions,
            xudp_per_mux_limit,
            xudp_per_mux_binding,
            listen_backlog_requested = config.limits.listen_backlog,
            listen_backlog_host_cap = ?host_somaxconn,
            shutdown_drain_ms = config.limits.shutdown_drain_ms,
            "beam listening"
        );

        let metrics_task = Arc::clone(&metrics);
        let preauth_gauge = Arc::clone(&preauth);
        let authenticated_gauge = Arc::clone(&authenticated);
        let replay_config = Arc::clone(v1_tls);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last = metrics_task.snapshot();
            let mut last_preauth_active =
                max_pending_handshakes.saturating_sub(preauth_gauge.available_permits());
            let mut last_authenticated_active =
                max_connections.saturating_sub(authenticated_gauge.available_permits());
            let mut last_xudp = xudp_limiter.stats();
            let mut last_pressure = PressureCounters::from_snapshot(&last);
            let mut last_replay = replay_config.replay_stats();
            loop {
                ticker.tick().await;
                let current = metrics_task.snapshot();
                let preauth_active =
                    max_pending_handshakes.saturating_sub(preauth_gauge.available_permits());
                let authenticated_active =
                    max_connections.saturating_sub(authenticated_gauge.available_permits());
                let xudp = xudp_limiter.stats();
                let replay = replay_config.replay_stats();
                let pressure = PressureCounters::from_snapshot(&current);
                if pressure != last_pressure {
                    let delta = pressure.delta(last_pressure);
                    emit_pressure_warning(
                        delta,
                        replay,
                        xudp.high_water,
                        preauth_active,
                        authenticated_active,
                    );
                    last_pressure = pressure;
                }
                if current != last
                    || preauth_active != last_preauth_active
                    || authenticated_active != last_authenticated_active
                    || xudp != last_xudp
                    || replay != last_replay
                {
                    tracing::info!(
                        preauth_rejected = current.preauth_rejected,
                        preauth_rejected_global = current.preauth_rejected_global,
                        preauth_rejected_per_ip = current.preauth_rejected_per_ip,
                        cover_limited = current.cover_limited,
                        cover_limited_global = current.cover_limited_global,
                        cover_limited_per_ip = current.cover_limited_per_ip,
                        connection_limited = current.connection_limited,
                        accept_errors = current.accept_errors,
                        accept_errors_resource = current.accept_errors_resource,
                        xudp_rejected_per_stream = current.xudp_rejected_per_stream,
                        xudp_rejected_global = current.xudp_rejected_global,
                        xudp_retained_evicted = current.xudp_retained_evicted,
                        xudp_replies_dropped = current.xudp_replies_dropped,
                        xudp_send_dropped = current.xudp_send_dropped,
                        xudp_end_dropped = current.xudp_end_dropped,
                        replay_rejected = current.replay_rejected,
                        replay_cache_full = current.replay_cache_full,
                        auth_failures = current.auth_failures,
                        auth_parse_failed = current.auth_parse_failed,
                        auth_tls13_required = current.auth_tls13_required,
                        auth_server_name_mismatch = current.auth_server_name_mismatch,
                        auth_invalid_session_id = current.auth_invalid_session_id,
                        auth_key_share_invalid = current.auth_key_share_invalid,
                        auth_key_agreement_failed = current.auth_key_agreement_failed,
                        auth_decrypt_failed = current.auth_decrypt_failed,
                        auth_unsupported_client_version = current.auth_unsupported_client_version,
                        auth_timestamp_out_of_range = current.auth_timestamp_out_of_range,
                        auth_unknown_short_id = current.auth_unknown_short_id,
                        auth_other_failed = current.auth_other_failed,
                        replay_cache_entries = replay.entries,
                        replay_in_flight = replay.in_flight,
                        replay_capacity = replay.capacity,
                        splice_fallback = current.splice_fallback,
                        splice_permit_exhausted = current.splice_permit_exhausted,
                        splice_fd_error = current.splice_fd_error,
                        relay_shutdown_timeout = current.relay_shutdown_timeout,
                        xudp_new_frames = current.xudp_new_frames,
                        xudp_new_global_id = current.xudp_new_global_id,
                        xudp_new_failed = current.xudp_new_failed,
                        xudp_resolution_rejected = current.xudp_resolution_rejected,
                        xudp_end_frames = current.xudp_end_frames,
                        xudp_admitted_fresh = current.xudp_admitted_fresh,
                        xudp_admitted_reattach = current.xudp_admitted_reattach,
                        xudp_closed_end = current.xudp_closed_end,
                        xudp_closed_replaced = current.xudp_closed_replaced,
                        xudp_closed_idle = current.xudp_closed_idle,
                        xudp_closed_error = current.xudp_closed_error,
                        xudp_closed_mux = current.xudp_closed_mux,
                        xudp_retained_inserted = current.xudp_retained_inserted,
                        xudp_retained_reattached = current.xudp_retained_reattached,
                        xudp_retained_expired = current.xudp_retained_expired,
                        xudp_retained_replaced = current.xudp_retained_replaced,
                        xudp_retained_discarded = current.xudp_retained_discarded,
                        xudp_active = xudp.active,
                        xudp_retained = xudp.retained,
                        xudp_live_tables = xudp.live_tables,
                        xudp_live_handlers = xudp.live_handlers,
                        xudp_used = xudp.used,
                        xudp_available = xudp.available,
                        xudp_high_water = xudp.high_water,
                        xudp_unattributed = xudp.unattributed,
                        preauth_active,
                        authenticated_active,
                        "runtime counters"
                    );
                    last = current;
                    last_preauth_active = preauth_active;
                    last_authenticated_active = authenticated_active;
                    last_xudp = xudp;
                    last_replay = replay;
                }
                // Idle-only: trim freed heap pages to the OS once a minute,
                // never while handshakes, connections, or XUDP sessions run.
                if idle_trim_due(preauth_active, authenticated_active, xudp.active)
                    && beam_sys::trim_allocator_heap()
                {
                    tracing::debug!("trimmed idle allocator heap");
                }
            }
        });
    }

    // Only now, with the listener bound and the accept loop about to select on
    // them, do the termination signals become our responsibility. A signal that
    // arrives earlier keeps the default disposition and ends the process.
    let mut sigterm = signal(SignalKind::terminate()).context("failed to watch SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("failed to watch SIGINT")?;

    // A transient fd shortage must not turn into a permanent outage. `accept`
    // can fail with EMFILE/ENFILE, ECONNABORTED, or an interrupted syscall;
    // keep the listener alive and retry with a bounded backoff instead of
    // dropping the runtime (and any in-flight blocking relays) on the first
    // error.
    let first_signal = match (listener, tls_config.as_ref(), config.server.as_ref()) {
        (Some(listener), Some(v1_tls), Some(_)) => {
            let metrics = v1_tls.metrics();
            let mut accept_backoff = ACCEPT_BACKOFF_START;
            let first_signal = loop {
                let accepted = tokio::select! {
                    biased;
                    signal = termination_signal(&mut sigterm, &mut sigint) => break signal,
                    accepted = listener.accept() => accepted,
                };
                let (stream, peer) = match accepted {
                    Ok(accepted) => {
                        accept_backoff = ACCEPT_BACKOFF_START;
                        accepted
                    }
                    Err(error) => {
                        let failure = beam_sys::AcceptError::classify(&error);
                        record_accept_failure(&metrics, failure);
                        tracing::warn!(
                            %error,
                            reason = failure.as_str(),
                            backoff_ms = accept_backoff.as_millis(),
                            "listener accept failed; retrying"
                        );
                        tokio::select! {
                            biased;
                            signal = termination_signal(&mut sigterm, &mut sigint) => break signal,
                            _ = sleep(accept_backoff) => {}
                        }
                        accept_backoff = next_accept_backoff(accept_backoff);
                        continue;
                    }
                };
                // Never block the accept loop on data-path capacity. If every
                // pre-auth slot is held, drop this connection and keep draining the
                // kernel backlog; a stalled accept loop turns a handshake flood into a
                // total outage.
                let preauth_permit = match preauth.try_acquire(peer.ip()) {
                    Ok(permit) => permit,
                    Err(reject) => {
                        metrics.record_preauth_rejection(reject);
                        tracing::debug!(%peer, ?reject, "pre-auth handshake limit reached; dropping");
                        drop(stream);
                        tokio::task::yield_now().await;
                        continue;
                    }
                };
                let tls_config = Arc::clone(v1_tls);

                tokio::spawn(async move {
                    configure_accepted_socket(&stream, peer);

                    match handle_connection_admitted(stream, tls_config, Some(preauth_permit)).await
                    {
                        Ok(outcome) => tracing::debug!(%peer, ?outcome, "connection finished"),
                        Err(error) => tracing::debug!(%peer, %error, "connection failed"),
                    }
                });
            };
            // Stop accepting immediately, then let established connections finish.
            drop(listener);
            first_signal
        }
        _ => termination_signal(&mut sigterm, &mut sigint).await,
    };
    let _ = v2_shutdown_tx.send(true);
    if let Some(task) = v2_task {
        let _ = task.await;
    }
    tracing::info!(
        signal = first_signal,
        "shutdown signal received; draining connections"
    );
    let deadline = Instant::now() + Duration::from_millis(config.limits.shutdown_drain_ms);
    let remaining = || {
        // A worker takes its authenticated or cover permit before it releases
        // pre-auth. Read the predecessor first to avoid missing that handoff.
        preauth.available_permits() < max_pending_handshakes
            || authenticated.available_permits() < max_connections
            || tls_config
                .as_ref()
                .is_some_and(|tls| tls.cover_inflight() > 0)
    };
    let drain_deadline = match drain_connections(
        deadline,
        remaining,
        termination_signal(&mut sigterm, &mut sigint),
    )
    .await
    {
        DrainOutcome::Complete => {
            tracing::info!("shutdown drain complete");
            false
        }
        DrainOutcome::Deadline => {
            tracing::warn!(
                authenticated_remaining = max_connections - authenticated.available_permits(),
                preauth_remaining = max_pending_handshakes - preauth.available_permits(),
                cover_remaining = tls_config.as_ref().map_or(0, |tls| tls.cover_inflight()),
                "shutdown drain deadline reached; starting runtime shutdown"
            );
            true
        }
        DrainOutcome::Signal(signal) => {
            tracing::warn!(
                signal,
                "second shutdown signal received; starting runtime shutdown"
            );
            false
        }
    };
    Ok(drain_deadline)
}

async fn termination_signal(sigterm: &mut Signal, sigint: &mut Signal) -> &'static str {
    tokio::select! {
        _ = sigterm.recv() => "SIGTERM",
        _ = sigint.recv() => "SIGINT",
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DrainOutcome {
    Complete,
    Deadline,
    Signal(&'static str),
}

async fn drain_connections(
    deadline: Instant,
    remaining: impl Fn() -> bool,
    termination: impl Future<Output = &'static str>,
) -> DrainOutcome {
    tokio::pin!(termination);
    while remaining() {
        tokio::select! {
            biased;
            signal = &mut termination => return DrainOutcome::Signal(signal),
            _ = tokio::time::sleep_until(deadline) => return DrainOutcome::Deadline,
            _ = sleep(Duration::from_millis(50)) => {}
        }
    }
    DrainOutcome::Complete
}

/// Target minimum pipe size when sizing async splice permits against
/// `/proc/sys/fs/pipe-user-pages-soft`.
const TARGET_SPLICE_PIPE_SIZE: usize = 128 * 1024;
const PIPE_RESERVE_PAGES: u64 = 1024;

fn splice_capacity(max_connections: usize, pipe_pages_soft: u64, page_size: u64) -> usize {
    let max_directions = max_connections.saturating_mul(2);
    let supported =
        beam_core::relay::RelayConfig::supported_splice_tasks(pipe_pages_soft, page_size);
    if pipe_pages_soft == 0 {
        return max_directions.min(supported);
    }
    let page = page_size.max(1);
    let pages_per_target_pipe = (TARGET_SPLICE_PIPE_SIZE as u64).div_ceil(page);
    let target_tasks =
        usize::try_from(pipe_pages_soft.saturating_sub(PIPE_RESERVE_PAGES) / pages_per_target_pipe)
            .unwrap_or(usize::MAX);
    let budget_cap = if target_tasks > 0 {
        target_tasks
    } else {
        supported
    };
    max_directions.min(budget_cap).min(supported)
}

const DEPLOYMENT_FD_FLOOR: u64 = 65_536;

/// How the file-descriptor budget validation limit was derived.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FdLimitSource {
    Unlimited,
    Observed(u64),
    Floored { observed: u64, floor: u64 },
    QueryFailed { error: String, floor: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FdLimitBasis {
    effective: u64,
    source: FdLimitSource,
}

impl FdLimitBasis {
    fn describe(&self) -> String {
        match &self.source {
            FdLimitSource::Unlimited => {
                "unlimited (observed process soft RLIMIT_NOFILE)".to_owned()
            }
            FdLimitSource::Observed(observed) => {
                format!("{observed} (observed process soft RLIMIT_NOFILE)")
            }
            FdLimitSource::Floored { observed, floor } => format!(
                "{floor} (deployment floor; observed process soft RLIMIT_NOFILE is {observed})"
            ),
            FdLimitSource::QueryFailed { error, floor } => format!(
                "{floor} (deployment floor; could not query process soft RLIMIT_NOFILE: {error})"
            ),
        }
    }
}

fn resolve_fd_limit(soft_limit: std::io::Result<Option<u64>>) -> FdLimitBasis {
    match soft_limit {
        Ok(None) => FdLimitBasis {
            effective: u64::MAX,
            source: FdLimitSource::Unlimited,
        },
        Ok(Some(observed)) if observed < DEPLOYMENT_FD_FLOOR => FdLimitBasis {
            effective: DEPLOYMENT_FD_FLOOR,
            source: FdLimitSource::Floored {
                observed,
                floor: DEPLOYMENT_FD_FLOOR,
            },
        },
        Ok(Some(observed)) => FdLimitBasis {
            effective: observed,
            source: FdLimitSource::Observed(observed),
        },
        Err(error) => FdLimitBasis {
            effective: DEPLOYMENT_FD_FLOOR,
            source: FdLimitSource::QueryFailed {
                error: error.to_string(),
                floor: DEPLOYMENT_FD_FLOOR,
            },
        },
    }
}

/// Emits one operator-facing startup warning on stderr using a scoped WARN
/// subscriber so a restrictive `RUST_LOG` or `[log] level = "error"` cannot
/// suppress critical startup notices. Best-effort: a closed or full stderr
/// never panics or turns into a startup failure.
fn emit_operator_warning(emit: impl FnOnce()) {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .log_internal_errors(false)
        .finish();
    tracing::subscriber::with_default(subscriber, emit);
}

fn listener_ipv6_only_label(listener: &TcpListener, address: SocketAddr) -> &'static str {
    if !address.is_ipv6() {
        return "n/a";
    }
    match beam_sys::get_ipv6_v6only(listener.as_raw_fd()) {
        Ok(true) => "true",
        Ok(false) => "false",
        Err(_) => "unknown",
    }
}

/// Returns the identity fields that still hold the published sample values.
fn sample_identity_fields(config: &Config) -> Vec<String> {
    let mut fields = Vec::new();
    let Some((_, user, reality)) = config.v1() else {
        return fields;
    };
    if user.id.is_nil() {
        fields.push("user.id".to_owned());
    }
    // X25519 clamping ignores the low three bits and fixes the top two bits.
    // Compare every effective key bit without copying the secret.
    let key_difference = reality
        .private_key
        .iter()
        .zip(SAMPLE_PRIVATE_KEY)
        .enumerate()
        .fold(0u8, |difference, (index, (actual, sample))| {
            let mask = match index {
                0 => 0xf8,
                31 => 0x3f,
                _ => 0xff,
            };
            difference | ((actual ^ sample) & mask)
        });
    if key_difference == 0 {
        fields.push("reality.private_key".to_owned());
    }
    for (index, short_id) in reality.short_ids.iter().enumerate() {
        if short_id.eq_ignore_ascii_case(SAMPLE_SHORT_ID) {
            fields.push(format!("reality.short_ids[{index}]"));
        }
    }
    fields
}

/// Rejects unchanged sample identity values with a field list and no secrets.
fn reject_sample_identity(config: &Config) -> anyhow::Result<()> {
    let fields = sample_identity_fields(config);
    if fields.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "sample identity values are unchanged; replace them before deployment: {}",
        fields.join(", ")
    )
}

/// Warns when the config mode lets other users access the secrets-bearing
/// file or lets the file's group write it.
///
/// Only mode bits are inspected. Ownership is left to the operator because the
/// service unit can use a custom owner or group; this check is not proof of the
/// documented `root:beam 0640` deployment layout.
fn warn_if_config_permissions_are_loose(path: &std::path::Path) {
    let Ok(metadata) = std::fs::metadata(path) else {
        return;
    };
    let mode = metadata.permissions().mode();
    let Some(reason) = loose_config_mode(mode) else {
        return;
    };
    tracing::warn!(
        path = %format_path(path),
        mode = format!("{:03o}", mode & 0o777),
        "config file {reason}; only mode bits are checked, verify the owner and group separately"
    );
}

/// Reason a config file mode is too loose for a secrets-bearing file.
///
/// Group read is not reported because group access is a deployment choice
/// (`root:beam 0640`). Other-user access covers read, write, and execute, and
/// group write is reported separately because the file's group can then change
/// the config.
///
/// `permissions().mode()` also carries the file-type bits, which the masks
/// below cannot match because they sit above the low mode bits.
fn loose_config_mode(mode: u32) -> Option<&'static str> {
    if mode & 0o007 != 0 {
        Some("is accessible to other users; use 0600, or 0640 with a trusted group")
    } else if mode & 0o020 != 0 {
        Some("is group-writable; use 0600, or 0640 with a trusted group")
    } else {
        None
    }
}

/// Returns the next accept backoff, bounded so a persistent failure keeps
/// retrying at one attempt per second instead of spinning.
fn next_accept_backoff(current: Duration) -> Duration {
    // Saturating: a corrupted or future caller-supplied value must clamp
    // to the limit instead of panicking on Duration overflow.
    current.saturating_mul(2).min(ACCEPT_BACKOFF_LIMIT)
}

/// Counts one accept failure, isolating a resource shortage from a failure
/// that applies to one connection.
fn record_accept_failure(metrics: &beam_core::metrics::Metrics, failure: beam_sys::AcceptError) {
    metrics.record_accept_error(failure == beam_sys::AcceptError::ResourceShortage);
}

/// Maximum time unacknowledged data may sit in an accepted client socket's
/// send buffer before the kernel aborts the connection.
///
/// Unlike `SO_KEEPALIVE`, `TCP_USER_TIMEOUT` sends zero probes on idle sockets
/// (preserving mobile Doze battery) while reclaiming half-open transfers after
/// a Wi-Fi/cellular handover in 45 s instead of waiting for `idle_timeout_ms`
/// or Linux's ~15-minute retransmission backoff.
const CLIENT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(45);

/// Pending SYN queue length for listener `TCP_FASTOPEN`.
const LISTENER_TCP_FASTOPEN_QLEN: i32 = 256;

/// Warns once per process about a socket option that could not be applied.
///
/// The option is tuning, not correctness, so the connection continues. Warning
/// on every connection would flood the log when the kernel or a seccomp policy
/// rejects the option for all of them. Each option has its own flag, so one
/// failing option does not demote a different option that fails later.
static TCP_NODELAY_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_USER_TIMEOUT_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_QUICKACK_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_FASTOPEN_WARNED: AtomicBool = AtomicBool::new(false);

fn configure_accepted_socket(stream: &tokio::net::TcpStream, peer: SocketAddr) {
    if let Err(error) = stream.set_nodelay(true) {
        warn_socket_option_once(&TCP_NODELAY_WARNED, &error, "TCP_NODELAY", peer);
    }
    // Send ACKs immediately during the REALITY ClientHello / VLESS handshake
    // instead of waiting out Linux's 40 ms delayed-ACK timer. The option is
    // best-effort tuning; a rejection logs once and the connection continues.
    if let Err(error) = beam_sys::socket::set_tcp_quickack(stream.as_raw_fd(), true) {
        note_socket_option_once(&TCP_QUICKACK_WARNED, &error, "TCP_QUICKACK", peer);
    }
    // Leave client-facing TCP keepalive to the client so mobile devices are
    // not woken every 60 s during Doze. Apply `TCP_USER_TIMEOUT` instead: it
    // only fires when unacknowledged bytes are in flight, reclaiming dead
    // transfers promptly without waking idle clients.
    if let Err(error) = beam_sys::set_tcp_user_timeout(stream.as_raw_fd(), CLIENT_TCP_USER_TIMEOUT)
    {
        warn_socket_option_once(&TCP_USER_TIMEOUT_WARNED, &error, "TCP_USER_TIMEOUT", peer);
    }
}

/// Logs a best-effort socket option failure once per process at `debug`.
fn note_socket_option_once(
    logged: &AtomicBool,
    error: &std::io::Error,
    option: &'static str,
    peer: SocketAddr,
) {
    if !logged.swap(true, Ordering::Relaxed) {
        tracing::debug!(%peer, %error, option, "could not apply a socket option; continuing");
    }
}

fn warn_socket_option_once(
    warned: &AtomicBool,
    error: &std::io::Error,
    option: &'static str,
    peer: SocketAddr,
) {
    if warned.swap(true, Ordering::Relaxed) {
        tracing::debug!(%peer, %error, option, "could not apply a socket option");
    } else {
        tracing::warn!(
            %peer,
            %error,
            option,
            "could not apply a socket option; relay tuning is degraded"
        );
    }
}

/// Named snapshot of counters surfaced by the periodic warn-level summary.
///
/// Using named fields prevents positional transposition between `MetricsSnapshot`
/// and the `tracing::warn!` fields. Only counters that report genuine capacity
/// pressure belong here. A splice descriptor duplication error is not pressure
/// and stays in the info-level counter line, so a steady per-connection fd
/// error cannot turn into a warning on every sampling interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct PressureCounters {
    preauth_rejected: u64,
    preauth_rejected_global: u64,
    preauth_rejected_per_ip: u64,
    cover_limited: u64,
    cover_limited_global: u64,
    cover_limited_per_ip: u64,
    connection_limited: u64,
    xudp_rejected_per_stream: u64,
    xudp_rejected_global: u64,
    xudp_end_dropped: u64,
    xudp_replies_dropped: u64,
    xudp_send_dropped: u64,
    replay_rejected: u64,
    replay_cache_full: u64,
    xudp_resolution_rejected: u64,
    splice_permit_exhausted: u64,
}

impl PressureCounters {
    fn from_snapshot(snapshot: &beam_core::metrics::MetricsSnapshot) -> Self {
        Self {
            preauth_rejected: snapshot.preauth_rejected,
            preauth_rejected_global: snapshot.preauth_rejected_global,
            preauth_rejected_per_ip: snapshot.preauth_rejected_per_ip,
            cover_limited: snapshot.cover_limited,
            cover_limited_global: snapshot.cover_limited_global,
            cover_limited_per_ip: snapshot.cover_limited_per_ip,
            connection_limited: snapshot.connection_limited,
            xudp_rejected_per_stream: snapshot.xudp_rejected_per_stream,
            xudp_rejected_global: snapshot.xudp_rejected_global,
            xudp_end_dropped: snapshot.xudp_end_dropped,
            xudp_replies_dropped: snapshot.xudp_replies_dropped,
            xudp_send_dropped: snapshot.xudp_send_dropped,
            replay_rejected: snapshot.replay_rejected,
            replay_cache_full: snapshot.replay_cache_full,
            xudp_resolution_rejected: snapshot.xudp_resolution_rejected,
            splice_permit_exhausted: snapshot.splice_permit_exhausted,
        }
    }

    fn delta(self, previous: Self) -> Self {
        Self {
            preauth_rejected: self
                .preauth_rejected
                .saturating_sub(previous.preauth_rejected),
            preauth_rejected_global: self
                .preauth_rejected_global
                .saturating_sub(previous.preauth_rejected_global),
            preauth_rejected_per_ip: self
                .preauth_rejected_per_ip
                .saturating_sub(previous.preauth_rejected_per_ip),
            cover_limited: self.cover_limited.saturating_sub(previous.cover_limited),
            cover_limited_global: self
                .cover_limited_global
                .saturating_sub(previous.cover_limited_global),
            cover_limited_per_ip: self
                .cover_limited_per_ip
                .saturating_sub(previous.cover_limited_per_ip),
            connection_limited: self
                .connection_limited
                .saturating_sub(previous.connection_limited),
            xudp_rejected_per_stream: self
                .xudp_rejected_per_stream
                .saturating_sub(previous.xudp_rejected_per_stream),
            xudp_rejected_global: self
                .xudp_rejected_global
                .saturating_sub(previous.xudp_rejected_global),
            xudp_end_dropped: self
                .xudp_end_dropped
                .saturating_sub(previous.xudp_end_dropped),
            xudp_replies_dropped: self
                .xudp_replies_dropped
                .saturating_sub(previous.xudp_replies_dropped),
            xudp_send_dropped: self
                .xudp_send_dropped
                .saturating_sub(previous.xudp_send_dropped),
            replay_rejected: self
                .replay_rejected
                .saturating_sub(previous.replay_rejected),
            replay_cache_full: self
                .replay_cache_full
                .saturating_sub(previous.replay_cache_full),
            xudp_resolution_rejected: self
                .xudp_resolution_rejected
                .saturating_sub(previous.xudp_resolution_rejected),
            splice_permit_exhausted: self
                .splice_permit_exhausted
                .saturating_sub(previous.splice_permit_exhausted),
        }
    }
}

/// Emits the periodic warn-level summary for counter deltas and gauges.
///
/// The full counter line is info-only, so without this a DNS burst, replay
/// pressure, or splice permit exhaustion could happen without any journal entry
/// an operator sees at the default `warn` level. The caller runs this from the
/// 60 s metrics tick and only when a pressure counter changed, so a recurring
/// condition cannot add more than one warning per tick.
fn emit_pressure_warning(
    delta: PressureCounters,
    replay: beam_core::tls::ReplayStats,
    xudp_high_water: usize,
    preauth_active: usize,
    authenticated_active: usize,
) {
    tracing::warn!(
        preauth_rejected = delta.preauth_rejected,
        preauth_rejected_global = delta.preauth_rejected_global,
        preauth_rejected_per_ip = delta.preauth_rejected_per_ip,
        cover_limited = delta.cover_limited,
        cover_limited_global = delta.cover_limited_global,
        cover_limited_per_ip = delta.cover_limited_per_ip,
        connection_limited = delta.connection_limited,
        xudp_rejected_per_stream = delta.xudp_rejected_per_stream,
        xudp_rejected_global = delta.xudp_rejected_global,
        xudp_end_dropped = delta.xudp_end_dropped,
        xudp_replies_dropped = delta.xudp_replies_dropped,
        xudp_send_dropped = delta.xudp_send_dropped,
        replay_rejected = delta.replay_rejected,
        replay_cache_full = delta.replay_cache_full,
        xudp_resolution_rejected = delta.xudp_resolution_rejected,
        splice_permit_exhausted = delta.splice_permit_exhausted,
        replay_cache_entries_snapshot = replay.entries,
        replay_in_flight_snapshot = replay.in_flight,
        replay_capacity = replay.capacity,
        xudp_high_water,
        preauth_active,
        authenticated_active,
        "runtime pressure counters increased"
    );
}

fn bind_listener(address: SocketAddr, backlog: u32) -> anyhow::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .with_context(|| format!("failed to create a listener socket for `{address}`"))?;
    socket
        .set_reuseaddr(true)
        .with_context(|| format!("failed to set SO_REUSEADDR on `{address}`"))?;
    socket
        .bind(address)
        .with_context(|| format!("failed to bind `{address}`"))?;
    // Best-effort Fast Open on the listener: a kernel, sandbox, or sysctl
    // without TFO support leaves normal accept behavior in place.
    if let Err(error) =
        beam_sys::socket::set_tcp_fastopen(socket.as_raw_fd(), LISTENER_TCP_FASTOPEN_QLEN)
        && !TCP_FASTOPEN_WARNED.swap(true, Ordering::Relaxed)
    {
        tracing::debug!(
            %error,
            option = "TCP_FASTOPEN",
            qlen = LISTENER_TCP_FASTOPEN_QLEN,
            "could not enable listener TCP Fast Open; continuing with normal accept"
        );
    }
    let listener = socket
        .listen(backlog)
        .with_context(|| format!("failed to listen on `{address}` with backlog {backlog}"))?;
    Ok(listener)
}

async fn serve_v2_connection(
    stream: tokio::net::TcpStream,
    config: Arc<beam_core::v2::server::V2ServerConfig>,
    peer: SocketAddr,
    authenticated: Arc<Semaphore>,
    metrics: Arc<beam_core::metrics::Metrics>,
    preauth_permit: beam_core::admission::IpPermit,
) {
    configure_accepted_socket(&stream, peer);
    let (stream, shutdown_handle) = match tcp_with_shutdown_handle(stream) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::debug!(%peer, %error, "could not prepare v2 connection shutdown handle");
            return;
        }
    };
    let permit_slot = Arc::new(std::sync::OnceLock::new());
    let slot = Arc::clone(&permit_slot);
    let outcome =
        beam_core::v2::server::handle_connection_with_on_auth(stream, config, move || {
            match authenticated.try_acquire_owned() {
                Ok(permit) => {
                    let _ = slot.set(Ok(permit));
                    drop(preauth_permit);
                }
                Err(_) => {
                    let _ = slot.set(Err(()));
                    drop(preauth_permit);
                    if let Err(error) = shutdown_handle.shutdown(std::net::Shutdown::Both) {
                        tracing::debug!(
                            %peer,
                            %error,
                            "could not close v2 connection rejected at the authenticated limit"
                        );
                    }
                }
            }
        })
        .await;
    let authenticated_limit_reached = matches!(permit_slot.get(), Some(Err(())));
    drop(permit_slot);
    if authenticated_limit_reached {
        metrics.record_connection_limit();
        tracing::debug!(%peer, "global connection limit reached; dropping v2 connection");
        return;
    }
    match outcome {
        Ok(outcome) => tracing::debug!(%peer, ?outcome, "v2 connection finished"),
        Err(error) => tracing::debug!(%peer, %error, "v2 connection failed"),
    }
}

fn tcp_with_shutdown_handle(
    stream: tokio::net::TcpStream,
) -> std::io::Result<(tokio::net::TcpStream, std::net::TcpStream)> {
    let std_stream = stream.into_std()?;
    let shutdown_handle = std_stream.try_clone()?;
    let stream = tokio::net::TcpStream::from_std(std_stream)?;
    Ok((stream, shutdown_handle))
}

#[derive(Clone)]
enum OwnedPathComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn path_components_owned(path: &std::path::Path) -> Vec<OwnedPathComponent> {
    use std::path::Component;
    path.components()
        .map(|component| match component {
            Component::Prefix(prefix) => {
                OwnedPathComponent::Prefix(prefix.as_os_str().to_os_string())
            }
            Component::RootDir => OwnedPathComponent::RootDir,
            Component::CurDir => OwnedPathComponent::CurDir,
            Component::ParentDir => OwnedPathComponent::ParentDir,
            Component::Normal(name) => OwnedPathComponent::Normal(name.to_os_string()),
        })
        .collect()
}

/// Resolves symlinks and `.`/`..` components left-to-right like the kernel,
/// including missing trailing components.
fn resolve_v2_tls_path(path: &std::path::Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut pending: std::collections::VecDeque<OwnedPathComponent> =
        path_components_owned(&absolute).into();
    let mut resolved = PathBuf::new();
    let mut symlinks = 0usize;
    let mut resolved_exists = true;
    let mut resolved_is_dir = true;
    while let Some(component) = pending.pop_front() {
        match component {
            OwnedPathComponent::Prefix(prefix) => resolved.push(prefix),
            OwnedPathComponent::RootDir => {
                let prefix = resolved.components().next().and_then(|component| {
                    if let std::path::Component::Prefix(prefix) = component {
                        Some(prefix.as_os_str().to_os_string())
                    } else {
                        None
                    }
                });
                resolved.clear();
                if let Some(prefix) = prefix {
                    resolved.push(prefix);
                }
                resolved.push(std::path::MAIN_SEPARATOR_STR);
                resolved_exists = true;
                resolved_is_dir = true;
            }
            OwnedPathComponent::CurDir => {}
            OwnedPathComponent::ParentDir => {
                if !resolved_exists {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "missing component before `..` in v2 TLS path",
                    ));
                }
                if !resolved_is_dir {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        "non-directory before `..` in v2 TLS path",
                    ));
                }
                resolved.pop();
            }
            OwnedPathComponent::Normal(name) => {
                let candidate = resolved.join(&name);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlinks += 1;
                        if symlinks > 40 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TooManyLinks,
                                "too many symlink levels in v2 TLS path",
                            ));
                        }
                        let target = std::fs::read_link(&candidate)?;
                        let target_path = if target.is_absolute() {
                            target.clone()
                        } else {
                            resolved.join(&target)
                        };
                        if std::fs::metadata(&target_path).is_err() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                "dangling symlink in v2 TLS path",
                            ));
                        }
                        let mut insert = path_components_owned(&target);
                        insert.reverse();
                        for item in insert {
                            pending.push_front(item);
                        }
                    }
                    Ok(meta) => {
                        resolved = candidate;
                        resolved_exists = true;
                        resolved_is_dir = meta.is_dir();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        resolved = candidate;
                        resolved_exists = false;
                        resolved_is_dir = false;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(resolved)
}

fn v2_tls_paths_distinct(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> anyhow::Result<bool> {
    if cert_path == key_path {
        return Ok(false);
    }
    let cert_resolved =
        resolve_v2_tls_path(cert_path).context("failed to resolve Beam v2 TLS certificate path")?;
    let key_resolved =
        resolve_v2_tls_path(key_path).context("failed to resolve Beam v2 TLS key path")?;
    if cert_resolved == key_resolved {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(cert_meta), Ok(key_meta)) =
            (std::fs::metadata(cert_path), std::fs::metadata(key_path))
            && cert_meta.dev() == key_meta.dev()
            && cert_meta.ino() == key_meta.ino()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn build_v2_server_config(
    v2: &beam_core::config::V2Config,
    limits: &beam_core::config::LimitsConfig,
    create_missing_certificate: bool,
) -> anyhow::Result<beam_core::v2::server::V2ServerConfig> {
    let identities = v2
        .users
        .iter()
        .map(|user| beam_core::v2::auth::UserIdentity {
            name: user.name.clone(),
            key: user.key.clone(),
        })
        .collect();
    let identities = Arc::new(
        beam_core::v2::auth::IdentityStore::from_identities(identities)
            .context("invalid [v2.users] configuration")?,
    );
    let (cert, key) = match (&v2.cert_path, &v2.key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_path = std::path::Path::new(cert_path);
            let key_path = std::path::Path::new(key_path);
            if !v2_tls_paths_distinct(cert_path, key_path)? {
                anyhow::bail!("[v2] cert_path and key_path must be different files");
            }
            if create_missing_certificate {
                beam_core::v2::tls::load_or_generate_self_signed(cert_path, key_path, &v2.sni)
                    .context("failed to load or generate persistent Beam v2 TLS 1.3 certificate")?
            } else {
                let cert_exists = cert_path
                    .try_exists()
                    .context("failed to check Beam v2 TLS certificate path")?;
                let key_exists = key_path
                    .try_exists()
                    .context("failed to check Beam v2 TLS key path")?;
                let cert_entry_exists = std::fs::symlink_metadata(cert_path).is_ok();
                let key_entry_exists = std::fs::symlink_metadata(key_path).is_ok();
                if cert_entry_exists != cert_exists || key_entry_exists != key_exists {
                    anyhow::bail!("Beam v2 TLS certificate or key path is a dangling symlink");
                }
                if cert_exists || key_exists {
                    beam_core::v2::tls::load_or_generate_self_signed(cert_path, key_path, &v2.sni)
                        .context("failed to load persistent Beam v2 TLS 1.3 certificate")?
                } else {
                    beam_core::v2::tls::generate_self_signed(&v2.sni)
                        .context("failed to generate Beam v2 self-signed TLS 1.3 certificate")?
                }
            }
        }
        _ => beam_core::v2::tls::generate_self_signed(&v2.sni)
            .context("failed to generate Beam v2 self-signed TLS 1.3 certificate")?,
    };
    if create_missing_certificate {
        let cert_pin = beam_core::v2::tls::encode_cert_pin(&cert);
        tracing::warn!(
            sni = %v2.sni,
            cert_pin = %cert_pin,
            persistent = v2.cert_path.is_some(),
            "Beam v2 TLS 1.3 certificate ready (pin required for beam2:// links)"
        );
    }
    let tls = beam_core::v2::tls::build_server_config(cert, key)
        .context("failed to build Beam v2 TLS 1.3 server configuration")?;
    let mut cfg = beam_core::v2::server::V2ServerConfig::new(tls, identities)
        .with_allow_private_egress(v2.allow_private_egress);
    cfg.replay = Arc::new(beam_core::v2::auth::ReplayCache::new(
        v2.replay_window_secs,
        beam_core::v2::MAX_REPLAY_ENTRIES,
    ));
    cfg.handshake_timeout = Duration::from_millis(limits.handshake_timeout_ms);
    cfg.idle_timeout = Duration::from_millis(limits.idle_timeout_ms);
    Ok(cfg)
}

fn build_tls_config(config: &Config) -> anyhow::Result<TlsServerConfig> {
    let (server, user, reality) = config.v1().context("v1 runtime configuration is absent")?;
    let destination = &reality.dest;
    let address = match destination.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => Address::Ipv4(address),
        Ok(IpAddr::V6(address)) => Address::Ipv6(address),
        Err(_) => Address::Domain(destination.host.clone()),
    };
    let cover = NetLocation {
        address,
        port: destination.port,
    };
    let user_id = *user.id.as_bytes();

    let udp_io = udp_io_timeout(config.limits.idle_timeout_ms);
    tracing::info!(udp_io_timeout = ?udp_io, "independent UDP I/O deadline");
    let max_sessions = usize::try_from(config.limits.max_udp_destinations)
        .unwrap_or(usize::MAX)
        .clamp(1, usize::from(u16::MAX) + 1);
    let xudp = XudpConfig {
        max_sessions,
        session_idle_timeout: udp_idle_clock(config.limits.idle_timeout_ms),
        io_timeout: udp_io,
        // A single HTTP/3 body can arrive as hundreds of UDP datagrams while
        // the outer TCP stream drains. Keep a larger bounded reply queue so a
        // short client-side pause does not turn into QUIC packet loss.
        max_queued_replies: 512,
        udp_recv_buffer: usize::try_from(config.limits.xudp_recv_buffer_bytes)
            .unwrap_or(usize::MAX)
            .clamp(16 * 1024, 4 * 1024 * 1024),
        ..XudpConfig::default()
    };
    xudp.validate().context("invalid XUDP limits")?;

    let tls = TlsServerConfig::new(
        *reality.private_key,
        reality.short_ids.clone(),
        reality.server_names.clone(),
        [0, 0, 0],
        [255, 255, 255],
        Some(REALITY_TIMESTAMP_WINDOW),
        cover,
        Duration::from_millis(config.limits.handshake_timeout_ms),
        TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        user_id,
    )
    .context("failed to build the TLS server configuration")?;
    let metrics = tls.metrics();

    let tls = tls
        .with_replay_capacity(replay_capacity(config.limits.max_connections))
        .with_xudp(xudp)
        .with_xudp_limiter(
            XudpSessionLimiter::new(
                usize::try_from(config.limits.max_xudp_sessions).unwrap_or(usize::MAX),
            )
            .with_metrics(metrics),
        )
        .with_relay_idle_timeout(Duration::from_millis(config.limits.idle_timeout_ms))
        .with_allow_private_egress(server.allow_private_egress);
    Ok(tls)
}

/// Outcome of resolving the logging filter from `[log] level` and `RUST_LOG`.
#[derive(Debug, PartialEq, Eq)]
enum LogFilterNotice {
    None,
    Overridden,
    EmptyFallback,
    InvalidFallback(String),
}

fn resolve_log_filter(
    level: LogLevel,
    raw_env: Option<OsString>,
) -> (tracing_subscriber::EnvFilter, LogFilterNotice) {
    let Some(raw) = raw_env else {
        return (
            tracing_subscriber::EnvFilter::new(level.as_str()),
            LogFilterNotice::None,
        );
    };
    let Ok(text) = raw.into_string() else {
        return (
            tracing_subscriber::EnvFilter::new(level.as_str()),
            LogFilterNotice::InvalidFallback("RUST_LOG is not valid UTF-8".to_owned()),
        );
    };
    if text.trim().is_empty() {
        return (
            tracing_subscriber::EnvFilter::new(level.as_str()),
            LogFilterNotice::EmptyFallback,
        );
    }
    match tracing_subscriber::EnvFilter::try_new(&text) {
        Ok(filter) => (filter, LogFilterNotice::Overridden),
        Err(error) => (
            tracing_subscriber::EnvFilter::new(level.as_str()),
            LogFilterNotice::InvalidFallback(error.to_string()),
        ),
    }
}

fn init_logging(level: LogLevel) {
    let (filter, notice) = resolve_log_filter(level, std::env::var_os("RUST_LOG"));
    let diagnostic_logging_enabled = filter
        .max_level_hint()
        .is_none_or(|max| max >= tracing::level_filters::LevelFilter::DEBUG);
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .init();
    // Emit override/fallback and diagnostic-privacy notices via a scoped
    // stderr subscriber so a restrictive `RUST_LOG` cannot suppress the notice
    // about `RUST_LOG` itself, and check the *effective* filter (including
    // target-scoped directives such as `warn,beam_core=debug`) for debug/trace
    // privacy warnings.
    match notice {
        LogFilterNotice::None => {}
        LogFilterNotice::Overridden => emit_operator_warning(|| {
            tracing::warn!(
                configured_level = level.as_str(),
                "RUST_LOG is set and overrides the configured log level"
            );
        }),
        LogFilterNotice::EmptyFallback => emit_operator_warning(|| {
            tracing::warn!(
                configured_level = level.as_str(),
                "RUST_LOG is set but empty; using the configured log level"
            );
        }),
        LogFilterNotice::InvalidFallback(error) => emit_operator_warning(|| {
            tracing::warn!(
                %error,
                configured_level = level.as_str(),
                "invalid RUST_LOG; using the configured log level"
            );
        }),
    }
    if diagnostic_logging_enabled {
        emit_operator_warning(|| {
            tracing::warn!(
                "diagnostic logging is enabled; peer addresses and destinations may be recorded"
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_rejects_server_only_options() {
        assert!(
            Cli::try_parse_from([
                "beam",
                "--check",
                "generate",
                "--host",
                "127.0.0.1",
                "--sni",
                "whatsapp.net",
            ])
            .is_err(),
            "--check must not silently generate a private key"
        );
        assert!(
            Cli::try_parse_from([
                "beam",
                "--config",
                "config.toml",
                "generate",
                "--host",
                "127.0.0.1",
                "--sni",
                "whatsapp.net",
            ])
            .is_err(),
            "generate reads no config file"
        );
    }

    #[test]
    fn loose_config_mode_reports_only_the_loose_bits() {
        for mode in [0o600, 0o640, 0o400, 0o440] {
            assert_eq!(loose_config_mode(mode), None, "{mode:03o}");
        }
        // 0o624 sets other-read and group-write; other-user access wins.
        for mode in [0o604, 0o606, 0o601, 0o624] {
            assert_eq!(
                loose_config_mode(mode),
                Some("is accessible to other users; use 0600, or 0640 with a trusted group"),
                "{mode:03o}"
            );
        }
        for mode in [0o620, 0o660, 0o670] {
            assert_eq!(
                loose_config_mode(mode),
                Some("is group-writable; use 0600, or 0640 with a trusted group"),
                "{mode:03o}"
            );
        }
        // Metadata mode carries the file-type bits; they never match a mask.
        assert!(loose_config_mode(0o100_644).is_some());
        assert_eq!(loose_config_mode(0o100_600), None);
    }

    fn valid_test_config() -> Config {
        Config::from_toml_str(
            r#"
[server]
listen = "127.0.0.1:443"

[user]
id = "1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c"
flow = "xtls-rprx-vision"

[reality]
private_key = "ERERERERERERERERERERERERERERERERERERERERERE"
short_ids = ["deadbeefcafebabe"]
server_names = ["whatsapp.net"]
dest = "whatsapp.net:443"

[log]
level = "warn"

[limits]
max_connections = 1024
max_udp_destinations = 2048
handshake_timeout_ms = 60000
idle_timeout_ms = 300000
"#,
        )
        .expect("test config must be valid")
    }

    fn sample_config() -> Config {
        let mut config = valid_test_config();
        config.user.as_mut().expect("v1 user").id =
            "00000000-0000-0000-0000-000000000000".parse().unwrap();
        let reality = config.reality.as_mut().expect("v1 reality");
        reality.private_key = zeroize::Zeroizing::new(SAMPLE_PRIVATE_KEY);
        reality.short_ids = vec![SAMPLE_SHORT_ID.to_owned()];
        config
    }

    #[test]
    fn sample_identity_fields_name_the_published_placeholders() {
        let replaced_id = "1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c".parse().unwrap();

        assert_eq!(
            sample_identity_fields(&sample_config()),
            vec![
                "user.id".to_owned(),
                "reality.private_key".to_owned(),
                "reality.short_ids[0]".to_owned()
            ]
        );

        // A partly replaced identity must still name every leftover field.
        let mut only_user = sample_config();
        let reality = only_user.reality.as_mut().expect("v1 reality");
        reality.private_key = zeroize::Zeroizing::new([0x11; 32]);
        reality.short_ids = vec!["deadbeef".to_owned()];
        assert_eq!(
            sample_identity_fields(&only_user),
            vec!["user.id".to_owned()]
        );

        let mut only_key = sample_config();
        only_key.user.as_mut().expect("v1 user").id = replaced_id;
        only_key.reality.as_mut().expect("v1 reality").short_ids = vec!["deadbeef".to_owned()];
        assert_eq!(
            sample_identity_fields(&only_key),
            vec!["reality.private_key".to_owned()]
        );

        // The validator accepts uppercase short IDs, so the sample match must
        // not depend on the stored case, and the report must carry the slot.
        let mut later_slot = sample_config();
        later_slot.user.as_mut().expect("v1 user").id = replaced_id;
        let reality = later_slot.reality.as_mut().expect("v1 reality");
        reality.private_key = zeroize::Zeroizing::new([0x11; 32]);
        reality.short_ids = vec!["deadbeef".to_owned(), "0123456789ABCDEF".to_owned()];
        assert_eq!(
            sample_identity_fields(&later_slot),
            vec!["reality.short_ids[1]".to_owned()]
        );

        let mut replaced = sample_config();
        replaced.user.as_mut().expect("v1 user").id = replaced_id;
        let reality = replaced.reality.as_mut().expect("v1 reality");
        reality.private_key = zeroize::Zeroizing::new([0x11; 32]);
        reality.short_ids = vec!["deadbeef".to_owned()];
        assert!(sample_identity_fields(&replaced).is_empty());
    }

    #[test]
    fn reject_sample_identity_fails_closed_without_leaking_values() {
        assert!(reject_sample_identity(&valid_test_config()).is_ok());

        let mut config = valid_test_config();
        config.user.as_mut().expect("v1 user").id =
            "00000000-0000-0000-0000-000000000000".parse().unwrap();
        let reality = config.reality.as_mut().expect("v1 reality");
        reality.private_key = zeroize::Zeroizing::new(SAMPLE_PRIVATE_KEY);
        reality.short_ids = vec![SAMPLE_SHORT_ID.to_owned()];
        let error = reject_sample_identity(&config)
            .expect_err("sample identity must fail startup")
            .to_string();
        for field in ["user.id", "reality.private_key", "reality.short_ids[0]"] {
            assert!(error.contains(field), "{field} missing from {error}");
        }
        for secret in [
            "00000000-0000-0000-0000-000000000000",
            "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo",
            "0123456789abcdef",
        ] {
            assert!(!error.contains(secret), "secret value in {error}");
        }
    }

    #[test]
    fn sample_identity_detection_matches_effective_x25519_key() {
        let mut config = valid_test_config();
        // All 32 encodings differ only in bits discarded by X25519 clamping.
        for low in 0..8 {
            for high in 0..4 {
                let reality = config.reality.as_mut().expect("v1 reality");
                *reality.private_key = SAMPLE_PRIVATE_KEY;
                reality.private_key[0] = (SAMPLE_PRIVATE_KEY[0] & 0xf8) | low;
                reality.private_key[31] = (SAMPLE_PRIVATE_KEY[31] & 0x3f) | (high << 6);
                assert_eq!(sample_identity_fields(&config), vec!["reality.private_key"]);
            }
        }
        // Changing any effective bit must no longer identify the sample key.
        for index in 0..32 {
            for bit in 0..8 {
                if (index == 0 && bit < 3) || (index == 31 && bit >= 6) {
                    continue;
                }
                let reality = config.reality.as_mut().expect("v1 reality");
                *reality.private_key = SAMPLE_PRIVATE_KEY;
                reality.private_key[index] ^= 1 << bit;
                assert!(sample_identity_fields(&config).is_empty());
            }
        }
    }

    #[test]
    fn v2_only_config_has_no_v1_sample_identity_fields() {
        let config = Config::from_toml_str(
            r#"
[log]
level = "warn"

[limits]
max_connections = 64
max_udp_destinations = 64
handshake_timeout_ms = 5000
idle_timeout_ms = 10000

[v2]
listen = "127.0.0.1:8443"

[[v2.users]]
name = "phone"
key = "AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8"
"#,
        )
        .expect("v2-only config must validate");
        assert!(sample_identity_fields(&config).is_empty());
        assert!(reject_sample_identity(&config).is_ok());
    }

    #[test]
    fn splice_capacity_scales_with_connections_and_pipe_budget() {
        // Default Linux soft limit (16,384 pages, 4 KiB pages) fits 480 pipes
        // at 128 KiB each (240 fully spliced connections), independent of
        // BEAM_MAX_BLOCKING_THREADS.
        assert_eq!(splice_capacity(60, 16_384, 4096), 120);
        assert_eq!(splice_capacity(1024, 16_384, 4096), 480);
        // Unlimited pipe soft limit (0) scales up to 2 * max_connections and
        // preserves DEFAULT_PIPE_SIZE (512 KiB) instead of clamping to 4 KiB.
        let unlimited_tasks = splice_capacity(1024, 0, 4096);
        assert_eq!(unlimited_tasks, 2048);
        assert_eq!(
            beam_core::relay::pipe_size_for_budget(0, unlimited_tasks, 4096),
            beam_core::relay::DEFAULT_PIPE_SIZE
        );
        // Budget at or below the 1024-page reserve yields zero permits.
        assert_eq!(splice_capacity(1024, 1_024, 4096), 0);
        // Budget above the reserve but below one 128 KiB pipe falls back to
        // smaller pipes so splice still works.
        assert_eq!(splice_capacity(1024, 1_040, 4096), 16);
    }

    #[test]
    fn fd_validation_distinguishes_unlimited_from_query_failure() {
        let unlimited = resolve_fd_limit(Ok(None));
        assert_eq!(unlimited.effective, u64::MAX);
        assert_eq!(unlimited.source, FdLimitSource::Unlimited);
        assert!(unlimited.describe().contains("unlimited"));

        let floored = resolve_fd_limit(Ok(Some(256)));
        assert_eq!(floored.effective, 65_536);
        assert_eq!(
            floored.source,
            FdLimitSource::Floored {
                observed: 256,
                floor: 65_536,
            }
        );
        assert!(floored.describe().contains("256"));
        assert!(floored.describe().contains("deployment floor"));

        let observed = resolve_fd_limit(Ok(Some(131_072)));
        assert_eq!(observed.effective, 131_072);
        assert_eq!(observed.source, FdLimitSource::Observed(131_072));
        assert!(observed.describe().contains("131072"));

        let failed = resolve_fd_limit(Err(std::io::Error::other("test")));
        assert_eq!(failed.effective, 65_536);
        assert!(matches!(failed.source, FdLimitSource::QueryFailed { .. }));
        assert!(failed.describe().contains("could not query"));
    }

    #[test]
    fn parse_max_blocking_threads_handles_valid_invalid_and_non_utf8_values() {
        use std::os::unix::ffi::OsStringExt;

        assert_eq!(
            parse_max_blocking_threads(None),
            (DEFAULT_MAX_BLOCKING_THREADS, None)
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("1"))),
            (1, None)
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("256"))),
            (256, None)
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("512"))),
            (512, None)
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("0"))),
            (
                DEFAULT_MAX_BLOCKING_THREADS,
                Some(BlockingThreadsFallback::Invalid("0".to_owned()))
            )
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("513"))),
            (
                DEFAULT_MAX_BLOCKING_THREADS,
                Some(BlockingThreadsFallback::Invalid("513".to_owned()))
            )
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from("abc"))),
            (
                DEFAULT_MAX_BLOCKING_THREADS,
                Some(BlockingThreadsFallback::Invalid("abc".to_owned()))
            )
        );
        assert_eq!(
            parse_max_blocking_threads(Some(OsString::from_vec(vec![0xff, 0xfe]))),
            (
                DEFAULT_MAX_BLOCKING_THREADS,
                Some(BlockingThreadsFallback::NotUtf8)
            )
        );
    }

    #[test]
    fn resolve_worker_threads_uses_one_worker_on_single_cpu_hosts() {
        assert_eq!(resolve_worker_threads(None), 1);
        assert_eq!(
            resolve_worker_threads(NonZeroUsize::new(1)),
            1,
            "1-vCPU hosts must use a single Tokio worker thread"
        );
        assert_eq!(resolve_worker_threads(NonZeroUsize::new(4)), 4);
    }

    #[test]
    fn resolve_log_filter_handles_empty_invalid_and_override_values() {
        use std::os::unix::ffi::OsStringExt;

        let (_, notice) = resolve_log_filter(LogLevel::Warn, None);
        assert_eq!(notice, LogFilterNotice::None);

        let (_, notice) = resolve_log_filter(LogLevel::Warn, Some(OsString::from("debug")));
        assert_eq!(notice, LogFilterNotice::Overridden);

        let (_, notice) = resolve_log_filter(LogLevel::Warn, Some(OsString::from("")));
        assert_eq!(notice, LogFilterNotice::EmptyFallback);

        let (_, notice) = resolve_log_filter(LogLevel::Warn, Some(OsString::from("   ")));
        assert_eq!(notice, LogFilterNotice::EmptyFallback);

        let (_, notice) = resolve_log_filter(LogLevel::Warn, Some(OsString::from_vec(vec![0xff])));
        assert!(matches!(notice, LogFilterNotice::InvalidFallback(_)));
    }

    #[test]
    fn effective_xudp_per_mux_limit_identifies_binding_key() {
        assert_eq!(
            effective_xudp_per_mux_limit(256, 2048),
            (128, "max_xudp_sessions")
        );
        assert_eq!(
            effective_xudp_per_mux_limit(256, 64),
            (64, "max_udp_destinations")
        );
        assert_eq!(effective_xudp_per_mux_limit(256, 128), (128, "both"));
    }

    #[tokio::test]
    async fn bind_listener_reports_effective_ipv6_v6only_mode() {
        let required = std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_some();
        let addr: SocketAddr = "[::1]:0".parse().unwrap();
        let listener = match bind_listener(addr, 128) {
            Ok(listener) => listener,
            Err(error)
                if !required
                    && error
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::raw_os_error)
                        // Linux: EAFNOSUPPORT (97), EADDRNOTAVAIL (99)
                        .is_some_and(|code| code == 97 || code == 99) =>
            {
                return;
            }
            Err(error) => panic!("IPv6 loopback bind_listener failed: {error:#}"),
        };
        // Linux marks non-wildcard IPv6 binds (like ::1) as IPv6-only.
        assert_eq!(listener_ipv6_only_label(&listener, addr), "true");

        // Wildcard [::] inherits the host `net.ipv6.bindv6only` default.
        let wildcard_addr: SocketAddr = "[::]:0".parse().unwrap();
        if let Ok(wildcard) = bind_listener(wildcard_addr, 128) {
            let label = listener_ipv6_only_label(&wildcard, wildcard_addr);
            assert!(
                label == "true" || label == "false",
                "expected effective IPV6_V6ONLY bool label, got {label}"
            );
            if let Ok(raw) = std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only")
                && let Ok(sysctl) = raw.trim().parse::<u8>()
            {
                assert_eq!(label == "true", sysctl != 0);
            }
        }
    }

    #[tokio::test]
    async fn shutdown_drain_honors_deadline_and_second_signal() {
        assert_eq!(
            drain_connections(Instant::now(), || true, std::future::ready("SIGINT")).await,
            DrainOutcome::Signal("SIGINT")
        );
        assert_eq!(
            drain_connections(Instant::now(), || true, std::future::pending()).await,
            DrainOutcome::Deadline
        );
        assert_eq!(
            drain_connections(Instant::now(), || false, std::future::pending()).await,
            DrainOutcome::Complete
        );
    }

    #[test]
    fn replay_capacity_bounds_the_configured_pool() {
        assert_eq!(replay_capacity(1), REPLAY_CAPACITY_MIN);
        assert_eq!(replay_capacity(1024), REPLAY_CAPACITY_MAX);
        assert_eq!(replay_capacity(2000), REPLAY_CAPACITY_MAX);
        assert_eq!(replay_capacity(64), 8192);
        assert_eq!(replay_capacity(100), 12800);
    }

    #[test]
    fn udp_idle_clock_is_capped_below_the_tcp_timeout() {
        assert_eq!(udp_idle_clock(300_000), MAX_UDP_IDLE_TIMEOUT);
        assert_eq!(udp_idle_clock(1_000), Duration::from_secs(1));
    }

    #[test]
    fn the_default_idle_clock_is_capped_and_tls_config_carries_egress_policy() {
        let config = valid_test_config();
        let tls = build_tls_config(&config).expect("the test config must build");
        assert_eq!(tls.xudp.session_idle_timeout, MAX_UDP_IDLE_TIMEOUT);
        assert_eq!(
            tls.relay_idle_timeout,
            Duration::from_millis(config.limits.idle_timeout_ms)
        );
        assert!(!tls.allow_private_egress);
    }

    #[test]
    fn accept_backoff_is_bounded_and_monotonic() {
        let mut backoff = ACCEPT_BACKOFF_START;
        let mut steps = Vec::new();
        for _ in 0..12 {
            steps.push(backoff);
            backoff = next_accept_backoff(backoff);
        }
        assert_eq!(steps[0], Duration::from_millis(10));
        assert!(steps.windows(2).all(|pair| pair[1] >= pair[0]));
        assert_eq!(
            *steps.last().unwrap(),
            ACCEPT_BACKOFF_LIMIT,
            "the backoff must stop growing at the bound"
        );
        assert_eq!(
            next_accept_backoff(ACCEPT_BACKOFF_LIMIT),
            ACCEPT_BACKOFF_LIMIT
        );
        // Overflow-sized inputs clamp to the limit instead of panicking.
        assert_eq!(next_accept_backoff(Duration::MAX), ACCEPT_BACKOFF_LIMIT);
        assert_eq!(
            next_accept_backoff(Duration::from_secs(2)),
            ACCEPT_BACKOFF_LIMIT
        );
    }

    #[test]
    fn a_resource_shortage_is_the_accept_error_that_feeds_the_resource_counter() {
        let metrics = beam_core::metrics::Metrics::default();
        record_accept_failure(&metrics, beam_sys::AcceptError::ResourceShortage);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.accept_errors, 1);
        assert_eq!(
            snapshot.accept_errors_resource, 1,
            "a resource shortage must feed the resource counter"
        );

        let metrics = beam_core::metrics::Metrics::default();
        record_accept_failure(&metrics, beam_sys::AcceptError::Transient);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.accept_errors, 1);
        assert_eq!(
            snapshot.accept_errors_resource, 0,
            "one bad connection is not a resource shortage"
        );
    }

    #[test]
    fn pressure_counters_maps_every_field_and_emits_distinct_warning_labels() {
        #[derive(Clone, Default)]
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for BufferWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let previous = beam_core::metrics::MetricsSnapshot {
            preauth_rejected: 3,
            preauth_rejected_global: 1,
            preauth_rejected_per_ip: 2,
            cover_limited: 9,
            cover_limited_global: 4,
            cover_limited_per_ip: 5,
            connection_limited: 6,
            xudp_rejected_per_stream: 7,
            xudp_rejected_global: 8,
            xudp_end_dropped: 10,
            xudp_replies_dropped: 11,
            xudp_send_dropped: 12,
            replay_rejected: 14,
            replay_cache_full: 15,
            xudp_resolution_rejected: 16,
            splice_permit_exhausted: 17,
            splice_fd_error: 18,
            ..Default::default()
        };
        // Give every field a distinct delta (with totals equal to global + per_ip).
        let current = beam_core::metrics::MetricsSnapshot {
            preauth_rejected: 3 + 31,
            preauth_rejected_global: 1 + 11,
            preauth_rejected_per_ip: 2 + 20,
            cover_limited: 9 + 43,
            cover_limited_global: 4 + 19,
            cover_limited_per_ip: 5 + 24,
            connection_limited: 6 + 37,
            xudp_rejected_per_stream: 7 + 41,
            xudp_rejected_global: 8 + 47,
            xudp_end_dropped: 10 + 53,
            xudp_replies_dropped: 11 + 59,
            xudp_send_dropped: 12 + 61,
            replay_rejected: 14 + 71,
            replay_cache_full: 15 + 73,
            xudp_resolution_rejected: 16 + 79,
            splice_permit_exhausted: 17 + 83,
            splice_fd_error: 18 + 89,
            ..Default::default()
        };

        let prev_counters = PressureCounters::from_snapshot(&previous);
        let cur_counters = PressureCounters::from_snapshot(&current);
        assert_ne!(cur_counters, prev_counters);
        let delta = cur_counters.delta(prev_counters);
        assert_eq!(
            delta,
            PressureCounters {
                preauth_rejected: 31,
                preauth_rejected_global: 11,
                preauth_rejected_per_ip: 20,
                cover_limited: 43,
                cover_limited_global: 19,
                cover_limited_per_ip: 24,
                connection_limited: 37,
                xudp_rejected_per_stream: 41,
                xudp_rejected_global: 47,
                xudp_end_dropped: 53,
                xudp_replies_dropped: 59,
                xudp_send_dropped: 61,
                replay_rejected: 71,
                replay_cache_full: 73,
                xudp_resolution_rejected: 79,
                splice_permit_exhausted: 83,
            }
        );

        let buffer = BufferWriter::default();
        let make_writer = {
            let buffer = buffer.clone();
            move || buffer.clone()
        };
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(make_writer)
            .finish();
        let replay = beam_core::tls::ReplayStats {
            entries: 89,
            in_flight: 97,
            capacity: 4096,
        };
        tracing::subscriber::with_default(subscriber, || {
            emit_pressure_warning(delta, replay, 101, 103, 107);
        });

        let rendered = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        for expected in [
            "runtime pressure counters increased",
            "preauth_rejected=31",
            "preauth_rejected_global=11",
            "preauth_rejected_per_ip=20",
            "cover_limited=43",
            "cover_limited_global=19",
            "cover_limited_per_ip=24",
            "connection_limited=37",
            "xudp_rejected_per_stream=41",
            "xudp_rejected_global=47",
            "xudp_end_dropped=53",
            "xudp_replies_dropped=59",
            "xudp_send_dropped=61",
            "replay_rejected=71",
            "replay_cache_full=73",
            "xudp_resolution_rejected=79",
            "splice_permit_exhausted=83",
            "replay_cache_entries_snapshot=89",
            "replay_in_flight_snapshot=97",
            "replay_capacity=4096",
            "xudp_high_water=101",
            "preauth_active=103",
            "authenticated_active=107",
        ] {
            assert!(
                rendered.contains(expected),
                "missing `{expected}` in pressure warning: {rendered}"
            );
        }
        assert!(
            !rendered.contains("splice_fd_error"),
            "a descriptor duplication error is not pressure: {rendered}"
        );

        // A fallback caused by a descriptor duplication error, or the combined
        // total, must not change the pressure snapshot at all.
        let fd_error_only = beam_core::metrics::MetricsSnapshot {
            splice_fd_error: 999,
            splice_fallback: 999,
            ..current
        };
        assert_eq!(
            PressureCounters::from_snapshot(&fd_error_only),
            PressureCounters::from_snapshot(&current),
            "splice descriptor errors are not capacity pressure"
        );
    }

    #[test]
    fn format_path_preserves_utf8_and_distinguishes_non_utf8_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        assert_eq!(
            format_path(Path::new("/etc/beam/config.toml")),
            "/etc/beam/config.toml"
        );
        let a = Path::new(OsStr::from_bytes(b"/tmp/beam-\xff.toml"));
        let b = Path::new(OsStr::from_bytes(b"/tmp/beam-\xfe.toml"));
        let literal = Path::new("/tmp/beam-\\xff.toml");
        let controls = Path::new("/tmp/beam-\n\x1b[31m.toml");
        assert_eq!(format_path(a), "/tmp/beam-\\xff.toml");
        assert_eq!(format_path(b), "/tmp/beam-\\xfe.toml");
        assert_eq!(format_path(literal), "/tmp/beam-\\\\xff.toml");
        assert_eq!(format_path(controls), "/tmp/beam-\\n\\u{1b}[31m.toml");
        assert_ne!(format_path(a), format_path(b));
        assert_ne!(format_path(a), format_path(literal));
    }

    #[test]
    fn preauth_limits_clamp_per_ip_cap_to_pending_slots() {
        assert_eq!(preauth_limits(1024, 128), (256, 128));
        assert_eq!(preauth_limits(1024, 512), (256, 256));
        assert_eq!(preauth_limits(8, 32), (16, 16));
        assert_eq!(preauth_limits(64, 100), (64, 64));
    }

    #[test]
    fn cover_ceiling_is_the_smaller_of_the_preauth_and_cover_caps() {
        // Shipped defaults (max_connections 1024, max_preauth_per_ip 128) leave
        // the cover cap as the binding limit.
        assert_eq!(cover_ceiling(preauth_limits(1024, 128).1), 32);
        // A configured per-source pre-auth cap below the cover cap is the
        // observable ceiling: those probes are dropped before the ClientHello.
        assert_eq!(cover_ceiling(preauth_limits(1024, 16).1), 16);
        // A small connection pool lowers it through the pre-auth slot clamp.
        assert_eq!(cover_ceiling(preauth_limits(16, 128).1), 16);
        assert_eq!(cover_ceiling(preauth_limits(64, 100).1), 32);
        // Equal caps agree, and nothing can raise the ceiling above the cap.
        assert_eq!(cover_ceiling(preauth_limits(32, 128).1), 32);
        assert_eq!(cover_ceiling(4_096), 32);
    }

    #[test]
    fn resolve_pipe_pages_soft_distinguishes_sysctl_from_fallback() {
        assert_eq!(resolve_pipe_pages_soft(Some(32_768)), (32_768, "sysctl"));
        assert_eq!(
            resolve_pipe_pages_soft(None),
            (DEFAULT_PIPE_USER_PAGES_SOFT, "fallback")
        );
    }

    #[test]
    fn resolve_page_size_distinguishes_sysconf_from_fallback() {
        assert_eq!(resolve_page_size(Some(65_536)), (65_536, "sysconf"));
        assert_eq!(resolve_page_size(None), (DEFAULT_PAGE_SIZE, "fallback"));
    }

    #[test]
    fn idle_trim_due_only_when_all_counts_are_zero() {
        assert!(idle_trim_due(0, 0, 0));
        assert!(!idle_trim_due(1, 0, 0));
        assert!(!idle_trim_due(0, 1, 0));
        assert!(!idle_trim_due(0, 0, 1));
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("beam-{label}-{}-{sequence}", std::process::id()))
    }

    #[test]
    fn v2_check_mode_validates_tls_without_creating_files() {
        let dir = unique_temp_dir("v2-check");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let config = Config::from_toml_str(
            r#"
[log]
level = "warn"

[limits]
max_connections = 64
max_udp_destinations = 64
handshake_timeout_ms = 5000
idle_timeout_ms = 10000

[v2]
listen = "127.0.0.1:8443"

[[v2.users]]
name = "phone"
key = "AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8"
"#,
        )
        .expect("v2-only config must validate");
        let cert_path = dir.join("cert.der");
        let key_path = dir.join("key.der");
        let mut config = config;
        {
            let v2 = config.v2.as_mut().expect("v2 section");
            v2.cert_path = Some(cert_path.to_string_lossy().into_owned());
            v2.key_path = Some(key_path.to_string_lossy().into_owned());
        }
        let v2 = config.v2.as_ref().expect("v2 section");
        build_v2_server_config(v2, &config.limits, false)
            .expect("missing persistent files are validated without writing");
        assert!(!cert_path.exists());
        assert!(!key_path.exists());

        build_v2_server_config(v2, &config.limits, true).expect("runtime creates the pair");
        assert!(cert_path.exists());
        assert!(key_path.exists());
        build_v2_server_config(v2, &config.limits, false).expect("check loads the valid pair");

        // One missing half must fail without creating the other file.
        std::fs::remove_file(&key_path).expect("remove key");
        assert!(build_v2_server_config(v2, &config.limits, false).is_err());
        assert!(!key_path.exists());

        // Corrupt files must fail validation.
        std::fs::write(&cert_path, b"not a certificate").expect("write corrupt cert");
        std::fs::write(&key_path, b"not a key").expect("write corrupt key");
        assert!(build_v2_server_config(v2, &config.limits, false).is_err());

        // Equal cert/key paths must fail even when both files are missing.
        let same_path = dir.join("shared.der");
        let same = same_path.to_string_lossy().into_owned();
        let mut equal_config = config.clone();
        {
            let v2 = equal_config.v2.as_mut().expect("v2 section");
            v2.cert_path = Some(same.clone());
            v2.key_path = Some(same);
        }
        let v2 = equal_config.v2.as_ref().expect("v2 section");
        assert!(build_v2_server_config(v2, &equal_config.limits, false).is_err());
        assert!(build_v2_server_config(v2, &equal_config.limits, true).is_err());
        assert!(!same_path.exists());

        // Distinct missing paths are valid and stay uncreated during check.
        let distinct_cert = dir.join("distinct-cert.der");
        let distinct_key = dir.join("distinct-key.der");
        let mut distinct_config = config.clone();
        {
            let v2 = distinct_config.v2.as_mut().expect("v2 section");
            v2.cert_path = Some(distinct_cert.to_string_lossy().into_owned());
            v2.key_path = Some(distinct_key.to_string_lossy().into_owned());
        }
        let v2 = distinct_config.v2.as_ref().expect("v2 section");
        build_v2_server_config(v2, &distinct_config.limits, false)
            .expect("distinct missing paths must validate");
        assert!(!distinct_cert.exists() && !distinct_key.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.join("symlink-target.der");
            let link = dir.join("symlink-cert.der");
            symlink(&target, &link).expect("create dangling symlink");
            let mut symlink_config = config.clone();
            {
                let v2 = symlink_config.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(link.to_string_lossy().into_owned());
                v2.key_path = Some(target.to_string_lossy().into_owned());
            }
            let v2 = symlink_config.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &symlink_config.limits, false) {
                Ok(_) => panic!("symlink alias must fail"),
                Err(err) => err,
            };
            assert!(format!("{err:#}").contains("dangling symlink"));
            assert!(!target.exists());

            let hard_a = dir.join("hardlink-a.der");
            let hard_b = dir.join("hardlink-b.der");
            std::fs::write(&hard_a, b"x").expect("write hardlink source");
            std::fs::hard_link(&hard_a, &hard_b).expect("create hardlink");
            let mut hard_config = config.clone();
            {
                let v2 = hard_config.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(hard_a.to_string_lossy().into_owned());
                v2.key_path = Some(hard_b.to_string_lossy().into_owned());
            }
            let v2 = hard_config.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &hard_config.limits, false) {
                Ok(_) => panic!("hardlink alias must fail"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("different files"));

            // Dangling symlink paths cannot pass --check and must not create
            // their unresolved targets.
            let dangle_target = dir.join("dangle-target.der");
            let dangle_link = dir.join("dangle-link.der");
            symlink(&dangle_target, &dangle_link).expect("create dangling symlink");
            let other_missing = dir.join("other-missing.der");
            let mut dangle_config = config.clone();
            {
                let v2 = dangle_config.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(dangle_link.to_string_lossy().into_owned());
                v2.key_path = Some(other_missing.to_string_lossy().into_owned());
            }
            let v2 = dangle_config.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &dangle_config.limits, false) {
                Ok(_) => panic!("distinct dangling symlink must fail check"),
                Err(err) => err,
            };
            assert!(format!("{err:#}").contains("dangling symlink"));
            assert!(!dangle_target.exists() && !other_missing.exists());

            // An intermediate dangling symlink also fails check without
            // creating the missing target directory.
            let mid_target = dir.join("mid-missing-dir");
            let mid_link = dir.join("mid-link");
            symlink(&mid_target, &mid_link).expect("create intermediate dangling symlink");
            let mut mid_config = config.clone();
            {
                let v2 = mid_config.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(mid_link.join("cert.der").to_string_lossy().into_owned());
                v2.key_path = Some(other_missing.to_string_lossy().into_owned());
            }
            let v2 = mid_config.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &mid_config.limits, false) {
                Ok(_) => panic!("intermediate dangling symlink must fail check"),
                Err(err) => err,
            };
            assert!(format!("{err:#}").contains("dangling symlink"));
            assert!(!mid_target.exists() && !other_missing.exists());

            // A symlink followed by `..` resolves against the symlink target,
            // not lexically.
            let deep = dir.join("deep");
            let real = deep.join("real");
            std::fs::create_dir_all(&real).expect("create symlink target dir");
            let link = dir.join("dir-link");
            symlink("deep/real", &link).expect("create relative dir symlink");
            let via_link = link.join("..").join("x.der");
            let root_x = dir.join("x.der");
            let deep_x = deep.join("x.der");
            let mut distinct_dotdot = config.clone();
            {
                let v2 = distinct_dotdot.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(via_link.to_string_lossy().into_owned());
                v2.key_path = Some(root_x.to_string_lossy().into_owned());
            }
            let v2 = distinct_dotdot.v2.as_ref().expect("v2 section");
            build_v2_server_config(v2, &distinct_dotdot.limits, false)
                .expect("symlink/.. path differs from root x");
            assert!(!via_link.exists() && !root_x.exists() && !deep_x.exists());

            let mut same_dotdot = config.clone();
            {
                let v2 = same_dotdot.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(via_link.to_string_lossy().into_owned());
                v2.key_path = Some(deep_x.to_string_lossy().into_owned());
            }
            let v2 = same_dotdot.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &same_dotdot.limits, false) {
                Ok(_) => panic!("symlink/.. alias must fail"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("different files"));

            // Missing components under a symlinked ancestor still resolve.
            let missing_via_link = link.join("missing").join("cert.der");
            let missing_via_real = real.join("missing").join("cert.der");
            let mut missing_alias = config.clone();
            {
                let v2 = missing_alias.v2.as_mut().expect("v2 section");
                v2.cert_path = Some(missing_via_link.to_string_lossy().into_owned());
                v2.key_path = Some(missing_via_real.to_string_lossy().into_owned());
            }
            let v2 = missing_alias.v2.as_ref().expect("v2 section");
            let err = match build_v2_server_config(v2, &missing_alias.limits, false) {
                Ok(_) => panic!("missing symlink ancestor alias must fail"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("different files"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v2_authenticated_permit_is_acquired_after_auth_and_released() {
        use beam_core::v2::auth::{IdentityStore, UserIdentity};
        use beam_core::v2::client::{V2ClientConfig, V2Session};
        use beam_core::v2::frame::ChannelKind;
        use beam_core::v2::server::V2ServerConfig;

        async fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
            for _ in 0..200 {
                if condition() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            false
        }

        let (cert, key) =
            beam_core::v2::tls::generate_self_signed("whatsapp.net").expect("certificate");
        let server_tls =
            beam_core::v2::tls::build_server_config(cert.clone(), key).expect("server TLS");
        let client_tls = beam_core::v2::tls::build_client_config_pinned(cert).expect("client TLS");
        let mut key_bytes = [0u8; 32];
        for (index, byte) in key_bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index + 1).expect("key byte");
        }
        let identity_key = zeroize::Zeroizing::new(key_bytes);
        let identities = IdentityStore::from_identities(vec![UserIdentity {
            name: "phone".to_owned(),
            key: identity_key.clone(),
        }])
        .expect("identity store");
        let mut server_config = V2ServerConfig::new(server_tls, Arc::new(identities));
        server_config.handshake_timeout = Duration::from_secs(2);
        server_config.idle_timeout = Duration::from_secs(5);
        let server_config = Arc::new(server_config);
        let client_config = V2ClientConfig::new(client_tls, "whatsapp.net", identity_key);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let preauth = Arc::new(IpLimiter::new(4, 4));
        let authenticated = Arc::new(Semaphore::new(1));
        let metrics = Arc::new(beam_core::metrics::Metrics::default());
        let accept_task = {
            let preauth = Arc::clone(&preauth);
            let authenticated = Arc::clone(&authenticated);
            let metrics = Arc::clone(&metrics);
            let server_config = Arc::clone(&server_config);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        break;
                    };
                    let Ok(preauth_permit) = preauth.try_acquire(peer.ip()) else {
                        continue;
                    };
                    tokio::spawn(serve_v2_connection(
                        stream,
                        Arc::clone(&server_config),
                        peer,
                        Arc::clone(&authenticated),
                        Arc::clone(&metrics),
                        preauth_permit,
                    ));
                }
            })
        };

        // An unauthenticated connection holds only a pre-auth permit.
        let raw = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect raw TCP");
        assert!(
            wait_for(|| preauth.available_permits() == 3).await,
            "accept must take one pre-auth permit"
        );
        assert_eq!(
            authenticated.available_permits(),
            1,
            "unauthenticated handshake must not consume an authenticated permit"
        );
        drop(raw);
        assert!(
            wait_for(|| preauth.available_permits() == 4).await,
            "failed unauthenticated handshake must release its pre-auth permit"
        );

        let session = tokio::time::timeout(
            Duration::from_secs(2),
            V2Session::connect(addr, &client_config, ChannelKind::Control),
        )
        .await
        .expect("first authentication must not hang")
        .expect("first authenticated session");
        assert_eq!(
            authenticated.available_permits(),
            0,
            "authenticated session must hold the global permit"
        );
        assert_eq!(
            preauth.available_permits(),
            4,
            "authentication must release the pre-auth permit"
        );

        let second = tokio::time::timeout(
            Duration::from_secs(2),
            V2Session::connect(addr, &client_config, ChannelKind::Control),
        )
        .await
        .expect("over-limit authentication must not hang");
        assert!(
            second.is_err(),
            "over-limit authenticated connection must be rejected"
        );
        assert!(
            wait_for(|| metrics.snapshot().connection_limited == 1).await,
            "limit rejection must be counted"
        );
        assert!(
            wait_for(|| preauth.available_permits() == 4).await,
            "limit rejection must not leak its pre-auth permit"
        );
        assert_eq!(authenticated.available_permits(), 0);

        drop(session);
        assert!(
            wait_for(|| authenticated.available_permits() == 1).await,
            "closing the session must release the authenticated permit"
        );
        accept_task.abort();
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn accepted_socket_sets_nodelay_and_user_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let client_fut = tokio::net::TcpStream::connect(addr);
        let (accept_res, connect_res) = tokio::join!(listener.accept(), client_fut);
        let (server_stream, peer) = accept_res.expect("accept");
        let _client_stream = connect_res.expect("connect");

        configure_accepted_socket(&server_stream, peer);

        assert!(
            server_stream.nodelay().expect("read TCP_NODELAY"),
            "accepted client socket must enable TCP_NODELAY"
        );
        assert_eq!(
            beam_sys::get_tcp_user_timeout(server_stream.as_raw_fd())
                .expect("read TCP_USER_TIMEOUT"),
            CLIENT_TCP_USER_TIMEOUT,
            "accepted client socket must bound unacked writes with TCP_USER_TIMEOUT"
        );
        assert!(
            !beam_sys::get_tcp_keepalive(server_stream.as_raw_fd()).expect("read SO_KEEPALIVE"),
            "accepted client socket must leave SO_KEEPALIVE disabled for mobile Doze"
        );
    }
}
