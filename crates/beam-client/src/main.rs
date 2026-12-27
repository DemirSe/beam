#![forbid(unsafe_code)]

//! `beam-client`: lightweight, single-purpose VLESS + REALITY + Vision + XUDP
//! TUN client for `beam`.
//!
//! Linux opens the TUN device directly. Windows runs the same engine from the
//! `BeamClient` service (`--service`) or a foreground console, and imports a
//! `vless://` link from stdin so the link never appears in a process listing.

mod config;
#[allow(dead_code)]
mod debug_window;
#[cfg(target_os = "linux")]
mod health;
// Shared by `health` (Linux) and `win_health`: thresholds, state tokens, and
// pure probe/backoff decisions, unit-tested on every host.
mod health_shared;
#[allow(dead_code)]
mod ipc_protocol;
#[cfg(target_os = "linux")]
mod linux_tun;
// Cross-platform on purpose: the `vless://` import, named-pipe message parsing,
// and health/route decision logic are pure Rust, so their unit tests run on
// Linux CI too.
#[allow(dead_code)]
mod settings;
mod v2_probe;
#[cfg_attr(not(windows), allow(dead_code))]
mod win_health;
#[cfg_attr(not(windows), allow(dead_code))]
mod win_ipc;
mod win_routes;
#[cfg(windows)]
mod win_service;
#[cfg_attr(not(windows), allow(dead_code))]
mod win_tun;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use beam_tun::{
    ProxyTcpStack, TunTransport, TunnelActivity, V2EngineConfig,
    run_tun_engine_with_activity_and_transport,
};
#[cfg(target_os = "linux")]
use tokio::sync::watch;
#[cfg(target_os = "linux")]
use tracing::warn;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::config::{ClientFileConfig, ValidatedConfig};
#[cfg(target_os = "linux")]
use crate::health::{DEFAULT_STATUS_PATH, spawn_network_monitor};
#[cfg(target_os = "linux")]
use crate::linux_tun::{AsyncLinuxTun, LinuxRouteGuard, cleanup_persisted_routes};

#[cfg(target_os = "linux")]
const DEFAULT_CONFIG_PATH: &str = "/etc/beam/client.toml";

/// Longest config or imported `vless://`/`beam2://` link `--import-link` accepts from disk/stdin.
#[cfg(windows)]
const MAX_IMPORT_BYTES: u64 = 256 * 1024;

/// Largest `beam-client.log` before the service moves it to `.1`.
#[cfg(windows)]
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

struct CliArgs {
    config_path: PathBuf,
    check_only: bool,
    cleanup_routes: bool,
    probe_v2: bool,
    show_version: bool,
    #[cfg(windows)]
    service: bool,
    #[cfg(windows)]
    import_link: bool,
}

/// `%ProgramData%\beam`, the Windows install and state directory.
#[cfg(windows)]
fn windows_data_dir() -> PathBuf {
    match std::env::var_os("ProgramData") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("beam"),
        _ => PathBuf::from(r"C:\ProgramData\beam"),
    }
}

#[cfg(windows)]
fn default_config_path() -> PathBuf {
    windows_data_dir().join("client.toml")
}

#[cfg(target_os = "linux")]
fn default_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

/// Exclusion-route state file removed by `--cleanup-routes`.
#[cfg(target_os = "linux")]
fn routes_state_path() -> PathBuf {
    PathBuf::from(crate::linux_tun::DEFAULT_ROUTES_STATE_PATH)
}

#[cfg(windows)]
fn routes_state_path() -> PathBuf {
    windows_data_dir().join("routes.state")
}

#[cfg(target_os = "linux")]
fn cleanup_routes_file(path: &Path) -> std::io::Result<usize> {
    cleanup_persisted_routes(path)
}

#[cfg(windows)]
fn cleanup_routes_file(path: &Path) -> std::io::Result<usize> {
    win_routes::cleanup_persisted_routes(path)
}

fn parse_args() -> Result<CliArgs, String> {
    parse_args_from(std::env::args_os().skip(1), &default_config_path())
}

fn parse_args_from(
    args: impl Iterator<Item = std::ffi::OsString>,
    default_path: &Path,
) -> Result<CliArgs, String> {
    let mut args = args;
    let mut config_path = default_path.to_path_buf();
    let mut config_explicit = false;
    let mut check_only = false;
    let mut cleanup_routes = false;
    let mut probe_v2 = false;
    let mut show_version = false;
    #[cfg(windows)]
    let mut service = false;
    #[cfg(windows)]
    let mut import_link = false;

    while let Some(raw) = args.next() {
        // `args_os` never panics on non-UTF-8 argv; surface it as the usual
        // exit-2 usage error instead.
        let arg = raw
            .to_str()
            .ok_or_else(|| format!("invalid non-UTF-8 argument: {}", raw.to_string_lossy()))?;
        match arg {
            "-c" | "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("missing path argument after {arg}"))?;
                let value = value.to_str().ok_or_else(|| {
                    format!("invalid non-UTF-8 argument: {}", value.to_string_lossy())
                })?;
                config_path = PathBuf::from(value);
                config_explicit = true;
            }
            "--check" => check_only = true,
            "--cleanup-routes" => cleanup_routes = true,
            "--probe-v2" => probe_v2 = true,
            "-V" | "--version" => show_version = true,
            #[cfg(windows)]
            "--service" => service = true,
            #[cfg(windows)]
            "--import-link" => import_link = true,
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    // Cleanup always targets the fixed default `routes.state` and never
    // loads the config, so combining it with `--check`, `--version`, a
    // custom `-c`, `--service`, or `--import-link` would silently
    // precedence-skip the cleanup (dispatch checks those first) or delete
    // live routes instead of validating.
    if cleanup_routes && check_only {
        return Err("--cleanup-routes cannot be combined with --check".into());
    }
    if cleanup_routes && show_version {
        return Err("--cleanup-routes cannot be combined with --version".into());
    }
    if cleanup_routes && probe_v2 {
        return Err("--cleanup-routes cannot be combined with --probe-v2".into());
    }
    if cleanup_routes && config_explicit && config_path != default_path {
        return Err("--cleanup-routes cannot be combined with a non-default -c".into());
    }
    #[cfg(windows)]
    if cleanup_routes && service {
        return Err("--cleanup-routes cannot be combined with --service".into());
    }
    #[cfg(windows)]
    if cleanup_routes && import_link {
        return Err("--cleanup-routes cannot be combined with --import-link".into());
    }

    Ok(CliArgs {
        config_path,
        check_only,
        cleanup_routes,
        probe_v2,
        show_version,
        #[cfg(windows)]
        service,
        #[cfg(windows)]
        import_link,
    })
}

#[cfg(target_os = "linux")]
fn print_help() {
    println!(
        "Usage: beam-client [-c|--config PATH] [--check] [--cleanup-routes] [--probe-v2] [--version]\n\n\
         Options:\n  \
           -c, --config PATH  Path to client TOML config (default: {DEFAULT_CONFIG_PATH})\n  \
           --check            Validate config and exit without opening TUN\n  \
           --cleanup-routes   Remove any orphaned exclusion routes recorded in {}\n  \
           --probe-v2         Read one beam2:// link from stdin and print probe JSON\n  \
           -V, --version      Print version and exit",
        routes_state_path().display()
    );
}

#[cfg(windows)]
fn print_help() {
    println!(
        "Usage: beam-client [-c|--config PATH] [--service] [--import-link] [--check] [--cleanup-routes] [--probe-v2] [--version]\n\n\
         Options:\n  \
           -c, --config PATH  Path to client TOML config (default: {})\n  \
           --service          Run as the BeamClient Windows service (logs to beam-client.log)\n  \
           --import-link      Read one vless:// or beam2:// link from stdin and update the config\n  \
           --check            Validate config and exit without opening the tunnel\n  \
           --cleanup-routes   Remove any orphaned exclusion routes recorded in {}\n  \
           --probe-v2         Read one beam2:// link from stdin and print probe JSON\n  \
           -V, --version      Print version and exit",
        default_config_path().display(),
        routes_state_path().display()
    );
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(cli) => cli,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    if cli.show_version {
        println!(
            "beam-client {} ({})",
            env!("CARGO_PKG_VERSION"),
            env!("BEAM_GIT_HASH")
        );
        return ExitCode::SUCCESS;
    }

    if cli.probe_v2 {
        return v2_probe::run();
    }

    #[cfg(windows)]
    if cli.import_link {
        return import_link_from_stdin(&cli.config_path);
    }

    #[cfg(windows)]
    if cli.service {
        return run_service(&cli.config_path);
    }

    if cli.cleanup_routes {
        let path = routes_state_path();
        return match cleanup_routes_file(&path) {
            Ok(_) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("route cleanup error ({}): {err}", path.display());
                ExitCode::from(1)
            }
        };
    }

    // Bounded: a hostname `server.address` resolves through the OS
    // resolver with no deadline of its own, so `--check` and startup
    // abandon the wait at `HOSTNAME_RESOLUTION_DEADLINE`.
    let validated = match ClientFileConfig::load_bounded(&cli.config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("config error ({}): {err}", cli.config_path.display());
            return ExitCode::from(1);
        }
    };

    if cli.check_only {
        println!(
            "OK: config valid (tun={}, mtu={}, server={}, reject_quic={})",
            validated.tun_name,
            validated.mtu,
            validated.engine.client.server_addr,
            validated.engine.route.reject_quic
        );
        println!("{}", describe_dns(&validated.engine.dns));
        // A global systemd-resolved drop-in that sets `DNS=` and `Domains=~.`
        // is also queried, so an operator sees it before the service starts
        // and not only in the journal. The gate mirrors the setup path: no
        // per-link DNS peer, no warning.
        #[cfg(target_os = "linux")]
        if let Some(warning) = linux_tun::resolved_global_dns_warning_default(
            validated.auto_route && validated.tun_dns_peer.is_some(),
        ) {
            println!("{warning}");
        }
        return ExitCode::SUCCESS;
    }

    run_foreground(&cli, validated)
}

/// One-line DNS summary for `--check` (never prints query data or secrets).
fn describe_dns(dns: &Option<beam_tun::DnsConfig>) -> String {
    match dns {
        Some(cfg) => format!(
            "DNS: enabled (upstream={} kind={}, cache_size={})",
            cfg.upstream,
            cfg.upstream.kind(),
            cfg.cache_size
        ),
        None => "DNS: disabled".to_owned(),
    }
}

#[cfg(target_os = "linux")]
fn run_foreground(_cli: &CliArgs, validated: ValidatedConfig) -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(validated.log_level.as_str()));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize Tokio runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let result = runtime.block_on(run_client(validated));
    // Dropping the runtime waits unbounded for blocking tasks (route
    // reconciles); bound it so shutdown stays inside the systemd stop window
    // even when a reconcile is stuck in `ip` calls.
    runtime.shutdown_timeout(Duration::from_secs(5));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "beam-client exited with error");
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn run_foreground(cli: &CliArgs, validated: ValidatedConfig) -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(validated.log_level.as_str()));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    info!(tun = %validated.tun_name, "starting beam-client console");
    match win_service::run_windows_console(&cli.config_path, &windows_data_dir()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "beam-client exited with error");
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn run_service(config_path: &Path) -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    init_file_logging();
    match win_service::run_windows_service(config_path, &windows_data_dir()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "beam-client service exited with error");
            ExitCode::from(1)
        }
    }
}

/// Starts the service log at `%ProgramData%\beam\beam-client.log`.
///
/// A missing or unwritable log file only costs diagnostics, so the service
/// keeps running with the tracing subscriber default instead of failing.
#[cfg(windows)]
fn init_file_logging() {
    let data_dir = windows_data_dir();
    let log_path = data_dir.join("beam-client.log");
    let _ = std::fs::create_dir_all(&data_dir);
    rotate_log(&log_path);
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path);
    let mut filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Floor this crate at warn in the service log: config-load warnings are
    // security-relevant (sample credentials) and SCM has no console for the
    // eprintln! copies, so RUST_LOG=error must not filter them out.
    if let Ok(directive) = "beam_client=warn".parse() {
        filter = filter.add_directive(directive);
    }
    match opened {
        Ok(file) => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(file)
                .init();
            info!(log = %log_path.display(), "starting beam-client service");
        }
        Err(err) => {
            eprintln!("warning: cannot open {}: {err}", log_path.display());
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }
}

/// Moves a full `beam-client.log` to `beam-client.log.1`.
///
/// shortcut: rotation runs at service start, add a size-checking writer if a
/// single service run can exceed `MAX_LOG_BYTES`.
#[cfg(windows)]
fn rotate_log(path: &Path) {
    let full = std::fs::metadata(path).is_ok_and(|meta| meta.len() >= MAX_LOG_BYTES);
    if !full {
        return;
    }
    let rotated = path.with_extension("log.1");
    let _ = std::fs::remove_file(&rotated);
    let _ = std::fs::rename(path, &rotated);
}

/// Imports one `vless://` or `beam2://` link from stdin into the config.
///
/// The link arrives on stdin, never argv, so it cannot leak through a process
/// listing. Nothing prints the link, the UUID, or the key: success prints only
/// the public `host:port` the link points at.
#[cfg(windows)]
fn import_link_from_stdin(config_path: &Path) -> ExitCode {
    let link = match read_bounded(&mut std::io::stdin().lock()) {
        Ok(link) => link,
        Err(err) => {
            eprintln!("import error: cannot read link from stdin: {err}");
            return ExitCode::from(1);
        }
    };
    // Stdin from `echo` or a pipe carries a trailing newline, and a CRLF line
    // ending must not reach the link parser.
    let link = link.trim();
    if link.is_empty() {
        eprintln!("import error: no vless:// or beam2:// link on stdin");
        return ExitCode::from(1);
    }
    // A fresh install may have no config yet; the importer starts from empty.
    let existing = match std::fs::File::open(config_path) {
        Ok(mut file) => match read_bounded(&mut file) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("import error: cannot read {}: {err}", config_path.display());
                return ExitCode::from(1);
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => {
            eprintln!("import error: cannot read {}: {err}", config_path.display());
            return ExitCode::from(1);
        }
    };
    let updated = match win_ipc::import_vless_link_to_toml(link, &existing) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("import error: {err}");
            return ExitCode::from(1);
        }
    };
    let server = match ClientFileConfig::parse_and_validate_bounded(&updated) {
        Ok(cfg) => cfg.engine.client.server_addr,
        Err(err) => {
            eprintln!("import error: imported config does not validate: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = win_ipc::write_config_atomic(config_path, &updated) {
        eprintln!(
            "import error: cannot write {}: {err}",
            config_path.display()
        );
        return ExitCode::from(1);
    }
    println!("OK server={server}");
    ExitCode::SUCCESS
}

/// Reads at most `MAX_IMPORT_BYTES + 1` bytes so a hostile config or link
/// cannot exhaust memory, and rejects an over-long or non-UTF-8 payload.
#[cfg(windows)]
fn read_bounded(reader: &mut impl std::io::Read) -> std::io::Result<String> {
    beam_core::bounded_read::read_bounded_text_from(
        reader.by_ref(),
        MAX_IMPORT_BYTES,
        "payload is larger than the 256 KiB bound",
    )
}

/// Runs the Linux TUN engine in the foreground.
#[cfg(target_os = "linux")]
async fn run_client(mut cfg: ValidatedConfig) -> Result<(), Box<dyn std::error::Error>> {
    let transport = match cfg.v2.take() {
        Some(v2) => TunTransport::v2(V2EngineConfig::new(v2.client, v2.server_candidates)),
        None => TunTransport::V1,
    };
    let server_ips = transport.server_candidate_ips(&cfg.engine.client);
    let server_candidates = transport.server_candidates(&cfg.engine.client);
    cfg.engine.route.exclude_ips = server_ips.clone().into();

    let tun = AsyncLinuxTun::open(&cfg.tun_name, cfg.mtu)?;
    let actual_name = tun.name().to_owned();
    info!(ifname = %actual_name, mtu = cfg.mtu, "opened Linux TUN device");

    let routes = Arc::new(Mutex::new(LinuxRouteGuard::setup_with_bypass_cidrs(
        &actual_name,
        &cfg.tun_cidr,
        cfg.mtu,
        cfg.auto_route,
        server_ips,
        &cfg.bypass_cidrs,
        cfg.tun_dns_peer,
    )?));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (network_reset_tx, network_reset_rx) = watch::channel(0u64);
    cfg.engine.network_reset = Some(network_reset_rx);

    let activity = Arc::new(TunnelActivity::new());

    let mut monitor_handle = spawn_network_monitor(
        actual_name.clone(),
        server_candidates,
        cfg.auto_route,
        Arc::clone(&routes),
        Arc::clone(&activity),
        network_reset_tx,
        shutdown_rx.clone(),
        PathBuf::from(DEFAULT_STATUS_PATH),
    );

    let signal_shutdown_tx = shutdown_tx.clone();
    let signal_handle = tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = ctrl_c => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        info!("shutdown signal received");
        let _ = signal_shutdown_tx.send(true);
    });

    let stack = ProxyTcpStack::new(cfg.tcp_stack);
    let res = run_tun_engine_with_activity_and_transport(
        tun,
        stack,
        cfg.engine,
        transport,
        shutdown_rx,
        Some(activity),
    )
    .await;
    let _ = shutdown_tx.send(true);
    signal_handle.abort();
    if tokio::time::timeout(Duration::from_secs(5), &mut monitor_handle)
        .await
        .is_err()
    {
        monitor_handle.abort();
        warn!("network monitor did not exit within 5s shutdown bound");
    }
    res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn parse(args: &[&str]) -> Result<CliArgs, String> {
        parse_args_from(
            args.iter().map(OsString::from),
            &PathBuf::from("/etc/beam/client.toml"),
        )
    }

    #[test]
    fn cleanup_routes_rejects_check_and_custom_config() {
        assert!(parse(&["--cleanup-routes"]).is_ok());
        assert!(parse(&["--cleanup-routes", "--check"]).is_err());
        assert!(parse(&["--check", "--cleanup-routes"]).is_err());
        assert!(parse(&["--cleanup-routes", "-c", "/tmp/test.toml"]).is_err());
        assert!(parse(&["-c", "/tmp/test.toml", "--cleanup-routes"]).is_err());
        assert!(parse(&["--cleanup-routes", "-c", "/etc/beam/client.toml"]).is_ok());
        assert!(parse(&["--cleanup-routes", "--version"]).is_err());
        assert!(parse(&["--version", "--cleanup-routes"]).is_err());
        assert!(parse(&["--cleanup-routes", "-V"]).is_err());
        assert!(parse(&["-V", "--cleanup-routes"]).is_err());
        assert!(parse(&["--version"]).is_ok());
    }

    #[test]
    fn probe_v2_flag_parses_and_rejects_cleanup_combination() {
        assert!(parse(&["--probe-v2"]).is_ok_and(|cli| cli.probe_v2 && !cli.check_only));
        assert!(parse(&["--probe-v2", "--check"]).is_ok());
        assert!(parse(&["--cleanup-routes", "--probe-v2"]).is_err());
        assert!(parse(&["--probe-v2", "--cleanup-routes"]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_routes_rejects_service_and_import_link() {
        assert!(parse(&["--service"]).is_ok());
        assert!(parse(&["--import-link"]).is_ok());
        assert!(parse(&["--cleanup-routes", "--service"]).is_err());
        assert!(parse(&["--service", "--cleanup-routes"]).is_err());
        assert!(parse(&["--cleanup-routes", "--import-link"]).is_err());
        assert!(parse(&["--import-link", "--cleanup-routes"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_argument_is_an_error_not_a_panic() {
        use std::os::unix::ffi::OsStringExt as _;
        let bad = OsString::from_vec(vec![0xff]);
        assert!(
            parse_args_from(
                std::iter::once(bad),
                &PathBuf::from("/etc/beam/client.toml"),
            )
            .is_err()
        );
    }
}
