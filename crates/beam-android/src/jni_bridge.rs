//! The JNI entrypoints of `com.beam.android.vpn.BeamNativeBridge`,
//! including `nativeUpdateServerIps` (candidate-only update).
//!
//! Every exported function is a thin, panic-guarded wrapper: it converts JNI
//! arguments, calls safe crate code, and maps failures to a Java
//! `IllegalStateException` with a message that never contains a link, UUID, or
//! key. No raw pointer arithmetic and no other `unsafe` lives here.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use beam_core::client::SocketProtector;
use beam_sys::{CachedProtect, LinuxTun};
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};

use crate::config::{AndroidEngineConfig, parse_vless_link_json};
use crate::engine::{AndroidEngine, AndroidEngineStart, STATE_DISCONNECTED, StateCallback};

/// Started engines by handle. `BTreeMap::new` is `const`, so the registry needs
/// no lazy initialisation and no allocation until the first start.
static ENGINES: Mutex<BTreeMap<i64, Arc<AndroidEngine>>> = Mutex::new(BTreeMap::new());
/// Next positive handle. `0` is reserved for "start failed".
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
/// Maximum live engines. Legitimate live count reaches 9 (8 pending releases
/// plus 1 active), so 16 leaves bounded headroom above that maximum.
const MAX_LIVE_ENGINES: usize = 16;
/// Longest accepted `nativeStart` config JSON. The server config cap is
/// 256 KiB; a mobile config (link and scalars) fits in a few
/// KiB, so the same cap bounds the serde allocation before parsing.
const MAX_CONFIG_JSON_BYTES: usize = 256 * 1024;

/// Label of the descriptor that `VpnService.Builder` already attached. The
/// kernel name is fixed before `detachFd()`, so it cannot be set here.
const DETACHED_TUN_NAME: &str = "tun0";

/// Telemetry that a stale or unknown handle reports: disconnected, key set
/// identical to the live `telemetry_json()` (every additive field at 0, so
/// the idle and live payloads stay shape-compatible). Byte counts and RTT
/// stay `null` because nothing was measured.
const IDLE_TELEMETRY_JSON: &str = "{\"active_tcp_flows\":0,\"active_udp_sessions\":0,\
\"bytes_tx\":null,\"bytes_rx\":null,\"dial_failures\":0,\"drops\":0,\"last_rtt_ms\":null,\
\"state\":0,\"consecutive_dial_failures\":0,\"tcp_limit_drops\":0,\
\"dial_throttled_drops\":0,\"tun_tx_full_drops\":0,\"udp_drops\":0,\"pool_hits\":0,\
\"pool_misses\":0,\"warm_attempted\":0,\"warm_spawned\":0,\"warm_consumed\":0,\
\"warm_wasted\":0,\"pool_late_failures\":0}";

fn registry() -> std::sync::MutexGuard<'static, BTreeMap<i64, Arc<AndroidEngine>>> {
    ENGINES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Registers a started engine and returns its positive handle, or `0` when the
/// handle space is exhausted or the registry is at `MAX_LIVE_ENGINES` (the
/// rejected engine is dropped, which closes its TUN fd).
pub(crate) fn register(engine: AndroidEngine) -> i64 {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if handle <= 0 {
        drop(engine);
        return 0;
    }
    {
        let mut engines = registry();
        if engines.len() < MAX_LIVE_ENGINES {
            engines.insert(handle, Arc::new(engine));
            return handle;
        }
    }
    // The registry lock is released here: `Drop` calls `stop()`, which must
    // never run under the lock.
    drop(engine);
    0
}

/// Removes an engine handle so its caller can stop it outside the lock.
pub(crate) fn take(handle: i64) -> Option<Arc<AndroidEngine>> {
    registry().remove(&handle)
}

/// Clones the engine for a handle, so no Java callback runs under the lock.
fn find(handle: i64) -> Option<Arc<AndroidEngine>> {
    registry().get(&handle).map(Arc::clone)
}

/// Cached JNI references of the `VpnService` and the optional state listener.
struct JavaBridge {
    vm: JavaVM,
    // No separate `vpn_service` field: `CachedProtect` owns a clone of the
    // service's `GlobalRef`, so the receiver `protect` invokes on cannot
    // diverge from the object the method id was resolved on.
    protect_method: CachedProtect,
    listener: Option<GlobalRef>,
}

impl JavaBridge {
    fn new(
        env: &mut JNIEnv,
        vpn_service: &JObject,
        listener: &JObject,
    ) -> Result<Self, &'static str> {
        if vpn_service.as_raw().is_null() {
            return Err("vpnService must not be null");
        }
        let vm = env.get_java_vm().map_err(|_| "JavaVM unavailable")?;
        let vpn_service = env
            .new_global_ref(vpn_service)
            .map_err(|_| "vpnService reference rejected")?;
        // Resolve `protect(int)` once here: the id is VM-global, so every
        // upstream dial reuses it instead of a name/signature lookup. The
        // cache keeps a clone of `vpn_service`'s global reference (see
        // `CachedProtect`), so it owns the receiver for its whole lifetime.
        // The `unsafe` call itself lives in `beam_sys`; this bridge stays safe.
        let protect_method = CachedProtect::lookup(env, &vpn_service)
            .map_err(|_| "protect method lookup rejected")?;
        let listener = if listener.as_raw().is_null() {
            None
        } else {
            Some(
                env.new_global_ref(listener)
                    .map_err(|_| "state listener reference rejected")?,
            )
        };
        Ok(Self {
            vm,
            protect_method,
            listener,
        })
    }

    /// `VpnService.protect(fd)`, called from Tokio worker threads.
    ///
    /// The attach is permanent: it happens once per upstream socket dial, not
    /// per packet, and the JVM auto-detaches the thread when it exits. Tokio
    /// workers exit with the runtime at `stop()`, so no attachment leaks.
    fn protect(&self, fd: jint) -> io::Result<()> {
        let mut env = self
            .vm
            .attach_current_thread_permanently()
            .map_err(jni_to_io)?;
        let protected = self.protect_method.call(&mut env, fd).unwrap_or(false);
        if protected {
            Ok(())
        } else {
            let _ = env.exception_clear();
            Err(io::Error::other(
                "VpnService.protect rejected the upstream socket",
            ))
        }
    }

    fn notify_state(&self, state: u8, detail: &str) {
        let Some(listener) = self.listener.as_ref() else {
            return;
        };
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        let Ok(text) = env.new_string(detail) else {
            let _ = env.exception_clear();
            return;
        };
        let args = [JValue::Int(jint::from(state)), JValue::Object(&text)];
        if env
            .call_method(
                listener.as_obj(),
                "onNativeStateChanged",
                "(ILjava/lang/String;)V",
                &args,
            )
            .is_err()
        {
            let _ = env.exception_clear();
        }
    }

    fn socket_protector(bridge: &Arc<Self>) -> SocketProtector {
        let bridge = Arc::clone(bridge);
        Arc::new(move |fd| bridge.protect(fd))
    }

    fn state_callback(bridge: &Arc<Self>) -> StateCallback {
        let bridge = Arc::clone(bridge);
        Arc::new(move |state, detail| bridge.notify_state(state, detail))
    }
}

fn jni_to_io(error: jni::errors::Error) -> io::Error {
    io::Error::other(format!("JNI call failed: {error}"))
}

fn throw_illegal_state(env: &mut JNIEnv, message: &str) {
    if env
        .throw_new("java/lang/IllegalStateException", message)
        .is_err()
    {
        let _ = env.exception_clear();
    }
}

/// Claims the detached descriptor and maps a rejection to the message
/// `nativeStart` throws.
///
/// Split from [`start_engine`] so the documented rejection is testable without a
/// `JNIEnv`, which only a running JVM can provide.
fn claim_tun(tun_fd: jint) -> Result<LinuxTun, String> {
    LinuxTun::from_detached_fd(tun_fd, DETACHED_TUN_NAME)
        .map_err(|error| format!("TUN descriptor rejected: {error}"))
}

/// Parses the `nativeStart` config JSON behind a size bound, so an
/// oversized payload is refused before serde allocates from it. The
/// rejection messages name no config content.
fn parse_config_json(raw: &str) -> Result<AndroidEngineConfig, String> {
    if raw.len() > MAX_CONFIG_JSON_BYTES {
        return Err("config JSON exceeds the size limit".to_owned());
    }
    serde_json::from_str(raw).map_err(|error| {
        tracing::warn!(
            kind = ?error.classify(),
            line = error.line(),
            column = error.column(),
            "android config JSON rejected"
        );
        "config JSON rejected".to_owned()
    })
}

fn start_engine(
    env: &mut JNIEnv,
    tun_fd: jint,
    config_json: &JString,
    vpn_service: &JObject,
    listener: &JObject,
) -> Result<jlong, String> {
    // Claim the descriptor before any other work: `LinuxTun` owns it from here,
    // so every `?` below closes the fd that `detachFd()` handed over.
    let tun = claim_tun(tun_fd)?;
    // `get_string` on a null ref is not a defined JNI call; reject it here
    // (the claimed descriptor closes as `tun` drops on return).
    if config_json.as_raw().is_null() {
        return Err("config JSON is not readable".to_owned());
    }
    let raw: String = env
        .get_string(config_json)
        .map_err(|_| "config JSON is not readable".to_owned())?
        .into();
    let config = parse_config_json(&raw)?;
    crate::init_logging(&config.log_level);

    let bridge = Arc::new(JavaBridge::new(env, vpn_service, listener)?);
    let engine = AndroidEngine::start(AndroidEngineStart {
        tun,
        config,
        socket_protector: Some(JavaBridge::socket_protector(&bridge)),
        on_state: Some(JavaBridge::state_callback(&bridge)),
    })
    .map_err(|error| format!("engine start failed: {error}"))?;

    let handle = register(engine);
    if handle <= 0 {
        return Err("engine registry full or handle space exhausted".to_owned());
    }
    tracing::info!(handle, "android engine started");
    Ok(handle)
}

/// Starts the engine for a detached `VpnService` TUN descriptor.
///
/// Returns a positive handle, or `0` after throwing
/// `java/lang/IllegalStateException`.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv` for the current thread and with
/// arguments that match `BeamNativeBridge.nativeStart`. `tunFd` came from
/// `ParcelFileDescriptor.detachFd()`, so this function becomes its only owner
/// and closes it on every error path.
// SAFETY: The JVM passes a valid `JNIEnv`/class and valid refs for the args
// (`config_json` may be null and is rejected before use); after
// `detachFd()`, `tunFd` is solely owned by this call on every path.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    tun_fd: jint,
    config_json: JString<'local>,
    vpn_service: JObject<'local>,
    listener: JObject<'local>,
) -> jlong {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match start_engine(&mut env, tun_fd, &config_json, &vpn_service, &listener) {
            Ok(handle) => handle,
            Err(message) => {
                throw_illegal_state(&mut env, &message);
                0
            }
        }
    }));
    match outcome {
        Ok(handle) => handle,
        Err(_) => {
            throw_illegal_state(&mut env, "beam engine panicked during start");
            0
        }
    }
}

/// Stops and forgets the engine behind `handle`.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known.
// SAFETY: The JVM passes a valid `JNIEnv`; `handle` may be unknown or stale
// and is used only for a registry lookup.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeStop<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(engine) = take(handle) {
            engine.stop();
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked during stop");
    }
}

/// Updates whether the screen is interactive (`ACTION_SCREEN_ON` /
/// `ACTION_SCREEN_OFF`) so speculative pool pre-warming pauses while the screen
/// is off without disturbing open push/notification connections.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known.
// SAFETY: The JVM calls this with a valid `JNIEnv`; `handle` need not be
// known, and the body only updates the found engine's interactive state.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeSetInteractive<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
    interactive: jboolean,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(engine) = find(handle) {
            engine.set_interactive(interactive != 0);
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked on interactive toggle");
    }
}

/// Updates whether battery-saver mode is active (`ACTION_POWER_SAVE_MODE_CHANGED`)
/// so speculative pool pre-warming pauses without disturbing open connections.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known.
// SAFETY: The JVM calls this with a valid `JNIEnv`; `handle` need not be
// known, and the body only updates the found engine's battery-saver state.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeSetBatterySaver<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
    battery_saver: jboolean,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(engine) = find(handle) {
            engine.set_battery_saver(battery_saver != 0);
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked on battery saver toggle");
    }
}

/// Signals a network switch, so the engine resets flows and DNS state.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known.
// SAFETY: The JVM passes a valid `JNIEnv`; `handle` may be unknown or stale
// and is used only for a registry lookup.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeNotifyNetworkChange<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(engine) = find(handle) {
            engine.notify_network_change();
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked on network change");
    }
}

/// Signals a network switch with an optional freshly resolved server IP (for
/// hostname profiles transitioning across IPv4/IPv6/NAT64 networks).
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known and
/// `server_ip` may be `null`.
// SAFETY: The JVM passes a valid `JNIEnv` and valid refs; `handle` may be
// unknown or stale (registry lookup only), and `server_ip` may be null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeNotifyNetworkChangeWithServerIp<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
    server_ip: JString<'local>,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let updated_ip: Option<String> = if server_ip.as_raw().is_null() {
            None
        } else {
            match env.get_string(&server_ip) {
                Ok(text) => Some(text.into()),
                Err(_) => {
                    let _ = env.exception_clear();
                    None
                }
            }
        };
        if let Some(engine) = find(handle) {
            engine.notify_network_change_with_server_ip(updated_ip.as_deref());
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked on network change");
    }
}

/// Signals a network switch with a comma-separated list of freshly
/// resolved server IPs (`2001:db8::1,203.0.113.7`), for hostname profiles
/// whose re-resolution returns more than the single primary address.
///
/// # Safety
///
/// The JVM passes a valid `JNIEnv` and valid refs; `handle` may be unknown or
/// stale (registry lookup only), and `server_ips` may be null.
// SAFETY: The JVM passes a valid `JNIEnv` and valid refs; `handle` may be
// unknown or stale (registry lookup only), and `server_ips` may be null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeNotifyNetworkChangeWithServerIps<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
    server_ips: JString<'local>,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let updated_ips: Option<String> = if server_ips.as_raw().is_null() {
            None
        } else {
            match env.get_string(&server_ips) {
                Ok(text) => Some(text.into()),
                Err(_) => {
                    let _ = env.exception_clear();
                    None
                }
            }
        };
        if let Some(engine) = find(handle) {
            engine.notify_network_change_with_server_ips(updated_ips.as_deref());
        }
    }));
    if outcome.is_err() {
        throw_illegal_state(&mut env, "beam engine panicked on network change");
    }
}

/// Updates the server dial candidates from a comma-separated IP list
/// (`2001:db8::1,203.0.113.7`) WITHOUT resetting flows: bumps only the
/// candidate epoch. Used for post-handover re-resolution so it cannot
/// fire a second RST wave after the path-change reset. Returns `JNI_TRUE`
/// when `handle` named a live engine, `JNI_FALSE` for an unknown handle
/// or a panicked update.
///
/// # Safety
///
/// The JVM passes a valid `JNIEnv` and valid refs; `handle` may be unknown or
/// stale (registry lookup only), and `server_ips` may be null.
// SAFETY: The JVM passes a valid `JNIEnv` and valid refs; `handle` may be
// unknown or stale (registry lookup only), and `server_ips` may be null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeUpdateServerIps<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
    server_ips: JString<'local>,
) -> jboolean {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let updated_ips: Option<String> = if server_ips.as_raw().is_null() {
            None
        } else {
            match env.get_string(&server_ips) {
                Ok(text) => Some(text.into()),
                Err(_) => {
                    let _ = env.exception_clear();
                    tracing::warn!("nativeUpdateServerIps failed to read server_ips string");
                    return jni::sys::JNI_FALSE;
                }
            }
        };
        match find(handle) {
            Some(engine) => {
                engine.update_server_ips(updated_ips.as_deref());
                jni::sys::JNI_TRUE
            }
            None => jni::sys::JNI_FALSE,
        }
    }));
    match outcome {
        Ok(updated) => updated,
        Err(_) => {
            throw_illegal_state(&mut env, "beam engine panicked on server IP update");
            jni::sys::JNI_FALSE
        }
    }
}

/// Returns the current engine state code without serializing telemetry JSON.
///
/// An unknown handle returns `STATE_DISCONNECTED` (`0`).
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. `handle` need not be known.
// SAFETY: The JVM passes a valid `JNIEnv`; `handle` may be unknown or stale
// and is used only for a registry lookup.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeRefreshState<'local>(
    _env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
) -> jint {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match find(handle) {
        Some(engine) => jint::from(engine.refresh_state()),
        None => jint::from(STATE_DISCONNECTED),
    }));
    outcome.unwrap_or_else(|_| jint::from(STATE_DISCONNECTED))
}

/// Returns one telemetry snapshot as JSON; an unknown handle reports idle.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. The returned string is a new local
/// reference and can be `null` when string allocation fails.
// SAFETY: The JVM passes a valid `JNIEnv`; the returned `jstring` is a new
// local reference or null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativePollTelemetry<'local>(
    env: JNIEnv<'local>,
    _class: JObject<'local>,
    handle: jlong,
) -> jstring {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let json = match find(handle) {
            Some(engine) => engine.telemetry_json(),
            None => IDLE_TELEMETRY_JSON.to_owned(),
        };
        match env.new_string(json) {
            Ok(text) => text.into_raw(),
            Err(_) => {
                let _ = env.exception_clear();
                std::ptr::null_mut()
            }
        }
    }));
    match outcome {
        Ok(value) => value,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Parses a `vless://` link and returns `{ok, name, server, port, sni}` or
/// `{ok, error}`. No secret field of the link is echoed.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv`. The returned string is a new local
/// reference and can be `null` when string allocation fails.
// SAFETY: The JVM passes a valid `JNIEnv`; `uri` may be null and is
// rejected as unreadable before use; the returned `jstring` is a new local
// reference or null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_beam_android_vpn_BeamNativeBridge_nativeParseVlessLink<'local>(
    mut env: JNIEnv<'local>,
    _class: JObject<'local>,
    uri: JString<'local>,
) -> jstring {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // A null `uri` ref must never reach `get_string`; report it exactly
        // like an unreadable link.
        let unreadable =
            || serde_json::json!({"ok": false, "error": "link is not readable"}).to_string();
        let json = if uri.as_raw().is_null() {
            unreadable()
        } else {
            match env.get_string(&uri) {
                Ok(text) => {
                    let uri: String = text.into();
                    parse_vless_link_json(&uri)
                }
                Err(_) => {
                    let _ = env.exception_clear();
                    unreadable()
                }
            }
        };
        match env.new_string(json) {
            Ok(text) => text.into_raw(),
            Err(_) => {
                let _ = env.exception_clear();
                std::ptr::null_mut()
            }
        }
    }));
    match outcome {
        Ok(value) => value,
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST_VLESS_URI;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;

    fn test_engine() -> (AndroidEngine, UnixStream) {
        let (local, peer) = UnixStream::pair().expect("socketpair");
        let tun = LinuxTun::from_detached_fd(local.into_raw_fd(), DETACHED_TUN_NAME)
            .expect("detached descriptor");
        let engine = AndroidEngine::start(AndroidEngineStart {
            tun,
            config: AndroidEngineConfig {
                vless_uri: TEST_VLESS_URI.to_owned(),
                ..AndroidEngineConfig::default()
            },
            socket_protector: None,
            on_state: None,
        })
        .expect("engine start");
        (engine, peer)
    }

    #[test]
    fn config_json_parses_within_the_size_bound() {
        let raw = format!(r#"{{"vless_uri":"{TEST_VLESS_URI}"}}"#);
        let config = parse_config_json(&raw).expect("minimal config JSON");
        assert_eq!(config.vless_uri, TEST_VLESS_URI);

        let oversized = "x".repeat(MAX_CONFIG_JSON_BYTES + 1);
        assert_eq!(
            parse_config_json(&oversized).unwrap_err(),
            "config JSON exceeds the size limit"
        );
        // A well-sized malformed payload keeps the generic rejection.
        assert_eq!(
            parse_config_json("not json").unwrap_err(),
            "config JSON rejected"
        );
    }

    #[test]
    fn config_json_accepts_v2_uri() {
        let raw = format!(r#"{{"v2_uri":"{}"}}"#, crate::TEST_V2_URI);
        let config = parse_config_json(&raw).expect("v2 config JSON");
        assert!(config.vless_uri.is_empty());
        assert_eq!(config.v2_uri.as_deref(), Some(crate::TEST_V2_URI));
    }

    #[test]
    fn negative_tun_fd_is_rejected_with_the_documented_message() {
        // `nativeStart` maps this error to `java/lang/IllegalStateException`.
        // The entrypoint itself needs a `JNIEnv`, so the descriptor claim is the
        // documented rejection a host test can reach.
        let Err(message) = claim_tun(-1) else {
            panic!("a negative descriptor must be rejected");
        };
        assert!(
            message.starts_with("TUN descriptor rejected: "),
            "{message}"
        );
        assert!(message.contains("negative"), "{message}");
    }

    /// Serializes tests that share the global `ENGINES` registry.
    static REGISTRY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn handles_are_positive_and_unique() {
        let _guard = REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let (first, _first_peer) = test_engine();
        let (second, _second_peer) = test_engine();
        let first_handle = register(first);
        let second_handle = register(second);
        assert!(first_handle > 0 && second_handle > 0);
        assert_ne!(first_handle, second_handle);

        for handle in [first_handle, second_handle] {
            let engine = take(handle).expect("registered handle");
            engine.stop();
        }
        assert!(take(first_handle).is_none());
        assert!(take(second_handle).is_none());
    }

    #[test]
    fn register_refuses_engines_beyond_the_live_cap() {
        let _guard = REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // Create every engine before registering any: a test_engine panic
        // then drops the Vec (each engine's Drop stops it) with the registry
        // still untouched, so no failure can leak registered engines.
        let mut engines = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..=MAX_LIVE_ENGINES {
            let (engine, peer) = test_engine();
            engines.push(engine);
            peers.push(peer);
        }
        let extra = engines.pop().expect("created extra engine");
        let mut handles = Vec::new();
        for engine in engines {
            handles.push(register(engine));
        }
        let live_at_cap = registry().len();
        let extra_handle = register(extra);

        // Clean up before asserting (no panicking calls in this loop) so a
        // failure cannot leak engines into the rest of the test process.
        for handle in &handles {
            if let Some(engine) = take(*handle) {
                engine.stop();
            }
        }
        drop(peers);

        assert!(handles.iter().all(|handle| *handle > 0));
        assert_eq!(handles.len(), MAX_LIVE_ENGINES);
        assert_eq!(live_at_cap, MAX_LIVE_ENGINES);
        assert_eq!(extra_handle, 0);
    }

    #[test]
    fn unknown_handles_are_ignored() {
        assert!(find(0).is_none());
        assert!(take(i64::MAX).is_none());
    }

    #[test]
    fn idle_telemetry_key_set_equals_the_live_key_set() {
        let (engine, _peer) = test_engine();
        let live: serde_json::Value =
            serde_json::from_str(&engine.telemetry_json()).expect("live telemetry JSON");
        let idle: serde_json::Value =
            serde_json::from_str(IDLE_TELEMETRY_JSON).expect("idle telemetry JSON");
        let live_keys: std::collections::BTreeSet<&str> = live
            .as_object()
            .expect("live telemetry object")
            .keys()
            .map(String::as_str)
            .collect();
        let idle_keys: std::collections::BTreeSet<&str> = idle
            .as_object()
            .expect("idle telemetry object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            idle_keys, live_keys,
            "idle and live telemetry key sets drifted"
        );
        // Every additive counter is 0 in the idle payload.
        for key in [
            "consecutive_dial_failures",
            "tcp_limit_drops",
            "dial_throttled_drops",
            "tun_tx_full_drops",
            "udp_drops",
            "pool_hits",
            "pool_misses",
            "warm_attempted",
            "warm_spawned",
            "warm_consumed",
            "warm_wasted",
            "pool_late_failures",
        ] {
            assert_eq!(idle[key], 0, "{key}");
        }
        engine.stop();
    }

    #[test]
    fn telemetry_falls_back_to_idle_for_unknown_handles() {
        let value: serde_json::Value =
            serde_json::from_str(IDLE_TELEMETRY_JSON).expect("idle telemetry JSON");
        assert_eq!(value["state"], 0);
        assert_eq!(value["active_tcp_flows"], 0);
        assert_eq!(value["drops"], 0);
        assert!(value["bytes_tx"].is_null() && value["last_rtt_ms"].is_null());
    }
}
