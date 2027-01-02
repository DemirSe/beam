#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beam_tray::{
    ClientStatus, Intent, MAX_STATUS_BYTES, MENU_ID_ACTION, MENU_ID_QUIT, MENU_ID_ROOT,
    MENU_ROOT_CHILDREN, STATUS_FILE, STATUS_STALE_SECS, UiInput, UiSnapshot, update_ui,
};
use futures_util::StreamExt;
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tracing::{debug, warn};
use zbus::object_server::SignalEmitter;
use zbus::{
    Connection, MatchRule, Message, MessageStream, ObjectPath, OwnedVariant, Variant, fdo,
    interface,
};

const HELPER: &str = "/usr/local/libexec/beam-helper";
const HELPER_TIMEOUT_SECS: u64 = 60;
const SNI_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const SNI_IFACE: &str = "org.kde.StatusNotifierItem";
const MENU_IFACE: &str = "com.canonical.dbusmenu";
const WATCHER_BUS: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const WATCHER_IFACE: &str = "org.kde.StatusNotifierWatcher";
const STATUS_DIR: &str = "/run/beam-client";
const STATUS_PARENT_DIR: &str = "/run";
const STATUS_NAME: &str = "status";
const TUN_SYSFS_DIR: &str = "/sys/class/net";
const TUN_IFACE: &str = "beamtun0";
const CONNECT_TIMEOUT_SECS: u64 = 10;
const WATCHER_CALL_TIMEOUT_SECS: u64 = 5;

type LayoutNode = (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>);
type ToolTip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);

enum RuntimeEvent {
    Refresh,
    Wake,
    HelperFinished {
        intent: Intent,
        success: bool,
        cooldown: bool,
    },
    Quit,
}

struct CoreState {
    ui: UiSnapshot,
    busy: bool,
    failed_intent: Intent,
    cooldown_until: Option<Instant>,
    status_stale_at: Option<Instant>,
    revision: u32,
}

impl CoreState {
    fn new() -> Self {
        Self {
            ui: UiSnapshot::initial(),
            busy: false,
            failed_intent: Intent::None,
            cooldown_until: None,
            status_stale_at: None,
            revision: 1,
        }
    }

    fn begin_toggle(&mut self, now: Instant, tunnel_up: bool) -> Option<&'static str> {
        if self.busy {
            return None;
        }
        if self.cooldown_until.is_some_and(|until| now < until) {
            return None;
        }
        self.cooldown_until = None;
        self.failed_intent = Intent::None;
        self.busy = true;
        Some(if tunnel_up { "down" } else { "up" })
    }
}

struct TrayShared {
    state: Mutex<CoreState>,
    refresh_lock: Mutex<()>,
    events: mpsc::UnboundedSender<RuntimeEvent>,
}

struct Session {
    connection: Connection,
    watcher: MessageStream,
    monitor: MessageStream,
    service_name: String,
}

enum SessionEnd {
    Quit,
    Disconnected,
}

pub fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::WARN)
        .init();
    let _lock = match acquire_lock() {
        Ok(Some(file)) => file,
        Ok(None) => return,
        Err(error) => {
            warn!(error = %error, "cannot open single-instance lock");
            std::process::exit(1);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            warn!(error = %error, "cannot start async runtime");
            std::process::exit(1);
        }
    };
    let code = runtime.block_on(run());
    std::process::exit(code);
}

fn acquire_lock() -> std::io::Result<Option<File>> {
    let uid = fs::metadata("/proc/self")?.uid();
    let path = format!("/run/user/{uid}/beam-tray.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

async fn run() -> i32 {
    let (events, mut receiver) = mpsc::unbounded_channel();
    let shared = Arc::new(TrayShared {
        state: Mutex::new(CoreState::new()),
        refresh_lock: Mutex::new(()),
        events: events.clone(),
    });
    spawn_signal_task(events.clone());
    spawn_status_watcher(events.clone());
    spawn_tunnel_watcher(events.clone());

    let mut backoff = Duration::from_secs(1);
    loop {
        let opened = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            open_session(&shared),
        )
        .await;
        match opened {
            Ok(Ok(session)) => {
                backoff = Duration::from_secs(1);
                if let SessionEnd::Quit = run_session(&shared, session, &mut receiver).await {
                    return 0;
                }
                warn!("session D-Bus disconnected; reconnecting");
            }
            Ok(Err(error)) => warn!(error = %error, "cannot open session D-Bus"),
            Err(_) => warn!("timed out opening session D-Bus"),
        }
        if wait_or_quit(&shared, &mut receiver, backoff).await {
            return 0;
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn wait_or_quit(
    shared: &Arc<TrayShared>,
    receiver: &mut mpsc::UnboundedReceiver<RuntimeEvent>,
    delay: Duration,
) -> bool {
    let until = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(until) => return false,
            event = receiver.recv() => match event {
                Some(RuntimeEvent::Quit) | None => return true,
                Some(RuntimeEvent::HelperFinished { intent, success, cooldown }) => {
                    apply_helper_finished(shared, intent, success, cooldown).await;
                }
                Some(_) => {}
            }
        }
    }
}

fn spawn_signal_task(events: mpsc::UnboundedSender<RuntimeEvent>) {
    tokio::spawn(async move {
        let terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        let interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt());
        let (mut terminate, mut interrupt) = match (terminate, interrupt) {
            (Ok(terminate), Ok(interrupt)) => (terminate, interrupt),
            (Err(error), _) | (_, Err(error)) => {
                warn!(error = %error, "cannot install signal handlers");
                return;
            }
        };
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        let _ = events.send(RuntimeEvent::Quit);
    });
}

fn spawn_status_watcher(events: mpsc::UnboundedSender<RuntimeEvent>) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = watch_status_once(&events).await {
                debug!(error = %error, "status watcher failed; retrying");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

async fn watch_status_once(events: &mpsc::UnboundedSender<RuntimeEvent>) -> std::io::Result<()> {
    let inotify = Inotify::init()?;
    let mut stream = inotify.into_event_stream([0u8; 4096])?;
    let mut watches = stream.watches();
    let (mut watch, mut watching_dir) = add_status_watch(&mut watches)?;
    loop {
        match stream.next().await {
            Some(Ok(event)) => {
                let mut rewatch = false;
                let mut refresh = false;
                if event.mask.contains(EventMask::Q_OVERFLOW) {
                    rewatch = true;
                    refresh = true;
                } else if event.wd == watch {
                    if event.mask.intersects(
                        EventMask::DELETE_SELF | EventMask::MOVE_SELF | EventMask::IGNORED,
                    ) {
                        rewatch = true;
                        refresh = true;
                    } else if watching_dir {
                        if event.name.as_deref() == Some(OsStr::new(STATUS_NAME)) {
                            refresh = true;
                        }
                    } else if event.name.as_deref() == Some(OsStr::new("beam-client")) {
                        rewatch = true;
                        refresh = true;
                    }
                }
                if rewatch {
                    let _ = watches.remove(watch);
                    let (new_watch, new_dir) = add_status_watch(&mut watches)?;
                    watch = new_watch;
                    watching_dir = new_dir;
                }
                if refresh {
                    let _ = events.send(RuntimeEvent::Refresh);
                }
            }
            Some(Err(error)) => return Err(error),
            None => return Ok(()),
        }
    }
}

fn add_status_watch(watches: &mut inotify::Watches) -> std::io::Result<(WatchDescriptor, bool)> {
    let dir_mask = WatchMask::MOVED_TO
        | WatchMask::CLOSE_WRITE
        | WatchMask::CREATE
        | WatchMask::DELETE
        | WatchMask::DELETE_SELF
        | WatchMask::MOVE_SELF;
    match watches.add(STATUS_DIR, dir_mask) {
        Ok(watch) => Ok((watch, true)),
        Err(_) => {
            let parent_mask = WatchMask::CREATE | WatchMask::MOVED_TO;
            let watch = watches.add(STATUS_PARENT_DIR, parent_mask)?;
            Ok((watch, false))
        }
    }
}

fn spawn_tunnel_watcher(events: mpsc::UnboundedSender<RuntimeEvent>) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = watch_tunnel_once(&events).await {
                debug!(error = %error, "tunnel watcher failed; relying on fallback timer");
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

async fn watch_tunnel_once(events: &mpsc::UnboundedSender<RuntimeEvent>) -> std::io::Result<()> {
    use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, bind, recv};

    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    // RTMGRP_LINK (1): notify on link add/remove/state changes.
    let address = rustix::net::netlink::SocketAddrNetlink::new(0, 1);
    bind(&fd, &address)?;
    #[allow(deprecated)]
    let socket = tokio::io::unix::AsyncFd::new(fd)?;
    let mut buffer = [0u8; 8192];
    loop {
        let mut guard = socket.readable().await?;
        let mut saw_event = false;
        loop {
            match guard.try_io(|inner| {
                match recv(inner.get_ref(), &mut buffer[..], RecvFlags::empty()) {
                    Ok(_) => Ok(()),
                    Err(error) => Err(std::io::Error::from(error)),
                }
            }) {
                Ok(Ok(())) => saw_event = true,
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => break,
            }
        }
        drop(guard);
        if saw_event {
            let _ = events.send(RuntimeEvent::Refresh);
        }
    }
}

async fn open_session(shared: &Arc<TrayShared>) -> zbus::Result<Session> {
    let connection = Connection::session().await?;
    let wanted = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    let service_name = match connection.request_name(wanted.as_str()).await {
        Ok(()) => wanted,
        Err(error) => {
            debug!(error = %error, "service name request failed; using unique name");
            match connection.unique_name() {
                Some(name) => name.to_string(),
                None => return Err(zbus::Error::Unsupported),
            }
        }
    };
    if connection
        .object_server()
        .at(
            SNI_PATH,
            SniInterface {
                shared: shared.clone(),
            },
        )
        .await?
        .is_some()
    {
        warn!("SNI interface path was already registered");
    }
    if connection
        .object_server()
        .at(
            MENU_PATH,
            MenuInterface {
                shared: shared.clone(),
            },
        )
        .await?
        .is_some()
    {
        warn!("menu interface path was already registered");
    }
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .add_arg(WATCHER_BUS)
        .build()?;
    let watcher = MessageStream::for_match_rule(rule, &connection, None).await?;
    let monitor = MessageStream::from(&connection);
    refresh_and_emit(&connection, shared).await;
    spawn_register(&connection, service_name.clone());
    Ok(Session {
        connection,
        watcher,
        monitor,
        service_name,
    })
}

async fn run_session(
    shared: &Arc<TrayShared>,
    session: Session,
    receiver: &mut mpsc::UnboundedReceiver<RuntimeEvent>,
) -> SessionEnd {
    let Session {
        connection,
        watcher,
        monitor,
        service_name,
    } = session;
    let mut watcher = watcher;
    let mut monitor = monitor;
    loop {
        let deadline = next_deadline(shared).await;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                refresh_and_emit(&connection, shared).await;
            }
            event = receiver.recv() => match event {
                Some(RuntimeEvent::Quit) | None => return SessionEnd::Quit,
                Some(RuntimeEvent::Refresh) => {
                    refresh_and_emit(&connection, shared).await;
                }
                Some(RuntimeEvent::Wake) => {}
                Some(RuntimeEvent::HelperFinished { intent, success, cooldown }) => {
                    apply_helper_finished(shared, intent, success, cooldown).await;
                    refresh_and_emit(&connection, shared).await;
                }
            },
            message = watcher.next() => match message {
                Some(Ok(message)) => {
                    if is_watcher_owner_changed(&message) {
                        spawn_register(&connection, service_name.clone());
                    }
                }
                Some(Err(error)) => {
                    debug!(error = %error, "watcher signal stream error");
                    return SessionEnd::Disconnected;
                }
                None => return SessionEnd::Disconnected,
            },
            message = monitor.next() => match message {
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    debug!(error = %error, "session bus stream error");
                    return SessionEnd::Disconnected;
                }
                None => return SessionEnd::Disconnected,
            },
        }
    }
}

fn is_watcher_owner_changed(message: &Message) -> bool {
    let Ok((name, _old_owner, new_owner)) =
        message.body().deserialize::<(String, String, String)>()
    else {
        return false;
    };
    name == WATCHER_BUS && !new_owner.is_empty()
}

fn spawn_register(connection: &Connection, service_name: String) {
    let connection = connection.clone();
    tokio::spawn(async move {
        let call = connection.call_method(
            Some(WATCHER_BUS),
            WATCHER_PATH,
            Some(WATCHER_IFACE),
            "RegisterStatusNotifierItem",
            &service_name,
        );
        match tokio::time::timeout(Duration::from_secs(WATCHER_CALL_TIMEOUT_SECS), call).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                debug!(error = %error, "StatusNotifierWatcher registration failed");
            }
            Err(_) => debug!("StatusNotifierWatcher registration timed out"),
        }
    });
}

async fn next_deadline(shared: &TrayShared) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    let mut target = now + Duration::from_secs(beam_tray::FALLBACK_POLL_SECS);
    let state = shared.state.lock().await;
    if let Some(until) = state.cooldown_until {
        if until <= now {
            return now;
        }
        if until < target {
            target = until;
        }
    }
    if let Some(stale) = state.status_stale_at {
        if stale <= now {
            return now;
        }
        if stale < target {
            target = stale;
        }
    }
    target
}

async fn apply_helper_finished(shared: &TrayShared, intent: Intent, success: bool, cooldown: bool) {
    let mut state = shared.state.lock().await;
    state.busy = false;
    state.failed_intent = if success { Intent::None } else { intent };
    state.cooldown_until = if cooldown {
        Some(Instant::now() + Duration::from_secs(beam_tray::HELPER_COOLDOWN_SECS))
    } else {
        None
    };
}

async fn apply_refresh(
    shared: &TrayShared,
    connected: bool,
    status: Option<&ClientStatus>,
    now_secs: i64,
) -> (bool, bool, bool, u32) {
    let mut state = shared.state.lock().await;
    let now_instant = Instant::now();
    let cooling = match state.cooldown_until {
        Some(until) if now_instant < until => true,
        Some(_) => {
            state.cooldown_until = None;
            false
        }
        None => false,
    };
    let update = update_ui(
        &state.ui,
        UiInput {
            connected,
            busy: state.busy,
            cooling,
            failed_intent: state.failed_intent,
            status,
        },
    );
    state.failed_intent = update.failed_intent;
    if update.menu_changed {
        state.revision = state.revision.wrapping_add(1);
    }
    state.ui = update.snapshot;
    state.status_stale_at = update.stale_ts.and_then(|ts| {
        if ts <= 0 {
            return None;
        }
        let target = ts.saturating_add(STATUS_STALE_SECS).saturating_add(1);
        let remaining = target.saturating_sub(now_secs);
        let seconds = u64::try_from(remaining)
            .unwrap_or(u64::MAX)
            .min(STATUS_STALE_SECS as u64 + 1);
        Some(now_instant + Duration::from_secs(seconds))
    });
    (
        update.menu_changed,
        update.icon_changed,
        update.tooltip_changed,
        state.revision,
    )
}

async fn refresh_and_emit(connection: &Connection, shared: &Arc<TrayShared>) -> bool {
    let _refresh = shared.refresh_lock.lock().await;
    let now_secs = unix_now();
    let connected = tunnel_present();
    let status = read_status(now_secs);
    let (menu_changed, icon_changed, tooltip_changed, revision) =
        apply_refresh(shared, connected, status.as_ref(), now_secs).await;
    if menu_changed {
        let body = (revision, MENU_ID_ROOT);
        let signal =
            connection.emit_signal(None::<&str>, MENU_PATH, MENU_IFACE, "LayoutUpdated", &body);
        if let Err(error) = signal.await {
            debug!(error = %error, "LayoutUpdated emit failed");
        }
    }
    if icon_changed {
        let signal = connection.emit_signal(None::<&str>, SNI_PATH, SNI_IFACE, "NewIcon", &());
        if let Err(error) = signal.await {
            debug!(error = %error, "NewIcon emit failed");
        }
    }
    if tooltip_changed {
        let signal = connection.emit_signal(None::<&str>, SNI_PATH, SNI_IFACE, "NewToolTip", &());
        if let Err(error) = signal.await {
            debug!(error = %error, "NewToolTip emit failed");
        }
    }
    menu_changed || icon_changed || tooltip_changed
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn pid_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => true,
        Err(_) => false,
    }
}

fn tunnel_present() -> bool {
    fs::symlink_metadata(format!("{TUN_SYSFS_DIR}/{TUN_IFACE}")).is_ok()
}

fn read_status(now_secs: i64) -> Option<ClientStatus> {
    let file = File::open(STATUS_FILE).ok()?;
    let mut bytes = Vec::with_capacity(512);
    file.take(MAX_STATUS_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let status = ClientStatus::parse(&text)?;
    if status.is_usable(now_secs, pid_alive) {
        Some(status)
    } else {
        None
    }
}

async fn toggle(shared: &Arc<TrayShared>, connection: &Connection) {
    let command = {
        let mut state = shared.state.lock().await;
        state.begin_toggle(Instant::now(), tunnel_present())
    };
    let Some(command) = command else {
        return;
    };
    refresh_and_emit(connection, shared).await;
    let events = shared.events.clone();
    let intent = beam_tray::intent_for_command(Some(command));
    tokio::spawn(async move {
        let (success, cooldown) = run_helper(command).await;
        let _ = events.send(RuntimeEvent::HelperFinished {
            intent,
            success,
            cooldown,
        });
    });
}

async fn run_helper(command: &'static str) -> (bool, bool) {
    let mut builder = Command::new(HELPER);
    builder
        .arg(command)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = match builder.spawn() {
        Ok(child) => child,
        Err(error) => {
            warn!(error = %error, command, "failed to spawn beam-helper");
            return (false, false);
        }
    };
    match tokio::time::timeout(Duration::from_secs(HELPER_TIMEOUT_SECS), child.wait()).await {
        Ok(Ok(status)) => {
            if !status.success() {
                warn!(
                    code = status.code().unwrap_or(-1),
                    command, "beam-helper failed"
                );
            }
            (status.success(), true)
        }
        Ok(Err(error)) => {
            warn!(error = %error, command, "beam-helper wait failed");
            let _ = child.kill().await;
            let _ = child.wait().await;
            (false, true)
        }
        Err(_) => {
            warn!(command, "beam-helper timed out");
            let _ = child.kill().await;
            let _ = child.wait().await;
            (false, true)
        }
    }
}

fn request_quit(shared: &TrayShared) {
    let events = shared.events.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = events.send(RuntimeEvent::Quit);
    });
}

fn owned_str(value: &str) -> zbus::Result<OwnedVariant> {
    Variant::new(value).try_into_owned()
}

fn owned_string(value: String) -> zbus::Result<OwnedVariant> {
    Variant::new(value).try_into_owned()
}

fn menu_props_map(id: i32, ui: &UiSnapshot) -> zbus::Result<HashMap<String, OwnedVariant>> {
    let Some(props) = beam_tray::menu_item_props(id, ui) else {
        return Err(zbus::Error::Unsupported);
    };
    let mut map = HashMap::new();
    if props.submenu {
        map.insert("children-display".into(), owned_str("submenu")?);
    }
    if let Some(label) = props.label {
        map.insert("label".into(), owned_string(label)?);
    }
    if props.separator {
        map.insert("type".into(), owned_str("separator")?);
    }
    map.insert("enabled".into(), OwnedVariant::from(props.enabled));
    map.insert("visible".into(), OwnedVariant::from(props.visible));
    Ok(map)
}

fn build_layout_node(id: i32, depth: i32, ui: &UiSnapshot) -> zbus::Result<LayoutNode> {
    let props = menu_props_map(id, ui)?;
    let mut children = Vec::new();
    if id == MENU_ID_ROOT && depth != 0 {
        let next_depth = if depth < 0 { -1 } else { depth - 1 };
        for child_id in MENU_ROOT_CHILDREN {
            let child = build_layout_node(child_id, next_depth, ui)?;
            children.push(Variant::new(child).try_into_owned()?);
        }
    }
    Ok((id, props, children))
}

struct SniInterface {
    shared: Arc<TrayShared>,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl SniInterface {
    #[zbus(property)]
    fn category(&self) -> String {
        "SystemServices".to_string()
    }

    #[zbus(property)]
    fn id(&self) -> String {
        "beam-tray".to_string()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        "Beam".to_string()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "Active".to_string()
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    async fn icon_name(&self) -> String {
        self.shared.state.lock().await.ui.icon.to_string()
    }

    #[zbus(property)]
    async fn icon_accessible_desc(&self) -> String {
        self.shared.state.lock().await.ui.desc.to_string()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn attention_accessible_desc(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn overlay_icon_accessible_desc(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    async fn tool_tip(&self) -> ToolTip {
        let label = self.shared.state.lock().await.ui.status_label.clone();
        (String::new(), Vec::new(), "Beam".to_string(), label)
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(MENU_PATH)
    }

    async fn activate(&self, _x: i32, _y: i32) {}

    async fn secondary_activate(&self, _x: i32, _y: i32) {}

    async fn context_menu(&self, _x: i32, _y: i32) {}

    async fn scroll(&self, _delta: i32, _orientation: String) {}

    #[zbus(signal)]
    async fn new_title(emitter: SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_icon(emitter: SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_attention_icon(emitter: SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_overlay_icon(emitter: SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: SignalEmitter<'_>, status: String) -> zbus::Result<()>;
}

struct MenuInterface {
    shared: Arc<TrayShared>,
}

#[interface(name = "com.canonical.dbusmenu")]
impl MenuInterface {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> String {
        "ltr".to_string()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "normal".to_string()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(out_args("revision", "layout"))]
    async fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> fdo::Result<(u32, LayoutNode)> {
        let (ui, revision) = {
            let state = self.shared.state.lock().await;
            (state.ui.clone(), state.revision)
        };
        let parent = beam_tray::normalize_parent_id(parent_id);
        let layout = build_layout_node(parent, recursion_depth, &ui).map_err(fdo::Error::ZBus)?;
        Ok((revision, layout))
    }

    async fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> fdo::Result<Vec<(i32, HashMap<String, OwnedVariant>)>> {
        let ui = self.shared.state.lock().await.ui.clone();
        let mut result = Vec::new();
        for id in ids {
            if beam_tray::menu_item_props(id, &ui).is_some() {
                result.push((id, menu_props_map(id, &ui).map_err(fdo::Error::ZBus)?));
            }
        }
        Ok(result)
    }

    async fn get_property(&self, id: i32, name: String) -> fdo::Result<OwnedVariant> {
        let ui = self.shared.state.lock().await.ui.clone();
        match name.as_str() {
            "label" => {
                let label = match id {
                    beam_tray::MENU_ID_STATUS => Some(ui.status_label),
                    MENU_ID_ACTION => Some(ui.action_label),
                    MENU_ID_QUIT => Some("Quit".to_string()),
                    _ => None,
                };
                match label {
                    Some(label) => owned_string(label).map_err(fdo::Error::ZBus),
                    None => Err(fdo::Error::UnknownProperty("unknown property".to_string())),
                }
            }
            "enabled" => match beam_tray::menu_item_props(id, &ui) {
                Some(props) => Ok(OwnedVariant::from(props.enabled)),
                None => Err(fdo::Error::UnknownProperty("unknown property".to_string())),
            },
            "visible" => match beam_tray::menu_item_props(id, &ui) {
                Some(props) => Ok(OwnedVariant::from(props.visible)),
                None => Err(fdo::Error::UnknownProperty("unknown property".to_string())),
            },
            _ => Err(fdo::Error::UnknownProperty("unknown property".to_string())),
        }
    }

    async fn event(
        &self,
        id: i32,
        event_id: String,
        _data: OwnedVariant,
        _timestamp: u32,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        if event_id == "clicked" {
            self.handle_click(id, connection).await;
        }
        Ok(())
    }

    async fn event_group(
        &self,
        events: Vec<(i32, String, OwnedVariant, u32)>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<Vec<i32>> {
        for (id, event_id, _data, _timestamp) in events {
            if event_id == "clicked" {
                self.handle_click(id, connection).await;
            }
        }
        Ok(Vec::new())
    }

    async fn about_to_show(&self, _id: i32, #[zbus(connection)] connection: &Connection) -> bool {
        let changed = refresh_and_emit(connection, &self.shared).await;
        let _ = self.shared.events.send(RuntimeEvent::Wake);
        changed
    }

    async fn about_to_show_group(
        &self,
        _ids: Vec<i32>,
        #[zbus(connection)] connection: &Connection,
    ) -> (Vec<i32>, Vec<i32>) {
        let changed = refresh_and_emit(connection, &self.shared).await;
        let _ = self.shared.events.send(RuntimeEvent::Wake);
        let updates = if changed {
            vec![MENU_ID_ROOT]
        } else {
            Vec::new()
        };
        (updates, Vec::new())
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

impl MenuInterface {
    async fn handle_click(&self, id: i32, connection: &Connection) {
        match id {
            MENU_ID_ACTION => toggle(&self.shared, connection).await,
            MENU_ID_QUIT => request_quit(&self.shared),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beam_tray::{MENU_ID_SEP, MENU_ID_STATUS, UiSnapshot};

    #[test]
    fn layout_signature_matches_dbusmenu_contract() {
        let ui = UiSnapshot::initial();
        let layout = build_layout_node(MENU_ID_ROOT, -1, &ui).expect("layout");
        assert_eq!(layout.0, MENU_ID_ROOT);
        assert_eq!(layout.2.len(), MENU_ROOT_CHILDREN.len());
        let node_variant = Variant::new(layout).try_into_owned().expect("variant");
        assert_eq!(node_variant.value_signature().to_string(), "(ia{sv}av)");

        let shallow = build_layout_node(MENU_ID_ROOT, 0, &ui).expect("layout");
        assert!(shallow.2.is_empty());

        let leaf = build_layout_node(MENU_ID_STATUS, -1, &ui).expect("layout");
        assert!(leaf.2.is_empty());
        assert!(leaf.1.contains_key("label"));
        assert!(!leaf.1.contains_key("children-display"));

        let sep = build_layout_node(MENU_ID_SEP, -1, &ui).expect("layout");
        assert_eq!(
            <&str>::try_from(&sep.1["type"]).expect("separator type"),
            "separator"
        );
    }

    #[test]
    fn unknown_menu_id_has_no_properties() {
        let ui = UiSnapshot::initial();
        assert!(menu_props_map(99, &ui).is_err());
    }

    fn test_shared() -> (Arc<TrayShared>, mpsc::UnboundedReceiver<RuntimeEvent>) {
        let (events, receiver) = mpsc::unbounded_channel();
        let shared = Arc::new(TrayShared {
            state: Mutex::new(CoreState::new()),
            refresh_lock: Mutex::new(()),
            events,
        });
        (shared, receiver)
    }

    #[tokio::test]
    async fn netlink_tunnel_watcher_opens_and_waits() {
        let (shared, _receiver) = test_shared();
        let events = shared.events.clone();
        let handle = tokio::spawn(async move { watch_tunnel_once(&events).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "tunnel watcher returned early");
        handle.abort();
        let _ = handle.await;
    }

    #[test]
    fn pid_liveness_accepts_current_process_and_rejects_invalid_pids() {
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(0));
        assert!(!pid_alive(u32::MAX));
    }

    #[tokio::test]
    async fn toggle_state_rejects_busy_and_cooldown_and_selects_command() {
        let (shared, _receiver) = test_shared();
        let now = Instant::now();
        {
            let mut state = shared.state.lock().await;
            assert_eq!(state.begin_toggle(now, false), Some("up"));
            assert!(state.busy);
            assert_eq!(state.begin_toggle(now, true), None);
            state.busy = false;
            state.cooldown_until = Some(now + Duration::from_secs(3));
            state.failed_intent = Intent::Up;
            assert_eq!(state.begin_toggle(now, true), None);
            assert_eq!(state.failed_intent, Intent::Up);
            let after = now + Duration::from_secs(4);
            assert_eq!(state.begin_toggle(after, true), Some("down"));
            assert_eq!(state.failed_intent, Intent::None);
            assert!(state.cooldown_until.is_none());
            assert!(state.busy);
        }
    }

    #[tokio::test]
    async fn helper_finished_sets_intent_and_cooldown() {
        let (shared, _receiver) = test_shared();
        {
            let mut state = shared.state.lock().await;
            state.busy = true;
        }
        apply_helper_finished(&shared, Intent::Up, false, true).await;
        {
            let state = shared.state.lock().await;
            assert!(!state.busy);
            assert_eq!(state.failed_intent, Intent::Up);
            assert!(state.cooldown_until.is_some());
        }
        apply_helper_finished(&shared, Intent::Down, true, false).await;
        {
            let state = shared.state.lock().await;
            assert!(!state.busy);
            assert_eq!(state.failed_intent, Intent::None);
            assert!(state.cooldown_until.is_none());
        }
        apply_helper_finished(&shared, Intent::Down, false, false).await;
        {
            let state = shared.state.lock().await;
            assert_eq!(state.failed_intent, Intent::Down);
            assert!(state.cooldown_until.is_none());
        }
    }

    #[tokio::test]
    async fn cooldown_expiry_refresh_reenables_action() {
        let (shared, _receiver) = test_shared();
        {
            let mut state = shared.state.lock().await;
            state.cooldown_until = Some(Instant::now() - Duration::from_secs(1));
        }
        let (menu_changed, _, _, _) = apply_refresh(&shared, false, None, unix_now()).await;
        assert!(menu_changed);
        let state = shared.state.lock().await;
        assert!(state.cooldown_until.is_none());
        assert!(state.ui.action_sensitive);
    }

    #[tokio::test]
    async fn active_cooldown_refresh_keeps_action_disabled() {
        let (shared, _receiver) = test_shared();
        {
            let mut state = shared.state.lock().await;
            state.cooldown_until = Some(Instant::now() + Duration::from_secs(3));
        }
        let _ = apply_refresh(&shared, false, None, unix_now()).await;
        let state = shared.state.lock().await;
        assert!(state.cooldown_until.is_some());
        assert!(!state.ui.action_sensitive);
    }

    #[tokio::test]
    async fn refresh_sets_stale_deadline_revision_and_busy_state() {
        let (shared, _receiver) = test_shared();
        let status = ClientStatus::parse("state=connected\nts=1000\nrtt_ms=12\n").expect("status");
        let (menu, icon, tooltip, revision) =
            apply_refresh(&shared, true, Some(&status), 1000).await;
        assert!(menu && icon && tooltip);
        assert_eq!(revision, 2);
        {
            let state = shared.state.lock().await;
            assert_eq!(state.ui.status_label, "Beam: connected (12 ms)");
            let stale = state.status_stale_at.expect("stale deadline");
            let now = Instant::now();
            assert!(stale > now + Duration::from_secs(89));
            assert!(stale <= now + Duration::from_secs(92));
        }
        let (menu, icon, tooltip, revision) =
            apply_refresh(&shared, true, Some(&status), 1000).await;
        assert!(!menu && !icon && !tooltip);
        assert_eq!(revision, 2);

        {
            let mut state = shared.state.lock().await;
            state.busy = true;
        }
        let _ = apply_refresh(&shared, true, Some(&status), 1000).await;
        {
            let state = shared.state.lock().await;
            assert!(state.status_stale_at.is_none());
            assert_eq!(state.ui.status_label, "Beam: working...");
        }
    }

    #[tokio::test]
    async fn refresh_handles_huge_status_timestamp_without_panicking() {
        let (shared, _receiver) = test_shared();
        let status = ClientStatus::parse(&format!("state=connected\nts={}\n", i64::MAX))
            .expect("status with max timestamp");
        let _ = apply_refresh(&shared, true, Some(&status), 1000).await;
        let state = shared.state.lock().await;
        let stale = state.status_stale_at.expect("stale deadline");
        assert!(stale <= Instant::now() + Duration::from_secs(STATUS_STALE_SECS as u64 + 2));
    }

    #[tokio::test]
    async fn next_deadline_uses_cooldown_stale_and_fallback() {
        let (shared, _receiver) = test_shared();
        let deadline = next_deadline(&shared).await;
        let now = Instant::now();
        assert!(deadline <= now + Duration::from_secs(60));
        assert!(deadline >= now + Duration::from_secs(59));

        {
            let mut state = shared.state.lock().await;
            state.cooldown_until = Some(Instant::now() + Duration::from_secs(5));
            state.status_stale_at = Some(Instant::now() + Duration::from_secs(2));
        }
        let deadline = next_deadline(&shared).await;
        assert!(deadline <= Instant::now() + Duration::from_secs(2));

        {
            let mut state = shared.state.lock().await;
            state.status_stale_at = None;
            state.cooldown_until = Some(Instant::now() + Duration::from_secs(4));
        }
        let deadline = next_deadline(&shared).await;
        assert!(deadline <= Instant::now() + Duration::from_secs(4));

        {
            let mut state = shared.state.lock().await;
            state.status_stale_at = None;
            state.cooldown_until = Some(Instant::now() - Duration::from_secs(1));
        }
        let deadline = next_deadline(&shared).await;
        assert!(deadline <= Instant::now());

        {
            let mut state = shared.state.lock().await;
            state.cooldown_until = None;
            state.status_stale_at = Some(Instant::now() - Duration::from_secs(1));
        }
        let deadline = next_deadline(&shared).await;
        assert!(deadline <= Instant::now());
    }
}
