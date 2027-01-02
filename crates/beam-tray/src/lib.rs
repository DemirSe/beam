//! Pure state, status parsing, and menu logic for the Linux `beam-tray` daemon.
//!
//! Kept free of D-Bus and async runtime dependencies so the same logic is
//! unit-tested on any host, like the former C `tray_logic.h`.

#![forbid(unsafe_code)]

/// Status file published by `beam-client`.
pub const STATUS_FILE: &str = "/run/beam-client/status";
/// Maximum age of a status file timestamp before it stops being trusted.
pub const STATUS_STALE_SECS: i64 = 90;
/// Cooldown after a helper run before the action item is enabled again.
pub const HELPER_COOLDOWN_SECS: u64 = 3;
/// Fallback refresh interval for events the watchers do not cover.
pub const FALLBACK_POLL_SECS: u64 = 60;
/// Maximum bytes read from the status file.
pub const MAX_STATUS_BYTES: usize = 4096;
/// Maximum bytes kept for a status `state` or `reason` field.
pub const STATUS_FIELD_MAX: usize = 31;
/// Maximum accepted `rtt_ms` value.
pub const MAX_RTT_MS: i64 = 60_000;

pub const MENU_ID_ROOT: i32 = 0;
pub const MENU_ID_STATUS: i32 = 1;
pub const MENU_ID_ACTION: i32 = 2;
pub const MENU_ID_SEP: i32 = 3;
pub const MENU_ID_QUIT: i32 = 4;
pub const MENU_ROOT_CHILDREN: [i32; 4] =
    [MENU_ID_STATUS, MENU_ID_ACTION, MENU_ID_SEP, MENU_ID_QUIT];

pub const ICON_CONNECTED: &str = "network-vpn-symbolic";
pub const ICON_DISCONNECTED: &str = "network-vpn-disconnected-symbolic";
pub const ICON_ACQUIRING: &str = "network-vpn-acquiring-symbolic";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    None,
    Up,
    Down,
}

/// Maps the fixed helper command to the intent it serves.
pub fn intent_for_command(command: Option<&str>) -> Intent {
    match command {
        Some("up") => Intent::Up,
        Some("down") => Intent::Down,
        _ => Intent::None,
    }
}

/// True when the current tunnel state is what the failed command wanted.
pub fn should_clear_helper_error(failed_intent: Intent, tunnel_up: bool) -> bool {
    match failed_intent {
        Intent::Up => tunnel_up,
        Intent::Down => !tunnel_up,
        Intent::None => false,
    }
}

/// Keeps printable ASCII bytes only, capped at `cap` bytes.
///
/// Status fields come from a root-owned file but are still bounded and
/// stripped of control characters so they can never alter labels or logs.
pub fn sanitize_field(raw: &str, cap: usize) -> String {
    raw.bytes()
        .filter(|byte| (0x20..=0x7e).contains(byte))
        .take(cap)
        .map(char::from)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientStatus {
    pub state: String,
    pub reason: String,
    pub rtt_ms: Option<i64>,
    pub ts: Option<i64>,
    pub pid: Option<u32>,
}

impl ClientStatus {
    /// Parses `key=value` status lines. Returns `None` when no `state=` line exists.
    pub fn parse(text: &str) -> Option<Self> {
        let mut found_state = false;
        let mut state = String::new();
        let mut reason = String::new();
        let mut rtt_ms = None;
        let mut ts = None;
        let mut pid = None;
        let mut budget = MAX_STATUS_BYTES;

        for raw_line in text.split('\n') {
            if budget == 0 {
                break;
            }
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let taken = line.len().saturating_add(1).min(budget);
            budget -= taken;

            if let Some(value) = line.strip_prefix("state=") {
                state = sanitize_field(value, STATUS_FIELD_MAX);
                found_state = true;
            } else if let Some(value) = line.strip_prefix("rtt_ms=") {
                if let Ok(parsed) = value.parse::<i64>()
                    && (0..=MAX_RTT_MS).contains(&parsed)
                {
                    rtt_ms = Some(parsed);
                }
            } else if let Some(value) = line.strip_prefix("ts=") {
                if let Ok(parsed) = value.parse::<i64>()
                    && parsed > 0
                {
                    ts = Some(parsed);
                }
            } else if let Some(value) = line.strip_prefix("pid=") {
                if let Ok(parsed) = value.parse::<i64>()
                    && parsed > 0
                    && parsed <= i64::from(i32::MAX)
                {
                    pid = Some(parsed as u32);
                }
            } else if let Some(value) = line.strip_prefix("reason=") {
                reason = sanitize_field(value, STATUS_FIELD_MAX);
            }
        }

        if !found_state {
            return None;
        }
        Some(Self {
            state,
            reason,
            rtt_ms,
            ts,
            pid,
        })
    }

    /// True when a present timestamp is no older than [`STATUS_STALE_SECS`].
    pub fn is_fresh(&self, now_secs: i64) -> bool {
        match self.ts {
            Some(ts) if ts > 0 => now_secs.saturating_sub(ts) <= STATUS_STALE_SECS,
            _ => true,
        }
    }

    /// True when no PID was recorded, or the recorded PID is alive.
    pub fn has_live_pid(&self, alive: impl Fn(u32) -> bool) -> bool {
        match self.pid {
            Some(pid) if pid > 0 => alive(pid),
            _ => true,
        }
    }

    /// Applies the same liveness and freshness checks as the old C reader.
    pub fn is_usable(&self, now_secs: i64, alive: impl Fn(u32) -> bool) -> bool {
        self.is_fresh(now_secs) && self.has_live_pid(alive)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSnapshot {
    pub status_label: String,
    pub action_label: String,
    pub action_sensitive: bool,
    pub icon: &'static str,
    pub desc: &'static str,
}

impl UiSnapshot {
    pub fn initial() -> Self {
        Self {
            status_label: "Beam: checking...".to_string(),
            action_label: "Connect".to_string(),
            action_sensitive: true,
            icon: ICON_DISCONNECTED,
            desc: "Disconnected",
        }
    }
}

pub struct UiInput<'a> {
    pub connected: bool,
    pub busy: bool,
    pub cooling: bool,
    pub failed_intent: Intent,
    pub status: Option<&'a ClientStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiUpdate {
    pub snapshot: UiSnapshot,
    pub failed_intent: Intent,
    pub menu_changed: bool,
    pub icon_changed: bool,
    pub tooltip_changed: bool,
    /// Timestamp that starts the staleness deadline, when consumed.
    pub stale_ts: Option<i64>,
}

/// Computes the tray view, clears a resolved helper error, and reports changes.
pub fn update_ui(prev: &UiSnapshot, input: UiInput<'_>) -> UiUpdate {
    let connected = input.connected;
    let mut icon = if connected {
        ICON_CONNECTED
    } else {
        ICON_DISCONNECTED
    };
    let mut desc = if connected {
        "Interface up"
    } else {
        "Disconnected"
    };
    let mut failed_intent = input.failed_intent;
    let mut stale_ts = None;

    let (status_label, action_label, action_sensitive) = if input.busy {
        icon = prev.icon;
        desc = prev.desc;
        (
            "Beam: working...".to_string(),
            prev.action_label.clone(),
            false,
        )
    } else {
        if should_clear_helper_error(failed_intent, connected) {
            failed_intent = Intent::None;
        }
        let status_label = if failed_intent != Intent::None {
            "Beam: error".to_string()
        } else if let (true, Some(status)) = (connected, input.status) {
            if status.ts.is_some_and(|ts| ts > 0) {
                stale_ts = status.ts;
            }
            match status.state.as_str() {
                "connected" => {
                    icon = ICON_CONNECTED;
                    desc = "Connected";
                    match status.rtt_ms {
                        Some(rtt) if rtt >= 0 => {
                            format!("Beam: connected ({rtt} ms)")
                        }
                        _ => "Beam: connected".to_string(),
                    }
                }
                "idle" => {
                    icon = ICON_CONNECTED;
                    desc = "Idle";
                    "Beam: idle".to_string()
                }
                "waiting_network" => {
                    icon = ICON_ACQUIRING;
                    desc = "Waiting for network";
                    "Beam: waiting for network...".to_string()
                }
                "reconnecting" => {
                    icon = ICON_ACQUIRING;
                    if status.reason == "dial_failures" {
                        desc = "Degraded";
                        "Beam: degraded (dial failures)".to_string()
                    } else {
                        desc = "Reconnecting";
                        "Beam: reconnecting...".to_string()
                    }
                }
                _ => {
                    icon = ICON_ACQUIRING;
                    desc = "Reconnecting";
                    "Beam: reconnecting...".to_string()
                }
            }
        } else if connected {
            "Beam: interface up".to_string()
        } else {
            "Beam: interface down".to_string()
        };
        let action_label = if connected {
            "Disconnect".to_string()
        } else {
            "Connect".to_string()
        };
        (status_label, action_label, !input.cooling)
    };

    let status_changed = status_label != prev.status_label;
    let action_label_changed = action_label != prev.action_label;
    let sensitivity_changed = action_sensitive != prev.action_sensitive;
    let menu_changed = status_changed || action_label_changed || sensitivity_changed;
    let icon_changed = icon != prev.icon || desc != prev.desc;
    let tooltip_changed = status_changed;

    UiUpdate {
        snapshot: UiSnapshot {
            status_label,
            action_label,
            action_sensitive,
            icon,
            desc,
        },
        failed_intent,
        menu_changed,
        icon_changed,
        tooltip_changed,
        stale_ts,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItemProps {
    pub label: Option<String>,
    pub enabled: bool,
    pub visible: bool,
    pub separator: bool,
    pub submenu: bool,
}

/// Returns the menu item properties for a valid dbusmenu item id.
pub fn menu_item_props(id: i32, ui: &UiSnapshot) -> Option<MenuItemProps> {
    let props = match id {
        MENU_ID_ROOT => MenuItemProps {
            label: None,
            enabled: true,
            visible: true,
            separator: false,
            submenu: true,
        },
        MENU_ID_STATUS => MenuItemProps {
            label: Some(ui.status_label.clone()),
            enabled: false,
            visible: true,
            separator: false,
            submenu: false,
        },
        MENU_ID_ACTION => MenuItemProps {
            label: Some(ui.action_label.clone()),
            enabled: ui.action_sensitive,
            visible: true,
            separator: false,
            submenu: false,
        },
        MENU_ID_SEP => MenuItemProps {
            label: None,
            enabled: true,
            visible: true,
            separator: true,
            submenu: false,
        },
        MENU_ID_QUIT => MenuItemProps {
            label: Some("Quit".to_string()),
            enabled: true,
            visible: true,
            separator: false,
            submenu: false,
        },
        _ => return None,
    };
    Some(props)
}

/// Parent ids outside the fixed menu fall back to the root, as in the old tray.
pub fn normalize_parent_id(parent_id: i32) -> i32 {
    if (MENU_ID_ROOT..=MENU_ID_QUIT).contains(&parent_id) {
        parent_id
    } else {
        MENU_ID_ROOT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: &str) -> ClientStatus {
        ClientStatus {
            state: state.to_string(),
            reason: String::new(),
            rtt_ms: None,
            ts: None,
            pid: None,
        }
    }

    fn view(input: UiInput<'_>) -> UiUpdate {
        update_ui(&UiSnapshot::initial(), input)
    }

    #[test]
    fn intent_decodes_from_helper_command() {
        assert_eq!(intent_for_command(Some("up")), Intent::Up);
        assert_eq!(intent_for_command(Some("down")), Intent::Down);
        assert_eq!(intent_for_command(Some("restart")), Intent::None);
        assert_eq!(intent_for_command(None), Intent::None);
    }

    #[test]
    fn helper_error_clears_only_when_target_state_reached() {
        assert!(!should_clear_helper_error(Intent::None, true));
        assert!(!should_clear_helper_error(Intent::None, false));
        assert!(should_clear_helper_error(Intent::Up, true));
        assert!(!should_clear_helper_error(Intent::Up, false));
        assert!(should_clear_helper_error(Intent::Down, false));
        assert!(!should_clear_helper_error(Intent::Down, true));
    }

    #[test]
    fn error_label_clears_on_external_tunnel_change() {
        let down = UiSnapshot::initial();
        let failed_up = update_ui(
            &down,
            UiInput {
                connected: false,
                busy: false,
                cooling: false,
                failed_intent: Intent::Up,
                status: None,
            },
        );
        assert_eq!(failed_up.snapshot.status_label, "Beam: error");
        assert_eq!(failed_up.failed_intent, Intent::Up);

        let recovered = update_ui(
            &failed_up.snapshot,
            UiInput {
                connected: true,
                busy: false,
                cooling: false,
                failed_intent: failed_up.failed_intent,
                status: None,
            },
        );
        assert_eq!(recovered.failed_intent, Intent::None);
        assert_eq!(recovered.snapshot.status_label, "Beam: interface up");
        assert_eq!(recovered.snapshot.action_label, "Disconnect");

        let failed_down = update_ui(
            &recovered.snapshot,
            UiInput {
                connected: true,
                busy: false,
                cooling: false,
                failed_intent: Intent::Down,
                status: None,
            },
        );
        assert_eq!(failed_down.snapshot.status_label, "Beam: error");
        let recovered_down = update_ui(
            &failed_down.snapshot,
            UiInput {
                connected: false,
                busy: false,
                cooling: false,
                failed_intent: failed_down.failed_intent,
                status: None,
            },
        );
        assert_eq!(recovered_down.failed_intent, Intent::None);
        assert_eq!(recovered_down.snapshot.status_label, "Beam: interface down");
        assert_eq!(recovered_down.snapshot.action_label, "Connect");
    }

    #[test]
    fn status_parse_sanitizes_and_bounds_fields() {
        let huge = "A".repeat(200);
        let text = format!(
            "state=connected\r\nreason=dial_failures\x1b[31m{huge}\nrtt_ms=42\n\
             ts=1700000000\npid=123\ndrops=tun_tx_full:3\n"
        );
        let parsed = ClientStatus::parse(&text).expect("state present");
        assert_eq!(parsed.state, "connected");
        assert!(parsed.reason.starts_with("dial_failures[31m"));
        assert_eq!(parsed.reason.len(), STATUS_FIELD_MAX);
        assert!(!parsed.reason.contains('\u{1b}'));
        assert_eq!(parsed.rtt_ms, Some(42));
        assert_eq!(parsed.ts, Some(1_700_000_000));
        assert_eq!(parsed.pid, Some(123));
        assert_eq!(sanitize_field(&huge, 5), "AAAAA");
    }

    #[test]
    fn status_parse_ignores_malformed_and_out_of_range_fields() {
        assert!(ClientStatus::parse("rtt_ms=10\nts=5\n").is_none());

        let parsed = ClientStatus::parse(
            "state=connected\nrtt_ms=999999\nts=0\npid=-4\nreason=\nstate=idle\n",
        )
        .expect("state present");
        assert_eq!(parsed.state, "idle");
        assert_eq!(parsed.rtt_ms, None);
        assert_eq!(parsed.ts, None);
        assert_eq!(parsed.pid, None);

        let parsed = ClientStatus::parse("state=connected\npid=999999999999\n").unwrap();
        assert_eq!(parsed.pid, None);

        let status = ClientStatus::parse("state=connected\nrtt_ms=60000\n").unwrap();
        assert_eq!(status.rtt_ms, Some(60_000));
    }

    #[test]
    fn status_validation_checks_pid_and_staleness() {
        let status = ClientStatus::parse("state=connected\npid=77\nts=100\n").unwrap();
        assert!(status.is_usable(190, |pid| pid == 77));
        assert!(!status.is_usable(191, |pid| pid == 77));
        assert!(!status.is_usable(190, |_| false));

        let no_pid = ClientStatus::parse("state=idle\n").unwrap();
        assert!(no_pid.is_usable(10_000, |_| false));
    }

    #[test]
    fn status_labels_match_tray_contract() {
        let connected = view(UiInput {
            connected: false,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: None,
        });
        assert_eq!(connected.snapshot.status_label, "Beam: interface down");
        assert_eq!(connected.snapshot.icon, ICON_DISCONNECTED);
        assert_eq!(connected.snapshot.desc, "Disconnected");

        let up = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: None,
        });
        assert_eq!(up.snapshot.status_label, "Beam: interface up");
        assert_eq!(up.snapshot.action_label, "Disconnect");
        assert_eq!(up.snapshot.icon, ICON_CONNECTED);
        assert_eq!(up.snapshot.desc, "Interface up");

        let mut connected_status = status("connected");
        connected_status.rtt_ms = Some(37);
        let connected_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&connected_status),
        });
        assert_eq!(
            connected_view.snapshot.status_label,
            "Beam: connected (37 ms)"
        );
        assert_eq!(connected_view.snapshot.icon, ICON_CONNECTED);
        assert_eq!(connected_view.snapshot.desc, "Connected");

        let connected_no_rtt = status("connected");
        let view_no_rtt = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&connected_no_rtt),
        });
        assert_eq!(view_no_rtt.snapshot.status_label, "Beam: connected");

        let idle = status("idle");
        let idle_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&idle),
        });
        assert_eq!(idle_view.snapshot.status_label, "Beam: idle");
        assert_eq!(idle_view.snapshot.icon, ICON_CONNECTED);
        assert_eq!(idle_view.snapshot.desc, "Idle");

        let waiting = status("waiting_network");
        let waiting_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&waiting),
        });
        assert_eq!(
            waiting_view.snapshot.status_label,
            "Beam: waiting for network..."
        );
        assert_eq!(waiting_view.snapshot.icon, ICON_ACQUIRING);

        let mut degraded = status("reconnecting");
        degraded.reason = "dial_failures".to_string();
        let degraded_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&degraded),
        });
        assert_eq!(
            degraded_view.snapshot.status_label,
            "Beam: degraded (dial failures)"
        );
        assert_eq!(degraded_view.snapshot.desc, "Degraded");

        let reconnecting = status("reconnecting");
        let reconnecting_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&reconnecting),
        });
        assert_eq!(
            reconnecting_view.snapshot.status_label,
            "Beam: reconnecting..."
        );
        assert_eq!(reconnecting_view.snapshot.icon, ICON_ACQUIRING);
        assert_eq!(reconnecting_view.snapshot.desc, "Reconnecting");

        let unknown = status("secret-state-value");
        let unknown_view = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&unknown),
        });
        assert_eq!(unknown_view.snapshot.status_label, "Beam: reconnecting...");
        assert!(
            !unknown_view
                .snapshot
                .status_label
                .contains("secret-state-value")
        );
    }

    #[test]
    fn error_label_never_echoes_status_or_helper_details() {
        let mut bad = status("connected;secret");
        bad.reason = "secret-reason".to_string();
        let update = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::Down,
            status: Some(&bad),
        });
        assert_eq!(update.snapshot.status_label, "Beam: error");
        assert!(!update.snapshot.status_label.contains("secret"));
        assert!(!update.snapshot.desc.contains("secret"));
    }

    #[test]
    fn busy_and_cooldown_drive_action_state() {
        let mut prev = UiSnapshot::initial();
        prev.status_label = "Beam: connected".to_string();
        prev.action_label = "Disconnect".to_string();
        prev.icon = ICON_CONNECTED;
        prev.desc = "Connected";

        let busy = update_ui(
            &prev,
            UiInput {
                connected: true,
                busy: true,
                cooling: false,
                failed_intent: Intent::None,
                status: None,
            },
        );
        assert_eq!(busy.snapshot.status_label, "Beam: working...");
        assert_eq!(busy.snapshot.action_label, "Disconnect");
        assert!(!busy.snapshot.action_sensitive);
        assert_eq!(busy.snapshot.icon, ICON_CONNECTED);
        assert_eq!(busy.snapshot.desc, "Connected");
        assert!(busy.menu_changed);
        assert!(busy.tooltip_changed);
        assert!(!busy.icon_changed);

        let cooling = update_ui(
            &UiSnapshot::initial(),
            UiInput {
                connected: false,
                busy: false,
                cooling: true,
                failed_intent: Intent::None,
                status: None,
            },
        );
        assert_eq!(cooling.snapshot.action_label, "Connect");
        assert!(!cooling.snapshot.action_sensitive);
        assert!(cooling.menu_changed);
        assert!(!cooling.icon_changed);
        assert!(cooling.tooltip_changed);

        let expired = update_ui(
            &cooling.snapshot,
            UiInput {
                connected: false,
                busy: false,
                cooling: false,
                failed_intent: Intent::None,
                status: None,
            },
        );
        assert!(expired.snapshot.action_sensitive);
        assert!(expired.menu_changed);
        assert!(!expired.icon_changed);
        assert!(!expired.tooltip_changed);
    }

    #[test]
    fn unchanged_view_emits_nothing() {
        let prev = UiSnapshot::initial();
        let update = update_ui(
            &prev,
            UiInput {
                connected: false,
                busy: false,
                cooling: false,
                failed_intent: Intent::None,
                status: None,
            },
        );
        assert_eq!(update.snapshot.status_label, "Beam: interface down");
        assert!(update.tooltip_changed);

        let second = update_ui(
            &update.snapshot,
            UiInput {
                connected: false,
                busy: false,
                cooling: false,
                failed_intent: Intent::None,
                status: None,
            },
        );
        assert!(!second.menu_changed);
        assert!(!second.icon_changed);
        assert!(!second.tooltip_changed);
        assert_eq!(second.snapshot, update.snapshot);
    }

    #[test]
    fn staleness_timestamp_only_set_when_status_is_used() {
        let mut connected = status("connected");
        connected.ts = Some(1_700_000_000);
        let used = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&connected),
        });
        assert_eq!(used.stale_ts, Some(1_700_000_000));

        let busy = view(UiInput {
            connected: true,
            busy: true,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&connected),
        });
        assert_eq!(busy.stale_ts, None);

        let failed = view(UiInput {
            connected: true,
            busy: false,
            cooling: false,
            failed_intent: Intent::Down,
            status: Some(&connected),
        });
        assert_eq!(failed.stale_ts, None);

        let disconnected = view(UiInput {
            connected: false,
            busy: false,
            cooling: false,
            failed_intent: Intent::None,
            status: Some(&connected),
        });
        assert_eq!(disconnected.stale_ts, None);
    }

    #[test]
    fn menu_layout_matches_contract() {
        let mut ui = UiSnapshot::initial();
        ui.status_label = "Beam: connected".to_string();
        ui.action_label = "Disconnect".to_string();
        ui.action_sensitive = false;

        assert_eq!(MENU_ROOT_CHILDREN, [1, 2, 3, 4]);
        assert_eq!(normalize_parent_id(-1), MENU_ID_ROOT);
        assert_eq!(normalize_parent_id(99), MENU_ID_ROOT);
        assert_eq!(normalize_parent_id(MENU_ID_ACTION), MENU_ID_ACTION);

        let root = menu_item_props(MENU_ID_ROOT, &ui).unwrap();
        assert!(root.submenu);
        assert!(root.enabled && root.visible && !root.separator);
        assert_eq!(root.label, None);

        let status_item = menu_item_props(MENU_ID_STATUS, &ui).unwrap();
        assert_eq!(status_item.label.as_deref(), Some("Beam: connected"));
        assert!(!status_item.enabled);
        assert!(status_item.visible && !status_item.separator && !status_item.submenu);

        let action = menu_item_props(MENU_ID_ACTION, &ui).unwrap();
        assert_eq!(action.label.as_deref(), Some("Disconnect"));
        assert!(!action.enabled);
        assert!(action.visible);

        let sep = menu_item_props(MENU_ID_SEP, &ui).unwrap();
        assert!(sep.separator);
        assert!(sep.enabled && sep.visible);
        assert_eq!(sep.label, None);

        let quit = menu_item_props(MENU_ID_QUIT, &ui).unwrap();
        assert_eq!(quit.label.as_deref(), Some("Quit"));
        assert!(quit.enabled && quit.visible);
        assert!(menu_item_props(5, &ui).is_none());
    }
}
