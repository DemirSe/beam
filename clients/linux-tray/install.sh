#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  sudo [CONFIG_SRC=/path/to/client.toml] [BEAM_CLIENT_BIN=/path/to/beam-client] [INSTALL_USER=<user>] ./install.sh
  sudo ./install.sh --uninstall [--purge]

Installs the native Linux beam-client service, GTK tray (beam-tray), and
fixed-command root helper (beam-helper).
EOF
}

UNINSTALL=0
PURGE=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$PURGE" = "1" ] && [ "$UNINSTALL" != "1" ]; then
    echo "--purge requires --uninstall" >&2
    exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

command -v systemctl >/dev/null 2>&1 || {
    echo "systemctl is required: the tray controls beam-client through systemd" >&2
    exit 1
}

if [ "$UNINSTALL" = "1" ]; then
    systemctl stop beam-client 2>/dev/null || true
    if systemctl is-active --quiet beam-client 2>/dev/null; then
        echo "cannot stop beam-client; aborting uninstall" >&2
        exit 1
    fi
    if [ -x /usr/local/bin/beam-client ]; then
        /usr/local/bin/beam-client --cleanup-routes || {
            echo "route cleanup failed; leaving service and files in place" >&2
            exit 1
        }
    fi
    systemctl disable beam-client.service 2>/dev/null || true
    systemctl disable beam-dns-reset.service 2>/dev/null || true
    rm -f \
        /etc/systemd/system/beam-client.service \
        /etc/systemd/system/beam-dns-reset.service \
        /usr/local/bin/beam-client \
        /usr/local/bin/beam-tray \
        /usr/local/libexec/beam-helper \
        /etc/beam/allowed-user \
        /etc/sysctl.d/99-beam-client-bbr.conf \
        /etc/modules-load.d/beam-bbr.conf \
        /usr/share/applications/beam-tray.desktop
    if [ "$PURGE" = "1" ]; then
        rm -f /etc/beam/client.toml
    fi
    systemctl daemon-reload 2>/dev/null || true
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    if [ "$PURGE" = "1" ]; then
        echo "uninstalled (config purged)"
    else
        echo "uninstalled (/etc/beam/client.toml preserved; pass --purge to remove it)"
    fi
    exit 0
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
if [ -z "${UNIT_SRC:-}" ]; then
    if [ -r "$HERE/beam-client.service" ]; then
        UNIT_SRC="$HERE/beam-client.service"
    else
        UNIT_SRC="$REPO_ROOT/deploy/beam-client.service"
    fi
fi
BEAM_CLIENT_BIN="${BEAM_CLIENT_BIN:-}"
CONFIG_SRC="${CONFIG_SRC:-}"
INSTALL_USER="${INSTALL_USER:-${SUDO_USER:-}}"

# The helper compares allowed-user with the invoking name, so a typo or a
# numeric uid would install cleanly and leave the tray unable to call it.
# Keep the raw input for errors and reject any account with uid 0.
resolve_install_user() {
    local raw="$1" name uid
    name=$(id -nu -- "$raw" 2>/dev/null) || {
        echo "INSTALL_USER=$raw does not resolve to a user" >&2
        return 1
    }
    if [ -z "$name" ]; then
        echo "INSTALL_USER=$raw does not resolve to a user" >&2
        return 1
    fi
    if [ "$name" = root ]; then
        echo "INSTALL_USER must be the desktop user, not root" >&2
        return 1
    fi
    uid=$(id -u -- "$name" 2>/dev/null) || {
        echo "INSTALL_USER=$raw does not resolve to a uid" >&2
        return 1
    }
    if [ "$uid" = 0 ]; then
        echo "INSTALL_USER=$raw resolves to uid 0; use the desktop user" >&2
        return 1
    fi
    printf '%s\n' "$name"
}

if [ -z "$INSTALL_USER" ] || [ "$INSTALL_USER" = root ]; then
    echo "run via sudo from the desktop user, or set INSTALL_USER=<name>" >&2
    exit 1
fi
INSTALL_USER=$(resolve_install_user "$INSTALL_USER") || exit 1

if [ -z "$BEAM_CLIENT_BIN" ]; then
    if [ -x "$HERE/beam-client" ]; then
        BEAM_CLIENT_BIN="$HERE/beam-client"
    elif [ -x "$REPO_ROOT/target/release/beam-client" ]; then
        BEAM_CLIENT_BIN="$REPO_ROOT/target/release/beam-client"
    elif [ -x /usr/local/bin/beam-client ]; then
        BEAM_CLIENT_BIN=/usr/local/bin/beam-client
    else
        echo "missing beam-client binary; build first: cargo build --release -p beam-client (or set BEAM_CLIENT_BIN)" >&2
        exit 1
    fi
fi
[ -x "$BEAM_CLIENT_BIN" ] || { echo "missing or non-executable BEAM_CLIENT_BIN=$BEAM_CLIENT_BIN" >&2; exit 1; }

if [ -z "$CONFIG_SRC" ]; then
    if [ -f /etc/beam/client.toml ]; then
        CONFIG_SRC=/etc/beam/client.toml
    else
        echo "set CONFIG_SRC to your client.toml (start from config.client.example.toml)" >&2
        exit 1
    fi
fi
[ -r "$CONFIG_SRC" ] || { echo "missing or unreadable $CONFIG_SRC" >&2; exit 1; }
[ -r "$UNIT_SRC" ] || { echo "missing $UNIT_SRC" >&2; exit 1; }
[ -x "$HERE/beam-tray" ] || { echo "build first: $HERE/build.sh" >&2; exit 1; }
[ -x "$HERE/beam-helper" ] || { echo "build first: $HERE/build.sh" >&2; exit 1; }
[ -r "$HERE/99-beam-client-bbr.conf" ] || { echo "missing $HERE/99-beam-client-bbr.conf" >&2; exit 1; }

for dir in /etc/sysctl.d; do
    if [ ! -d "$dir" ]; then
        install -d -m 0755 "$dir" || {
            echo "could not create $dir; the installed files need it" >&2
            exit 1
        }
    fi
done

STAGE_DIR=
BACKUP_DIR=
BACKUP_READY=0
INSTALL_COMMITTED=0
SERVICE_WAS_ACTIVE=0
DNS_RESET_STATE=
CLIENT_STATE=
CONFIG_BAK_KEEP=3

cleanup() {
    local status=$? keep_backup=0
    if [ "$BACKUP_READY" = "1" ] && [ "$INSTALL_COMMITTED" = "0" ]; then
        if ! rollback_live; then
            keep_backup=1
            status=1
            printf 'installer: rollback incomplete; backup kept at %s\n' "$BACKUP_DIR" >&2
        fi
    fi
    if [ -n "$STAGE_DIR" ]; then
        rm -rf "$STAGE_DIR"
    fi
    if [ "$keep_backup" = "0" ] && [ -n "$BACKUP_DIR" ]; then
        rm -rf "$BACKUP_DIR"
    fi
    return "$status"
}
trap cleanup EXIT

install -d -m 0755 /usr/local/bin /usr/local/libexec /usr/local/lib /etc/beam
MANAGED_PATHS=(
    /etc/beam/client.toml
    /etc/beam/allowed-user
    /usr/local/bin/beam-client
    /usr/local/libexec/beam-helper
    /usr/local/bin/beam-tray
    /etc/systemd/system/beam-client.service
    /etc/systemd/system/beam-dns-reset.service
    /etc/systemd/system/multi-user.target.wants/beam-dns-reset.service
    /etc/sysctl.d/99-beam-client-bbr.conf
    /etc/modules-load.d/beam-bbr.conf
    /usr/share/applications/beam-tray.desktop
)

backup_live() {
    local src dest
    for src in "${MANAGED_PATHS[@]}"; do
        if [ -e "$src" ] || [ -L "$src" ]; then
            dest="$BACKUP_DIR$src"
            install -d -m 0755 "$(dirname "$dest")"
            cp -a "$src" "$dest"
        fi
    done
}

backup_config() {
    local dir="$1" dest
    [ -f "$dir/client.toml" ] || return 0
    dest="$dir/client.toml.bak-$(date -u +%Y%m%dT%H%M%S%NZ)"
    install -m 0600 "$dir/client.toml" "$dest"
}

# Timestamp suffixes sort in time order. Keep the newest copies, including
# the one made by this install. Match only generated suffixes so operator
# files such as client.toml.bak-pre-upgrade stay untouched.
prune_config_backups() {
    local old name
    old=$(find /etc/beam -maxdepth 1 -type f \
        -name 'client.toml.bak-????????T???????????????Z' \
        -printf '%f\n' | LC_ALL=C sort | head -n -"$CONFIG_BAK_KEEP")
    if [ -n "$old" ]; then
        while IFS= read -r name; do
            rm -f "/etc/beam/$name"
        done <<< "$old"
    fi
}

# systemctl returns 0 for static, generated and enabled-runtime units. Only
# enabled and enabled-runtime are enablement we can restore on rollback.
# A masked unit must stop the install before its unit file is written.
unit_enable_state() {
    local unit="$1" state
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case "$state" in
        masked|masked-runtime)
            echo "installer: $unit is masked; unmask it before installing" >&2
            return 1
            ;;
    esac
    printf '%s\n' "$state"
}

restore_unit_enablement() {
    local unit="$1" state="$2"
    case "$state" in
        enabled)
            if ! systemctl enable "$unit" >/dev/null 2>&1; then
                echo "installer: could not restore $unit enablement" >&2
                return 1
            fi
            ;;
        enabled-runtime)
            if ! systemctl enable --runtime "$unit" >/dev/null 2>&1; then
                echo "installer: could not restore $unit runtime enablement" >&2
                return 1
            fi
            ;;
        *)
            systemctl disable "$unit" >/dev/null 2>&1 || true
            ;;
    esac
}

rollback_live() {
    local path failed=0
    for path in "${MANAGED_PATHS[@]}"; do
        if [ -e "$BACKUP_DIR$path" ] || [ -L "$BACKUP_DIR$path" ]; then
            if ! cp -a "$BACKUP_DIR$path" "$path"; then
                echo "installer: could not restore $path" >&2
                failed=1
            fi
        elif ! rm -f "$path"; then
            echo "installer: could not remove $path" >&2
            failed=1
        fi
    done
    systemctl daemon-reload 2>/dev/null || true
    if ! restore_unit_enablement beam-client.service "$CLIENT_STATE"; then
        failed=1
    fi
    if ! restore_unit_enablement beam-dns-reset.service "$DNS_RESET_STATE"; then
        failed=1
    fi
    if [ "$failed" = "0" ] && [ "$SERVICE_WAS_ACTIVE" = "1" ]; then
        if ! systemctl start beam-client 2>/dev/null; then
            echo "installer: could not restart beam-client after rollback" >&2
            failed=1
        fi
    fi
    return "$failed"
}

# Stage and validate the binary and config before stopping the live service or
# touching any live file.
STAGE_DIR=$(mktemp -d /usr/local/lib/.beam-stage.XXXXXX)
install -m 0755 "$BEAM_CLIENT_BIN" "$STAGE_DIR/beam-client"
install -m 0600 "$CONFIG_SRC" "$STAGE_DIR/client.toml"
"$STAGE_DIR/beam-client" --check -c "$STAGE_DIR/client.toml"

# Read enablement before taking a backup: a state-read failure must abort
# before the EXIT trap can roll back with empty states.
DNS_RESET_STATE=$(unit_enable_state beam-dns-reset.service) || exit 1
CLIENT_STATE=$(unit_enable_state beam-client) || exit 1

BACKUP_DIR=$(mktemp -d /usr/local/lib/.beam-backup.XXXXXX)
backup_live
BACKUP_READY=1

if systemctl is-active --quiet beam-client 2>/dev/null; then
    SERVICE_WAS_ACTIVE=1
fi

stop_rc=0
systemctl stop beam-client 2>/dev/null || stop_rc=$?
if systemctl is-active --quiet beam-client 2>/dev/null; then
    echo "cannot stop beam-client; live files and config were not replaced" >&2
    BACKUP_READY=0
    exit 1
fi
if [ "$stop_rc" -ne 0 ]; then
    echo "warning: systemctl stop beam-client returned $stop_rc; the unit is inactive" >&2
fi

backup_config /etc/beam
install -m 0600 "$STAGE_DIR/client.toml" /etc/beam/client.toml
printf '%s\n' "$INSTALL_USER" > /etc/beam/allowed-user
chmod 0644 /etc/beam/allowed-user

mv -f "$STAGE_DIR/beam-client" /usr/local/bin/beam-client
rm -rf "$STAGE_DIR"
STAGE_DIR=

install -m 0755 "$HERE/beam-helper" /usr/local/libexec/beam-helper
chown root:root /usr/local/libexec/beam-helper
chmod 4755 /usr/local/libexec/beam-helper
install -m 0755 "$HERE/beam-tray" /usr/local/bin/beam-tray

# Preserve an operator's uncommented ctrld-off/dns-off lines from an existing
# beam-client.service by migrating them into a systemd drop-in before replacing
# the base unit.
if [ -f /etc/systemd/system/beam-client.service ] &&
   [ ! -f /etc/systemd/system/beam-client.service.d/10-ctrld.conf ] &&
   grep -qE '^[[:space:]]*ExecStartPost=\+/usr/local/libexec/beam-helper[[:space:]]+ctrld-off' \
       /etc/systemd/system/beam-client.service; then
    install -d -m 0755 /etc/systemd/system/beam-client.service.d
    cat > /etc/systemd/system/beam-client.service.d/10-ctrld.conf <<'EOF'
[Unit]
After=ctrld.service

[Service]
ExecStartPost=+/usr/local/libexec/beam-helper ctrld-off
ExecStopPost=+/usr/local/libexec/beam-helper dns-off
EOF
    chmod 0644 /etc/systemd/system/beam-client.service.d/10-ctrld.conf
    echo "preserved ctrld helper hooks in /etc/systemd/system/beam-client.service.d/10-ctrld.conf"
fi

install -m 0644 "$UNIT_SRC" /etc/systemd/system/beam-client.service

cat > /etc/systemd/system/beam-dns-reset.service <<'EOF'
[Unit]
Description=Restore saved ctrld drop-in after a beam client reboot
After=systemd-resolved.service ctrld.service
Before=beam-client.service
ConditionPathExists=|/etc/systemd/resolved.conf.d/10-controld.conf.beam-off
ConditionPathExists=|/etc/systemd/resolved.conf.d/10-controld.conf.beam-reload

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/beam-helper restore-dns

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/beam-dns-reset.service
systemctl daemon-reload
systemctl enable beam-dns-reset.service
# Leave beam-client disabled on install; the operator or tray decides when to start it.
if ! systemctl disable beam-client.service >/dev/null 2>&1; then
    echo "installer: could not disable beam-client" >&2
    exit 1
fi

if command -v restorecon >/dev/null 2>&1; then
    restorecon -RFv /usr/local/bin/beam-client /usr/local/libexec/beam-helper \
        /usr/local/bin/beam-tray /etc/beam /etc/systemd/system/beam-client.service \
        /etc/systemd/system/beam-dns-reset.service \
        /usr/share/applications/beam-tray.desktop >/dev/null 2>&1 || true
    chcon -t bin_t /usr/local/bin/beam-client /usr/local/libexec/beam-helper \
        /usr/local/bin/beam-tray 2>/dev/null || true
fi

install -d -m 0755 /usr/share/applications
cat > /usr/share/applications/beam-tray.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=Beam Tray
GenericName=Beam tunnel control
Comment=Connect or disconnect the beam TUN tunnel
Exec=/usr/local/bin/beam-tray
Icon=network-vpn
Terminal=false
Categories=Network;
StartupNotify=false
EOF
chmod 0644 /usr/share/applications/beam-tray.desktop

# BBR is sender-side: it helps TCP uploads on lossy/high-RTT links, not
# downloads. Enable it only when this kernel actually exposes the algorithm.
# Keep the install usable on old kernels without BBR. This runs last, after
# every live file write has succeeded, and the sysctl apply is its final
# fallible step: it changes the running kernel, which rollback cannot undo.
if command -v modprobe >/dev/null 2>&1; then
    modprobe tcp_bbr 2>/dev/null || true
fi
if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    if command -v modinfo >/dev/null 2>&1 && modinfo tcp_bbr >/dev/null 2>&1; then
        install -d -m 0755 /etc/modules-load.d
        {
            printf 'tcp_bbr\n'
            if modinfo sch_fq >/dev/null 2>&1; then
                printf 'sch_fq\n'
            fi
        } > /etc/modules-load.d/beam-bbr.conf
        chmod 0644 /etc/modules-load.d/beam-bbr.conf
    fi
    install -m 0644 "$HERE/99-beam-client-bbr.conf" /etc/sysctl.d/99-beam-client-bbr.conf
    sysctl -p /etc/sysctl.d/99-beam-client-bbr.conf >/dev/null 2>&1 || true
    if [ "$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null)" = bbr ]; then
        echo "enabled: bbr congestion control and fq default qdisc"
    else
        echo "warning: BBR is available but did not become the live default" >&2
    fi
else
    rm -f /etc/sysctl.d/99-beam-client-bbr.conf
    echo "warning: kernel does not expose tcp_bbr; BBR/fq not enabled" >&2
fi
INSTALL_COMMITTED=1
prune_config_backups
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true

echo "installed native beam-client and beam-tray; service is not enabled or started"
if command -v ldconfig >/dev/null 2>&1; then
    if ! ldconfig -p 2>/dev/null | grep -qE 'lib(ayatana-)?appindicator3\.so\.1'; then
        echo "note: beam-tray needs libayatana-appindicator3-1 (Debian/Ubuntu) or libayatana-appindicator-gtk3 (Fedora)" >&2
    fi
fi
echo "launch: /usr/local/bin/beam-tray"
