#!/usr/bin/env bash
# Fleet status and release updater for beam (Android, Linux client, remote server).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ACCESS_DOC="$ROOT/_local/NEW-HOST-ACCESS.md"
WORKDIR=""

cleanup() {
    if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT

say() { printf 'fleet: %s\n' "$*"; }
die() { printf 'fleet: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage:
  fleet.sh status
  fleet.sh update <android|linux|server|all>
  fleet.sh -h | --help

Environment overrides:
  BEAM_RELEASE_TAG   GitHub release tag to use (default: latest release)
  ANDROID_SERIAL     Target ADB device serial
  BEAM_SERVER_HOST   Remote server hostname/IP (fallback: _local/NEW-HOST-ACCESS.md)
  BEAM_SERVER_USER   Remote SSH user
  BEAM_SERVER_PORT   Remote SSH port
  BEAM_SERVER_KEY    Remote SSH identity file
EOF
}

ensure_workdir() {
    if [ -z "$WORKDIR" ]; then
        WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/beam-fleet.XXXXXX")"
    fi
}

run_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

adb_cmd() {
    if [ -n "${ANDROID_SERIAL:-}" ]; then
        adb -s "$ANDROID_SERIAL" "$@"
    else
        adb "$@"
    fi
}

SERVER_HOST=""
SERVER_USER=""
SERVER_PORT=""
SERVER_KEY=""
SSH_OPTS=()
SCP_OPTS=()
SSH_TARGET=""

resolve_server() {
    SERVER_HOST="${BEAM_SERVER_HOST:-}"
    SERVER_USER="${BEAM_SERVER_USER:-}"
    SERVER_PORT="${BEAM_SERVER_PORT:-}"
    SERVER_KEY="${BEAM_SERVER_KEY:-}"

    if [ -f "$ACCESS_DOC" ]; then
        local host_line
        host_line="$(grep -m1 '^Host:' "$ACCESS_DOC" 2>/dev/null || true)"
        if [ -n "$host_line" ]; then
            if [ -z "$SERVER_HOST" ]; then
                SERVER_HOST="$(printf '%s\n' "$host_line" | awk '{print $2}')"
            fi
            if [ -z "$SERVER_USER" ]; then
                SERVER_USER="$(printf '%s\n' "$host_line" | sed -n 's/.*Admin:[[:space:]]*\([^,[:space:]]*\).*/\1/p')"
            fi
            if [ -z "$SERVER_PORT" ]; then
                SERVER_PORT="$(printf '%s\n' "$host_line" | sed -n 's/.*SSH port[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
            fi
            if [ -z "$SERVER_KEY" ]; then
                SERVER_KEY="$(printf '%s\n' "$host_line" | sed -n 's/.*`\([^`]*\/\.ssh\/[^`]*\)`.*/\1/p')"
            fi
        fi
    fi

    SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5)
    SCP_OPTS=(-o BatchMode=yes -o ConnectTimeout=5)
    if [ -n "$SERVER_PORT" ]; then
        SSH_OPTS+=(-p "$SERVER_PORT")
        SCP_OPTS+=(-P "$SERVER_PORT")
    fi
    if [ -n "$SERVER_KEY" ] && [ -r "$SERVER_KEY" ]; then
        SSH_OPTS+=(-i "$SERVER_KEY")
        SCP_OPTS+=(-i "$SERVER_KEY")
    fi
    if [ -n "$SERVER_HOST" ]; then
        if [ -n "$SERVER_USER" ]; then
            SSH_TARGET="${SERVER_USER}@${SERVER_HOST}"
        else
            SSH_TARGET="$SERVER_HOST"
        fi
    else
        SSH_TARGET=""
    fi
}

gh_cmd() {
    (cd "$ROOT" && gh "$@")
}

verify_asset_pin() {
    local dir="$1"
    local asset="$2"
    local pin="${asset}.sha256"
    local base pin_target
    base="$(basename "$asset")"
    [ -f "$pin" ] || die "matching checksum pin missing for $base"
    pin_target="$(awk '{print $2; exit}' "$pin" | sed 's/^\*//')"
    [ "$pin_target" = "$base" ] || die "checksum pin $(basename "$pin") references '$pin_target', expected '$base'"
    (cd "$dir" && sha256sum -c "$(basename "$pin")")
}

resolve_release_tag() {
    if [ -n "${BEAM_RELEASE_TAG:-}" ]; then
        printf '%s\n' "$BEAM_RELEASE_TAG"
        return 0
    fi
    command -v gh >/dev/null 2>&1 || die "gh CLI is required"
    local tag
    tag="$(gh_cmd release list --limit 1 --json tagName --jq '.[0].tagName // empty' 2>/dev/null || true)"
    [ -n "$tag" ] || die "could not determine latest GitHub release tag"
    printf '%s\n' "$tag"
}

android_base_apk_sha256() {
    local apk_path
    apk_path="$(adb_cmd shell pm path com.beam.android 2>/dev/null | sed -n 's/^package://p' | tr -d '\r' | head -n 1)"
    if [ -z "$apk_path" ]; then
        return 1
    fi
    adb_cmd shell sha256sum "$apk_path" 2>/dev/null | awk '{print $1}' | tr -d '\r'
}

cmd_status() {
    local main_ref prod_ref release_line release_tag release_apk_sha=""

    echo "== Git =="
    main_ref="$(git -C "$ROOT" rev-parse --short=12 main 2>/dev/null || echo 'unavailable')"
    prod_ref="$(git -C "$ROOT" rev-parse --short=12 prod 2>/dev/null || echo 'unavailable')"
    printf '  main: %s\n' "$main_ref"
    printf '  prod: %s\n' "$prod_ref"

    echo "== GitHub Release =="
    if command -v gh >/dev/null 2>&1; then
        release_line="$(gh_cmd release list --limit 1 2>/dev/null || true)"
        if [ -n "$release_line" ]; then
            printf '  latest: %s\n' "$release_line"
        else
            echo "  latest: unavailable"
        fi
        release_tag="${BEAM_RELEASE_TAG:-$(gh_cmd release list --limit 1 --json tagName --jq '.[0].tagName // empty' 2>/dev/null || true)}"
        if [ -n "$release_tag" ]; then
            ensure_workdir
            mkdir -p "$WORKDIR/status-pin"
            if gh_cmd release download "$release_tag" --pattern 'beam-android-*.apk.sha256' --dir "$WORKDIR/status-pin" >/dev/null 2>&1; then
                local pin_file
                pin_file="$(find "$WORKDIR/status-pin" -maxdepth 1 -name 'beam-android-*.apk.sha256' -print -quit)"
                if [ -n "$pin_file" ]; then
                    release_apk_sha="$(awk '{print $1; exit}' "$pin_file")"
                fi
            fi
        fi
    else
        echo "  latest: gh CLI not installed"
    fi

    echo "== Local Linux Client =="
    if [ -x /usr/local/bin/beam-client ]; then
        printf '  binary: %s\n' "$(/usr/local/bin/beam-client --version 2>&1 || echo 'version check failed')"
    else
        echo "  binary: /usr/local/bin/beam-client not installed"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        printf '  service: %s\n' "$(systemctl is-active beam-client.service 2>/dev/null || true)"
    else
        echo "  service: systemctl unavailable"
    fi

    echo "== Android (ADB) =="
    if ! command -v adb >/dev/null 2>&1; then
        echo "  device: adb not installed"
    elif [ "$(adb_cmd get-state 2>/dev/null | tr -d '\r' || true)" != "device" ]; then
        echo "  device: no ADB device connected"
    else
        local dumpsys version_name version_code last_update device_sha match_state
        dumpsys="$(adb_cmd shell dumpsys package com.beam.android 2>/dev/null | tr -d '\r' || true)"
        if [ -z "$dumpsys" ] || ! printf '%s\n' "$dumpsys" | grep -q 'Package \[com.beam.android\]'; then
            echo "  package: com.beam.android not installed"
        else
            version_name="$(printf '%s\n' "$dumpsys" | sed -n 's/^[[:space:]]*versionName=//p' | head -n 1)"
            version_code="$(printf '%s\n' "$dumpsys" | sed -n 's/^[[:space:]]*versionCode=\([0-9]*\).*/\1/p' | head -n 1)"
            last_update="$(printf '%s\n' "$dumpsys" | sed -n 's/^[[:space:]]*lastUpdateTime=//p' | head -n 1)"
            device_sha="$(android_base_apk_sha256 || true)"
            printf '  versionName: %s\n' "${version_name:-unknown}"
            printf '  versionCode: %s\n' "${version_code:-unknown}"
            printf '  lastUpdateTime: %s\n' "${last_update:-unknown}"
            printf '  base.apk sha256: %s\n' "${device_sha:-unavailable}"
            if [ -n "$release_apk_sha" ] && [ -n "$device_sha" ]; then
                if [ "$device_sha" = "$release_apk_sha" ]; then
                    match_state="MATCH ($release_tag)"
                else
                    match_state="MISMATCH (release $release_tag: $release_apk_sha)"
                fi
                printf '  release apk check: %s\n' "$match_state"
            elif [ -n "$release_apk_sha" ]; then
                printf '  release apk sha256: %s\n' "$release_apk_sha"
            fi
        fi
    fi

    echo "== Remote Server =="
    resolve_server
    if [ -z "$SSH_TARGET" ]; then
        echo "  host: not configured (set BEAM_SERVER_HOST or _local/NEW-HOST-ACCESS.md)"
    elif ! command -v ssh >/dev/null 2>&1; then
        echo "  host: ssh not installed"
    else
        local remote_out
        if remote_out="$(ssh "${SSH_OPTS[@]}" "$SSH_TARGET" \
            'printf "  binary: %s\n" "$(/usr/local/bin/beam --version 2>&1 || echo not-installed)"; printf "  service: %s\n" "$(systemctl is-active beam.service 2>/dev/null || true)"' 2>/dev/null)"; then
            printf '%s\n' "$remote_out"
        else
            echo "  ssh: unreachable"
        fi
    fi
}

update_android() {
    local tag="$1"
    command -v adb >/dev/null 2>&1 || die "adb is required for android update"
    [ "$(adb_cmd get-state 2>/dev/null | tr -d '\r' || true)" = "device" ] ||
        die "no ADB device connected"

    ensure_workdir
    local dir="$WORKDIR/android"
    mkdir -p "$dir"
    say "downloading Android release $tag"
    gh_cmd release download "$tag" \
        --pattern 'beam-android-*.apk' \
        --pattern 'beam-android-*.apk.sha256' \
        --dir "$dir"

    local apk pin expected_sha installed_sha
    apk="$(find "$dir" -maxdepth 1 -name 'beam-android-*.apk' -print -quit)"
    [ -n "$apk" ] || die "Android APK missing in release $tag"
    pin="${apk}.sha256"

    verify_asset_pin "$dir" "$apk"
    expected_sha="$(awk '{print $1; exit}' "$pin")"

    say "installing $(basename "$apk") via adb"
    adb_cmd install -r "$apk"

    installed_sha="$(android_base_apk_sha256 || true)"
    [ -n "$installed_sha" ] || die "could not read installed base.apk sha256"
    [ "$installed_sha" = "$expected_sha" ] ||
        die "installed base.apk sha256 ($installed_sha) does not match expected ($expected_sha)"
    say "android updated and verified ($installed_sha)"
}

update_linux() {
    local tag="$1"
    ensure_workdir
    local dir="$WORKDIR/linux"
    local extract="$dir/extract"
    mkdir -p "$extract"

    say "downloading Linux client release $tag"
    gh_cmd release download "$tag" \
        --pattern 'beam-linux-client-*.tar.gz' \
        --pattern 'beam-linux-client-*.tar.gz.sha256' \
        --dir "$dir"

    local tarball pin
    tarball="$(find "$dir" -maxdepth 1 -name 'beam-linux-client-*.tar.gz' -print -quit)"
    [ -n "$tarball" ] || die "Linux client archive missing in release $tag"
    pin="${tarball}.sha256"

    verify_asset_pin "$dir" "$tarball"
    tar -xzf "$tarball" -C "$extract" beam-client SHA256SUMS
    (cd "$extract" && grep '  beam-client$' SHA256SUMS | sha256sum -c -)

    say "validating /etc/beam/client.toml with new beam-client"
    run_root "$extract/beam-client" --check -c /etc/beam/client.toml

    local stamp was_active=0 restart_ok=1 healthy=0 attempt
    local baseline_nr=0 current_nr=0 restore_baseline_nr=0 restore_healthy=0
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    if [ -e /usr/local/bin/beam-client ]; then
        run_root cp -p /usr/local/bin/beam-client "/usr/local/bin/beam-client.bak-$stamp"
    fi

    run_root install -m 0755 "$extract/beam-client" /usr/local/bin/beam-client.new
    run_root mv -f /usr/local/bin/beam-client.new /usr/local/bin/beam-client

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet beam-client.service 2>/dev/null; then
        was_active=1
        # Baseline before the restart: the unit may have auto-restarted
        # earlier this boot, so gate on growth from this value, not zero.
        # Unavailable NRestarts counts as 0.
        baseline_nr="$(systemctl show beam-client.service -p NRestarts --value 2>/dev/null || echo 0)"
        case "$baseline_nr" in
            ''|*[!0-9]*) baseline_nr=0 ;;
        esac
        say "restarting beam-client.service"
        if ! run_root systemctl restart beam-client.service; then
            restart_ok=0
        fi
    fi

    # Gate on post-restart health (mirrors wait_ready in deploy/beam-install.sh)
    # only when the service was active before the restart; prune runs after.
    if [ "$was_active" -eq 1 ]; then
        healthy=1
        if [ "$restart_ok" -ne 1 ]; then
            healthy=0
        else
            for attempt in 1 2 3 4 5; do
                current_nr="$(systemctl show beam-client.service -p NRestarts --value 2>/dev/null || echo 0)"
                case "$current_nr" in
                    ''|*[!0-9]*) current_nr=0 ;;
                esac
                if ! systemctl is-active --quiet beam-client.service 2>/dev/null \
                    || [ "$current_nr" != "$baseline_nr" ]; then
                    healthy=0
                    break
                fi
                sleep 1
            done
        fi
        if [ "$healthy" -ne 1 ]; then
            printf 'fleet: beam-client.service failed post-restart health check; rolling back\n' >&2
            if [ -e "/usr/local/bin/beam-client.bak-$stamp" ]; then
                if ! run_root mv -f "/usr/local/bin/beam-client.bak-$stamp" /usr/local/bin/beam-client; then
                    die "linux client update failed post-restart health check; rollback restore failed: could not restore /usr/local/bin/beam-client.bak-$stamp over /usr/local/bin/beam-client; the unhealthy new binary may still be live"
                fi
                restore_baseline_nr="$(systemctl show beam-client.service -p NRestarts --value 2>/dev/null || echo 0)"
                case "$restore_baseline_nr" in
                    ''|*[!0-9]*) restore_baseline_nr=0 ;;
                esac
                if ! run_root systemctl restart beam-client.service; then
                    die "linux client update failed post-restart health check; restored /usr/local/bin/beam-client.bak-$stamp but restart of beam-client.service failed"
                fi
                restore_healthy=1
                for attempt in 1 2 3 4 5; do
                    current_nr="$(systemctl show beam-client.service -p NRestarts --value 2>/dev/null || echo 0)"
                    case "$current_nr" in
                        ''|*[!0-9]*) current_nr=0 ;;
                    esac
                    if ! systemctl is-active --quiet beam-client.service 2>/dev/null \
                        || [ "$current_nr" != "$restore_baseline_nr" ]; then
                        restore_healthy=0
                        break
                    fi
                    sleep 1
                done
                if [ "$restore_healthy" -ne 1 ]; then
                    die "linux client update failed post-restart health check; restored /usr/local/bin/beam-client.bak-$stamp but beam-client.service did not become healthy after restore"
                fi
                die "linux client update failed post-restart health check; restored /usr/local/bin/beam-client.bak-$stamp and beam-client.service is active"
            fi
            # No backup: remove the unhealthy new binary (mirrors the
            # no-backup rollback in deploy/beam-install.sh).
            if ! run_root rm -f /usr/local/bin/beam-client; then
                die "linux client update failed post-restart health check; no backup to restore and failed to remove unhealthy /usr/local/bin/beam-client; the unhealthy new binary may still be live"
            fi
            die "linux client update failed post-restart health check; no backup to restore, removed unhealthy /usr/local/bin/beam-client"
        fi
    fi

    local backups=()
    mapfile -t backups < <(ls -1dt /usr/local/bin/beam-client.bak-* 2>/dev/null || true)
    if [ "${#backups[@]}" -gt 2 ]; then
        local old
        for old in "${backups[@]:2}"; do
            run_root rm -f "$old"
        done
    fi

    say "linux client updated: $(/usr/local/bin/beam-client --version 2>&1 || true)"
}

update_server() {
    local tag="$1"
    resolve_server
    if [ -z "$SSH_TARGET" ]; then
        die "BEAM_SERVER_HOST is not set (and no host found in _local/NEW-HOST-ACCESS.md)"
    fi
    command -v ssh >/dev/null 2>&1 || die "ssh is required for server update"
    command -v scp >/dev/null 2>&1 || die "scp is required for server update"

    ensure_workdir
    local dir="$WORKDIR/server"
    mkdir -p "$dir"

    say "downloading server release $tag"
    gh_cmd release download "$tag" \
        --pattern 'beam-[0-9]*.tar.gz' \
        --pattern 'beam-[0-9]*.tar.gz.sha256' \
        --dir "$dir"

    local tarball pin archive remote_dir remote_dir_q archive_q
    tarball="$(find "$dir" -maxdepth 1 -name 'beam-[0-9]*.tar.gz' -print -quit)"
    [ -n "$tarball" ] || die "server archive missing in release $tag"
    pin="${tarball}.sha256"

    verify_asset_pin "$dir" "$tarball"
    archive="$(basename "$tarball")"
    [[ "$archive" =~ ^beam-[0-9][0-9A-Za-z._-]*\.tar\.gz$ ]] ||
        die "unexpected server archive name: $archive"

    remote_dir="$(ssh "${SSH_OPTS[@]}" "$SSH_TARGET" 'mktemp -d /tmp/beam-fleet-update.XXXXXX')"
    [[ "$remote_dir" =~ ^/tmp/beam-fleet-update\.[A-Za-z0-9]{6}$ ]] ||
        die "unexpected remote temp directory: $remote_dir"

    say "copying $archive to remote server"
    scp "${SCP_OPTS[@]}" "$tarball" "$pin" "$SSH_TARGET:$remote_dir/"

    printf -v remote_dir_q '%q' "$remote_dir"
    printf -v archive_q '%q' "$archive"
    say "running beam-install.sh update on remote server"
    ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "bash -s -- $remote_dir_q $archive_q" <<'REMOTE'
set -euo pipefail
remote_dir="$1"
archive="$2"
trap 'rm -rf "$remote_dir"' EXIT
cd "$remote_dir"
sha256sum -c "${archive}.sha256"
tar -xzf "$archive" beam-install.sh
sudo env BEAM_ARTIFACT="$remote_dir/$archive" bash "$remote_dir/beam-install.sh" update
REMOTE

    say "server updated"
}

cmd_update() {
    local target="${1:-}"
    case "$target" in
        android|linux|server|all) ;;
        *)
            echo "fleet: update requires a target: android, linux, server, or all" >&2
            usage >&2
            exit 2
            ;;
    esac

    local tag
    tag="$(resolve_release_tag)"
    case "$target" in
        android) update_android "$tag" ;;
        linux)   update_linux "$tag" ;;
        server)  update_server "$tag" ;;
        all)
            update_android "$tag"
            update_linux "$tag"
            update_server "$tag"
            ;;
    esac
}

main() {
    case "${1:-}" in
        -h|--help)
            usage
            exit 0
            ;;
        status)
            shift
            [ "$#" -eq 0 ] || { usage >&2; exit 2; }
            cmd_status
            ;;
        update)
            shift
            [ "$#" -eq 1 ] || { usage >&2; exit 2; }
            cmd_update "$1"
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
}

main "$@"
