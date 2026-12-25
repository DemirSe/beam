#!/bin/bash
# General systemd Linux install, update, and uninstall path for beam.
#
# The input is a release from scripts/release-artifact.sh: either the gzip
# tar, or that tar extracted. A release holds these root members:
#
#   beam                server binary, installed as /usr/local/bin/beam
#   beam.service        systemd unit, installed as
#                       /etc/systemd/system/beam.service
#   beam-install.sh     this installer
#   config.example.toml template, installed as /etc/beam/config.example.toml
#   liveness-check.py   liveness probe, installed as
#                       /usr/local/lib/beam/liveness-check.py
#   beam-liveness.service, beam-liveness.timer
#                       probe units, installed under /etc/systemd/system and
#                       enabled as a timer. All three liveness members are
#                       optional, but a release carries all or none: an older
#                       archive without them installs no liveness check.
#   SHA256SUMS          manifest that pins every staged member: beam,
#                       beam.service, config.example.toml, and the
#                       liveness set when present (beam-install.sh itself
#                       is not staged, so the archive pin covers it)
#
# With BEAM_ARTIFACT set, the archive is checked against its pin
# (<artifact>.sha256 or BEAM_SHA256), then the extracted members against
# SHA256SUMS. Without it, the release next to this script is used. Either
# way, every staged member present in the bundle must match its SHA256SUMS
# entry; a missing entry or a mismatch fails closed before anything is
# installed. Verify the download with
# `sha256sum -c <name>.tar.gz.sha256` before extraction. A release member that
# is missing is ignored, except beam and SHA256SUMS: those are required, so
# the inner pins are checked in both forms. No member may be a symlink.
#
# The unit comes from the staged release, else from BEAM_UNIT; it never
# falls back to re-reading an unverified unit next to the script (bundle
# mode stages and verifies that file into the private staging directory
# first). The example config is a reference only and
# never becomes the live config. This path installs the binary, the unit, the
# example, the account, the config, and the liveness probe when the release
# carries it. It never changes SSH, the firewall, sysctls, IPv6, or the clock;
# host-level policy stays with the operator (see docs/DEPLOY.md).
#
# The liveness timer restarts beam after three failed probes, so this script
# stops it around a rollout and a planned stop must stop it first; see
# docs/DEPLOY.md.
# apply-config needs no release archive and touches only the live config.
#
# Usage:
#   sudo env BEAM_ARTIFACT=<tar.gz> BEAM_CONFIG=<toml> bash beam-install.sh install
#   sudo env BEAM_ARTIFACT=<tar.gz> bash beam-install.sh update
#   sudo bash beam-install.sh apply-config <staged-config>
#   sudo bash beam-install.sh uninstall
#   bash beam-install.sh help
set -euo pipefail

PROG=beam-install
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_BIN=/usr/local/bin/beam
INSTALL_UNIT=/etc/systemd/system/beam.service
INSTALL_CONFIG_DIR=/etc/beam
INSTALL_CONFIG=/etc/beam/config.toml
INSTALL_EXAMPLE=/etc/beam/config.example.toml
INSTALL_LIVENESS=/usr/local/lib/beam/liveness-check.py
INSTALL_LIVENESS_UNIT=/etc/systemd/system/beam-liveness.service
INSTALL_LIVENESS_TIMER=/etc/systemd/system/beam-liveness.timer
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
# The probe, its unit, and its timer are installed together or not at all.
LIVENESS_MEMBERS=(liveness-check.py beam-liveness.service beam-liveness.timer)
# Every member the installer stages from the bundle and installs. Each one
# present in the staged release must carry a SHA256SUMS entry below.
STAGED_MEMBERS=(beam beam.service config.example.toml "${LIVENESS_MEMBERS[@]}")

BIN=""
UNIT=""
EXAMPLE_CONFIG=""
LIVENESS_SCRIPT=""
LIVENESS_UNIT=""
LIVENESS_TIMER=""
WORK=""
KEEP_CONFIG=""
CHECK_CONFIG=""
CONFIG_SRC=""
SAMPLE_FLAG_REQUESTED=0
MANAGED=()
declare -A INSTALLED=()
WAS_ACTIVE=""
WAS_ENABLED=""
UNIT_TOUCHED=0
SERVICE_TOUCHED=0
ENABLE_CHANGED=0
TIMER_TOUCHED=0
WAS_TIMER_ENABLED=""
WAS_TIMER_ACTIVE=""

say() { echo "$PROG: $*" >&2; }
die() { say "$*"; exit 1; }

usage() {
  cat <<'EOF'
usage: beam-install.sh install|update [--allow-sample-identity] | apply-config <config> [--allow-sample-identity]
       beam-install.sh uninstall|help

  install    install the binary, unit, liveness probe, service account, and
             config
  update     replace the binary, unit, liveness probe, and example, keep the
             live config
  apply-config
             validate a staged config, back up the live config, install
             the staged copy as /etc/beam/config.toml, restart beam.service
             when it was active, and roll back if the rollout, restart,
             readiness check, or timer resume fails. No release archive is
             needed. The binary, unit, example, and liveness files stay
             unchanged. A stopped service stays stopped (an active liveness
             timer may still restart it after failed probes).
  uninstall  remove the binary and unit, keep the config unless BEAM_PURGE=1
  help       print this text

Options (install, update, and apply-config only):
  --allow-sample-identity  deprecated compatibility flag, always rejected.
                           beam --check rejects the published sample/nil
                           identity from config.example.toml fail-closed, so
                           this flag cannot override it. Replace the sample
                           user.id, reality.private_key, and short_ids with
                           generated values; generated identities are
                           unaffected.

Environment:
  BEAM_ARTIFACT      release tar.gz (install, update). Default: read the
                     extracted release next to this script
  BEAM_CONFIG        config to install when the live config is not kept
                     (install and update only; apply-config takes a path)
  BEAM_KEEP_CONFIG   1 keeps /etc/beam/config.toml, 0 replaces it from
                     BEAM_CONFIG. Default: keep an existing config.
  BEAM_SHA256        expected archive SHA-256, overrides <artifact>.sha256.
                     Needs BEAM_ARTIFACT
  BEAM_UNIT          unit file to install when the release has no beam.service.
                     An install requires the staged unit or BEAM_UNIT
  BEAM_PURGE         uninstall: 1 also removes the config, the example, the
                     .bak-* copies of the binary, unit, liveness files,
                     config, and example, and the beam account

The release is a tar.gz from scripts/release-artifact.sh with `beam` and
`SHA256SUMS` at the root and, usually, `beam.service`, `config.example.toml`,
and the liveness set `liveness-check.py`, `beam-liveness.service`, and
`beam-liveness.timer`. Every staged member present must match its
`SHA256SUMS` entry, or the install fails before anything is installed.
Liveness is installed and its timer enabled only when
the release carries all three. An existing config is kept unless
BEAM_KEEP_CONFIG=0 is set explicitly. The example config is installed for
reference; it is never the live config.
EOF
}

cleanup() {
  if [ -n "$WORK" ]; then rm -rf -- "$WORK"; fi
}
trap cleanup EXIT

require_root() {
  [ "$(id -u)" -eq 0 ] || die "must run as root"
}

require_commands() {
  local cmd
  for cmd in "$@"; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing command $cmd"
  done
}

# ---- artifact ----------------------------------------------------------

# Check every staged member against the release manifest. A member present
# in the staged release without a SHA256SUMS entry, or with a mismatched
# hash, fails closed: the archive pin covers a tar.gz, but an extracted
# bundle has no outer pin left by install time, so a tampered unit or
# liveness script must not slip through on the binary check alone.
verify_staged_sums() {
  local member expected actual
  [ -f "$WORK/SHA256SUMS" ] ||
    die "no SHA256SUMS in the staged release; cannot verify staged members"
  # Validate the whole manifest first: every non-empty line must be a
  # '<64-hex>  <name>' pair (uppercase hex and ./ or * name prefixes are
  # accepted, as sha256sum emits them). A malformed line -- including a
  # second, invalid-hash entry for a member that also has a valid entry --
  # makes the manifest ambiguous, so it is refused here rather than
  # silently ignored by the per-member count below.
  awk 'NF == 0 { next }
       NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-fA-F]+$/ { bad = 1 }
       END { exit bad }' "$WORK/SHA256SUMS" ||
    die "SHA256SUMS has a malformed line (want '<64-hex>  <name>')"
  for member in "${STAGED_MEMBERS[@]}"; do
    if [ ! -e "$WORK/$member" ] && [ ! -L "$WORK/$member" ]; then
      continue
    fi
    [ -f "$WORK/$member" ] && [ ! -L "$WORK/$member" ] ||
      die "$member is not a regular file in the staged release"
    # Exactly one anchored full-line entry per member: a second matching
    # line or trailing junk fields make the manifest ambiguous, so the
    # missing-entry check below (or the duplicate die) fails closed.
    expected="$(awk -v m="$member" '
      NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {
        n = $2; sub(/^\.\//, "", n); sub(/^\*/, "", n)
        if (n == m) { count++; hash = $1 }
      }
      END { if (count > 1) exit 2; if (count == 1) print hash }' "$WORK/SHA256SUMS")" ||
      die "SHA256SUMS has multiple $member entries"
    [ -n "$expected" ] || die "SHA256SUMS has no $member entry"
    expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] ||
      die "SHA256SUMS $member entry is not a SHA-256, got '$expected'"
    actual="$(sha256sum -- "$WORK/$member" | cut -d ' ' -f 1)"
    [ "$actual" = "$expected" ] ||
      die "$member SHA-256 mismatch: expected $expected, got $actual"
  done
}

pick_unit() { # release directory
  # Both modes stage (bundle mode copies next-to-script members into the
  # private staging directory and verifies them against SHA256SUMS before
  # this runs), so the unit comes from the staged release or the explicit
  # BEAM_UNIT override only. There is no fallback to re-reading an
  # unverified beam.service next to this script: absence dies here.
  if [ -f "$1/beam.service" ] && [ ! -L "$1/beam.service" ]; then
    UNIT="$1/beam.service"
  elif [ -n "${BEAM_UNIT:-}" ]; then
    UNIT="$BEAM_UNIT"
  else
    die "no beam.service: add it to the release or set BEAM_UNIT"
  fi
  [ -f "$UNIT" ] && [ ! -L "$UNIT" ] ||
    die "unit is not a regular file: $UNIT"
}

# A release carries the probe, its unit, and its timer together or not at all.
# An older archive without them installs no liveness check; a partial set is
# ambiguous, so it fails before any live file changes.
pick_liveness() { # release directory
  local dir="$1" member found=0
  LIVENESS_SCRIPT="" LIVENESS_UNIT="" LIVENESS_TIMER=""
  for member in "${LIVENESS_MEMBERS[@]}"; do
    if [ -e "$dir/$member" ] || [ -L "$dir/$member" ]; then
      found=$((found + 1))
    fi
  done
  [ "$found" -gt 0 ] || return 0
  [ "$found" -eq ${#LIVENESS_MEMBERS[@]} ] ||
    die "release has only part of the liveness set (${LIVENESS_MEMBERS[*]}); include all three or none"
  for member in "${LIVENESS_MEMBERS[@]}"; do
    [ -f "$dir/$member" ] && [ ! -L "$dir/$member" ] ||
      die "liveness member $member is not a regular file"
  done
  LIVENESS_SCRIPT="$dir/liveness-check.py"
  LIVENESS_UNIT="$dir/beam-liveness.service"
  LIVENESS_TIMER="$dir/beam-liveness.timer"
}

stage_archive() {
  local expected="${BEAM_SHA256:-}" actual sidecar listing member
  [ -f "$BEAM_ARTIFACT" ] || die "artifact not found: $BEAM_ARTIFACT"
  [ -r "$BEAM_ARTIFACT" ] || die "artifact is not readable: $BEAM_ARTIFACT"

  if [ -z "$expected" ]; then
    sidecar="$BEAM_ARTIFACT.sha256"
    [ -f "$sidecar" ] || die "no checksum: set BEAM_SHA256 or provide $sidecar"
    read -r expected _ <"$sidecar" || true
  fi
  expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] ||
    die "expected SHA-256 must be 64 hex characters, got '$expected'"
  actual="$(sha256sum -- "$BEAM_ARTIFACT" | cut -d ' ' -f 1)"
  [ "$actual" = "$expected" ] ||
    die "artifact SHA-256 mismatch: expected $expected, got $actual"

  listing="$(tar -tzf "$BEAM_ARTIFACT")" ||
    die "cannot read artifact $BEAM_ARTIFACT"
  # The outer pin covers the archive; the inner manifest covers every
  # staged member this run installs, so both are required.
  for member in beam SHA256SUMS; do
    grep -qx "$member" <<<"$listing" ||
      die "artifact $BEAM_ARTIFACT has no $member at the root"
  done
  WORK="$(mktemp -d /tmp/beam-install.XXXXXXXX)"
  chmod 0700 "$WORK"
  local members=(beam SHA256SUMS)
  for member in beam.service config.example.toml "${LIVENESS_MEMBERS[@]}"; do
    if grep -qx "$member" <<<"$listing"; then members+=("$member"); fi
  done
  tar -xzf "$BEAM_ARTIFACT" -C "$WORK" "${members[@]}" ||
    die "cannot extract beam from $BEAM_ARTIFACT"
  # A symlink member would make install follow it out of the staging
  # directory, so a signed archive could copy any root-readable file into
  # /etc/beam. The extracted-release path rejects the same case.
  for member in "${members[@]}"; do
    if [ -L "$WORK/$member" ]; then
      die "artifact member $member is a symlink"
    fi
  done
  BIN="$WORK/beam"
  [ -f "$BIN" ] || die "artifact member beam is not a regular file"
  verify_staged_sums
  pick_unit "$WORK"
  pick_liveness "$WORK"
  if [ -f "$WORK/config.example.toml" ]; then
    EXAMPLE_CONFIG="$WORK/config.example.toml"
  fi
}

# Download-and-use path: the release was extracted and this script is run in
# place, so the bundle sits next to it.
stage_bundle() {
  local member
  [ -f "$HERE/beam" ] ||
    die "BEAM_ARTIFACT is not set and no beam sits next to $0; extract a release here or set BEAM_ARTIFACT"
  [ -f "$HERE/SHA256SUMS" ] ||
    die "no SHA256SUMS next to $0; cannot verify beam"
  WORK="$(mktemp -d /tmp/beam-install.XXXXXXXX)"
  chmod 0700 "$WORK"
  # Copy into a private directory first, so a swapped source cannot change the
  # bytes between the hash check and the install.
  for member in beam SHA256SUMS beam.service config.example.toml \
    "${LIVENESS_MEMBERS[@]}"; do
    if [ ! -e "$HERE/$member" ] && [ ! -L "$HERE/$member" ]; then
      continue
    fi
    if [ -L "$HERE/$member" ]; then
      die "release member $member is a symlink"
    fi
    # A dangling symlink is caught above; a FIFO or directory here must die
    # before cp, which could block on it or copy something unexpected.
    [ -f "$HERE/$member" ] ||
      die "release member $member is not a regular file"
    cp -- "$HERE/$member" "$WORK/$member"
  done
  [ -f "$WORK/beam" ] || die "release has no beam binary"
  verify_staged_sums
  BIN="$WORK/beam"
  pick_unit "$WORK"
  pick_liveness "$WORK"
  if [ -f "$WORK/config.example.toml" ]; then
    EXAMPLE_CONFIG="$WORK/config.example.toml"
  fi
}

stage_artifact() {
  if [ -n "${BEAM_ARTIFACT:-}" ]; then
    stage_archive
  else
    [ -z "${BEAM_SHA256:-}" ] ||
      die "BEAM_SHA256 pins the archive; set BEAM_ARTIFACT to use it"
    stage_bundle
  fi
}

# ---- config policy -----------------------------------------------------

# The published sample identity in config.example.toml (nil user.id, sample
# reality.private_key, and sample reality.short_ids[0]; all already public)
# must never become the live config. beam --check rejects it fail-closed, and
# the installer refuses it early here as well; --allow-sample-identity is
# deprecated and cannot override the check. The error names fields only, never
# config values.
#
# A raw grep for the literal sample strings is not enough: TOML dashed and
# undashed UUIDs, every X25519-clamp-equivalent base64url spelling of the
# sample key, a case-variant sample short id, and \u/\U escapes or a
# backslash-newline continuation inside a basic/multiline string all decode
# to the same published values. So the scan matches every one of those forms
# and rejects the escape forms outright (a generated identity never needs them
# in these fields). The staged binary's own --check runs later via run_check
# and fails closed on any remaining parsed form, so the installer does not
# parse or match beam's diagnostic text. A grep error (rc>1) is a failure to
# scan, never a match miss.

# sample_pattern_found mode pattern path -> 0 found, 1 absent; dies on rc>1.
sample_pattern_found() {
  local mode="$1" pattern="$2" path="$3" rc=0
  case "$mode" in
    F) grep -Fq -- "$pattern" "$path" || rc=$? ;;
    Fi) grep -Fiq -- "$pattern" "$path" || rc=$? ;;
    E) grep -Eq -- "$pattern" "$path" || rc=$? ;;
    *) die "internal sample-identity check mode '$mode'" ;;
  esac
  [ "$rc" -le 1 ] ||
    die "cannot read $path while checking for the published sample identity"
  return "$rc"
}

reject_sample_identity() { # path
  local path="$1" found=0
  # Nil UUID, dashed or simple 32-zero form (braced/URN spellings contain
  # the dashed form).
  if sample_pattern_found E '00000000-0000-0000-0000-000000000000|0{32}' "$path"; then
    found=1
  fi
  # Every clamp-equivalent spelling of the all-0x5a sample key: the first
  # base64url char varies with the byte-0 bits clamping discards, the char
  # before the last two varies with the byte-31 bits clamping fixes, and an
  # optional pad is tolerated. The cross product is exactly the 32 variants.
  if sample_pattern_found E '[WX][1FVl]pa(Wlpa){9}W[hplt]o=?' "$path"; then
    found=1
  fi
  # Sample reality.short_ids[0], case-insensitively (the validator accepts
  # uppercase short ids, and beam's own sample check ignores case too).
  if sample_pattern_found Fi '0123456789abcdef' "$path"; then
    found=1
  fi
  # TOML \xHH /\uXXXX /\UXXXXXXXX escapes and backslash-newline continuations
  # (including trailing spaces/tabs or CRLF) in a basic/multiline string can
  # encode the sample values above without the literal text appearing;
  # generated identities never use them here.
  if sample_pattern_found E '\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}' "$path"; then
    found=1
  fi
  if sample_pattern_found E "\\\\[[:blank:]]*$(printf '\r')?$" "$path"; then
    found=1
  fi
  # The staged binary is executed by the fail-closed --check gates that run
  # after staging. Ensure a 0644-staged bundle member is executable before
  # those gates; beam's own --check (exit 1) rejects the sample identity, so
  # no diagnostic text is matched here.
  [ -n "${BIN:-}" ] && [ -f "$BIN" ] || die "staged beam binary missing before sample-identity check"
  if [ ! -x "$BIN" ]; then
    chmod u+x "$BIN" || die "staged beam binary is not executable: $BIN"
  fi
  if [ "$found" = 0 ]; then
    return 0
  fi
  die "config $path contains the published sample identity (user.id and/or reality.private_key and/or reality.short_ids from config.example.toml, possibly in an encoded form); beam --check rejects sample identities fail-closed, so replace them with a generated identity (--allow-sample-identity is deprecated and cannot override the check)"
}

# Refuse an oversized config before a staged copy is made, mirroring
# apply-config: beam itself caps the live config at 256 KiB, so a larger
# file can only fail --check later, after a copy into /tmp staging that a
# huge source could use to fill the filesystem for nothing.
require_config_size() { # path
  local bytes
  bytes="$(stat -c %s -- "$1")" || die "cannot stat config $1"
  [ "$bytes" -le 262144 ] ||
    die "config is larger than the 256 KiB limit (262144 bytes): $1"
}

# An existing live config is kept by default. Replacing it needs an explicit
# BEAM_KEEP_CONFIG=0, so a plain update cannot swap the identity or limits.
resolve_config() {
  local mode="${BEAM_KEEP_CONFIG:-}" src="${BEAM_CONFIG:-}"
  case "$mode" in
    0|1|"") ;;
    *) die "BEAM_KEEP_CONFIG must be 0 or 1" ;;
  esac
  if [ "$VERB" = update ]; then
    [ -f "$INSTALL_BIN" ] ||
      die "update needs an installed $INSTALL_BIN; run install for a fresh host"
    [ -f "$INSTALL_CONFIG" ] ||
      die "update needs the live $INSTALL_CONFIG; run install for a fresh host"
  fi
  if [ -z "$mode" ]; then
    if [ -e "$INSTALL_CONFIG" ]; then mode=1; else mode=0; fi
  fi
  KEEP_CONFIG="$mode"
  if [ "$KEEP_CONFIG" = 1 ]; then
    [ -f "$INSTALL_CONFIG" ] ||
      die "BEAM_KEEP_CONFIG=1 but $INSTALL_CONFIG does not exist; set BEAM_CONFIG for a fresh host"
    [ -z "$src" ] || say "ignoring BEAM_CONFIG because the live config is kept"
    case "$(stat -c %a "$INSTALL_CONFIG")" in
      *0) ;;
      *) say "warning: the kept $INSTALL_CONFIG is readable by other users; chmod 640 it" ;;
    esac
    require_config_size "$INSTALL_CONFIG"
    # Stage a private copy exactly like the replace path below, and scan,
    # --check, and promote that copy: the bytes checked are the bytes
    # installed, so a swapped live file cannot change between this check
    # and the promotion. Adding the config to MANAGED makes the backup and
    # rollback cover it. Residual window: the service re-reads the live
    # file at restart, so a root writer that modifies $INSTALL_CONFIG
    # after promotion but before the restart is still seen by the service;
    # no installer step short of stopping the service earlier closes that.
    [ -n "${WORK:-}" ] && [ -d "$WORK" ] ||
      die "no staging directory to copy the config into"
    cp -- "$INSTALL_CONFIG" "$WORK/config.toml" ||
      die "cannot stage config $INSTALL_CONFIG"
    chmod 0600 "$WORK/config.toml" ||
      die "cannot secure the staged config copy"
    # Re-bound the staged bytes: a source swapped or grown between the
    # stat above and this copy must not stage an unbounded file.
    require_config_size "$WORK/config.toml"
    reject_sample_identity "$WORK/config.toml"
    CONFIG_SRC="$WORK/config.toml"
    CHECK_CONFIG="$INSTALL_CONFIG.new"
    MANAGED+=("$INSTALL_CONFIG")
    return 0
  fi
  [ -n "$src" ] ||
    die "BEAM_CONFIG is not set and $INSTALL_CONFIG is not kept; write a config from config.example.toml and set BEAM_CONFIG"
  [ -f "$src" ] || die "config not found: $src"
  [ -r "$src" ] || die "config is not readable: $src"
  case "$(stat -c %a "$src")" in
    *0) ;;
    *) die "$src is readable by other users; chmod 600 it before installing" ;;
  esac
  require_config_size "$src"
  # Stage a private copy first: the sample check, the --check runs, and the
  # install all read the copy, so a swapped source cannot change the bytes
  # between the check at this point and the install further below.
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] ||
    die "no staging directory to copy the config into"
  cp -- "$src" "$WORK/config.toml" ||
    die "cannot stage config $src"
  chmod 0600 "$WORK/config.toml" ||
    die "cannot secure the staged config copy"
  # Re-bound the staged bytes, as in the kept-config path above.
  require_config_size "$WORK/config.toml"
  reject_sample_identity "$WORK/config.toml"
  CONFIG_SRC="$WORK/config.toml"
  CHECK_CONFIG="$INSTALL_CONFIG.new"
  MANAGED+=("$INSTALL_CONFIG")
}

# ---- rollback ----------------------------------------------------------

backup() {
  local path
  for path in "${MANAGED[@]}"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      # Return, not die: both callers arm the ERR trap before backup(), so
      # rollback removes .new files and restores the timer state.
      if [ -L "$path.bak-$STAMP" ]; then
        say "refusing symlink backup destination: $path.bak-$STAMP"
        return 1
      fi
      cp -a --remove-destination -- "$path" "$path.bak-$STAMP" || return 1
    fi
  done
}

prune_backups() {
  local path
  # Order by the UTC stamp in the name: cp -a keeps the mtime of the content,
  # so a newer backup can hold an older timestamp than an older one.
  for path in "${MANAGED[@]}"; do
    find "$(dirname "$path")" -maxdepth 1 -type f \
      -name "$(basename "$path").bak-*" -print 2>/dev/null |
      sort -r | tail -n +6 | xargs -r rm -f || true
  done
}

wait_ready() {
  local _
  for _ in 1 2 3 4 5; do
    systemctl is-active --quiet beam.service || return 1
    [ "$(systemctl show beam.service -p NRestarts --value 2>/dev/null || echo 0)" = 0 ] ||
      return 1
    sleep 1
  done
  return 0
}

rollback() {
  trap - ERR
  set +e
  local rc=0 path
  say "rolling back to backups from $STAMP"
  for path in "${MANAGED[@]}"; do
    rm -f -- "$path.new"
    [ "${INSTALLED[$path]:-0}" = 1 ] || continue
    if [ -e "$path.bak-$STAMP" ] || [ -L "$path.bak-$STAMP" ]; then
      cp -a --remove-destination "$path.bak-$STAMP" "$path" || {
        say "failed to restore $path from $path.bak-$STAMP"
        rc=1
      }
    else
      rm -f -- "$path" || {
        say "failed to remove newly installed $path"
        rc=1
      }
    fi
  done
  if [ "$UNIT_TOUCHED" = 1 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || rc=1
  fi
  if [ "$ENABLE_CHANGED" = 1 ]; then
    case "$WAS_ENABLED" in
      enabled|enabled-runtime) ;;
      *) systemctl disable beam.service >/dev/null 2>&1 || rc=1 ;;
    esac
  fi
  if [ "$SERVICE_TOUCHED" = 1 ]; then
    systemctl reset-failed beam.service >/dev/null 2>&1 || true
    if [ "$WAS_ACTIVE" = active ]; then
      if ! systemctl restart beam.service >/dev/null 2>&1 || ! wait_ready; then
        say "restored beam did not become ready"
        systemctl status --no-pager -l beam.service 2>&1 | sed -n '1,20p' >&2 || true
        journalctl -u beam.service -n 30 --no-pager >&2 || true
        rc=1
      fi
    else
      systemctl stop beam.service >/dev/null 2>&1 || rc=1
    fi
  fi
  # The service is back, so the timer may start again. A timer that did not
  # exist before stays disabled, and one that was running runs again.
  if [ "$TIMER_TOUCHED" = 1 ]; then
    systemctl stop beam-liveness.timer >/dev/null 2>&1 || true
    systemctl stop beam-liveness.service >/dev/null 2>&1 || true
    case "$WAS_TIMER_ENABLED" in
      enabled|enabled-runtime) ;;
      *) systemctl disable beam-liveness.timer >/dev/null 2>&1 || rc=1 ;;
    esac
    if [ "$WAS_TIMER_ACTIVE" = active ]; then
      systemctl start beam-liveness.timer >/dev/null 2>&1 || {
        say "failed to restore beam-liveness.timer"
        rc=1
      }
    fi
  fi
  [ "$rc" -eq 0 ] || say "rollback incomplete; restore the .bak-$STAMP files by hand"
  return "$rc"
}

on_error() {
  set +e
  say "rollout failed"
  rollback
  exit 1
}

fail_rollback() {
  say "$*"
  systemctl status --no-pager -l beam.service 2>&1 | sed -n '1,20p' >&2 || true
  journalctl -u beam.service -n 30 --no-pager >&2 || true
  on_error
}

fail_preflight() {
  local path
  for path in "${MANAGED[@]}"; do rm -f -- "$path.new"; done
  die "$*; live files and the running service are unchanged"
}

place() { # source, destination, mode, owner
  install -m "$3" -o "${4%%:*}" -g "${4##*:}" -- "$1" "$2.new" || return 1
  mv -f -- "$2.new" "$2" || return 1
  INSTALLED["$2"]=1
}

promote() { # take the validated staged file as the live file
  mv -f -- "$1" "$2" || return 1
  INSTALLED["$2"]=1
}

run_check() {
  bash -c 'ulimit -n 65536 2>/dev/null || true; exec "$0" --check -c "$1"' "$1" "$2"
}

# ---- install and update ------------------------------------------------

install_or_update() {
  require_root
  require_commands systemctl sha256sum getent groupadd useradd runuser install
  if [ -n "${BEAM_ARTIFACT:-}" ]; then require_commands tar; fi
  MANAGED=("$INSTALL_BIN" "$INSTALL_UNIT")
  stage_artifact
  if [ -n "$EXAMPLE_CONFIG" ]; then MANAGED+=("$INSTALL_EXAMPLE"); fi
  if [ -n "$LIVENESS_SCRIPT" ]; then
    MANAGED+=("$INSTALL_LIVENESS" "$INSTALL_LIVENESS_UNIT" "$INSTALL_LIVENESS_TIMER")
  fi
  resolve_config
  WAS_ACTIVE="$(systemctl is-active beam.service 2>/dev/null || true)"
  WAS_ENABLED="$(systemctl is-enabled beam.service 2>/dev/null || true)"
  WAS_TIMER_ACTIVE="$(systemctl is-active beam-liveness.timer 2>/dev/null || true)"
  WAS_TIMER_ENABLED="$(systemctl is-enabled beam-liveness.timer 2>/dev/null || true)"

  getent group beam >/dev/null || groupadd --system beam
  id beam >/dev/null 2>&1 ||
    useradd --system --gid beam --home-dir /nonexistent --shell /sbin/nologin beam
  install -d -m 0755 -o root -g root "$(dirname "$INSTALL_BIN")"
  install -d -m 0751 -o root -g beam "$INSTALL_CONFIG_DIR"
  install -d -m 0755 -o root -g root "$(dirname "$INSTALL_UNIT")"
  if [ -n "$LIVENESS_SCRIPT" ]; then
    install -d -m 0755 -o root -g root "$(dirname "$INSTALL_LIVENESS")"
  fi

  # Validate the exact binary and config before any live file changes. The
  # service user must be able to validate the config it will run with.
  install -m 0755 -o root -g root -- "$BIN" "$INSTALL_BIN.new"
  # Both paths promote the staged config copy (the kept live config via its
  # private staging copy, or the replacement from BEAM_CONFIG), so the
  # --check below validates the exact bytes that become live, at 0640.
  install -m 0640 -o root -g beam -- "$CONFIG_SRC" "$INSTALL_CONFIG.new"
  if [ -n "$EXAMPLE_CONFIG" ]; then
    install -m 0640 -o root -g beam -- "$EXAMPLE_CONFIG" "$INSTALL_EXAMPLE.new"
  fi
  run_check "$INSTALL_BIN.new" "$CHECK_CONFIG" ||
    fail_preflight "the staged binary failed --check with $CHECK_CONFIG"
  runuser -u beam -- bash -c 'ulimit -n 65536 2>/dev/null || true; exec "$0" --check -c "$1"' \
    "$INSTALL_BIN.new" "$CHECK_CONFIG" ||
    fail_preflight "the beam user cannot validate $CHECK_CONFIG with the staged binary"

  trap on_error ERR
  say "backups use the suffix .bak-$STAMP"
  backup
  # A probe must not restart beam while this rollout changes its files. The
  # timer resumes after the readiness check proves the new binary.
  if [ "$WAS_TIMER_ACTIVE" = active ]; then
    TIMER_TOUCHED=1
    systemctl stop beam-liveness.timer >/dev/null 2>&1 || true
    systemctl stop beam-liveness.service >/dev/null 2>&1 || true
  fi
  promote "$INSTALL_BIN.new" "$INSTALL_BIN"
  place "$UNIT" "$INSTALL_UNIT" 0644 root:root
  UNIT_TOUCHED=1
  if [ -n "$LIVENESS_SCRIPT" ]; then
    place "$LIVENESS_SCRIPT" "$INSTALL_LIVENESS" 0755 root:root
    place "$LIVENESS_UNIT" "$INSTALL_LIVENESS_UNIT" 0644 root:root
    place "$LIVENESS_TIMER" "$INSTALL_LIVENESS_TIMER" 0644 root:root
  fi
  promote "$INSTALL_CONFIG.new" "$INSTALL_CONFIG"
  if [ -n "$EXAMPLE_CONFIG" ]; then
    promote "$INSTALL_EXAMPLE.new" "$INSTALL_EXAMPLE"
    say "installed the reference config as $INSTALL_EXAMPLE"
  fi

  if command -v restorecon >/dev/null 2>&1; then
    local -a relabel=("$INSTALL_BIN" "$INSTALL_UNIT" "$INSTALL_CONFIG_DIR")
    if [ -n "$LIVENESS_SCRIPT" ]; then
      relabel+=("$INSTALL_LIVENESS" "$INSTALL_LIVENESS_UNIT" "$INSTALL_LIVENESS_TIMER")
    fi
    restorecon -R "${relabel[@]}" >/dev/null 2>&1 ||
      say "warning: restorecon failed; check the SELinux labels"
  fi

  systemctl daemon-reload
  case "$WAS_ENABLED" in
    enabled|enabled-runtime) ;;
    *)
      systemctl enable beam.service >/dev/null
      ENABLE_CHANGED=1
      ;;
  esac
  SERVICE_TOUCHED=1
  systemctl reset-failed beam.service >/dev/null 2>&1 || true
  systemctl restart beam.service
  wait_ready ||
    fail_rollback "beam.service did not stay active with NRestarts=0 after restart"

  # Enable and start only after the service is proven healthy, so the first
  # probe reaches the new process and a failing rollout never enables a timer
  # that would restart the service underneath the rollback. The probe uses
  # stdlib `tomllib` (Python 3.11+); skip enabling it on older Python instead
  # of leaving a broken timer running.
  if [ -n "$LIVENESS_SCRIPT" ]; then
    if command -v python3 >/dev/null 2>&1 &&
      python3 -c 'import tomllib' >/dev/null 2>&1; then
      TIMER_TOUCHED=1
      systemctl enable --now beam-liveness.timer ||
        fail_rollback "beam-liveness.timer did not start"
    else
      if [ "$WAS_TIMER_ACTIVE" = active ] ||
        [ "$WAS_TIMER_ENABLED" = enabled ] ||
        [ "$WAS_TIMER_ENABLED" = enabled-runtime ]; then
        TIMER_TOUCHED=1
        if systemctl disable --now beam-liveness.timer >/dev/null 2>&1; then
          say "warning: python3 3.11+ (tomllib) is required for beam-liveness.timer; disabled the timer"
        else
          say "warning: python3 3.11+ (tomllib) is required for beam-liveness.timer, and disabling the timer failed; disable it manually"
        fi
      else
        say "warning: python3 3.11+ (tomllib) is required for beam-liveness.timer; leaving timer disabled"
      fi
    fi
  elif [ "$WAS_TIMER_ACTIVE" = active ]; then
    systemctl start beam-liveness.timer >/dev/null 2>&1 ||
      say "warning: could not restart beam-liveness.timer"
  fi

  trap - ERR
  prune_backups
  say "installed $("$INSTALL_BIN" --version 2>/dev/null || echo beam) as $INSTALL_BIN"
  if [ "$KEEP_CONFIG" = 1 ]; then
    say "kept the live config $INSTALL_CONFIG"
  else
    say "installed the config as $INSTALL_CONFIG"
  fi
  say "beam.service is $(systemctl is-active beam.service 2>/dev/null || echo unknown)"
  if [ -n "$LIVENESS_SCRIPT" ]; then
    say "beam-liveness.timer is $(systemctl is-active beam-liveness.timer 2>/dev/null || echo unknown)"
  fi
}

# ---- apply-config ------------------------------------------------------

# Change only the live config, without a release archive. Every check runs
# on a private staged copy before the live config changes, so the bytes
# checked are the bytes installed. MANAGED holds only the live config, so
# backup, prune, and rollback never touch the binary, unit, example, or
# liveness files. A service that was not active stays stopped.
apply_config() { # staged config path
  local src="$1" smode="" src_bytes=""
  require_root
  require_commands systemctl runuser install stat cp mv grep awk
  [ -f "$INSTALL_BIN" ] && [ ! -L "$INSTALL_BIN" ] && [ -x "$INSTALL_BIN" ] ||
    die "apply-config needs an installed $INSTALL_BIN; run install for a fresh host"
  BIN="$INSTALL_BIN"
  [ -f "$INSTALL_CONFIG" ] && [ ! -L "$INSTALL_CONFIG" ] ||
    die "apply-config needs the live $INSTALL_CONFIG; run install for a fresh host"
  id beam >/dev/null 2>&1 ||
    die "apply-config needs the beam service account; run install for a fresh host"
  [ -n "${BEAM_CONFIG:-}" ] &&
    say "ignoring BEAM_CONFIG because apply-config takes a path argument"
  if [ ! -e "$src" ] && [ ! -L "$src" ]; then
    die "config not found: $src"
  fi
  [ -f "$src" ] && [ ! -L "$src" ] ||
    die "config is not a regular file: $src"
  [ -r "$src" ] || die "config is not readable: $src"
  smode="$(stat -c %a -- "$src")"
  if [ $((8#$smode & 8#007)) -ne 0 ]; then
    die "$src is readable by other users; chmod 600 it before applying"
  fi
  if [ $((8#$smode & 8#020)) -ne 0 ]; then
    die "$src is writable by the group; chmod 600 it before applying"
  fi
  [ "$(stat -c '%d:%i' -- "$src")" != "$(stat -c '%d:%i' -- "$INSTALL_CONFIG")" ] ||
    die "$src is the live config; edit a copy outside $INSTALL_CONFIG_DIR and apply the copy"
  src_bytes="$(stat -c %s -- "$src")"
  [ "$src_bytes" -le 262144 ] ||
    die "config is larger than the 256 KiB limit (262144 bytes): $src"
  WORK="$(mktemp -d /tmp/beam-install.XXXXXXXX)"
  chmod 0700 "$WORK"
  cp -- "$src" "$WORK/config.toml" || die "cannot stage config $src"
  chmod 0600 "$WORK/config.toml" || die "cannot secure the staged config copy"
  # Re-bound the staged bytes, as in resolve_config: a source swapped or
  # grown between the stat above and this copy must not be staged.
  require_config_size "$WORK/config.toml"
  CONFIG_SRC="$WORK/config.toml"
  CHECK_CONFIG="$INSTALL_CONFIG.new"
  MANAGED=("$INSTALL_CONFIG")
  reject_sample_identity "$WORK/config.toml"
  install -m 0640 -o root -g beam -- "$CONFIG_SRC" "$CHECK_CONFIG" ||
    fail_preflight "cannot stage $CHECK_CONFIG"
  run_check "$BIN" "$CHECK_CONFIG" ||
    fail_preflight "the installed binary failed --check with $CHECK_CONFIG"
  runuser -u beam -- bash -c 'ulimit -n 65536 2>/dev/null || true; exec "$0" --check -c "$1"' \
    "$BIN" "$CHECK_CONFIG" ||
    fail_preflight "the beam user cannot validate $CHECK_CONFIG"
  WAS_ACTIVE="$(systemctl is-active beam.service 2>/dev/null || true)"
  WAS_TIMER_ACTIVE="$(systemctl is-active beam-liveness.timer 2>/dev/null || true)"
  WAS_TIMER_ENABLED="$(systemctl is-enabled beam-liveness.timer 2>/dev/null || true)"
  trap on_error ERR
  say "backups use the suffix .bak-$STAMP"
  if [ "$WAS_TIMER_ACTIVE" = active ]; then
    TIMER_TOUCHED=1
    systemctl stop beam-liveness.timer >/dev/null 2>&1 || true
    systemctl stop beam-liveness.service >/dev/null 2>&1 || true
  fi
  backup
  promote "$CHECK_CONFIG" "$INSTALL_CONFIG"
  if command -v restorecon >/dev/null 2>&1; then
    restorecon "$INSTALL_CONFIG" >/dev/null 2>&1 ||
      say "warning: restorecon failed; check the SELinux labels"
  fi
  if [ "$WAS_ACTIVE" = active ]; then
    SERVICE_TOUCHED=1
    systemctl reset-failed beam.service >/dev/null 2>&1 || true
    systemctl restart beam.service
    wait_ready ||
      fail_rollback "beam.service did not stay active with NRestarts=0 after apply-config"
  else
    say "warning: beam.service was ${WAS_ACTIVE:-unknown} before apply-config; the new config is installed but the service was not started"
    say "start the service to prove the new config: systemctl start beam.service"
  fi
  if [ "$TIMER_TOUCHED" = 1 ]; then
    systemctl start beam-liveness.timer ||
      fail_rollback "beam-liveness.timer did not restart after apply-config"
  fi
  trap - ERR
  prune_backups
  say "applied the staged config as $INSTALL_CONFIG (backup $INSTALL_CONFIG.bak-$STAMP)"
  say "beam.service is $(systemctl is-active beam.service 2>/dev/null || true)"
}

# ---- uninstall ---------------------------------------------------------

uninstall() {
  local purge="${BEAM_PURGE:-0}"
  require_commands systemctl
  case "$purge" in
    0|1) ;;
    *) die "BEAM_PURGE must be 0 or 1" ;;
  esac
  # The timer restarts beam after three failed probes, so it goes first; a
  # planned stop must stop the timer before beam for the same reason.
  if [ -e "$INSTALL_LIVENESS_TIMER" ] ||
    systemctl is-active --quiet beam-liveness.timer 2>/dev/null; then
    if ! systemctl disable --now beam-liveness.timer; then
      say "warning: could not stop and disable beam-liveness.timer; continuing with removal"
    fi
  fi
  systemctl stop beam-liveness.service >/dev/null 2>&1 || true
  if [ -e "$INSTALL_UNIT" ] || systemctl is-active --quiet beam.service; then
    if ! systemctl disable --now beam.service; then
      say "warning: could not stop and disable beam.service; continuing with removal"
    fi
  fi
  rm -f -- "$INSTALL_UNIT" "$INSTALL_LIVENESS_UNIT" "$INSTALL_LIVENESS_TIMER" \
    "$INSTALL_LIVENESS"
  rmdir --ignore-fail-on-non-empty "$(dirname "$INSTALL_LIVENESS")" 2>/dev/null || true
  systemctl daemon-reload || say "warning: systemctl daemon-reload failed"
  systemctl reset-failed beam.service >/dev/null 2>&1 || true
  systemctl reset-failed beam-liveness.service >/dev/null 2>&1 || true
  rm -f -- "$INSTALL_BIN"
  if [ "$purge" = 1 ]; then
    rm -f -- "$INSTALL_BIN".bak-* "$INSTALL_UNIT".bak-* \
      "$INSTALL_LIVENESS".bak-* "$INSTALL_LIVENESS_UNIT".bak-* \
      "$INSTALL_LIVENESS_TIMER".bak-* \
      "$INSTALL_CONFIG" "$INSTALL_CONFIG".bak-* \
      "$INSTALL_EXAMPLE" "$INSTALL_EXAMPLE".bak-*
    rmdir --ignore-fail-on-non-empty "$INSTALL_CONFIG_DIR" 2>/dev/null || true
    userdel beam >/dev/null 2>&1 || true
    groupdel beam >/dev/null 2>&1 || true
    say "removed $INSTALL_BIN, the beam and liveness units, $INSTALL_CONFIG, $INSTALL_EXAMPLE, their backups, and the beam account"
  else
    say "removed $INSTALL_BIN and the beam and liveness units; kept $INSTALL_CONFIG, $INSTALL_EXAMPLE, and their .bak-* copies"
    say "set BEAM_PURGE=1 to remove the config, its backups, the binary and unit backups, and the beam account"
  fi
}

VERB="${1:-}"
# apply-config takes the config path in $2, so it branches before the flag
# logic below. The flag is only valid after the path.
if [ "$VERB" = apply-config ]; then
  if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
    usage; die "apply-config needs a config file path"
  fi
  case "$2" in
    -*) usage; die "apply-config needs a config file path" ;;
  esac
  if [ "$#" -ge 3 ]; then
    case "$3" in
      --allow-sample-identity) SAMPLE_FLAG_REQUESTED=1 ;;
      -*) usage; die "unknown flag '$3'" ;;
      *) usage; die "unexpected argument '$3'" ;;
    esac
  fi
  if [ "$#" -gt 3 ]; then usage; die "unexpected argument '${4:-}'"; fi
  if [ "$SAMPLE_FLAG_REQUESTED" = 1 ]; then
    die "--allow-sample-identity is deprecated and rejected: beam --check rejects published sample/nil identities fail-closed, so this flag cannot override the check; replace the sample identity in the config with a generated identity"
  fi
  apply_config "$2"
  exit 0
fi
# An explicit empty second argument is not the same as no argument, so gate
# on $# rather than ${2:-}: `install ""` is an unknown flag, not a bare install.
if [ "$#" -ge 2 ]; then
  case "$2" in
    --allow-sample-identity)
      case "$VERB" in
        install|update) SAMPLE_FLAG_REQUESTED=1 ;;
        *) usage; die "--allow-sample-identity is only valid with install, update, or apply-config" ;;
      esac
      ;;
    *)
      usage; die "unknown flag '$2'"
      ;;
  esac
fi
if [ "$#" -gt 2 ]; then usage; die "unexpected argument '${3:-}'"; fi
if [ "$SAMPLE_FLAG_REQUESTED" = 1 ]; then
  die "--allow-sample-identity is deprecated and rejected: beam --check rejects published sample/nil identities fail-closed, so this flag cannot override the check; replace the sample identity in the config with a generated identity"
fi
case "$VERB" in
  install|update)
    install_or_update
    ;;
  uninstall)
    require_root
    uninstall
    ;;
  help|-h|--help)
    usage
    ;;
  "")
    usage
    exit 2
    ;;
  *)
    usage
    die "unknown command '$VERB'"
    ;;
esac
