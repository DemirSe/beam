#!/bin/bash
# Local harness for deploy/beam-install.sh. The script is copied with every
# absolute /etc and /usr/local path rewritten into a temp root, install owner
# flags stripped, and systemctl, account, runuser, and sleep replaced by stubs.
# Bundles use the release layout: beam, beam.service, beam-install.sh,
# config.example.toml, liveness-check.py, beam-liveness.service,
# beam-liveness.timer, and SHA256SUMS. Both input forms are covered, the
# archive and the extracted release that an operator downloads and runs.
# No host file, unit, account, firewall, or sysctl is touched.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T="$(mktemp -d /tmp/beam-install-harness.XXXXXXXX)"
trap 'rm -rf -- "$T"' EXIT
STUBS="$T/stubs"
mkdir -p "$STUBS"
PASS=0
FAIL=0
SKIP=0

check() { # description, 0 for pass
  if [ "$2" = "0" ]; then
    echo "PASS: $1"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $1"
    FAIL=$((FAIL + 1))
  fi
}

# ---- stubs -------------------------------------------------------------
cat >"$STUBS/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$SYSTEMCTL_LOG"
case "${2:-}" in --quiet|--now) unit="${3:-}" ;; *) unit="${2:-}" ;; esac
case "${1:-}" in
  is-active)
    if [ "$unit" = beam.service ] && [ -e "$STATE/active-broken" ]; then
      [ -e "$STATE/fail-active-always" ] || rm -f "$STATE/active-broken"
      exit 3
    fi
    if [ "$unit" = beam.service ] && [ -e "$STATE/failed.beam.service" ]; then
      [ "${2:-}" = "--quiet" ] || echo failed
      exit 3
    fi
    if [ -e "$STATE/active.$unit" ]; then
      [ "${2:-}" = "--quiet" ] || echo active
      exit 0
    fi
    [ "${2:-}" = "--quiet" ] || echo inactive
    exit 3
    ;;
  is-enabled)
    [ -e "$STATE/enabled.$unit" ] && { echo enabled; exit 0; }
    echo disabled
    exit 1
    ;;
  show)
    if [ -e "$STATE/nrestarts" ]; then cat "$STATE/nrestarts"; else echo 0; fi
    ;;
  enable)
    if [ "$unit" = beam-liveness.timer ] && [ -e "$STATE/fail-timer-enable" ]; then
      exit 1
    fi
    : >"$STATE/enabled.$unit"
    [ "${2:-}" = "--now" ] && : >"$STATE/active.$unit"
    exit 0
    ;;
  disable)
    if [ "$unit" = beam-liveness.timer ] && [ -e "$STATE/fail-timer-disable" ]; then
      exit 1
    fi
    rm -f "$STATE/enabled.$unit"
    [ "${2:-}" = "--now" ] && rm -f "$STATE/active.$unit"
    exit 0
    ;;
  restart|start)
    if [ "$unit" = beam-liveness.timer ] && [ -e "$STATE/fail-timer-start" ]; then
      rm -f "$STATE/fail-timer-start"
      exit 1
    fi
    if [ "$unit" = beam.service ] && [ -e "$STATE/fail-restart-always" ]; then
      rm -f "$STATE/active.$unit"
      exit 1
    fi
    if [ "$unit" = beam.service ] && [ -e "$STATE/fail-restart-once" ]; then
      rm -f "$STATE/fail-restart-once" "$STATE/active.$unit"
      exit 1
    fi
    : >"$STATE/active.$unit"
    rm -f "$STATE/failed.$unit"
    if [ "$unit" = beam.service ] && [ -e "$STATE/fail-active-after-restart" ]; then
      rm -f "$STATE/fail-active-after-restart"
      : >"$STATE/active-broken"
    fi
    if [ "$unit" = beam.service ] && [ -e "$STATE/fail-active-always" ]; then
      : >"$STATE/active-broken"
    fi
    exit 0
    ;;
  stop) rm -f "$STATE/active.$unit"; exit 0 ;;
esac
exit 0
EOF
cat >"$STUBS/id" <<'EOF'
#!/bin/sh
case "${1:-}" in -u) echo 0 ;; esac
exit 0
EOF
printf '#!/bin/sh\nexit 0\n' >"$STUBS/getent"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/groupadd"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/useradd"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/groupdel"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/userdel"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/restorecon"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/sleep"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/journalctl"
cat >"$STUBS/runuser" <<'EOF'
#!/bin/sh
if [ -e "$STATE/fail-runuser-check" ]; then
  case " $* " in *" --check "*) exit 1 ;; esac
fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--" ]; then
    shift
    exec "$@"
  fi
  shift
done
exit 1
EOF
chmod 0755 "$STUBS"/*

# ---- helpers -----------------------------------------------------------
setup_case() { # name -> sets CASE ROOT STATE LOGS ART
  CASE="$T/$1"
  ROOT="$CASE/root"
  STATE="$CASE/state"
  LOGS="$CASE/logs"
  ART="$CASE/art"
  mkdir -p "$ROOT/etc/systemd/system" "$ROOT/usr/local/bin" "$STATE" "$LOGS" "$ART"
  # Rewrite absolute paths and strip chown flags; the real script is unchanged
  # in logic otherwise.
  sed -e "s#/etc/#$ROOT/etc/#g" -e "s#/usr/local/#$ROOT/usr/local/#g" \
    -e 's/ -o [^ ]* -g [^ ]*//g' \
    "$REPO/deploy/beam-install.sh" >"$CASE/beam-install.sh"
  chmod 0755 "$CASE/beam-install.sh"
  # A deploy directory carries the unit and the liveness set next to the
  # installer. The probe unit names the installed script path, so that absolute
  # path is rewritten into the temp root too.
  cp "$REPO/deploy/beam.service" "$CASE/beam.service"
  sed -e "s#/usr/local/#$ROOT/usr/local/#g" \
    "$REPO/deploy/liveness-check.py" >"$CASE/liveness-check.py"
  sed -e "s#/usr/local/#$ROOT/usr/local/#g" \
    "$REPO/deploy/beam-liveness.service" >"$CASE/beam-liveness.service"
  cp "$REPO/deploy/beam-liveness.timer" "$CASE/beam-liveness.timer"
  chmod 0755 "$CASE/liveness-check.py"
}

make_artifact() { # name [check-exit] -> prints archive path
  local dir="$ART/$1" member members=(beam SHA256SUMS)
  write_bundle "$dir" "${2:-0}"
  for member in beam.service beam-install.sh config.example.toml \
    liveness-check.py beam-liveness.service beam-liveness.timer; do
    [ -e "$dir/$member" ] && members+=("$member")
  done
  pack_bundle "$dir" "${members[@]}"
}

sign_bundle() { # dir -> SHA256SUMS pinning every staged member present,
  # mirroring scripts/release-artifact.sh. Re-call after a legitimate
  # member edit; tamper cases must not re-sign.
  local dir="$1" member staged=(beam)
  for member in beam.service config.example.toml liveness-check.py \
    beam-liveness.service beam-liveness.timer; do
    [ -f "$dir/$member" ] && staged+=("$member")
  done
  ( cd "$dir" && sha256sum "${staged[@]}" >SHA256SUMS )
}

write_bundle() { # dir [check-exit] -> release members, no archive
  local dir="$1" check_rc="${2:-0}"
  mkdir -p "$dir"
  cat >"$dir/beam" <<EOF
#!/bin/sh
case "\${1:-}" in
  --check) exit $check_rc ;;
  --version) echo "beam 0.1.0-test" ;;
esac
exit 0
EOF
  chmod 0755 "$dir/beam"
  if [ -f "$CASE/beam.service" ]; then cp "$CASE/beam.service" "$dir/beam.service"; fi
  if [ -f "$CASE/beam-install.sh" ]; then cp "$CASE/beam-install.sh" "$dir/beam-install.sh"; fi
  for member in liveness-check.py beam-liveness.service beam-liveness.timer; do
    [ -f "$CASE/$member" ] && cp "$CASE/$member" "$dir/$member"
  done
  cp "$REPO/config.example.toml" "$dir/config.example.toml"
  sign_bundle "$dir"
}

pack_bundle() { # dir, members... -> prints archive path
  local dir="$1"
  shift
  tar -C "$dir" -czf "$dir/release.tar.gz" "$@"
  ( cd "$dir" && sha256sum release.tar.gz >release.tar.gz.sha256 )
  printf '%s\n' "$dir/release.tar.gz"
}

# An extracted release, as an operator gets after downloading and unpacking.
extract_release() { # archive, dir -> prints dir
  mkdir -p "$2"
  tar -xzf "$1" -C "$2"
  printf '%s\n' "$2"
}

seed_live() {
  printf 'OLD-BIN\n' >"$ROOT/usr/local/bin/beam"
  chmod 0755 "$ROOT/usr/local/bin/beam"
  printf 'OLD-UNIT\n' >"$ROOT/etc/systemd/system/beam.service"
  mkdir -p "$ROOT/etc/beam"
  printf 'LIVE-CONFIG\n' >"$ROOT/etc/beam/config.toml"
  chmod 0640 "$ROOT/etc/beam/config.toml"
  : >"$STATE/active.beam.service"
  : >"$STATE/enabled.beam.service"
}

# A host that already runs the liveness timer.
seed_liveness() {
  mkdir -p "$ROOT/usr/local/lib/beam"
  printf 'OLD-PROBE\n' >"$ROOT/usr/local/lib/beam/liveness-check.py"
  printf 'OLD-LIVENESS-UNIT\n' >"$ROOT/etc/systemd/system/beam-liveness.service"
  printf 'OLD-LIVENESS-TIMER\n' >"$ROOT/etc/systemd/system/beam-liveness.timer"
  : >"$STATE/enabled.beam-liveness.timer"
  : >"$STATE/active.beam-liveness.timer"
}

# ---- apply-config helpers ----------------------------------------------
# The installed beam at $ROOT/usr/local/bin/beam is the validator for
# apply-config, so seed_live's text file is not enough: this fake honours
# --check, logs every invocation, and can report the sample gate or mutate
# the source file on each check (the swap-race case sets SWAP_SOURCE).
seed_installed_beam() { # [check-rc] [sample_gate|swap]
  local check_rc="${1:-0}" mode="${2:-}" swap_src="${SWAP_SOURCE:-}"
  mkdir -p "$ROOT/usr/local/bin"
  {
    printf '#!/bin/sh\n'
    printf 'echo "beam $*" >>"%s/beam-check"\n' "$LOGS"
    case "$mode" in
      sample_gate)
        printf '%s\n' 'case "${1:-}" in' \
          '  --check) echo "error: sample identity rejected: user.id" >&2; exit 1 ;;' \
          '  --version) echo "beam 0.1.0-test" ;;' \
          'esac' 'exit 0'
        ;;
      swap)
        printf 'case "${1:-}" in\n'
        printf '  --check) printf "SWAPPED\\n" >>"%s"; exit 0 ;;\n' "$swap_src"
        printf '%s\n' '  --version) echo "beam 0.1.0-test" ;;' 'esac' 'exit 0'
        ;;
      *)
        printf 'case "${1:-}" in\n'
        printf '  --check) exit %s ;;\n' "$check_rc"
        printf '%s\n' '  --version) echo "beam 0.1.0-test" ;;' 'esac' 'exit 0'
        ;;
    esac
  } >"$ROOT/usr/local/bin/beam"
  chmod 0755 "$ROOT/usr/local/bin/beam"
}

snapshot_nonconfig() { # file: mode + sha256 of every non-config managed file
  local f
  : >"$1"
  for f in "$ROOT/usr/local/bin/beam" "$ROOT/etc/systemd/system/beam.service" \
    "$ROOT/etc/beam/config.example.toml" "$ROOT/usr/local/lib/beam/liveness-check.py" \
    "$ROOT/etc/systemd/system/beam-liveness.service" \
    "$ROOT/etc/systemd/system/beam-liveness.timer"; do
    if [ -e "$f" ] || [ -L "$f" ]; then
      printf 'mode=%s path=%s\n' "$(stat -c %a -- "$f")" "$f" >>"$1"
      sha256sum -- "$f" >>"$1" 2>/dev/null || printf 'unreadable path=%s\n' "$f" >>"$1"
    else
      printf 'missing path=%s\n' "$f" >>"$1"
    fi
  done
}

seed_apply_host() { # [liveness] [check-rc] [beam-mode]
  seed_live
  seed_installed_beam "${2:-0}" "${3:-}"
  printf 'OLD-EXAMPLE\n' >"$ROOT/etc/beam/config.example.toml"
  chmod 0640 "$ROOT/etc/beam/config.example.toml"
  if [ "${1:-}" = liveness ]; then seed_liveness; fi
  snapshot_nonconfig "$CASE/nonconfig.before"
}

check_nonconfig_unchanged() { # description
  snapshot_nonconfig "$CASE/nonconfig.after"
  check "$1" "$(cmp -s "$CASE/nonconfig.before" "$CASE/nonconfig.after" && echo 0 || echo 1)"
}

assert_no_new() { # description
  local found="" rc=0
  # No error suppression: an unreadable directory fails this check instead
  # of false-passing on empty output.
  found="$(find "$ROOT" -name '*.new' -print)" || rc=$?
  check "$1" "$([ "$rc" = 0 ] && [ -z "$found" ] && echo 0 || echo 1)"
}

assert_no_backup_except_config() { # description
  local found="" rc=0
  # No error suppression or -type f filter: unreadable dirs or symlink/dir
  # *.bak-* entries must fail this check instead of false-passing.
  found="$(find "$ROOT" -name '*.bak-*' ! -name 'config.toml.bak-*' -print)" || rc=$?
  check "$1" "$([ "$rc" = 0 ] && [ -z "$found" ] && echo 0 || echo 1)"
}

capture_live() {
  cp -- "$ROOT/etc/beam/config.toml" "$CASE/live.before"
  LIVE_MODE_BEFORE="$(stat -c %a -- "$ROOT/etc/beam/config.toml")"
}

# Common bundle for every pre-flight rejection: nothing live changes, the
# service and timer are untouched, and no backup is created.
check_apply_rejected() { # description, stderr regex
  check "$1: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
  check "$1: names the problem" "$(grep -Eq -- "$2" "$LOGS/err" && echo 0 || echo 1)"
  check "$1: live config unchanged" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
  check "$1: live mode unchanged" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = "$LIVE_MODE_BEFORE" ] && echo 0 || echo 1)"
  check "$1: no service restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
  check "$1: timer not stopped" "$(! grep -q '^systemctl stop beam-liveness.timer$' "$LOGS/systemctl" && echo 0 || echo 1)"
  check "$1: no new config backup" "$([ -z "$(find "$ROOT/etc/beam" -maxdepth 1 -name 'config.toml.bak-*' -print 2>/dev/null)" ] && echo 0 || echo 1)"
  assert_no_backup_except_config "$1: no non-config backup"
  check_nonconfig_unchanged "$1: non-config files unchanged"
  assert_no_new "$1: no .new left"
}

# Common bundle for a rolled-back apply: the old config and mode return,
# and exactly one rollout restart plus one rollback restart are logged.
check_apply_rollback() { # description
  check "$1: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
  check "$1: did not time out" "$([ "$rc" != 124 ] && echo 0 || echo 1)"
  check "$1: rollback reported" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
  check "$1: live config restored" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
  check "$1: live mode restored" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = "$LIVE_MODE_BEFORE" ] && echo 0 || echo 1)"
  check "$1: exactly two restarts" "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" = 2 ] && echo 0 || echo 1)"
  assert_no_backup_except_config "$1: no non-config backup"
  check_nonconfig_unchanged "$1: non-config files unchanged"
  assert_no_new "$1: no .new left"
}

make_generated_config() { # path
  sed -E -e "s/^id = .*/id = \"$GENID\"/" -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
    -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
    "$REPO/config.example.toml" >"$1"
  chmod 0600 "$1"
}

make_identity_config() { # path, id, key, short-id
  sed -E -e "s/^id = .*/id = \"$2\"/" -e "s/^private_key = .*/private_key = \"$3\"/" \
    -e "s/^short_ids = .*/short_ids = [\"$4\"]/" \
    "$REPO/config.example.toml" >"$1"
  chmod 0600 "$1"
}

make_sized_config() { # path, exact bytes; generated identity plus TOML comment
  local path="$1" want="$2" cur pad
  make_generated_config "$path"
  cur="$(stat -c %s -- "$path")"
  [ "$want" -ge "$((cur + 2))" ] || return 1
  pad=$((want - cur - 2))
  printf '#' >>"$path"
  if [ "$pad" -gt 0 ]; then
    head -c "$pad" /dev/zero | tr '\0' 'x' >>"$path"
  fi
  printf '\n' >>"$path"
  [ "$(stat -c %s -- "$path")" = "$want" ]
}

run_at() { # script, args...
  local script="$1"
  shift
  : >"$LOGS/systemctl"
  if [ -n "${RUN_TIMEOUT:-}" ]; then
    SYSTEMCTL_LOG="$LOGS/systemctl" STATE="$STATE" PATH="$STUBS:$PATH" \
      BEAM_ARTIFACT="${BEAM_ARTIFACT:-}" BEAM_CONFIG="${BEAM_CONFIG:-}" \
      BEAM_KEEP_CONFIG="${BEAM_KEEP_CONFIG:-}" BEAM_SHA256="${BEAM_SHA256:-}" \
      BEAM_UNIT="${BEAM_UNIT:-}" BEAM_PURGE="${BEAM_PURGE:-}" \
      timeout "$RUN_TIMEOUT" bash "$script" "$@" >"$LOGS/out" 2>"$LOGS/err"
  else
    SYSTEMCTL_LOG="$LOGS/systemctl" STATE="$STATE" PATH="$STUBS:$PATH" \
      BEAM_ARTIFACT="${BEAM_ARTIFACT:-}" BEAM_CONFIG="${BEAM_CONFIG:-}" \
      BEAM_KEEP_CONFIG="${BEAM_KEEP_CONFIG:-}" BEAM_SHA256="${BEAM_SHA256:-}" \
      BEAM_UNIT="${BEAM_UNIT:-}" BEAM_PURGE="${BEAM_PURGE:-}" \
      bash "$script" "$@" >"$LOGS/out" 2>"$LOGS/err"
  fi
}

run_script() { run_at "$CASE/beam-install.sh" "$@"; }

# apply-config always runs under a timeout so a hanging source or a crash
# loop fails the case instead of hanging the suite.
run_apply() {
  local old_timeout="${RUN_TIMEOUT:-}" apply_rc=0
  RUN_TIMEOUT=10
  run_at "$CASE/beam-install.sh" "$@"
  apply_rc=$?
  RUN_TIMEOUT="$old_timeout"
  return "$apply_rc"
}

# ---- case 1: usage -----------------------------------------------------
setup_case usage
run_script help
rc=$?
check "help: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "help: prints usage" "$(grep -q '^usage: beam-install.sh' "$LOGS/out" && echo 0 || echo 1)"
run_script
rc=$?
check "no args: exit 2" "$([ "$rc" = 2 ] && echo 0 || echo 1)"
run_script bogus
rc=$?
check "unknown verb: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "unknown verb: names it" "$(grep -q "unknown command 'bogus'" "$LOGS/err" && echo 0 || echo 1)"
run_script install --allow-sample-identity ""
rc=$?
check "empty third argument: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "empty third argument: names it" \
  "$(grep -q "unexpected argument ''" "$LOGS/err" && echo 0 || echo 1)"
run_script install --allow-sample-identity x
rc=$?
check "third argument: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "third argument: names it" \
  "$(grep -q "unexpected argument 'x'" "$LOGS/err" && echo 0 || echo 1)"
run_script help --allow-sample-identity
rc=$?
check "help with sample flag: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
run_script uninstall --allow-sample-identity
rc=$?
check "uninstall with sample flag: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"

# ---- case 2: artifact guards ------------------------------------------
setup_case guards
run_script install
rc=$?
check "no artifact: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "no artifact: names BEAM_ARTIFACT" "$(grep -q 'BEAM_ARTIFACT is not set' "$LOGS/err" && echo 0 || echo 1)"

printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
GOOD="$(make_artifact good)"
printf '1111111111111111111111111111111111111111111111111111111111111111\n' \
  >"$GOOD.sha256"
BEAM_ARTIFACT="$GOOD" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "digest mismatch: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "digest mismatch: names both hashes" "$(grep -q 'SHA-256 mismatch' "$LOGS/err" && echo 0 || echo 1)"
check "digest mismatch: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"

cp "$GOOD" "$CASE/no-sum.tar.gz"
BEAM_ARTIFACT="$CASE/no-sum.tar.gz" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "no checksum: fails closed" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "no checksum: names the sidecar" "$(grep -q 'no checksum' "$LOGS/err" && echo 0 || echo 1)"

cp "$GOOD" "$CASE/pinned.tar.gz"
BEAM_ARTIFACT="$CASE/pinned.tar.gz" BEAM_CONFIG="$CASE/config.toml" \
  BEAM_SHA256="$(sha256sum "$CASE/pinned.tar.gz" | cut -d ' ' -f1)" run_script install
rc=$?
check "BEAM_SHA256 pin: install accepted" "$([ "$rc" = 0 ] && echo 0 || echo 1)"

# ---- case 3: artifact contents ----------------------------------------
setup_case no_unit
rm -f "$CASE/beam.service"
ARTIFACT="$(make_artifact no_unit)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "no unit available: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "no unit available: names BEAM_UNIT" \
  "$(grep -q 'set BEAM_UNIT' "$LOGS/err" && echo 0 || echo 1)"

setup_case unit_override
rm -f "$CASE/beam.service"
ARTIFACT="$(make_artifact unit_override)"
cp "$REPO/deploy/beam.service" "$CASE/alt.service"
printf '# alternate unit\n' >>"$CASE/alt.service"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" \
  BEAM_UNIT="$CASE/alt.service" run_script install
rc=$?
check "BEAM_UNIT: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "BEAM_UNIT: alternate unit installed" \
  "$(cmp -s "$CASE/alt.service" "$ROOT/etc/systemd/system/beam.service" && echo 0 || echo 1)"

setup_case unit_in_archive
write_bundle "$ART/unit_in_archive"
printf '# unit from the archive\n' >>"$ART/unit_in_archive/beam.service"
sign_bundle "$ART/unit_in_archive"
ARTIFACT="$(pack_bundle "$ART/unit_in_archive" beam beam.service beam-install.sh config.example.toml SHA256SUMS)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "archive unit: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "archive unit: unit from the archive wins" \
  "$(cmp -s "$ART/unit_in_archive/beam.service" "$ROOT/etc/systemd/system/beam.service" && echo 0 || echo 1)"

setup_case symlink
mkdir -p "$CASE/symlink"
ln -s /bin/true "$CASE/symlink/beam"
printf '%064d  beam\n' 0 >"$CASE/symlink/SHA256SUMS"
tar -C "$CASE/symlink" -czf "$CASE/symlink.tar.gz" beam SHA256SUMS
sha256sum "$CASE/symlink.tar.gz" >"$CASE/symlink.tar.gz.sha256"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$CASE/symlink.tar.gz" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "symlink member: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "symlink member: names the member" \
  "$(grep -q 'artifact member beam is a symlink' "$LOGS/err" && echo 0 || echo 1)"

setup_case archive_no_sums
write_bundle "$ART/v1"
rm -f "$ART/v1/SHA256SUMS"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "archive without SHA256SUMS: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "archive without SHA256SUMS: names it" \
  "$(grep -q 'has no SHA256SUMS at the root' "$LOGS/err" && echo 0 || echo 1)"
check "archive without SHA256SUMS: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"

# A symlink member would let an archive copy any root-readable file into the
# installed example config, which the beam user group can read.
setup_case archive_symlink_example
write_bundle "$ART/v1"
rm -f "$ART/v1/config.example.toml"
printf 'STAGING-SECRET\n' >"$CASE/secret"
ln -s "$CASE/secret" "$ART/v1/config.example.toml"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml SHA256SUMS)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "archive symlink example: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "archive symlink example: names the member" \
  "$(grep -q 'artifact member config.example.toml is a symlink' "$LOGS/err" && echo 0 || echo 1)"
check "archive symlink example: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/beam" ] && echo 0 || echo 1)"

# A release that names only part of the liveness set is ambiguous: the
# installer must refuse it before any live file changes.
setup_case liveness_partial
rm -f "$CASE/beam-liveness.timer"
ARTIFACT="$(make_artifact liveness_partial)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "partial liveness set: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "partial liveness set: names the set" \
  "$(grep -q 'only part of the liveness set' "$LOGS/err" && echo 0 || echo 1)"
check "partial liveness set: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam-liveness.timer" ] && echo 0 || echo 1)"

# The probe runs as root, so a symlink member must not be followed.
setup_case liveness_symlink
write_bundle "$ART/v1"
rm -f "$ART/v1/liveness-check.py"
ln -s /bin/true "$ART/v1/liveness-check.py"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "liveness symlink member: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "liveness symlink member: names the member" \
  "$(grep -q 'artifact member liveness-check.py is a symlink' "$LOGS/err" && echo 0 || echo 1)"
check "liveness symlink member: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && echo 0 || echo 1)"

# ---- case 4: fresh install --------------------------------------------
setup_case fresh
ARTIFACT="$(make_artifact fresh)"
printf 'CONFIG-A\n' >"$CASE/config-a.toml"
chmod 0600 "$CASE/config-a.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config-a.toml" run_script install
rc=$?
check "fresh: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "fresh: binary installed" \
  "$(cmp -s "$ART/fresh/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"
check "fresh: unit installed from the deploy directory" \
  "$(cmp -s "$REPO/deploy/beam.service" "$ROOT/etc/systemd/system/beam.service" && echo 0 || echo 1)"
check "fresh: config installed" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-A" ] && echo 0 || echo 1)"
check "fresh: config mode 0640" \
  "$([ "$(stat -c %a "$ROOT/etc/beam/config.toml")" = 640 ] && echo 0 || echo 1)"
check "fresh: config dir mode 0751" \
  "$([ "$(stat -c %a "$ROOT/etc/beam")" = 751 ] && echo 0 || echo 1)"
check "fresh: reference example installed" \
  "$(cmp -s "$REPO/config.example.toml" "$ROOT/etc/beam/config.example.toml" && echo 0 || echo 1)"
check "fresh: liveness probe installed" \
  "$(cmp -s "$CASE/liveness-check.py" "$ROOT/usr/local/lib/beam/liveness-check.py" && echo 0 || echo 1)"
check "fresh: liveness probe mode 0755" \
  "$([ "$(stat -c %a "$ROOT/usr/local/lib/beam/liveness-check.py")" = 755 ] && echo 0 || echo 1)"
check "fresh: liveness unit installed" \
  "$(cmp -s "$CASE/beam-liveness.service" "$ROOT/etc/systemd/system/beam-liveness.service" && echo 0 || echo 1)"
check "fresh: liveness timer installed" \
  "$(cmp -s "$CASE/beam-liveness.timer" "$ROOT/etc/systemd/system/beam-liveness.timer" && echo 0 || echo 1)"
check "fresh: liveness units mode 0644" \
  "$([ "$(stat -c %a "$ROOT/etc/systemd/system/beam-liveness.service")" = 644 ] && [ "$(stat -c %a "$ROOT/etc/systemd/system/beam-liveness.timer")" = 644 ] && echo 0 || echo 1)"
check "fresh: probe unit points at the installed probe" \
  "$(grep -q "^ExecStart=$ROOT/usr/local/lib/beam/liveness-check.py$" "$ROOT/etc/systemd/system/beam-liveness.service" && echo 0 || echo 1)"
check "fresh: timer enabled and started" \
  "$(grep -q '^systemctl enable --now beam-liveness.timer$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "fresh: timer started after the service restart" \
  "$(awk '/^systemctl restart beam.service$/{r=NR} /^systemctl enable --now beam-liveness.timer$/{e=NR} END{exit !(r && e && r < e)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "fresh: example is not the live config" \
  "$(! cmp -s "$ROOT/etc/beam/config.toml" "$ROOT/etc/beam/config.example.toml" && echo 0 || echo 1)"
check "fresh: daemon-reload before restart" \
  "$(grep -q '^systemctl daemon-reload$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "fresh: service enabled" "$(grep -q '^systemctl enable beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "fresh: service restarted" "$(grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
# A previous unit may have hit its start limit; the installer must clear that
# before it starts the new one.
check "fresh: reset-failed before restart" \
  "$(awk '/^systemctl reset-failed beam.service$/{r=NR} /^systemctl restart beam.service$/{s=NR} END{exit !(r && s && r < s)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "fresh: no .new left" "$([ -z "$(find "$ROOT" -name '*.new')" ] && echo 0 || echo 1)"
check "fresh: no unit drop-in created" "$([ ! -e "$ROOT/etc/systemd/system/beam.service.d" ] && echo 0 || echo 1)"
check "fresh: no sysctl file created" "$([ ! -e "$ROOT/etc/sysctl.d" ] && echo 0 || echo 1)"

setup_case no_liveness
rm -f "$CASE/liveness-check.py" "$CASE/beam-liveness.service" "$CASE/beam-liveness.timer"
ARTIFACT="$(make_artifact no_liveness)"
printf 'CONFIG-A\n' >"$CASE/config-a.toml"
chmod 0600 "$CASE/config-a.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config-a.toml" run_script install
rc=$?
check "no liveness in the release: install still works" \
  "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "no liveness in the release: no probe installed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && echo 0 || echo 1)"
check "no liveness in the release: timer not touched" \
  "$(! grep -Eq '^systemctl (enable|disable|start|stop) .*beam-liveness' "$LOGS/systemctl" && echo 0 || echo 1)"

setup_case no_config
ARTIFACT="$(make_artifact no_config)"
BEAM_ARTIFACT="$ARTIFACT" run_script install
rc=$?
check "no config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "no config: names BEAM_CONFIG" "$(grep -q 'BEAM_CONFIG is not set' "$LOGS/err" && echo 0 || echo 1)"

setup_case public_config
ARTIFACT="$(make_artifact public_config)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0644 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "public config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "public config: asks for chmod 600" "$(grep -q 'chmod 600' "$LOGS/err" && echo 0 || echo 1)"

# A timer that cannot start is a rollout failure: the recovery path the release
# promises is part of the install, and rollback must not leave it half enabled.
setup_case timer_fail
ARTIFACT="$(make_artifact timer_fail)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
: >"$STATE/fail-timer-enable"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "timer start failure: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "timer start failure: names the timer" \
  "$(grep -q 'beam-liveness.timer did not start' "$LOGS/err" && echo 0 || echo 1)"
check "timer start failure: rollback reported" \
  "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "timer start failure: timer not left enabled" \
  "$([ ! -e "$STATE/enabled.beam-liveness.timer" ] && [ ! -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "timer start failure: newly installed probe removed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && echo 0 || echo 1)"
check "timer start failure: no .new left" "$([ -z "$(find "$ROOT" -name '*.new')" ] && echo 0 || echo 1)"

# ---- case 5: update keeps the config ----------------------------------
setup_case update_missing
ARTIFACT="$(make_artifact update_missing)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "update without install: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "update without install: names install" \
  "$(grep -q 'run install for a fresh host' "$LOGS/err" && echo 0 || echo 1)"

setup_case update
ART1="$(make_artifact v1)"
printf 'CONFIG-A\n' >"$CASE/config-a.toml"
chmod 0600 "$CASE/config-a.toml"
BEAM_ARTIFACT="$ART1" BEAM_CONFIG="$CASE/config-a.toml" run_script install
rc=$?
check "update setup: install ok" "$([ "$rc" = 0 ] && echo 0 || echo 1)"

printf '# v2 probe\n' >>"$CASE/liveness-check.py"
ART2="$(make_artifact v2)"
printf 'CONFIG-B\n' >"$CASE/config-b.toml"
chmod 0600 "$CASE/config-b.toml"
BEAM_ARTIFACT="$ART2" BEAM_CONFIG="$CASE/config-b.toml" run_script update
rc=$?
check "update: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "update: binary replaced" \
  "$(cmp -s "$ART/v2/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"
check "update: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-A" ] && echo 0 || echo 1)"
check "update: says BEAM_CONFIG is ignored" \
  "$(grep -q 'ignoring BEAM_CONFIG' "$LOGS/err" && echo 0 || echo 1)"
check "update: previous binary backed up" \
  "$(ls "$ROOT/usr/local/bin/beam".bak-* >/dev/null 2>&1 && echo 0 || echo 1)"
check "update: not enabled twice" \
  "$([ "$(grep -c '^systemctl enable beam.service$' "$LOGS/systemctl")" = 0 ] && echo 0 || echo 1)"
check "update: liveness timer stopped before the service restart" \
  "$(awk '/^systemctl stop beam-liveness.timer$/{s=NR} /^systemctl restart beam.service$/{r=NR} END{exit !(s && r && s < r)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "update: liveness timer restarted after the service restart" \
  "$(awk '/^systemctl restart beam.service$/{r=NR} /^systemctl enable --now beam-liveness.timer$/{e=NR} END{exit !(r && e && r < e)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "update: liveness probe backed up" \
  "$(ls "$ROOT/usr/local/lib/beam/liveness-check.py".bak-* >/dev/null 2>&1 && echo 0 || echo 1)"
check "update: liveness probe replaced from the release" \
  "$(cmp -s "$ART/v2/liveness-check.py" "$ROOT/usr/local/lib/beam/liveness-check.py" && echo 0 || echo 1)"

BEAM_ARTIFACT="$ART2" BEAM_CONFIG="$CASE/config-b.toml" BEAM_KEEP_CONFIG=0 run_script update
rc=$?
check "update replace config: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "update replace config: config replaced" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-B" ] && echo 0 || echo 1)"
check "update replace config: config mode 0640" \
  "$([ "$(stat -c %a "$ROOT/etc/beam/config.toml")" = 640 ] && echo 0 || echo 1)"

BEAM_ARTIFACT="$ART2" BEAM_KEEP_CONFIG=2 run_script update
rc=$?
check "invalid keep: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "invalid keep: names the variable" \
  "$(grep -q 'BEAM_KEEP_CONFIG must be 0 or 1' "$LOGS/err" && echo 0 || echo 1)"

setup_case keep_config_public
seed_live
chmod 0644 "$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact keep_config_public)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "public live config: update succeeds" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "public live config: warns about the mode" \
  "$(grep -q 'readable by other users' "$LOGS/err" && echo 0 || echo 1)"
check "public live config: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "LIVE-CONFIG" ] && echo 0 || echo 1)"

# make_generated_config reads GENID/GENKEY, defined with the apply-config
# helpers further down; default them here (same values) for these cases.
GENID="${GENID:-11111111-2222-3333-4444-555555555555}"
GENKEY="${GENKEY:-$(printf 'A%.0s' $(seq 1 43))}"

# Exact 256 KiB boundary: 262144 bytes passes, 262145 bytes is rejected.
setup_case install_boundary_262144
ARTIFACT="$(make_artifact install_boundary_262144)"
make_sized_config "$CASE/config.toml" 262144
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "install 262144-byte config: accepted" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "install 262144-byte config: exact size installed" \
  "$([ "$(stat -c %s -- "$ROOT/etc/beam/config.toml")" = 262144 ] && echo 0 || echo 1)"
check "install 262144-byte config: installed bytes match" \
  "$(cmp -s "$CASE/config.toml" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

setup_case install_boundary_262145
ARTIFACT="$(make_artifact install_boundary_262145)"
make_sized_config "$CASE/config.toml" 262145
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "install 262145-byte config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "install 262145-byte config: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "install 262145-byte config: no live config installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case update_boundary_kept_262144
seed_live
make_sized_config "$ROOT/etc/beam/config.toml" 262144
chmod 0640 "$ROOT/etc/beam/config.toml"
cp -- "$ROOT/etc/beam/config.toml" "$CASE/kept.before"
ARTIFACT="$(make_artifact update_boundary_kept_262144)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "update kept 262144-byte config: accepted" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "update kept 262144-byte config: exact bytes kept" \
  "$(cmp -s "$CASE/kept.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

setup_case update_boundary_kept_262145
seed_live
make_sized_config "$ROOT/etc/beam/config.toml" 262145
chmod 0640 "$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact update_boundary_kept_262145)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "update kept 262145-byte config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "update kept 262145-byte config: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "update kept 262145-byte config: binary unchanged" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = OLD-BIN ] && echo 0 || echo 1)"

setup_case apply_boundary_262144
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_sized_config "$SRC" 262144
run_apply apply-config "$SRC"
rc=$?
check "apply 262144-byte source: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply 262144-byte source: exact size installed" \
  "$([ "$(stat -c %s -- "$ROOT/etc/beam/config.toml")" = 262144 ] && echo 0 || echo 1)"
check "apply 262144-byte source: live is staged bytes" \
  "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

setup_case apply_boundary_262145
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_sized_config "$SRC" 262145
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply 262145-byte source" "256 KiB limit"

setup_case install_oversize_config
ARTIFACT="$(make_artifact install_oversize_config)"
make_generated_config "$CASE/config.toml"
head -c 300000 /dev/zero | tr '\0' 'x' >>"$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "install oversize config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "install oversize config: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "install oversize config: no live config installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case update_oversize_kept_config
seed_live
head -c 300000 /dev/zero | tr '\0' 'x' >>"$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact update_oversize_kept_config)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "update oversize kept config: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "update oversize kept config: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "update oversize kept config: binary unchanged" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = OLD-BIN ] && echo 0 || echo 1)"

# Grow-during-copy for resolve_config (install replace path): the source
# passes the stat, the staged copy does not (cp shim appends on copy).
setup_case install_oversize_staged
ARTIFACT="$(make_artifact install_oversize_staged)"
make_generated_config "$CASE/config.toml"
REAL_CP="$(command -v cp)"
cat >"$STUBS/cp" <<EOF
#!/usr/bin/env bash
"$REAL_CP" "\$@"
rc=\$?
for arg in "\$@"; do last="\$arg"; done
case "\$last" in
  */config.toml) head -c 300000 /dev/zero | tr '\\0' 'x' >>"\$last" ;;
esac
exit \$rc
EOF
chmod 0755 "$STUBS/cp"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
rm -f "$STUBS/cp"
check "install oversize staged: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "install oversize staged: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "install oversize staged: no live config installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# Same grow-during-copy for the kept-config update path.
setup_case update_oversize_staged_kept
seed_live
ARTIFACT="$(make_artifact update_oversize_staged_kept)"
REAL_CP="$(command -v cp)"
cat >"$STUBS/cp" <<EOF
#!/usr/bin/env bash
"$REAL_CP" "\$@"
rc=\$?
for arg in "\$@"; do last="\$arg"; done
case "\$last" in
  */config.toml) head -c 300000 /dev/zero | tr '\\0' 'x' >>"\$last" ;;
esac
exit \$rc
EOF
chmod 0755 "$STUBS/cp"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
rm -f "$STUBS/cp"
check "update oversize staged kept: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "update oversize staged kept: 256 KiB limit named" \
  "$(grep -q '256 KiB limit' "$LOGS/err" && echo 0 || echo 1)"
check "update oversize staged kept: binary unchanged" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = OLD-BIN ] && echo 0 || echo 1)"

# ---- case 6: a failed --check leaves live state alone -----------------
setup_case checkfail
seed_live
ARTIFACT="$(make_artifact checkfail 1)"
printf 'CONFIG-NEW\n' >"$CASE/config-new.toml"
chmod 0600 "$CASE/config-new.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config-new.toml" BEAM_KEEP_CONFIG=0 \
  run_script update
rc=$?
check "check fail: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "check fail: names the config" "$(grep -q 'failed --check' "$LOGS/err" && echo 0 || echo 1)"
check "check fail: live binary kept" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = "OLD-BIN" ] && echo 0 || echo 1)"
check "check fail: live unit kept" \
  "$([ "$(cat "$ROOT/etc/systemd/system/beam.service")" = "OLD-UNIT" ] && echo 0 || echo 1)"
check "check fail: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "LIVE-CONFIG" ] && echo 0 || echo 1)"
check "check fail: service not restarted" \
  "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "check fail: stage message" \
  "$(grep -q 'live files and the running service are unchanged' "$LOGS/err" && echo 0 || echo 1)"

# ---- case 7: readiness failure rolls back -----------------------------
setup_case readiness
seed_live
ARTIFACT="$(make_artifact readiness)"
: >"$STATE/fail-active-after-restart"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "readiness: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "readiness: diagnostic printed" \
  "$(grep -q 'did not stay active with NRestarts=0' "$LOGS/err" && echo 0 || echo 1)"
check "readiness: rollback reported" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "readiness: binary restored" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = "OLD-BIN" ] && echo 0 || echo 1)"
check "readiness: unit restored" \
  "$([ "$(cat "$ROOT/etc/systemd/system/beam.service")" = "OLD-UNIT" ] && echo 0 || echo 1)"
check "readiness: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "LIVE-CONFIG" ] && echo 0 || echo 1)"
check "readiness: restarted on rollout and rollback" \
  "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" -ge 2 ] && echo 0 || echo 1)"
check "readiness: no .new left" "$([ -z "$(find "$ROOT" -name '*.new')" ] && echo 0 || echo 1)"
# The liveness set was new in this rollout, so a rollback must remove it and
# must not leave an enabled timer behind that could restart the old binary.
check "readiness: newly installed liveness probe removed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && echo 0 || echo 1)"
check "readiness: newly installed liveness units removed" \
  "$([ ! -e "$ROOT/etc/systemd/system/beam-liveness.service" ] && [ ! -e "$ROOT/etc/systemd/system/beam-liveness.timer" ] && echo 0 || echo 1)"
check "readiness: timer never enabled" \
  "$([ ! -e "$STATE/enabled.beam-liveness.timer" ] && [ ! -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"

# The same failure on a host that already runs the probe: the old liveness set
# and its running timer must come back, not the new one and not a stopped one.
setup_case rollback_liveness
seed_live
seed_liveness
ARTIFACT="$(make_artifact rollback_liveness)"
: >"$STATE/fail-active-after-restart"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "rollback liveness: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "rollback liveness: old probe restored" \
  "$([ "$(cat "$ROOT/usr/local/lib/beam/liveness-check.py")" = "OLD-PROBE" ] && echo 0 || echo 1)"
check "rollback liveness: old units restored" \
  "$([ "$(cat "$ROOT/etc/systemd/system/beam-liveness.service")" = "OLD-LIVENESS-UNIT" ] && [ "$(cat "$ROOT/etc/systemd/system/beam-liveness.timer")" = "OLD-LIVENESS-TIMER" ] && echo 0 || echo 1)"
check "rollback liveness: timer still enabled" \
  "$([ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "rollback liveness: timer running again" \
  "$([ -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "rollback liveness: timer stopped before the rollout restart" \
  "$(awk '/^systemctl stop beam-liveness.timer$/{if(!s)s=NR} /^systemctl restart beam.service$/{if(!r)r=NR} END{exit !(s && r && s < r)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "rollback liveness: timer restarted after the rollback restart" \
  "$(awk '/^systemctl restart beam.service$/{r=NR} /^systemctl start beam-liveness.timer$/{s=NR} END{exit !(r && s && r < s)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "rollback liveness: no .new left" "$([ -z "$(find "$ROOT" -name '*.new')" ] && echo 0 || echo 1)"

# Five backups are kept per managed file, newest stamp first. cp -a keeps the
# mtime of the content, so a newer backup can look older than an older one.
setup_case prune
seed_live
for s in 20200101T000000Z 20200102T000000Z 20200103T000000Z 20200104T000000Z 20200105T000000Z; do
  printf 'OLD\n' >"$ROOT/usr/local/bin/beam.bak-$s"
done
touch -d '2000-01-01 00:00:00Z' "$ROOT/usr/local/bin/beam"
ARTIFACT="$(make_artifact prune)"
BEAM_ARTIFACT="$ARTIFACT" run_script install
rc=$?
check "prune: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "prune: five backups kept" \
  "$([ "$(ls "$ROOT/usr/local/bin"/beam.bak-* | wc -l)" = 5 ] && echo 0 || echo 1)"
check "prune: drops the oldest stamp" \
  "$([ ! -e "$ROOT/usr/local/bin/beam.bak-20200101T000000Z" ] && echo 0 || echo 1)"
check "prune: keeps the backup of the replaced binary" \
  "$([ -n "$(grep -l 'OLD-BIN' "$ROOT/usr/local/bin"/beam.bak-* 2>/dev/null)" ] && echo 0 || echo 1)"

# ---- case 8: uninstall and purge --------------------------------------
setup_case uninstall
seed_live
seed_liveness
printf 'BIN-BAK\n' >"$ROOT/usr/local/bin/beam.bak-20260101T000000Z"
run_script uninstall
rc=$?
check "uninstall: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "uninstall: binary backups kept" \
  "$([ -f "$ROOT/usr/local/bin/beam.bak-20260101T000000Z" ] && echo 0 || echo 1)"
check "uninstall: binary removed" "$([ ! -e "$ROOT/usr/local/bin/beam" ] && echo 0 || echo 1)"
check "uninstall: unit removed" \
  "$([ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"
check "uninstall: liveness probe removed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && echo 0 || echo 1)"
check "uninstall: liveness units removed" \
  "$([ ! -e "$ROOT/etc/systemd/system/beam-liveness.service" ] && [ ! -e "$ROOT/etc/systemd/system/beam-liveness.timer" ] && echo 0 || echo 1)"
check "uninstall: config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "LIVE-CONFIG" ] && echo 0 || echo 1)"
check "uninstall: timer stopped and disabled before the service" \
  "$(awk '/^systemctl disable --now beam-liveness.timer$/{t=NR} /^systemctl disable --now beam.service$/{s=NR} END{exit !(t && s && t < s)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "uninstall: liveness service stopped" \
  "$(grep -q '^systemctl stop beam-liveness.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "uninstall: service stopped and disabled" \
  "$(grep -q '^systemctl disable --now beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "uninstall: daemon-reload" "$(grep -q '^systemctl daemon-reload$' "$LOGS/systemctl" && echo 0 || echo 1)"

setup_case purge
seed_live
seed_liveness
printf 'CONFIG-BAK\n' >"$ROOT/etc/beam/config.toml.bak-20260101T000000Z"
printf 'EXAMPLE-BAK\n' >"$ROOT/etc/beam/config.example.toml"
printf 'EXAMPLE-BAK\n' >"$ROOT/etc/beam/config.example.toml.bak-20260101T000000Z"
printf 'BIN-BAK\n' >"$ROOT/usr/local/bin/beam.bak-20260101T000000Z"
printf 'UNIT-BAK\n' >"$ROOT/etc/systemd/system/beam.service.bak-20260101T000000Z"
printf 'PROBE-BAK\n' >"$ROOT/usr/local/lib/beam/liveness-check.py.bak-20260101T000000Z"
printf 'LIVENESS-BAK\n' >"$ROOT/etc/systemd/system/beam-liveness.service.bak-20260101T000000Z"
printf 'TIMER-BAK\n' >"$ROOT/etc/systemd/system/beam-liveness.timer.bak-20260101T000000Z"
BEAM_PURGE=1 run_script uninstall
rc=$?
check "purge: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "purge: config removed" "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"
check "purge: config backups removed" \
  "$([ -z "$(find "$ROOT/etc" -name 'config.toml.bak-*' 2>/dev/null)" ] && echo 0 || echo 1)"
check "purge: example removed" \
  "$([ ! -e "$ROOT/etc/beam/config.example.toml" ] && echo 0 || echo 1)"
check "purge: example backups removed" \
  "$([ -z "$(find "$ROOT/etc" -name 'config.example.toml*' 2>/dev/null)" ] && echo 0 || echo 1)"
check "purge: names the account removal" \
  "$(grep -q 'beam account' "$LOGS/err" && echo 0 || echo 1)"
check "purge: binary backups removed" \
  "$([ -z "$(find "$ROOT/usr/local/bin" -name 'beam.bak-*' 2>/dev/null)" ] && echo 0 || echo 1)"
check "purge: unit backups removed" \
  "$([ -z "$(find "$ROOT/etc/systemd/system" -name 'beam.service.bak-*' 2>/dev/null)" ] && echo 0 || echo 1)"
check "purge: liveness probe backups removed" \
  "$([ -z "$(find "$ROOT/usr/local/lib/beam" -name 'liveness-check.py.bak-*' 2>/dev/null)" ] && echo 0 || echo 1)"
check "purge: liveness unit backups removed" \
  "$([ -z "$(find "$ROOT/etc/systemd/system" -name 'beam-liveness.*.bak-*' 2>/dev/null)" ] && echo 0 || echo 1)"

setup_case purge_invalid
BEAM_PURGE=2 run_script uninstall
rc=$?
check "invalid purge: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"

# ---- case 9: downloaded release, then update and uninstall ------------
setup_case download
printf 'CONFIG-A\n' >"$CASE/config-a.toml"
chmod 0600 "$CASE/config-a.toml"
printf 'CONFIG-B\n' >"$CASE/config-b.toml"
chmod 0600 "$CASE/config-b.toml"
write_bundle "$ART/v1"
ART1="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS)"
check "download: archive pin verifies" \
  "$( ( cd "$ART/v1" && sha256sum -c release.tar.gz.sha256 >/dev/null 2>&1 ) && echo 0 || echo 1)"
REL1="$(extract_release "$ART1" "$CASE/release1")"
BEAM_CONFIG="$CASE/config-a.toml" run_at "$REL1/beam-install.sh" install
rc=$?
check "download: install from the extracted release" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "download: binary installed" \
  "$(cmp -s "$REL1/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"
check "download: unit installed" \
  "$(cmp -s "$REL1/beam.service" "$ROOT/etc/systemd/system/beam.service" && echo 0 || echo 1)"
check "download: live config installed" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-A" ] && echo 0 || echo 1)"
check "download: reference example installed" \
  "$(cmp -s "$REL1/config.example.toml" "$ROOT/etc/beam/config.example.toml" && echo 0 || echo 1)"
check "download: liveness probe installed" \
  "$(cmp -s "$REL1/liveness-check.py" "$ROOT/usr/local/lib/beam/liveness-check.py" && echo 0 || echo 1)"
check "download: liveness timer enabled and running" \
  "$([ -e "$STATE/enabled.beam-liveness.timer" ] && [ -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"

write_bundle "$ART/v2"
printf '# v2\n' >>"$ART/v2/beam"
sign_bundle "$ART/v2"
ART2="$(pack_bundle "$ART/v2" beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS)"
REL2="$(extract_release "$ART2" "$CASE/release2")"
BEAM_CONFIG="$CASE/config-b.toml" run_at "$REL2/beam-install.sh" update
rc=$?
check "download update: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "download update: binary replaced" \
  "$(cmp -s "$REL2/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"
check "download update: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-A" ] && echo 0 || echo 1)"
check "download update: says BEAM_CONFIG is ignored" \
  "$(grep -q 'ignoring BEAM_CONFIG' "$LOGS/err" && echo 0 || echo 1)"

run_at "$REL2/beam-install.sh" uninstall
rc=$?
check "download uninstall: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "download uninstall: binary removed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && echo 0 || echo 1)"
check "download uninstall: unit removed" \
  "$([ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"
check "download uninstall: liveness set removed" \
  "$([ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] && [ ! -e "$ROOT/etc/systemd/system/beam-liveness.timer" ] && echo 0 || echo 1)"
check "download uninstall: timer disabled and stopped" \
  "$([ ! -e "$STATE/enabled.beam-liveness.timer" ] && [ ! -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "download uninstall: live config kept" \
  "$([ "$(cat "$ROOT/etc/beam/config.toml")" = "CONFIG-A" ] && echo 0 || echo 1)"
check "download uninstall: reference example kept" \
  "$([ -f "$ROOT/etc/beam/config.example.toml" ] && echo 0 || echo 1)"

# ---- case 10: extracted-release guards -------------------------------
setup_case bundle_missing_beam
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "bundle without beam: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "bundle without beam: names BEAM_ARTIFACT" \
  "$(grep -q 'BEAM_ARTIFACT is not set' "$LOGS/err" && echo 0 || echo 1)"

setup_case bundle_no_sums
write_bundle "$ART/v1"
rm -f "$ART/v1/SHA256SUMS"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_CONFIG="$CASE/config.toml" run_at "$ART/v1/beam-install.sh" install
rc=$?
check "bundle without SHA256SUMS: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "bundle without SHA256SUMS: names it" \
  "$(grep -q 'no SHA256SUMS next to' "$LOGS/err" && echo 0 || echo 1)"

setup_case bundle_tampered
write_bundle "$ART/v1"
printf '# tampered\n' >>"$ART/v1/beam"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_CONFIG="$CASE/config.toml" run_at "$ART/v1/beam-install.sh" install
rc=$?
check "bundle tampered: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "bundle tampered: names the mismatch" \
  "$(grep -q 'beam SHA-256 mismatch' "$LOGS/err" && echo 0 || echo 1)"
check "bundle tampered: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"

setup_case archive_tampered
write_bundle "$ART/v1"
printf '# tampered\n' >>"$ART/v1/beam"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml SHA256SUMS)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "archive tampered: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "archive tampered: manifest check runs" \
  "$(grep -q 'beam SHA-256 mismatch' "$LOGS/err" && echo 0 || echo 1)"
check "archive tampered: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"

setup_case bundle_pin_without_archive
write_bundle "$ART/v1"
BEAM_SHA256="$(printf '0%.0s' $(seq 64))" run_at "$ART/v1/beam-install.sh" install
rc=$?
check "bundle with BEAM_SHA256: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "bundle with BEAM_SHA256: needs BEAM_ARTIFACT" \
  "$(grep -q 'BEAM_SHA256 pins the archive' "$LOGS/err" && echo 0 || echo 1)"

# ---- case 11: liveness timer skipped without python3 3.11+ (tomllib) ---
setup_case liveness_no_tomllib
cat >"$STUBS/python3" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$STUBS/python3"
ARTIFACT="$(make_artifact liveness_no_tomllib)"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
rm -f "$STUBS/python3"
check "no tomllib: install succeeds" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "no tomllib: beam is active" "$([ -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"
check "no tomllib: liveness timer not enabled" "$([ ! -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "no tomllib: warns about python3 3.11+" \
  "$(grep -q 'python3 3.11+ (tomllib) is required' "$LOGS/err" && echo 0 || echo 1)"

setup_case liveness_update_no_tomllib
seed_live
seed_liveness
cat >"$STUBS/python3" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$STUBS/python3"
ARTIFACT="$(make_artifact liveness_update_no_tomllib)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
rm -f "$STUBS/python3"
check "update no tomllib: update succeeds" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "update no tomllib: beam is active" "$([ -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"
check "update no tomllib: previously enabled timer is disabled" \
  "$([ ! -e "$STATE/enabled.beam-liveness.timer" ] && [ ! -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "update no tomllib: warns about python3 3.11+" \
  "$(grep -q 'python3 3.11+ (tomllib) is required' "$LOGS/err" && echo 0 || echo 1)"

setup_case liveness_update_no_tomllib_disable_fail
seed_live
seed_liveness
: >"$STATE/fail-timer-disable"
cat >"$STUBS/python3" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$STUBS/python3"
ARTIFACT="$(make_artifact liveness_update_no_tomllib_disable_fail)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
rm -f "$STUBS/python3"
check "update no tomllib disable fail: update succeeds" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "update no tomllib disable fail: reports disable failure" \
  "$(grep -q 'disabling the timer failed; disable it manually' "$LOGS/err" && echo 0 || echo 1)"
check "update no tomllib disable fail: does not claim disabled" \
  "$(! grep -q 'disabled the timer' "$LOGS/err" && echo 0 || echo 1)"

# ---- case 12: published sample identity is rejected ---------------------
# The example values are public, so deriving configs from config.example.toml
# (and replacing one field at a time) tests each half without new secrets.
GENID="11111111-2222-3333-4444-555555555555"
GENKEY="$(printf 'A%.0s' $(seq 1 43))"

setup_case sample_help
run_script help
rc=$?
check "sample identity: help documents the deprecated flag" \
  "$(grep -q -- '--allow-sample-identity' "$LOGS/out" && echo 0 || echo 1)"
check "sample identity: help says the flag is rejected" \
  "$(grep -q 'always rejected' "$LOGS/out" && echo 0 || echo 1)"
run_script install --bogus
rc=$?
check "sample identity: unknown flag fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample identity: unknown flag is named" \
  "$(grep -q "unknown flag '--bogus'" "$LOGS/err" && echo 0 || echo 1)"

setup_case sample_rejected
ARTIFACT="$(make_artifact sample_rejected)"
cp "$REPO/config.example.toml" "$CASE/sample.toml"
chmod 0600 "$CASE/sample.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/sample.toml" run_script install
rc=$?
check "sample config: fails without an override" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample config: names fail-closed sample rejection" \
  "$(grep -q 'sample identities fail-closed' "$LOGS/err" && echo 0 || echo 1)"
check "sample config: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_id_only
ARTIFACT="$(make_artifact sample_id_only)"
sed -E "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  "$REPO/config.example.toml" >"$CASE/sample-id.toml"
chmod 0600 "$CASE/sample-id.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/sample-id.toml" run_script install
rc=$?
check "sample user.id alone: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample user.id alone: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_key_only
ARTIFACT="$(make_artifact sample_key_only)"
sed -E "s/^id = .*/id = \"$GENID\"/" \
  "$REPO/config.example.toml" >"$CASE/sample-key.toml"
chmod 0600 "$CASE/sample-key.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/sample-key.toml" run_script install
rc=$?
check "sample private_key alone: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key alone: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case generated_identity
ARTIFACT="$(make_artifact generated_identity)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/generated.toml"
chmod 0600 "$CASE/generated.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/generated.toml" run_script install
rc=$?
check "generated identity: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "generated identity: config installed" \
  "$(cmp -s "$CASE/generated.toml" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

setup_case sample_allowed
ARTIFACT="$(make_artifact sample_allowed)"
cp "$REPO/config.example.toml" "$CASE/sample.toml"
chmod 0600 "$CASE/sample.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/sample.toml" \
  run_script install --allow-sample-identity
rc=$?
check "sample with deprecated override: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample with deprecated override: explains rejection" \
  "$(grep -q 'cannot override the check' "$LOGS/err" && echo 0 || echo 1)"
check "sample with deprecated override: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_kept
seed_live
cp "$REPO/config.example.toml" "$ROOT/etc/beam/config.toml"
chmod 0640 "$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact sample_kept)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "kept sample config: update fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "kept sample config: live binary kept" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = "OLD-BIN" ] && echo 0 || echo 1)"
check "kept sample config: live config unchanged" \
  "$(cmp -s "$REPO/config.example.toml" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

# The kept path stages and scans a private copy of the live config, so a
# clamp-variant sample key in the kept file is rejected the same way.
setup_case sample_kept_clamped
seed_live
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^private_key = .*/private_key = "XVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWho"/' \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$ROOT/etc/beam/config.toml"
chmod 0640 "$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact sample_kept_clamped)"
BEAM_ARTIFACT="$ARTIFACT" run_script update
rc=$?
check "kept clamp-variant config: update fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "kept clamp-variant config: live binary kept" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = "OLD-BIN" ] && echo 0 || echo 1)"

setup_case sample_kept_allowed
seed_live
cp "$REPO/config.example.toml" "$ROOT/etc/beam/config.toml"
chmod 0640 "$ROOT/etc/beam/config.toml"
ARTIFACT="$(make_artifact sample_kept_allowed)"
BEAM_ARTIFACT="$ARTIFACT" run_script update --allow-sample-identity
rc=$?
check "kept sample config with deprecated override: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "kept sample config with deprecated override: explains rejection" \
  "$(grep -q 'cannot override the check' "$LOGS/err" && echo 0 || echo 1)"
check "kept sample config with deprecated override: binary kept" \
  "$([ "$(cat "$ROOT/usr/local/bin/beam")" = "OLD-BIN" ] && echo 0 || echo 1)"
check "kept sample config with deprecated override: config content kept" \
  "$(cmp -s "$REPO/config.example.toml" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

# ---- case 12b: encoded sample forms are rejected too --------------------
# Each config below keeps only one published sample value, in a spelling a
# raw literal grep would miss, and replaces the other fields with generated
# values, so the rejection can only come from that one encoded form.
setup_case sample_empty_flag
run_script install ""
rc=$?
check "sample identity: empty flag argument fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample identity: empty flag is named" \
  "$(grep -q "unknown flag ''" "$LOGS/err" && echo 0 || echo 1)"

setup_case sample_unicode_escape_id
ARTIFACT="$(make_artifact sample_unicode_escape_id)"
sed -E -e 's/^id = .*/id = "\\u00300000000-0000-0000-0000-000000000000"/' \
  -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/uesc.toml"
chmod 0600 "$CASE/uesc.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/uesc.toml" run_script install
rc=$?
check "sample user.id \\u escape: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample user.id \\u escape: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_unicode_escape_key
ARTIFACT="$(make_artifact sample_unicode_escape_key)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^private_key = .*/private_key = "\\U00000057lpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"/' \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/uesc-key.toml"
chmod 0600 "$CASE/uesc-key.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/uesc-key.toml" run_script install
rc=$?
check "sample private_key \\U escape: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key \\U escape: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_continuation_key
ARTIFACT="$(make_artifact sample_continuation_key)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" |
  awk '/^private_key = / && !done {
    print "private_key = \"\"\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\\"
    print "Wlo\"\"\""
    done = 1
    next
  } { print }' >"$CASE/cont.toml"
chmod 0600 "$CASE/cont.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/cont.toml" run_script install
rc=$?
check "sample private_key line continuation: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key line continuation: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_simple_uuid
ARTIFACT="$(make_artifact sample_simple_uuid)"
sed -E -e 's/^id = .*/id = "00000000000000000000000000000000"/' \
  -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/simple-uuid.toml"
chmod 0600 "$CASE/simple-uuid.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/simple-uuid.toml" run_script install
rc=$?
check "sample user.id simple form: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample user.id simple form: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_clamped_key
ARTIFACT="$(make_artifact sample_clamped_key)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^private_key = .*/private_key = "XVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWho"/' \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/clamped.toml"
chmod 0600 "$CASE/clamped.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/clamped.toml" run_script install
rc=$?
check "sample private_key clamp variant: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key clamp variant: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# All 32 clamp-equivalent spellings of the sample key (byte 0 varies over
# W/X x 1/F/V/l, byte 31 over h/l/p/t) must be rejected, the padded form
# included; a key with an effective middle bit flipped is a different key
# and must be accepted.
clamp_n=0
for head1 in W X; do
  for head2 in 1 F V l; do
    for tail in h l p t; do
      clamp_n=$((clamp_n + 1))
      setup_case "sample_clamp_all_$clamp_n"
      ARTIFACT="$(make_artifact "sample_clamp_all_$clamp_n")"
      variant="${head1}${head2}pa$(printf 'Wlpa%.0s' $(seq 1 9))W${tail}o"
      sed -E -e "s/^id = .*/id = \"$GENID\"/" \
        -e "s|^private_key = .*|private_key = \"$variant\"|" \
        -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
        "$REPO/config.example.toml" >"$CASE/clamp-all.toml"
      chmod 0600 "$CASE/clamp-all.toml"
      BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/clamp-all.toml" run_script install
      rc=$?
      check "sample key clamp variant $variant: fails ($clamp_n/32)" \
        "$([ "$rc" != 0 ] && [ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"
    done
  done
done

setup_case sample_clamp_padded
ARTIFACT="$(make_artifact sample_clamp_padded)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's|^private_key = .*|private_key = "XVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWho="|' \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/clamp-padded.toml"
chmod 0600 "$CASE/clamp-padded.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/clamp-padded.toml" run_script install
rc=$?
check "sample private_key clamp variant padded: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key clamp variant padded: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_clamp_near_miss
ARTIFACT="$(make_artifact sample_clamp_near_miss)"
sample_key="WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"
near_miss="${sample_key:0:11}b${sample_key:12}"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e "s|^private_key = .*|private_key = \"$near_miss\"|" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/clamp-near-miss.toml"
chmod 0600 "$CASE/clamp-near-miss.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/clamp-near-miss.toml" run_script install
rc=$?
check "near-miss key (effective bit flipped): exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "near-miss key: config installed" \
  "$(cmp -s "$CASE/clamp-near-miss.toml" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"

setup_case sample_short_id_upper
ARTIFACT="$(make_artifact sample_short_id_upper)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["0123456789ABCDEF"]/' \
  "$REPO/config.example.toml" >"$CASE/short-upper.toml"
chmod 0600 "$CASE/short-upper.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/short-upper.toml" run_script install
rc=$?
check "sample short_ids[0] uppercase: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample short_ids[0] uppercase: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# The staged binary's --check is fail-closed (exit 1 on sample/nil identity,
# like the real beam); a failing stub must reject even a config whose literal
# text shows no sample value.
setup_case sample_binary_gate
write_bundle "$ART/v1"
cat >"$ART/v1/beam" <<'EOF'
#!/bin/sh
case "${1:-}" in
  --check) echo "error: sample identity rejected: user.id" >&2; exit 1 ;;
  --version) echo "beam 0.1.0-test" ;;
esac
exit 0
EOF
chmod 0755 "$ART/v1/beam"
sign_bundle "$ART/v1"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/binary-gate.toml"
chmod 0600 "$CASE/binary-gate.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/binary-gate.toml" run_script install
rc=$?
check "sample identity via staged binary --check exit 1: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample identity via staged binary --check exit 1: names --check" \
  "$(grep -q 'failed --check' "$LOGS/err" && echo 0 || echo 1)"
check "sample identity via staged binary --check exit 1: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# TOML \xHH escape, trailing-space/CR line continuation, and a 0644-staged
# binary must all fail closed.
setup_case sample_hex_escape
ARTIFACT="$(make_artifact sample_hex_escape)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^private_key = .*/private_key = "\\x57lpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"/' \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/hex-esc.toml"
chmod 0600 "$CASE/hex-esc.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/hex-esc.toml" run_script install
rc=$?
check "sample private_key \\xHH escape: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key \\xHH escape: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_cont_trailing_ws
ARTIFACT="$(make_artifact sample_cont_trailing_ws)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" |
  awk '/^private_key = / && !done {
    printf "private_key = \"\"\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\\  \r\n"
    print "Wlo\"\"\""
    done = 1
    next
  } { print }' >"$CASE/cont-ws.toml"
chmod 0600 "$CASE/cont-ws.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/cont-ws.toml" run_script install
rc=$?
check "sample private_key trailing-space/CR continuation: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample private_key trailing-space/CR continuation: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

setup_case sample_binary_gate_0644
write_bundle "$ART/v1"
cat >"$ART/v1/beam" <<'EOF'
#!/bin/sh
case "${1:-}" in
  --check) echo "error: sample identity rejected: user.id" >&2; exit 1 ;;
  --version) echo "beam 0.1.0-test" ;;
esac
exit 0
EOF
chmod 0644 "$ART/v1/beam"
sign_bundle "$ART/v1"
ARTIFACT="$(pack_bundle "$ART/v1" beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/binary-gate-0644.toml"
chmod 0600 "$CASE/binary-gate-0644.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/binary-gate-0644.toml" run_script install
rc=$?
check "sample identity via 0644-staged binary --check gate: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample identity via 0644-staged binary --check gate: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# Whole-file scan is fail-closed by design: a sample value in a comment
# rejects the config even when every identity field holds a generated
# value (documented in docs/DEPLOY.md).
setup_case sample_whole_file_comment
ARTIFACT="$(make_artifact sample_whole_file_comment)"
sed -E -e "s/^id = .*/id = \"$GENID\"/" -e "s/^private_key = .*/private_key = \"$GENKEY\"/" \
  -e 's/^short_ids = .*/short_ids = ["deadbeef"]/' \
  "$REPO/config.example.toml" >"$CASE/comment-scan.toml"
printf '# old sample: 0123456789abcdef WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo\n' \
  >>"$CASE/comment-scan.toml"
chmod 0600 "$CASE/comment-scan.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/comment-scan.toml" run_script install
rc=$?
check "sample value in a comment: fails (whole-file scan)" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "sample value in a comment: nothing installed" \
  "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# An archive without a unit must not fall back to an unverified beam.service
# sitting next to the (rewritten) installer script.
setup_case archive_here_fallback
rm -f "$CASE/beam.service"
ARTIFACT="$(make_artifact archive_here_fallback)"
cp "$REPO/deploy/beam.service" "$CASE/beam.service"
printf 'CONFIG\n' >"$CASE/config.toml"
chmod 0600 "$CASE/config.toml"
BEAM_ARTIFACT="$ARTIFACT" BEAM_CONFIG="$CASE/config.toml" run_script install
rc=$?
check "archive unit fallback to next-to-script: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "archive unit fallback to next-to-script: names BEAM_UNIT" \
  "$(grep -q 'set BEAM_UNIT' "$LOGS/err" && echo 0 || echo 1)"
check "archive unit fallback to next-to-script: nothing installed" \
  "$([ ! -e "$ROOT/usr/local/bin/beam" ] && [ ! -e "$ROOT/etc/systemd/system/beam.service" ] && echo 0 || echo 1)"

# ---- case 13: host-wide state is out of scope --------------------------
SCOPE="$REPO/deploy/beam-install.sh"
check "scope: no ssh, firewall, sysctl, or ipv6 command" \
  "$(! grep -Eq '^[[:space:]]*(nft|iptables|ip6tables|ufw|firewall-cmd|sysctl|sshd|ip)[[:space:]]' "$SCOPE" && echo 0 || echo 1)"
check "scope: declares the excluded host state" \
  "$(grep -q 'never changes SSH, the firewall, sysctls, IPv6' "$SCOPE" && echo 0 || echo 1)"

# ---- case 14: apply-config ----------------------------------------------
SAMPLE_KEY="$(sed -n 's/^private_key = "\([^"]*\)"/\1/p' "$REPO/config.example.toml")"
SAMPLE_ID="00000000-0000-0000-0000-000000000000"

# U1: help documents the verb, its path argument, and the flag.
setup_case apply_help
run_script help
rc=$?
check "apply U1 help: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply U1 help: usage names apply-config" "$(grep -q '^usage: beam-install.sh.*apply-config' "$LOGS/out" && echo 0 || echo 1)"
check "apply U1 help: usage shows the path argument" "$(grep -q 'apply-config <config>' "$LOGS/out" && echo 0 || echo 1)"
check "apply U1 help: options cover apply-config" "$(grep -q 'Options (install, update, and apply-config only)' "$LOGS/out" && echo 0 || echo 1)"

# U2: no path is a usage error and changes nothing.
setup_case apply_no_path
seed_apply_host liveness
capture_live
run_apply apply-config
rc=$?
check_apply_rejected "apply U2 no path" "apply-config needs a config file path"
check "apply U2 no path: usage printed" "$(grep -q '^usage: beam-install.sh' "$LOGS/out" && echo 0 || echo 1)"

# U3: a bare third token is an unexpected argument.
setup_case apply_junk_third
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; cp -- "$SRC" "$CASE/source.before"
run_apply apply-config "$SRC" junk
rc=$?
check_apply_rejected "apply U3 junk third token" "unexpected argument 'junk'"
check "apply U3 junk third token: source unchanged" "$(cmp -s "$SRC" "$CASE/source.before" && echo 0 || echo 1)"

# U4a: the flag in the path slot is a missing path, not a valid call.
setup_case apply_flag_no_path
seed_apply_host liveness
capture_live
run_apply apply-config --allow-sample-identity
rc=$?
check_apply_rejected "apply U4a flag without path" "apply-config needs a config file path"

# U4b: an unknown flag after the path is named.
setup_case apply_bogus_flag
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC" --bogus
rc=$?
check_apply_rejected "apply U4b bogus flag" "unknown flag '--bogus'"

# U4c: repeating the flag names the fourth argument.
setup_case apply_dup_flag
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC" --allow-sample-identity --allow-sample-identity
rc=$?
check_apply_rejected "apply U4c duplicate flag" "unexpected argument '--allow-sample-identity'"

# U5: the existing verbs keep their parser contracts.
setup_case apply_parser_regressions
run_script help --allow-sample-identity
rc=$?
check "apply U5 help with flag: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
run_script uninstall --allow-sample-identity
rc=$?
check "apply U5 uninstall with flag: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
run_script install ""
rc=$?
check "apply U5 install empty flag: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply U5 install empty flag: named" "$(grep -q "unknown flag ''" "$LOGS/err" && echo 0 || echo 1)"
run_script install --allow-sample-identity ""
rc=$?
check "apply U5 install flag empty third: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply U5 install flag empty third: named" "$(grep -q "unexpected argument ''" "$LOGS/err" && echo 0 || echo 1)"
run_script install --allow-sample-identity x
rc=$?
check "apply U5 install flag third: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply U5 install flag third: named" "$(grep -q "unexpected argument 'x'" "$LOGS/err" && echo 0 || echo 1)"

# U6: a non-root caller dies before any file or service effect.
setup_case apply_nonroot
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
cp "$STUBS/id" "$CASE/id.stub.bak"
cat >"$STUBS/id" <<'EOF'
#!/bin/sh
case "${1:-}" in -u) echo 1000 ;; esac
exit 0
EOF
chmod 0755 "$STUBS/id"
run_apply apply-config "$SRC"
rc=$?
cp "$CASE/id.stub.bak" "$STUBS/id"
check_apply_rejected "apply U6 non-root" "must run as root"

# P1: a missing source is named.
setup_case apply_missing_source
seed_apply_host liveness
capture_live
SRC="$CASE/does-not-exist.toml"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P1 missing source" "config not found: .*does-not-exist"

# P2: a directory is not a regular file.
setup_case apply_dir_source
seed_apply_host liveness
capture_live
mkdir -p "$CASE/srcdir"
run_apply apply-config "$CASE/srcdir"
rc=$?
check_apply_rejected "apply P2 directory source" "config is not a regular file"

# P3: an unreadable source is rejected (unreliable as euid 0; see plan).
setup_case apply_unreadable
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; chmod 0000 "$SRC"
if [ "$(id -u)" = 0 ]; then
  echo "HOST-BLOCKED: apply P3 unreadable source as euid 0 (not tested)"
  echo "SKIP: apply P3 unreadable source as euid 0 (not tested)"
  SKIP=$((SKIP + 1))
else
  run_apply apply-config "$SRC"
  rc=$?
  check_apply_rejected "apply P3 unreadable source" "config is not readable"
fi
chmod 0600 "$SRC"

# P4: a symlink source is rejected even when its target is valid.
setup_case apply_symlink_source
seed_apply_host liveness
capture_live
make_generated_config "$CASE/target.toml"
ln -s "$CASE/target.toml" "$CASE/link.toml"
run_apply apply-config "$CASE/link.toml"
rc=$?
check_apply_rejected "apply P4 symlink source" "config is not a regular file"

# P5: the live path itself is rejected.
setup_case apply_live_path
seed_apply_host liveness
capture_live
run_apply apply-config "$ROOT/etc/beam/config.toml"
rc=$?
check_apply_rejected "apply P5 live path" "is the live config"

# P6: a symlink to the live config is rejected.
setup_case apply_live_symlink_source
seed_apply_host liveness
capture_live
ln -s "$ROOT/etc/beam/config.toml" "$CASE/live-link.toml"
run_apply apply-config "$CASE/live-link.toml"
rc=$?
check_apply_rejected "apply P6 symlink to live" "config is not a regular file"

# P7: a hard link to the live inode is rejected (path compare would pass).
setup_case apply_hardlink
seed_apply_host liveness
capture_live
ln "$ROOT/etc/beam/config.toml" "$CASE/hardlink.toml"
run_apply apply-config "$CASE/hardlink.toml"
rc=$?
check_apply_rejected "apply P7 hard link to live" "is the live config"

# P8: a FIFO is rejected before any copy, under timeout (no hang).
setup_case apply_fifo
seed_apply_host liveness
capture_live
mkfifo "$CASE/fifo.toml"
run_apply apply-config "$CASE/fifo.toml"
rc=$?
check_apply_rejected "apply P8 fifo source" "config is not a regular file"
check "apply P8 fifo source: did not time out" "$([ "$rc" != 124 ] && echo 0 || echo 1)"

# P9: a world-readable source asks for chmod 600.
setup_case apply_public_source
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; chmod 0644 "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P9 world-readable source" "chmod 600"
check "apply P9 world-readable source: source mode unchanged" "$([ "$(stat -c %a -- "$SRC")" = 644 ] && echo 0 || echo 1)"

# P9b: a group-writable source is also rejected.
setup_case apply_group_writable
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; chmod 0660 "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P9b group-writable source" "chmod 600"

# P10: a missing installed binary names the install path.
setup_case apply_no_binary
seed_apply_host liveness
rm -f "$ROOT/usr/local/bin/beam"
snapshot_nonconfig "$CASE/nonconfig.before"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P10 missing binary" "run install for a fresh host"
check "apply P10 missing binary: names the binary path" "$(grep -Fq -- "$ROOT/usr/local/bin/beam" "$LOGS/err" && echo 0 || echo 1)"

# P11: a non-executable installed binary is rejected and never chmodded.
setup_case apply_binary_not_executable
seed_apply_host liveness
chmod 0644 "$ROOT/usr/local/bin/beam"
snapshot_nonconfig "$CASE/nonconfig.before"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P11 binary not executable" "run install for a fresh host"
check "apply P11 binary not executable: mode still 644" "$([ "$(stat -c %a -- "$ROOT/usr/local/bin/beam")" = 644 ] && echo 0 || echo 1)"

# P12: without a live config, apply-config is not a first install.
setup_case apply_no_live
seed_apply_host liveness
rm -f "$ROOT/etc/beam/config.toml"
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply P12 no live config: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply P12 no live config: run install first" "$(grep -q 'run install for a fresh host' "$LOGS/err" && echo 0 || echo 1)"
check "apply P12 no live config: still absent" "$([ ! -e "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"
check "apply P12 no live config: no restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply P12 no live config: no backup" "$([ -z "$(find "$ROOT/etc/beam" -name 'config.toml.bak-*' -print 2>/dev/null)" ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply P12 no live config: non-config files unchanged"
assert_no_new "apply P12 no live config: no .new left"

# P13: a symlinked live config is rejected (stricter than the kept path).
setup_case apply_live_symlink
seed_apply_host liveness
mv "$ROOT/etc/beam/config.toml" "$CASE/real-config.toml"
ln -s "$CASE/real-config.toml" "$ROOT/etc/beam/config.toml"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P13 symlinked live config" "run install for a fresh host"
check "apply P13 symlinked live config: still a symlink" "$([ -L "$ROOT/etc/beam/config.toml" ] && echo 0 || echo 1)"

# P14: a missing beam account fails before the beam-user check.
setup_case apply_no_account
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
cp "$STUBS/id" "$CASE/id.stub.bak"
cat >"$STUBS/id" <<'EOF'
#!/bin/sh
case "${1:-}" in
  -u) echo 0 ;;
  beam) exit 1 ;;
esac
exit 0
EOF
chmod 0755 "$STUBS/id"
run_apply apply-config "$SRC"
rc=$?
cp "$CASE/id.stub.bak" "$STUBS/id"
check_apply_rejected "apply P14 missing beam account" "beam service account"

# P15: a symlinked backup destination is refused before it is followed.
# The one-second stamp is pinned through a temporary date stub.
setup_case apply_symlink_backup_dest
seed_apply_host
capture_live
printf 'VICTIM\n' >"$CASE/victim"
chmod 0600 "$CASE/victim"
ln -s "$CASE/victim" "$ROOT/etc/beam/config.toml.bak-20990101T000000Z"
real_date="$(command -v date)"
printf '#!/bin/sh\nif [ -n "${STATE:-}" ] && [ -f "$STATE/fixed-stamp" ]; then cat "$STATE/fixed-stamp"; exit 0; fi\nexec %s "$@"\n' "$real_date" >"$STUBS/date"
chmod 0755 "$STUBS/date"
printf '%s\n' "20990101T000000Z" >"$STATE/fixed-stamp"
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
rm -f "$STUBS/date"
check "apply P15 symlink backup destination: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply P15 symlink backup destination: named" "$(grep -q 'refusing symlink backup destination' "$LOGS/err" && echo 0 || echo 1)"
check "apply P15 symlink backup destination: rollback reported" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "apply P15 symlink backup destination: live config unchanged" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply P15 symlink backup destination: live mode unchanged" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = "$LIVE_MODE_BEFORE" ] && echo 0 || echo 1)"
check "apply P15 symlink backup destination: victim unchanged" "$([ "$(cat "$CASE/victim")" = "VICTIM" ] && [ "$(stat -c %a -- "$CASE/victim")" = 600 ] && echo 0 || echo 1)"
check "apply P15 symlink backup destination: destination still a symlink" "$([ -L "$ROOT/etc/beam/config.toml.bak-20990101T000000Z" ] && echo 0 || echo 1)"
check "apply P15 symlink backup destination: no restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check_nonconfig_unchanged "apply P15 symlink backup destination: non-config files unchanged"
assert_no_new "apply P15 symlink backup destination: no .new left"

# P16: a symlinked installed binary is rejected like a missing one.
setup_case apply_binary_symlink
seed_apply_host liveness
cp -- "$ROOT/usr/local/bin/beam" "$CASE/real-beam"
chmod 0755 "$CASE/real-beam"
rm -f "$ROOT/usr/local/bin/beam"
ln -s "$CASE/real-beam" "$ROOT/usr/local/bin/beam"
snapshot_nonconfig "$CASE/nonconfig.before"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P16 symlinked binary" "run install for a fresh host"
check "apply P16 symlinked binary: still a symlink" "$([ -L "$ROOT/usr/local/bin/beam" ] && echo 0 || echo 1)"

# P17: a device source is not a regular file and is rejected pre-copy.
setup_case apply_device_source
seed_apply_host liveness
capture_live
run_apply apply-config /dev/null
rc=$?
check_apply_rejected "apply P17 device source" "config is not a regular file"
check "apply P17 device source: did not time out" "$([ "$rc" != 124 ] && echo 0 || echo 1)"

# P18: a source over the 256 KiB staging cap is rejected before the copy.
setup_case apply_oversize_source
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
head -c 300000 /dev/zero | tr '\0' 'x' >>"$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply P18 oversize source" "256 KiB limit"
check "apply P18 oversize source: source mode unchanged" "$([ "$(stat -c %a -- "$SRC")" = 600 ] && echo 0 || echo 1)"

# P19: a source that grows between the stat and the staging copy is
# caught by re-bounding the staged bytes (cp shim appends after copying).
setup_case apply_oversize_staged_growth
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
REAL_CP="$(command -v cp)"
cat >"$STUBS/cp" <<EOF
#!/usr/bin/env bash
"$REAL_CP" "\$@"
rc=\$?
for arg in "\$@"; do last="\$arg"; done
case "\$last" in
  */config.toml) head -c 300000 /dev/zero | tr '\\0' 'x' >>"\$last" ;;
esac
exit \$rc
EOF
chmod 0755 "$STUBS/cp"
run_apply apply-config "$SRC"
rc=$?
rm -f "$STUBS/cp"
check_apply_rejected "apply P19 staged growth" "256 KiB limit"

# V1: a failing root --check rejects before backup or restart, and the
# validated path is the staged .new copy, never the live path.
setup_case apply_check_fails
seed_apply_host liveness 1
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V1 check fails" "failed --check"
check "apply V1 check fails: staged .new was validated" "$(grep -q 'config.toml.new' "$LOGS/beam-check" && echo 0 || echo 1)"
check "apply V1 check fails: live path never validated" "$(! grep -Eq -- "-c $ROOT/etc/beam/config\\.toml\$" "$LOGS/beam-check" && echo 0 || echo 1)"

# V2: the full sample config is rejected without leaking its values.
setup_case apply_sample_full
seed_apply_host liveness
capture_live
cp "$REPO/config.example.toml" "$CASE/sample.toml"; chmod 0600 "$CASE/sample.toml"
run_apply apply-config "$CASE/sample.toml"
rc=$?
check_apply_rejected "apply V2 sample config" "--allow-sample-identity"
check "apply V2 sample config: no sample key in errors" "$(! grep -Fq -- "$SAMPLE_KEY" "$LOGS/err" && echo 0 || echo 1)"
check "apply V2 sample config: no sample id in errors" "$(! grep -Fq -- "$SAMPLE_ID" "$LOGS/err" && echo 0 || echo 1)"

# V3: the sample user.id alone is rejected.
setup_case apply_sample_id
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_identity_config "$SRC" "$SAMPLE_ID" "$GENKEY" "deadbeef"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V3 sample user.id only" "--allow-sample-identity"

# V4: the sample private_key alone is rejected.
setup_case apply_sample_key
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_identity_config "$SRC" "$GENID" "$SAMPLE_KEY" "deadbeef"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V4 sample private_key only" "--allow-sample-identity"

# V5: a clamp-variant spelling of the sample key is rejected.
setup_case apply_sample_clamp
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"
make_identity_config "$SRC" "$GENID" "XVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWho" "deadbeef"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V5 sample clamp variant" "--allow-sample-identity"

# V6: the installed binary's --check is fail-closed (exit 1 on sample/nil
# identity) even for clean text, proving BIN is the installed binary.
setup_case apply_sample_binary_gate
seed_apply_host liveness 0 sample_gate
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V6 binary sample gate" "failed --check"
check "apply V6 binary sample gate: binary check ran" "$([ -s "$LOGS/beam-check" ] && echo 0 || echo 1)"

# V7: --allow-sample-identity is deprecated and rejected, so the sample
# config cannot be applied and live state stays unchanged.
setup_case apply_sample_allowed
seed_apply_host liveness
capture_live
SRC="$CASE/sample.toml"; cp "$REPO/config.example.toml" "$SRC"; chmod 0600 "$SRC"
run_apply apply-config "$SRC" --allow-sample-identity
rc=$?
check_apply_rejected "apply V7 sample override flag" "cannot override the check"

# V8: the beam-user --check gates before any mutation.
setup_case apply_beam_user_check_fails
seed_apply_host liveness
: >"$STATE/fail-runuser-check"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rejected "apply V8 beam-user check fails" "beam user cannot validate"
check "apply V8 beam-user check fails: root check ran first" "$(grep -q 'config.toml.new' "$LOGS/beam-check" && echo 0 || echo 1)"

# V9: swapping the source during --check cannot change the applied bytes,
# because every check reads the private staged copy.
setup_case apply_swap_race
SWAP_SOURCE="$CASE/staged.toml"
seed_apply_host liveness 0 swap
SWAP_SOURCE=""
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; cp -- "$SRC" "$CASE/staged.expected"
capture_live
run_apply apply-config "$SRC"
rc=$?
check "apply V9 swap race: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply V9 swap race: live is the pre-swap bytes" "$(cmp -s "$CASE/staged.expected" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply V9 swap race: source really was mutated" "$(grep -q '^SWAPPED$' "$SRC" && echo 0 || echo 1)"
check "apply V9 swap race: live has no swapped bytes" "$(! grep -q '^SWAPPED$' "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply V9 swap race: live mode 640" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = 640 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply V9 swap race: non-config files unchanged"
assert_no_new "apply V9 swap race: no .new left"

# H1: happy path on an active service with an active timer; five backups
# are kept and only the config backup family is pruned.
setup_case apply_happy
seed_apply_host liveness
for s in 20200101T000000Z 20200102T000000Z 20200103T000000Z 20200104T000000Z 20200105T000000Z; do
  printf 'OLD-BACKUP-%s\n' "$s" >"$ROOT/etc/beam/config.toml.bak-$s"
  chmod 0640 "$ROOT/etc/beam/config.toml.bak-$s"
done
SRC="$CASE/staged.toml"; make_generated_config "$SRC"; cp -- "$SRC" "$CASE/source.before"
capture_live
run_apply apply-config "$SRC"
rc=$?
check "apply H1 happy: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H1 happy: live is the staged bytes" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H1 happy: live mode 640" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = 640 ] && echo 0 || echo 1)"
check "apply H1 happy: five backups kept" "$([ "$(ls "$ROOT/etc/beam"/config.toml.bak-* 2>/dev/null | wc -l)" = 5 ] && echo 0 || echo 1)"
check "apply H1 happy: oldest backup pruned" "$([ ! -e "$ROOT/etc/beam/config.toml.bak-20200101T000000Z" ] && echo 0 || echo 1)"
BAK_WITH_OLD=""
for f in "$ROOT/etc/beam"/config.toml.bak-*; do
  grep -q '^LIVE-CONFIG$' "$f" 2>/dev/null && BAK_WITH_OLD="$f"
done
check "apply H1 happy: backup holds the old live bytes" "$([ -n "$BAK_WITH_OLD" ] && echo 0 || echo 1)"
check "apply H1 happy: backup preserves the old mode" "$([ -n "$BAK_WITH_OLD" ] && [ "$(stat -c %a -- "$BAK_WITH_OLD")" = 640 ] && echo 0 || echo 1)"
check "apply H1 happy: timer stop before restart before timer start" "$(awk '/^systemctl stop beam-liveness.timer$/{if(!s)s=NR} /^systemctl restart beam.service$/{if(!r)r=NR} /^systemctl start beam-liveness.timer$/{t=NR} END{exit !(s && r && t && s < r && r < t)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H1 happy: reset-failed before restart" "$(awk '/^systemctl reset-failed beam.service$/{r=NR} /^systemctl restart beam.service$/{s=NR} END{exit !(r && s && r < s)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H1 happy: exactly one restart" "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" = 1 ] && echo 0 || echo 1)"
check "apply H1 happy: no daemon-reload" "$(! grep -q '^systemctl daemon-reload$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H1 happy: service enablement untouched" "$(! grep -Eq '^systemctl (enable|disable)( --now)? beam\\.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H1 happy: root and beam-user checks ran on .new" "$([ "$(grep -c 'config.toml.new' "$LOGS/beam-check")" -ge 2 ] && echo 0 || echo 1)"
check "apply H1 happy: service active at end" "$([ -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"
check "apply H1 happy: timer active and enabled at end" "$([ -e "$STATE/active.beam-liveness.timer" ] && [ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply H1 happy: source bytes unchanged" "$(cmp -s "$SRC" "$CASE/source.before" && echo 0 || echo 1)"
check "apply H1 happy: source mode unchanged" "$([ "$(stat -c %a -- "$SRC")" = 600 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H1 happy: non-config files unchanged"
assert_no_new "apply H1 happy: no .new left"
assert_no_backup_except_config "apply H1 happy: only config backups exist"

# H2: an inactive, disabled timer stays inactive and disabled.
setup_case apply_timer_inactive
seed_apply_host liveness
rm -f "$STATE/active.beam-liveness.timer" "$STATE/enabled.beam-liveness.timer"
snapshot_nonconfig "$CASE/nonconfig.before"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H2 timer inactive: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H2 timer inactive: exactly one restart" "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" = 1 ] && echo 0 || echo 1)"
check "apply H2 timer inactive: timer never touched" "$(! grep -Eq '^systemctl (stop|start|enable|disable) beam-liveness\\.timer$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H2 timer inactive: timer still inactive and disabled" "$([ ! -e "$STATE/active.beam-liveness.timer" ] && [ ! -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply H2 timer inactive: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H2 timer inactive: non-config files unchanged"
assert_no_new "apply H2 timer inactive: no .new left"

# H2b: an enabled-but-inactive timer stays enabled and inactive. Apply keys
# only on the timer being active, never on it being enabled.
setup_case apply_timer_enabled_inactive
seed_apply_host liveness
rm -f "$STATE/active.beam-liveness.timer"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H2b timer enabled-inactive: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H2b timer enabled-inactive: exactly one restart" "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" = 1 ] && echo 0 || echo 1)"
check "apply H2b timer enabled-inactive: timer never touched" "$(! grep -Eq '^systemctl (stop|start|enable|disable) beam-liveness\.timer$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H2b timer enabled-inactive: timer still enabled and inactive" "$([ -e "$STATE/enabled.beam-liveness.timer" ] && [ ! -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply H2b timer enabled-inactive: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H2b timer enabled-inactive: non-config files unchanged"
assert_no_new "apply H2b timer enabled-inactive: no .new left"

# H3: no liveness files installed at all; apply still works.
setup_case apply_no_liveness
seed_apply_host
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H3 no liveness: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H3 no liveness: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H3 no liveness: timer not touched" "$(! grep -Eq '^systemctl (enable|disable|start|stop) .*beam-liveness' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H3 no liveness: backup made" "$([ "$(ls "$ROOT/etc/beam"/config.toml.bak-* 2>/dev/null | wc -l)" = 1 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H3 no liveness: non-config files unchanged"
assert_no_new "apply H3 no liveness: no .new left"

# H4: a public live config is promoted at 0640; its backup keeps 0644.
setup_case apply_public_live
seed_apply_host liveness
chmod 0644 "$ROOT/etc/beam/config.toml"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H4 public live: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H4 public live: promoted mode 640" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = 640 ] && echo 0 || echo 1)"
BAK_WITH_OLD=""
for f in "$ROOT/etc/beam"/config.toml.bak-*; do
  grep -q '^LIVE-CONFIG$' "$f" 2>/dev/null && BAK_WITH_OLD="$f"
done
check "apply H4 public live: backup keeps mode 644" "$([ -n "$BAK_WITH_OLD" ] && [ "$(stat -c %a -- "$BAK_WITH_OLD")" = 644 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H4 public live: non-config files unchanged"
assert_no_new "apply H4 public live: no .new left"

# H5: a .bak-<stamp> file is a permitted source (manual rollback path).
setup_case apply_backup_source
seed_apply_host
capture_live
SRC="$CASE/next.toml"; make_generated_config "$SRC"; cp -- "$SRC" "$CASE/next.expected"
run_apply apply-config "$SRC"
rc=$?
check "apply H5 backup source setup: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H5 backup source setup: live is new config" "$(cmp -s "$CASE/next.expected" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
BAK_FILE="$(ls "$ROOT/etc/beam"/config.toml.bak-* | head -n 1)"
# Backup stamps have one-second resolution; keep the two applies apart.
sleep 1.1
run_apply apply-config "$BAK_FILE"
rc=$?
check "apply H5 backup source: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H5 backup source: old bytes live again" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H5 backup source: two backups kept" "$([ "$(ls "$ROOT/etc/beam"/config.toml.bak-* 2>/dev/null | wc -l)" = 2 ] && echo 0 || echo 1)"
check "apply H5 backup source: source backup unchanged" "$(cmp -s "$CASE/live.before" "$BAK_FILE" && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H5 backup source: non-config files unchanged"
assert_no_new "apply H5 backup source: no .new left"

# H6: a stopped service stays stopped, with the manual start named.
setup_case apply_inactive
seed_apply_host liveness
rm -f "$STATE/active.beam.service"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H6 inactive: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H6 inactive: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H6 inactive: no restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H6 inactive: warning names prior state" "$(grep -q 'was inactive before apply-config' "$LOGS/err" && echo 0 || echo 1)"
check "apply H6 inactive: warning names manual start" "$(grep -q 'systemctl start beam.service' "$LOGS/err" && echo 0 || echo 1)"
check "apply H6 inactive: service still inactive" "$([ ! -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"
check "apply H6 inactive: timer restored active" "$([ -e "$STATE/active.beam-liveness.timer" ] && [ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H6 inactive: non-config files unchanged"
assert_no_new "apply H6 inactive: no .new left"

# H7: a failed service keeps its failed state; apply does not start it.
setup_case apply_failed
seed_apply_host liveness
rm -f "$STATE/active.beam.service"
: >"$STATE/failed.beam.service"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply H7 failed: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H7 failed: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H7 failed: no restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply H7 failed: warning names prior state" "$(grep -q 'was failed before apply-config' "$LOGS/err" && echo 0 || echo 1)"
check "apply H7 failed: still not active" "$([ ! -e "$STATE/active.beam.service" ] && [ -e "$STATE/failed.beam.service" ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H7 failed: non-config files unchanged"
assert_no_new "apply H7 failed: no .new left"

# H8: BEAM_CONFIG is ignored with a warning; the path argument is the source.
setup_case apply_beam_config_ignored
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
printf 'ENV-CONFIG\n' >"$CASE/env.toml"; chmod 0600 "$CASE/env.toml"
BEAM_CONFIG="$CASE/env.toml" run_apply apply-config "$SRC"
rc=$?
check "apply H8 BEAM_CONFIG ignored: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply H8 BEAM_CONFIG ignored: warning printed" "$(grep -q 'ignoring BEAM_CONFIG because apply-config takes a path argument' "$LOGS/err" && echo 0 || echo 1)"
check "apply H8 BEAM_CONFIG ignored: path argument applied" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply H8 BEAM_CONFIG ignored: exactly one restart" "$([ "$(grep -c '^systemctl restart beam.service$' "$LOGS/systemctl")" = 1 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply H8 BEAM_CONFIG ignored: non-config files unchanged"
assert_no_new "apply H8 BEAM_CONFIG ignored: no .new left"

# R1: a failing rollout restart rolls back; the rollback restart succeeds.
setup_case apply_restart_fails_once
seed_apply_host liveness
: >"$STATE/fail-restart-once"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R1 restart fails once"
check "apply R1 restart fails once: timer stop, restart, restart, timer start" "$(awk '/^systemctl stop beam-liveness.timer$/{if(!s)s=NR} /^systemctl restart beam.service$/{c++; if(c==1)r1=NR; if(c==2)r2=NR} /^systemctl start beam-liveness.timer$/{t=NR} END{exit !(s && r1 && r2 && t && s < r1 && r1 < r2 && r2 < t)}' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply R1 restart fails once: timer active at end" "$([ -e "$STATE/active.beam-liveness.timer" ] && [ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R1 restart fails once: service active at end" "$([ -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"

# R2: a crash right after the rollout restart rolls back and recovers.
setup_case apply_crash_after_restart
seed_apply_host
: >"$STATE/fail-active-after-restart"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R2 crash after restart"
check "apply R2 crash after restart: diagnostic printed" "$(grep -q 'did not stay active with NRestarts=0' "$LOGS/err" && echo 0 || echo 1)"

# R3: NRestarts above zero fails readiness on both rollout and rollback;
# the old bytes still come back and the loop stays bounded at two restarts.
setup_case apply_restarts_loop
seed_apply_host liveness
printf '1\n' >"$STATE/nrestarts"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R3 restarts above zero"
check "apply R3 restarts above zero: rollback not ready reported" "$(grep -q 'restored beam did not become ready' "$LOGS/err" && echo 0 || echo 1)"
check "apply R3 restarts above zero: rollback incomplete reported" "$(grep -q 'rollback incomplete' "$LOGS/err" && echo 0 || echo 1)"
check "apply R3 restarts above zero: timer restored active and enabled" "$([ -e "$STATE/active.beam-liveness.timer" ] && [ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"

# R4: a persistent crash fails within the timeout after exactly two
# restart attempts; the old bytes still come back.
setup_case apply_persistent_crash
seed_apply_host liveness
: >"$STATE/fail-active-always"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R4 persistent crash"
check "apply R4 persistent crash: rollback incomplete reported" "$(grep -q 'rollback incomplete' "$LOGS/err" && echo 0 || echo 1)"

# R4b: a restart command that always fails is bounded the same way.
setup_case apply_restart_always_fails
seed_apply_host liveness
: >"$STATE/fail-restart-always"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R4b restart always fails"

# R5: rollback on a liveness host restores the timer state and bytes.
setup_case apply_rollback_liveness
seed_apply_host liveness
: >"$STATE/fail-active-after-restart"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check_apply_rollback "apply R5 rollback liveness"
check "apply R5 rollback liveness: timer enabled and active" "$([ -e "$STATE/enabled.beam-liveness.timer" ] && [ -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R5 rollback liveness: liveness bytes restored" "$([ "$(cat "$ROOT/usr/local/lib/beam/liveness-check.py")" = "OLD-PROBE" ] && [ "$(cat "$ROOT/etc/systemd/system/beam-liveness.timer")" = "OLD-LIVENESS-TIMER" ] && echo 0 || echo 1)"

# R6: with the service stopped, a timer-start failure rolls the config
# back and preserves the stopped state (no service restart at all).
setup_case apply_inactive_rollback
seed_apply_host liveness
rm -f "$STATE/active.beam.service"
: >"$STATE/fail-timer-start"
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply R6 inactive rollback: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply R6 inactive rollback: did not time out" "$([ "$rc" != 124 ] && echo 0 || echo 1)"
check "apply R6 inactive rollback: names the timer" "$(grep -q 'beam-liveness.timer did not restart after apply-config' "$LOGS/err" && echo 0 || echo 1)"
check "apply R6 inactive rollback: rollback reported" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "apply R6 inactive rollback: live config restored" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply R6 inactive rollback: live mode restored" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = "$LIVE_MODE_BEFORE" ] && echo 0 || echo 1)"
check "apply R6 inactive rollback: no service restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply R6 inactive rollback: service still inactive" "$([ ! -e "$STATE/active.beam.service" ] && echo 0 || echo 1)"
check "apply R6 inactive rollback: timer restored active" "$([ -e "$STATE/active.beam-liveness.timer" ] && [ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply R6 inactive rollback: non-config files unchanged"
assert_no_new "apply R6 inactive rollback: no .new left"

# R7: an unwritable config directory fails before any restart and leaves
# the live config unchanged (unwritable injection is unreliable as euid 0).
setup_case apply_unwritable_dir
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
chmod 0500 "$ROOT/etc/beam"
if [ "$(id -u)" = 0 ]; then
  chmod 0755 "$ROOT/etc/beam"
  echo "HOST-BLOCKED: apply R7 unwritable config dir as euid 0 (not tested)"
  echo "SKIP: apply R7 unwritable config dir as euid 0 (not tested)"
  SKIP=$((SKIP + 1))
else
  run_apply apply-config "$SRC"
  rc=$?
  chmod 0755 "$ROOT/etc/beam"
  check "apply R7 unwritable dir: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
  check "apply R7 unwritable dir: live config unchanged" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
  check "apply R7 unwritable dir: live mode unchanged" "$([ "$(stat -c %a -- "$ROOT/etc/beam/config.toml")" = "$LIVE_MODE_BEFORE" ] && echo 0 || echo 1)"
  check "apply R7 unwritable dir: no restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
  check "apply R7 unwritable dir: timer not stopped" "$(! grep -q '^systemctl stop beam-liveness.timer$' "$LOGS/systemctl" && echo 0 || echo 1)"
  check "apply R7 unwritable dir: preflight message" "$(grep -q 'live files and the running service are unchanged' "$LOGS/err" && echo 0 || echo 1)"
  assert_no_backup_except_config "apply R7 unwritable dir: no non-config backup"
  check_nonconfig_unchanged "apply R7 unwritable dir: non-config files unchanged"
  assert_no_new "apply R7 unwritable dir: no .new left"
fi

# R8: backup cp failure triggers ERR rollback (cleans .new, restores timer,
# leaves live config and service untouched).
setup_case apply_backup_cp_fail
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
REAL_CP="$(command -v cp)"
cat >"$STUBS/cp" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
  case "\$arg" in
    *.bak-*) echo "cp: simulated disk full" >&2; exit 1 ;;
  esac
done
exec "$REAL_CP" "\$@"
EOF
chmod 0755 "$STUBS/cp"
run_apply apply-config "$SRC"
rc=$?
rm -f "$STUBS/cp"
check "apply R8 backup cp fail: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply R8 backup cp fail: rollback ran" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "apply R8 backup cp fail: live config unchanged" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply R8 backup cp fail: timer restored active" "$([ -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R8 backup cp fail: timer still enabled" "$([ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R8 backup cp fail: no service restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
assert_no_new "apply R8 backup cp fail: no .new left"
assert_no_backup_except_config "apply R8 backup cp fail: no non-config backup"
check_nonconfig_unchanged "apply R8 backup cp fail: non-config files unchanged"

# R9: promote mv failure triggers ERR rollback (cleans .new, restores timer,
# leaves live config and service untouched).
setup_case apply_promote_mv_fail
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
cat >"$STUBS/mv" <<'EOF'
#!/usr/bin/env bash
echo "mv: simulated rename failure" >&2
exit 1
EOF
chmod 0755 "$STUBS/mv"
run_apply apply-config "$SRC"
rc=$?
rm -f "$STUBS/mv"
check "apply R9 promote mv fail: exit nonzero" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "apply R9 promote mv fail: rollback ran" "$(grep -q 'rolling back' "$LOGS/err" && echo 0 || echo 1)"
check "apply R9 promote mv fail: live config unchanged" "$(cmp -s "$CASE/live.before" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply R9 promote mv fail: timer restored active" "$([ -e "$STATE/active.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R9 promote mv fail: timer still enabled" "$([ -e "$STATE/enabled.beam-liveness.timer" ] && echo 0 || echo 1)"
check "apply R9 promote mv fail: no service restart" "$(! grep -q '^systemctl restart beam.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
assert_no_new "apply R9 promote mv fail: no .new left"
assert_no_backup_except_config "apply R9 promote mv fail: no non-config backup"
check_nonconfig_unchanged "apply R9 promote mv fail: non-config files unchanged"

# N1: immutability asserted through the snapshot helpers only.
setup_case apply_immutability
seed_apply_host liveness
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply N1 immutability: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply N1 immutability: live replaced" "$(cmp -s "$SRC" "$ROOT/etc/beam/config.toml" && echo 0 || echo 1)"
check "apply N1 immutability: no daemon-reload" "$(! grep -q '^systemctl daemon-reload$' "$LOGS/systemctl" && echo 0 || echo 1)"
check "apply N1 immutability: service enablement untouched" "$(! grep -Eq '^systemctl (enable|disable)( --now)? beam\\.service$' "$LOGS/systemctl" && echo 0 || echo 1)"
check_nonconfig_unchanged "apply N1 immutability: non-config files unchanged"
assert_no_new "apply N1 immutability: no .new left"
assert_no_backup_except_config "apply N1 immutability: only config backups exist"

# N2: prune follows MANAGED; binary backups are never pruned by apply.
setup_case apply_prune_scope
seed_apply_host liveness
for s in 20200101T000000Z 20200102T000000Z 20200103T000000Z 20200104T000000Z 20200105T000000Z 20200106T000000Z; do
  printf 'BIN-BAK-%s\n' "$s" >"$ROOT/usr/local/bin/beam.bak-$s"
done
for s in 20200101T000000Z 20200102T000000Z 20200103T000000Z 20200104T000000Z 20200105T000000Z; do
  printf 'OLD-BACKUP-%s\n' "$s" >"$ROOT/etc/beam/config.toml.bak-$s"
  chmod 0640 "$ROOT/etc/beam/config.toml.bak-$s"
done
capture_live
SRC="$CASE/staged.toml"; make_generated_config "$SRC"
run_apply apply-config "$SRC"
rc=$?
check "apply N2 prune scope: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "apply N2 prune scope: config backups pruned to five" "$([ "$(ls "$ROOT/etc/beam"/config.toml.bak-* 2>/dev/null | wc -l)" = 5 ] && echo 0 || echo 1)"
check "apply N2 prune scope: oldest config backup gone" "$([ ! -e "$ROOT/etc/beam/config.toml.bak-20200101T000000Z" ] && echo 0 || echo 1)"
check "apply N2 prune scope: all six binary backups kept" "$([ "$(ls "$ROOT/usr/local/bin"/beam.bak-* 2>/dev/null | wc -l)" = 6 ] && echo 0 || echo 1)"
BIN_BAKS_OK=1
for s in 20200101T000000Z 20200102T000000Z 20200103T000000Z 20200104T000000Z 20200105T000000Z 20200106T000000Z; do
  [ -f "$ROOT/usr/local/bin/beam.bak-$s" ] || BIN_BAKS_OK=0
done
check "apply N2 prune scope: every binary backup present" "$([ "$BIN_BAKS_OK" = 1 ] && echo 0 || echo 1)"
check_nonconfig_unchanged "apply N2 prune scope: non-config files unchanged"
assert_no_new "apply N2 prune scope: no .new left"

echo "----"
if [ "$SKIP" -gt 0 ]; then
  echo "passed=$PASS failed=$FAIL skipped=$SKIP"
else
  echo "passed=$PASS failed=$FAIL"
fi
echo "logs=$T"
[ "$FAIL" = 0 ]
