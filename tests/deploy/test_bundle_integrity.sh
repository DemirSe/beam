#!/bin/bash
# Extracted-bundle integrity checks for deploy/beam-install.sh. Mirrors the
# harness in test_beam_install.sh: the installer is copied with every
# absolute /etc and /usr/local path rewritten into a temp root, owner flags
# stripped, and systemctl/account/runuser stubs injected, so no root,
# systemd, or host file is touched and no real install runs. Fake bundles
# carry a SHA256SUMS pinning every staged member (beam, beam.service,
# config.example.toml, and the liveness set); tampering with any one
# member, or deleting its entry, must fail staging before anything is
# installed.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T="$(mktemp -d /tmp/beam-bundle-integrity.XXXXXXXX)"
trap 'rm -rf -- "$T"' EXIT
STUBS="$T/stubs"
mkdir -p "$STUBS"
PASS=0
FAIL=0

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
  show) echo 0 ;;
  enable)
    : >"$STATE/enabled.$unit"
    [ "${2:-}" = "--now" ] && : >"$STATE/active.$unit"
    exit 0
    ;;
  disable)
    rm -f "$STATE/enabled.$unit"
    [ "${2:-}" = "--now" ] && rm -f "$STATE/active.$unit"
    exit 0
    ;;
  restart|start)
    : >"$STATE/active.$unit"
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
printf '#!/bin/sh\nexit 0\n' >"$STUBS/restorecon"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/sleep"
printf '#!/bin/sh\nexit 0\n' >"$STUBS/journalctl"
cat >"$STUBS/runuser" <<'EOF'
#!/bin/sh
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
setup_case() { # name -> sets CASE ROOT STATE LOGS
  CASE="$T/$1"
  ROOT="$CASE/root"
  STATE="$CASE/state"
  LOGS="$CASE/logs"
  mkdir -p "$ROOT/etc/systemd/system" "$ROOT/usr/local/bin" "$STATE" "$LOGS"
  # Rewrite absolute paths and strip chown flags; logic is otherwise the
  # real installer's, as in test_beam_install.sh.
  sed -e "s#/etc/#$ROOT/etc/#g" -e "s#/usr/local/#$ROOT/usr/local/#g" \
    -e 's/ -o [^ ]* -g [^ ]*//g' \
    "$REPO/deploy/beam-install.sh" >"$CASE/beam-install.sh"
  chmod 0755 "$CASE/beam-install.sh"
  printf 'CONFIG\n' >"$CASE/config.toml"
  chmod 0600 "$CASE/config.toml"
}

write_bundle() { # dir -> fake release members with a full SHA256SUMS
  local dir="$1"
  mkdir -p "$dir"
  cat >"$dir/beam" <<'EOF'
#!/bin/sh
case "${1:-}" in
  --check) exit 0 ;;
  --version) echo "beam 0.1.0-test" ;;
esac
exit 0
EOF
  printf '# fake beam unit\n' >"$dir/beam.service"
  printf 'EXAMPLE\n' >"$dir/config.example.toml"
  printf '#!/bin/sh\nexit 0\n' >"$dir/liveness-check.py"
  printf '# fake liveness unit\n' >"$dir/beam-liveness.service"
  printf '# fake liveness timer\n' >"$dir/beam-liveness.timer"
  chmod 0755 "$dir/beam" "$dir/liveness-check.py"
  ( cd "$dir" && sha256sum beam beam.service config.example.toml \
    liveness-check.py beam-liveness.service beam-liveness.timer \
    >SHA256SUMS )
}

fresh_bundle() { # name -> sets BDIR with the rewritten installer inside
  BDIR="$CASE/$1"
  write_bundle "$BDIR"
  cp "$CASE/beam-install.sh" "$BDIR/beam-install.sh"
  chmod 0755 "$BDIR/beam-install.sh"
}

run_at() { # script, args...
  local script="$1"
  shift
  : >"$LOGS/systemctl"
  timeout 60 env PATH="$STUBS:$PATH" STATE="$STATE" SYSTEMCTL_LOG="$LOGS/systemctl" \
    BEAM_ARTIFACT="${BEAM_ARTIFACT:-}" BEAM_CONFIG="${BEAM_CONFIG:-}" \
    BEAM_KEEP_CONFIG="${BEAM_KEEP_CONFIG:-}" BEAM_SHA256="${BEAM_SHA256:-}" \
    BEAM_UNIT="${BEAM_UNIT:-}" BEAM_PURGE="${BEAM_PURGE:-}" \
    bash "$script" "$@" >"$LOGS/out" 2>"$LOGS/err"
}

nothing_installed() {
  [ ! -e "$ROOT/usr/local/bin/beam" ] &&
    [ ! -e "$ROOT/etc/systemd/system/beam.service" ] &&
    [ ! -e "$ROOT/usr/local/lib/beam/liveness-check.py" ] &&
    [ ! -e "$ROOT/etc/systemd/system/beam-liveness.service" ] &&
    [ ! -e "$ROOT/etc/systemd/system/beam-liveness.timer" ] &&
    [ ! -e "$ROOT/etc/beam/config.toml" ]
}

# ---- untampered extracted bundle installs ------------------------------
setup_case good
fresh_bundle bundle
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "untampered bundle: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "untampered bundle: binary installed" \
  "$(cmp -s "$BDIR/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"
check "untampered bundle: unit installed" \
  "$(cmp -s "$BDIR/beam.service" "$ROOT/etc/systemd/system/beam.service" && echo 0 || echo 1)"
check "untampered bundle: liveness probe installed" \
  "$(cmp -s "$BDIR/liveness-check.py" "$ROOT/usr/local/lib/beam/liveness-check.py" && echo 0 || echo 1)"
check "untampered bundle: liveness units installed" \
  "$(cmp -s "$BDIR/beam-liveness.service" "$ROOT/etc/systemd/system/beam-liveness.service" &&
   cmp -s "$BDIR/beam-liveness.timer" "$ROOT/etc/systemd/system/beam-liveness.timer" && echo 0 || echo 1)"

# ---- tampered members fail staging, nothing installed ------------------
tamper_case() { # case name, member, expected error fragment
  setup_case "$1"
  fresh_bundle bundle
  printf '# tampered\n' >>"$BDIR/$2"
  BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
  rc=$?
  check "$2 tampered: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
  check "$2 tampered: names the mismatch" \
    "$(grep -qF "$3" "$LOGS/err" && echo 0 || echo 1)"
  check "$2 tampered: nothing installed" \
    "$(nothing_installed && echo 0 || echo 1)"
}

tamper_case tampered_unit beam.service "beam.service SHA-256 mismatch"
tamper_case tampered_liveness_unit beam-liveness.service "beam-liveness.service SHA-256 mismatch"
tamper_case tampered_probe liveness-check.py "liveness-check.py SHA-256 mismatch"
tamper_case tampered_timer beam-liveness.timer "beam-liveness.timer SHA-256 mismatch"
tamper_case tampered_example config.example.toml "config.example.toml SHA-256 mismatch"
tamper_case tampered_binary beam "beam SHA-256 mismatch"

# ---- a deleted SHA256SUMS entry fails closed ---------------------------
setup_case missing_entry
fresh_bundle bundle
awk '$2 != "liveness-check.py"' "$BDIR/SHA256SUMS" >"$BDIR/SHA256SUMS.tmp"
mv "$BDIR/SHA256SUMS.tmp" "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "missing entry: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "missing entry: names it" \
  "$(grep -qF 'SHA256SUMS has no liveness-check.py entry' "$LOGS/err" && echo 0 || echo 1)"
check "missing entry: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- ambiguous SHA256SUMS entries fail closed ---------------------------
setup_case duplicate_entry
fresh_bundle bundle
grep ' beam$' "$BDIR/SHA256SUMS" >"$BDIR/dup.tmp"
cat "$BDIR/dup.tmp" >>"$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "duplicate entry: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "duplicate entry: names it" \
  "$(grep -qF 'SHA256SUMS has multiple beam entries' "$LOGS/err" && echo 0 || echo 1)"
check "duplicate entry: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

setup_case junk_entry
fresh_bundle bundle
sed -i 's/  beam$/  beam junk/' "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "junk entry: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "junk entry: names it" \
  "$(grep -qF 'SHA256SUMS has a malformed line' "$LOGS/err" && echo 0 || echo 1)"
check "junk entry: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- a non-regular bundle member must die before any copy ---------------
setup_case fifo_member
fresh_bundle bundle
rm -f "$BDIR/beam.service"
mkfifo "$BDIR/beam.service"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "FIFO bundle member: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "FIFO bundle member: names it" \
  "$(grep -qF 'release member beam.service is not a regular file' "$LOGS/err" && echo 0 || echo 1)"
check "FIFO bundle member: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- archive path: inner manifest still catches a tampered unit --------
# The archive is repacked after tampering and its sidecar regenerated, so
# the outer pin matches; only the inner SHA256SUMS can refuse this.
setup_case tampered_archive
fresh_bundle bundle
printf '# tampered\n' >>"$BDIR/beam.service"
tar -C "$BDIR" -czf "$CASE/release.tar.gz" \
  beam beam.service beam-install.sh config.example.toml \
  liveness-check.py beam-liveness.service beam-liveness.timer SHA256SUMS
( cd "$CASE" && sha256sum release.tar.gz >release.tar.gz.sha256 )
BEAM_ARTIFACT="$CASE/release.tar.gz" BEAM_CONFIG="$CASE/config.toml" \
  run_at "$CASE/beam-install.sh" install
rc=$?
check "archive tampered unit: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "archive tampered unit: names the mismatch" \
  "$(grep -qF 'beam.service SHA-256 mismatch' "$LOGS/err" && echo 0 || echo 1)"
check "archive tampered unit: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- malformed manifest lines fail closed ------------------------------
setup_case invalid_hash_unit
fresh_bundle bundle
sed -i 's/^[0-9a-f]*  beam\.service$/zzzz  beam.service/' "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "invalid-hash beam.service line: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "invalid-hash beam.service line: names it" \
  "$(grep -qF 'SHA256SUMS has a malformed line' "$LOGS/err" && echo 0 || echo 1)"
check "invalid-hash beam.service line: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

setup_case duplicate_unit
fresh_bundle bundle
grep ' beam\.service$' "$BDIR/SHA256SUMS" >"$BDIR/dup.tmp"
cat "$BDIR/dup.tmp" >>"$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "duplicate beam.service entry: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "duplicate beam.service entry: names it" \
  "$(grep -qF 'SHA256SUMS has multiple beam.service entries' "$LOGS/err" && echo 0 || echo 1)"
check "duplicate beam.service entry: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

setup_case valid_invalid_duplicate
fresh_bundle bundle
printf '%064d  beam\n' 0 >>"$BDIR/SHA256SUMS"
printf 'zzzz  beam\n' >>"$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "valid+invalid duplicate pair: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "valid+invalid duplicate pair: names it" \
  "$(grep -qF 'SHA256SUMS has a malformed line' "$LOGS/err" && echo 0 || echo 1)"
check "valid+invalid duplicate pair: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

setup_case missing_unit_entry
fresh_bundle bundle
awk '$2 != "beam.service"' "$BDIR/SHA256SUMS" >"$BDIR/SHA256SUMS.tmp"
mv "$BDIR/SHA256SUMS.tmp" "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "beam.service missing entry: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "beam.service missing entry: names it" \
  "$(grep -qF 'SHA256SUMS has no beam.service entry' "$LOGS/err" && echo 0 || echo 1)"
check "beam.service missing entry: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- accepted manifest spellings (pinned positives) ---------------------
setup_case uppercase_hash
fresh_bundle bundle
awk '{h = toupper($1); print h "  " $2}' "$BDIR/SHA256SUMS" >"$BDIR/SHA256SUMS.tmp"
mv "$BDIR/SHA256SUMS.tmp" "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "uppercase hashes: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "uppercase hashes: binary installed" \
  "$(cmp -s "$BDIR/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"

setup_case dot_slash_name
fresh_bundle bundle
sed -i 's/  beam$/  .\/beam/' "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "./beam name: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "./beam name: binary installed" \
  "$(cmp -s "$BDIR/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"

setup_case star_name
fresh_bundle bundle
sed -i 's/  beam$/  *beam/' "$BDIR/SHA256SUMS"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "*beam name: exit 0" "$([ "$rc" = 0 ] && echo 0 || echo 1)"
check "*beam name: binary installed" \
  "$(cmp -s "$BDIR/beam" "$ROOT/usr/local/bin/beam" && echo 0 || echo 1)"

# ---- a symlink bundle member dies in bundle mode -------------------------
setup_case symlink_member
fresh_bundle bundle
rm -f "$BDIR/beam.service"
ln -s /etc/passwd "$BDIR/beam.service"
BEAM_CONFIG="$CASE/config.toml" run_at "$BDIR/beam-install.sh" install
rc=$?
check "bundle symlink member: fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
check "bundle symlink member: names it" \
  "$(grep -qF 'release member beam.service is a symlink' "$LOGS/err" && echo 0 || echo 1)"
check "bundle symlink member: nothing installed" \
  "$(nothing_installed && echo 0 || echo 1)"

# ---- mawk compatibility: no interval quantifiers in awk regexes --------
# mawk lacks {n} interval quantifiers, so an awk regex like /[0-9a-f]{64}/
# silently never matches there and every install fails closed; the awk
# programs must use length($1) checks with [0-9a-fA-F]+ instead. Bash
# [[ =~ {64} ]] and grep -E usages are fine and intentionally not matched
# here (the pattern requires an awk-style "~ /").
if grep -qE '~ /[^/]*\{[0-9]' "$REPO/deploy/beam-install.sh" \
  "$REPO/scripts/release-artifact.sh"; then
  check "no awk interval quantifiers (mawk compat)" 1
else
  check "no awk interval quantifiers (mawk compat)" 0
fi

echo "----"
echo "passed=$PASS failed=$FAIL"
[ "$FAIL" = 0 ]
