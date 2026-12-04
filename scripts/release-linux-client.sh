#!/bin/bash
# Package the native Linux client release archive for one commit.
#
# Output, in BEAM_RELEASE_OUT (default target/release-linux-client):
#   beam-linux-client-<version>-<commit>-<target>.tar.gz
#   beam-linux-client-<version>-<commit>-<target>.tar.gz.sha256
#
# Archive members:
#   beam-client                native Rust TUN client, 0755
#   beam-tray                  GTK system tray, 0755
#   beam-helper                fixed-command root helper, 0755
#   install.sh                 native installer / uninstaller, 0755
#   beam-client.service        systemd unit, 0644
#   config.client.example.toml example client config, 0600
#   99-beam-client-bbr.conf    optional BBR/fq sysctl config, 0644
#   README.md                  Linux client setup guide, 0644
#   SHA256SUMS                 binary pins (beam-client, beam-tray, beam-helper)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${BEAM_RELEASE_OUT:-$ROOT/target/release-linux-client}"

die() { echo "release-linux-client: $*" >&2; exit 1; }

workspace_version() {
  awk '/^\[workspace\.package\]/{found=1; next} /^\[/{found=0}
       found && $1=="version"{gsub(/"/, "", $3); print $3; exit}' "$ROOT/Cargo.toml"
}

VERSION="${BEAM_RELEASE_VERSION:-$(workspace_version)}"
[ -n "$VERSION" ] || die "no version in Cargo.toml [workspace.package]"

if [ -n "${BEAM_RELEASE_COMMIT:-}" ]; then
  COMMIT="$BEAM_RELEASE_COMMIT"
else
  [ -z "${BEAM_LINUX_CLIENT_BIN:-}" ] ||
    die "BEAM_LINUX_CLIENT_BIN needs BEAM_RELEASE_COMMIT; the commit is not guessed"
  COMMIT="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null)" ||
    die "not a git checkout; set BEAM_RELEASE_COMMIT"
fi

TARGET="${BEAM_RELEASE_TARGET:-$(rustc -vV 2>/dev/null | awk '/^host: /{print $2}')}"
[ -n "$TARGET" ] || die "no rustc host triple; set BEAM_RELEASE_TARGET"

[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]] ||
  die "invalid version '$VERSION'"
[[ "$COMMIT" =~ ^[0-9a-f]{7,40}$ ]] ||
  die "invalid commit '$COMMIT'"
[[ "$TARGET" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] ||
  die "invalid target '$TARGET'"

NAME="beam-linux-client-$VERSION-$COMMIT-$TARGET"
ARCHIVE="$OUT/$NAME.tar.gz"
mkdir -p "$OUT"
if [ -e "$ARCHIVE" ] || [ -e "$ARCHIVE.sha256" ]; then
  die "refusing to replace $ARCHIVE"
fi

if [ -n "${BEAM_LINUX_CLIENT_BIN:-}" ]; then
  CLIENT_BIN="$BEAM_LINUX_CLIENT_BIN"
else
  [ -z "$(git -C "$ROOT" status --porcelain)" ] ||
    die "working tree is dirty; commit or clean before packaging"
  cargo build --manifest-path "$ROOT/Cargo.toml" --locked --release -p beam-client
  CLIENT_BIN="$ROOT/target/release/beam-client"
fi

TRAY_BIN="${BEAM_LINUX_TRAY_BIN:-$ROOT/clients/linux-tray/beam-tray}"
HELPER_BIN="${BEAM_LINUX_HELPER_BIN:-$ROOT/clients/linux-tray/beam-helper}"

[ -f "$CLIENT_BIN" ] || die "client binary not found: $CLIENT_BIN"
[ -f "$TRAY_BIN" ] || die "tray binary not found: $TRAY_BIN"
[ -f "$HELPER_BIN" ] || die "helper binary not found: $HELPER_BIN"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/beam-linux-client-stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

install -m 0755 "$CLIENT_BIN" "$STAGE/beam-client"
install -m 0755 "$TRAY_BIN" "$STAGE/beam-tray"
install -m 0755 "$HELPER_BIN" "$STAGE/beam-helper"
install -m 0755 "$ROOT/clients/linux-tray/install.sh" "$STAGE/install.sh"
install -m 0644 "$ROOT/deploy/beam-client.service" "$STAGE/beam-client.service"
install -m 0600 "$ROOT/config.client.example.toml" "$STAGE/config.client.example.toml"
install -m 0644 "$ROOT/clients/linux-tray/99-beam-client-bbr.conf" "$STAGE/99-beam-client-bbr.conf"
install -m 0644 "$ROOT/clients/linux-tray/README.md" "$STAGE/README.md"

(
  cd "$STAGE"
  sha256sum beam-client beam-tray beam-helper > SHA256SUMS
)
chmod 0644 "$STAGE/SHA256SUMS"

MEMBERS=(
  beam-client
  beam-tray
  beam-helper
  install.sh
  beam-client.service
  config.client.example.toml
  99-beam-client-bbr.conf
  README.md
  SHA256SUMS
)

tar --numeric-owner --owner=0 --group=0 --mtime='UTC 2020-01-01' \
  -C "$STAGE" -cf - "${MEMBERS[@]}" | gzip -n > "$ARCHIVE"

(
  cd "$OUT"
  sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256"
)

CLIENT_SHA="$(sha256sum "$STAGE/beam-client" | cut -d' ' -f1)"
TRAY_SHA="$(sha256sum "$STAGE/beam-tray" | cut -d' ' -f1)"
HELPER_SHA="$(sha256sum "$STAGE/beam-helper" | cut -d' ' -f1)"
ARCHIVE_SHA="$(sha256sum "$ARCHIVE" | cut -d' ' -f1)"

echo "linux_client_version=$VERSION"
echo "linux_client_commit=$COMMIT"
echo "linux_client_target=$TARGET"
echo "linux_client_artifact=$ARCHIVE"
echo "linux_client_artifact_sha256=$ARCHIVE_SHA"
echo "linux_client_bin_sha256=$CLIENT_SHA"
echo "linux_tray_bin_sha256=$TRAY_SHA"
echo "linux_helper_bin_sha256=$HELPER_SHA"
