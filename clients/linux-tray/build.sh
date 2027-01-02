#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CC="${CC:-gcc}"
CFLAGS=(-std=c11 -O2 -s -Wall -Wextra -Werror -fPIE -pie \
  -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fcf-protection)
LDFLAGS=(-Wl,-z,relro,-z,now)
"$CC" "${CFLAGS[@]}" "${LDFLAGS[@]}" -o "$HERE/beam-helper" "$HERE/helper.c"
cargo build --manifest-path "$ROOT/Cargo.toml" --locked --release -p beam-tray
install -m 0755 "$ROOT/target/release/beam-tray" "$HERE/beam-tray"
echo "built beam-tray and beam-helper"
