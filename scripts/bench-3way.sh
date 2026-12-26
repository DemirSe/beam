#!/usr/bin/env bash
# Beam 3-way benchmark harness: stock sing-box vs Beam v1 vs Beam v2.
#
# Arms:
#   A = stock sing-box (server port 443)
#   B = Beam v1        (server port 443)
#   C = Beam v2        (server port 8443)
# Order: A -> B -> C, repeated for each round (default 3 rounds, bounded 1..=10).
#
# Safety:
#   - Never reads, copies, or prints client/server config contents.
#   - Never prints credentials, UUIDs, keys, or raw URLs with userinfo/query.
#   - Never dispatches GitHub Actions workflows (retired lab-hosted.yml is not used).
#   - --dry-run executes nothing, writes no files, makes no network calls, and
#     exits 0 even when tools, root, network, or sing-box are absent.

set -u
LC_NUMERIC=C
export LC_NUMERIC

usage() {
    cat <<'EOF'
Usage: scripts/bench-3way.sh [options]

Runs a client-side A/B/C/A/B/C benchmark of:
  A  stock sing-box  (server port 443)
  B  Beam v1         (server port 443)
  C  Beam v2         (server port 8443)

Options:
  --dry-run                 Print the exact plan and tool checks; execute nothing,
                            write no files, make no network calls; exit 0.
  --rounds N                Number of A/B/C rounds, integer 1..=10 (default 3).
  --out DIR                 Output directory (default: bench-results/3way-<UTC>).
  --duration S              Per-TCP test wall limit in seconds, 1..=120 (default 10).
  --flows N                 Concurrent flows for multi-flow TCP test, 1..=32 (default 4).
  --udp-target HOST:PORT    UDP DNS probe target (default 1.1.1.1:53).
  --udp-count N             UDP probes per arm, 5..=200 (default 50).
  --udp-interval-ms MS      Delay between UDP probes, 1..=1000 (default 20).
  --udp-timeout-ms MS       Per-UDP-probe timeout, 100..=5000 (default 1000).
  --connect-timeout S       Max seconds to wait for TUN + health after start (default 30).
  --reconnect-timeout S     Max seconds to wait for reconnect (default 15).
  --reconnect-target S      Reconnect target threshold in seconds (default 5.0).
  --http-url URL            Throughput download URL (default Cloudflare 100 MB).
  --health-url URL          Health-check URL returning 2xx/3xx.
  --sing-box-bin PATH       Arm A client binary (default: sing-box in PATH).
  --sing-box-config PATH    Arm A client config (required for real run).
  --beam-client-bin PATH    Beam client binary (default: target/release/beam-client).
  --beam-server-bin PATH    Beam server binary used only for size reporting
                            (default: target/release/beam).
  --beam-v1-config PATH     Arm B client config (required for real run).
  --beam-v2-config PATH     Arm C client config (required for real run).
  --server-host HOST        Optional TCP preflight check for Beam host ports 443/8443
                            (host is never written to reports).
  --keepalive-notes TEXT    Optional manual screen-off keepalive note (no secrets).
  --client-logs             Keep client stdout/stderr in private logs under --out/raw
                            (default: discarded; may contain local endpoints if enabled).
  -h, --help                Show this help.

Environment overrides (flags take precedence):
  BENCH_HTTP_URL, BENCH_HEALTH_URL,
  BENCH_SING_BOX_BIN, BENCH_SING_BOX_CONFIG,
  BENCH_BEAM_CLIENT_BIN, BENCH_BEAM_SERVER_BIN,
  BENCH_BEAM_V1_CONFIG, BENCH_BEAM_V2_CONFIG,
  BENCH_SERVER_HOST, BENCH_KEEPALIVE_NOTES,
  BENCH_ALLOW_UNPRIVILEGED=1 (skip root check for harness development only),
  BENCH_ALLOW_NO_TUN=1 (skip new-TUN requirement; results become unverified).

Real runs require Linux, root/CAP_NET_ADMIN, /dev/net/tun, python3, curl, and
per-arm full-TUN client configs. A and B both use server port 443; this harness
is client-side only and does not switch the server between arms. Use separate
server hosts/IPs for A and B or an operator-controlled switch outside this script.
Outputs: summary.json, summary.md, runs.tsv, and raw/ under --out.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 3
}

need_int() {
    local val=$1 name=$2 min=$3 max=$4
    case "$val" in
        ''|*[!0-9]*)
            printf 'error: %s must be an integer in %s..=%s\n' "$name" "$min" "$max" >&2
            return 2
            ;;
    esac
    val=$((10#$val))
    if [ "$val" -lt "$min" ] || [ "$val" -gt "$max" ]; then
        printf 'error: %s must be in %s..=%s (got %s)\n' "$name" "$min" "$max" "$val" >&2
        return 2
    fi
    printf '%s' "$val"
}

need_dec() {
    local val=$1 name=$2
    if ! [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'error: %s must be a non-negative decimal number\n' "$name" >&2
        return 2
    fi
    if [[ "$val" =~ ^0+(\.0+)?$ ]]; then
        printf 'error: %s must be greater than zero\n' "$name" >&2
        return 2
    fi
    printf '%s' "$val"
}

is_uint() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_dec() {
    [[ "${1:-}" =~ ^[0-9]+(\.[0-9]+)?$ ]]
}

is_zero() {
    [[ "${1:-}" =~ ^0+(\.0+)?$ ]]
}

have() {
    command -v "$1" >/dev/null 2>&1
}

file_size() {
    local path=$1
    if [ -f "$path" ] && [ -r "$path" ]; then
        wc -c < "$path" | tr -d ' '
    else
        printf ''
    fi
}

sanitize_url() {
    local u=${1:-}
    u=${u%%#*}
    u=${u%%\?*}
    if [[ "$u" =~ ^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@]*@)?([^/?#]+) ]]; then
        printf '%s%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[3]}"
    else
        printf '<url-redacted>'
    fi
}

sanitize_tsv() {
    printf '%s' "${1:-}" | tr '\t\r\n' '   ' | cut -c1-300
}

show_path() {
    case "${1:-}" in
        ''|'<'*) printf '%s' "${1:-<missing>}" ;;
        *) printf '%q' "$1" ;;
    esac
}

# defaults
dry_run=0
rounds=3
out_arg=""
duration=10
flows=4
udp_target="1.1.1.1:53"
udp_count=50
udp_interval_ms=20
udp_timeout_ms=1000
connect_timeout=30
reconnect_timeout=15
reconnect_target="5.0"
http_url="${BENCH_HTTP_URL:-https://speed.cloudflare.com/__down?bytes=100000000}"
health_url="${BENCH_HEALTH_URL:-https://www.gstatic.com/generate_204}"
sing_box_bin="${BENCH_SING_BOX_BIN:-}"
sing_box_config="${BENCH_SING_BOX_CONFIG:-}"
beam_client_bin="${BENCH_BEAM_CLIENT_BIN:-target/release/beam-client}"
beam_server_bin="${BENCH_BEAM_SERVER_BIN:-target/release/beam}"
beam_v1_config="${BENCH_BEAM_V1_CONFIG:-}"
beam_v2_config="${BENCH_BEAM_V2_CONFIG:-}"
server_host="${BENCH_SERVER_HOST:-}"
keepalive_notes="${BENCH_KEEPALIVE_NOTES:-not captured; use the manual checklist in docs/BENCHMARK_3WAY.md}"
client_logs=0

# parse flags
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) dry_run=1 ;;
        --client-logs) client_logs=1 ;;
        -h|--help) usage; exit 0 ;;
        --rounds) [ "$#" -ge 2 ] || die "--rounds requires a value"; rounds=$2; shift ;;
        --rounds=*) rounds=${1#*=} ;;
        --out) [ "$#" -ge 2 ] || die "--out requires a value"; out_arg=$2; shift ;;
        --out=*) out_arg=${1#*=} ;;
        --duration) [ "$#" -ge 2 ] || die "--duration requires a value"; duration=$2; shift ;;
        --duration=*) duration=${1#*=} ;;
        --flows) [ "$#" -ge 2 ] || die "--flows requires a value"; flows=$2; shift ;;
        --flows=*) flows=${1#*=} ;;
        --udp-target) [ "$#" -ge 2 ] || die "--udp-target requires a value"; udp_target=$2; shift ;;
        --udp-target=*) udp_target=${1#*=} ;;
        --udp-count) [ "$#" -ge 2 ] || die "--udp-count requires a value"; udp_count=$2; shift ;;
        --udp-count=*) udp_count=${1#*=} ;;
        --udp-interval-ms) [ "$#" -ge 2 ] || die "--udp-interval-ms requires a value"; udp_interval_ms=$2; shift ;;
        --udp-interval-ms=*) udp_interval_ms=${1#*=} ;;
        --udp-timeout-ms) [ "$#" -ge 2 ] || die "--udp-timeout-ms requires a value"; udp_timeout_ms=$2; shift ;;
        --udp-timeout-ms=*) udp_timeout_ms=${1#*=} ;;
        --connect-timeout) [ "$#" -ge 2 ] || die "--connect-timeout requires a value"; connect_timeout=$2; shift ;;
        --connect-timeout=*) connect_timeout=${1#*=} ;;
        --reconnect-timeout) [ "$#" -ge 2 ] || die "--reconnect-timeout requires a value"; reconnect_timeout=$2; shift ;;
        --reconnect-timeout=*) reconnect_timeout=${1#*=} ;;
        --reconnect-target) [ "$#" -ge 2 ] || die "--reconnect-target requires a value"; reconnect_target=$2; shift ;;
        --reconnect-target=*) reconnect_target=${1#*=} ;;
        --http-url) [ "$#" -ge 2 ] || die "--http-url requires a value"; http_url=$2; shift ;;
        --http-url=*) http_url=${1#*=} ;;
        --health-url) [ "$#" -ge 2 ] || die "--health-url requires a value"; health_url=$2; shift ;;
        --health-url=*) health_url=${1#*=} ;;
        --sing-box-bin) [ "$#" -ge 2 ] || die "--sing-box-bin requires a value"; sing_box_bin=$2; shift ;;
        --sing-box-bin=*) sing_box_bin=${1#*=} ;;
        --sing-box-config) [ "$#" -ge 2 ] || die "--sing-box-config requires a value"; sing_box_config=$2; shift ;;
        --sing-box-config=*) sing_box_config=${1#*=} ;;
        --beam-client-bin) [ "$#" -ge 2 ] || die "--beam-client-bin requires a value"; beam_client_bin=$2; shift ;;
        --beam-client-bin=*) beam_client_bin=${1#*=} ;;
        --beam-server-bin) [ "$#" -ge 2 ] || die "--beam-server-bin requires a value"; beam_server_bin=$2; shift ;;
        --beam-server-bin=*) beam_server_bin=${1#*=} ;;
        --beam-v1-config) [ "$#" -ge 2 ] || die "--beam-v1-config requires a value"; beam_v1_config=$2; shift ;;
        --beam-v1-config=*) beam_v1_config=${1#*=} ;;
        --beam-v2-config) [ "$#" -ge 2 ] || die "--beam-v2-config requires a value"; beam_v2_config=$2; shift ;;
        --beam-v2-config=*) beam_v2_config=${1#*=} ;;
        --server-host) [ "$#" -ge 2 ] || die "--server-host requires a value"; server_host=$2; shift ;;
        --server-host=*) server_host=${1#*=} ;;
        --keepalive-notes) [ "$#" -ge 2 ] || die "--keepalive-notes requires a value"; keepalive_notes=$2; shift ;;
        --keepalive-notes=*) keepalive_notes=${1#*=} ;;
        --) shift; break ;;
        -*) die "unknown option: $1 (try --help)" ;;
        *) die "unexpected positional argument: $1 (try --help)" ;;
    esac
    shift
done

[ "$#" -eq 0 ] || die "unexpected positional argument: $1 (try --help)"

rounds=$(need_int "$rounds" "--rounds" 1 10) || exit 2
duration=$(need_int "$duration" "--duration" 1 120) || exit 2
flows=$(need_int "$flows" "--flows" 1 32) || exit 2
udp_count=$(need_int "$udp_count" "--udp-count" 5 200) || exit 2
udp_interval_ms=$(need_int "$udp_interval_ms" "--udp-interval-ms" 1 1000) || exit 2
udp_timeout_ms=$(need_int "$udp_timeout_ms" "--udp-timeout-ms" 100 5000) || exit 2
connect_timeout=$(need_int "$connect_timeout" "--connect-timeout" 1 120) || exit 2
reconnect_timeout=$(need_int "$reconnect_timeout" "--reconnect-timeout" 1 120) || exit 2
reconnect_target=$(need_dec "$reconnect_target" "--reconnect-target") || exit 2

[ -n "$http_url" ] || die "--http-url must not be empty"
[ -n "$health_url" ] || die "--health-url must not be empty"
[ -n "$udp_target" ] || die "--udp-target must not be empty"

keepalive_notes=$(printf '%s' "$keepalive_notes" | tr '\r\n\t' '   ' | cut -c1-500)

sing_box_resolved="$sing_box_bin"
if [ -z "$sing_box_resolved" ]; then
    sing_box_resolved=$(command -v sing-box 2>/dev/null || true)
fi

http_url_safe=$(sanitize_url "$http_url")
health_url_safe=$(sanitize_url "$health_url")

if [ -z "$out_arg" ]; then
    out_dir="bench-results/3way-$(date -u +%Y%m%dT%H%M%SZ)"
else
    out_dir=$out_arg
fi

arm_label() {
    case "$1" in
        A) printf 'stock sing-box' ;;
        B) printf 'Beam v1' ;;
        C) printf 'Beam v2' ;;
    esac
}

arm_port() {
    case "$1" in
        A|B) printf '443' ;;
        C) printf '8443' ;;
    esac
}

arm_command() {
    local arm=$1 b c
    case "$arm" in
        A)
            b=${sing_box_resolved:-<sing-box-missing>}
            c=${sing_box_config:-<sing-box-config>}
            printf '%s run -c %s' "$(show_path "$b")" "$(show_path "$c")"
            ;;
        B)
            printf '%s -c %s' "$(show_path "${beam_client_bin:-<beam-client-missing>}")" "$(show_path "${beam_v1_config:-<beam-v1-config>}")"
            ;;
        C)
            printf '%s -c %s' "$(show_path "${beam_client_bin:-<beam-client-missing>}")" "$(show_path "${beam_v2_config:-<beam-v2-config>}")"
            ;;
    esac
}

print_check() {
    printf '%-5s %-38s %s\n' "$1" "$2" "$3"
}

check_tool() {
    local label=$1 tool=$2 required=$3
    if have "$tool"; then
        print_check OK "$label" "$(command -v "$tool" 2>/dev/null)"
    else
        if [ "$required" -eq 1 ]; then
            print_check MISS "$label" "missing (required for real run)"
        else
            print_check MISS "$label" "missing (optional; not required)"
        fi
    fi
}

check_binary() {
    local label=$1 path=$2 required=$3 placeholder=$4
    if [ -n "$path" ] && [ -x "$path" ]; then
        local sz
        sz=$(file_size "$path")
        print_check OK "$label" "$path ($sz bytes)"
    elif [ -n "$path" ] && [ -f "$path" ]; then
        print_check MISS "$label" "$path exists but is not executable"
    else
        if [ "$required" -eq 1 ]; then
            print_check MISS "$label" "${placeholder}; required for real run"
        else
            print_check MISS "$label" "${placeholder}; optional (size only)"
        fi
    fi
}

check_readable() {
    local label=$1 path=$2 placeholder=$3
    if [ -n "$path" ] && [ -r "$path" ]; then
        print_check OK "$label" "$path"
    else
        print_check MISS "$label" "${path:-$placeholder} (required for real run; never printed/copied)"
    fi
}

# ---------------------------------------------------------------------------
# Dry run: print exact plan + informational tool checks, execute nothing.
# ---------------------------------------------------------------------------
if [ "$dry_run" -eq 1 ]; then
    printf '=== Beam 3-way benchmark DRY RUN ===\n'
    printf 'nothing executed; no files written; no network calls; exit 0 regardless of missing tools\n\n'
    printf '=== configuration ===\n'
    printf 'rounds: %s (bounded 1..=10); per-round order: A -> B -> C\n' "$rounds"
    printf 'sequence: '
    seq_line=""
    for ((r=1; r<=rounds; r++)); do
        for arm in A B C; do
            if [ -n "$seq_line" ]; then seq_line="$seq_line,"; fi
            seq_line="${seq_line}R${r}:${arm}"
        done
    done
    printf '%s\n' "$seq_line"
    printf 'output dir (not created in dry-run): %s\n' "$out_dir"
    printf 'TCP test duration: %ss per flow; multi-flow count: %s\n' "$duration" "$flows"
    printf 'HTTP URL: %s (path/query/userinfo redacted)\n' "$http_url_safe"
    printf 'health URL: %s (path/query/userinfo redacted)\n' "$health_url_safe"
    printf 'UDP DNS probe: target=%s count=%s interval=%sms timeout=%sms -> p50/p95/p99/jitter/loss\n' \
        "$udp_target" "$udp_count" "$udp_interval_ms" "$udp_timeout_ms"
    printf 'reconnect target: <= %ss (expected 3-5s); timeout: %ss\n' "$reconnect_target" "$reconnect_timeout"
    printf 'client logs: %s\n' "$([ "$client_logs" -eq 1 ] && printf 'kept privately under --out/raw (0600)' || printf 'discarded (default)')"
    printf 'screen-off keepalive notes: manual only (no automated measurement)\n'
    printf 'server host preflight: %s\n' "$([ -n "$server_host" ] && printf 'configured (TCP 443/8443; no network in dry-run)' || printf 'not configured (optional)')"
    printf '\n'

    printf '=== arms and exact commands ===\n'
    for arm in A B C; do
        printf 'arm %s (%s), server port %s\n' "$arm" "$(arm_label "$arm")" "$(arm_port "$arm")"
        printf '  start: %s\n' "$(arm_command "$arm")"
    done
    printf '\n'

    printf '=== exact per-arm measurement plan (repeated %s round(s), sequence A/B/C/A/B/C... ) ===\n' "$rounds"
    cat <<EOF
for each round R in 1..$rounds, for each arm X in A, B, C:
  1. snapshot existing TUN interfaces via /sys/class/net/*/tun_flags
  2. start the arm client (exact command shown in the arms table above; stdout/stderr -> /dev/null unless --client-logs)
  3. wait up to ${connect_timeout}s for: new TUN interface + HTTP 2xx/3xx from health URL + client alive
  4. settle 1s; sample /proc/<client-pid> VmHWM and utime+stime every 0.2s
  5. TCP single-flow: curl --max-time ${duration}s --connect-timeout 5 to sanitized HTTP URL; bytes & time_total -> Mbps
  6. TCP multi-flow: ${flows} concurrent curls --max-time ${duration}s; aggregate bytes / wall ms -> Mbps
  7. UDP DNS probe: python3 UDP DNS queries to ${udp_target}, ${udp_count} probes, ${udp_interval_ms}ms interval, ${udp_timeout_ms}ms timeout -> p50/p95/p99 ms, mean-abs jitter ms, loss
  8. stop client; measure reconnect: restart, time until new TUN + health OK (timeout ${reconnect_timeout}s, target <= ${reconnect_target}s)
  9. stop client; append raw row; summary.json and summary.md written after all rounds
EOF
    printf '\n'

    printf '=== output layout (created only in a real run) ===\n'
    printf '%s/summary.json   structured results (aggregates + per-run)\n' "$out_dir"
    printf '%s/summary.md     Markdown tables + manual keepalive section\n' "$out_dir"
    printf '%s/runs.tsv       raw per-run rows\n' "$out_dir"
    printf '%s/raw/round-<N>/<arm>/  per-run raw files (client.log only with --client-logs)\n' "$out_dir"
    printf '\n'

    printf '=== tool checks (informational in dry-run) ===\n'
    check_tool 'python3 (required)' python3 1
    check_tool 'curl (required)' curl 1
    check_tool 'iperf3 (optional)' iperf3 0
    check_tool 'tc (optional)' tc 0
    check_tool 'adb (optional)' adb 0
    if [ "$(id -u)" -eq 0 ]; then
        print_check OK 'root privileges' 'uid=0 (real TUN run allowed)'
    else
        print_check INFO 'root privileges' 'not root (real TUN run needs root/CAP_NET_ADMIN; dry-run needs none)'
    fi
    if [ -e /dev/net/tun ]; then
        print_check OK '/dev/net/tun' 'present'
    else
        print_check MISS '/dev/net/tun' 'absent (needed for real TUN run; dry-run needs none)'
    fi
    check_binary 'arm A binary (sing-box)' "$sing_box_resolved" 1 'sing-box not found; pass --sing-box-bin'
    check_readable 'arm A config' "$sing_box_config" '<sing-box-config not set>'
    check_binary 'arm B/C client binary' "$beam_client_bin" 1 'beam-client not found; run cargo build --release -p beam-client'
    check_readable 'arm B config' "$beam_v1_config" '<beam-v1-config not set>'
    check_readable 'arm C config' "$beam_v2_config" '<beam-v2-config not set>'
    check_binary 'Beam server binary (size)' "$beam_server_bin" 0 'beam server binary not found'
    printf '\n'
    printf 'dry-run complete: exit 0\n'
    exit 0
fi

# ---------------------------------------------------------------------------
# Real run preflight (before creating output directory).
# ---------------------------------------------------------------------------
have python3 || fail "python3 is required for real runs"
have curl || fail "curl is required for real runs"

is_root=0
if [ "$(id -u)" -eq 0 ]; then is_root=1; fi

unprivileged_override=0
if [ "$is_root" -ne 1 ]; then
    if [ "${BENCH_ALLOW_UNPRIVILEGED:-0}" = "1" ]; then
        unprivileged_override=1
    else
        fail "real run requires root/CAP_NET_ADMIN for full-TUN clients (or BENCH_ALLOW_UNPRIVILEGED=1 for harness development; results would be unverified)"
    fi
fi

tun_required=1
no_tun_override=0
if [ "${BENCH_ALLOW_NO_TUN:-0}" = "1" ]; then
    tun_required=0
    no_tun_override=1
fi
if [ "$is_root" -eq 1 ] && [ "$tun_required" -eq 1 ] && [ ! -e /dev/net/tun ]; then
    fail "/dev/net/tun is not available; full-TUN real run cannot proceed"
fi

[ -n "$sing_box_resolved" ] || fail "arm A stock sing-box binary not found; pass --sing-box-bin or install sing-box"
[ -x "$sing_box_resolved" ] || fail "arm A binary is not executable: $sing_box_resolved"
[ -n "$sing_box_config" ] || fail "arm A requires --sing-box-config (config content is never read or printed by this script)"
[ -r "$sing_box_config" ] || fail "arm A config not readable: $sing_box_config"

[ -n "$beam_client_bin" ] || fail "arm B/C requires --beam-client-bin"
[ -x "$beam_client_bin" ] || fail "beam-client binary not executable: $beam_client_bin (build with: cargo build --release -p beam-client)"
[ -n "$beam_v1_config" ] || fail "arm B requires --beam-v1-config"
[ -r "$beam_v1_config" ] || fail "arm B config not readable: $beam_v1_config"
[ -n "$beam_v2_config" ] || fail "arm C requires --beam-v2-config"
[ -r "$beam_v2_config" ] || fail "arm C config not readable: $beam_v2_config"

server_host_configured=0
server_tcp_443=""
server_tcp_8443=""
if [ -n "$server_host" ]; then
    server_host_configured=1
    for port in 443 8443; do
        if python3 - "$server_host" "$port" <<'PY'
import socket, sys
try:
    sock = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
    sock.close()
except OSError:
    sys.exit(1)
PY
        then
            if [ "$port" = "443" ]; then server_tcp_443=1; else server_tcp_8443=1; fi
        else
            if [ "$port" = "443" ]; then server_tcp_443=0; else server_tcp_8443=0; fi
            fail "TCP preflight to Beam server port $port failed (server host redacted)"
        fi
    done
fi

umask 077
mkdir -p "$out_dir" || fail "cannot create output directory: $out_dir"
out_dir=$(cd "$out_dir" && pwd)
mkdir -p "$out_dir/raw" || fail "cannot create raw output directory"

runs_tsv="$out_dir/runs.tsv"
{
    printf '%s\n' 'round	seq	arm	label	port	status	errors	tcp_single_bytes	tcp_single_s	tcp_multi_bytes	tcp_multi_ms	tcp_multi_flows_requested	tcp_multi_flows_ok	udp_p50_ms	udp_p95_ms	udp_p99_ms	udp_jitter_ms	udp_sent	udp_recv	udp_lost	peak_rss_kib	cpu_ticks	clk_tck	client_elapsed_ms	reconnect_ms	tunnel_verified	binary_bytes'
} > "$runs_tsv"

clk_tck=$(getconf CLK_TCK 2>/dev/null || true)
is_uint "$clk_tck" || clk_tck=100

sing_box_bytes=$(file_size "$sing_box_resolved")
beam_client_bytes=$(file_size "$beam_client_bin")
beam_server_bytes=$(file_size "$beam_server_bin")

# ---------------------------------------------------------------------------
# Runtime helpers
# ---------------------------------------------------------------------------
client_pid=""
monitor_pid=""
READY_TUN=""
ERR_ACC=""

now_ms() {
    if [ -n "${EPOCHREALTIME:-}" ]; then
        local t=${EPOCHREALTIME} s us
        s=${t%%.*}
        us=${t#*.}000
        us=${us:0:3}
        printf '%s' "$((10#$s * 1000 + 10#$us))"
    else
        python3 -c 'import time; print(int(time.monotonic() * 1000))'
    fi
}

list_tun_ifaces() {
    local f n
    if [ -d /sys/class/net ]; then
        for f in /sys/class/net/*/tun_flags; do
            [ -e "$f" ] || continue
            n=${f#/sys/class/net/}
            n=${n%/tun_flags}
            printf '%s\n' "$n"
        done | sort
    elif have ip; then
        ip -o link show type tun 2>/dev/null | sed -n 's/^[0-9]*: \([^:@]*\).*/\1/p' | sort
    fi
}

first_new_tun() {
    local before=$1 after n
    after=$(list_tun_ifaces)
    while IFS= read -r n; do
        [ -n "$n" ] || continue
        printf '%s\n' "$before" | grep -qxF "$n" || { printf '%s' "$n"; return 0; }
    done <<< "$after"
    return 1
}

wait_tun_gone() {
    local name=$1 start
    [ -n "$name" ] || return 0
    start=$(now_ms)
    while list_tun_ifaces | grep -qxF "$name"; do
        if [ $(( $(now_ms) - start )) -ge 2000 ]; then
            return 1
        fi
        sleep 0.1
    done
    return 0
}

probe_health() {
    local max_time=${1:-2} code
    code=$(curl -sS -o /dev/null --max-time "$max_time" -w '%{http_code}' "$health_url" 2>/dev/null) || return 1
    case "$code" in
        2??|3??) return 0 ;;
        *) return 1 ;;
    esac
}

wait_ready() {
    local baseline=$1 timeout_s=$2 health_max=${3:-2} start limit elapsed new_tun
    start=$(now_ms)
    limit=$((timeout_s * 1000))
    while :; do
        if ! kill -0 "$client_pid" 2>/dev/null; then
            printf 'client_exited_before_ready\n' >&2
            return 1
        fi
        new_tun=$(first_new_tun "$baseline" || true)
        if [ "$tun_required" -eq 1 ] && [ -z "$new_tun" ]; then
            elapsed=$(( $(now_ms) - start ))
            if [ "$elapsed" -ge "$limit" ]; then
                printf 'timeout_waiting_for_tun\n' >&2
                return 1
            fi
            sleep 0.1
            continue
        fi
        if probe_health "$health_max"; then
            if kill -0 "$client_pid" 2>/dev/null; then
                READY_TUN=$new_tun
                return 0
            fi
        fi
        elapsed=$(( $(now_ms) - start ))
        if [ "$elapsed" -ge "$limit" ]; then
            printf 'timeout_health_or_tunnel\n' >&2
            return 1
        fi
        sleep 0.1
    done
}

start_client() {
    local arm=$1 log=$2
    case "$arm" in
        A)
            if [ "$client_logs" -eq 1 ]; then
                "$sing_box_bin" run -c "$sing_box_config" >>"$log" 2>&1 &
            else
                "$sing_box_bin" run -c "$sing_box_config" >/dev/null 2>&1 &
            fi
            ;;
        B)
            if [ "$client_logs" -eq 1 ]; then
                "$beam_client_bin" -c "$beam_v1_config" >>"$log" 2>&1 &
            else
                "$beam_client_bin" -c "$beam_v1_config" >/dev/null 2>&1 &
            fi
            ;;
        C)
            if [ "$client_logs" -eq 1 ]; then
                "$beam_client_bin" -c "$beam_v2_config" >>"$log" 2>&1 &
            else
                "$beam_client_bin" -c "$beam_v2_config" >/dev/null 2>&1 &
            fi
            ;;
    esac
    client_pid=$!
}

stop_client() {
    local pid=${client_pid:-} i
    [ -n "$pid" ] || return 0
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for ((i=0; i<50; i++)); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    wait "$pid" 2>/dev/null || true
    client_pid=""
}

start_monitor() {
    local pid=$1 state=$2
    python3 -c '
import os, sys, time
pid = int(sys.argv[1])
out = sys.argv[2]
max_rss = 0
max_ticks = 0
def write_state(a, b):
    try:
        with open(out, "w") as f:
            f.write("%d %d\n" % (a, b))
    except OSError:
        pass
write_state(0, 0)
while True:
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    v = int(line.split()[1])
                    if v > max_rss:
                        max_rss = v
                    break
        with open("/proc/%d/stat" % pid) as f:
            raw = f.read()
        idx = raw.rfind(")")
        parts = raw[idx + 2:].split()
        ticks = int(parts[11]) + int(parts[12])
        if ticks > max_ticks:
            max_ticks = ticks
        write_state(max_rss, max_ticks)
    except (OSError, ValueError, IndexError):
        break
    time.sleep(0.2)
write_state(max_rss, max_ticks)
' "$pid" "$state" &
    monitor_pid=$!
}

stop_monitor() {
    if [ -n "${monitor_pid:-}" ]; then
        kill "$monitor_pid" 2>/dev/null || true
        wait "$monitor_pid" 2>/dev/null || true
        monitor_pid=""
    fi
}

cleanup() {
    stop_client
    stop_monitor
}
trap cleanup EXIT INT TERM

read_monitor_state() {
    local f=$1 rss=0 ticks=0
    if [ -f "$f" ]; then
        read -r rss ticks < "$f" || true
    fi
    is_uint "$rss" || rss=0
    is_uint "$ticks" || ticks=0
    printf '%s %s\n' "$rss" "$ticks"
}

add_err() {
    if [ -n "$ERR_ACC" ]; then
        ERR_ACC="$ERR_ACC; $1"
    else
        ERR_ACC="$1"
    fi
}

write_tsv_row() {
    local first=1 a
    for a in "$@"; do
        if [ "$first" -eq 1 ]; then
            printf '%s' "$a"
            first=0
        else
            printf '\t%s' "$a"
        fi
    done
    printf '\n'
}

# ---------------------------------------------------------------------------
# One arm measurement
# ---------------------------------------------------------------------------
run_arm() {
    local round=$1 seq=$2 arm=$3
    local label port
    label=$(arm_label "$arm")
    port=$(arm_port "$arm")
    local dir="$out_dir/raw/round-$round/$arm"
    mkdir -p "$dir"
    local log="$dir/client.log"

    local ready=0 ready_tun="" status="ok"
    local tcp_single_bytes="" tcp_single_s=""
    local tcp_multi_bytes="" tcp_multi_ms=""
    local tcp_multi_flows_req="$flows" tcp_multi_flows_ok=""
    local udp_p50="" udp_p95="" udp_p99="" udp_jitter=""
    local udp_sent="" udp_recv="" udp_lost=""
    local peak_rss=0 cpu_ticks=0
    local client_elapsed_ms="" reconnect_ms="" tunnel_verified=0
    local arm_binary_bytes=""
    local baseline start_ms stop_ms state reason

    case "$arm" in
        A) arm_binary_bytes=$sing_box_bytes ;;
        B|C) arm_binary_bytes=$beam_client_bytes ;;
    esac

    ERR_ACC=""
    baseline=$(list_tun_ifaces)
    start_ms=$(now_ms)
    start_client "$arm" "$log"
    start_monitor "$client_pid" "$dir/monitor.state"

    READY_TUN=""
    if wait_ready "$baseline" "$connect_timeout" 2>"$dir/ready.err"; then
        ready=1
        ready_tun=${READY_TUN:-}
        if [ -n "$ready_tun" ]; then tunnel_verified=1; fi
        sleep 1
    else
        reason=$(tr -cd 'a-zA-Z0-9_' < "$dir/ready.err" | cut -c1-80)
        [ -n "$reason" ] || reason="ready_failed"
        add_err "$reason"
    fi

    if [ "$ready" -eq 1 ]; then
        # TCP single-flow
        local out rc sb st
        out=$(curl -sS -o /dev/null --max-time "$duration" --connect-timeout 5 \
            -w '%{size_download} %{time_total}' "$http_url" 2>/dev/null)
        rc=$?
        sb=""
        st=""
        read -r sb st <<< "$out" || true
        if is_uint "${sb:-}"; then sb=$((10#$sb)); else sb=""; fi
        if is_uint "${sb:-}" && is_dec "${st:-}" && ! is_zero "${st:-}" && [ "$sb" -gt 0 ] \
            && { [ "$rc" -eq 0 ] || [ "$rc" -eq 28 ]; }; then
            tcp_single_bytes=$sb
            tcp_single_s=$st
        else
            add_err "tcp_single_failed_rc=$rc"
        fi

        # TCP multi-flow
        local mdir="$dir/multi"
        mkdir -p "$mdir"
        local pids=() i flow_ok=0 total_bytes=0 all_ok=1
        local mstart mend outfile flow_bytes flow_s
        mstart=$(now_ms)
        for ((i=1; i<=flows; i++)); do
            outfile="$mdir/flow-$i.out"
            curl -sS -o /dev/null --max-time "$duration" --connect-timeout 5 \
                -w '%{size_download} %{time_total}' "$http_url" >"$outfile" 2>/dev/null &
            pids+=("$!")
        done
        for i in "${!pids[@]}"; do
            wait "${pids[$i]}"
            rc=$?
            if [ "$rc" -ne 0 ] && [ "$rc" -ne 28 ]; then all_ok=0; fi
        done
        mend=$(now_ms)
        for ((i=1; i<=flows; i++)); do
            outfile="$mdir/flow-$i.out"
            flow_bytes=""
            flow_s=""
            if [ -s "$outfile" ]; then
                read -r flow_bytes flow_s < "$outfile" || true
            fi
            if is_uint "${flow_bytes:-}"; then flow_bytes=$((10#$flow_bytes)); else flow_bytes=""; fi
            if is_uint "${flow_bytes:-}" && [ "$flow_bytes" -gt 0 ] && is_dec "${flow_s:-}"; then
                flow_ok=$((flow_ok + 1))
                total_bytes=$((total_bytes + flow_bytes))
            fi
        done
        tcp_multi_flows_ok=$flow_ok
        if [ "$flow_ok" -ge 1 ] && [ "$mend" -gt "$mstart" ]; then
            tcp_multi_bytes=$total_bytes
            tcp_multi_ms=$((mend - mstart))
        fi
        if [ "$flow_ok" -eq 0 ]; then
            add_err "tcp_multi_failed"
        elif [ "$all_ok" -ne 1 ] || [ "$flow_ok" -lt "$flows" ]; then
            add_err "tcp_multi_partial"
        fi

        # UDP DNS latency/jitter probe through the tunnel
        local udp_out udp_rc=0
        udp_out=$(python3 - "$udp_target" "$udp_count" "$udp_interval_ms" "$udp_timeout_ms" 2>"$dir/udp.err" <<'PY'
import socket
import struct
import sys
import time

target = sys.argv[1]
count = int(sys.argv[2])
interval = float(sys.argv[3]) / 1000.0
timeout = float(sys.argv[4]) / 1000.0

if target.startswith("["):
    host, port_s = target[1:].rsplit("]:", 1)
else:
    host, port_s = target.rsplit(":", 1)
port = int(port_s)

def percentile(sorted_vals, p):
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = k - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac

def dns_query(txid):
    labels = "example.com".split(".")
    qname = b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
family, socktype, proto, _, sockaddr = infos[0]
sock = socket.socket(family, socktype, proto)
rtts = []
sent = 0
for i in range(count):
    txid = (0x4242 + i) & 0xFFFF
    pkt = dns_query(txid)
    sent += 1
    t0 = time.monotonic()
    try:
        sock.sendto(pkt, sockaddr)
        deadline = t0 + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(rem)
            data, _ = sock.recvfrom(512)
            if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == txid:
                rtts.append((time.monotonic() - t0) * 1000.0)
                break
    except (socket.timeout, OSError):
        pass
    if i + 1 < count and interval > 0:
        time.sleep(interval)
sock.close()

recv = len(rtts)
lost = sent - recv
if recv == 0:
    print("NA NA NA NA %d %d %d" % (sent, recv, lost))
    sys.exit(1)
vals = sorted(rtts)
jitter = 0.0
if len(rtts) >= 2:
    jitter = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / (len(rtts) - 1)
print("%.3f %.3f %.3f %.3f %d %d %d" % (
    percentile(vals, 50), percentile(vals, 95), percentile(vals, 99), jitter, sent, recv, lost))
PY
) || udp_rc=$?
        if [ -n "$udp_out" ]; then
            read -r udp_p50 udp_p95 udp_p99 udp_jitter udp_sent udp_recv udp_lost <<< "$udp_out" || true
        fi
        if ! is_dec "${udp_p50:-}" || ! is_dec "${udp_p95:-}" || ! is_dec "${udp_p99:-}" \
            || ! is_dec "${udp_jitter:-}" || ! is_uint "${udp_sent:-}" || ! is_uint "${udp_recv:-}" \
            || ! is_uint "${udp_lost:-}"; then
            udp_p50=""
            udp_p95=""
            udp_p99=""
            udp_jitter=""
            if [ "$udp_rc" -ne 0 ]; then
                add_err "udp_probe_failed"
            else
                add_err "udp_parse_failed"
            fi
        elif [ "$udp_rc" -ne 0 ]; then
            add_err "udp_probe_failed"
        fi
    fi

    stop_ms=$(now_ms)
    client_elapsed_ms=$((stop_ms - start_ms))
    stop_client
    stop_monitor
    state=$(read_monitor_state "$dir/monitor.state")
    read -r peak_rss cpu_ticks <<< "$state" || true
    is_uint "${peak_rss:-}" || peak_rss=0
    is_uint "${cpu_ticks:-}" || cpu_ticks=0

    if [ "$ready" -eq 1 ]; then
        # Reconnect: stop already done; restart and time until new TUN + health.
        sleep 0.2
        wait_tun_gone "$ready_tun" || true
        local base2 t0 recon_ms
        base2=$(list_tun_ifaces)
        READY_TUN=""
        t0=$(now_ms)
        start_client "$arm" "$log"
        if wait_ready "$base2" "$reconnect_timeout" 1 2>"$dir/reconnect.err"; then
            recon_ms=$(( $(now_ms) - t0 ))
            reconnect_ms=$recon_ms
        else
            reason=$(tr -cd 'a-zA-Z0-9_' < "$dir/reconnect.err" | cut -c1-80)
            [ -n "$reason" ] || reason="failed"
            add_err "reconnect_${reason}"
        fi
        stop_client
    fi

    if [ "$ready" -ne 1 ]; then
        status="failed"
    elif [ -n "$ERR_ACC" ]; then
        status="partial"
    else
        status="ok"
    fi

    write_tsv_row \
        "$round" "$seq" "$arm" "$label" "$port" "$status" "$(sanitize_tsv "$ERR_ACC")" \
        "$tcp_single_bytes" "$tcp_single_s" \
        "$tcp_multi_bytes" "$tcp_multi_ms" "$tcp_multi_flows_req" "$tcp_multi_flows_ok" \
        "$udp_p50" "$udp_p95" "$udp_p99" "$udp_jitter" "$udp_sent" "$udp_recv" "$udp_lost" \
        "$peak_rss" "$cpu_ticks" "$clk_tck" "$client_elapsed_ms" "$reconnect_ms" \
        "$tunnel_verified" "$arm_binary_bytes" >> "$runs_tsv"

    printf '[round %s/%s] arm %s %s (%s, :%s): %s%s\n' \
        "$round" "$rounds" "$arm" "$label" "$seq" "$port" "$status" \
        "$([ -n "$ERR_ACC" ] && printf ' (%s)' "$ERR_ACC" || true)"
}

# ---------------------------------------------------------------------------
# Execute rounds in A/B/C order
# ---------------------------------------------------------------------------
seq_counter=0
for ((round=1; round<=rounds; round++)); do
    for arm in A B C; do
        seq_counter=$((seq_counter + 1))
        run_arm "$round" "$seq_counter" "$arm"
    done
done

cleanup
trap - EXIT INT TERM

# ---------------------------------------------------------------------------
# Emit structured JSON + Markdown summary
# ---------------------------------------------------------------------------
python3 - "$out_dir" "$runs_tsv" "$rounds" "$duration" "$flows" \
    "$http_url_safe" "$health_url_safe" "$udp_target" "$udp_count" "$udp_interval_ms" \
    "$reconnect_target" "$tun_required" "$is_root" "$unprivileged_override" "$no_tun_override" \
    "$keepalive_notes" "$sing_box_resolved" "$sing_box_bytes" \
    "$beam_client_bin" "$beam_client_bytes" "$beam_server_bin" "$beam_server_bytes" \
    "$server_host_configured" "$server_tcp_443" "$server_tcp_8443" "$client_logs" <<'PY'
import datetime
import json
import os
import statistics
import sys

(
    out_dir, runs_tsv, rounds, duration, flows, http_safe, health_safe,
    udp_target, udp_count, udp_interval_ms, reconnect_target, tun_required,
    is_root, unpriv_override, no_tun_override, keepalive_notes,
    sing_box_bin, sing_box_bytes, beam_client_bin, beam_client_bytes,
    beam_server_bin, beam_server_bytes, server_host_configured,
    server_tcp_443, server_tcp_8443, client_logs,
) = sys.argv[1:]

def to_int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None

def to_float(v):
    try:
        x = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    if x != x or x in (float("inf"), float("-inf")):
        return None
    return x

def rnd(v, digits=3):
    if v is None:
        return None
    return round(float(v), digits)

def flag(v):
    return str(v).strip() in ("1", "true", "True", "yes")

def opt_bool(v):
    s = str(v).strip()
    if s == "":
        return None
    return s == "1"

def parse_tsv(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip() != ""]
    if not lines:
        return []
    header = lines[0].split("\t")
    rows = []
    for ln in lines[1:]:
        cols = ln.split("\t")
        if len(cols) < len(header):
            cols += [""] * (len(header) - len(cols))
        rows.append(dict(zip(header, cols)))
    return rows

rows = parse_tsv(runs_tsv)
target_s = float(reconnect_target)

runs = []
for r in rows:
    single_bytes = to_int(r.get("tcp_single_bytes"))
    single_s = to_float(r.get("tcp_single_s"))
    multi_bytes = to_int(r.get("tcp_multi_bytes"))
    multi_ms = to_int(r.get("tcp_multi_ms"))
    multi_req = to_int(r.get("tcp_multi_flows_requested"))
    multi_ok = to_int(r.get("tcp_multi_flows_ok"))
    udp_p50 = to_float(r.get("udp_p50_ms"))
    udp_p95 = to_float(r.get("udp_p95_ms"))
    udp_p99 = to_float(r.get("udp_p99_ms"))
    udp_jitter = to_float(r.get("udp_jitter_ms"))
    udp_sent = to_int(r.get("udp_sent"))
    udp_recv = to_int(r.get("udp_recv"))
    udp_lost = to_int(r.get("udp_lost"))
    peak_rss = to_int(r.get("peak_rss_kib"))
    cpu_ticks = to_int(r.get("cpu_ticks"))
    clk_tck = to_int(r.get("clk_tck")) or 100
    elapsed_ms = to_int(r.get("client_elapsed_ms"))
    recon_ms = to_int(r.get("reconnect_ms"))
    binary_bytes = to_int(r.get("binary_bytes"))

    single_mbps = None
    if single_bytes is not None and single_s is not None and single_s > 0 and single_bytes > 0:
        single_mbps = single_bytes * 8.0 / (single_s * 1e6)
    multi_mbps = None
    if multi_bytes is not None and multi_ms is not None and multi_ms > 0 and multi_bytes > 0:
        multi_mbps = multi_bytes * 8.0 / ((multi_ms / 1000.0) * 1e6)
    loss_pct = None
    if udp_sent is not None and udp_sent > 0 and udp_lost is not None:
        loss_pct = udp_lost * 100.0 / udp_sent
    cpu_seconds = cpu_ticks / float(clk_tck) if cpu_ticks is not None else None
    cpu_percent = None
    if cpu_seconds is not None and elapsed_ms is not None and elapsed_ms > 0:
        cpu_percent = cpu_seconds / (elapsed_ms / 1000.0) * 100.0
    reconnect_s = recon_ms / 1000.0 if recon_ms is not None else None
    reconnect_ok = (reconnect_s <= target_s) if reconnect_s is not None else None

    errors = [e.strip() for e in r.get("errors", "").split(";") if e.strip()]
    runs.append({
        "round": to_int(r.get("round")),
        "seq": to_int(r.get("seq")),
        "arm": r.get("arm"),
        "label": r.get("label"),
        "port": to_int(r.get("port")),
        "status": r.get("status"),
        "errors": errors,
        "metrics": {
            "tcp_single_mbps": rnd(single_mbps, 3),
            "tcp_single_bytes": single_bytes,
            "tcp_single_seconds": rnd(single_s, 3),
            "tcp_multi_mbps": rnd(multi_mbps, 3),
            "tcp_multi_bytes": multi_bytes,
            "tcp_multi_seconds": rnd(multi_ms / 1000.0, 3) if multi_ms is not None else None,
            "tcp_multi_flows_requested": multi_req,
            "tcp_multi_flows_ok": multi_ok,
            "udp_p50_ms": rnd(udp_p50, 3),
            "udp_p95_ms": rnd(udp_p95, 3),
            "udp_p99_ms": rnd(udp_p99, 3),
            "udp_jitter_ms": rnd(udp_jitter, 3),
            "udp_sent": udp_sent,
            "udp_received": udp_recv,
            "udp_lost": udp_lost,
            "udp_loss_pct": rnd(loss_pct, 2),
            "peak_rss_kib": peak_rss,
            "peak_rss_mib": rnd(peak_rss / 1024.0, 2) if peak_rss is not None else None,
            "cpu_seconds": rnd(cpu_seconds, 3),
            "cpu_percent": rnd(cpu_percent, 2),
            "client_elapsed_seconds": rnd(elapsed_ms / 1000.0, 3) if elapsed_ms is not None else None,
            "reconnect_seconds": rnd(reconnect_s, 3),
            "reconnect_target_seconds": rnd(target_s, 3),
            "reconnect_ok": reconnect_ok,
            "tunnel_verified": flag(r.get("tunnel_verified", "0")),
            "binary_bytes": binary_bytes,
        },
    })

def stats(values, digits=3):
    vals = [v for v in values if v is not None]
    if not vals:
        return {"n": 0, "median": None, "mean": None, "min": None, "max": None}
    return {
        "n": len(vals),
        "median": rnd(statistics.median(vals), digits),
        "mean": rnd(statistics.fmean(vals), digits),
        "min": rnd(min(vals), digits),
        "max": rnd(max(vals), digits),
    }

metric_paths = [
    ("tcp_single_mbps", "tcp_single_mbps"),
    ("tcp_multi_mbps", "tcp_multi_mbps"),
    ("udp_p50_ms", "udp_p50_ms"),
    ("udp_p95_ms", "udp_p95_ms"),
    ("udp_p99_ms", "udp_p99_ms"),
    ("udp_jitter_ms", "udp_jitter_ms"),
    ("udp_loss_pct", "udp_loss_pct"),
    ("peak_rss_kib", "peak_rss_kib"),
    ("cpu_percent", "cpu_percent"),
    ("reconnect_seconds", "reconnect_seconds"),
]

arm_summary = {}
for arm in ("A", "B", "C"):
    arm_runs = [r for r in runs if r["arm"] == arm]
    metrics = {}
    for key, path in metric_paths:
        metrics[key] = stats([r["metrics"].get(path) for r in arm_runs])
    measured_recon = [r for r in arm_runs if r["metrics"]["reconnect_seconds"] is not None]
    recon_pass = [r for r in measured_recon if r["metrics"]["reconnect_ok"] is True]
    arm_summary[arm] = {
        "runs_total": len(arm_runs),
        "runs_ok": sum(1 for r in arm_runs if r["status"] == "ok"),
        "runs_partial": sum(1 for r in arm_runs if r["status"] == "partial"),
        "runs_failed": sum(1 for r in arm_runs if r["status"] == "failed"),
        "metrics": metrics,
        "reconnect_pass": len(recon_pass),
        "reconnect_measured": len(measured_recon),
    }

sing_sz = to_int(sing_box_bytes)
beam_client_sz = to_int(beam_client_bytes)
beam_server_sz = to_int(beam_server_bytes)

arms_meta = {
    "A": {
        "label": "stock sing-box",
        "server_port": 443,
        "client_binary": sing_box_bin or None,
        "client_binary_bytes": sing_sz,
        "server_binary": "shared sing-box binary" if sing_sz is not None else None,
        "server_binary_bytes": sing_sz,
    },
    "B": {
        "label": "Beam v1",
        "server_port": 443,
        "client_binary": beam_client_bin or None,
        "client_binary_bytes": beam_client_sz,
        "server_binary": beam_server_bin or None,
        "server_binary_bytes": beam_server_sz,
    },
    "C": {
        "label": "Beam v2",
        "server_port": 8443,
        "client_binary": beam_client_bin or None,
        "client_binary_bytes": beam_client_sz,
        "server_binary": beam_server_bin or None,
        "server_binary_bytes": beam_server_sz,
    },
}

notes = [
    "A and B both use server port 443; this harness is client-side only. Use separate server hosts/IPs for A and B or an operator-controlled server switch between arms.",
    "Order is A/B/C repeated per round; default 3 rounds = 9 runs. All failed or partial runs are retained in the summary.",
    "Peak RSS is /proc/<pid>/status VmHWM and CPU is /proc/<pid>/stat utime+stime for the client process only; server load is not captured.",
    "Reconnect is measured as time from client restart to new TUN interface plus HTTP health success; target is <= reconnect_target seconds (expected 3-5s).",
    "TCP throughput uses bounded curl transfers through the full TUN; UDP metrics use DNS queries through the tunnel with linear-interpolated percentiles and mean absolute consecutive RTT difference as jitter.",
    "Client stdout/stderr is discarded unless --client-logs is set; config contents and traffic are never read or captured; URLs are reported with path/query/userinfo redacted.",
    "No GitHub Actions workflow is dispatched by this script; the retired lab-hosted.yml is never used.",
]
if unpriv_override:
    notes.append("BENCH_ALLOW_UNPRIVILEGED=1 was set: root check bypassed; results may not reflect full-TUN behavior.")
if no_tun_override:
    notes.append("BENCH_ALLOW_NO_TUN=1 was set: TUN detection requirement bypassed; tunnel verification is unverified.")

doc = {
    "schema": "beam-bench-3way/v1",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "config": {
        "rounds": int(rounds),
        "order_per_round": ["A", "B", "C"],
        "order": "A/B/C repeated per round",
        "tcp_duration_seconds": int(duration),
        "tcp_multi_flows": int(flows),
        "http_url": http_safe,
        "health_url": health_safe,
        "udp_target": udp_target,
        "udp_count": int(udp_count),
        "udp_interval_ms": int(udp_interval_ms),
        "reconnect_target_seconds": rnd(target_s, 3),
        "tun_required": flag(tun_required),
        "privileged": flag(is_root),
        "unprivileged_override": flag(unpriv_override),
        "no_tun_override": flag(no_tun_override),
        "client_logs": flag(client_logs),
        "server_preflight": {
            "host_configured": flag(server_host_configured),
            "tcp_443_ok": opt_bool(server_tcp_443),
            "tcp_8443_ok": opt_bool(server_tcp_8443),
        },
    },
    "arms": arms_meta,
    "binary_sizes": {
        "sing_box_bytes": sing_sz,
        "beam_client_bytes": beam_client_sz,
        "beam_server_bytes": beam_server_sz,
    },
    "runs": runs,
    "summary": arm_summary,
    "screen_off_keepalive": {
        "automated": False,
        "notes": keepalive_notes,
        "checklist": [
            "Android: connect client, turn screen off (power button or adb keyevent 26), wait 10 minutes, wake, and verify traffic resumes.",
            "Record whether the VpnService survives Doze/battery optimization and note any reconnect time (3-5s target).",
            "Windows/Linux: lock screen or suspend 5-10 minutes, wake, verify tunnel and reconnect time.",
            "Record observations manually; never include account IDs, keys, UUIDs, or server addresses.",
        ],
    },
    "notes": notes,
}

with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, allow_nan=False)
    f.write("\n")

def fmt_num(v, digits=2):
    if v is None:
        return "n/a"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        s = ("%." + str(digits) + "f") % v
        if "." in s:
            s = s.rstrip("0").rstrip(".")
        return s
    return str(v)

def fmt_size(v):
    if v is None:
        return "n/a"
    if v >= 1024 * 1024:
        return "%.2f MiB (%d B)" % (v / (1024.0 * 1024.0), v)
    if v >= 1024:
        return "%.1f KiB (%d B)" % (v / 1024.0, v)
    return "%d B" % v

def fmt_stat(stat_obj, digits=2):
    if not stat_obj or stat_obj.get("n", 0) == 0:
        return "n/a"
    med = fmt_num(stat_obj["median"], digits)
    lo = fmt_num(stat_obj["min"], digits)
    hi = fmt_num(stat_obj["max"], digits)
    if lo == hi:
        return med
    return "%s (%s..%s)" % (med, lo, hi)

md = []
md.append("# 3-Way Benchmark Summary: stock sing-box vs Beam v1 vs Beam v2")
md.append("")
md.append("- Generated (UTC): %s" % doc["generated_at_utc"])
md.append("- Order: A/B/C repeated per round; rounds: %s; total runs: %s" % (rounds, len(runs)))
md.append("- TCP test: %ss per flow; multi-flow count: %s" % (duration, flows))
md.append("- HTTP target: `%s` (path/query redacted)" % http_safe)
md.append("- Health URL: `%s` (path/query redacted)" % health_safe)
md.append("- UDP DNS probe: `%s`; count %s; interval %sms" % (udp_target, udp_count, udp_interval_ms))
md.append("- Reconnect target: <= %ss (expected 3-5s)" % reconnect_target)
md.append("- TUN required: %s; privileged: %s; client logs kept: %s" % (
    "yes" if flag(tun_required) else "no",
    "yes" if flag(is_root) else "no",
    "yes" if flag(client_logs) else "no",
))
md.append("")
md.append("## Arms, ports, and binary sizes")
md.append("")
md.append("| Arm | Role | Server port | Client binary | Client size | Server binary | Server size |")
md.append("|---|---|---:|---|---:|---|---:|")
for arm in ("A", "B", "C"):
    a = arms_meta[arm]
    md.append("| %s | %s | %s | `%s` | %s | `%s` | %s |" % (
        arm, a["label"], a["server_port"],
        a["client_binary"] or "n/a", fmt_size(a["client_binary_bytes"]),
        a["server_binary"] or "n/a", fmt_size(a["server_binary_bytes"]),
    ))
md.append("")
md.append("Note: Beam v1 and Beam v2 share the same client and server binaries; v2 uses the side-by-side listener on port 8443. A and B both require server port 443, so use separate server hosts/IPs or an operator-controlled server switch outside this harness.")
md.append("")
md.append("## Aggregate metrics (median, min..max across runs)")
md.append("")
md.append("| Metric | A: stock sing-box | B: Beam v1 | C: Beam v2 |")
md.append("|---|---|---|---|")
def s_cell(arm, key, digits=2):
    return fmt_stat(arm_summary[arm]["metrics"][key], digits)
md.append("| Runs (ok / partial / failed) | %d / %d / %d | %d / %d / %d | %d / %d / %d |" % (
    arm_summary["A"]["runs_ok"], arm_summary["A"]["runs_partial"], arm_summary["A"]["runs_failed"],
    arm_summary["B"]["runs_ok"], arm_summary["B"]["runs_partial"], arm_summary["B"]["runs_failed"],
    arm_summary["C"]["runs_ok"], arm_summary["C"]["runs_partial"], arm_summary["C"]["runs_failed"],
))
md.append("| TCP single-flow Mbps | %s | %s | %s |" % (
    s_cell("A", "tcp_single_mbps"), s_cell("B", "tcp_single_mbps"), s_cell("C", "tcp_single_mbps")))
md.append("| TCP multi-flow Mbps | %s | %s | %s |" % (
    s_cell("A", "tcp_multi_mbps"), s_cell("B", "tcp_multi_mbps"), s_cell("C", "tcp_multi_mbps")))
md.append("| UDP RTT p50 ms | %s | %s | %s |" % (
    s_cell("A", "udp_p50_ms"), s_cell("B", "udp_p50_ms"), s_cell("C", "udp_p50_ms")))
md.append("| UDP RTT p95 ms | %s | %s | %s |" % (
    s_cell("A", "udp_p95_ms"), s_cell("B", "udp_p95_ms"), s_cell("C", "udp_p95_ms")))
md.append("| UDP RTT p99 ms | %s | %s | %s |" % (
    s_cell("A", "udp_p99_ms"), s_cell("B", "udp_p99_ms"), s_cell("C", "udp_p99_ms")))
md.append("| UDP jitter ms (mean abs delta) | %s | %s | %s |" % (
    s_cell("A", "udp_jitter_ms"), s_cell("B", "udp_jitter_ms"), s_cell("C", "udp_jitter_ms")))
md.append("| UDP loss %% | %s | %s | %s |" % (
    s_cell("A", "udp_loss_pct"), s_cell("B", "udp_loss_pct"), s_cell("C", "udp_loss_pct")))
md.append("| Peak RSS KiB (client) | %s | %s | %s |" % (
    s_cell("A", "peak_rss_kib", 0), s_cell("B", "peak_rss_kib", 0), s_cell("C", "peak_rss_kib", 0)))
md.append("| CPU %% (client, lifetime avg) | %s | %s | %s |" % (
    s_cell("A", "cpu_percent"), s_cell("B", "cpu_percent"), s_cell("C", "cpu_percent")))
md.append("| Reconnect seconds | %s | %s | %s |" % (
    s_cell("A", "reconnect_seconds"), s_cell("B", "reconnect_seconds"), s_cell("C", "reconnect_seconds")))
md.append("| Reconnect <= target | %d/%d | %d/%d | %d/%d |" % (
    arm_summary["A"]["reconnect_pass"], arm_summary["A"]["reconnect_measured"],
    arm_summary["B"]["reconnect_pass"], arm_summary["B"]["reconnect_measured"],
    arm_summary["C"]["reconnect_pass"], arm_summary["C"]["reconnect_measured"],
))
md.append("")
md.append("## Per-run results")
md.append("")
md.append("| Round | Seq | Arm | Port | Status | TCP 1 Mbps | TCP multi Mbps | UDP p50/p95/p99 ms | Jitter ms | RSS KiB | CPU % | Reconnect s | Errors |")
md.append("|---:|---:|---|---:|---|---:|---:|---|---:|---:|---:|---:|---|")
def cell(v, digits=2):
    return fmt_num(v, digits) if v is not None else "n/a"
for r in runs:
    m = r["metrics"]
    udp_combo = "n/a"
    if m["udp_p50_ms"] is not None:
        udp_combo = "%s / %s / %s" % (cell(m["udp_p50_ms"]), cell(m["udp_p95_ms"]), cell(m["udp_p99_ms"]))
    md.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
        r["round"], r["seq"], r["arm"], r["port"], r["status"],
        cell(m["tcp_single_mbps"], 2), cell(m["tcp_multi_mbps"], 2), udp_combo,
        cell(m["udp_jitter_ms"], 2), cell(m["peak_rss_kib"], 0),
        cell(m["cpu_percent"], 2), cell(m["reconnect_seconds"], 2),
        "; ".join(r["errors"]) if r["errors"] else "",
    ))
md.append("")
md.append("## Screen-off keepalive (manual notes only)")
md.append("")
md.append("Not automated by this harness. Notes: %s" % keepalive_notes)
md.append("")
for item in doc["screen_off_keepalive"]["checklist"]:
    md.append("- %s" % item)
md.append("")
md.append("## Method and caveats")
md.append("")
for n in notes:
    md.append("- %s" % n)
md.append("")

with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md))

print("wrote %s and %s" % (
    os.path.join(out_dir, "summary.json"),
    os.path.join(out_dir, "summary.md"),
))
PY
summary_rc=$?
if [ "$summary_rc" -ne 0 ]; then
    fail "failed to generate summary.json/summary.md (python rc=$summary_rc)"
fi

printf 'benchmark complete: %s/summary.json and %s/summary.md\n' "$out_dir" "$out_dir"
