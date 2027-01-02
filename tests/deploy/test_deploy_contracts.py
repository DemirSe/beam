#!/usr/bin/env python3
"""Contract tests for the general systemd deploy units, host firewall, and
client docs.

These tests verify the restart/liveness invariants of `deploy/beam.service`
and `deploy/beam-liveness.timer`, the inbound policy of
`deploy/beam-hardening.nft`, plus the documented Linux client pins.
No network, root, or host service is needed.
"""

import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
FIREWALL = DEPLOY / "beam-hardening.nft"
# Kernel default ephemeral range. beam's v2 UDP session sockets do not filter
# the reply source (full-cone parity), so admitting this range inbound lets a
# third party inject into a live client flow (#261).
EPHEMERAL = (32768, 60999)
CLIENT_DOC = ROOT / "docs" / "CLIENT.md"
TRAY_README = ROOT / "clients" / "linux-tray" / "README.md"
CLIENT_CONFIG = ROOT / "config.client.example.toml"

# The native client's sandbox block. The opt-in ctrld helpers must not weaken it.
CLIENT_SANDBOX = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "RestrictNamespaces": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "SystemCallArchitectures": "native",
    "MemoryDenyWriteExecute": "yes",
}


def unit_settings(path):
    """Parses a systemd unit file into `{(section, key): value}` (last wins)."""
    return {k: v[-1] for k, v in unit_settings_all(path).items()}


def unit_settings_all(path):
    """Parses a systemd unit file into `{(section, key): [values...]}`."""
    section = None
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            values.setdefault((section, key), []).append(value.strip())
    return values


def parse_seconds(value):
    value = value.strip()
    for suffix, factor in (("ms", 0.001), ("min", 60), ("h", 3600), ("m", 60), ("s", 1)):
        if value.endswith(suffix):
            return float(value[: -len(suffix)]) * factor
    return float(value)


def config_values(text):
    """Parses the top-level TOML sections used by the tests into a dict."""
    section = None
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            values[(section, key.strip())] = value.strip()
    return values


MAX_RECOVERY_SECONDS = 120


class RestartPolicyTest(unittest.TestCase):
    """A crash must recover, and a persistent failure must stay bounded.

    `RestartSteps=` and `RestartMaxDelaySec=` (systemd 254+; Debian 13 and
    AlmaLinux 10 ship 257) grow the restart delay geometrically to a cap inside
    a fixed-window start limit so automatic recovery never hits start-limit-hit.
    """

    def settings(self, path):
        return unit_settings(path)

    def unit(self):
        return self.settings(DEPLOY / "beam.service")

    def service(self, key):
        unit = self.unit()
        self.assertIn(("Service", key), unit, f"beam.service has no [Service] {key}=")
        return unit[("Service", key)]

    def limit(self, key):
        unit = self.unit()
        self.assertIn(("Unit", key), unit, f"beam.service has no [Unit] {key}=")
        return unit[("Unit", key)]

    def delays(self):
        """The restart intervals systemd will use, in order."""
        base = parse_seconds(self.service("RestartSec"))
        steps = int(self.service("RestartSteps"))
        cap = parse_seconds(self.service("RestartMaxDelaySec"))
        self.assertGreater(base, 0, "backoff needs a non-zero RestartSec")
        self.assertGreater(steps, 0, "no steps means no backoff")
        ratio = (cap / base) ** (1 / steps)
        return [base * ratio**step for step in range(steps)] + [cap]

    def test_a_crash_restarts_and_the_backoff_is_active(self):
        self.assertEqual(self.service("Restart"), "always")
        base = parse_seconds(self.service("RestartSec"))
        self.assertGreater(base, 0, "backoff needs a non-zero RestartSec")
        self.assertGreater(
            int(self.service("RestartSteps")), 0, "no steps means no backoff"
        )
        cap = parse_seconds(self.service("RestartMaxDelaySec"))
        self.assertGreater(
            cap, base, "systemd resets RestartSec= to RestartMaxDelaySec="
        )

    def test_the_delay_grows_and_stays_bounded(self):
        delays = self.delays()
        self.assertEqual(delays, sorted(delays), "the delay must not shrink")
        self.assertGreater(delays[-1], delays[0], "the delay never grows")
        self.assertLessEqual(
            delays[-1],
            MAX_RECOVERY_SECONDS,
            "a fixed unit must come back without an operator waiting",
        )

    def test_automatic_starts_cannot_hit_the_start_limit(self):
        interval = parse_seconds(self.limit("StartLimitIntervalSec"))
        burst = int(self.limit("StartLimitBurst"))
        self.assertGreater(interval, 0, "a zero interval disables the limit")
        self.assertGreater(burst, 1)

        # systemd opens one window at the first start and refuses a start once
        # the window holds more than `burst` of them. Count what fits.
        starts, elapsed = 1, 0.0
        delays = self.delays()
        for _ in range(burst + 2):
            elapsed += delays[min(starts - 1, len(delays) - 1)]
            if elapsed > interval:
                break
            starts += 1
        self.assertLessEqual(
            starts,
            burst,
            f"{starts} starts fit in {interval:.0f} s with a {burst} start "
            "limit, so a broken unit would end in start-limit-hit and need an "
            "operator",
        )

    def test_the_window_covers_the_slowest_start(self):
        interval = parse_seconds(self.limit("StartLimitIntervalSec"))
        burst = int(self.limit("StartLimitBurst"))
        period = parse_seconds(self.service("TimeoutStartSec"))
        period += parse_seconds(self.service("RestartSec"))
        # A shorter window lets old attempts age out before the burst is
        # reached, so the slowest allowed start would loop forever.
        self.assertGreaterEqual(interval, (burst - 1) * period)

    def test_every_restarting_unit_is_bounded(self):
        for path in sorted(DEPLOY.glob("*.service")):
            unit = self.settings(path)
            if unit.get(("Service", "Restart"), "no") == "no":
                continue
            with self.subTest(unit=path.name):
                self.assertIn(("Unit", "StartLimitIntervalSec"), unit)
                self.assertIn(("Unit", "StartLimitBurst"), unit)
                interval = parse_seconds(
                    unit[("Unit", "StartLimitIntervalSec")]
                )
                self.assertGreater(interval, 0)
                self.assertGreater(int(unit[("Unit", "StartLimitBurst")]), 0)

    def test_liveness_retry_clears_the_limit_window(self):
        interval = parse_seconds(self.unit()[("Unit", "StartLimitIntervalSec")])
        timer = (DEPLOY / "beam-liveness.timer").read_text()
        self.assertIn("OnUnitActiveSec=5min", timer)
        limit = re.search(
            r"^LIMIT = (\d+)$",
            (DEPLOY / "liveness-check.py").read_text(),
            re.MULTILINE,
        )
        self.assertIsNotNone(limit, "liveness-check.py has no LIMIT")
        # systemd refuses a start until the window clears, so the timer's
        # retry must land after it.
        self.assertGreater(int(limit.group(1)) * 5 * 60, interval)


class HostFirewallTest(unittest.TestCase):
    """The inbound policy admits only host-started flows and counting rules."""

    def lines(self):
        return FIREWALL.read_text().splitlines()

    def rules(self):
        """The rule lines only: no comments, no table/chain wrapper."""
        rules = []
        for line in self.lines():
            rule = line.strip()
            if not rule or rule.startswith("#"):
                continue
            if rule.startswith(("table ", "delete table", "chain ", "type ", "}")):
                continue
            rules.append(rule)
        return rules

    def port_ranges(self, rule):
        """Every port or `lo-hi` that a rule names after its dport match."""
        match = re.search(r"\bdport\b(.*)", rule.split("comment", 1)[0])
        if match is None:
            return []
        ranges = []
        for token in re.findall(r"\d+(?:-\d+)?", match.group(1)):
            low, _, high = token.partition("-")
            ranges.append((int(low), int(high or low)))
        return ranges

    def test_no_inbound_datagram_reaches_the_ephemeral_range(self):
        rules = self.rules()
        self.assertTrue(rules, "beam-hardening.nft has no rules")
        for rule in rules:
            with self.subTest(rule=rule):
                # No inbound UDP allow without conntrack state: a client
                # datagram makes the host send first, so every reply is an
                # established flow. A rule that accepts UDP and carries no
                # dport and no state is the injection hole from #261.
                accepts_udp = (
                    "udp" in rule or "l4proto udp" in rule
                ) and "accept" in rule
                carries_state = "established" in rule or "related" in rule
                self.assertFalse(
                    accepts_udp and not carries_state and "dport" not in rule,
                    f"rule accepts unclassified inbound UDP: {rule}",
                )
                for low, high in self.port_ranges(rule):
                    overlaps = low <= EPHEMERAL[1] and high >= EPHEMERAL[0]
                    self.assertFalse(
                        overlaps and "accept" in rule,
                        f"rule accepts the ephemeral range {EPHEMERAL}: {rule}",
                    )

    def test_established_replies_pass_before_the_policy_drops(self):
        lines = [line.strip() for line in self.lines()]
        header = next(i for i, line in enumerate(lines) if line.startswith("type "))
        self.assertIn("policy drop", lines[header])
        established = next(
            i for i, line in enumerate(lines) if "ct state established,related" in line
        )
        self.assertIn("accept", lines[established])
        close = max(i for i, line in enumerate(lines) if line == "}")
        self.assertGreater(established, header, "the accept rule is outside the chain")
        self.assertLess(
            established, close, "the accept rule is after the closing brace"
        )
        drops = [
            i
            for i, line in enumerate(lines)
            if i != header and re.search(r"\bdrop\b", line.split("comment", 1)[0])
        ]
        self.assertTrue(drops, "no drop rule exists, so the policy is untested")
        self.assertLess(established, drops[0])

    def test_every_rule_is_counted(self):
        for rule in self.rules():
            with self.subTest(rule=rule):
                self.assertIn(
                    "counter",
                    rule,
                    "a rule without a counter hides traffic in an incident (O7)",
                )

    def test_the_reload_is_idempotent(self):
        # `nft -f` appends to an existing chain, so a reload without the delete
        # duplicates every rule and leaves a removed rule alive.
        text = FIREWALL.read_text()
        self.assertIn("\ntable inet beam_hardening\n", text)
        self.assertIn("\ndelete table inet beam_hardening\n", text)

    @unittest.skipUnless(
        shutil.which("nft") and shutil.which("unshare"),
        "nft or unshare is missing, so the ruleset check is text level only",
    )
    def test_the_rendered_ruleset_is_valid(self):
        # `nft -c` needs a netlink cache, which a rootless run cannot open.
        # A private user and network namespace supplies one, so this stays a
        # rootless check that still parses and validates against the kernel.
        result = subprocess.run(
            ["unshare", "-rn", "nft", "-c", "-f", str(FIREWALL)],
            capture_output=True,
            text=True,
        )
        if "Operation not permitted" in result.stderr:
            self.skipTest("user namespaces are disabled; only text checks ran")
        self.assertEqual(result.returncode, 0, result.stderr)


class ServerUnitProcTest(unittest.TestCase):
    """beam reports the host listen-backlog cap, so it must read /proc/sys."""

    def test_the_unit_keeps_proc_sys_readable(self):
        # crates/beam-sys reads /proc/sys/net/core/somaxconn to report the cap
        # that actually clamps listen_backlog. `ProcSubset=pid` mounts /proc
        # with subset=pid, so the read fails with ENOENT and --check plus the
        # startup log always say "unreadable".
        sysctl_read = (ROOT / "crates" / "beam-sys" / "src" / "lib.rs").read_text()
        self.assertIn("/proc/sys/net/core/somaxconn", sysctl_read)

        unit = unit_settings(DEPLOY / "beam.service")
        self.assertNotEqual(
            unit.get(("Service", "ProcSubset"), ""),
            "pid",
            "ProcSubset=pid hides the /proc/sys/net/core/somaxconn that "
            "crates/beam-sys reads, so the host cap is always unreadable",
        )
        # The rest of the /proc hardening stays: other processes stay hidden
        # and kernel tunables stay read-only.
        self.assertEqual(unit[("Service", "ProtectProc")], "invisible")
        self.assertEqual(unit[("Service", "ProtectKernelTunables")], "yes")


class NativeClientUnitTest(unittest.TestCase):
    """`deploy/beam-client.service` must keep its device access and sandbox."""

    def unit(self):
        return unit_settings(DEPLOY / "beam-client.service")

    def test_tun_access_is_the_only_granted_device(self):
        unit = self.unit()
        self.assertEqual(unit[("Service", "DevicePolicy")], "closed")
        self.assertEqual(unit[("Service", "DeviceAllow")], "/dev/net/tun rw")
        self.assertEqual(unit[("Service", "CapabilityBoundingSet")], "CAP_NET_ADMIN")
        self.assertEqual(unit[("Service", "AmbientCapabilities")], "CAP_NET_ADMIN")

    def test_runtime_directory_matches_the_coded_state_paths(self):
        unit = self.unit()
        self.assertEqual(unit[("Service", "RuntimeDirectory")], "beam-client")
        source = (ROOT / "crates/beam-client/src/linux_tun.rs").read_text()
        self.assertIn('/run/beam-client/routes.state', source)
        source = (ROOT / "crates/beam-client/src/health.rs").read_text()
        self.assertIn('/run/beam-client/status', source)

    def test_check_and_cleanup_run_around_the_service(self):
        all_settings = unit_settings_all(DEPLOY / "beam-client.service")
        exec_start = all_settings[("Service", "ExecStart")]
        exec_pre = all_settings[("Service", "ExecStartPre")]
        exec_stop_post = all_settings[("Service", "ExecStopPost")]
        self.assertEqual(len(exec_start), 1)
        self.assertTrue(
            any("--check -c /etc/beam/client.toml" in cmd for cmd in exec_pre)
        )
        self.assertIn("-c /etc/beam/client.toml", exec_start[0])
        self.assertEqual(exec_start[0].split()[0], exec_pre[0].split()[0])
        self.assertTrue(
            any("--cleanup-routes" in cmd for cmd in exec_stop_post)
        )

    def test_memory_and_descriptor_bounds_are_explicit(self):
        unit = self.unit()
        self.assertEqual(unit[("Service", "MemoryHigh")], "384M")
        self.assertEqual(unit[("Service", "MemoryMax")], "512M")
        self.assertEqual(unit[("Service", "LimitNOFILE")], "65536")
        self.assertEqual(unit[("Service", "OOMPolicy")], "stop")
        self.assertEqual(unit[("Service", "Restart")], "always")
        self.assertGreater(int(unit[("Unit", "StartLimitBurst")]), 1)
        self.assertGreater(parse_seconds(unit[("Unit", "StartLimitIntervalSec")]), 0)

    def test_sandbox_directives_are_present(self):
        unit = self.unit()
        for key, value in CLIENT_SANDBOX.items():
            self.assertEqual(unit[("Service", key)], value, key)
        self.assertIn("@system-service", unit[("Service", "SystemCallFilter")])
        families = unit[("Service", "RestrictAddressFamilies")].split()
        # TUN, netlink route watching, and loopback control all need a family.
        for family in ("AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"):
            self.assertIn(family, families)

    def test_ctrld_helpers_stay_opt_in(self):
        """The root helpers need a manual choice, so both lines stay comments."""
        path = DEPLOY / "beam-client.service"
        lines = [line.strip() for line in path.read_text().splitlines()]
        self.assertIn("# ExecStartPost=+/usr/local/libexec/beam-helper ctrld-off", lines)
        self.assertIn("# ExecStopPost=+/usr/local/libexec/beam-helper dns-off", lines)
        for line in lines:
            self.assertFalse(
                line.startswith("ExecStartPost=+") or line.startswith("ExecStopPost=+"),
                f"the ctrld helper hangs off the sandbox and must stay opt-in: {line}",
            )
        # Only the route cleanup may run after the service, and the sandbox that
        # would be bypassed by an uncommented `+` line is still the same.
        all_settings = unit_settings_all(path)
        self.assertNotIn(("Service", "ExecStartPost"), all_settings)
        self.assertEqual(len(all_settings[("Service", "ExecStopPost")]), 1)
        unit = unit_settings(path)
        for key, value in CLIENT_SANDBOX.items():
            self.assertEqual(unit[("Service", key)], value, key)

    def test_helper_reloads_resolved_without_blocking(self):
        """ExecStartPost/ExecStopPost must not wait on the systemctl job queue.

        beam-helper's ctrld-off/dns-off run inside beam-client's own
        start/stop job; a blocking `systemctl reload` there can deadlock
        the restart (ExecStopPost timeout, child killed). The reload must
        queue with --no-block instead of waiting for job completion.
        """
        source = (ROOT / "clients/linux-tray/helper.c").read_text()
        match = re.search(
            r"static int reload_resolved\(void\)\s*\{(.*?)\n\}", source, re.DOTALL
        )
        self.assertIsNotNone(match, "reload_resolved not found in helper.c")
        body = match.group(1)
        self.assertIn('"--no-block"', body)
        self.assertLess(body.index('"--no-block"'), body.index('"reload"'))

    def test_config_example_parity_with_the_unit(self):
        unit = self.unit()
        cfg = config_values(CLIENT_CONFIG.read_text())
        tun_name = cfg[("tun", "name")].strip('"')
        self.assertEqual(tun_name, "beamtun0")
        self.assertTrue(unit[("Service", "ExecStart")].endswith("/beam-client -c /etc/beam/client.toml"))

        for section in ("tun", "dns", "limits", "log"):
            self.assertTrue(
                any(name == section for name, _ in cfg),
                f"{section} section missing from the example config",
            )
        self.assertIn((None, "v2_link"), cfg, "v2_link missing from the example config")
        self.assertIn("beam2://", cfg[(None, "v2_link")])
        self.assertFalse(
            any(name == "server" for name, _ in cfg),
            "v1 [server] section must not be in the example config",
        )

        mtu = int(cfg[("tun", "mtu")])
        self.assertGreaterEqual(mtu, 576)
        self.assertLessEqual(mtu, 9000)

        # The example's TCP socket budget must fit inside the unit's MemoryMax.
        # Mirrors `derive_tcp_socket_buffer_bytes` in `crates/beam-client/src/config.rs`.
        connections = int(cfg[("limits", "max_tcp_connections")])
        self.assertLessEqual(connections, 4096)
        per_direction = min(
            max((256 * 1024 * 1024) // (2 * max(connections, 1)), 64 * 1024),
            4 * 1024 * 1024,
        )
        budget_mib = 2 * connections * per_direction // (1024 * 1024)
        memory_max_mib = int(unit[("Service", "MemoryMax")].rstrip("M"))
        self.assertLessEqual(budget_mib, memory_max_mib)

    def test_bypass_domains_are_not_in_the_example(self):
        text = CLIENT_CONFIG.read_text()
        self.assertNotIn("bypass.domains", text)
        self.assertNotIn("domains = []", text)


class ClientInstallPathTest(unittest.TestCase):
    """The Linux tray installer must use the single native beam-client unit."""

    def test_installer_uses_native_unit_and_has_no_legacy(self):
        native = unit_settings_all(DEPLOY / "beam-client.service")
        exec_start = native[("Service", "ExecStart")]
        self.assertEqual(len(exec_start), 1)
        self.assertTrue(exec_start[0].startswith("/usr/local/bin/beam-client"))
        installer = (ROOT / "clients/linux-tray/install.sh").read_text()
        self.assertIn("deploy/beam-client.service", installer)
        self.assertIn("/etc/systemd/system/beam-client.service", installer)
        self.assertIn("/etc/beam/client.toml", installer)
        for legacy in ("libcronet.so", "sbtun0", "99-beam.conf", "config.json"):
            self.assertNotIn(legacy, installer, f"legacy token left in install.sh: {legacy}")

    def test_tray_docs_describe_native_install_only(self):
        tray = " ".join(TRAY_README.read_text().split()).lower()
        for token in ("beamtun0", "client.toml", "beam-client", "--uninstall"):
            self.assertIn(token, tray, token)
        for legacy in ("sbtun0", "config-policy.py", "99-beam.conf"):
            self.assertNotIn(legacy, tray, f"legacy token left in linux-tray/README.md: {legacy}")


class LinuxClientDocsTest(unittest.TestCase):
    """The Linux client inputs and DNS limits must stay documented as tested."""

    def section(self):
        client = CLIENT_DOC.read_text()
        return client.split("## Linux tray and DNS switch", 1)[1].split(
            "## Mobile profile", 1
        )[0]

    def test_client_inputs_are_documented(self):
        section = self.section()
        for token in ("CONFIG_SRC", "BEAM_CLIENT_BIN", "INSTALL_USER", "client.toml", "beamtun0"):
            self.assertIn(token, section, token)
        for legacy in ("CORE_DIR", "libcronet.so", "sbtun0", "99-beam.conf"):
            self.assertNotIn(legacy, section, f"legacy token left in CLIENT.md: {legacy}")


class ServerInstallerContractTest(unittest.TestCase):
    """Installer security gates and Makefile test-script wiring must not regress."""

    def test_makefile_runs_installer_and_bundle_integrity_suites(self):
        makefile = (ROOT / "Makefile").read_text()
        self.assertIn("tests/deploy/test_beam_install.sh", makefile)
        self.assertIn("tests/deploy/test_bundle_integrity.sh", makefile)

    def test_installer_keeps_sample_identity_bundle_and_mawk_guards(self):
        installer = (DEPLOY / "beam-install.sh").read_text()
        for token in (
            "reject_sample_identity",
            "--allow-sample-identity",
            "verify_staged_sums",
            "STAGED_MEMBERS",
            r"\\x[0-9A-Fa-f]{2}",
            "chmod u+x",
        ):
            self.assertIn(token, installer, f"missing installer guard: {token}")
        # mawk (default on Debian/Ubuntu) rejects `{N}` interval quantifiers in awk regexes.
        awk_blocks = re.findall(r"\bawk\b[^\n]*'([^']*)'", installer, re.DOTALL)
        self.assertTrue(awk_blocks, "expected awk manifest checks in beam-install.sh")
        for block in awk_blocks:
            self.assertNotRegex(block, r"\{[0-9]+,?[0-9]*\}", "mawk-incompatible awk interval")

    def test_apply_config_is_a_documented_installer_verb(self):
        installer = (DEPLOY / "beam-install.sh").read_text()
        self.assertIn("apply-config", installer)
        match = re.search(
            r"^usage\(\) \{(.*?)^\}", installer, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(match, "usage() block not found in beam-install.sh")
        self.assertIn("apply-config", match.group(1))
        self.assertIn("apply-config <config>", match.group(1))
        self.assertIn("--allow-sample-identity", match.group(1))
        deploy = (ROOT / "docs" / "DEPLOY.md").read_text()
        self.assertIn("Change the configuration without a release", deploy)
        section = deploy.split(
            "## Change the configuration without a release", 1
        )[1].split("\n## ", 1)[0]
        # Whitespace-normalized: the guide wraps prose at a fixed width.
        section = " ".join(section.split())
        for phrase in (
            "private staging directory",
            "rejects the published sample identity on that private copy",
            "`config.toml.new` beside the live config, with mode `0640` and owner `root:beam`",
            "as root and as user `beam`",
            "atomically renames `config.toml.new` over the live config",
            "proves five seconds of active state with `NRestarts=0`",
            "Only after a successful apply does it prune the config backups",
            "Rollback runs when the restart fails, the readiness check fails, the timer does not restart",
        ):
            self.assertIn(phrase, section, phrase)

    def test_apply_config_manages_only_the_live_config(self):
        installer = (DEPLOY / "beam-install.sh").read_text()
        match = re.search(
            r"^apply_config\(\) \{(.*?)^\}", installer, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(match, "apply_config() not found in beam-install.sh")
        body = match.group(1)
        for token in (
            'MANAGED=("$INSTALL_CONFIG")',
            "BIN=\"$INSTALL_BIN\"",
            "reject_sample_identity",
            "run_check",
            "runuser -u beam",
            "backup",
            "promote",
            "wait_ready",
            "fail_rollback",
            "prune_backups",
            "WAS_TIMER_ENABLED",
        ):
            self.assertIn(token, body, f"missing apply_config contract: {token}")
        # apply-config must never chmod the installed binary it validates
        # with, or anything outside its private staging copy. The only
        # chmods allowed are the staging directory and the staged copy;
        # any other chmod — including inline `; chmod` / `&& chmod` / `|| chmod`
        # — fails here. Comments and quoted strings (e.g. "chmod 600" in die
        # messages) are stripped before scanning command positions.
        allowed_chmods = {
            'chmod 0700 "$WORK"',
            'chmod 0600 "$WORK/config.toml"',
        }
        found_chmods = []
        for raw_line in body.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            # Strip quoted string literals so error messages like "chmod 600"
            # do not trigger false positives, while keeping shell separators.
            unquoted = re.sub(r'"[^"]*"|\'[^\']*\'', '""', stripped)
            # Drop trailing comments outside quotes.
            unquoted = unquoted.split("#", 1)[0]
            matches = re.findall(r"(?:^|[;&|()]\s*)chmod\b", unquoted)
            if matches:
                self.assertEqual(
                    len(matches),
                    1,
                    f"multiple chmod commands on one line in apply_config: {stripped}",
                )
                first_cmd = re.split(
                    r"\s*(?:&&|\|\||[;|])\s*", stripped, maxsplit=1
                )[0]
                self.assertIn(
                    first_cmd,
                    allowed_chmods,
                    f"chmod outside private staging in apply_config: {stripped}",
                )
                found_chmods.append(first_cmd)
        self.assertEqual(
            set(found_chmods),
            allowed_chmods,
            f"unexpected chmod set in apply_config: {found_chmods}",
        )

    def test_apply_config_removes_stale_sample_flag_message(self):
        installer = (DEPLOY / "beam-install.sh").read_text()
        self.assertIn(
            "--allow-sample-identity is only valid with install, update, or apply-config",
            installer,
        )
        self.assertNotIn(
            "--allow-sample-identity is only valid with install or update",
            installer,
        )


class FleetLinuxUpdateTest(unittest.TestCase):
    """`fleet.sh update_linux` must gate pruning on post-restart health."""

    def test_update_linux_gates_prune_on_health_and_rolls_back(self):
        fleet = (ROOT / "scripts" / "fleet.sh").read_text()
        match = re.search(
            r"^update_linux\(\) \{(.*?)^\}", fleet, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(match, "update_linux() not found in fleet.sh")
        body = match.group(1)
        tokens = {
            "backup": "/usr/local/bin/beam-client.bak-$stamp",
            "install": "install -m 0755",
            "baseline": 'baseline_nr="$(systemctl show beam-client.service -p NRestarts',
            "restart": "systemctl restart beam-client.service",
            "health": '[ "$current_nr" != "$baseline_nr" ]',
            "prune": "ls -1dt /usr/local/bin/beam-client.bak-*",
        }
        for name, token in tokens.items():
            self.assertIn(token, body, f"missing {name} token: {token}")
        indices = [body.index(token) for token in tokens.values()]
        self.assertEqual(
            indices,
            sorted(indices),
            "update_linux order must be "
            "backup<install<baseline<restart<health<prune",
        )
        # Rollback restores the timestamped backup over the live binary.
        self.assertIn(
            'mv -f "/usr/local/bin/beam-client.bak-$stamp" '
            "/usr/local/bin/beam-client",
            body,
            "health failure must restore the backup binary",
        )
        # Rollback must not swallow restore failures and then claim success,
        # and the no-backup path must remove the unhealthy new binary.
        self.assertNotIn(
            'mv -f "/usr/local/bin/beam-client.bak-$stamp" '
            "/usr/local/bin/beam-client || true",
            body,
            "rollback restore failure must not be swallowed with || true",
        )
        self.assertIn("rollback restore failed", body)
        self.assertIn("rm -f /usr/local/bin/beam-client", body)
        # The gate runs only when the service was active before the restart,
        # is a bounded five-try loop, and exits (die) before pruning.
        self.assertIn("was_active", body)
        self.assertRegex(body, r"for attempt in 1 2 3 4 5")
        health_at = body.index(tokens["health"])
        self.assertLess(
            body.index("die", health_at),
            body.index(tokens["prune"]),
            "health failure must exit before pruning",
        )
        self.assertGreater(
            body.index("--version"), body.index(tokens["prune"])
        )

    # --- mocked-systemctl functional tests for update_linux ---
    # The extracted update_linux runs in a sandbox: /usr/local/bin and
    # /etc/beam/client.toml are rewritten to tmp paths, run_root is the
    # identity, and systemctl/gh/mv/rm/sleep/date are PATH stubs that log
    # every call to one shared log. No root and no real systemctl needed.
    NEW_BINARY = (
        "#!/bin/sh\n"
        'case "${1:-}" in\n'
        "  --check) exit 0 ;;\n"
        "  --version) echo 'beam-client 9.9.9-new' ;;\n"
        "  *) exit 2 ;;\n"
        "esac\n"
    )
    OLD_BINARY = "OLD-BINARY\n"
    FIXED_STAMP = "20260101T000000Z"

    def _fleet_function(self, name):
        fleet = (ROOT / "scripts" / "fleet.sh").read_text()
        pattern = "^" + re.escape(name) + r"\(\) \{.*?^\}"
        match = re.search(pattern, fleet, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, f"{name}() not found in fleet.sh")
        return match.group(0)

    def _write_stub(self, path, content):
        path.write_text(content)
        path.chmod(0o755)

    def _run_update_linux(
        self,
        *,
        was_active,
        nrestarts_before,
        nrestarts_after=None,
        nrestarts_after_restore=None,
        install_existing,
        mv_fail_rollback=False,
        old_backups=(),
    ):
        if nrestarts_after is None:
            nrestarts_after = nrestarts_before
        if nrestarts_after_restore is None:
            nrestarts_after_restore = nrestarts_after
        real_mv = shutil.which("mv")
        real_rm = shutil.which("rm")
        self.assertIsNotNone(real_mv)
        self.assertIsNotNone(real_rm)

        systemctl_stub = '''#!/usr/bin/env bash
state="$BEAM_STUB_STATE"
printf 'systemctl %s\\n' "$*" >> "$BEAM_CALL_LOG"
read_state() {
    if [ -f "$state/$1" ]; then
        cat "$state/$1"
    else
        printf '%s' "$2"
    fi
}
restart_count="$(read_state restart_count 0)"
case "${1:-}" in
    is-active)
        if [ "$restart_count" -ge 2 ] && [ -f "$state/active_after_restore" ]; then
            active="$(read_state active_after_restore 1)"
        elif [ "$restart_count" -eq 0 ]; then
            active="$(read_state was_active 0)"
        else
            active="$(read_state active_after_restart 1)"
        fi
        quiet=0
        for arg in "$@"; do
            if [ "$arg" = "--quiet" ]; then
                quiet=1
            fi
        done
        if [ "$active" = "1" ]; then
            if [ "$quiet" -eq 0 ]; then
                echo active
            fi
            exit 0
        fi
        if [ "$quiet" -eq 0 ]; then
            echo inactive
        fi
        exit 3
        ;;
    show)
        if [ "$(read_state nrestarts_unavailable 0)" = "1" ]; then
            exit 1
        fi
        if [ "$restart_count" -eq 0 ]; then
            printf '%s\\n' "$(read_state nrestarts_before 0)"
        elif [ "$restart_count" -eq 1 ]; then
            printf '%s\\n' "$(read_state nrestarts_after 0)"
        else
            printf '%s\\n' "$(read_state nrestarts_after_restore 0)"
        fi
        exit 0
        ;;
    restart)
        next_count=$((restart_count + 1))
        printf '%s\\n' "$next_count" > "$state/restart_count"
        exit "$(read_state "restart${next_count}_exit" 0)"
        ;;
    *)
        echo "stub systemctl: unsupported arguments: $*" >&2
        exit 2
        ;;
esac
'''
        gh_stub = '''#!/usr/bin/env bash
printf 'gh %s\\n' "$*" >> "$BEAM_CALL_LOG"
dir=""
previous=""
for arg in "$@"; do
    if [ "$previous" = "--dir" ]; then
        dir="$arg"
    fi
    previous="$arg"
done
if [ -z "$dir" ]; then
    echo "stub gh: missing --dir" >&2
    exit 2
fi
mkdir -p "$dir"
cp "$BEAM_GH_FIXTURE_DIR/beam-linux-client-test.tar.gz" "$dir/"
cp "$BEAM_GH_FIXTURE_DIR/beam-linux-client-test.tar.gz.sha256" "$dir/"
'''
        mv_stub = '''#!/usr/bin/env bash
printf 'mv %s\\n' "$*" >> "$BEAM_CALL_LOG"
if [ "$(cat "$BEAM_STUB_STATE/mv_fail_rollback" 2>/dev/null || echo 0)" = "1" ]; then
    for arg in "$@"; do
        case "$arg" in
            *.bak-*) exit 1 ;;
        esac
    done
fi
exec __REAL_MV__ "$@"
'''.replace("__REAL_MV__", real_mv)
        rm_stub = '''#!/usr/bin/env bash
printf 'rm %s\\n' "$*" >> "$BEAM_CALL_LOG"
exec __REAL_RM__ "$@"
'''.replace("__REAL_RM__", real_rm)

        with tempfile.TemporaryDirectory(prefix="beam-fleet-test-") as tmp:
            sandbox = Path(tmp)
            bin_target = sandbox / "usr" / "local" / "bin"
            bin_target.mkdir(parents=True)
            (sandbox / "etc" / "beam").mkdir(parents=True)
            (sandbox / "etc" / "beam" / "client.toml").write_text(
                "# sandbox client config\n"
            )
            (sandbox / "tmp").mkdir()
            stub_bin = sandbox / "stub-bin"
            stub_bin.mkdir()
            self._write_stub(stub_bin / "systemctl", systemctl_stub)
            self._write_stub(stub_bin / "gh", gh_stub)
            self._write_stub(stub_bin / "mv", mv_stub)
            self._write_stub(stub_bin / "rm", rm_stub)
            self._write_stub(stub_bin / "sleep", "#!/bin/sh\nexit 0\n")
            self._write_stub(
                stub_bin / "date",
                '#!/bin/sh\nprintf \'%s\\n\' "${BEAM_TEST_STAMP:-20260101T000000Z}"\n',
            )

            state = sandbox / "stub-state"
            state.mkdir()
            (state / "was_active").write_text("1\n" if was_active else "0\n")
            (state / "nrestarts_before").write_text(f"{nrestarts_before}\n")
            (state / "nrestarts_after").write_text(f"{nrestarts_after}\n")
            (state / "nrestarts_after_restore").write_text(
                f"{nrestarts_after_restore}\n"
            )
            (state / "mv_fail_rollback").write_text(
                "1\n" if mv_fail_rollback else "0\n"
            )
            (state / "restart_count").write_text("0\n")

            target = bin_target / "beam-client"
            if install_existing:
                target.write_text(self.OLD_BINARY)
            for index, stamp in enumerate(old_backups):
                backup = bin_target / f"beam-client.bak-{stamp}"
                backup.write_text(f"backup-{stamp}\n")
                mtime = 1_700_000_000 + index * 10
                os.utime(backup, (mtime, mtime))

            # Release fixture served by the gh stub.
            fixtures = sandbox / "fixtures"
            fixtures.mkdir()
            new_binary = self.NEW_BINARY.encode()
            sums = (
                f"{hashlib.sha256(new_binary).hexdigest()}  beam-client\n"
            ).encode()
            tarball = fixtures / "beam-linux-client-test.tar.gz"
            with tarfile.open(tarball, "w:gz") as archive:
                for name, data, mode in (
                    ("beam-client", new_binary, 0o755),
                    ("SHA256SUMS", sums, 0o644),
                ):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = mode
                    archive.addfile(info, io.BytesIO(data))
            pin_sha = hashlib.sha256(tarball.read_bytes()).hexdigest()
            (fixtures / "beam-linux-client-test.tar.gz.sha256").write_text(
                f"{pin_sha}  beam-linux-client-test.tar.gz\n"
            )

            update_linux = (
                self._fleet_function("update_linux")
                .replace(
                    "/usr/local/bin/beam-client",
                    "$BEAM_TEST_SANDBOX/usr/local/bin/beam-client",
                )
                .replace(
                    "/etc/beam/client.toml",
                    "$BEAM_TEST_SANDBOX/etc/beam/client.toml",
                )
            )
            harness = "\n".join(
                [
                    "#!/usr/bin/env bash",
                    "set -euo pipefail",
                    'ROOT="$BEAM_TEST_SANDBOX"',
                    'WORKDIR=""',
                    "say() { printf 'fleet: %s\\n' \"$*\"; }",
                    "die() { printf 'fleet: %s\\n' \"$*\" >&2; exit 1; }",
                    "ensure_workdir() {",
                    '    if [ -z "$WORKDIR" ]; then',
                    '        WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/beam-fleet.XXXXXX")"',
                    "    fi",
                    "}",
                    'run_root() { "$@"; }',
                    self._fleet_function("verify_asset_pin"),
                    self._fleet_function("gh_cmd"),
                    update_linux,
                    'update_linux "${BEAM_TEST_TAG:-v-test}"',
                    "",
                ]
            )
            harness_path = sandbox / "harness.sh"
            harness_path.write_text(harness)

            call_log = sandbox / "calls.log"
            call_log.write_text("")
            env = dict(os.environ)
            env.update(
                {
                    "PATH": str(stub_bin) + os.pathsep + env.get("PATH", ""),
                    "BEAM_TEST_SANDBOX": str(sandbox),
                    "BEAM_STUB_STATE": str(state),
                    "BEAM_CALL_LOG": str(call_log),
                    "BEAM_GH_FIXTURE_DIR": str(fixtures),
                    "BEAM_TEST_STAMP": self.FIXED_STAMP,
                    "BEAM_TEST_TAG": "v-test",
                    "TMPDIR": str(sandbox / "tmp"),
                }
            )
            completed = subprocess.run(
                ["bash", str(harness_path)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            fixed_backup = bin_target / f"beam-client.bak-{self.FIXED_STAMP}"
            return {
                "returncode": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
                "call_log": call_log.read_text(),
                "target_text": (
                    target.read_text() if target.is_file() else None
                ),
                "fixed_backup_exists": fixed_backup.is_file(),
                "old_backups_remaining": {
                    stamp: (
                        bin_target / f"beam-client.bak-{stamp}"
                    ).is_file()
                    for stamp in old_backups
                },
                "restart_count": int((state / "restart_count").read_text()),
            }

    def test_healthy_update_with_preexisting_nrestarts_passes(self):
        result = self._run_update_linux(
            was_active=True,
            nrestarts_before=2,
            nrestarts_after=2,
            install_existing=True,
            old_backups=(
                "20250101T000000Z",
                "20250102T000000Z",
                "20250103T000000Z",
            ),
        )
        self.assertEqual(result["returncode"], 0, result["stderr"])
        self.assertEqual(result["restart_count"], 1, result["call_log"])
        # No rollback consumed the new backup; the new binary is live.
        self.assertTrue(result["fixed_backup_exists"], result["call_log"])
        self.assertEqual(result["target_text"], self.NEW_BINARY)
        rollback_mv = [
            line
            for line in result["call_log"].splitlines()
            if line.startswith("mv ") and ".bak-" in line
        ]
        self.assertEqual(rollback_mv, [], result["call_log"])
        # Prune ran after the gate: newest two backups survive.
        self.assertFalse(
            result["old_backups_remaining"]["20250101T000000Z"]
        )
        self.assertFalse(
            result["old_backups_remaining"]["20250102T000000Z"]
        )
        self.assertTrue(
            result["old_backups_remaining"]["20250103T000000Z"]
        )

    def test_unhealthy_update_rolls_back_before_prune(self):
        result = self._run_update_linux(
            was_active=True,
            nrestarts_before=2,
            nrestarts_after=3,
            install_existing=True,
            old_backups=("20250101T000000Z",),
        )
        self.assertNotEqual(result["returncode"], 0, result["stdout"])
        self.assertIn("and beam-client.service is active", result["stderr"])
        self.assertEqual(result["restart_count"], 2, result["call_log"])
        self.assertEqual(result["target_text"], self.OLD_BINARY)
        self.assertFalse(result["fixed_backup_exists"])
        lines = result["call_log"].splitlines()
        rollback_at = next(
            i
            for i, line in enumerate(lines)
            if line.startswith("mv ") and ".bak-" in line
        )
        restart_indices = [
            i
            for i, line in enumerate(lines)
            if line == "systemctl restart beam-client.service"
        ]
        self.assertEqual(len(restart_indices), 2, result["call_log"])
        self.assertLess(rollback_at, restart_indices[1], result["call_log"])
        # Prune never ran: no backup was removed and the old one survives.
        self.assertFalse(
            any(
                line.startswith("rm ") and ".bak-" in line
                for line in lines
            ),
            result["call_log"],
        )
        self.assertTrue(
            result["old_backups_remaining"]["20250101T000000Z"]
        )

    def test_inactive_service_skips_gate_and_prunes(self):
        result = self._run_update_linux(
            was_active=False,
            nrestarts_before=0,
            install_existing=False,
            old_backups=(
                "20250101T000000Z",
                "20250102T000000Z",
                "20250103T000000Z",
            ),
        )
        self.assertEqual(result["returncode"], 0, result["stderr"])
        self.assertEqual(result["restart_count"], 0, result["call_log"])
        self.assertNotIn("systemctl show", result["call_log"])
        self.assertNotIn("systemctl restart", result["call_log"])
        self.assertEqual(result["target_text"], self.NEW_BINARY)
        self.assertFalse(
            result["old_backups_remaining"]["20250101T000000Z"]
        )
        self.assertTrue(
            result["old_backups_remaining"]["20250102T000000Z"]
        )
        self.assertTrue(
            result["old_backups_remaining"]["20250103T000000Z"]
        )

    def test_no_backup_unhealthy_removes_target(self):
        result = self._run_update_linux(
            was_active=True,
            nrestarts_before=0,
            nrestarts_after=1,
            install_existing=False,
            old_backups=(
                "20250101T000000Z",
                "20250102T000000Z",
                "20250103T000000Z",
            ),
        )
        self.assertNotEqual(result["returncode"], 0, result["stdout"])
        self.assertIn("removed unhealthy", result["stderr"])
        self.assertIsNone(result["target_text"], result["call_log"])
        self.assertFalse(result["fixed_backup_exists"])
        self.assertEqual(result["restart_count"], 1, result["call_log"])
        lines = result["call_log"].splitlines()
        rm_indices = [
            i
            for i, line in enumerate(lines)
            if line.startswith("rm ") and line.rstrip().endswith("/beam-client")
        ]
        restart_at = lines.index("systemctl restart beam-client.service")
        self.assertTrue(rm_indices, result["call_log"])
        self.assertLess(restart_at, rm_indices[0], result["call_log"])
        # Prune never ran after the failed gate.
        self.assertEqual(
            result["old_backups_remaining"],
            {
                "20250101T000000Z": True,
                "20250102T000000Z": True,
                "20250103T000000Z": True,
            },
        )

    def test_rollback_mv_failure_is_reported_honestly(self):
        result = self._run_update_linux(
            was_active=True,
            nrestarts_before=0,
            nrestarts_after=1,
            install_existing=True,
            mv_fail_rollback=True,
        )
        self.assertNotEqual(result["returncode"], 0, result["stdout"])
        self.assertIn("rollback restore failed", result["stderr"])
        self.assertIn("may still be live", result["stderr"])
        # No restore restart was attempted and the bad binary is still live.
        self.assertEqual(result["restart_count"], 1, result["call_log"])
        self.assertEqual(result["target_text"], self.NEW_BINARY)
        self.assertTrue(result["fixed_backup_exists"], result["call_log"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
