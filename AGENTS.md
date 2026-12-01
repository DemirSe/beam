# AI agent rules

This repository is written and maintained by AI agents. These rules exist to
keep the codebase correct, reviewable, and safe to change without human
supervision.

## Read order

1. `README.md`
2. `docs/STRESS-FINDINGS.md` for historical lab evidence
3. The code you are about to change

## Golden rules

- Correctness first, then performance, then elegance.
- Never change wire behavior without updating the `README.md` Compatibility
  section and adding a test.
- Never commit credentials, private keys, UUIDs from real configs, or captures
  of real traffic.
- No `unsafe` outside `crates/beam-sys` (which covers Linux, Android, and
  Windows low-level primitives such as `splice`, `WinTun`, `WFP`, `IP Helper`,
  and socket options), except the narrow `#[unsafe(no_mangle)]` JNI entrypoint
  declarations in `crates/beam-android/src/jni_bridge.rs` (FD ownership and
  syscall wrappers still live in `crates/beam-sys`). Every unsafe block or
  attribute needs a `// SAFETY:` comment that states the invariant.
- No panics, `unwrap`, `expect`, `todo`, or `unimplemented` on paths reachable
  from network input.
- Bound every allocation, queue, frame, handshake, and retry loop.
- Every network read and write must have a timeout or an explicit shutdown
  deadline.
- Use `tracing`, not `println!`, for diagnostics. Development profiles may be
  verbose; deployment profiles must be minimal.
- Keep dependencies small. A new crate needs a reason in the commit message or
  PR description.
- Update the relevant document when a decision or behavior changes.

## Agent workflow and evidence

- Before substantive work, state the intended change, verification and success
  criteria briefly. Report each relevant check as passed, failed, pending or
  not tested, with the tested commit and Actions run where applicable. Scale
  the detail to the task; a small edit does not need a formal table.
- Separate observations from assumptions and conclusions. Do not claim that
  untested behavior is proven; state what remains unverified. Report failed
  gates as failed even when an interpretation suggests another explanation.
- Independent review is only started at the owner's request, using the model
  and reasoning level specified by the owner. For risky changes, the owner may
  request it before an implementation decision. Ask the reviewer to challenge
  assumptions, user-visible effects and whether the tests prove the claims.
- When work is delegated in parallel, assign non-overlapping file ownership
  or make a task read-only. If changes overlap, designate one agent to combine
  them and verify the result.
- Keep one short checklist in the task's shared context for delegated work.
  Record each item’s relevant files, status, acceptance criteria, and verification
  result. Update it after each round. When handing work to another agent, send
  the open items, verification commands, and any constraints they need. Link
  to prior evidence instead of repeating reports.
- Keep delegation briefs to the goal, tested SHA, existing evidence link,
  acceptance criteria and task-specific constraints. Reference existing
  instructions and the shared checklist instead of repeating rules or history.
- Keep subagent reports to at most six lines: result, tested SHA/run link,
  failed checks, actionable findings, unverified evidence, and next step.
  Link existing Actions logs or artifacts for details instead of repeating
  context. Create a separate report file only when the owner requests one.
- Present consequential decisions early and briefly: options, user impact,
  tradeoffs and missing evidence. Continue already authorized routine work,
  including Actions dispatches, without asking again; preserve the owner's
  approval requirement for merging into `main`.

## Verification before every commit

Run `make verify`. It runs the formatting check, clippy, and the workspace
tests. Hot-path changes also require a benchmark comparison. Parser changes
also require the relevant fuzz target to run locally.

## Branch and release workflow

- `main` is the development branch. Work directly on it.
- `prod` is the stable line: it points only at a `main` commit the owner
  approved, it is what the production host runs, and it is the release source.
  Advance it with `git push origin <sha>:prod` after the host runs that commit,
  and never commit on it, so a deploy stays a fast-forward from `main`. A
  hotfix goes to `main` first and reaches `prod` the same way. There is no
  separate release branch.
- Short-lived branches are for risky work only; delete them after the merge.
- Only the repository owner pushes to `main` or `prod`, and only after
  `make verify` passes. Do not push a change the owner has not approved.
- A push to `prod` runs the release workflow, which proves `make verify` and
  the artifact contract and publishes nothing by itself. Publishing needs a
  manual dispatch with `publish` set. The workflow refuses `main`.
- Run lab, TUN, stress, bench, and protocol campaigns on GitHub Actions, not
  locally. Dispatch them with `gh workflow run lab-hosted.yml ...`.
- Record the commit, purpose and success criteria for each Actions run. If a
  push cancels or supersedes a run, verify that its replacement covers the
  same requirements. Reuse applicable evidence when later changes do not
  affect it; do not claim that an earlier run tested a later commit.
- When an authorized task depends on a long-running Actions run, use an
  available background completion notification to resume this thread and
  inspect its result automatically. Avoid repeated model polling or recurring
  timers. Suppress intermediate `gh run watch` refresh output by running
  `gh run watch <id> --exit-status >/dev/null && gh run view <id> || gh run view <id> --log-failed`
  so only the final summary or failed logs enter context. If no such
  notification is available, say so instead of promising automatic
  continuation. Continue only within the owner's existing approvals.
- Locally, run only the short isolated checks: the three commands in
  "Verification before every commit" and the report contract tests in
  `make test`.
- A check that needs root, a TUN device, netem, pinned tool binaries, or a long
  wall-clock window belongs to Actions. Do not add it to the local loop.
- If a local check cannot pass because of the host itself (for example, no IPv6
  for a loopback test), record the exact failing test names in the report and
  require the matching Actions job to pass before the merge. Do not skip a check
  silently and do not merge a red check without that evidence.

## Architecture boundaries

- `beam`: process lifecycle, CLI, config loading, logging, signal handling.
- `beam-core`: REALITY, TLS record handling, VLESS, Vision, XUDP, relay logic.
- `beam-sys`: Linux, Android, and Windows low-level primitives (`splice`,
  `io_uring`, `WinTun`, `WFP`, `IP Helper`, socket options, etc.). This is the
  only crate allowed to use `unsafe` (besides the narrow JNI entrypoint
  declarations in `crates/beam-android/src/jni_bridge.rs`).
- `beam-tun`: client TUN packet engine, proxy TCP/IP stack, DNS, and routing.
- `beam-client`: headless client binary, desktop service, and Windows IPC.
- `beam-android`: JNI entry point for the Android `VpnService` client.

`beam-core` must stay testable without root, without a real network, and without
a VPS. Tests use loopback, temporary directories, and generated certificates.

## Platform integration

- Do not add a branch for a named DNS resolver, VPN, firewall, or other
  third-party product. Detect the mechanism it uses: a `systemd-resolved` global
  drop-in that sets `DNS=` and `Domains=~.`, a competing default route, a
  foreign packet filter, and so on. The generic path must work with no product
  installed.
- When one product needs an adapter, keep its name in a single module or file.
  Everywhere else (logs, docs, tests) name the mechanism, not the product.
- Test with a differently named fixture, so a hard-coded file or product name
  fails the suite.

## Commits

Use short conventional commits:

```text
feat(reality): authenticate client hello
fix(xudp): reject zero-length frames
perf(relay): batch splice wakeups
docs(scope): record the single-user constraint
test(vision): cover padding flush
```

Keep each commit focused on one concern. `main` must always build and pass the
verification commands above.

## Security

- Treat every byte from the network as hostile.
- Keep secrets out of logs, error messages, test fixtures, and benchmark output.
- Use constant-time comparison for authentication material.
- Prefer `subtle` or an equivalent constant-time primitive over `==`.
- Do not add a feature that weakens the REALITY cover behavior without an
  explicit decision in the compatibility section of `README.md`.
