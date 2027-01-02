# AI agent rules

Agents write and maintain this repository. These rules keep the repository correct, reviewable, and safe to change without human supervision.

## Models and precedence

- Default model for the parent agent and all subagents: DeepSeek V4.1 max via OpenCode Go (`opencode-go/deepseek-v4.1-flash --thinking max`).
- After each job, run a mandatory independent DeepSeek V4.1 max review.
- When rule files conflict, follow this file.
- This file wins over the global AGENTS.md file and COMMON.md.

## Small work

- For a single-question answer, answer directly.
- For a one-line text fix, apply the fix directly.
- For doc-only changes or small non-risky changes (3 files or fewer, with no
  protocol, security, unsafe, or deploy impact), use the fast path: do the work
  directly in the parent agent, skip the full `docs/COMPATIBILITY.md`
  pre-read and the 3-agent QC swarm, and verify
  directly with `make verify` (or `make test-scripts` for doc-only changes).
- Do not start a swarm for small work.
- Do not require document reading for small work.

## Read first

- For risky, protocol, or >3-file code work, read `README.md` and `docs/COMPATIBILITY.md` before you start.

## Workflow and reports

- At the start of substantive work, state the change, the checks, and the success criteria.
- During work, send short 1-2 line status updates to the owner when major subagents or steps complete.
- At the end of work, report each check as passed, failed, pending, or not tested.
- In the final report, name the tested commit and the Actions run.
- In the final report, name the changed files and the remaining risks.
- Report a failed check as failed.
- Separate observations, assumptions, and conclusions in reports.
- Do not present untested behavior as proven.
- State each item that remains unverified.
- Keep one short checklist for delegated work.
- Record files, status, acceptance criteria, and verification results in the checklist.
- Keep each subagent report to a maximum of six lines.
- Put the result and the tested commit in each report.
- Put the failed checks and the findings in each report.
- Put the missing evidence and the next step in each report.
- Link Actions logs instead of repeated report text.
- Present an important decision to the owner before the decision takes effect.
- Continue authorized routine work without a new approval request.
- Stop and ask the owner when OpenCode Go 5h/weekly quota is near exhaustion; never silently downgrade the model.

## Worker swarms

- Treat security work, secret work, unsafe work, protocol changes, data deletion, and prod moves as risky work.
- A worker swarm has three subagents. Large phases may use 4 or more parallel workers on strictly non-overlapping file sets.
- If a change touches three files or fewer and the change is not risky, the parent agent does the work.
- If a non-doc-only change touches more than three files or the change is risky, a worker swarm does the work.
- Give a different file set to each worker subagent.
- Workers must not edit the same file at the same time.
- If parallel changes overlap, assign one agent to combine the changes.

## Quality-check rounds

- After the work step, run a quality-check (QC) swarm for risky, protocol, or
  >3-file code changes. Doc-only changes and small non-risky changes (3 files or
  fewer, with no protocol, security, unsafe, or deploy impact) may skip the QC
  swarm and verify directly with `make verify` (or `make test-scripts` for
  doc-only changes).
- A QC swarm has three independent subagents, all DeepSeek V4.1 max.
- Do not use a worker subagent in a QC swarm.
- Assign correctness and security checks to the first QC subagent.
- Assign test checks to the second QC subagent.
- Assign a complete re-read to the third QC subagent.
- Fix each defect that a QC check finds.
- For QC-checked changes, only when QC checks find no defect and `make verify` passes, call the change clean.
- Repeat QC rounds until the change is clean.
- Run a maximum of four QC rounds. If a change is still not clean after 3-4 retries, stop and ask the owner.
- If a change is not clean after four QC rounds, stop the work.
- If a change is not clean after four QC rounds, report the open defects to the owner.
- Do not deliver a change that is not clean.
- In the parent agent, merge all subagent changes.
- In the parent agent, resolve conflicts between subagent changes.
- In the parent agent, run `make verify` after the final QC round.
- In the parent agent, decide whether the change is clean.

## Research work

- For research work, the parent agent searches for sources.
- Give one source URL for each claim.
- Do not start a code swarm for research work.
- If the owner requests a second check, run a second check.
- Separate direct evidence, source interpretation, and inference.
- Report a search tool failure to the owner.

## Golden rules

- Put correctness first, performance second, and elegance third.
- Do not change wire behavior without a test and a `docs/COMPATIBILITY.md` update.
- Never commit a credential, a private key, a real UUID, or a capture of real traffic.
- Write unsafe code only in `crates/beam-sys`.
- Write no-mangle JNI entry points only in `crates/beam-android/src/jni_bridge.rs`.
- Add a SAFETY comment to each unsafe block and attribute.
- Do not use panic, unwrap, expect, todo, or unimplemented on a path that network input can reach.
- Bound each allocation, queue, frame, handshake, and retry loop.
- Give each network read and write a timeout or a shutdown deadline.
- Use `tracing` for diagnostics.
- Do not use `println!` for diagnostics.
- Keep logs verbose in the development profile.
- Keep logs minimal in the deployment profile.
- Give a reason for each new crate in the commit message.
- Update the relevant document after a behavior change.

## Verification

- Run `make verify` (or `make test-scripts` for doc-only changes) before each commit.
- `make verify` runs the format check, clippy, and all workspace tests.
- After a hot-path change, compare benchmark results.
- After a parser change, run the relevant fuzz target.
- Run short checks on the development machine.
- Run lab, TUN, stress, bench, and protocol campaigns on GitHub Actions.
- The retired `lab-hosted.yml` workflow is deleted; CI, PR, and lab workflows are being redesigned cleanly from scratch.
- Record the commit, purpose, and success criteria for each Actions run.
- Use `scripts/gh-watch.sh` for a long Actions run.
- Do not recreate or dispatch the retired `lab-hosted.yml`; wait for the redesigned workflow.
- Record the exact name of each failed local test in the report.
- Require a pass from the matching Actions job before you merge after a local host failure.

## Branches and prod

CAUTION: A wrong push to prod can stop the production host.

- `main` is the development branch.
- `prod` is the stable branch.
- Work directly on `main`.
- Never commit directly on `prod`.
- Advance `prod` only with a fast-forward push from `main`.
- Only push `main` after `make verify` (or `make test-scripts` for doc-only changes) passes and the change is clean.
- Do not push `prod` without a request from the owner.
- Do not publish without approval from the owner.
- Dispatch publish manually.
- The release workflow refuses a publish dispatch from `main`.
- Move a commit to `prod` only after all tests pass.
- `prod` stays on v1 until the full v2.0 milestone passes and the owner explicitly approves.
- Get a separate request and approval from the owner before each prod move.
- Run the redesigned lab campaign before each prod move; do not use the retired lab-hosted workflow.
- Run the campaign on two machines at the same time.
- Run old version A and new version B in `A/B/A/B/A/B` order on each machine.
- Compare the A results with the B results on each machine.
- Compare the results between the two machines.
- If prod shows a defect, revert the defect commit on `main`.
- Run all tests on the revert commit.
- Move the revert commit to `prod` only with owner approval.

## Beam 2.0 core constraints

- Internal name v2.0 on `main`; target TR 1-2 vCPU VPS; configurable `whatsapp.net` SNI.
- TCP + TLS 1.3 only, no cover/padding; multi-identity (name + key) in config.

## Architecture boundaries

- `beam`: program lifecycle, CLI, configuration loading, logging, and signal handling.
- `beam-core`: Beam v2 TLS 1.3 framing, authentication, Control/Bulk/Direct lanes, UDP, relay logic.
- `beam-sys`: Linux, Android, and Windows low-level primitives, for example splice, io_uring, WinTun, WFP, IP Helper, and socket options.
- `beam-tun`: client TUN packet engine, proxy TCP/IP stack, DNS, and routing.
- `beam-client`: headless client binary, desktop service, and Windows IPC.
- `beam-android`: JNI entry point for the Android `VpnService` client.
- Keep beam-core tests free of root, network, and VPS needs.
- Use loopback, temporary directories, and generated certificates in beam-core tests.

## Platform integration

- Do not add a product-specific code branch for a named DNS resolver, VPN, or firewall.
- Detect the mechanism that a product uses.
- Make the generic path work without the product.
- Keep a product name in one module or one file only.
- Name the mechanism in logs, documents, and tests.
- Test with a fixture that uses a different product name.

## Commits

- Use a short conventional-commit message.

```text
feat(v2): authenticate client hello
fix(frame): reject zero-length frames
perf(relay): batch splice wakeups
docs(scope): record the personal multi-identity limit
test(direct): cover half-close flush
```

- Keep each commit to one concern.

## Security

- Treat each network byte as hostile.
- Keep secrets out of logs, errors, test fixtures, and benchmark output.
- Compare authentication material in constant time.
- Use the `subtle` crate for constant-time comparison.
- Keep v2 authentication, replay, and egress behavior aligned with `docs/COMPATIBILITY.md`.
