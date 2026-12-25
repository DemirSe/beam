SHELL := /usr/bin/env bash
CACHE_DIR ?= $(HOME)/.cache/beam
# Keep passing test output compact so local and agent verification loops do not
# flood context with hundreds of passing test lines. Override with
# `CARGO_TEST_ARGS=""` for per-test verbose output.
CARGO_TEST_ARGS ?= -- -q

.PHONY: help doctor check fmt clippy test test-release test-scripts build verify smoke acceptance fuzz-smoke stress bench-cache prune

help:
	@printf '%s\n' \
	  'make doctor      report required and optional local tools' \
	  'make check       fmt + clippy + test' \
	  'make verify      alias for check' \
	  'make test-release release-mode tests for core, sys, tun, and client crates' \
	  'make test-scripts rootless script suites: reports, deploy, release, client policy' \
	  'make smoke       release build, config check, shell syntax' \
	  'make acceptance  verify + smoke' \
	  'make fuzz-smoke  short fuzz run with corpus cache' \
	  'make stress      loopback pre-auth and cover stability probes' \
	  'make bench-cache benchmark into ~/.cache/beam/bench-results' \
	  'make prune       prune git refs/worktrees, merged branches, fuzz/h3 targets, __pycache__'

doctor:
	@set +e; missing=0; \
	printf '%s\n' '=== required build tools ==='; \
	for tool in cargo rustc python3 curl unshare git; do \
	  if command -v "$$tool" >/dev/null 2>&1; then printf 'OK   %s\n' "$$tool"; \
	  else printf 'MISS %s\n' "$$tool"; missing=1; fi; \
	done; \
	printf '%s\n' '=== optional benchmark tools ==='; \
	for tool in iperf3 tc; do \
	  if command -v "$$tool" >/dev/null 2>&1; then printf 'OK   %s\n' "$$tool"; \
	  else printf 'MISS %s (bench only)\n' "$$tool"; fi; \
	done; \
	printf '%s\n' '=== local paths ==='; \
	for path in config.example.toml README.md; do \
	  if [ -e "$$path" ]; then printf 'OK   %s\n' "$$path"; \
	  else printf 'MISS %s\n' "$$path"; fi; \
	done; \
	found=0; for f in "$$HOME"/.config/beam*/beam.toml "$$HOME"/.config/beam*/linux.json; do \
	  [ -f "$$f" ] && { printf 'OK   local profile %s\n' "$$f"; found=1; break; }; done; \
	[ "$$found" = 1 ] || printf '%s\n' 'MISS local profile (server toml or client json)'; \
	[ -x target/release/beam ] && printf '%s\n' 'OK   target/release/beam' || printf '%s\n' 'MISS target/release/beam (run make smoke)'; \
	exit "$$missing"

check: fmt clippy test

verify: check

fmt:
	cargo fmt --all --check
	rustfmt --edition 2024 --check crates/build_shared.rs

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test: test-scripts
	cargo test --workspace $(CARGO_TEST_ARGS)

test-release:
	cargo test --release -p beam-core -p beam-sys -p beam-tun -p beam-client $(CARGO_TEST_ARGS)

# Rootless script suites. The dev-audit and release workflows run this same
# target, so the Makefile stays the one list of required checks.
test-scripts:
	python3 tests/bench/test_report.py
	python3 tests/bench/test_diag.py
	python3 tests/bench/test_meta_provenance.py
	python3 tests/bench/test_workflow_budget.py
	python3 tests/tun/test_protocol_report.py
	python3 tests/preprod/test_preprod_gate.py
	python3 tests/test_readme_gate.py
	python3 tests/test_doc_parity.py
	python3 tests/test_pinned_versions.py
	python3 tests/deploy/test_deploy_contracts.py
	python3 tests/deploy/test_liveness_check.py
	python3 tests/release/test_release_artifact.py
	bash tests/deploy/test_beam_install.sh
	bash tests/deploy/test_bundle_integrity.sh
	bash tests/linux-tray/test_dns_state.sh
	bash tests/linux-tray/test_tray_logic.sh
	bash tests/windows-tray/test_tray_logic.sh
	bash tests/client/test_resolved_dropin.sh

build:
	cargo build --locked --release

smoke: build
	tmp="$$(mktemp)"; \
	  trap 'rm -f -- "$$tmp"' EXIT; \
	  sed -E \
	    -e 's/^id = ".*"$$/id = "11111111-2222-3333-4444-555555555555"/' \
	    -e 's/^private_key = ".*"$$/private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"/' \
	    -e 's/^short_ids = \[.*\]$$/short_ids = ["fedcba9876543210"]/' \
	    config.example.toml > "$$tmp" && \
	  target/release/beam --check -c "$$tmp"
	@for script in $$(git ls-files '*.sh'); do \
	  bash -n "$$script" || exit 1; \
	done

acceptance: verify smoke

fuzz-smoke:
	BEAM_FUZZ_CACHE="$(CACHE_DIR)/fuzz-corpus" bash scripts/fuzz-smoke.sh

stress: build
	python3 tests/stress/loopback.py --beam target/release/beam \
	  --out "$(CACHE_DIR)/stress-results/$$(date -u +%Y%m%dT%H%M%SZ)"


bench-cache:
	bash bench/run.sh --out "$(CACHE_DIR)/bench-results/$$(date -u +%Y%m%dT%H%M%SZ)"

# Safely prune stale git refs/worktrees, merged local branches (excluding main,
# prod, current, and worktree-checked-out branches), fuzz/h3-origin build
# directories, and __pycache__ dirs. Leaves main target/ intact.
prune:
	git fetch --prune
	git worktree prune
	@current="$$(git branch --show-current)"; \
	git branch --merged | while IFS= read -r line; do \
	  case "$$line" in \
	    '*'*|'+'*) continue ;; \
	  esac; \
	  branch="$${line##* }"; \
	  [ -z "$$branch" ] && continue; \
	  case "$$branch" in \
	    main|prod|"$$current") continue ;; \
	  esac; \
	  git branch -d "$$branch"; \
	done
	rm -rf fuzz/target tests/tun/h3-origin/target
	find . -path './.git' -prune -o -path './target' -prune -o -type d -name '__pycache__' -exec rm -rf {} +
