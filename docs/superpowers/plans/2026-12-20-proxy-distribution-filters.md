# Proxy, distribution and filter improvements implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement task-by-task. Steps use checkbox syntax.

**Goal:** Deliver the approved items 3 and 4 without activating the host firewall or publishing extensions.

**Architecture:** Extend the current Rust workspace and browser extension. Independently implement proxy diagnostics/fuzzing, isolated firewall verification, and extension packaging, while the coordinator implements filter actions and integrates results.

**Tech Stack:** Rust, Tokio, serde, browser declarativeNetRequest, JavaScript node:test, shell/Python packaging tools.

**Spec:** `docs/superpowers/specs/2026-12-20-proxy-distribution-filters-design.md`, approved by the user's `go` on 2026-12-20.

## Global Constraints

- No TLS interception, certificates, HTTPS decryption, or arbitrary filter code.
- No automatic firewall activation or changes to system DNS/proxy settings.
- No browser-store submissions, credential discovery, payments, or new accounts.
- No stored application browsing history, full process paths, or command lines.
- Advanced filters that cannot be enforced faithfully remain explicitly skipped.
- Do not execute privileged firewall tests or signing during this task.
- Keep existing Chromium 120 and Firefox 128 compatibility floors.

## Review Focus

- Attribution timeouts and process exits must not stall or change verdicts.
- Firewall test failures must clean up test resources without changing unrelated rules.
- Signing must require an explicit action and never print credentials.
- New modifier rules must never become unconditional DNS blocks.
- Exceptions, disabled cosmetics, and browser rule precedence must not accidentally broaden blocking.

## Task 1: Proxy attribution and fuzzing

**Files:** Create `crates/fuck-ads-proxy/src/attribution.rs` and `fuzz/fuzz_targets/proxy_head.rs`, modify proxy server/lib and fuzz Cargo manifests, add proxy tests and fuzz seeds. Update `docs/privacy.md` and proxy module documentation only.

**Interfaces:** Proxy-local typed `ProcessIdentity { pid: u32, name: String }`, best-effort lookup using the client and listener socket addresses. Attribution only enriches existing opt-in blocked logs, with no statistics persistence or filtering policy changes. `proxy_head` calls existing public `request::parse_head`.

- [ ] Add failing tests for loopback ownership, unknown identity, endpoint matching and address families.
- [ ] Run focused proxy tests and record baseline failures.
- [ ] Implement bounded, off-executor process lookup with platform support and fail-open diagnostics.
- [ ] Add the cargo-fuzz target and malformed/valid seeds without network access.
- [ ] Run proxy tests and compile fuzz target, attempt bounded fuzz smoke run if tools exist.
- [ ] Commit only this task's files, documenting untested platforms honestly.

## Task 2: Opt-in firewall verification

**Files:** Create `scripts/verify-firewall-linux.sh` and supporting test fixtures/tooling as needed, plus `docs/firewall-verification.md`. Avoid overlapping proxy/browser/filter files.

**Interfaces:** Explicitly invoked Linux disposable network-namespace test using real rendered nft rules and local fixture endpoints, with cleanup traps. A separate macOS disposable-machine runbook, not automatic execution. Never edit the host main ruleset.

- [ ] Define checks for consent/preflight rejection and shell syntax.
- [ ] Implement controlled DNS/DoT/known-DoH and nonblocked ports, local/daemon exemptions, IPv4/IPv6 checks where available, and removal restoration.
- [ ] Ensure failures/signals clean up only owned namespaces/processes/resources.
- [ ] Run nonprivileged guard tests and syntax checks. Do not invoke privileged tests here.
- [ ] Commit the tooling and document the difference between prepared and executed verification.

## Task 3: Validated extension distribution

**Files:** Modify `browser/build.sh`, create browser packaging validation/signing scripts and tests plus `docs/extension-distribution.md`. Do not change browser manifests, common scripts or shared development docs while other lanes are active.

**Interfaces:** Offline deterministic package builder/validator, explicit manual Firefox signing command with default dry-run and environment-provided credentials, Chromium store-ready ZIP and maintainer checklist. No calls to stores during tests.

- [ ] Add tests for missing assets, version mismatches, deterministic archives, and signing refusal/default dry-run without secrets.
- [ ] Run tests to observe failures before implementation.
- [ ] Implement package validation/build and explicit signing guard using Mozilla's documented web-ext environment variables.
- [ ] Run offline tests, inspect built archive contents, confirm secrets are neither required nor printed by validation.
- [ ] Commit only task-owned files and document credentials/approval needed for publication.

## Task 4: Additional filter semantics

**Files:** Modify `crates/fuck-ads-filter/src/{network,engine,export,cosmetic}.rs`, add focused helper modules as needed, modify browser background styling delivery and add browser tests. Update filter architecture/browser docs and README limitations after verification.

**Interfaces:** Destination exclusions in `NetworkFilter`; separate redirect directive/CSP actions never promoted to DNS; scoped validated style actions in cosmetic results. Existing public verdicts and resource mappings remain compatible.

- [ ] Add failing matching/export tests for `$denyallow`, including suffix boundaries and domain context.
- [ ] Implement destination exclusions and DNR `excludedRequestDomains`, with safe Safari skipping.
- [ ] Add failing tests proving `$redirect-rule` alone never blocks and exceptions cannot be bypassed.
- [ ] Implement only redirect directives whose independent blocking precondition can be proven at export time, otherwise explicitly skip the directive.
- [ ] Add failing style tests for scoped application, exact exceptions, cosmetic disabling and injection rejection.
- [ ] Implement a distinct, restricted style action and safe CSS delivery to browsers.
- [ ] Add failing restrictive CSP tests proving no DNS/network block, response-policy append, unsafe-policy rejection and conservative exception handling.
- [ ] Implement a small restrictive CSP subset and skip unrepresentable cases rather than approximate.
- [ ] Run `cargo test -p fuck-ads-filter`, browser `node --test`, and shared integration tests, then commit.

## Task 5: Integration and final verification

**Files:** Update the spec implementation status and shared development/proxy documentation, resolve integration issues only.

- [ ] Inspect each worker's changes and test reports against the approved design.
- [ ] Run `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, browser tests, package tests/build, and `git diff --check`.
- [ ] Build fuzz targets where the installed toolchain permits, recording exact blockers rather than claiming success.
- [ ] Correct discovered issues and rerun affected checks.
- [ ] Update docs with implemented syntax subsets and explicitly unexecuted privileged/signing checks.
- [ ] Commit integration changes and report verified deliverables and remaining external steps.
