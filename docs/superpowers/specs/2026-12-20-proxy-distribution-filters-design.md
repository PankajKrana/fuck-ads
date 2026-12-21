# Remaining proxy, verification, distribution, and filter improvements

Date: 2026-12-20
Status: proposed implementation design, awaiting design approval

## Intent and approved scope

Complete improvement items 3 and 4 from the project review. The user approved
implementing and testing code first, with live firewall changes and store
publication disabled. Preserve the existing Rust workspace and shared
Chromium/Firefox extension architecture.

## Goals

1. Identify the local process using a proxy connection on Linux and macOS when
   the OS permits it, without changing filtering decisions.
2. Add a dedicated `parse_head` cargo-fuzz target and opt-in live firewall
   verification tools.
3. Prepare reproducible extension packages and an explicitly invoked signing
   workflow. Do not publish anything or use credentials during this task.
4. Extend filter coverage with faithful, tested handling of `$denyallow`,
   `$redirect-rule`, restricted `:style()`, and restrictive `$csp` rules.

## Non-goals and anti-goals

- No TLS interception, certificates, HTTPS decryption, or arbitrary filter code.
- No automatic firewall activation or changes to system DNS/proxy settings.
- No browser-store submissions, credential discovery, payments, or new accounts.
- No stored application browsing history, full process paths, or command lines.
- No claim that added syntax eliminates the previously estimated skipped-rule
  percentage. Coverage must be measured, not inferred from accepted syntax.
- A signed Safari app is outside this pass. Preserve its existing JSON exporter
  and document its limitations rather than claiming a loadable extension.

## Current implementation

- `fuck-ads-proxy/src/server.rs` accepts loopback TCP clients but discards the
  peer identity before handling requests. Block logging is already opt-in.
- `fuck-ads-proxy/src/request.rs` exposes the HTTP-head parser, making a separate
  fuzz target possible without exposing additional internals.
- `fuzz/Cargo.toml` currently includes `parse_line` and `engine` only.
- `fuck-ads-platform/src/firewall.rs` renders isolated pf/nftables rules, with
  daemon-UID and local-network exemptions. Existing tests verify rendering.
- `browser/build.sh` assembles Chromium/Firefox directories and ZIP files, but
  does not validate or sign them.
- Network filters deliberately reject the new options. Cosmetic filters only
  permit validated hiding selectors, built-in scriptlets, and scoped procedural
  operations. New actions must not accidentally become ordinary block rules.
- `export.rs` skips filters that cannot be represented faithfully in browser
  rule formats. Maintain that contract for all new features.

## Approaches considered

### A. Safe incremental extension of the existing architecture (recommended)

Add process lookup behind an opt-in diagnostic path, keep privileged tests
separate, prepare manual signing, and add distinct filter action representations
with explicit export capability checks. This avoids new daemons and preserves
privacy defaults, at the cost of best-effort process identity and deliberately
limited advanced syntax.

### B. Comprehensive platform agents and new extension distribution apps

Add OS-specific helpers, persistent per-app statistics, and a signed Safari
container. This offers a larger product surface but adds platform permissions,
new privacy decisions, credentials, and substantial maintenance beyond the
approved safe code-first pass.

### C. Parser-only support and documentation-only release instructions

Fastest, but accepting modifiers without implementing their actions risks
incorrect blocking. Rejected because accepted syntax must have real semantics.

The user approved the safe code-first scope. Approach A is the proposed
implementation choice, subject to approval of this document.

## Design

### Process attribution

Introduce a small proxy-local attribution module with a typed identity
containing only PID and process basename. Match both socket endpoints, including
address family, rather than identifying by source port alone. Use platform
implementations and return `None` when access is denied, the process exits, or
ownership is ambiguous. Do not treat attribution as authentication or authorize
traffic based on it.

Run potentially blocking lookup outside Tokio executor threads, cap concurrent
work and lookup time, and avoid unbounded process scans. Attribution should run
only for blocked-request diagnostics when `privacy.log_blocked` is enabled.
Attach identity to the existing blocked log event if available. Do not log
allowed connections or add process history to the statistics database. Update
privacy documentation with the exact opt-in behavior and visibility limits.

### Proxy fuzzing

Add `proxy_head` to the existing standalone fuzz workspace, depend on the proxy
crate, and feed arbitrary bytes to `parse_head`. Cover bounded heads, malformed
encodings, CONNECT and plain HTTP inputs. Add seed inputs and document build and
bounded smoke-run commands. Never connect to upstreams from the fuzz target.

### Live firewall verification

Provide separately invoked tests that do not run in ordinary `cargo test`.
Linux tests should use disposable network namespaces and controlled local test
servers, render the real nftables rules, verify public DNS/DoT/known-DoH
rejection, verify daemon-UID and private-address exemptions, and verify removal
restores connectivity. Traps must clean up namespaces and test-owned resources.

For macOS provide a guarded disposable-machine verification procedure with
preflight checks, baseline probes, a unique test anchor or the existing command
lifecycle, explicit consent, and cleanup. Do not modify the host's main pf
ruleset or flush unrelated rules/state. Do not execute this procedure on the
user's Mac during this task. Report preparation separately from execution.

### Extension distribution

Add package validation for manifest versions, required assets, and native host
IDs. Build deterministic archives if existing tool support permits it, otherwise
state the precise reproducibility boundary. Provide a manual signing entry
point that defaults to validation/dry run and fails clearly without explicitly
requested signing and environment-provided credentials. Prefer Mozilla's
unlisted signing path for a permanently installable Firefox artifact, with no
submission attempted during development. Prepare Chromium store-ready ZIPs and
an explicit submission checklist instead of claiming locally signed ZIPs are
store-published extensions. Never echo secrets or commit signed output.

### Filter coverage

- `$denyallow`: represent destination-host exclusions separately from initiator
  `domain=` restrictions. Apply suffix-aware exclusions in URL matching and DNR
  conditions. Never promote restricted rules to unconditional DNS blocks.
- `$redirect-rule`: separate a redirect directive from a blocking filter. A
  redirect directive must not independently cause blocking. Use only packaged
  resources. Export only when the blocking precondition and exception ordering
  can be preserved. Keep unsupported combinations explicitly skipped.
- `:style()`: add a distinct scoped cosmetic action with a deliberately narrow
  declaration grammar. Permit only inert layout/visibility declarations with
  validated values. Reject URLs, imports, escapes, rule delimiters, custom
  properties, and executable/resource-loading forms. Apply exceptions and
  cosmetic disabling rules. Do not accept arbitrary CSS injection.
- `$csp`: represent restrictive response policies as a separate modifier, not
  a network block. Allow a conservative policy subset that cannot send reports
  or relax/remove an origin's CSP. Append response CSP through browser rules
  only when exceptions and supported browser capabilities can be preserved.
  Do not emit response modifiers as DNS rules or Safari content-blocker rules.

For advanced constructs that cannot be exported faithfully, reject or skip the
whole construct with tests and documented limits. Do not silently weaken the
semantics or count parser acceptance as successful browser enforcement.

## Verification and acceptance

- Unit and integration tests cover process ownership success, unknown identity,
  both address families, and unchanged allow/block behavior.
- Existing and new proxy tests pass. The fuzz target builds and a bounded smoke
  run is attempted when the installed toolchain supports it.
- New filter tests cover positive matching, exceptions, negative cases, DNS
  non-promotion, export actions, priority ordering, and hostile input rejection.
- Browser tests cover style application and exception/disable behavior without
  executing arbitrary code from filter lists.
- Workspace tests, browser tests, formatting, and lint checks run before delivery.
- Package validation and archive inspection pass without contacting stores.
- Privileged firewall tests are delivered but remain unexecuted unless a safe,
  disposable environment and explicit execution approval are available.
- Documentation lists implemented subsets, unexecuted checks, and publication
  steps requiring the maintainer. Commit independently verifiable work in
  coherent changes.

## Primary references consulted

- uBlock Origin static filter syntax, especially action/modifier semantics:
  https://github.com/gorhill/uBlock/wiki/Static-filter-syntax
- Chromium declarativeNetRequest actions, conditions, and priorities:
  https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest/
- Mozilla header modification precedence:
  https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest/ModifyHeaderInfo
- Mozilla web-ext signing and credential requirements:
  https://extensionworkshop.com/documentation/develop/getting-started-with-web-ext/

## Implementation decisions left to the builder

Choose the narrow platform API or utility for process attribution after checking
available APIs and permissions, the exact inert CSS and restrictive CSP allowlists,
and fixture layout. If preserving a modifier's semantics requires broadening
permissions, adding a new long-lived component, or weakening privacy defaults,
stop and bring that change back for approval rather than approximating it.
