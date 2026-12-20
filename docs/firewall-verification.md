# Opt-in firewall verification

## Execution status and safety boundary

Prepared on December 20, 2026. **Live Linux nftables and macOS pf verification
have not been executed.** No firewall, DNS, proxy, service, or host routing
settings were changed during implementation. Ordinary workspace tests do not
invoke this harness. Guard tests use fake `ip`, `nft`, UID and OS commands,
never elevated permissions or real namespace operations.

This verifies address/port transport policy, not DNS answers, TLS handshakes,
HTTPS decryption, resolver fallback behavior, or all possible DoH providers.
The fixture is a TCP/UDP echo service on ports 53, 853, 443 and 18080. Real
`render_nft` / `render_pf` functions supply the rules without a copied ruleset.
DoH at an unlisted address is deliberately not blocked on port 443.

## Safe, nonprivileged checks

From the repository root, without sudo:

```sh
python3 scripts/test-firewall-guards.py -v
bash -n scripts/verify-firewall-linux.sh
cargo build -p fuck-ads-platform --example render-firewall
rustfmt --check --edition 2024 crates/fuck-ads-platform/examples/render-firewall.rs
./target/debug/examples/render-firewall nft 65533
```

The renderer only writes text to stdout. It also supports `pf <daemon-uid>`.
Guard tests cover consent, unknown arguments, non-Linux rejection, non-root
rejection, missing renderer, helper refusal, matrix coverage and shell syntax.
Mocked lifecycle tests cover success, namespace-name collision, partial setup,
TERM during setup/creation, nft check/apply failure, probe failure and cleanup
failure. They assert all nft calls and veth creation stay inside owned
namespaces and that only successfully created namespace names are deleted.
Mocked success is **not live firewall evidence**.

Implementation evidence on December 20, 2026: all 13 guard/helper tests passed,
including eight mocked failure/signal cleanup scenarios. Bash and Python syntax
checks passed. The pure renderer example built, passed example-target Clippy
with warnings denied and rustfmt, rendered both formats, and rejected five
invalid CLI inputs. An initial build was temporarily blocked by concurrent
filter edits, then passed on retry. No pfctl/nft execution or privileged tests
were used to obtain this evidence.

## Linux: disposable-machine procedure, explicitly opt-in

Use a throwaway Linux VM with a console and snapshot, not a production host or
this Mac. Requirements: root inside the VM, Bash, Python 3, iproute2, nftables,
kernel network namespaces/veth/nft inet support, and IPv6 enabled for full
coverage. Container capability restrictions can reject namespace creation.
Do not loosen a host container's security settings merely to make this pass.

1. Build the example above **as an ordinary user inside Linux**. Review the
   checkout and helper scripts, then copy/install them and the executable to a
   trusted location accessible to root. Do not build a user-controlled checkout
   with sudo. The renderer and Python helper are trusted executable code, not
   inert inputs. Use a trusted PATH when running as root.
2. Inspect the harness and snapshot the VM. Have local console access. Running
   `--help` does not need privileges. Missing `--run` refuses before any resource
   creation. There is no sudo call or automatic elevation in the harness.
3. Only after explicit approval to perform live verification in that VM:

   ```sh
   sudo bash scripts/verify-firewall-linux.sh --run \
     --renderer "$PWD/target/debug/examples/render-firewall"
   ```

   `--ipv4-only` explicitly skips IPv6 and prints SKIP. It is partial coverage,
   never equivalent to a full pass. Without it, IPv6 setup failure fails the run.
4. Save stdout/stderr, exit status, kernel/ip/nft versions, renderer build commit
   and whether IPv6 was skipped. A successful final message must be accompanied
   by exit status zero, including successful cleanup.

### Topology and assertions

Two unique `fa-c-*` and `fa-s-*` namespaces are created. Both ends of the veth
pair are created inside the client namespace, with one moved to the server.
No interface is created in, moved from, or connected to the host network
namespace. Neither namespace has a default route. The only public-looking
addresses are aliases on the fixture server, reached by explicit /32 or /128
routes over the test veth. No packet goes to a real public resolver. No system
resolver configuration is read or edited by the probes.

The client uses 10.203.0.1 and fd42:fa::1. The server uses 10.203.0.2 and
fd42:fa::2, plus 1.1.1.1, 203.0.113.53, 203.0.113.80,
2606:4700:4700::1111, 2001:db8::53 and 2001:db8::80. A second fixture in the
client provides loopback endpoints. Ports 53, 853, 443 and 18080 are tested over
both TCP and UDP, with fresh sockets for each probe. The probes drop all
supplementary groups, GID and UID to 65534 (ordinary client) or 65533 (the
rendered daemon exemption). No accounts are created or changed.

| Phase | Ordinary UID 65534 | Daemon UID 65533 |
| --- | --- | --- |
| Baseline, no rules | All fixture endpoints reachable | All reachable |
| Rules loaded and loaded again | Public DNS/DoT rejected; listed DoH 443 rejected | All reachable |
| Rules loaded | Loopback/private endpoints, unlisted 443 and port 18080 reachable | All reachable |
| Owned table removed | All endpoints reachable again | All reachable |

With IPv6, each phase has 160 probes (80 per UID), 640 over all four phases.
IPv4-only has half that coverage. A timeout, missing route, incorrect echo or
address-family setup error fails rather than counting as successful rejection.
Only explicit refused/permission-denied socket errors count as rejection, with
baseline, exempt-UID and recovery controls guarding against absent listeners.
Local checks cover representative loopback/private IPv4 and loopback/ULA IPv6,
not every address in the renderer's local ranges.

All nft calls use `ip netns exec "$client" nft ...`, including syntax validation,
application, reapplication and deleting `inet fuck_ads_enforce`. The host main
ruleset is never read, replaced or flushed. The table's normal renderer name is
safe because it exists only in the new client namespace. This uses namespace
isolation and lifecycle behavior documented by iproute2's `ip-netns(8)` and nft
inet/reject behavior documented by the nftables project (references below).

### Cleanup and failure handling

EXIT, INT, TERM and HUP cleanup kills only processes reported inside namespaces
successfully created by this invocation, deletes only those namespace names,
and removes its unique temporary directory. It never uses `ip netns del -all`,
host nft commands, host firewall snapshots/restores, or global process matching.
Cleanup errors produce a nonzero result. Namespace deletion alone does not stop
resident processes, which is why processes are terminated first.

SIGKILL, power loss, kernel hangs and namespace deletion failures cannot be
handled reliably by shell traps. Printed namespace names identify this run's
resources. In that case, use the VM console to inspect **those exact names**,
terminate their processes and delete those namespaces, or discard the VM.
Never run wildcard cleanup against namespaces from another run. Never flush
host rules as a recovery step.

## macOS: manual disposable-machine runbook only

**Do not execute this on the developer's Mac. There is no macOS live script.**
Use a snapshotted, disposable macOS machine with console access and a separate
controlled lab peer on a disconnected virtual network. Do not use public DNS
services as fixtures. Do not change system DNS/proxy settings, enable the app's
service lifecycle, edit `/etc/pf.conf`, reload the main ruleset, or flush global
rules/states. The system's installed `man pfctl` and `man pf.conf` are the
primary authority for the tested macOS release.

### Preflight and baseline, performed manually on the disposable machine

1. Obtain explicit operator approval, verify `uname -s` is Darwin, record the VM
   identity/snapshot and OS version, and set a consent variable only there:
   `export FUCKADS_DISPOSABLE_PF_CONSENT=YES`. Each mutating command below must
   be preceded by checking that variable and the VM identity. This is a manual
   safety checklist, not an automation guarantee.
2. Build `render-firewall` without privileges. Render `pf <daemon-uid>` to a
   temporary file, using the UID of an existing disposable test account distinct
   from the ordinary probe account. Inspect it. Parse it with
   `sudo pfctl -n -a "$anchor" -f "$rules"` only after selecting the anchor below.
3. Choose a fresh unique direct child such as
   `com.apple/249.FuckAdsVerify-<random-hex>` as `$anchor`, not the application's
   production `com.apple/250.FuckAds` anchor. Record it durably. Verify it has no
   rules, tables or child anchors before claiming ownership. Check the *active*
   main ruleset includes a traversed `anchor "com.apple/*"` path. If not, stop
   and discard the environment. Do not insert or reload a main anchor rule.
4. Record `sudo pfctl -sr`, `sudo pfctl -si`, `sudo pfctl -s References`,
   `sudo pfctl -a "$anchor" -sr` and anchor table listings as baselines. Arrange
   cleanup and record any enable token before beginning probes. Never use a
   global disable/flush command to restore the baseline.
5. On the disconnected lab peer, provide controlled TCP/UDP echoes on 53, 853,
   443 and 18080 at the same public-looking IPv4/IPv6 fixture aliases listed
   above and a private/ULA address. Use only explicit lab routes on the VM's
   dedicated test NIC, no default route or Internet bridge. Record every route
   added so it can be removed exactly. Use numeric addresses and new sockets.
   If any baseline probe fails for either account, stop before applying rules.
   The Linux helper deliberately refuses host execution and is not a macOS
   server launcher. Prepare an independently reviewed lab-peer echo service.

### Load, verify, remove

Perform each privileged operation manually after verifying consent and VM
identity. Install cleanup before loading: on exit/signal flush **only this
anchor's rules and tables**, release **only the token this run acquired**, and
remove only recorded test routes/processes/files. Keep a console recovery copy
of these instructions. If cleanup fails, discard the VM instead of broadening
cleanup scope.

1. Use `sudo pfctl -E`, capture its printed reference token and save it. Do not
   use bare `-e` or `-d`. Abort if you cannot identify the acquired token.
2. Load the parsed real renderer file with
   `sudo pfctl -a "$anchor" -f "$rules"`. The `-a` argument is mandatory.
3. Repeat the Linux matrix manually under both existing test accounts: public
   DNS/DoT TCP and UDP rejected for ordinary UID, known-DoH 443 TCP/UDP rejected,
   daemon UID exempt, private/ULA destinations and unlisted 443/18080 reachable.
   Include IPv4 and IPv6 and local loopback where pf's active interface/skip
   policy permits observation. Record skipped cells explicitly. Use fresh
   connections/source ports so preexisting pf states do not mask new rules.
   Do not flush states to make a test pass.
4. Remove only owned rules with `sudo pfctl -a "$anchor" -F rules`, then only
   owned anchor tables with `sudo pfctl -a "$anchor" -F Tables`. Do not use
   `-F all`, `-F states`, wildcard anchors, or any unqualified flush.
5. Repeat all baseline probes to prove connectivity recovery. Release the exact
   saved reference using `sudo pfctl -X "$token"` once. Do not release tokens
   owned by other services. Confirm owned anchor rules/tables are empty and main
   rule text is unchanged. Remove only recorded lab routes and fixture processes,
   then discard/revert the VM snapshot.

Capture commands, per-cell outcomes, pre/post main rules, owned-anchor state,
cleanup outcome and any unexecuted/skipped cells. Prepared instructions or a
parse-only pass are not evidence of macOS enforcement.

## Primary references

- iproute2 `ip-netns(8)`: `https://github.com/iproute2/iproute2/blob/main/man/man8/ip-netns.8.in`
- nftables project, inet families: `https://wiki.nftables.org/wiki-nftables/index.php/Nftables_families`
- nftables project, rejects: `https://wiki.nftables.org/wiki-nftables/index.php/Rejecting_traffic`
- nftables project, socket UID matching: `https://wiki.nftables.org/wiki-nftables/index.php/Matching_packet_metainformation`
- Apple-shipped macOS manuals: `man pfctl`, `man pf.conf` on the disposable test OS.
