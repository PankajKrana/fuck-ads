#!/usr/bin/env bash
# Live execution is intentionally separate from cargo test and guard tests.
set -euo pipefail
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    echo 'Usage: verify-firewall-linux.sh --run --renderer /absolute/path/render-firewall [--ipv4-only]'
    echo 'Explicit --run consent required. Only for a disposable Linux machine.'
}
run=0
renderer=''
ipv6=1
while (($#)); do
    case "$1" in
        --help) usage; exit 0 ;;
        --run) run=1; shift ;;
        --renderer) (($# >= 2)) || fail 'Missing renderer path'; renderer=$2; shift 2 ;;
        --ipv4-only) ipv6=0; shift ;;
        *) fail "Unknown argument: $1" ;;
    esac
done
((run)) || fail 'Explicit --run consent is required; no changes made.'
[[ $(uname -s) == Linux ]] || fail 'Linux only. macOS requires the disposable-machine runbook.'
[[ $(id -u) == 0 ]] || fail 'Run as root only in a disposable Linux machine.'
[[ $renderer == /* && -f $renderer && -x $renderer ]] || fail 'Provide an absolute executable renderer path.'
for tool in ip nft python3 mktemp chmod rm sleep; do
    command -v "$tool" >/dev/null || fail "Missing dependency: $tool"
done
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fixture=$base/firewall-fixture.py
[[ -f $fixture ]] || fail 'Missing firewall fixture helper.'
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/fuckads-firewall.XXXXXXXX")
tag=${work##*.}
client=fa-c-$tag
server=fa-s-$tag
client_owned=0
server_owned=0
cleanup() {
    local status=$? ns owned pid pids failed=0
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    for owned in "$client_owned:$client" "$server_owned:$server"; do
        [[ $owned == 1:* ]] || continue
        ns=${owned#*:}
        # Only processes in namespaces successfully created by this invocation.
        pids=$(ip netns pids "$ns") || failed=1
        for pid in $pids; do
            kill -KILL "$pid" 2>/dev/null || true
        done
        ip netns delete "$ns" || failed=1
    done
    wait 2>/dev/null
    rm -rf -- "$work"
    if ((failed)); then
        echo 'Cleanup failed: inspect the owned namespace names above in this disposable VM.' >&2
        ((status != 0)) || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
printf 'Owned test names (only after successful creation): %s %s\n' "$client" "$server"
# Render before creating any namespace. Never build code as root in this harness.
"$renderer" nft 65533 > "$work/rules.nft"
[[ -s $work/rules.nft ]] || fail 'Empty renderer output.'
create_namespace() {
    local ns=$1 owner=$2 status=0 signal_status=0
    # Bash handles a pending signal after ip exits, before the next assignment.
    # Defer exiting until ownership is recorded so that successful adds cannot leak.
    trap 'signal_status=130' INT
    trap 'signal_status=143' TERM
    trap 'signal_status=129' HUP
    if ip netns add "$ns"; then
        printf -v "$owner" '%s' 1
    else
        status=$?
    fi
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    ((signal_status == 0)) || exit "$signal_status"
    return "$status"
}
create_namespace "$client" client_owned
create_namespace "$server" server_owned
# Create both veth ends inside the client namespace, never in the host namespace.
ip -n "$client" link add test-c type veth peer name test-s
ip -n "$client" link set test-s netns "$server"
for ns in "$client" "$server"; do ip -n "$ns" link set lo up; done
ip -n "$client" addr add 10.203.0.1/24 dev test-c
ip -n "$server" addr add 10.203.0.2/24 dev test-s
ip -n "$client" link set test-c up
ip -n "$server" link set test-s up
for address in 1.1.1.1 203.0.113.53 203.0.113.80; do
    ip -n "$server" addr add "$address/32" dev lo
    ip -n "$client" route add "$address/32" via 10.203.0.2
done
if ((ipv6)); then
    ip -n "$client" -6 addr add fd42:fa::1/64 dev test-c nodad
    ip -n "$server" -6 addr add fd42:fa::2/64 dev test-s nodad
    for address in 2606:4700:4700::1111 2001:db8::53 2001:db8::80; do
        ip -n "$server" -6 addr add "$address/128" dev lo nodad
        ip -n "$client" -6 route add "$address/128" via fd42:fa::2
    done
else
    echo 'SKIP IPv6: explicitly requested --ipv4-only (not full verification).'
fi
# Helpers and directory must be readable by the probe UIDs after dropping privileges.
chmod 755 "$work"
for ns in "$client" "$server"; do
    ip netns exec "$ns" python3 "$fixture" --run-in-disposable-netns serve "$work/$ns.ready" "$ipv6" &
done
for ns in "$client" "$server"; do
    ready=0
    for ((attempt=0; attempt<100; attempt++)); do
        if [[ -f $work/$ns.ready ]]; then ready=1; break; fi
        sleep 0.05
    done
    ((ready)) || fail "Fixture startup failed: $ns"
done
probe() { ip netns exec "$client" python3 "$fixture" --run-in-disposable-netns matrix "$1" "$ipv6"; }
probe baseline
# Every nft invocation is explicitly in the disposable client namespace.
ip netns exec "$client" nft --check --file "$work/rules.nft"
ip netns exec "$client" nft --file "$work/rules.nft"
probe enforced
# Verify idempotent replacement using the real renderer's table/delete pair.
ip netns exec "$client" nft --file "$work/rules.nft"
probe enforced
ip netns exec "$client" nft delete table inet fuck_ads_enforce
probe restored
echo 'PASS: baseline, enforcement, reapply and removal recovery. Cleanup follows.'
