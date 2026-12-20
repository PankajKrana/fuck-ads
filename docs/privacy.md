# Privacy: exactly what FuckAds stores and sends

## Network connections FuckAds makes

| Destination | When | What is sent |
|---|---|---|
| Your DNS upstreams (default: Cloudflare, Google, over HTTPS) | For every allowed query not in the cache | The queried name and type, with no client options |
| Bootstrap DNS servers (default 1.1.1.1, 8.8.8.8) | When the DoH hostnames themselves need resolving | Only the DoH server hostnames |
| Filter-list servers | Every `update_interval_hours` (default 12) | A standard HTTPS GET with `If-None-Match`/`If-Modified-Since` and the user agent `fuck-ads/<version>` |

Nothing else. FuckAds has **no telemetry, analytics, crash reporting, or
update pings**, and `privacy.telemetry = true` is rejected as invalid.

## Data stored on disk

| File | Content | Retention |
|---|---|---|
| `config.toml` | Your settings | Until you change it |
| `data/user-rules.json` | Domains you allowed or blocked | Until you remove them |
| `data/lists/*.txt` | Downloaded filter lists, plus the previous version | Replaced on update |
| `data/update-state.json` | ETag, Last-Modified, SHA-256, rule count, and last update time per list | Replaced on update |
| `data/stats.json` | Per local calendar day: total queries, blocked count, counts per category, cache hits, upstream failures, and (if `stats.record_blocked_domains`) how often each **blocked** domain was blocked, capped at 2,000 domains per day | `stats.retention_days` (default 30); `sudo fuck-ads stats reset` clears it |
| `system-state.json` (root-only) | The DNS settings that were in place before `enable` | Until `disable` |

**Never stored:** allowed (visited) domains, timestamps of individual
queries, client IP addresses, full URLs, page content, or cookies.

## Logs

Logs record service events such as startup, rule counts, update results,
and errors. They do not contain queried names unless you set
`privacy.log_blocked = true`, and even then only *blocked* names are logged.

## Browser extension

The extension sends the local FuckAds service the **hostname** of each frame
and the class/id names present in the page, so the service can pick matching
cosmetic filters. This data goes only to the local process through native
messaging and is never stored. Network blocking runs inside the browser
(`declarativeNetRequest`); requested URLs are never sent to FuckAds.

## Local filtering proxy (off by default)

If you enable `[proxy]`, apps you point at it send it the hostname of each
HTTPS connection (`CONNECT host:443`) and the full URL of each plain
`http://` request. The proxy never decrypts HTTPS and never sees HTTPS URLs.
It keeps nothing: URLs and allowed hostnames are not logged or stored, and
only the counts of blocked requests are added to the normal statistics. It
listens on loopback only.

Only when `privacy.log_blocked = true`, blocked proxy log events may also
include the local client's PID and process basename. On Linux and macOS this
is a best-effort lookup of both TCP endpoints using the system `lsof` utility
(`/usr/bin/lsof` on Linux, `/usr/sbin/lsof` on macOS), without privilege
escalation. Numeric addresses disable DNS resolution. No process paths or
command lines are requested or logged, and no process identity is added to
statistics or retained as application history. Your service log retention
settings govern the opt-in log events themselves.

Missing utilities, OS permissions, process exits, ambiguous ownership, lookup
capacity, and timeouts can leave identity unknown. Attribution is diagnostic,
not authentication, and never changes a filtering decision. At most two
lookups run concurrently, with no waiting queue, a 300 ms utility deadline,
a further bounded 100 ms cleanup wait, and a 64 KiB output limit. Timed-out
or cancelled utilities are killed. No allowed-request attribution or logging
is performed. The utility may inspect OS process/socket tables within that
bounded invocation, but the proxy does not scan process directories.

## Reducing stored data further

```toml
[stats]
enabled = false                  # no statistics at all
# or
record_blocked_domains = false   # counts only, no domain names
```
