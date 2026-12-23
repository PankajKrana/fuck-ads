//! Best-effort local TCP ownership for opt-in blocked diagnostics only.

use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
}

pub(crate) async fn lookup(client: SocketAddr, listener: SocketAddr) -> Option<ProcessIdentity> {
    if !client.ip().is_loopback()
        || !listener.ip().is_loopback()
        || client.is_ipv4() != listener.is_ipv4()
    {
        return None;
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        // Never queue attribution work. The cap applies across all proxy listeners.
        let _permit = LOOKUP_SLOTS.try_acquire().ok()?;
        let mut command = tokio::process::Command::new(LSOF);
        let family = if client.is_ipv4() { "4" } else { "6" };
        let host = match client.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        command.args([
            "-nP",
            "-l",
            "-w",
            "-b",
            "-O",
            "-a",
            "-sTCP:ESTABLISHED",
            "-Fpcfn",
            "+c0",
            &format!("-i{family}TCP@{host}:{}", client.port()),
        ]);
        let output = run_command(command, LOOKUP_TIMEOUT).await?;
        parse_output(&output, client, listener)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

#[cfg(target_os = "macos")]
const LSOF: &str = "/usr/sbin/lsof";
#[cfg(target_os = "linux")]
const LSOF: &str = "/usr/bin/lsof";
#[cfg(any(target_os = "macos", target_os = "linux"))]
static LOOKUP_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
#[cfg(any(target_os = "macos", target_os = "linux"))]
const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const MAX_OUTPUT: usize = 64 * 1024;

/// No shell, DNS lookups, inherited input, stderr collection, or unbounded output.
/// kill_on_drop covers cancellation (including proxy shutdown). Explicit cleanup
/// kills and reaps on timeout/overflow, with a second bounded wait for reaping.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
async fn run_command(
    mut command: tokio::process::Command,
    budget: std::time::Duration,
) -> Option<Vec<u8>> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command.env("LC_ALL", "C");
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?.take((MAX_OUTPUT + 1) as u64);
    let mut output = Vec::new();
    let result = tokio::time::timeout(budget, async {
        stdout.read_to_end(&mut output).await.ok()?;
        if output.len() > MAX_OUTPUT {
            return None;
        }
        child.wait().await.ok()?.success().then_some(())
    })
    .await;
    if matches!(result, Ok(Some(()))) {
        return Some(output);
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), child.wait()).await;
    None
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_output(
    output: &[u8],
    client: SocketAddr,
    listener: SocketAddr,
) -> Option<ProcessIdentity> {
    let output = std::str::from_utf8(output).ok()?;
    let mut pid = None;
    let mut name = None;
    let mut found = None;
    for line in output.lines() {
        let (tag, value) = line.split_at_checked(1)?;
        match tag {
            "p" => {
                pid = value.parse::<u32>().ok().filter(|pid| *pid != 0);
                name = None;
            }
            "c" => {
                let basename = value.rsplit('/').next()?;
                name = (!basename.is_empty()
                    && basename.len() <= 256
                    && !basename.chars().any(char::is_control))
                .then(|| basename.to_owned());
            }
            "n" => {
                let Some((source, destination)) = value.split_once("->") else {
                    continue;
                };
                if source.parse::<SocketAddr>().ok() != Some(client)
                    || destination.parse::<SocketAddr>().ok() != Some(listener)
                {
                    continue;
                }
                let identity = ProcessIdentity {
                    pid: pid?,
                    name: name.clone()?,
                };
                if found.as_ref().is_some_and(|previous| previous != &identity) {
                    return None;
                }
                found = Some(identity);
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    // A child process started by another test can briefly hold this test's sockets.
    #[cfg(unix)]
    static LIVE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const MAX_BEST_EFFORT_LOOKUPS: usize = 20;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn saturated_lookup_capacity_returns_unknown_without_queueing() {
        let _test_guard = LIVE_TEST_LOCK.lock().await;
        let _permits = LOOKUP_SLOTS.acquire_many(2).await.unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            lookup(addr("127.0.0.1:50000"), addr("127.0.0.1:8080")),
        )
        .await
        .unwrap();
        assert_eq!(result, None);
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn parse(s: &str) -> Option<ProcessIdentity> {
        parse_output(
            s.as_bytes(),
            addr("127.0.0.1:50000"),
            addr("127.0.0.1:8080"),
        )
    }

    #[test]
    fn matches_entire_directed_endpoint_tuple() {
        let output = "p42\ncBrowser\nf3\nn127.0.0.1:50000->127.0.0.1:8080\n";
        assert_eq!(
            parse(output),
            Some(ProcessIdentity {
                pid: 42,
                name: "Browser".into()
            })
        );
        for connection in [
            "127.0.0.1:50001->127.0.0.1:8080",
            "127.0.0.1:50000->127.0.0.1:8081",
            "127.0.0.2:50000->127.0.0.1:8080",
            "127.0.0.1:50000->127.0.0.2:8080",
            "127.0.0.1:8080->127.0.0.1:50000",
            "[::1]:50000->[::1]:8080",
        ] {
            assert_eq!(parse(&format!("p42\ncBrowser\nf3\nn{connection}\n")), None);
        }
    }

    #[test]
    fn supports_ipv6_without_conflating_mapped_ipv4() {
        let output = b"p42\ncBrowser\nf3\nn[::1]:50000->[::1]:8080\n";
        assert!(parse_output(output, addr("[::1]:50000"), addr("[::1]:8080")).is_some());
        assert_eq!(
            parse_output(output, addr("[::ffff:127.0.0.1]:50000"), addr("[::1]:8080")),
            None
        );
    }

    #[test]
    fn unknown_malformed_and_ambiguous_ownership_are_not_attributed() {
        assert_eq!(parse(""), None);
        assert_eq!(
            parse("p0\ncBrowser\nf3\nn127.0.0.1:50000->127.0.0.1:8080\n"),
            None
        );
        let one = "p42\ncBrowser\nf3\nn127.0.0.1:50000->127.0.0.1:8080\n";
        assert_eq!(
            parse(&format!(
                "{one}p43\ncOther\nf4\nn127.0.0.1:50000->127.0.0.1:8080\n"
            )),
            None
        );
        assert_eq!(parse("p42\nf3\nn127.0.0.1:50000->127.0.0.1:8080\n"), None);
    }

    #[test]
    fn identity_is_basename_only() {
        assert_eq!(
            parse("p42\nc/path/to/Browser\nf3\nn127.0.0.1:50000->127.0.0.1:8080\n")
                .unwrap()
                .name,
            "Browser"
        );
    }

    #[tokio::test]
    async fn non_loopback_and_mixed_families_are_unknown() {
        assert_eq!(
            lookup(addr("192.0.2.1:50000"), addr("127.0.0.1:8080")).await,
            None
        );
        assert_eq!(
            lookup(addr("[::1]:50000"), addr("127.0.0.1:8080")).await,
            None
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_utility_is_killed_without_stalling_executor() {
        let _test_guard = LIVE_TEST_LOCK.lock().await;
        let mut command = tokio::process::Command::new("/bin/sleep");
        command.arg("10");
        let start = std::time::Instant::now();
        let result = run_command(command, std::time::Duration::from_millis(30)).await;
        assert!(result.is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_output_is_unknown() {
        let _test_guard = LIVE_TEST_LOCK.lock().await;
        let mut command = tokio::process::Command::new("/usr/bin/yes");
        command.arg("x");
        assert!(
            run_command(command, std::time::Duration::from_secs(1))
                .await
                .is_none()
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn live_loopback_connection_is_owned_by_this_process() {
        let _test_guard = LIVE_TEST_LOCK.lock().await;
        if !std::path::Path::new(if cfg!(target_os = "macos") {
            "/usr/sbin/lsof"
        } else {
            "/usr/bin/lsof"
        })
        .is_file()
        {
            eprintln!("lsof unavailable: live ownership test skipped");
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_accepted, _) = listener.accept().await.unwrap();
        let mut identity = None;
        for _ in 0..MAX_BEST_EFFORT_LOOKUPS {
            identity = lookup(client.local_addr().unwrap(), client.peer_addr().unwrap()).await;
            if identity.is_some() {
                break;
            }
        }
        let identity = identity.unwrap();
        assert_eq!(identity.pid, std::process::id());
        assert!(!identity.name.is_empty());
        assert!(!identity.name.contains('/'));
    }
}
