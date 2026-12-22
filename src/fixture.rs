//! One literal HTTP response on private loopback for offline runs.
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use nix::unistd::Pid;
use serde::{Deserialize, Serialize};

const LIMIT: usize = 64 * 1024;

/// The literal route and response. Unknown fields are refused to surface typos.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    method: String,
    path: String,
    status: u16,
    body: String,
}

impl Fixture {
    fn read(source: impl Read) -> Result<Self, String> {
        let mut bytes = Vec::new();
        source
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > LIMIT {
            return Err("fixture exceeds 64 KiB".into());
        }
        let value: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid fixture: {e}"))?;
        if !matches!(
            value.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) || !value.path.starts_with('/')
            || value.path.len() > 2048
            || !value.path.bytes().all(|b| b.is_ascii_graphic())
            || !(200..=599).contains(&value.status)
            || (matches!(value.status, 204 | 205 | 304) && !value.body.is_empty())
        {
            return Err(
                "fixture requires an HTTP method, an ASCII /path, and a status from 200 to 599"
                    .into(),
            );
        }
        Ok(value)
    }

    /// Any fixture.
    #[cfg(test)]
    pub(crate) fn for_a_test() -> Self {
        Self {
            method: "GET".into(),
            path: "/".into(),
            status: 200,
            body: "x".into(),
        }
    }

    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        Self::read(File::open(path).map_err(|e| format!("fixture {}: {e}", path.display()))?)
    }

    /// Start the helper after X has acquired the workload's full restrictions.
    /// The only descriptor the helper returns data on is its private ready pipe.
    /// `exe` is this playpen as the command's ID can run it.
    pub(crate) fn start(&self, exe: &std::path::Path) -> Result<String, String> {
        let (io, peer) = UnixStream::pair().map_err(|e| e.to_string())?;
        let timeout = Some(Duration::from_secs(5));
        io.set_read_timeout(timeout).map_err(|e| e.to_string())?;
        io.set_write_timeout(timeout).map_err(|e| e.to_string())?;
        let input = peer.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = crate::sandbox::ToolCommand::new(exe);
        // The helper reads no variable, and it runs as the command's ID: the
        // command can read its /proc/<pid>/environ, so under --profile native
        // an inherited environment would undo the allowlist (bn-vsa).
        cmd.env_clear().args(["probe", "http-fixture"]);
        // An orphan, which the namespace's init adopts: the workload can
        // then wait for its own children without waiting for the fixture.
        let (launcher, mut status) =
            crate::tool_start::start_orphan(&cmd, OwnedFd::from(input), OwnedFd::from(peer))
                .map_err(|e| format!("cannot start HTTP fixture: {e}"))?;
        let deadline = Instant::now() + crate::sandbox::tool_wait::FIXTURE;
        launcher_ended(launcher, exe, deadline)?;
        // Its exec is bounded (bn-1nil). A server stuck in it is not killed
        // here: this refusal ends the run, and with it the PID namespace
        // the server is in.
        loop {
            match crate::tool_start::exec_status(&mut status) {
                Some(Ok(())) => break,
                Some(Err(errno)) => {
                    return Err(format!(
                        "cannot start HTTP fixture: {}",
                        std::io::Error::from_raw_os_error(errno)
                    ));
                }
                None if Instant::now() >= deadline => {
                    return Err(format!(
                        "the HTTP fixture ({} probe http-fixture) did not start within {} s (its exec had not finished)",
                        exe.display(),
                        crate::sandbox::tool_wait::FIXTURE.as_secs()
                    ));
                }
                None => std::thread::sleep(Duration::from_millis(2)),
            }
        }
        serde_json::to_writer(&io, self).map_err(|e| e.to_string())?;
        io.shutdown(Shutdown::Write).map_err(|e| e.to_string())?;
        // A server that never answers costs 5 s (bn-3cwg): its launcher,
        // reaped above, exited at once, whatever the server does.
        let line = ready_line(&io, Instant::now() + Duration::from_secs(5)).map_err(|e| {
            format!(
                "the HTTP fixture ({} probe http-fixture) did not say it was ready within 5 s: {e}",
                exe.display()
            )
        })?;
        let port = line
            .strip_suffix('\n')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0)
            .ok_or("HTTP fixture did not report a listening port")?;
        Ok(format!("http://127.0.0.1:{port}"))
    }

    fn handle(&self, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut reader = BufReader::new(&stream).take(8192);
        let mut request = String::new();
        reader.read_line(&mut request)?;
        let mut words = request.split_ascii_whitespace();
        let matched = request.ends_with('\n')
            && words.next() == Some(self.method.as_str())
            && words.next() == Some(self.path.as_str())
            && matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            && words.next().is_none();
        let mut length = None;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let Some((key, value)) = line.split_once(':') else {
                return Ok(());
            };
            if key.eq_ignore_ascii_case("content-length") {
                let Some(n) = value
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n <= LIMIT as u64)
                else {
                    return Ok(());
                };
                if length.replace(n).is_some() {
                    return Ok(());
                }
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                return Ok(());
            }
        }
        let n = length.unwrap_or(0);
        let copied = std::io::copy(&mut reader.into_inner().take(n), &mut std::io::sink())?;
        if copied != n {
            return Ok(());
        }
        let (status, body) = if matched {
            (self.status, self.body.as_str())
        } else {
            (404, "route not found\n")
        };
        if matches!(status, 204 | 304) {
            return write!(
                stream,
                "HTTP/1.1 {status} Fixture\r\nConnection: close\r\n\r\n"
            );
        }
        write!(
            stream,
            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}

/// Reaps `launcher`, this process's child, which forks the server and
/// exits; one still there at `deadline`
/// ([`crate::sandbox::tool_wait::FIXTURE`] after its start) is killed and
/// named.
fn launcher_ended(launcher: Pid, exe: &Path, deadline: Instant) -> Result<(), String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if crate::sandbox::reap_within(launcher, left).is_ok() {
        return Ok(());
    }
    // Not reaped, so the PID is still its own.
    let _ = nix::sys::signal::kill(launcher, nix::sys::signal::Signal::SIGKILL);
    let left = crate::sandbox::reap_within(launcher, crate::sandbox::REAP_WAIT)
        .err()
        .map_or_else(String::new, |why| format!("; it was left running: {why}"));
    Err(format!(
        "the HTTP fixture's launcher ({} probe http-fixture) did not end within {} s and was killed{left}",
        exe.display(),
        crate::sandbox::tool_wait::FIXTURE.as_secs()
    ))
}

/// The first line on `io`, or its first 32 bytes, or what came before its
/// end; by `end`, however often a signal interrupts the wait (`read_line`
/// starts the socket's whole timeout again after each).
fn ready_line(mut io: &UnixStream, end: Instant) -> std::io::Result<String> {
    let mut line = Vec::new();
    while line.len() < 32 && !line.contains(&b'\n') {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        io.set_read_timeout(Some(left))?;
        let mut b = [0_u8; 1];
        match io.read(&mut b) {
            Ok(0) => break,
            Ok(_) => line.push(b[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(line).map_err(|_| std::io::ErrorKind::InvalidData.into())
}

/// Private helper entry point inside the offline sandbox.
pub(crate) fn serve() -> Result<(), String> {
    let fixture = Fixture::read(std::io::stdin().lock())?;
    let listener =
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    writeln!(std::io::stdout().lock(), "{port}").map_err(|e| e.to_string())?;
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let _ = fixture.handle(s);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A launcher that does not exit is killed at the 5 s of spec section 5
    /// and said so; one that has exited is no error (bn-1nil's independent
    /// review, finding 2: the refusal said "after SIGKILL" with none sent,
    /// at 2 s, and left it running).
    #[test]
    fn a_fixture_launcher_that_does_not_end_is_killed_at_5_s_and_named() {
        let started = |program: &str, args: &[&str]| {
            let mut cmd = crate::sandbox::ToolCommand::new(program);
            cmd.args(args);
            crate::tool_start::start(&cmd, None, false)
                .expect("started")
                .pid
        };
        let exe = Path::new("/run/playpen");
        let bound = crate::sandbox::tool_wait::FIXTURE;
        assert_eq!(
            launcher_ended(started("true", &[]), exe, Instant::now() + bound),
            Ok(())
        );
        let pid = started("sleep", &["60"]);
        let from = Instant::now();
        let e = launcher_ended(pid, exe, from + bound);
        let took = from.elapsed();
        assert_eq!(
            e,
            Err("the HTTP fixture's launcher (/run/playpen probe http-fixture) did not end within 5 s and was killed".to_owned())
        );
        assert!(
            took >= Duration::from_secs(5) && took < Duration::from_secs(7),
            "{took:?}"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "PID {pid} is still there"
        );
    }

    /// bn-3cwg: a fixture server that never says it is ready costs the
    /// socket's 5 s and is named; the wait for its launcher, which forks it
    /// and exits, is not where the time goes.
    #[test]
    fn a_fixture_that_never_says_it_is_ready_costs_5_s_and_is_named() {
        let dir = std::env::temp_dir().join(format!("bn3cwg-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let exe = dir.join("playpen");
        let pid = dir.join("pid");
        crate::sandbox::tests::write_script(
            &exe,
            &format!("echo $$ >{}; exec sleep 600", pid.display()),
        );
        let fixture = Fixture::read(&br#"{"method":"GET","path":"/","status":200,"body":"x"}"#[..])
            .expect("a fixture");
        let started = std::time::Instant::now();
        let e = fixture.start(&exe).err().unwrap_or_default();
        let took = started.elapsed();
        if let Some(p) = std::fs::read_to_string(&pid)
            .ok()
            .and_then(|t| t.trim().parse::<i32>().ok())
        {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(p),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
        assert!(
            took >= Duration::from_secs(5) && took < Duration::from_secs(7),
            "{took:?}"
        );
        assert!(
            e.starts_with(&format!(
                "the HTTP fixture ({} probe http-fixture) did not say it was ready within 5 s: ",
                exe.display()
            )),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
