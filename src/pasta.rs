//! Starting and stopping `pasta` for the sandbox's network namespace.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::capture::Capture;

/// Options that turn off everything in pasta that would reach the host or
/// accept traffic from outside, apart from plain outbound forwarding.
pub const OPTIONS: &[&str] = &[
    "--config-net",
    "--quiet",
    // No inbound port forwarding from the host into the namespace.
    "--tcp-ports",
    "none",
    "--udp-ports",
    "none",
    // No forwarding from the namespace's loopback to the host's ports
    // (pasta's default "auto" would make host loopback services appear on
    // 127.0.0.1 inside).
    "--tcp-ns",
    "none",
    "--udp-ns",
    "none",
    // Do not map the gateway (or any address) to the host's loopback.
    "--map-host-loopback",
    "none",
    // No DNS: no resolver addresses, no search list, no DNS forwarding.
    "--dns",
    "none",
    "--search",
    "none",
    "--no-dhcp",
    "--no-dhcpv6",
    "--no-ra",
];

/// With a capture, how long [`Pasta::stop`] waits for pasta to exit by
/// itself. pasta looks once a second whether the namespace's process is
/// gone.
const SELF_EXIT_WAIT: Duration = Duration::from_secs(2);

/// With a capture, how long playpen waits for pasta to exit after SIGTERM.
const TERM_WAIT: Duration = Duration::from_secs(1);

/// The full argument list for attaching to `target`'s namespaces, with
/// `--pcap NAME` when there is a capture.
#[must_use]
pub fn args(pid_file: &Path, target: Pid, pcap: Option<&OsStr>) -> Vec<OsString> {
    let mut v: Vec<OsString> = OPTIONS.iter().map(OsString::from).collect();
    v.push("--pid".into());
    v.push(pid_file.into());
    if let Some(name) = pcap {
        v.push("--pcap".into());
        v.push(name.into());
    }
    v.push(target.to_string().into());
    v
}

/// A running pasta.
#[derive(Debug)]
pub struct Pasta {
    pid: Option<Pid>,
    dir: PathBuf,
    /// Whether it writes a capture, which must be complete when it stops.
    capture: bool,
}

/// Starts pasta attached to `target`'s user and network namespaces and
/// waits until it has configured the namespace (pasta forks to the
/// background only after that).
///
/// With a capture, pasta starts in the capture's directory and opens the
/// file by its bare name; it does that, and writes the pcap header, before
/// it forks to the background.
///
/// # Errors
/// When pasta cannot run or exits with an error, or did not write the
/// capture.
pub fn start(pasta: &Path, target: Pid, capture: Option<&Capture>) -> Result<Pasta, String> {
    let dir = crate::sandbox::private_dir()?;
    // Absolute, as pasta may start in the capture's directory.
    let pid_file =
        std::path::absolute(dir.join("pasta.pid")).unwrap_or_else(|_| dir.join("pasta.pid"));
    let mut command = Command::new(pasta);
    command.args(args(&pid_file, target, capture.map(Capture::name)));
    if let Some(c) = capture {
        command.current_dir(c.pasta_dir());
    }
    // Bounded (bn-3cwg): at b7bfac96 a pasta in uninterruptible sleep held
    // its stderr open and the launcher never returned. pasta's daemon
    // starts a session of its own and points its standard streams at
    // /dev/null, so the pipes close once it is up; nothing is killed then.
    let out = crate::sandbox::run_tool_detached(command, crate::sandbox::tool_wait::PASTA);
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let left = abandon(&pid_file, &dir);
            return Err(format!(
                "pasta did not come up: {} {e}{left}",
                pasta.display()
            ));
        }
    };
    if !out.status.success() {
        let left = abandon(&pid_file, &dir);
        return Err(format!(
            "pasta did not come up ({}): {}{left}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let pid = read_pid(&pid_file);
    let running = Pasta {
        pid,
        dir,
        capture: capture.is_some(),
    };
    if let Some(c) = capture
        && let Err(e) = c.check_written()
    {
        // Dropping `running` stops pasta.
        let said = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if said.is_empty() {
            e
        } else {
            format!("{e}: {said}")
        });
    }
    Ok(running)
}

impl Pasta {
    /// Its process ID, from its PID file.
    #[must_use]
    pub const fn pid(&self) -> Option<Pid> {
        self.pid
    }

    /// Stops pasta if it is still running and removes its files. Called
    /// once the namespace's process has been reaped; pasta then exits on
    /// its own within a second.
    ///
    /// With a capture, playpen waits for that (up to [`SELF_EXIT_WAIT`])
    /// and returns only once pasta has exited, so the file is complete.
    /// pasta writes each packet as it goes, with two writes (record header,
    /// then frame), and exits on its own between packets. Its SIGTERM
    /// handler can run between the two writes and leave the last record
    /// cut, so SIGTERM comes only after the wait.
    pub fn stop(self) {
        if self.capture
            && let Some(pid) = self.pid
        {
            wait_gone(pid, SELF_EXIT_WAIT);
        }
        drop(self);
    }
}

/// On every way out of the run, an early error included.
impl Drop for Pasta {
    fn drop(&mut self) {
        if let Some(pid) = self.pid
            && is_pasta(pid)
        {
            let _ = kill(pid, Signal::SIGTERM);
            if self.capture {
                wait_gone(pid, TERM_WAIT);
            }
        }
        let _ = fs::remove_file(self.dir.join("pasta.pid"));
        let _ = fs::remove_dir(&self.dir);
    }
}

/// The PID in pasta's PID file, if it holds one.
fn read_pid(pid_file: &Path) -> Option<Pid> {
    fs::read_to_string(pid_file)
        .ok()
        .and_then(|t| t.trim().parse::<i32>().ok())
        .map(Pid::from_raw)
}

/// When [`start`] fails: stops the daemon pasta's PID file names, if that
/// PID is still a live pasta (as [`Pasta`]'s drop checks), then removes
/// pasta's files; says what it stopped or left. A daemon can be up when
/// the start fails: one that forked but kept a pipe makes the bounded
/// start fail at its deadline, and its PID file is the only handle on it
/// (review th-39iw3s of cr-cicu15, bn-3cwg). `SIGTERM`, then `SIGKILL`,
/// [`TERM_WAIT`] each; one that outlives both is named and left.
fn abandon(pid_file: &Path, dir: &Path) -> String {
    let said = match read_pid(pid_file) {
        Some(pid) if is_pasta(pid) => {
            let _ = kill(pid, Signal::SIGTERM);
            if wait_gone(pid, TERM_WAIT) {
                format!("; its daemon (PID {pid}) was stopped")
            } else {
                let _ = kill(pid, Signal::SIGKILL);
                if wait_gone(pid, TERM_WAIT) {
                    format!("; its daemon (PID {pid}) was killed")
                } else {
                    format!(
                        "; its daemon was left running: {}",
                        crate::sandbox::stuck(pid, TERM_WAIT)
                    )
                }
            }
        }
        _ => String::new(),
    };
    let _ = fs::remove_file(pid_file);
    let _ = fs::remove_dir(dir);
    said
}

/// Whether `pid` is a live (not zombie) pasta process.
fn is_pasta(pid: Pid) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // "PID (COMM) STATE ...": COMM may itself contain parentheses.
    let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
        return false;
    };
    let comm = stat.get(open + 1..close).unwrap_or_default();
    let state = stat.get(close + 1..).unwrap_or_default().trim_start();
    (comm.starts_with("pasta") || comm.starts_with("passt"))
        && !state.starts_with('Z')
        && !state.starts_with('X')
}

/// Waits up to `limit` for `pid` to stop being a live pasta. Returns
/// whether it has.
#[must_use]
pub fn gone(pid: Pid, limit: Duration) -> bool {
    wait_gone(pid, limit)
}

fn wait_gone(pid: Pid, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        if !is_pasta(pid) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review th-39iw3s of cr-cicu15: a pasta whose daemon writes its PID
    /// file but keeps stderr open fails the bounded start at its deadline;
    /// the daemon is stopped, said, and its files removed.
    #[test]
    fn a_daemon_that_keeps_a_pipe_is_stopped_when_the_start_fails() {
        // The name starts with "pasta", as is_pasta requires.
        let dir = std::env::temp_dir().join(format!("bn3cwg-pasta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let pasta = dir.join("pasta-held");
        crate::sandbox::tests::write_script(
            &pasta,
            "while [ $# -gt 0 ]; do [ \"$1\" = --pid ] && p=$2; shift; done\n\
             ( while :; do sleep 1; done ) &\n\
             echo $! > \"$p\"\n\
             exit 0",
        );
        let started = Instant::now();
        let e = start(&pasta, Pid::this(), None).err().unwrap_or_default();
        let took = started.elapsed();
        let bound = crate::sandbox::tool_wait::PASTA;
        assert!(
            took >= bound && took < bound + Duration::from_secs(5),
            "{took:?}"
        );
        let pid = e
            .split("its daemon (PID ")
            .nth(1)
            .and_then(|t| t.split(')').next())
            .and_then(|n| n.parse::<i32>().ok())
            .map(Pid::from_raw);
        assert!(
            e.starts_with(&format!("pasta did not come up: {} ", pasta.display()))
                && e.ends_with(") was stopped"),
            "{e}"
        );
        let pid = pid.unwrap_or_else(|| panic!("no PID in: {e}"));
        assert!(!is_pasta(pid), "the daemon {pid} still runs");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_loopback_and_dns_are_off() {
        let a = args(Path::new("/x/pid"), Pid::from_raw(42), None);
        let pair = |k: &str, v: &str| a.windows(2).any(|w| w[0] == k && w[1] == v);
        assert!(pair("--map-host-loopback", "none"));
        assert!(pair("--tcp-ns", "none"));
        assert!(pair("--udp-ns", "none"));
        assert!(pair("--tcp-ports", "none"));
        assert!(pair("--udp-ports", "none"));
        assert!(pair("--dns", "none"));
        assert!(!a.iter().any(|s| s == "--dns-forward"));
        assert!(!a.iter().any(|s| s == "--pcap"));
        assert_eq!(a.last().and_then(|s| s.to_str()), Some("42"));
    }

    #[test]
    fn a_capture_is_a_bare_name_before_the_pid() {
        let a = args(
            Path::new("/x/pid"),
            Pid::from_raw(42),
            Some(OsStr::new("run.pcap")),
        );
        let n = a.len();
        assert_eq!(a[n - 3], "--pcap");
        assert_eq!(a[n - 2], "run.pcap");
        assert_eq!(a[n - 1], "42");
    }

    #[test]
    fn this_process_is_not_pasta() {
        assert!(!is_pasta(nix::unistd::getpid()));
        assert!(wait_gone(nix::unistd::getpid(), Duration::ZERO));
    }
}
