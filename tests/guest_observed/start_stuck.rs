//! bn-1nil: starting a program the launcher runs at setup must cost a
//! bounded wait and a refusal that names it, never a launcher that hangs.
//! The program sits on a FUSE mount whose server ([`fuse_hang`]) never
//! answers one kind of request: `lookup`, so a `stat` of the path blocks
//! (`tools::find`'s check, on a `PATH` search), or `read`, so `execve`
//! blocks reading the program once it has opened it. A hung NFS mount
//! blocks the same way.

use super::setup_stuck::{exited_within, waits};
use super::*;

/// Where the cases mount the server.
const MNT: &str = "/run/fuse-hang";

/// How long a case waits for the launcher before it says it hung.
const HUNG: Duration = Duration::from_secs(120);

/// How long the launcher may take to refuse: the tool's bound and a
/// bounded reap, with room for a loaded guest.
const REFUSED_WITHIN: Duration = Duration::from_secs(30);

/// Returns only when this binary was not run as the FUSE server.
pub fn modes() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("--fuse-hang") {
        let at = argv.get(2).cloned().unwrap_or_default();
        let never = argv.get(3).cloned().unwrap_or_default();
        let never = fuse_hang::Never::parse(&never)
            .unwrap_or_else(|| panic!("--fuse-hang: never {never:?}"));
        fuse_hang::serve(Path::new(&at), never);
    }
}

/// The server, shared with the lib tests of `tool_start`.
#[path = "../../src/fuse_hang.rs"]
mod fuse_hang;

/// The server, mounted; on drop it is killed, which aborts its connection
/// so every request still waiting on it fails, and the mount is detached.
struct Mounted {
    server: Child,
}

impl Mounted {
    fn new(never: &str) -> Self {
        std::fs::create_dir_all(MNT).expect("mkdir");
        let server = Command::new(std::env::current_exe().expect("exe"))
            .args(["--fuse-hang", MNT, never])
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn the FUSE server");
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if fuse_hang::mounted(Path::new(MNT)) {
                break;
            }
            assert!(Instant::now() < end, "the FUSE server did not mount {MNT}");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { server }
    }

    fn end(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let target = std::ffi::CString::new(MNT).expect("path");
        // SAFETY: umount2(2) with a NUL-terminated path.
        unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        self.end();
    }
}

/// What [`stuck_start`] saw.
struct Stuck {
    code: Option<i32>,
    stderr: String,
    stdout: String,
    took: Duration,
}

/// How long after the launcher's exit its output and events may stay open.
const EOF_WITHIN: Duration = Duration::from_secs(3);

/// Reads the pipe `r` to its end, at most until `end`; false when it is
/// still open then: a process the launcher left behind holds it.
fn read_to_eof(r: &mut std::io::PipeReader, end: Instant) -> (bool, String) {
    use std::io::Read as _;
    // SAFETY: fcntl(2) on this process's own descriptor.
    unsafe { libc::fcntl(r.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    let ended = loop {
        match r.read(&mut buf) {
            Ok(0) => break true,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) if Instant::now() >= end => break false,
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    (ended, String::from_utf8_lossy(&got).into_owned())
}

/// Runs `playpen run --profile PROFILE ARGS -- HELPER --up 1` as the
/// operator with the FUSE server never answering `never`, and `env` set
/// over the operator's environment; ends the server once the launcher has
/// exited (or after [`HUNG`], when it says what each process waits on).
///
/// Its output, error and `--events-fd` are pipes, as a caller that captures
/// them has: each must be at its end once the launcher has exited, while
/// the server still answers nothing (review th-2nck1y of cr-3ry0rn).
fn stuck_start(
    name: &str,
    never: &str,
    profile: &str,
    env: &[(&str, String)],
    args: &[&str],
) -> Stuck {
    let mut mounted = Mounted::new(never);
    let (mut out, out_w) = std::io::pipe().expect("pipe");
    let (mut err, err_w) = std::io::pipe().expect("pipe");
    let (mut events, events_w) = std::io::pipe().expect("pipe");
    let events_fd = events_w.as_raw_fd();
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["run", "--profile", profile])
        .args(["--events-fd", &events_fd.to_string()])
        .args(args)
        .args(["--", HELPER, "--up", "1"])
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"));
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.current_dir("/tmp")
        .stdin(Stdio::null())
        .stdout(out_w)
        .stderr(err_w);
    // SAFETY: pre_exec keeps the events pipe across the exec and changes
    // credentials, by system calls only.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(events_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            become_user(OPERATOR, OPERATOR)
        });
    }
    let start = Instant::now();
    let mut c = cmd.spawn().expect("spawn playpen");
    // This process's own write ends: the launcher has the only others.
    drop((cmd, events_w));
    let code = exited_within(&mut c, HUNG);
    let took = start.elapsed();
    let end = Instant::now() + EOF_WITHIN;
    let (out_ended, stdout) = read_to_eof(&mut out, end);
    let (err_ended, stderr) = read_to_eof(&mut err, end);
    let (events_ended, records) = read_to_eof(&mut events, end);
    show(&format!(
        "{name}: playpen {} {} ms after the launch; at their end: stdout {out_ended}, stderr {err_ended}, events {events_ended}; events:\n{records}stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        took.as_millis()
    ));
    if code.is_none() {
        show(&format!("{name}: what each process waits on:\n{}", waits()));
        mounted.end();
        let _ = c.kill();
        let _ = c.wait();
        panic!(
            "{name}: playpen did not exit within {HUNG:?} while the FUSE server never answered {never}"
        );
    }
    if !(out_ended && err_ended && events_ended) {
        show(&format!("{name}: what each process waits on:\n{}", waits()));
    }
    mounted.end();
    assert!(
        out_ended && err_ended && events_ended,
        "{name}: {EOF_WITHIN:?} after playpen exited, a process it left holds its output open (at their end: stdout {out_ended}, stderr {err_ended}, events {events_ended})"
    );
    Stuck {
        code,
        stderr,
        stdout,
        took,
    }
}

/// The checks every case makes: a refusal within [`REFUSED_WITHIN`], the
/// command never started, and `what` named.
fn refused_and_named(name: &str, r: &Stuck, what: &str) {
    assert!(r.took < REFUSED_WITHIN, "{name}: took {:?}", r.took);
    assert!(r.code.is_some_and(|c| c != 0), "{name}: exit {:?}", r.code);
    assert!(
        !r.stdout.contains("up"),
        "{name}: the command ran: {:?}",
        r.stdout
    );
    assert!(
        r.stderr.contains(what),
        "{name}: {what:?} not on stderr: {}",
        r.stderr
    );
}

/// `pasta` by `PLAYPEN_PASTA` on a mount that never answers `read`: the
/// path is not checked, so the first touch is `execve`, in P.
pub fn pasta_exec_case() {
    net_up();
    let pasta = format!("{MNT}/pasta");
    let r = stuck_start(
        "pastaexec",
        "read",
        "default",
        &[("PLAYPEN_PASTA", pasta.clone())],
        &["--allow", "192.0.2.1:443/tcp"],
    );
    refused_and_named("pastaexec", &r, &pasta);
}

/// `pasta` found on `PATH` in a directory on a mount that never answers
/// `lookup`: `tools::find`'s check of the candidate, in P, before anything
/// else of the run.
pub fn pasta_path_case() {
    net_up();
    let nft = ["/usr/sbin/nft", "/usr/bin/nft"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .expect("nft in the guest");
    let r = stuck_start(
        "pastapath",
        "lookup",
        "default",
        &[
            ("PATH", format!("{MNT}:/usr/bin")),
            ("PLAYPEN_NFT", nft.to_owned()),
        ],
        &["--allow", "192.0.2.1:443/tcp"],
    );
    refused_and_named("pastapath", &r, &format!("{MNT}/pasta"));
}

/// `newuidmap` by `PLAYPEN_NEWUIDMAP` on a mount that never answers
/// `read`: C's mapping helper starts it before the command exists.
pub fn mapper_exec_case() {
    let tool = format!("{MNT}/newuidmap");
    let r = stuck_start(
        "mapexec",
        "read",
        "native",
        &[("PLAYPEN_NEWUIDMAP", tool.clone())],
        // The guest has no systemd user manager to delegate a cgroup.
        &["--no-network", "--without-limits"],
    );
    refused_and_named("mapexec", &r, &tool);
}
