//! Integration tests for what the command inherits from the caller:
//! descriptors, standard input/output/error that are sockets, and the
//! terminal (interactive use, driven through a pseudo-terminal).
//!
//! Every sandbox here uses `--no-network`; the only sockets are on the
//! host's loopback or Unix socket pairs.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

use common::bin;

fn skip_reason() -> Option<String> {
    // A bad PLAYPEN_BIN fails here, before any skip.
    bin();
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").unwrap_or_default();
    if max.trim().is_empty() || max.trim() == "0" {
        return Some("user namespaces are not available".into());
    }
    let nft = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .any(|d| Path::new(d).join("nft").exists());
    if !nft {
        return Some("nft is not installed".into());
    }
    None
}

macro_rules! require_sandbox {
    () => {
        if let Some(why) = skip_reason() {
            eprintln!("SKIPPED: {why}");
            return;
        }
    };
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ------------------------------------------------ inherited descriptors

/// Runs `cmd` with `extra` open, without close-on-exec, on descriptors
/// 500, 501, ... (well above anything the test process itself has open,
/// also with other tests running in parallel: a source descriptor that was
/// itself in the target range would be overwritten or keep its
/// close-on-exec flag).
fn with_fds(cmd: &mut Command, extra: &[i32]) -> Output {
    let extra = extra.to_vec();
    // SAFETY: dup2 is async-signal-safe and touches only descriptors the
    // parent opened for this purpose; no allocation happens in the hook.
    unsafe {
        cmd.pre_exec(move || {
            for (i, fd) in extra.iter().enumerate() {
                let target = 500 + i32::try_from(i).unwrap_or(0);
                if libc::dup2(*fd, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd.stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

/// The descriptor numbers `probe fds` printed, without the one it used to
/// list them.
fn listed_fds(stdout: &str) -> Vec<i64> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_default();
    v["fds"].as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter(|e| !e["target"].as_str().unwrap_or("").ends_with("/fd"))
            .filter_map(|e| e["fd"].as_i64())
            .collect()
    })
}

#[test]
fn inherited_descriptors_do_not_reach_the_command() {
    require_sandbox!();
    let file = File::open(env!("CARGO_MANIFEST_DIR").to_owned() + "/Cargo.toml")
        .unwrap_or_else(|e| panic!("{e}"));
    let (unix_a, _unix_b) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let tcp = TcpStream::connect(listener.local_addr().unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    // Close-on-exec like the others: only the copies `with_fds` makes are
    // for the child, and no child of another test may keep these.
    let (pipe_r, _pipe_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    let extra = [
        file.as_raw_fd(),
        unix_a.as_raw_fd(),
        tcp.as_raw_fd(),
        udp.as_raw_fd(),
        listener.as_raw_fd(),
        pipe_r.as_raw_fd(),
    ];
    // Without playpen the probe sees them: the test itself works.
    let direct = with_fds(Command::new(bin()).args(["probe", "fds"]), &extra);
    let seen = listed_fds(&text(&direct.stdout));
    for n in 500..506 {
        assert!(seen.contains(&n), "fd {n} not inherited directly: {seen:?}");
    }
    let inside = with_fds(
        Command::new(bin()).args(["run", "--no-network", "--", bin(), "probe", "fds"]),
        &extra,
    );
    assert_eq!(inside.status.code(), Some(0), "{}", text(&inside.stderr));
    let seen = listed_fds(&text(&inside.stdout));
    assert_eq!(seen, vec![0, 1, 2], "{}", text(&inside.stdout));
}

// ------------------------------------------- stdio that is a socket

fn run_with_stdout(stdout: OwnedFd, stdin: Stdio) -> Output {
    Command::new(bin())
        .args(["run", "--no-network", "--", "echo", "hi"])
        .stdin(stdin)
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn stdio_sockets_that_reach_the_host_network_are_refused() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let connected_udp = UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    connected_udp
        .connect(udp.local_addr().unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let unconnected_tcp = nix::sys::socket::socket(
        nix::sys::socket::AddressFamily::Inet,
        nix::sys::socket::SockType::Stream,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let listening = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let peer = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let connected_tcp = TcpStream::connect(peer.local_addr().unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let cases: Vec<(OwnedFd, &str)> = vec![
        (OwnedFd::from(udp), "datagram"),
        (OwnedFd::from(connected_udp), "datagram"),
        (unconnected_tcp, "unconnected TCP"),
        (OwnedFd::from(listening), "listening TCP"),
        (OwnedFd::from(connected_tcp), "connected TCP"),
    ];
    for (fd, expect) in cases {
        let out = run_with_stdout(fd, Stdio::null());
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{expect}: {err}");
        assert!(err.contains("standard output is"), "{err}");
        assert!(err.contains(expect), "{expect}: {err}");
        assert!(err.contains("nothing was run"), "{err}");
    }
    // The same check covers standard input.
    let udp_in = UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(bin())
        .args(["run", "--no-network", "--", "true"])
        .stdin(Stdio::from(OwnedFd::from(udp_in)))
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("standard input is"));
}

#[test]
fn connected_unix_stdio_works() {
    require_sandbox!();
    let (a, mut b) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
    let out = run_with_stdout(OwnedFd::from(a), Stdio::null());
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut got = String::new();
    b.read_to_string(&mut got).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(got, "hi\n");
}

/// Runs `probe stdout-reconnect TARGET` in a sandbox with `stdout` as its
/// standard output; returns playpen's exit status and standard error.
fn reconnect_stdout(extra: &[&str], stdout: OwnedFd, target: &str) -> (Option<i32>, String) {
    let out = Command::new(bin())
        .args(["run", "--no-network"])
        .args(extra)
        .args(["--", bin(), "probe", "stdout-reconnect", target])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    (out.status.code(), text(&out.stderr))
}

/// A socket on standard output was made in the host's network namespace.
/// The command must not be able to point it at another address: a
/// connected TCP socket can be dissolved (`connect` with `AF_UNSPEC`) and
/// connected again to any address the host can reach, past the filter.
#[test]
fn a_tcp_socket_on_stdout_cannot_be_pointed_elsewhere() {
    require_sandbox!();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    // A second service on the host's loopback, which no sandbox reaches.
    let other = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    other
        .set_nonblocking(true)
        .unwrap_or_else(|e| panic!("{e}"));
    let target = format!(
        "{}/tcp",
        other.local_addr().unwrap_or_else(|e| panic!("{e}"))
    );
    let client = TcpStream::connect(peer.local_addr().unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    let (code, err) = reconnect_stdout(&[], OwnedFd::from(client), &target);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        other.accept().is_err(),
        "the command connected its standard output to another host service: {err}"
    );
    assert!(!err.contains("\"connected\":\"ALLOWED\""), "{err}");
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("standard output is"), "{err}");
    assert!(err.contains("nothing was run"), "{err}");
}

/// A Unix socket on standard output that is not connected yet belongs to
/// the host's network namespace too, and with it the host's abstract
/// sockets (a display server, a session bus). The command must not be able
/// to connect it to one: Landlock's scope refuses that; without Landlock
/// such a socket is not let in.
#[test]
fn a_unix_socket_on_stdout_cannot_reach_host_abstract_sockets() {
    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, UnixAddr, bind, listen, socket,
    };
    require_sandbox!();
    let unix = |ty| {
        socket(
            AddressFamily::Unix,
            ty,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"))
    };
    let name = format!("playpen-test-stdout-{}", std::process::id());
    let target = format!("@{name}");
    let addr = UnixAddr::new_abstract(name.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let mut modes: Vec<&[&str]> = vec![&["--without-landlock"]];
    if playpen::landlock::resolve_unix_supported() {
        modes.push(&[]);
    }
    for ty in [SockType::Datagram, SockType::Stream] {
        // A "host daemon" on an abstract address.
        let daemon = unix(ty);
        bind(daemon.as_raw_fd(), &addr).unwrap_or_else(|e| panic!("{e}"));
        if ty == SockType::Stream {
            listen(&daemon, Backlog::new(4).unwrap_or(Backlog::MAXCONN))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        for mode in &modes {
            let (code, err) = reconnect_stdout(mode, unix(ty), &target);
            let arrived = if ty == SockType::Stream {
                nix::sys::socket::accept(&daemon).is_ok()
            } else {
                let mut buf = [0u8; 32];
                nix::sys::socket::recv(
                    daemon.as_raw_fd(),
                    &mut buf,
                    nix::sys::socket::MsgFlags::empty(),
                )
                .is_ok()
            };
            assert!(
                !arrived,
                "{ty:?} {mode:?}: the command reached a host abstract socket: {err}"
            );
            assert!(
                !err.contains("\"connected\":\"ALLOWED\""),
                "{ty:?} {mode:?}: {err}"
            );
            if mode.is_empty() {
                // Let in; Landlock refuses the connection.
                assert_eq!(code, Some(0), "{ty:?}: {err}");
            } else {
                assert_eq!(code, Some(2), "{ty:?}: {err}");
                assert!(err.contains("standard output is"), "{err}");
                assert!(err.contains("nothing was run"), "{err}");
            }
        }
    }
}

/// `/dev/net/tun`, open to read and write (no interface attached, which
/// needs no privilege on a host whose `tun` is loaded) or else `O_PATH`
/// (which loads nothing); `None` without the node.
fn tun_node() -> Option<OwnedFd> {
    let loaded = std::fs::read_to_string("/proc/misc").is_ok_and(|m| {
        m.lines()
            .any(|l| l.split_whitespace().nth(1) == Some("tun"))
    });
    let flags = if loaded {
        libc::O_RDWR | libc::O_CLOEXEC
    } else {
        libc::O_PATH | libc::O_CLOEXEC
    };
    // SAFETY: open of a NUL-terminated path.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), flags) };
    // SAFETY: the descriptor just opened, owned once.
    (fd >= 0).then(|| unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
}

/// A packet device as a standard stream (bn-1zpi): the command could put
/// packets on the host's network through it without a socket, past the
/// filter. `playpen run` refuses `/dev/net/tun` as standard output, and as
/// standard input, under every profile, naming the stream and the device,
/// before anything runs; with `/dev/null` or `/dev/zero` the same run
/// runs. (A tun with an interface attached, whose packet reaches the
/// host, needs root: `tests/guest_observed.rs`.)
#[test]
fn a_packet_device_as_a_standard_stream_is_refused_under_every_profile() {
    let Some(tun) = tun_node() else {
        eprintln!("SKIPPED: no /dev/net/tun");
        return;
    };
    let profiles: [&[&str]; 4] = [
        &["--no-network"],
        &["--profile", "native", "--no-network"],
        &["--profile", "observed-native", "--no-network"],
        &[
            "--profile",
            "hostile-preview",
            "--experimental-hostile-preview",
        ],
    ];
    for profile in profiles {
        for stream in ["input", "output"] {
            let mut c = Command::new(bin());
            c.arg("run").args(profile).args(["--", "/usr/bin/true"]);
            c.stderr(Stdio::piped());
            let fd = Stdio::from(tun.try_clone().unwrap_or_else(|e| panic!("{e}")));
            if stream == "input" {
                c.stdin(fd).stdout(Stdio::null());
            } else {
                c.stdin(Stdio::null()).stdout(fd);
            }
            let out = c.output().unwrap_or_else(|e| panic!("{e}"));
            let err = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{profile:?} {stream}: {err}");
            assert!(
                err.contains(&format!(
                    "standard {stream} is /dev/net/tun (character device 10:200"
                )),
                "{profile:?} {stream}: {err}"
            );
            assert!(
                err.contains("nothing was run"),
                "{profile:?} {stream}: {err}"
            );
        }
    }
    require_sandbox!();
    for node in ["/dev/null", "/dev/zero"] {
        let out = Command::new(bin())
            .args(["run", "--no-network", "--", "/usr/bin/true"])
            .stdin(Stdio::null())
            .stdout(
                File::options()
                    .write(true)
                    .open(node)
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .stderr(Stdio::piped())
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status.code(), Some(0), "{node}: {}", text(&out.stderr));
    }
}

/// Writes `text` to the file at the NUL-terminated `path`; in a child
/// before exec, so only libc calls.
fn write_proc_self(path: &std::ffi::CStr, text: &[u8]) -> std::io::Result<()> {
    // SAFETY: open of a NUL-terminated path, a write from a live buffer
    // and a close of the descriptor opened.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = libc::write(fd, text.as_ptr().cast(), text.len());
        libc::close(fd);
        if usize::try_from(n).ok() != Some(text.len()) {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `playpen run PROFILE -- /usr/bin/true`, its standard output `tun`, in
/// a user and mount namespace of its own (IDs mapped to themselves, so
/// playpen runs as the caller) with `fake` bound over `target`.
fn run_with_forged_proc(
    profile: &[&str],
    tun: &OwnedFd,
    fake: &Path,
    target: &std::ffi::CStr,
    uid_map: &str,
    gid_map: &str,
) -> Output {
    let fake_c = std::ffi::CString::new(fake.as_os_str().as_encoded_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let (target, uid_map, gid_map) = (target.to_owned(), uid_map.to_owned(), gid_map.to_owned());
    let mut c = Command::new(bin());
    c.arg("run")
        .args(profile)
        .args(["--", "/usr/bin/true"])
        // Not /dev/null: with /proc/devices forged every character
        // device is unknown, and standard input is judged first.
        .stdin(Stdio::piped())
        .stdout(Stdio::from(
            tun.try_clone().unwrap_or_else(|e| panic!("{e}")),
        ))
        .stderr(Stdio::piped());
    // SAFETY: namespace, mount and file calls before exec.
    unsafe {
        c.pre_exec(move || {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            write_proc_self(c"/proc/self/setgroups", b"deny")?;
            write_proc_self(c"/proc/self/uid_map", uid_map.as_bytes())?;
            write_proc_self(c"/proc/self/gid_map", gid_map.as_bytes())?;
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
                || libc::mount(
                    fake_c.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    c.output().unwrap_or_else(|e| panic!("{e}"))
}

/// Review th-3mi4d6 of cr-23q8g9: the caller decides playpen's mount
/// namespace. One who may make namespaces (here unprivileged: a user and
/// mount namespace of its own) mounts a file over `/proc/misc` that names
/// 10:200 "harmless" (a regular file, or a procfs file whose content it
/// writes: its thread's name), or over `/proc/devices`, and gives `playpen run` a
/// tun as standard output. The tables are read only as procfs's own
/// entries, so the stand-in is found and the device refused as unknown
/// (with `/proc/devices` forged, any character device is).
#[test]
fn a_table_mounted_over_procfs_does_not_let_a_packet_device_through() {
    let Some(tun) = tun_node() else {
        eprintln!("SKIPPED: no /dev/net/tun");
        return;
    };
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").unwrap_or_default();
    if max.trim().is_empty() || max.trim() == "0" {
        eprintln!("SKIPPED: no user namespaces");
        return;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    // A procfs file whose content this thread writes: its name, which
    // reads "200 harmless\n", the line a forged /proc/misc needs. A check
    // of the entry's filesystem alone lets it through.
    // SAFETY: gettid cannot fail.
    let tid = unsafe { libc::gettid() };
    let comm = format!("/proc/{}/task/{tid}/comm", std::process::id());
    let old_name = std::fs::read_to_string(&comm).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: PR_SET_NAME reads a NUL-terminated name.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NAME, c"200 harmless".as_ptr()) },
        0
    );
    assert_eq!(
        std::fs::read_to_string(&comm).unwrap_or_else(|e| panic!("{e}")),
        "200 harmless\n"
    );
    for (entry, forged) in [
        ("misc", None),
        ("misc", Some("200 harmless\n")),
        (
            "devices",
            Some("Character devices:\n 10 misc\n\nBlock devices:\n"),
        ),
    ] {
        let fake = forged.map_or_else(
            || PathBuf::from(&comm),
            |text| {
                let f = dir.join(format!("forged-{entry}-{}", std::process::id()));
                std::fs::write(&f, text).unwrap_or_else(|e| panic!("{e}"));
                f
            },
        );
        let target =
            std::ffi::CString::new(format!("/proc/{entry}")).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: getuid and getgid cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let uid_map = format!("{uid} {uid} 1\n");
        let gid_map = format!("{gid} {gid} 1\n");
        // The hostile preview first: it mounts no procfs of its own on
        // the host, so there nothing but this check stands. The default
        // profile and native mount a procfs for their PID namespace, which
        // the kernel refuses while anything is mounted over the host's
        // (`EPERM`), so a launch past this check fails there too.
        for profile in [
            &[
                "--profile",
                "hostile-preview",
                "--experimental-hostile-preview",
            ][..],
            &["--no-network"],
            &["--profile", "native", "--no-network"],
        ] {
            let out = run_with_forged_proc(profile, &tun, &fake, &target, &uid_map, &gid_map);
            let err = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{entry} {profile:?}: {err}");
            assert!(
                err.contains(&format!(
                    "standard output is /dev/net/tun (character device 10:200), whose driver playpen cannot name (/proc/{entry} is not procfs's own: something is mounted over it)"
                )),
                "{entry} {profile:?}: {err}"
            );
        }
        if forged.is_some() {
            let _ = std::fs::remove_file(&fake);
        }
    }
    let name = std::ffi::CString::new(old_name.trim_end()).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: PR_SET_NAME reads a NUL-terminated name.
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
}

// ------------------------------------------------- pseudo-terminal

/// A host `bash -i` on a pseudo-terminal the test drives, as an operator
/// at a terminal would.
struct Pty {
    master: File,
    child: Child,
    seen: Vec<u8>,
    /// Bytes of `seen` already matched by `expect`.
    at: usize,
}

impl Pty {
    fn shell() -> Option<Self> {
        Self::shell_with(bin(), Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    /// An interactive shell whose `$P` runs the playpen at `bin`; under
    /// `PLAYPEN_TEST_PROFILE=native`, through a wrapper made in `dir`.
    fn shell_with(bin: &str, dir: &Path) -> Option<Self> {
        if !Path::new("/usr/bin/bash").exists() && !Path::new("/bin/bash").exists() {
            return None;
        }
        // With PLAYPEN_TEST_PROFILE=native, every `$P <subcommand>` of the
        // tests runs under the native profile (bn-h8l), to see which of
        // them hold there.
        let p = if std::env::var("PLAYPEN_TEST_PROFILE").as_deref() == Ok("native") {
            let wrapper = dir.join("playpen-native");
            native_wrapper(&wrapper, bin);
            wrapper
        } else {
            PathBuf::from(bin)
        };
        let (master, slave) = Self::pair();
        let mut cmd = Command::new("bash");
        // Paths reach the shell through its environment, never its input.
        cmd.args(["--norc", "--noprofile", "-i"])
            .env("PS1", "$ ")
            .env("TERM", "dumb")
            .env("P", &p)
            .env("PLAYPEN_BIN", bin);
        let mut pty = Self::spawn(master, &slave, &mut cmd);
        drop(slave);
        pty.expect("$ ");
        Some(pty)
    }

    fn pair() -> (File, OwnedFd) {
        common::pty_pair()
    }

    fn spawn(master: File, slave: &OwnedFd, cmd: &mut Command) -> Self {
        common::on_terminal(cmd, slave);
        let child = cmd.spawn().unwrap_or_else(|e| panic!("{e}"));
        Self {
            master,
            child,
            seen: Vec::new(),
            at: 0,
        }
    }

    fn send(&mut self, s: &str) {
        self.master
            .write_all(s.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// Reads whatever arrives within `d`.
    fn read_for(&mut self, d: Duration) {
        let end = Instant::now() + d;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            let ms = u16::try_from(left.as_millis().min(1000)).unwrap_or(1000);
            let mut fds = [nix::poll::PollFd::new(
                std::os::fd::AsFd::as_fd(&self.master),
                nix::poll::PollFlags::POLLIN,
            )];
            if nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(ms)).unwrap_or(0) > 0 {
                let mut buf = [0u8; 4096];
                match self.master.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => self.seen.extend_from_slice(&buf[..n]),
                }
            }
        }
    }

    /// Waits up to 10 s for `needle` after the last match; returns what
    /// came before it.
    fn expect(&mut self, needle: &str) -> String {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let rest = text(&self.seen[self.at..]);
            if let Some(pos) = rest.find(needle) {
                self.at += rest[..pos].len() + needle.len();
                return rest[..pos].to_owned();
            }
            assert!(
                Instant::now() < end,
                "timed out waiting for {needle:?}; terminal shows: {rest:?}; before that: {:?}",
                text(&self.seen[..self.at])
            );
            self.read_for(Duration::from_millis(100));
        }
    }

    /// Waits up to 10 s for each of `needles` after the last match, in any
    /// order, and continues after the one that came last. Output that
    /// reaches the terminal by two routes, such as the private terminal
    /// relay and a pipe through `cat`, can arrive either way round.
    fn expect_each(&mut self, needles: &[&str]) {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let rest = text(&self.seen[self.at..]);
            let ends: Option<Vec<usize>> = needles
                .iter()
                .map(|needle| rest.find(needle).map(|pos| pos + needle.len()))
                .collect();
            if let Some(last) = ends.and_then(|ends| ends.into_iter().max()) {
                self.at += last;
                return;
            }
            assert!(
                Instant::now() < end,
                "timed out waiting for each of {needles:?}; terminal shows: {rest:?}; before that: {:?}",
                text(&self.seen[..self.at])
            );
            self.read_for(Duration::from_millis(100));
        }
    }

    /// Waits up to 10 s until the terminal passes Ctrl-C and Ctrl-Z on as
    /// bytes (`ISIG` is off) instead of signalling its foreground job.
    /// Reading meanwhile keeps the output flowing.
    fn expect_keys_as_bytes(&mut self) {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            // SAFETY: tcgetattr fills the struct on success, which is
            // checked; on the master it reads the slave's settings.
            let isig = unsafe {
                let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
                assert_eq!(
                    libc::tcgetattr(self.master.as_raw_fd(), settings.as_mut_ptr()),
                    0,
                    "tcgetattr on the PTY master"
                );
                settings.assume_init().c_lflag & libc::ISIG != 0
            };
            if !isig {
                return;
            }
            assert!(
                Instant::now() < end,
                "the terminal still turns control keys into signals; terminal shows: {:?}",
                text(&self.seen[self.at..])
            );
            self.read_for(Duration::from_millis(10));
        }
    }

    /// Everything after the last match, read for `d`.
    fn quiet_for(&mut self, d: Duration) -> String {
        self.read_for(d);
        let rest = text(&self.seen[self.at..]);
        self.at = self.seen.len();
        rest
    }

    fn set_size(&self, rows: u16, cols: u16) {
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ reads one winsize struct from a live local.
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
        assert_eq!(rc, 0, "TIOCSWINSZ failed");
    }

    /// The exit status of the last command, as the outer shell saw it.
    fn status(&mut self) -> String {
        // Split so the echoed command line does not match.
        self.send("echo \"r\"\"c=$?\"\n");
        self.expect("rc=");
        self.expect("\n").trim().to_owned()
    }
}

/// When a test ends, passed or failed (a timed-out `expect` panics), its
/// shell and everything the shell started are killed and gone before the
/// test returns.
///
/// Killing the shell alone is not enough: the shell gives each job a
/// process group of its own, and once the shell is gone a stopped or
/// background `playpen run` gets no hangup signal from the terminal.
/// Everything playpen starts on the host stays in the shell's session; the
/// command may make a session of its own, but only inside the sandbox's PID
/// namespace, which ends with the sandbox's init.
impl Drop for Pty {
    fn drop(&mut self) {
        let Ok(shell) = i32::try_from(self.child.id()) else {
            return;
        };
        // Unreaped, the shell keeps its PID, and so the session number,
        // from being reused while the session is emptied.
        let _ = self.child.kill();
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let left = session_and_descendants(shell);
            if left.is_empty() {
                break;
            }
            if Instant::now() >= end {
                eprintln!("processes of the test's terminal are still there: {left:?}");
                break;
            }
            for pid in left {
                // SAFETY: kill takes plain integers; the PIDs are positive.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.wait();
    }
}

/// The processes in session `sid`, without its leader `sid`, and their
/// descendants. A process whose parent has died is still in the session;
/// one that made a session of its own is found by its parent.
fn session_and_descendants(sid: i32) -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    // (pid, parent, session) of every process.
    let all: Vec<(i32, i32, i32)> = dir
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // After the name: state, parent, process group, session.
            let mut fields = stat.rsplit_once(") ")?.1.split(' ');
            let parent = fields.nth(1)?.parse().ok()?;
            let session = fields.nth(1)?.parse().ok()?;
            Some((pid, parent, session))
        })
        .collect();
    // Not by the leader's PID as a parent: once the leader is reaped, that
    // PID can belong to an unrelated process.
    let mut found: Vec<i32> = all
        .iter()
        .filter(|&&(pid, _, session)| session == sid && pid != sid)
        .map(|&(pid, _, _)| pid)
        .collect();
    loop {
        let more: Vec<i32> = all
            .iter()
            .filter(|&&(pid, parent, _)| {
                pid != sid && found.contains(&parent) && !found.contains(&pid)
            })
            .map(|&(pid, _, _)| pid)
            .collect();
        if more.is_empty() {
            return found;
        }
        found.extend(more);
    }
}

macro_rules! require_pty {
    ($pty:ident) => {
        require_sandbox!();
        let Some(mut $pty) = Pty::shell() else {
            eprintln!("SKIPPED: bash is not installed");
            return;
        };
    };
}

#[test]
fn ctrl_c_reaches_the_command() {
    require_pty!(t);
    t.send("\"$P\" run --no-network -- sh -c 'echo st\"\"arted; sleep 30'\n");
    t.expect("started");
    t.send("\x03");
    assert_eq!(t.status(), "130");
}

#[test]
fn ctrl_z_stops_the_whole_sandbox_and_fg_resumes_it() {
    require_pty!(t);
    // The loop runs in its own session, so the terminal's SIGTSTP never
    // reaches it: only playpen's freeze can stop it.
    t.send(
        "\"$P\" run --no-network -- sh -c 'setsid sh -c \"while :; do echo t\\\"\\\"ick; sleep 0.1; done\" & wait'\n",
    );
    t.expect("tick");
    t.send("\x1a");
    t.expect("Stopped");
    // Let a tick that was already on its way arrive, then nothing more.
    let _ = t.quiet_for(Duration::from_millis(300));
    let while_stopped = t.quiet_for(Duration::from_millis(700));
    assert!(
        !while_stopped.contains("tick"),
        "the command kept running while playpen was stopped: {while_stopped:?}"
    );
    t.send("fg\n");
    t.expect("tick");
    t.send("\x03");
    assert_eq!(t.status(), "130");
}

/// The name and state letter of `pid` (from `/proc/PID/stat`), or `None`
/// once it is gone.
fn name_and_state(pid: i32) -> Option<(String, char)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (name, rest) = stat.split_once(" (")?.1.rsplit_once(") ")?;
    Some((name.to_owned(), rest.chars().next()?))
}

/// Each of `pids` with its name and state letter, for a failure message.
fn described(pids: &[i32]) -> String {
    let named: Vec<String> = pids
        .iter()
        .map(|&pid| match name_and_state(pid) {
            Some((name, state)) => format!("{pid} {name} {state}"),
            None => format!("{pid} (gone)"),
        })
        .collect();
    named.join(", ")
}

/// Kills the shell of `t` with SIGKILL, as `kill -9` or a crashed terminal
/// emulator would, and returns its PID. The shell is left unreaped, so that
/// its PID, and so its session number, is not reused while the test looks
/// at the session; the Pty's Drop reaps it.
fn kill_shell(t: &Pty) -> i32 {
    let shell = i32::try_from(t.child.id()).expect("shell PID");
    // SAFETY: kill takes plain integers; the PID is the test's own child.
    let rc = unsafe { libc::kill(shell, libc::SIGKILL) };
    assert_eq!(rc, 0, "kill the shell: {}", std::io::Error::last_os_error());
    shell
}

/// The processes of the killed `shell`'s session and their descendants
/// that are still there after up to 10 s. The terminal is read meanwhile,
/// so that nothing blocks writing to it.
fn left_after_shell(t: &mut Pty, shell: i32) -> Vec<i32> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let left = session_and_descendants(shell);
        if left.is_empty() || Instant::now() >= end {
            return left;
        }
        t.read_for(Duration::from_millis(100));
    }
}

/// Without playpen, a job stopped with Ctrl-Z is sent SIGHUP and SIGCONT by
/// the kernel when its shell dies and leaves its process group orphaned. A
/// run is such a job, attached or in a session of its own: the hangup ends
/// the command, and the whole playpen tree goes with it.
#[test]
fn a_stopped_run_ends_when_its_shell_is_killed() {
    for mode in ["", "--new-session ", "--private-tty "] {
        require_pty!(t);
        t.send(&format!(
            "\"$P\" run --no-network {mode}-- sh -c 'echo st\"\"arted; while :; do sleep 1; done'\n"
        ));
        t.expect("started");
        t.send("\x1a");
        t.expect("Stopped");
        let shell = kill_shell(&t);
        t.expect("command was killed by signal 1\r\n");
        let left = left_after_shell(&mut t, shell);
        assert!(
            left.is_empty(),
            "{mode:?}: 10 s after its shell was killed, the stopped run is still there: {}; terminal shows: {:?}",
            described(&left),
            text(&t.seen[t.at..])
        );
    }
}

/// The same with a command that ignores SIGHUP: as without playpen, it is
/// continued, and runs on. Nothing in the run stays stopped.
#[test]
fn a_stopped_attached_run_that_ignores_hangups_runs_on_when_its_shell_is_killed() {
    require_pty!(t);
    t.send(
        "\"$P\" run --no-network -- sh -c 'trap \"\" HUP; while :; do echo t\"\"ick; sleep 0.2; done'\n",
    );
    t.expect("tick");
    t.send("\x1a");
    t.expect("Stopped");
    let _ = t.quiet_for(Duration::from_millis(300));
    let while_stopped = t.quiet_for(Duration::from_millis(500));
    assert!(
        !while_stopped.contains("tick"),
        "the command ran while playpen was stopped: {while_stopped:?}"
    );
    let shell = kill_shell(&t);
    t.expect("tick");
    t.expect("tick");
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let stopped: Vec<i32> = session_and_descendants(shell)
            .into_iter()
            .filter(|&pid| name_and_state(pid).is_some_and(|(_, state)| state == 'T'))
            .collect();
        if stopped.is_empty() {
            break;
        }
        assert!(
            Instant::now() < end,
            "still stopped after the shell was killed: {}",
            described(&stopped)
        );
        t.read_for(Duration::from_millis(50));
    }
    let after = t.quiet_for(Duration::from_millis(300));
    assert!(!after.contains("command was killed"), "{after:?}");
}

/// A shell inside has a process group of its own, so the kernel's hangup
/// for playpen's group does not reach it; playpen passes it on. Ctrl-Z at
/// its prompt stops nothing (the shell ignores it), so playpen is stopped
/// with SIGTSTP from outside, as `kill -TSTP` would.
#[test]
fn a_stopped_attached_run_of_a_shell_ends_when_the_outer_shell_is_killed() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    require_pty!(t);
    t.send("\"$P\" run --no-network -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    let supervisor = playpen_processes(t.child.id())[0].0;
    kill(Pid::from_raw(supervisor), Signal::SIGTSTP).expect("stop playpen");
    t.expect("Stopped");
    let shell = kill_shell(&t);
    t.expect("command was killed by signal 1\r\n");
    let left = left_after_shell(&mut t, shell);
    assert!(
        left.is_empty(),
        "10 s after the outer shell was killed, the stopped run is still there: {}; terminal shows: {:?}",
        described(&left),
        text(&t.seen[t.at..])
    );
}

#[test]
fn a_terminal_resize_reaches_the_command() {
    require_pty!(t);
    t.send(
        "\"$P\" run --no-network -- sh -c 'trap \"stty size\" WINCH; echo re\"\"ady; while :; do sleep 0.1; done'\n",
    );
    t.expect("ready");
    t.set_size(40, 100);
    t.expect("40 100");
    t.send("\x03");
    assert_eq!(t.status(), "130");
}

#[test]
fn the_command_reads_from_the_terminal() {
    require_pty!(t);
    t.send("\"$P\" run --no-network -- sh -c 'read x; echo \"got-$x\"'\n");
    // Wait for the sandbox to be up before typing.
    t.expect("(AF_VSOCK)");
    t.send("hello\n");
    t.expect("got-hello");
    assert_eq!(t.status(), "0");
}

#[test]
fn job_control_works_in_a_shell_inside() {
    require_pty!(t);
    t.send("\"$P\" run --no-network -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    t.send("sleep 30\n");
    t.read_for(Duration::from_millis(300));
    t.send("\x1a");
    t.expect("Stopped");
    t.expect("$ ");
    t.send("fg\n");
    t.expect("sleep 30");
    t.send("\x03");
    t.expect("$ ");
    t.send("echo in-$((40+2))\n");
    t.expect("in-42");
    t.send("exit\n");
    t.expect("command exited with status 0");
    assert_eq!(t.status(), "0");
}

#[test]
fn the_command_cannot_type_into_the_terminal() {
    require_pty!(t);
    cannot_type_into(&mut t);
}

/// As [`the_command_cannot_type_into_the_terminal`], which runs `$P` at
/// the prompt and inside the sandbox, with `$P` a playpen whose path holds
/// spaces: the tests' shell lines quote `$P` (review cr-obksf5).
#[test]
fn a_playpen_whose_path_holds_spaces_runs_from_the_shell_lines() {
    /// The test's directory, removed when the test ends.
    struct Remove(PathBuf);
    impl Remove {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    require_sandbox!();
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let dir =
        Remove(std::env::temp_dir().join(format!("playpen spaced {}-{n}", std::process::id())));
    let spaced = dir.path().join("a b");
    std::fs::create_dir_all(&spaced).unwrap_or_else(|e| panic!("{e}"));
    for d in [dir.path(), &spaced] {
        std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let copy = spaced.join("play pen");
    std::fs::copy(bin(), &copy).unwrap_or_else(|e| panic!("copy playpen: {e}"));
    let copy = copy.to_str().unwrap_or_else(|| panic!("not UTF-8"));
    let Some(mut t) = Pty::shell_with(copy, dir.path()) else {
        eprintln!("SKIPPED: bash is not installed");
        return;
    };
    cannot_type_into(&mut t);
}

fn cannot_type_into(t: &mut Pty) {
    for extra in ["", "--new-session "] {
        t.send(&format!(
            "\"$P\" run --no-network {extra}-- \"$P\" probe tty\n"
        ));
        let line = t.expect("\"tiocsti\"");
        let rest = t.expect("}");
        assert!(rest.contains("denied"), "{extra}: {line}{rest}");
        if extra.is_empty() {
            // The terminal stays the command's controlling terminal.
            assert!(line.contains("\"dev_tty\":\"ALLOWED\""), "{line}");
        } else {
            assert!(line.contains("\"dev_tty\":\"denied"), "{line}");
        }
        assert_eq!(t.status(), "0");
    }
}

#[test]
fn in_a_new_session_ctrl_c_ctrl_z_resize_and_input_still_work() {
    require_pty!(t);
    t.send(
        "\"$P\" run --no-network --new-session -- sh -c 'trap \"stty size\" WINCH; read x; echo \"got-$x\"; echo t\"\"ick; while :; do sleep 0.1; done'\n",
    );
    t.expect("own session");
    t.send("hello\n");
    t.expect("got-hello");
    t.expect("tick");
    // The terminal signals playpen's process group, not the command's
    // session: playpen passes the resize on.
    t.set_size(30, 90);
    t.expect("30 90");
    t.send("\x1a");
    t.expect("Stopped");
    t.send("fg\n");
    t.read_for(Duration::from_millis(300));
    t.send("\x03");
    assert_eq!(t.status(), "130");
}

#[test]
fn background_and_foreground_resume_a_sandbox_pipeline() {
    require_pty!(t);
    t.send(
        "\"$P\" run --no-network -- sh -c 'while :; do echo p\"\"ulse; sleep 0.1; done' | cat\n",
    );
    t.expect("pulse");
    t.send("\x1a");
    t.expect("Stopped");
    let _ = t.quiet_for(Duration::from_millis(300));
    assert!(!t.quiet_for(Duration::from_millis(500)).contains("pulse"));
    t.send("bg\n");
    t.expect("pulse");
    t.send("fg\n");
    t.expect("| cat");
    t.expect("pulse");
    t.send("\x03");
    assert_eq!(t.status(), "130");
    t.send("echo p\"\"ipeline-finished\n");
    t.expect("pipeline-finished");
}

#[test]
fn nested_interactive_pipeline_can_stop_background_foreground_and_interrupt() {
    if playpen::sandbox::tiocsti_allowed() {
        eprintln!(
            "SKIPPED: automatic new-session mode has no controlling terminal for nested job control"
        );
        return;
    }
    require_pty!(t);
    t.send("\"$P\" run --no-network -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    t.send("while :; do echo n\"\"ested-pulse; sleep 0.1; done | cat\n");
    t.expect("nested-pulse");
    t.send("\x1a");
    t.expect("Stopped");
    t.expect("$ ");
    let _ = t.quiet_for(Duration::from_millis(300));
    assert!(
        !t.quiet_for(Duration::from_millis(500))
            .contains("nested-pulse")
    );
    t.send("bg\n");
    t.expect("nested-pulse");
    t.send("fg\n");
    t.expect("| cat");
    t.expect("nested-pulse");
    t.send("\x03");
    t.expect("$ ");
    t.send("echo n\"\"ested-alive\n");
    t.expect("nested-alive");
    t.send("exit\n");
    t.expect("command exited with status 0");
    assert_eq!(t.status(), "0");
}

#[test]
fn foreground_pipeline_host_stage_can_read_terminal_input() {
    require_pty!(t);
    t.send("bash -c 'echo host-\"\"ready >/dev/tty; IFS= read -r word; printf \"host-read:%s\\n\" \"$word\"' | \"$P\" run --no-network -- cat\n");
    t.expect("host-ready");
    t.send("pipeline-input\n");
    t.expect("host-read:pipeline-input");
    assert_eq!(t.status(), "0");
}

#[test]
fn redirected_workload_can_use_its_controlling_terminal() {
    if playpen::sandbox::tiocsti_allowed() {
        eprintln!("SKIPPED: automatic new-session mode has no controlling terminal");
        return;
    }
    require_pty!(t);
    t.send("\"$P\" run --no-network -- sh -c 'echo tty-\"\"ready >/dev/tty; IFS= read -r word </dev/tty; printf \"tty-read:%s\\n\" \"$word\" >/dev/tty' </dev/null >/dev/null 2>&1\n");
    t.expect("tty-ready");
    t.send("terminal-input\n");
    t.expect("tty-read:terminal-input");
    assert_eq!(t.status(), "0");
}

#[test]
fn attached_and_new_session_pid_and_group_signals_have_one_delivery() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    require_pty!(t);
    for (option, whole_group) in [
        ("--new-session", false),
        ("--new-session", true),
        ("", false),
        ("", true),
    ] {
        t.send(&format!(
            "\"$P\" run --no-network {option} -- \"$P\" probe signals\n"
        ));
        t.expect("ready");
        // SAFETY: master is the live master fd for this test's private PTY.
        let pgid = unsafe { libc::tcgetpgrp(t.master.as_raw_fd()) };
        assert!(pgid > 1 && pgid != i32::try_from(t.child.id()).expect("shell PID"));
        let target = Pid::from_raw(if whole_group { -pgid } else { pgid });
        for _ in 0..4 {
            kill(target, Signal::SIGUSR1).expect("signal the foreground test job");
            t.expect("usr1");
            let late = t.quiet_for(Duration::from_millis(200));
            assert!(
                !late.contains("usr1"),
                "duplicate receipt for option={option:?}, whole_group={whole_group}: {late:?}"
            );
        }
        kill(Pid::from_raw(pgid), Signal::SIGTERM).expect("finish the counter");
        t.expect(r#"{"usr1":4}"#);
        assert_eq!(t.status(), "0");
    }
}

/// The processes named `playpen` in this session and below it, as (PID,
/// process group), in ascending PID order: the supervisor first. The
/// sandbox's init has left the session, and is found as a child of S.
fn playpen_processes(session: u32) -> Vec<(i32, i32)> {
    let session = i32::try_from(session).expect("session number");
    let mut found: Vec<(i32, i32)> = session_and_descendants(session)
        .into_iter()
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let (head, tail) = stat.rsplit_once(") ")?;
            // After the name: state, parent, process group.
            let group: i32 = tail.split(' ').nth(2)?.parse().ok()?;
            (head.split_once('(')?.1 == "playpen").then_some((pid, group))
        })
        .collect();
    found.sort_unstable();
    found
}

/// A link to the binary under another name, so that a sender choosing
/// processes named `playpen` does not choose the workload.
fn renamed_probe(tag: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory for the renamed probe");
    let link = dir.join("sigcount");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(bin(), &link).expect("link the probe");
    link
}

/// `killall playpen` reaches every playpen process and not the command, in
/// ascending PID order; `kill $(pidof playpen)` in descending order. Both
/// include the witness in the supervisor's process group, and neither is a
/// signal for the group: the command gets it from playpen, once.
#[test]
fn attached_signal_for_each_playpen_process_has_one_delivery() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    require_pty!(t);
    let probe = renamed_probe("each-playpen");
    for descending in [false, true] {
        t.send(&format!(
            "\"$P\" run --no-network -- {} probe signals\n",
            probe.display()
        ));
        t.expect("ready");
        let mut helpers = playpen_processes(t.child.id());
        // P, C, the DNS stub, S, I and the witness; the last two after
        // the others.
        assert_eq!(helpers.len(), 6, "playpen processes: {helpers:?}");
        let supervisor = helpers[0].0;
        let in_group = helpers.iter().filter(|h| h.1 == helpers[0].1).count();
        assert_eq!(in_group, 5, "init leaves the group: {helpers:?}");
        if descending {
            helpers.reverse();
        }
        for _ in 0..4 {
            for &(pid, _) in &helpers {
                kill(Pid::from_raw(pid), Signal::SIGUSR1).expect("signal a playpen process");
            }
            t.expect("usr1");
            let late = t.quiet_for(Duration::from_millis(200));
            assert!(
                !late.contains("usr1"),
                "duplicate receipt, descending={descending}: {late:?}"
            );
        }
        kill(Pid::from_raw(supervisor), Signal::SIGTERM).expect("finish the counter");
        t.expect(r#"{"usr1":4}"#);
        assert_eq!(t.status(), "0");
    }
    let _ = std::fs::remove_dir_all(probe.parent().expect("probe directory"));
}

/// A shell with job control inside puts itself in a process group of its
/// own. A signal for playpen's group then reaches the witness and not the
/// shell, so playpen still has to pass it on.
#[test]
fn attached_group_signal_reaches_a_shell_that_left_the_group() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    if playpen::sandbox::tiocsti_allowed() {
        eprintln!("SKIPPED: automatic new-session mode has no nested job control");
        return;
    }
    require_pty!(t);
    t.send("\"$P\" run --no-network -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    t.send("trap 'echo got-us\"\"r1' USR1\n");
    t.expect("$ ");
    let group = playpen_processes(t.child.id())[0].1;
    // SAFETY: master is the live master fd for this test's private PTY.
    let foreground = unsafe { libc::tcgetpgrp(t.master.as_raw_fd()) };
    assert_ne!(foreground, group, "the inner shell took the terminal");
    for _ in 0..3 {
        kill(Pid::from_raw(-group), Signal::SIGUSR1).expect("signal playpen's group");
        // bash runs the trap when it next reads a line.
        t.read_for(Duration::from_millis(150));
        t.send("\n");
        t.expect("got-usr1");
        let late = t.quiet_for(Duration::from_millis(200));
        assert!(!late.contains("got-usr1"), "duplicate receipt: {late:?}");
    }
    t.send("exit\n");
    t.expect("command exited with status 0");
    assert_eq!(t.status(), "0");
}

/// `kill 0` inside reaches the command's whole process group, which is the
/// caller's: the command, playpen and its witness. Init is not in it, and
/// playpen sees a signal for the group; neither passes it on.
#[test]
fn attached_group_signal_from_inside_has_one_delivery() {
    require_pty!(t);
    t.send(concat!(
        "\"$P\" run --no-network -- sh -c '(trap \"\" USR1; sleep 0.5; kill -USR1 0; sleep 0.5; ",
        "kill -USR1 0; sleep 0.5; kill -TERM 0) & exec \"$0\" probe signals' \"$P\"\n"
    ));
    t.expect("ready");
    for _ in 0..2 {
        t.expect("usr1");
        let late = t.quiet_for(Duration::from_millis(200));
        assert!(!late.contains("usr1"), "duplicate receipt: {late:?}");
    }
    t.expect(r#"{"usr1":2}"#);
    assert_eq!(t.status(), "0");
}

#[test]
fn private_tty_opens_a_controlling_terminal_and_preserves_redirected_stdout() {
    require_pty!(t);
    t.send("output=$(mktemp); before=$(stty -g)\n");
    t.expect("$ ");
    t.send(
        r#""$P" run --no-network --private-tty -- sh -c 'test ! -t 1 || exit 41; printf "tty-%s\n" private >/dev/tty || exit 42; IFS= read -r value </dev/tty || exit 43; printf "file-%s\n" "$value"' >"$output"
"#,
    );
    t.expect("tty-private\r\n");
    t.send("redirected\n");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
    t.expect("$ ");
    t.send(
        r#"if test "$(cat "$output")" = "file-"redirected && test "$(stty -g)" = "$before"; then echo restored-"and-separated"; fi; rm -f "$output"
"#,
    );
    t.expect("restored-and-separated\r\n");
}

#[test]
fn private_tty_delivers_each_supervisor_and_group_signal_once() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::{Pid, getpgid};

    require_pty!(t);
    t.send(
        r#"sh -c 'echo pt"y-pid=$$"; exec "$1" run --no-network --private-tty -- "$1" probe signals' wrapper "$P"
"#,
    );
    t.expect("pty-pid=");
    let pid: i32 = t.expect("\n").trim().parse().expect("wrapper PID");
    let wrapper = Pid::from_raw(pid);
    assert_eq!(
        getpgid(Some(wrapper)).expect("wrapper process group"),
        wrapper
    );
    t.expect("ready\r\n");
    for target in [wrapper, Pid::from_raw(-pid)] {
        for _ in 0..4 {
            kill(target, Signal::SIGUSR1).expect("signal private test job");
            assert!(!t.expect("usr1\r\n").contains("command exited"));
            let additional = t.quiet_for(Duration::from_millis(200));
            assert!(
                !additional.contains("usr1"),
                "duplicate receipt for {target:?}: {additional:?}"
            );
        }
    }
    kill(wrapper, Signal::SIGTERM).expect("finish counted probe");
    t.expect(r#"{"usr1":8}"#);
    t.expect("$ ");
    assert_eq!(t.status(), "0");
}

#[test]
fn private_tty_outer_stop_freezes_detached_descendant_until_fg() {
    require_pty!(t);
    // The detached descendant is outside the private terminal's session.
    // Its redirected stderr bypasses the relay, so an idle master alone
    // cannot make a live writer look frozen.
    let pulse = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("private-tty-freeze-{}", std::process::id()));
    let shell_path = pulse.to_string_lossy().replace('\'', "'\\''");
    let pulse_count = || {
        std::fs::metadata(&pulse)
            .expect("redirected pulse file")
            .len()
    };
    t.send(&format!(
        r#""$P" run --no-network --private-tty -- sh -c 'trap "kill -STOP $$" TSTP; setsid sh -c "while :; do echo private-\"tick\"; printf . >&2; sleep 0.1; done" & while :; do if IFS= read -r value </dev/tty && test "$value" = quit; then exit 0; fi; done' 2>'{shell_path}'
"#,
    ));
    t.expect("private-tick\r\n");
    t.send("\x1a");
    t.expect("Stopped");
    t.expect("$ ");
    let _ = t.quiet_for(Duration::from_millis(250));
    let frozen = pulse_count();
    assert!(frozen > 0, "the redirected writer never started");
    let _ = t.quiet_for(Duration::from_millis(400));
    assert_eq!(pulse_count(), frozen, "detached writer kept running");
    t.send("fg\n");
    t.expect("private-tick\r\n");
    let _ = t.quiet_for(Duration::from_millis(200));
    assert!(pulse_count() > frozen, "detached writer failed to resume");
    t.send("quit\n");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
    std::fs::remove_file(pulse).expect("remove redirected pulse file");
}

#[test]
fn private_tty_inner_bash_controls_a_pipeline() {
    require_pty!(t);
    t.send("\"$P\" run --no-network --private-tty -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    t.send("sleep 30 | sh -c 'echo pipe-\"ready\"; cat'\n");
    t.expect("pipe-ready\r\n");
    t.send("\x1a");
    t.expect("Stopped");
    t.expect("$ ");
    t.send("bg\n");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
    t.expect("$ ");
    t.send("if test -n \"$(jobs -pr)\"; then echo pipeline-\"running\"; fi\n");
    t.expect("pipeline-running\r\n");
    t.expect("$ ");
    t.send("fg\n");
    t.expect("sleep 30");
    t.send("\x03");
    t.expect("$ ");
    assert_eq!(t.status(), "130");
    t.expect("$ ");
    t.send("echo inner-\"still-live\"; exit 0\n");
    t.expect("inner-still-live\r\n");
    t.expect("command exited with status 0");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
}

#[test]
fn private_tty_resizes_and_restores_the_outer_terminal_after_interrupt() {
    require_pty!(t);
    t.send("before=$(stty -g)\n");
    t.expect("$ ");
    // Ctrl-C follows stty's output at once, often while stty exits. A
    // non-interactive bash that gets SIGINT while it waits for a command
    // that then exits normally takes the signal as handled by that
    // command, and loops on: about 1 run in 100 under load. A SIGINT trap
    // runs however that command ends.
    t.send(
        r#""$P" run --no-network --private-tty -- sh -c 'trap "exit 130" INT; trap "stty size </dev/tty" WINCH; printf "resize-%s\n" ready; while :; do sleep 0.1; done'
"#,
    );
    t.expect("resize-ready\r\n");
    t.set_size(41, 103);
    t.expect("41 103\r\n");
    t.send("\x03");
    t.expect("$ ");
    assert_eq!(t.status(), "130");
    t.expect("$ ");
    t.send("if test \"$(stty -g)\" = \"$before\"; then echo tty-\"restored\"; fi\n");
    t.expect("tty-restored\r\n");
}

#[test]
fn private_tty_refuses_a_session_without_controlling_terminal() {
    require_sandbox!();
    let mut command = Command::new(bin());
    command
        .args([
            "run",
            "--no-network",
            "--private-tty",
            "--",
            "echo",
            "unexpected-marker",
        ])
        .stdin(Stdio::null());
    // SAFETY: setsid is async-signal-safe and guarantees no controlling tty,
    // even if the integration suite itself was launched from a terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command
        .output()
        .expect("launch playpen without a controlling tty");
    let err = text(&out.stderr);
    assert!(matches!(out.status.code(), Some(1 | 2)), "{err}");
    assert!(
        err.contains("terminal") && err.contains("nothing was run"),
        "{err}"
    );
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
}

#[test]
fn private_tty_inner_job_control_keeps_the_outer_output_pipeline_running() {
    require_pty!(t);
    t.send("set -o pipefail\n");
    t.expect("$ ");
    t.send("\"$P\" run --private-tty --no-network -- env 'PS1=private-test> ' bash --norc --noprofile -i | cat\n");
    t.expect("(AF_VSOCK)");
    t.expect("private-test> ");
    t.send("sleep 30 | sh -c 'echo nested-\"pipeline-ready\"; cat'\n");
    t.expect("nested-pipeline-ready");
    // The relay looks at the private terminal every 20 ms. Until it has
    // seen the nested job there, Ctrl-Z would stop the outer cat as well.
    t.expect_keys_as_bytes();
    t.send("\x1a");
    let stopped = t.expect("Stopped");
    assert!(!stopped.contains("command exited"), "{stopped:?}");
    t.expect("private-test> ");
    t.send("bg\n");
    t.expect("private-test> ");
    t.send("echo bg-\"status=$?\" >&2\n");
    t.expect("bg-status=0\r\n");
    t.expect("private-test> ");
    t.send("if test -n \"$(jobs -pr)\"; then echo nested-\"job-running\" >&2; fi\n");
    t.expect("nested-job-running\r\n");
    t.expect("private-test> ");
    t.send("fg\n");
    // Bash prints the fg command line on stdout. Do not wait for that
    // line, since a stopped cat would hide the final output witness too.
    // Wait instead until the relay passes Ctrl-C to the nested job.
    t.expect_keys_as_bytes();
    t.send("\x03");
    t.expect("private-test> ");
    t.send("echo fg-\"status=$?\" >&2\n");
    t.expect("fg-status=130\r\n");
    t.expect("private-test> ");
    // This marker originates on the inner shell's stdout, which reaches
    // the host only through the outer pipeline's cat. The next prompt
    // comes through the relay, and can be shown before the marker.
    t.send("echo through-\"outer-cat\"\n");
    t.expect_each(&["through-outer-cat", "private-test> "]);
    t.send("exit 0\n");
    t.expect("command exited with status 0");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
    t.expect("$ ");
    t.send("if test -z \"$(jobs -sp)\"; then echo outer-\"jobs-clear\"; fi\n");
    t.expect("outer-jobs-clear\r\n");
}

#[test]
fn private_tty_drains_the_last_output_before_reporting_exit() {
    require_pty!(t);
    t.send("\"$P\" run --private-tty --no-network -- sh -c 'printf \"BE%sGIN\\n\" -; head -c 98304 /dev/zero | tr \"\\000\" x; printf \"FIN%sISH\\n\" -; exit 23'\n");
    t.expect("BE-GIN\r\n");
    let payload = t.expect("FIN-ISH\r\n");
    assert_eq!(payload.len(), 98_304, "wrong final PTY byte count");
    assert!(payload.bytes().all(|byte| byte == b'x'));
    t.expect("command exited with status 23");
    t.expect("$ ");
    assert_eq!(t.status(), "23");
}

#[test]
fn private_tty_signals_foreground_pipeline_after_its_leader_exits() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    require_pty!(t);
    t.send("sh -c 'echo wrap\"per=$$\"; exec \"$1\" run --no-network --private-tty -- bash --norc --noprofile -i' wrapper \"$P\"\n");
    t.expect("wrapper=");
    let wrapper = Pid::from_raw(t.expect("\n").trim().parse().expect("wrapper PID"));
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    // Bash reaps the first pipeline stage while the second still owns the tty.
    // The surviving stage acknowledges readiness only once the leader is gone.
    t.send(r#"true | sh -c 'read -r pid comm state ppid pgid rest < /proc/self/stat; while test -d /proc/$pgid; do sleep 0.02; done; trap "echo signal-\"received\"; exit 0" USR1; echo leader-"gone"; while :; do read -r input </dev/tty; done'
"#);
    t.expect("leader-gone\r\n");
    kill(wrapper, Signal::SIGUSR1).expect("signal wrapper");
    t.expect("signal-received\r\n");
    t.expect("$ ");
    t.send("exit 0\n");
    t.expect("command exited with status 0");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
}

#[test]
fn private_tty_restores_mode_when_session_leader_is_killed() {
    require_sandbox!();
    assert_private_tty_restored_after_leader_kill(Leader::Playpen);
}

#[test]
fn private_tty_restores_mode_after_leader_kill_with_redirected_stdin() {
    require_sandbox!();
    assert_private_tty_restored_after_leader_kill(Leader::PlaypenWithoutStdin);
}

/// The terminal leaves the relay's session while playpen still runs: the
/// shell that leads the session is killed, and playpen ends only once its
/// command has the hangup.
///
/// When playpen itself leads the session and is killed, the relay sees
/// the same state for less than a millisecond: Linux takes the terminal
/// from the session before it reparents the relay and sends it the
/// parent-death signal. A relay that sampled the terminal then marked it
/// inactive without restoring it, and about 1 in 100 runs of
/// `private_tty_restores_mode_when_session_leader_is_killed` under load
/// left the terminal raw. Here that state lasts until playpen exits, so
/// the old relay failed every time.
#[test]
fn private_tty_restores_mode_when_its_session_ends_while_playpen_runs() {
    require_sandbox!();
    assert_private_tty_restored_after_leader_kill(Leader::Shell);
}

/// What leads the session of the terminal in
/// `assert_private_tty_restored_after_leader_kill`.
#[derive(Clone, Copy)]
enum Leader {
    /// Playpen itself.
    Playpen,
    /// Playpen, with standard input from `/dev/null`.
    PlaypenWithoutStdin,
    /// A shell that started playpen and waits for it.
    Shell,
}

fn assert_private_tty_restored_after_leader_kill(leader: Leader) {
    use std::os::unix::process::ExitStatusExt as _;

    // Retain the slave in the test process, outside Playpen's session, so
    // the terminal settings remain observable after its leader dies.
    let (master, slave) = Pty::pair();
    let mode = || {
        // SAFETY: the retained slave is live and tcgetattr initializes the
        // struct on success. Compare the public fields, not struct padding.
        let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
        unsafe {
            assert_eq!(libc::tcgetattr(slave.as_raw_fd(), settings.as_mut_ptr()), 0);
            let settings = settings.assume_init();
            (
                [
                    settings.c_iflag,
                    settings.c_oflag,
                    settings.c_cflag,
                    settings.c_lflag,
                ],
                settings.c_line,
                settings.c_cc,
                [
                    libc::cfgetispeed(&raw const settings),
                    libc::cfgetospeed(&raw const settings),
                ],
            )
        }
    };
    let before = mode();
    let mut cmd = match leader {
        Leader::Playpen => Command::new(bin()),
        // The fixture gives the shell a controlling terminal. It keeps
        // the same session-leader PID when it execs Playpen with a null fd 0.
        Leader::PlaypenWithoutStdin => {
            let mut shell = Command::new("sh");
            shell.args(["-c", "exec \"$@\" </dev/null", "session-leader", bin()]);
            shell
        }
        // Playpen is the shell's child in the shell's process group, which
        // is the terminal's foreground group. The `:` after it keeps the
        // shell from replacing itself with playpen.
        Leader::Shell => {
            let mut shell = Command::new("sh");
            shell.args(["-c", "\"$@\"; :", "session-leader", bin()]);
            shell
        }
    };
    cmd.args([
        "run",
        "--no-network",
        "--private-tty",
        "--",
        "sh",
        "-c",
        "echo kill-test-ready; exec sleep 30",
    ]);
    let mut t = Pty::spawn(master, &slave, &mut cmd);
    t.expect("kill-test-ready");
    let ready_deadline = Instant::now() + Duration::from_secs(2);
    while mode() == before {
        assert!(
            Instant::now() < ready_deadline,
            "the relay never entered raw mode"
        );
        t.read_for(Duration::from_millis(20));
    }

    t.child.kill().expect("send SIGKILL to the session leader");
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = t.child.try_wait().expect("wait for session leader") {
            break status;
        }
        assert!(
            Instant::now() < wait_deadline,
            "session leader did not exit"
        );
        t.read_for(Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    let restore_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let actual = mode();
        if actual == before {
            break;
        }
        assert!(
            Instant::now() < restore_deadline,
            "terminal mode left changed after leader SIGKILL: before {before:?}, after {actual:?}"
        );
        t.read_for(Duration::from_millis(20));
    }
}

#[test]
fn private_tty_separates_keyboard_input_when_all_stdio_are_redirected() {
    require_pty!(t);
    t.send(
        r#"scratch=$(mktemp -d); printf '%s\n' file-line >"$scratch/input"
"#,
    );
    t.expect("$ ");
    t.send(
        r#""$P" run --no-network --private-tty -- sh -c 'test ! -t 0 && test ! -t 1 && test ! -t 2 || exit 41; IFS= read -r data || exit 42; printf "keyboard-%s\n" ready >/dev/tty || exit 43; IFS= read -r key </dev/tty || exit 44; if IFS= read -r extra; then exit 45; fi; printf "file-stdout:%s/%s\n" "$data" "$key"; printf "file-stderr:%s/%s\n" "$data" "$key" >&2' <"$scratch/input" >"$scratch/output" 2>"$scratch/error"
"#,
    );
    t.expect("keyboard-ready\r\n");
    t.send("keyboard-line\n");
    let tail = t.expect("$ ");
    assert!(
        !tail.contains("file-stdout:") && !tail.contains("file-stderr:"),
        "{tail}"
    );
    assert_eq!(t.status(), "0");
    t.expect("$ ");
    t.send(
        r#"if test "$(cat "$scratch/output")" = 'file-stdout:file-line/keyboard-line' && grep -Fxq 'file-stderr:file-line/keyboard-line' "$scratch/error"; then echo redirected-"stdio-confirmed"; fi; rm -f "$scratch/input" "$scratch/output" "$scratch/error"; rmdir "$scratch"
"#,
    );
    t.expect("redirected-stdio-confirmed\r\n");
}

#[test]
fn private_tty_keeps_piped_stdin_separate_from_dev_tty_keyboard_input() {
    require_pty!(t);
    t.send("set -o pipefail\n");
    t.expect("$ ");
    t.send(
        r#"printf '%s\n' pipe-first pipe-last | "$P" run --no-network --private-tty -- sh -c 'test ! -t 0 || exit 41; IFS= read -r first || exit 42; printf "pipe-keyboard-%s\n" ready >/dev/tty || exit 43; IFS= read -r key </dev/tty || exit 44; IFS= read -r last || exit 45; if IFS= read -r extra; then exit 46; fi; printf "channels:%s/%s/%s\n" "$first" "$key" "$last"'
"#,
    );
    t.expect("pipe-keyboard-ready\r\n");
    t.send("keyboard-line\n");
    t.expect("channels:pipe-first/keyboard-line/pipe-last\r\n");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
}

/// A command that sends to a denied address and sleeps past a reading of
/// the drop counter, run at the terminal with `--events-fd` (so the counter
/// is read while it runs) and `mode`. Without `--live-drops` the terminal
/// shows no new line, while the events stream gets the `denied` record;
/// with it, the line is shown before the command ends.
fn live_lines_only_when_asked(t: &mut Pty, mode: &str) {
    t.send("events=$(mktemp)\n");
    t.expect("$ ");
    for live in [false, true] {
        let flag = if live { " --live-drops" } else { "" };
        t.send(&format!(
            "\"$P\" run --no-network --lo-addr 192.0.2.2 --events-fd 3{mode}{flag} -- sh -c '\"$P\" probe reach --try 192.0.2.2:9602/udp >/dev/null; sleep 3; echo fin\"\"ished' 3> >(cat >\"$events\")\n"
        ));
        let during = t.expect("finished");
        let at_end = t.expect("$ ");
        let case = format!("{mode}{flag}: {during:?} {at_end:?}");
        assert_eq!(
            during.contains("playpen: dropped: 192.0.2.2 udp port 9602 (not approved)"),
            live,
            "{case}"
        );
        assert_eq!(during.contains("playpen: dropped:"), live, "{case}");
        assert!(!at_end.contains("playpen: dropped:"), "{case}");
        assert!(at_end.contains("WARNING: 1 packet(s)"), "{case}");
        assert_eq!(t.status(), "0", "{case}");
        t.expect("$ ");
        t.send("sleep 0.3; echo \"den\"\"ied=$(grep -c '\"event\":\"denied\"' \"$events\")\"\n");
        t.expect("denied=");
        assert_eq!(t.expect("\n").trim(), "1", "{case}");
        t.expect("$ ");
    }
    t.send("rm -f \"$events\"\n");
    t.expect("$ ");
}

#[test]
fn without_live_drops_an_attached_terminal_sees_no_new_lines() {
    require_pty!(t);
    live_lines_only_when_asked(&mut t, "");
}

#[test]
fn without_live_drops_a_private_terminal_sees_no_new_lines() {
    require_pty!(t);
    live_lines_only_when_asked(&mut t, " --private-tty");
}

/// A process's start time (field 22 of `stat`), `None` once it has ended or
/// is a zombie.
fn started_at(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(") ")?.1;
    let fields: Vec<&str> = rest.split(' ').collect();
    if fields.first() == Some(&"Z") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

fn children_of(pid: i32) -> Vec<i32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    tasks
        .flatten()
        .flat_map(|t| {
            std::fs::read_to_string(t.path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|k| k.parse::<i32>().ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Under the native profile on the caller's terminal, P forks W after it
/// holds I's autokill pidfd, so W starts with a copy of it and of P's pipe
/// to I. W is created held too (review cr-3dz31h): stopped before it has
/// closed them (`PLAYPEN_TEST_STOP_WITNESS` stops it at birth), it still
/// ends with P, and the run with it, in a pipeline where nothing else would
/// wake it.
#[test]
fn a_native_run_on_the_terminal_ends_with_its_launcher_even_with_its_witness_stopped() {
    witness_stopped_run(Victim::Launcher);
}

/// The same when C dies and P lives on: P ends W before it lets go of I,
/// so W's copy of the pidfd cannot keep I and a daemon alive.
#[test]
fn a_native_run_on_the_terminal_ends_with_its_setup_process_even_with_its_witness_stopped() {
    witness_stopped_run(Victim::Setup);
}

/// The same when P cannot end W (`PLAYPEN_TEST_REFUSE_WITNESS_KILL`, a
/// stand-in for a seccomp filter that denies `pidfd_send_signal`): P says
/// so and closes W's autokill pidfd, and the kernel ends W, and the run
/// with it, all the same.
#[test]
fn a_native_run_on_the_terminal_ends_when_its_witness_cannot_be_ended() {
    witness_stopped_run(Victim::SetupWithWitnessUnkillable);
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Victim {
    Launcher,
    Setup,
    SetupWithWitnessUnkillable,
}

fn witness_stopped_run(victim: Victim) {
    require_pty!(t);
    if !native_runs() {
        return;
    }
    // In a pipeline, `cat`'s parent (the shell) keeps the job's process
    // group from being orphaned when P dies, so the kernel does not send
    // the stopped W a SIGCONT that would let it exit on its own.
    let refuse = if victim == Victim::SetupWithWitnessUnkillable {
        "PLAYPEN_TEST_REFUSE_WITNESS_KILL=1 "
    } else {
        ""
    };
    // Both sleeps (the command and a daemon in a session of its own) run
    // for `token` seconds, a number no other run uses, so the test finds
    // this run's sleeps by their command line.
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let token = format!("{}.{n}", 900_000 + std::process::id() % 90_000);
    t.send(&format!("{refuse}PLAYPEN_TEST_STOP_WITNESS=1 \"$P\" run --profile native --no-network -- sh -c '(setsid sleep {token} </dev/null >/dev/null 2>&1 &); echo st\"\"arted; exec sleep {token}' | cat\n"));
    t.expect("started");
    let (p, w) = witness_run_ready(&mut t, &token);
    let mut tree = vec![p];
    let mut i = 0;
    while i < tree.len() {
        let kids = children_of(tree[i]);
        tree.extend(kids);
        i += 1;
    }
    let snap: Vec<(i32, u64)> = tree[1..]
        .iter()
        .filter_map(|pid| Some((*pid, started_at(*pid)?)))
        .collect();
    let target = match victim {
        Victim::Launcher => p,
        // C: the child of P's that has children of its own.
        Victim::Setup | Victim::SetupWithWitnessUnkillable => children_of(p)
            .into_iter()
            .find(|c| !children_of(*c).is_empty())
            .unwrap_or_else(|| panic!("no C under playpen: {tree:?}")),
    };
    // Both sleeps (the command and the daemon) must be in the snapshot.
    let sleeps = snap
        .iter()
        .filter(|(pid, _)| is_sleep_of(*pid, &token))
        .count();
    assert_eq!(sleeps, 2, "the run is not all there: {tree:?}");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(target),
        nix::sys::signal::SIGKILL,
    )
    .unwrap_or_else(|e| panic!("cannot kill {victim:?}: {e}"));
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    let alive = || -> Vec<i32> {
        snap.iter()
            .filter(|(pid, at)| started_at(*pid) == Some(*at))
            .map(|(pid, _)| *pid)
            .collect()
    };
    while !alive().is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let left = alive();
    for pid in &left {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(*pid), nix::sys::signal::SIGKILL);
    }
    assert!(
        left.is_empty(),
        "{victim:?} killed, W stopped ({w}): alive a second later: {}",
        described(&left)
    );
    if victim == Victim::SetupWithWitnessUnkillable {
        t.expect("cannot end the witness process and wait for it");
    }
}

/// Whether `pid` runs `sleep token`: one of the two sleeps of the run that
/// `witness_stopped_run` started with `token`.
fn is_sleep_of(pid: i32, token: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|c| c == format!("sleep\0{token}\0").as_bytes())
}

/// Waits up to 10 s until the run of `witness_stopped_run` is all there:
/// playpen (P) under the shell, its stopped witness (W) and, under P, both
/// sleeps of `token` (bn-3jcu). "started" comes before the command execs
/// its sleep and maybe before the daemon execs its own. Returns (P, W).
///
/// # Panics
///
/// When the run is not all there in time, with what the terminal showed
/// and the processes seen. The caller's [`Pty`] then ends the run.
fn witness_run_ready(t: &mut Pty, token: &str) -> (i32, i32) {
    let shell = i32::try_from(t.child.id()).unwrap_or_else(|e| panic!("{e}"));
    // W is forked once P has read "init"; it stops itself at birth.
    let stopped = |pid: i32| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('T')))
    };
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let p = children_of(shell).into_iter().find(|c| {
            std::fs::read_to_string(format!("/proc/{c}/comm")).is_ok_and(|n| n.trim() == "playpen")
        });
        let w = p.and_then(|p| {
            children_of(p)
                .into_iter()
                .find(|c| children_of(*c).is_empty() && stopped(*c))
        });
        let mut tree: Vec<i32> = p.into_iter().collect();
        let mut i = 0;
        while i < tree.len() {
            let kids = children_of(tree[i]);
            tree.extend(kids);
            i += 1;
        }
        let sleeps = tree.iter().filter(|pid| is_sleep_of(**pid, token)).count();
        if let (Some(p), Some(w), 2) = (p, w, sleeps) {
            return (p, w);
        }
        if Instant::now() >= until {
            t.read_for(Duration::from_millis(100));
            let everywhere: Vec<i32> = common::processes_with(token)
                .iter()
                .filter_map(|pid| pid.parse().ok())
                .collect();
            panic!(
                "the run is not all there after 10 s: playpen {p:?}, stopped witness {w:?}, \
                 {sleeps} of 2 sleeps of {token} under playpen; under playpen: {}; \
                 on the host with {token}: {}; terminal shows: {:?}",
                described(&tree),
                described(&everywhere),
                text(&t.seen)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Writes at `path` the `$P` of `PLAYPEN_TEST_PROFILE=native`: a script
/// that runs the playpen at `bin`, with `run` under the native profile.
/// The script holds no path. It reads `bin`, one line, from the file `PATH.bin`
/// beside it, as data, so no character of the path is shell code (review
/// cr-obksf5). Each file is written whole under another name and renamed
/// into place, as tests running at once write the same wrapper.
fn native_wrapper(path: &Path, bin: &str) {
    const SCRIPT: &str = "#!/bin/sh\n\
        # The playpen to run is in the file beside this one.\n\
        IFS= read -r real <\"$0.bin\" || exit 127\n\
        # Tests run playpen inside too (`$P probe ...`): grant it and this.\n\
        test \"$1\" = run || exec \"$real\" \"$@\"\n\
        shift\n\
        exec \"$real\" run --profile native --ro \"$real\" --ro \"$0\" --ro \"$0.bin\" \"$@\"\n";
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let name = path
        .file_name()
        .unwrap_or_else(|| panic!("{} has no file name", path.display()))
        .to_string_lossy()
        .into_owned();
    let put = |to: &Path, text: &[u8], mode: u32| {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = to.with_file_name(format!(".{name}.{}.{n}", std::process::id()));
        std::fs::write(&tmp, text).unwrap_or_else(|e| panic!("{}: {e}", tmp.display()));
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::rename(&tmp, to).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
    };
    assert!(!bin.contains('\n'), "{bin:?} holds a newline");
    put(
        &path.with_file_name(format!("{name}.bin")),
        format!("{bin}\n").as_bytes(),
        0o644,
    );
    put(path, SCRIPT.as_bytes(), 0o755);
}

/// The native wrapper runs a playpen whose path holds shell text (a quote,
/// `;`, `$()` and a space), as that playpen, and runs none of the text:
/// were the path shell code, it would make the file `injected` (review
/// cr-obksf5).
#[test]
fn the_native_wrapper_runs_a_playpen_whose_path_is_shell_text_as_data() {
    /// The test's directory, removed when the test ends.
    struct Remove(PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED: {why}");
        return;
    }
    if !native_runs() {
        return;
    }
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let base = std::env::temp_dir().join(format!("playpen-wrapper-{}-{n}", std::process::id()));
    let _remove = Remove(base.clone());
    let odd = base.join("a'$(touch injected; true) 'b");
    std::fs::create_dir_all(&odd).unwrap_or_else(|e| panic!("{e}"));
    for dir in [&base, &odd] {
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let copy = odd.join("playpen");
    std::fs::copy(bin(), &copy).unwrap_or_else(|e| panic!("copy playpen: {e}"));
    let wrapper = base.join("wrapper");
    native_wrapper(
        &wrapper,
        copy.to_str().unwrap_or_else(|| panic!("not UTF-8")),
    );
    let marker = base.join("injected");

    // Not `run`: the arguments go to that playpen as they are.
    let out = Command::new(&wrapper)
        .arg("--version")
        .current_dir(&base)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run the wrapper: {e}"));
    assert!(!marker.exists(), "the path ran as shell code: {out:?}");
    assert!(
        out.status.success() && text(&out.stdout).starts_with("playpen "),
        "{out:?}"
    );

    // `run`: a native run, whose launcher is the copy.
    let token = format!("{}.{n}", 900_000 + std::process::id() % 90_000);
    let script = format!("echo ready; exec sleep {token}");
    let started = common::Started::first_line(
        Command::new(&wrapper)
            .args([
                "run",
                "--no-network",
                "--new-session",
                "--",
                "sh",
                "-c",
                &script,
            ])
            .current_dir(&base)
            .stdin(Stdio::null()),
        Duration::from_secs(10),
    );
    let ran = std::fs::read_link(format!("/proc/{}/exe", started.guard.id()));
    let line = started.line.clone();
    let stderr = started.stop();
    common::assert_none_left(&token);
    assert!(!marker.exists(), "the path ran as shell code");
    assert_eq!(
        line.as_deref().map(str::trim),
        Some("ready"),
        "the native run did not start: {stderr}"
    );
    let ran = ran.unwrap_or_else(|e| panic!("read the launcher's exe: {e}"));
    assert_eq!(ran, copy, "the launcher is not the copy");
}

/// Whether a native run can start here; the native tests skip otherwise.
fn native_runs() -> bool {
    let ok = Command::new(bin())
        // A new session: whether a native run starts, apart from how its
        // terminal is chosen, which the tests check.
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--new-session",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("SKIPPED: the native profile does not run here");
    }
    ok
}

/// Under the native profile, at a prompt (standard input and output on the
/// terminal), the command gets a private terminal it can find by name:
/// `tty` prints a path that exists inside, `stty` reads its size,
/// `/dev/tty` opens, a resize reaches it, and Ctrl-C ends it (bn-h8l).
#[test]
fn a_native_run_at_a_prompt_gets_a_private_terminal_it_can_name() {
    require_pty!(t);
    if !native_runs() {
        return;
    }
    t.send(concat!(
        "\"$P\" run --profile native --no-network -- sh -c '",
        "p=$(tty) && test -c \"$p\" && echo \"na\"\"me-ok:$p\"; ",
        "echo \"si\"\"ze:$(stty size)\"; ",
        "{ exec 3</dev/tty; } && echo \"dev\"\"-tty-opens\"; ",
        "trap \"echo got-\"\"winch\" WINCH; echo re\"\"ady; while :; do sleep 0.1; done'\n"
    ));
    t.expect("private controlling terminal");
    t.expect("name-ok:/dev/pts/");
    t.expect("size:24 80");
    t.expect("dev-tty-opens");
    t.expect("ready");
    t.set_size(30, 100);
    t.expect("got-winch");
    t.send("\x03");
    t.expect("command was killed by signal 2");
    t.expect("$ ");
}

/// An interactive shell inside a native run has job control: a job goes to
/// the background and comes back, and Ctrl-Z stops the foreground one
/// (bn-h8l).
#[test]
fn a_native_run_of_an_interactive_shell_has_job_control() {
    require_pty!(t);
    if !native_runs() {
        return;
    }
    t.send("\"$P\" run --profile native --no-network -- bash --norc --noprofile -i\n");
    t.expect("(AF_VSOCK)");
    t.expect("$ ");
    t.send("sleep 100 &\n");
    t.expect("[1]");
    t.expect("$ ");
    t.send("fg\n");
    t.expect("sleep 100");
    t.read_for(Duration::from_millis(300));
    t.send("\x1a");
    t.expect("Stopped");
    t.expect("$ ");
    t.send("jobs\n");
    t.expect("Stopped");
    t.expect("$ ");
    t.send("kill %1; wait; echo in-$((40+2))\n");
    t.expect("in-42");
    t.send("exit\n");
    t.expect("command exited with status 0");
    assert_eq!(t.status(), "0");
}

/// Not at a prompt (output piped), a native run keeps the caller's
/// terminal as before and has no terminal device inside: no `/dev/tty`,
/// no `/dev/pts` (bn-h8l).
#[test]
fn a_native_run_with_piped_output_has_no_terminal_inside() {
    require_pty!(t);
    if !native_runs() {
        return;
    }
    t.send(concat!(
        "\"$P\" run --profile native --no-network -- sh -c '",
        "test -e /dev/tty || echo \"no\"\"-dev-tty\"; test -e /dev/pts || echo \"no\"\"-pts\"' | cat\n"
    ));
    t.expect("no-dev-tty");
    t.expect("no-pts");
    t.expect("$ ");
    assert_eq!(t.status(), "0");
}

/// A native run decided at a prompt keeps that decision: moved to the
/// background before it launches (`PLAYPEN_TEST_STOP_BEFORE_LAUNCH` stops it
/// just before, then `bg`), it refuses, as a private terminal needs the
/// foreground, instead of handing the command the caller's terminal
/// (review cr-22ycmn).
#[test]
fn a_native_run_moved_to_the_background_before_launch_refuses() {
    require_pty!(t);
    if !native_runs() {
        return;
    }
    t.send("PLAYPEN_TEST_STOP_BEFORE_LAUNCH=1 \"$P\" run --profile native --no-network -- sh -c 'echo ra\"\"n'\n");
    t.expect("Stopped");
    t.expect("$ ");
    t.send("bg; wait; echo \"do\"\"ne\"\n");
    let said = t.expect("done");
    assert!(!said.contains("ran"), "the command ran: {said:?}");
    // Decided at the prompt, before the stop: a private terminal, which
    // now lacks the foreground.
    assert!(
        said.contains("a private terminal (--private-tty, or a native run at a prompt) needs to run in the caller terminal's foreground"),
        "no refusal for the lost foreground: {said:?}"
    );
    assert!(said.contains("Exit 1"), "{said:?}");
}
