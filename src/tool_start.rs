//! Starting a program playpen runs, with the start inside the caller's
//! deadline (bn-1nil).
//!
//! `std::process::Command::spawn` returns only once the child's `execve`
//! has finished, and `execve` reads the program (and its `#!` interpreter):
//! on a filesystem that stops answering reads (a FUSE server that never
//! replies, a hung NFS mount) it waits in the kernel, and `spawn` with it,
//! before any deadline of the caller's has begun. At f8275e68 a `pasta` on
//! such a mount held the launcher in `clone3` for good. [`start`] forks and
//! execs itself instead: the caller has the child's PID at once, and learns
//! how the exec went from a close-on-exec pipe it polls with the rest of
//! the child's output, within its own deadline.

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use nix::fcntl::OFlag;
use nix::sys::signal::SigSet;
use nix::unistd::Pid;

/// A program to start, with the arguments, environment additions and
/// working directory it gets: all that playpen gives one. Its own type
/// rather than `std::process::Command`, whose `env_clear` cannot be read
/// back and would be silently lost.
#[derive(Debug, Clone)]
pub struct ToolCommand {
    program: OsString,
    args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
    cleared: bool,
    cwd: Option<PathBuf>,
    dies_with_caller: bool,
}

/// The signal mask the programs get, in place of this process's own.
static TOOLS_MASK: Mutex<Option<SigSet>> = Mutex::new(None);

/// While a hostile run is prepared, playpen holds its stop signals
/// ([`crate::finishing`]): the programs it starts then get `mask`, the one
/// playpen was started with. `None`: they keep this process's.
pub fn set_tools_mask(mask: Option<SigSet>) {
    *TOOLS_MASK.lock().unwrap_or_else(PoisonError::into_inner) = mask;
}

impl ToolCommand {
    /// `program`: a path, or a name looked for on `PATH` as `execvp` does.
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: program.as_ref().to_owned(),
            args: Vec::new(),
            envs: Vec::new(),
            cleared: false,
            cwd: None,
            dies_with_caller: false,
        }
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    /// Sets `key` in the program's environment, over playpen's own.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        let key = key.as_ref().to_owned();
        self.envs.retain(|(k, _)| *k != key);
        self.envs.push((key, value.as_ref().to_owned()));
        self
    }

    /// The program gets only what [`Self::env`] sets, none of playpen's own.
    pub const fn env_clear(&mut self) -> &mut Self {
        self.cleared = true;
        self
    }

    /// The program gets `SIGKILL` when the process that starts it ends: for
    /// one that a terminal's Ctrl-C does not reach.
    pub const fn dies_with_caller(&mut self) -> &mut Self {
        self.dies_with_caller = true;
        self
    }

    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.cwd = Some(dir.as_ref().to_owned());
        self
    }
}

/// A started program: its PID, and the read ends of its stdout, its stderr
/// and its exec status, each non-blocking and close-on-exec. The status
/// pipe ends with nothing on it once the exec has succeeded (its write end
/// was close-on-exec), or holds the `errno` of a failed exec (4 bytes, in
/// this host's byte order), after which the child exits 127.
pub struct Started {
    pub pid: Pid,
    pub stdout: File,
    pub stderr: File,
    pub status: File,
}

fn cstring(s: &OsStr) -> Result<CString, String> {
    CString::new(s.as_bytes()).map_err(|_| format!("{} holds a NUL byte", s.display()))
}

/// The paths to try for `program` with the search path `path`: `program`
/// itself when it holds a `/` or is empty (`ENOENT`), else each directory
/// of `path` (an empty entry is the working directory), as `execvp` tries
/// them.
fn candidates(program: &OsStr, path: Option<&OsStr>) -> Vec<PathBuf> {
    if program.is_empty() || program.as_bytes().contains(&b'/') {
        return vec![PathBuf::from(program)];
    }
    let path = path.map_or_else(
        || OsString::from("/usr/local/bin:/usr/bin:/bin"),
        OsStr::to_owned,
    );
    path.as_bytes()
        .split(|&b| b == b':')
        .map(|dir| {
            if dir.is_empty() {
                PathBuf::from(program)
            } else {
                Path::new(OsStr::from_bytes(dir)).join(program)
            }
        })
        .collect()
}

/// `/dev/null`, open for `flags`.
fn dev_null(flags: OFlag) -> Result<OwnedFd, String> {
    nix::fcntl::open(
        "/dev/null",
        flags | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| format!("cannot open /dev/null: {e}"))
}

/// Starts `cmd` with `stdin` as its standard input (else `/dev/null`) and
/// pipes for its standard output and error; with `own_group`, in a
/// process group of its own. Returns as soon as the child exists: the exec
/// may still be under way (see [`Started::status`]).
///
/// # Errors
/// As [`fork_exec`], or when a pipe cannot be made.
pub fn start(
    cmd: &ToolCommand,
    stdin: Option<OwnedFd>,
    own_group: bool,
) -> Result<Started, String> {
    let stdin = stdin.map_or_else(|| dev_null(OFlag::O_RDONLY), Ok)?;
    let pipe = || {
        nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)
            .map_err(|e| format!("cannot make a pipe: {e}"))
    };
    let (out_r, out_w) = pipe()?;
    let (err_r, err_w) = pipe()?;
    // The child's ends of the output pipes must block: a program does not
    // expect EAGAIN on its standard output.
    for w in [&out_w, &err_w] {
        nix::fcntl::fcntl(w, nix::fcntl::FcntlArg::F_SETFL(OFlag::empty()))
            .map_err(|e| format!("cannot set a pipe blocking: {e}"))?;
    }
    let how = How {
        own_group,
        orphan: false,
        ..How::of(cmd)
    };
    let (pid, status) = fork_exec(cmd, [stdin, out_w, err_w], how)?;
    Ok(Started {
        pid,
        stdout: File::from(out_r),
        stderr: File::from(err_r),
        status,
    })
}

/// Starts `cmd` with `stdin` and `stdout` and no standard error, as the
/// child of a process that forks it and exits at once, so that it is
/// adopted by the namespace's init and not this process's to wait for.
/// Returns that process's PID, which the caller reaps, and the exec's
/// status ([`Started::status`]).
///
/// # Errors
/// As [`fork_exec`].
pub fn start_orphan(
    cmd: &ToolCommand,
    stdin: OwnedFd,
    stdout: OwnedFd,
) -> Result<(Pid, File), String> {
    let how = How {
        own_group: false,
        orphan: true,
        ..How::of(cmd)
    };
    fork_exec(cmd, [stdin, stdout, dev_null(OFlag::O_WRONLY)?], how)
}

/// How [`fork_exec`]'s child is placed.
#[derive(Clone, Copy)]
struct How {
    /// In a process group of its own.
    own_group: bool,
    /// The program is a fork of the child's, which exits.
    orphan: bool,
    /// The process whose end ends the program.
    dies_with: Option<Pid>,
    /// The program's signal mask, when not this process's.
    mask: Option<SigSet>,
}

impl How {
    /// What `cmd` and [`set_tools_mask`] ask for.
    fn of(cmd: &ToolCommand) -> Self {
        Self {
            own_group: false,
            orphan: false,
            dies_with: cmd.dies_with_caller.then(nix::unistd::getpid),
            mask: *TOOLS_MASK.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }
}

/// Forks a child that execs `cmd` with the standard streams `streams`;
/// returns its PID and its exec's status, non-blocking.
///
/// Everything the child needs is made before the fork; between `fork` and
/// `execve` the child makes async-signal-safe system calls only, as std's
/// own `spawn` does, so it is safe from a process with other threads. As
/// with std, the child gets `SIGPIPE` back at its default and keeps this
/// process's signal mask, but while [`set_tools_mask`] says another. The
/// launcher blocks the signals it forwards, and
/// pasta shares its process group: with an empty mask a Ctrl-C while pasta
/// starts kills pasta, and the run ends as a pasta failure (exit 1) instead
/// of by the signal (130).
///
/// # Errors
/// When an argument, the environment or the directory holds a NUL byte, or
/// a pipe or the fork fails; nothing is left running then.
fn fork_exec(cmd: &ToolCommand, streams: [OwnedFd; 3], how: How) -> Result<(Pid, File), String> {
    // The environment: playpen's own unless cleared, with the command's
    // additions over it.
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| !cmd.cleared && !cmd.envs.iter().any(|(ck, _)| ck == k))
        .collect();
    env.extend(cmd.envs.iter().cloned());
    let search = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_os_str());
    let paths: Vec<CString> = candidates(&cmd.program, search)
        .iter()
        .map(|p| cstring(p.as_os_str()))
        .collect::<Result<_, _>>()?;
    let argv: Vec<CString> = std::iter::once(cmd.program.as_os_str())
        .chain(cmd.args.iter().map(OsString::as_os_str))
        .map(cstring)
        .collect::<Result<_, _>>()?;
    let envp: Vec<CString> = env
        .iter()
        .map(|(k, v)| {
            let mut kv = k.clone();
            kv.push("=");
            kv.push(v);
            cstring(&kv)
        })
        .collect::<Result<_, _>>()?;
    let cwd = cmd
        .cwd
        .as_ref()
        .map(|d| cstring(d.as_os_str()))
        .transpose()?;
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let mut envp_p: Vec<*const libc::c_char> = envp.iter().map(|e| e.as_ptr()).collect();
    envp_p.push(std::ptr::null());
    // Blocking on the child's side: its one write must not fail with EAGAIN.
    let (status_r, status_w) =
        nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("cannot make a pipe: {e}"))?;
    nix::fcntl::fcntl(&status_r, nix::fcntl::FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
        .map_err(|e| format!("cannot make a pipe non-blocking: {e}"))?;
    let child_fds = (
        streams[0].as_raw_fd(),
        streams[1].as_raw_fd(),
        streams[2].as_raw_fd(),
        status_w.as_raw_fd(),
    );
    let max_fd = open_limit();
    // SAFETY: the child makes only async-signal-safe calls (setpgid, open,
    // fcntl, dup2, close_range, close, fchdir, signal, execve, fork, write,
    // _exit) on values made above, and leaves by exec or `_exit`.
    match unsafe { nix::unistd::fork() }.map_err(|e| format!("cannot fork: {e}"))? {
        nix::unistd::ForkResult::Child => {
            // SAFETY: as above; never returns.
            unsafe {
                in_child(
                    how,
                    child_fds,
                    max_fd,
                    cwd.as_ref(),
                    &paths,
                    &argv_p,
                    &envp_p,
                )
            }
        }
        nix::unistd::ForkResult::Parent { child } => {
            drop((streams, status_w));
            Ok((child, File::from(status_r)))
        }
    }
}

/// Above every descriptor this process has open: where [`close_from`]
/// stops on a kernel without `close_range`. Read before a fork, for its
/// child.
///
/// From `/proc/self/fd`, not the limit on open files: a descriptor opened
/// before the limit was lowered stays open above it (review th-1zy9sy of
/// cr-3ry0rn). The limit only where that cannot be listed.
pub fn open_limit() -> i32 {
    /// Room for the few the child itself makes above the highest.
    const ROOM: i32 = 16;
    let highest = std::fs::read_dir("/proc/self/fd").ok().and_then(|d| {
        d.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .max()
    });
    if let Some(fd) = highest {
        return fd.saturating_add(ROOM);
    }
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit(2) into a local.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } == 0 {
        i32::try_from(lim.rlim_cur).unwrap_or(i32::MAX)
    } else {
        1024
    }
}

/// Closes every descriptor from `first` up; one by one below `max_fd`
/// ([`open_limit`]) on a kernel without `close_range` (before Linux 5.9).
///
/// # Safety
/// Called only in the child of a `fork` that uses none of them again; it
/// makes async-signal-safe calls only.
pub unsafe fn close_from(first: i32, max_fd: i32) {
    // SAFETY: closes this process's own descriptors, as the caller allows.
    unsafe {
        if libc::syscall(libc::SYS_close_range, first, u32::MAX, 0) != 0 {
            close_each(first, max_fd);
        }
    }
}

/// [`close_from`] without `close_range`.
///
/// # Safety
/// As [`close_from`].
unsafe fn close_each(first: i32, max_fd: i32) {
    for fd in first..max_fd {
        // SAFETY: as the caller allows.
        unsafe { libc::close(fd) };
    }
}

/// The child of [`fork_exec`]: sets itself up and execs each path in turn as
/// `execvp` does (on to the next on `ENOENT`, `ENOTDIR` or `EACCES`, and
/// `EACCES` said if no path worked); writes the `errno` of a failure to the
/// status pipe and exits 127.
///
/// It keeps no descriptor but its standard streams and the status pipe
/// (bn-1nil): an exec closes the close-on-exec ones only once it has read
/// the program, so an exec that stalls in that read would otherwise hold
/// every descriptor this process had, and a pipe another process waits to
/// see the end of with them (the launcher's to C, the mapping helper's
/// result to C). Its directory is opened (`O_PATH`, which asks the
/// filesystem of a directory reached through a descriptor nothing) while
/// every descriptor is there, as it may be `/proc/self/fd/N` (a
/// capture's), but entered only once they are gone: that asks the
/// filesystem whether it may, and can stall as the exec can.
///
/// Its process group, when it gets one, is made before anything that can
/// stall; the caller's kill reaches it before that too, by its PID. An
/// orphan is forked last, once nothing but its own descriptors is left.
///
/// # Safety
/// Called only in the child of a `fork`, with pointers that stay valid; it
/// makes async-signal-safe calls only and never returns.
unsafe fn in_child(
    how: How,
    (stdin, out, err, status): (i32, i32, i32, i32),
    max_fd: i32,
    cwd: Option<&CString>,
    paths: &[CString],
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> ! {
    /// Where the status pipe is put, close-on-exec.
    const STATUS: i32 = 3;
    /// Where the directory is put until it is entered.
    const DIR: i32 = 4;
    /// Above the descriptors the child puts its pipes on.
    const ABOVE: i32 = 10;
    fn fail(status: i32, e: i32) -> ! {
        let b = e.to_ne_bytes();
        // SAFETY: write(2) and _exit(2) on the child's own descriptor.
        unsafe {
            let _ = libc::write(status, b.as_ptr().cast(), b.len());
            libc::_exit(127)
        }
    }
    let errno = || {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    };
    // SAFETY: async-signal-safe calls on this process's own state.
    unsafe {
        if how.own_group && libc::setpgid(0, 0) != 0 {
            fail(status, errno());
        }
        let dir = cwd.map(|d| {
            let fd = libc::open(
                d.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if fd < 0 {
                fail(status, errno());
            }
            let fd = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, ABOVE);
            if fd < 0 {
                fail(status, errno());
            }
            fd
        });
        // Each moved above 0 to 4 first, so placing one cannot overwrite
        // another (a launcher started with a standard stream closed has
        // pipes there).
        let mut moved = [0_i32; 4];
        for (i, fd) in [stdin, out, err, status].into_iter().enumerate() {
            moved[i] = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, ABOVE);
            if moved[i] < 0 {
                fail(status, errno());
            }
        }
        let status = moved[3];
        for (from, to) in [
            (moved[0], 0),
            (moved[1], 1),
            (moved[2], 2),
            (status, STATUS),
        ] {
            if libc::dup2(from, to) < 0 {
                fail(status, errno());
            }
        }
        // dup2 cleared close-on-exec; the status pipe must keep it.
        if libc::fcntl(STATUS, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            fail(status, errno());
        }
        let status = STATUS;
        if let Some(d) = dir {
            if libc::dup2(d, DIR) < 0 {
                fail(status, errno());
            }
            close_from(DIR + 1, max_fd);
            if libc::fchdir(DIR) != 0 {
                fail(status, errno());
            }
        }
        close_from(STATUS + 1, max_fd);
        if how.orphan {
            match libc::fork() {
                -1 => fail(status, errno()),
                0 => {}
                _ => libc::_exit(0),
            }
        }
        // Else the signal mask is left as it is: see fork_exec.
        if let Some(mask) = &how.mask {
            libc::sigprocmask(libc::SIG_SETMASK, mask.as_ref(), std::ptr::null_mut());
        }
        if let Some(caller) = how.dies_with {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                fail(status, errno());
            }
            if libc::getppid() != caller.as_raw() {
                libc::_exit(127);
            }
        }
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        let mut said = libc::ENOENT;
        for p in paths {
            libc::execve(p.as_ptr(), argv.as_ptr(), envp.as_ptr());
            match errno() {
                libc::ENOENT | libc::ENOTDIR => {}
                libc::EACCES => said = libc::EACCES,
                other => fail(status, other),
            }
        }
        fail(status, said)
    }
}

/// The exec status [`start`]'s status pipe holds: `None` while the exec is
/// under way, `Some(Ok(()))` once it succeeded (the pipe is at its end),
/// `Some(Err(errno))` when it failed.
pub fn exec_status(status: &mut File) -> Option<Result<(), i32>> {
    use std::io::Read as _;
    let mut b = [0_u8; 4];
    match status.read(&mut b) {
        Ok(0) => Some(Ok(())),
        // At most PIPE_BUF bytes are written at once, so all 4 come
        // together.
        Ok(4) => Some(Err(i32::from_ne_bytes(b))),
        Ok(_) => Some(Err(libc::EIO)),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{REAP_WAIT, reap_within, run_tool};
    use std::time::{Duration, Instant};

    #[test]
    fn a_name_is_looked_for_on_the_path_and_a_path_is_taken_as_it_is() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            candidates(OsStr::new("nft"), Some(OsStr::new("/a::/b"))),
            vec![p("/a/nft"), p("nft"), p("/b/nft")]
        );
        assert_eq!(
            candidates(OsStr::new("./x"), Some(OsStr::new("/a"))),
            vec![p("./x")]
        );
        assert_eq!(
            candidates(OsStr::new("/usr/sbin/nft"), None),
            vec![p("/usr/sbin/nft")]
        );
    }

    /// The program gets its arguments, playpen's environment with the
    /// command's additions over it, its directory, and `/dev/null` as its
    /// stdin; a name is found on the `PATH` it is given.
    #[test]
    fn a_program_gets_its_arguments_environment_and_directory() {
        let mut cmd = ToolCommand::new("sh");
        cmd.args([
            "-c",
            "pwd; echo \"$1 $PLAYPEN_TEST_X\"; cat; echo end",
            "sh",
            "one two",
        ])
        .env("PLAYPEN_TEST_X", "x")
        .env("PLAYPEN_TEST_X", "y")
        .current_dir("/");
        let ran = run_tool(&cmd, Duration::from_secs(10)).expect("ran");
        assert!(ran.status.success(), "{:?}", ran.status);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "/\none two y\nend\n");
        // A directory reached through one of this process's descriptors,
        // as pasta is started in a capture's (bn-1nil).
        let dir = std::fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let held = std::fs::File::open(&dir).expect("open the directory");
        let mut cmd = ToolCommand::new("sh");
        cmd.args(["-c", "pwd -P"]).current_dir(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&held)
        ));
        let ran = run_tool(&cmd, Duration::from_secs(10));
        drop(held);
        let ran = ran.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            format!("{}\n", dir.display())
        );
    }

    /// A program gets from [`run_tool`] what std's `Command` gives it: the
    /// signals blocked and ignored, the process group and session, `argv`,
    /// the environment and the directory. std itself is the reference: a
    /// comment here said it empties the signal mask, which it does not
    /// (bn-1nil's independent review, finding 1).
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "std's Command is what this compares with"
    )]
    fn a_program_starts_as_std_starts_it() {
        use nix::sys::signal::{SigSet, SigmaskHow, Signal};
        let both = |program: &str, args: &[&str]| -> [String; 2] {
            let mut ours = ToolCommand::new(program);
            ours.args(args)
                .env("PLAYPEN_TEST_X", "x")
                .current_dir("/usr");
            let ours = run_tool(&ours, Duration::from_secs(10)).expect("ran");
            let std = std::process::Command::new(program)
                .args(args)
                .env("PLAYPEN_TEST_X", "x")
                .current_dir("/usr")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("std ran it");
            assert!(ours.status.success() && std.status.success());
            [ours.stdout, std.stdout].map(|o| String::from_utf8_lossy(&o).into_owned())
        };
        // Blocked in this thread; ignored in the process, where a window
        // size change is ignored by default as well.
        let blocked = SigSet::from_iter([Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM]);
        let before = blocked
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .expect("block");
        // SAFETY: SIG_IGN installs no handler.
        unsafe { libc::signal(libc::SIGWINCH, libc::SIG_IGN) };
        let status = both("cat", &["/proc/self/status"]);
        let stat = both("cat", &["/proc/self/stat"]);
        let argv = both("cat", &["/proc/self/cmdline"]);
        let env = both("cat", &["/proc/self/environ"]);
        let cwd = both("pwd", &["-P"]);
        // SAFETY: as above.
        unsafe { libc::signal(libc::SIGWINCH, libc::SIG_DFL) };
        before.thread_set_mask().expect("unblock");

        let signals = status.map(|s| {
            ["SigBlk:", "SigIgn:"].map(|k| {
                let line = s.lines().find_map(|l| l.strip_prefix(k)).expect("a set");
                u64::from_str_radix(line.trim(), 16).expect("a signal set")
            })
        });
        assert_eq!(signals[0], signals[1], "blocked, ignored: ours, std's");
        let bit = |s: i32| 1_u64 << (s - 1);
        let three = bit(libc::SIGHUP) | bit(libc::SIGINT) | bit(libc::SIGTERM);
        assert_eq!(signals[0][0] & three, three, "{signals:x?}");
        assert_ne!(signals[0][1] & bit(libc::SIGWINCH), 0, "{signals:x?}");
        assert_eq!(signals[0][1] & bit(libc::SIGPIPE), 0, "{signals:x?}");
        // After the name: state, parent, process group, session.
        let ids = stat.map(|s| {
            let (_, rest) = s.rsplit_once(") ").expect("a stat line");
            rest.split(' ')
                .skip(1)
                .take(3)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });
        assert_eq!(ids[0], ids[1], "parent, group, session: ours, std's");
        assert_eq!(argv[0], argv[1]);
        assert_eq!(argv[0], "cat\0/proc/self/cmdline\0");
        // std sorts a changed environment; ours keeps its order.
        let env = env.map(|e| {
            let mut v: Vec<String> = e.split('\0').map(str::to_owned).collect();
            v.sort();
            v
        });
        assert_eq!(env[0], env[1]);
        assert!(env[0].iter().any(|v| v == "PLAYPEN_TEST_X=x"));
        assert_eq!(cwd[0], cwd[1]);
    }

    /// A failed exec is said with its error, as `Command::spawn`'s was.
    #[test]
    fn a_program_that_cannot_be_run_is_said_with_its_error() {
        let e = run_tool(
            &ToolCommand::new("/nonexistent/bn-1nil"),
            Duration::from_secs(5),
        )
        .err()
        .expect("no such program");
        assert_eq!(e, "cannot be run: No such file or directory (os error 2)");
        let e = run_tool(
            &ToolCommand::new("bn-1nil-not-on-any-path"),
            Duration::from_secs(5),
        )
        .err()
        .expect("no such program");
        assert_eq!(e, "cannot be run: No such file or directory (os error 2)");
        // An empty name (`PLAYPEN_NFT=`): ENOENT, as execvp says it.
        let e = run_tool(&ToolCommand::new(""), Duration::from_secs(5))
            .err()
            .expect("no name");
        assert_eq!(e, "cannot be run: No such file or directory (os error 2)");
        // A directory: EACCES, as execvp says it.
        let e = run_tool(&ToolCommand::new("/"), Duration::from_secs(5))
            .err()
            .expect("a directory");
        assert_eq!(e, "cannot be run: Permission denied (os error 13)");
        let mut cmd = ToolCommand::new("true");
        cmd.current_dir("/nonexistent/bn-1nil");
        let e = run_tool(&cmd, Duration::from_secs(5))
            .err()
            .expect("no such directory");
        assert_eq!(e, "cannot be run: No such file or directory (os error 2)");
    }

    /// A descriptor this process holds without close-on-exec does not
    /// reach the program: the child keeps 0 to 2 and its status pipe only
    /// (bn-1nil).
    #[test]
    fn a_descriptor_playpen_holds_does_not_reach_the_program() {
        let (r, w) = nix::unistd::pipe2(OFlag::empty()).expect("pipe");
        let fds = [r.as_raw_fd(), w.as_raw_fd()];
        let mut cmd = ToolCommand::new("sh");
        cmd.args([
            "-c",
            "for f in \"$1\" \"$2\"; do if [ -e /dev/fd/$f ]; then echo \"held $f\"; fi; done; echo done",
            "sh",
            &fds[0].to_string(),
            &fds[1].to_string(),
        ]);
        let ran = run_tool(&cmd, Duration::from_secs(10)).expect("ran");
        drop((r, w));
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "done\n");
    }

    /// The one change a program sees from the descriptors going: a program
    /// named through a descriptor of this process's (`/proc/self/fd/N`,
    /// `/dev/fd/N`), which `Command::spawn`'s exec resolved before closing
    /// the close-on-exec ones, is refused (bn-1nil).
    #[test]
    fn a_program_named_through_a_descriptor_is_refused() {
        let held = std::fs::File::open("/bin/true").expect("open /bin/true");
        for path in [
            format!("/proc/self/fd/{}", held.as_raw_fd()),
            format!("/dev/fd/{}", held.as_raw_fd()),
        ] {
            let e = run_tool(&ToolCommand::new(&path), Duration::from_secs(5))
                .err()
                .unwrap_or_else(|| panic!("{path} ran"));
            assert_eq!(
                e, "cannot be run: No such file or directory (os error 2)",
                "{path}"
            );
        }
        drop(held);
    }

    /// bn-3cwg's NIT 1: a program other than nft stays in its caller's
    /// group, so at its deadline what it started is killed with it by
    /// parentage, even one in a session of its own that holds none of its
    /// pipes.
    #[test]
    fn what_a_program_started_is_killed_with_it_at_its_deadline() {
        let dir = std::env::temp_dir().join(format!("bn-1nil-kids-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let pid_file = dir.join("pid");
        let mut cmd = ToolCommand::new("sh");
        cmd.args([
            "-c",
            "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $! > \"$1\"; exec sleep 60",
            "sh",
        ])
        .arg(&pid_file);
        let e = run_tool(&cmd, Duration::from_millis(500))
            .err()
            .expect("killed at its deadline");
        assert_eq!(e, "did not finish in time and was killed", "{e}");
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("the pid")
            .trim()
            .parse()
            .expect("a pid");
        // Killed and, once its parent has gone, reaped by the subreaper or
        // init: within REAP_WAIT gone or a zombie.
        let end = Instant::now() + REAP_WAIT;
        let alive = || {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|st| st.rsplit_once(") ").and_then(|(_, r)| r.chars().next()))
                .is_some_and(|c| !matches!(c, 'Z' | 'X'))
        };
        while alive() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let left = alive();
        if left {
            let _ = nix::sys::signal::kill(Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!left, "PID {pid}, started by the program, outlived it");
    }

    /// The server of the FUSE tests below, which run it as a process of its
    /// own: a process stuck in an exec keeps every descriptor it was forked
    /// with, so a server in the test's own process would keep its
    /// connection open, and the stuck exec with it, for good.
    #[test]
    #[ignore = "the FUSE server of the tests below, run by them"]
    fn serve_alone() {
        let at = std::env::var_os("PLAYPEN_TEST_FUSE_AT")
            .unwrap_or_else(|| panic!("run by tool_start's FUSE tests only"));
        let never = std::env::var("PLAYPEN_TEST_FUSE_NEVER").unwrap_or_default();
        let never =
            crate::fuse_hang::Never::parse(&never).unwrap_or_else(|| panic!("never {never:?}"));
        // It ends itself in time, which aborts its connection and ends what
        // waits on it, even when its test is stuck (as under a plant) and
        // was killed without ending it.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(90));
            std::process::exit(0)
        });
        crate::fuse_hang::serve(Path::new(&at), never)
    }

    /// The server of [`crate::fuse_hang`] in a process of its own, mounted
    /// at a fresh directory of this process's mount namespace; ended (which
    /// aborts its connection, and fails every request still waiting on it)
    /// by [`Self::end`] or on drop.
    struct Mounted {
        server: Option<std::process::Child>,
        at: PathBuf,
    }

    impl Mounted {
        fn new(never: &str) -> Self {
            let at =
                std::env::temp_dir().join(format!("bn-1nil-fuse-{}-{never}", std::process::id()));
            std::fs::create_dir_all(&at).expect("mkdir");
            let server = std::process::Command::new(std::env::current_exe().expect("exe"))
                .args([
                    "--exact",
                    "tool_start::tests::serve_alone",
                    "--include-ignored",
                    "--test-threads=1",
                ])
                .env("PLAYPEN_TEST_FUSE_AT", &at)
                .env("PLAYPEN_TEST_FUSE_NEVER", never)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("the FUSE server");
            let mut m = Self {
                server: Some(server),
                at,
            };
            let end = Instant::now() + Duration::from_secs(10);
            while !crate::fuse_hang::mounted(&m.at) {
                if Instant::now() >= end {
                    m.end();
                    panic!("the FUSE server did not mount {}", m.at.display());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            m
        }

        fn end(&mut self) {
            if let Some(mut s) = self.server.take() {
                let _ = s.kill();
                let _ = crate::forked_tests::wait_bounded(
                    Pid::from_raw(i32::try_from(s.id()).unwrap_or(0)),
                    Duration::from_secs(10),
                );
            }
            if let Ok(at) = CString::new(self.at.as_os_str().as_bytes()) {
                // SAFETY: umount2(2) with a NUL-terminated path.
                unsafe { libc::umount2(at.as_ptr(), libc::MNT_DETACH) };
            }
            let _ = std::fs::remove_dir(&self.at);
        }
    }

    impl Drop for Mounted {
        fn drop(&mut self) {
            self.end();
        }
    }

    /// The PID in `e`'s "it was left running: PID N had not ended".
    fn left_pid(e: &str) -> Pid {
        let n = e
            .split_once("it was left running: PID ")
            .map(|(_, r)| {
                r.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no PID left running in {e:?}"));
        Pid::from_raw(n)
    }

    /// Asserts that the process `pid`, stuck, holds the descriptors `fds`
    /// and nothing else of this process's: the pipe `r`, `w`, whose write
    /// end this closes, is at its end.
    fn holds_only(pid: Pid, fds: &[i32], (r, w): (&OwnedFd, OwnedFd)) {
        let mut held: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("its descriptors")
            .filter_map(|d| d.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        held.sort_unstable();
        assert_eq!(held, fds, "PID {pid} holds more than its own pipes");
        drop(w);
        nix::fcntl::fcntl(r, nix::fcntl::FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).expect("fcntl");
        assert_eq!(
            nix::unistd::read(r, &mut [0_u8; 1]),
            Ok(0),
            "the pipe's end is held by PID {pid}"
        );
    }

    /// Without `close_range` too, a descriptor above a limit on open files
    /// lowered since it was opened is closed (review th-1zy9sy of
    /// cr-3ry0rn).
    #[test]
    fn a_descriptor_above_a_lowered_limit_is_closed_without_close_range() {
        let out = crate::forked_tests::run_alone(
            "tool_start::tests::lowered_limit_alone",
            Duration::from_secs(30),
        );
        assert!(out.contains("LOWERED-LIMIT-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone, as it lowers its process's limit, by a_descriptor_above_a_lowered_limit_is_closed_without_close_range"]
    fn lowered_limit_alone() {
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).expect("pipe");
        // SAFETY: fcntl(2) and setrlimit(2) on this process's own state.
        let high = unsafe {
            let high = libc::fcntl(w.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100);
            let mut lim: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim), 0);
            lim.rlim_cur = 64;
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim), 0);
            high
        };
        assert!(high >= 100, "{high}");
        let max_fd = open_limit();
        // SAFETY: the child makes async-signal-safe calls only.
        let pid = match unsafe { nix::unistd::fork() }.expect("fork") {
            nix::unistd::ForkResult::Child => unsafe {
                close_each(0, max_fd);
                libc::pause();
                libc::_exit(0)
            },
            nix::unistd::ForkResult::Parent { child } => child,
        };
        drop(w);
        // SAFETY: this test's own descriptor, not used again.
        unsafe { libc::close(high) };
        nix::fcntl::fcntl(&r, nix::fcntl::FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).expect("fcntl");
        let end = Instant::now() + Duration::from_secs(5);
        let got = loop {
            let got = nix::unistd::read(&r, &mut [0_u8; 1]);
            if got == Ok(0) || Instant::now() >= end {
                break got;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        reap_within(pid, REAP_WAIT).expect("killed");
        assert_eq!(got, Ok(0), "descriptor {high} is still open in the child");
        println!("LOWERED-LIMIT-OK");
    }

    /// playpen starting itself, to remove what killed runs left and as the
    /// HTTP fixture's server, on a filesystem that stops answering is
    /// bounded and named too (review th-n85zno of cr-3ry0rn).
    #[test]
    fn playpen_starting_itself_is_bounded_when_its_exec_stalls() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urm"],
            "tool_start::tests::self_start_stall_alone",
            Duration::from_secs(60),
        );
        assert!(out.contains("SELF-STALL-OK"), "{out}");
    }

    #[test]
    #[ignore = "run in a user and mount namespace of its own by playpen_starting_itself_is_bounded_when_its_exec_stalls"]
    fn self_start_stall_alone() {
        let mut m = Mounted::new("read");
        let exe = m.at.join("playpen");
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).expect("pipe");
        let limit = Duration::from_secs(1);
        let began = Instant::now();
        let said = crate::cli::reap_at_launch_from(&exe, limit).expect("never read");
        let took = began.elapsed();
        println!("{said} ({took:?})");
        assert!(
            said.starts_with(
                "stopped removing what killed runs left after 1 s (it was left running: PID "
            ),
            "{said}"
        );
        assert!(said.contains("(state D"), "{said}");
        assert!(
            took < limit + REAP_WAIT + Duration::from_secs(2),
            "{took:?}"
        );
        let cleanup = left_pid(&said);
        holds_only(cleanup, &[0, 1, 2, 3], (&r, w));

        let began = Instant::now();
        let e = crate::fixture::Fixture::for_a_test()
            .start(&exe)
            .expect_err("never read");
        let took = began.elapsed();
        println!("{e} ({took:?})");
        assert_eq!(
            e,
            format!(
                "the HTTP fixture ({} probe http-fixture) did not start within 5 s (its exec had not finished)",
                exe.display()
            )
        );
        assert!(took < Duration::from_secs(8), "{took:?}");
        m.end();
        reap_within(cleanup, Duration::from_secs(10)).expect("ended once the server went");
        println!("SELF-STALL-OK");
    }

    /// Interrupts the calling thread's system calls every millisecond, by a
    /// timer whose handler has no `SA_RESTART`, until dropped; or, so that a
    /// wait which starts again after each interruption still ends and its
    /// test fails by the time it took, until [`Self::TICKS`] of them.
    struct Interrupted {
        timer: libc::timer_t,
        since: Instant,
    }

    static TICKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl Interrupted {
        const TICKS: u64 = 12_000;

        fn start() -> Self {
            extern "C" fn tick(_: libc::c_int) {
                TICKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            TICKED.store(0, std::sync::atomic::Ordering::Relaxed);
            // SAFETY: sigaction(2), timer_create(2) and timer_settime(2) on
            // locals; the handler touches an atomic only.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = tick as extern "C" fn(libc::c_int) as libc::sighandler_t;
                assert_eq!(
                    libc::sigaction(libc::SIGALRM, &raw const act, std::ptr::null_mut()),
                    0
                );
                let mut ev: libc::sigevent = std::mem::zeroed();
                ev.sigev_notify = libc::SIGEV_THREAD_ID;
                ev.sigev_signo = libc::SIGALRM;
                ev.sigev_notify_thread_id = libc::gettid();
                let mut timer: libc::timer_t = std::mem::zeroed();
                assert_eq!(
                    libc::timer_create(libc::CLOCK_MONOTONIC, &raw mut ev, &raw mut timer),
                    0
                );
                let ms = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                let every = libc::itimerspec {
                    it_interval: ms,
                    it_value: ms,
                };
                assert_eq!(
                    libc::timer_settime(timer, 0, &raw const every, std::ptr::null_mut()),
                    0
                );
                // The test's own cap, on another thread: the timer stops.
                let at = timer as usize;
                std::thread::spawn(move || {
                    while TICKED.load(std::sync::atomic::Ordering::Relaxed) < Self::TICKS {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    let never: libc::itimerspec = std::mem::zeroed();
                    libc::timer_settime(
                        at as libc::timer_t,
                        0,
                        &raw const never,
                        std::ptr::null_mut(),
                    );
                });
                Self {
                    timer,
                    since: Instant::now(),
                }
            }
        }

        /// Asserts that `bound` was kept, within [`Self::MARGIN`], and that
        /// the calls made meanwhile were interrupted all along.
        fn kept(&self, what: &str, bound: Duration) {
            /// For the kill, a loaded host, and `/proc`'s scans.
            const MARGIN: Duration = Duration::from_millis(800);
            let took = self.since.elapsed();
            let ticks = TICKED.load(std::sync::atomic::Ordering::Relaxed);
            println!("{what}: {took:?} of {bound:?}, {ticks} interruptions");
            assert!(
                took < bound + MARGIN,
                "{what}: took {took:?}, past its bound of {bound:?} and {MARGIN:?}, under {ticks} interruptions"
            );
            assert!(
                u128::from(ticks) > took.as_millis() / 3,
                "{what}: only {ticks} interruptions in {took:?}"
            );
        }
    }

    impl Drop for Interrupted {
        fn drop(&mut self) {
            // Ends the cap's thread, then the timer.
            TICKED.store(Self::TICKS, std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(60));
            // SAFETY: timer_delete(2) of this test's own timer.
            unsafe { libc::timer_delete(self.timer) };
        }
    }

    /// Review cr-236pg9: a wait that a signal interrupts over and over still
    /// ends at its bound, and the program is named, wherever the runner
    /// waits: for the exec's answer, for output, for a program that closed
    /// its output, for what outlives it, and for the killed to be reaped;
    /// and where the fixture waits for its server.
    #[test]
    fn a_wait_interrupted_over_and_over_ends_at_its_bound() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urm"],
            "tool_start::tests::interrupted_alone",
            Duration::from_secs(120),
        );
        assert!(out.contains("INTERRUPTED-OK"), "{out}");
    }

    #[test]
    #[ignore = "run in a process and mount namespace of its own by a_wait_interrupted_over_and_over_ends_at_its_bound"]
    fn interrupted_alone() {
        use crate::sandbox::{list_table_within, tests::write_script};
        let dir = std::env::temp_dir().join(format!("bn-1nil-eintr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let script = |name: &str, body: &str| {
            let p = dir.join(name);
            write_script(&p, body);
            p
        };
        let silent = script("silent", "exec sleep 60");
        let closed = script("closed", "exec >&- 2>&-; exec sleep 60");
        let holder = script("holder", "setsid sleep 60 & exit 0");
        let mut m = Mounted::new("read");
        let limit = Duration::from_secs(1);

        for (what, nft) in [("output", &silent), ("closed output", &closed)] {
            let i = Interrupted::start();
            let e = list_table_within(nft, limit).expect_err("never answers");
            i.kept(what, limit);
            assert_eq!(
                e,
                format!(
                    "{} did not answer a listing of the table within 1 s and was killed",
                    nft.display()
                )
            );
        }

        let i = Interrupted::start();
        let e = run_tool(&ToolCommand::new(&holder), Duration::from_secs(10))
            .err()
            .expect("its output is held");
        i.kept("output held after the exit", REAP_WAIT);
        drop(i);
        let held: i32 = e
            .split_once("outside its process group, PID ")
            .and_then(|(_, r)| r.split(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("no holder named: {e}"));
        let _ = nix::sys::signal::kill(Pid::from_raw(held), nix::sys::signal::Signal::SIGKILL);

        let i = Interrupted::start();
        let e = crate::fixture::Fixture::for_a_test()
            .start(&silent)
            .expect_err("never ready");
        i.kept("the fixture's ready line", Duration::from_secs(5));
        drop(i);
        assert!(
            e.starts_with(&format!(
                "the HTTP fixture ({} probe http-fixture) did not say it was ready within 5 s: ",
                silent.display()
            )),
            "{e}"
        );

        // Last: an nft left running ends all later listings.
        let prog = m.at.join("prog");
        let i = Interrupted::start();
        let e = list_table_within(&prog, limit).expect_err("never read");
        i.kept("the exec's answer, then the reap", limit + REAP_WAIT);
        drop(i);
        assert!(
            e.starts_with(&format!(
                "{} could not list the table: did not start in time (its exec had not finished) and was killed with its process group; it was left running: PID ",
                prog.display()
            )),
            "{e}"
        );
        let pid = left_pid(&e);
        m.end();
        reap_within(pid, Duration::from_secs(10)).expect("ended once the server went");
        let _ = std::fs::remove_dir_all(&dir);
        println!("INTERRUPTED-OK");
    }

    /// The cleanup at a run's launch that never stops writing, with nobody
    /// reading playpen's stderr: it is killed at its bound, and once
    /// somebody reads, all it wrote is there, in order, then what playpen
    /// says next.
    #[test]
    fn a_cleanup_that_writes_without_end_is_killed_and_all_it_wrote_is_passed_on() {
        let out = crate::forked_tests::run_alone(
            "tool_start::tests::endless_cleanup_alone",
            Duration::from_secs(30),
        );
        assert!(out.contains("ENDLESS-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone, as it takes its process's stderr, by a_cleanup_that_writes_without_end_is_killed_and_all_it_wrote_is_passed_on"]
    fn endless_cleanup_alone() {
        use std::io::Read as _;
        let dir = std::env::temp_dir().join(format!("bn-1nil-endless-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let exe = dir.join("playpen");
        let (pid, wrote) = (dir.join("pid"), dir.join("wrote"));
        // Long lines, so that a slow host fills the pipe well in time.
        let pad = "x".repeat(1000);
        crate::sandbox::tests::write_script(
            &exe,
            &format!(
                "echo $$ >{}; i=0; while :; do i=$((i+1)); echo \"line $i {pad}\" >&2; echo $i >{}; done",
                pid.display(),
                wrote.display()
            ),
        );
        let (mut r, w) = std::io::pipe().expect("pipe");
        // SAFETY: dup(2) and dup2(2) on this process's own stderr.
        let kept = unsafe {
            let kept = libc::dup(2);
            assert!(kept > 2 && libc::dup2(w.as_raw_fd(), 2) == 2);
            kept
        };
        drop(w);
        // One page, so that a few lines fill it: a loaded host once wrote
        // 63 lines in the second, fewer than 64 KiB takes.
        // SAFETY: fcntl(2) on this process's own descriptor.
        let holds = unsafe { libc::fcntl(r.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
        let holds = usize::try_from(holds).expect("the pipe's size");
        // Reads nothing until well past the bound, then all.
        let limit = Duration::from_secs(1);
        let reader = std::thread::spawn(move || {
            std::thread::sleep(limit + Duration::from_millis(1500));
            let pid = std::fs::read_to_string(&pid).unwrap_or_default();
            let alive = Path::new(&format!("/proc/{}", pid.trim())).exists();
            let mut all = String::new();
            let _ = r.read_to_string(&mut all);
            (pid, alive, all)
        });
        let said = crate::cli::reap_at_launch_from(&exe, limit);
        eprintln!("playpen: next");
        // SAFETY: as above; the last writer of the pipe goes.
        unsafe { libc::dup2(kept, 2) };
        let (pid, alive, all) = reader.join().expect("reader");
        let wrote: usize = std::fs::read_to_string(&wrote)
            .expect("wrote")
            .trim()
            .parse()
            .expect("a count");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!pid.is_empty() && !alive, "PID {pid} outlived its bound");
        assert_eq!(
            said.as_deref(),
            Some(
                "stopped removing what killed runs left after 1 s; the rest waits for the next run or `playpen cleanup`"
            )
        );
        let mut lines: Vec<&str> = all.lines().collect();
        assert_eq!(lines.pop(), Some("playpen: next"));
        println!(
            "{} lines passed on, {wrote} written; {} bytes, the pipe holds {holds}",
            lines.len(),
            all.len()
        );
        // More than this pipe and the one read playpen keeps (4 KiB): the
        // rest was still in the cleanup's own pipe at the kill.
        assert!(all.len() > holds + 4096, "{} bytes of {holds}", all.len());
        assert!(
            lines.len() >= wrote,
            "{} lines passed on of {wrote}",
            lines.len()
        );
        // The one the kill cut into may be short.
        for (i, l) in lines[..wrote].iter().enumerate() {
            assert_eq!(*l, format!("line {} {pad}", i + 1));
        }
        println!("ENDLESS-OK");
    }

    /// Entering the program's directory can stall as its exec can (the
    /// filesystem is asked whether it may): killed and named within the
    /// bound, and holding none of playpen's descriptors meanwhile.
    #[test]
    fn a_directory_that_stalls_is_killed_and_named_within_its_bound() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urm"],
            "tool_start::tests::chdir_stall_alone",
            Duration::from_secs(60),
        );
        assert!(out.contains("CHDIR-STALL-OK"), "{out}");
    }

    #[test]
    #[ignore = "run in a user and mount namespace of its own by a_directory_that_stalls_is_killed_and_named_within_its_bound"]
    fn chdir_stall_alone() {
        let mut m = Mounted::new("access");
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).expect("pipe");
        let limit = Duration::from_secs(1);
        let began = Instant::now();
        let mut cmd = ToolCommand::new("true");
        cmd.current_dir(&m.at);
        let e = run_tool(&cmd, limit).err().expect("never entered");
        let took = began.elapsed();
        println!("{e} ({took:?})");
        assert!(e.contains("(state D"), "{e}");
        assert!(
            took < limit + REAP_WAIT + Duration::from_secs(2),
            "{took:?}"
        );
        let pid = left_pid(&e);
        // As a stuck exec, and the directory it is entering.
        holds_only(pid, &[0, 1, 2, 3, 4], (&r, w));
        m.end();
        reap_within(pid, Duration::from_secs(10)).expect("ended once the server went");
        println!("CHDIR-STALL-OK");
    }

    /// bn-1nil: an exec that waits on a filesystem that never answers its
    /// read is past its deadline killed and named, where `Command::spawn`
    /// waited with it for good. The kernel does not end it on `SIGKILL`
    /// (the server has taken the read, and the wait for its answer is
    /// uninterruptible): it is left, said in state D, and ends once the
    /// server goes.
    #[test]
    fn an_exec_that_stalls_is_killed_and_named_within_its_bound() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urm"],
            "tool_start::tests::exec_stall_alone",
            Duration::from_secs(60),
        );
        assert!(out.contains("EXEC-STALL-OK"), "{out}");
    }

    #[test]
    #[ignore = "run in a user and mount namespace of its own by an_exec_that_stalls_is_killed_and_named_within_its_bound"]
    fn exec_stall_alone() {
        let mut m = Mounted::new("read");
        // A pipe another process would wait to see the end of, as C waits
        // on the launcher's and the mapping helper's.
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).expect("pipe");
        let limit = Duration::from_secs(1);
        let began = Instant::now();
        let e = run_tool(&ToolCommand::new(m.at.join("prog")), limit)
            .err()
            .expect("never read");
        let took = began.elapsed();
        println!("{e} ({took:?})");
        assert!(
            e.starts_with(
                "did not start in time (its exec had not finished) and was killed; it was left running: PID "
            ),
            "{e}"
        );
        assert!(e.contains("(state D"), "{e}");
        assert!(
            took < limit + REAP_WAIT + Duration::from_secs(2),
            "{took:?}"
        );
        let pid = left_pid(&e);
        // The stuck exec holds its standard streams and the status pipe.
        holds_only(pid, &[0, 1, 2, 3], (&r, w));
        m.end();
        reap_within(pid, Duration::from_secs(10)).expect("ended once the server went");
        println!("EXEC-STALL-OK");
    }

    /// bn-1nil: `tools::find`'s check of a candidate on a `PATH` search,
    /// a `stat` that waits on a filesystem that never answers the lookup,
    /// is killed past its bound, and the error names the path.
    #[test]
    fn a_path_search_that_stalls_is_killed_and_named_within_its_bound() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urm"],
            "tool_start::tests::find_stall_alone",
            Duration::from_secs(60),
        );
        assert!(out.contains("FIND-STALL-OK"), "{out}");
    }

    #[test]
    #[ignore = "run in a user and mount namespace of its own by a_path_search_that_stalls_is_killed_and_named_within_its_bound"]
    fn find_stall_alone() {
        let mut m = Mounted::new("lookup");
        // As playpen's own output or `--events-fd`, whose reader waits to
        // see the end (review th-2nck1y of cr-3ry0rn).
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).expect("pipe");
        let limit = Duration::from_secs(1);
        let began = Instant::now();
        let e =
            crate::tools::find_in("pasta", m.at.as_os_str(), limit).expect_err("never looked up");
        let took = began.elapsed();
        println!("{e} ({took:?})");
        let want = format!(
            "cannot look for pasta: checking {}/pasta did not finish within 1 s and was killed; it was left running: PID ",
            m.at.display()
        );
        assert!(e.starts_with(&want), "{e}");
        assert!(e.contains("(state D"), "{e}");
        assert!(
            took < limit + REAP_WAIT + Duration::from_secs(2),
            "{took:?}"
        );
        let pid = left_pid(&e);
        // The stuck check holds the pipe it answers on only.
        holds_only(pid, &[0], (&r, w));
        m.end();
        reap_within(pid, Duration::from_secs(10)).expect("ended once the server went");
        println!("FIND-STALL-OK");
    }
}
