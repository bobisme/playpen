//! Finding the programs playpen runs (`nft`, `pasta`, `busctl`, …).

use std::ffi::CString;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use nix::fcntl::OFlag;
use nix::sys::signal::{Signal, kill};

/// How long [`find`] may take to check the candidates on a `PATH` search
/// (bn-1nil).
///
/// A check is a `stat`, which answers at once on a healthy
/// filesystem; it waits as long as a filesystem that stops answering
/// lookups (a FUSE server that never replies, a hung NFS mount) makes it.
pub const FIND_WAIT: Duration = Duration::from_secs(5);

/// Finds a tool: `env`'s value if set, else the first executable `name`
/// on `PATH` or in the usual system directories; `Ok(None)` when none is.
///
/// The variable's value is taken as it is, unchecked.
///
/// The candidates are checked in a child process, within [`FIND_WAIT`]: a
/// `stat` of a path on a filesystem that stops answering waits in the
/// kernel, which no deadline of this process's could end (bn-1nil). Past
/// it the child is killed, and the error names the path it was checking.
///
/// # Errors
/// When the check does not finish in time, or cannot be made.
pub fn find(env: &str, name: &str) -> Result<Option<PathBuf>, String> {
    find_within(env, name, FIND_WAIT)
}

fn find_within(env: &str, name: &str, limit: Duration) -> Result<Option<PathBuf>, String> {
    if let Some(p) = std::env::var_os(env) {
        return Ok(Some(PathBuf::from(p)));
    }
    find_in(name, &std::env::var_os("PATH").unwrap_or_default(), limit)
}

/// [`find`]'s search, on the search path `path`, within `limit`.
pub(crate) fn find_in(
    name: &str,
    path: &std::ffi::OsStr,
    limit: Duration,
) -> Result<Option<PathBuf>, String> {
    let candidates: Vec<PathBuf> = std::env::split_paths(path)
        .chain(["/usr/sbin", "/usr/bin", "/sbin", "/bin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .collect();
    let index =
        check_within(&candidates, limit).map_err(|e| format!("cannot look for {name}: {e}"))?;
    Ok(index.and_then(|i| candidates.get(i).cloned()))
}

/// What the checking child writes, 4 bytes each in this host's order: the
/// index of the candidate it is about to check, then [`FOUND`] or'ed with
/// the index of the first executable file, or [`NONE`].
const FOUND: u32 = 1 << 31;
const NONE: u32 = u32::MAX;

/// The index of the first of `paths` that is an executable regular file,
/// checked in a child process that is killed past `limit`.
fn check_within(paths: &[PathBuf], limit: Duration) -> Result<Option<usize>, String> {
    let deadline = Instant::now() + limit;
    let c_paths: Vec<Option<CString>> = paths
        .iter()
        .map(|p| CString::new(p.as_os_str().as_bytes()).ok())
        .collect();
    let (r, w) =
        nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("cannot make a pipe: {e}"))?;
    nix::fcntl::fcntl(&r, nix::fcntl::FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
        .map_err(|e| format!("cannot make a pipe non-blocking: {e}"))?;
    let max_fd = crate::tool_start::open_limit();
    // SAFETY: the child makes only async-signal-safe calls (dup2,
    // close_range, close, stat, write, _exit) on values made above, and
    // leaves by `_exit`.
    let child = match unsafe { nix::unistd::fork() }.map_err(|e| format!("cannot fork: {e}"))? {
        nix::unistd::ForkResult::Child => {
            // SAFETY: as above; never returns.
            unsafe { check_in_child(std::os::fd::AsRawFd::as_raw_fd(&w), max_fd, &c_paths) }
        }
        nix::unistd::ForkResult::Parent { child } => child,
    };
    drop(w);
    let mut r = std::fs::File::from(r);
    let mut checking: Option<usize> = None;
    let mut got = Vec::new();
    let answer = loop {
        // Whole messages only: each write is 4 bytes, under PIPE_BUF.
        let mut buf = [0_u8; 256];
        match r.read(&mut buf) {
            Ok(0) => break Err("its check ended without an answer".to_owned()),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(format!("cannot read its check: {e}")),
        }
        let mut done = None;
        for m in got.as_chunks::<4>().0 {
            let m = u32::from_ne_bytes(*m);
            if m == NONE {
                done = Some(None);
            } else if m & FOUND != 0 {
                done = Some(usize::try_from(m & !FOUND).ok());
            } else {
                checking = usize::try_from(m).ok();
            }
        }
        got.drain(..got.len() / 4 * 4);
        if let Some(found) = done {
            break Ok(found);
        }
        if Instant::now() >= deadline {
            let _ = kill(child, Signal::SIGKILL);
            let left = crate::sandbox::reap_within(child, crate::sandbox::REAP_WAIT)
                .err()
                .map_or_else(String::new, |l| format!("; it was left running: {l}"));
            let what = checking.and_then(|i| paths.get(i)).map_or_else(
                || "its check".to_owned(),
                |p| format!("checking {}", p.display()),
            );
            return Err(format!(
                "{what} did not finish within {} s and was killed{left}",
                limit.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    // It has written its answer and exits at once.
    let _ = kill(child, Signal::SIGKILL);
    if let Err(left) = crate::sandbox::reap_within(child, crate::sandbox::REAP_WAIT) {
        return Err(format!(
            "its check did not end after its answer; it was left running: {left}"
        ));
    }
    answer
}

/// The child of [`check_within`]: for each path, writes its index, then
/// `stat`s it; writes [`FOUND`] with the index of the first executable
/// regular file, or [`NONE`], and exits.
///
/// Before the first `stat` it closes every descriptor but the pipe `w`: a
/// `stat` that never returns leaves this child behind after playpen has
/// exited, and with playpen's standard output and error or `--events-fd`
/// still open here, whoever reads those would never see their end (review
/// th-2nck1y of cr-3ry0rn).
///
/// # Safety
/// Called only in the child of a `fork`; it makes async-signal-safe calls
/// only and never returns.
unsafe fn check_in_child(w: i32, max_fd: i32, paths: &[Option<CString>]) -> ! {
    /// Where the pipe is put: it is the only descriptor kept.
    const ANSWER: i32 = 0;
    // SAFETY: this process's own descriptors, none used again but `ANSWER`.
    unsafe {
        if libc::dup2(w, ANSWER) < 0 {
            libc::_exit(1);
        }
        crate::tool_start::close_from(ANSWER + 1, max_fd);
    }
    let say = |m: u32| {
        let b = m.to_ne_bytes();
        // SAFETY: write(2) on this process's own descriptor.
        unsafe { libc::write(ANSWER, b.as_ptr().cast(), b.len()) };
    };
    for (i, p) in paths.iter().enumerate() {
        let (Some(p), Ok(i)) = (p, u32::try_from(i)) else {
            continue;
        };
        if i & FOUND != 0 {
            break;
        }
        say(i);
        // SAFETY: stat(2) of a NUL-terminated path into a local.
        let ok = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            libc::stat(p.as_ptr(), &raw mut st) == 0
                && st.st_mode & libc::S_IFMT == libc::S_IFREG
                && st.st_mode & 0o111 != 0
        };
        if ok {
            say(FOUND | i);
            // SAFETY: as above.
            unsafe { libc::_exit(0) };
        }
    }
    say(NONE);
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}

/// The `nft` binary (`PLAYPEN_NFT` overrides).
///
/// # Errors
/// As [`find`].
pub fn nft() -> Result<Option<PathBuf>, String> {
    find("PLAYPEN_NFT", "nft")
}

/// The `pasta` binary (`PLAYPEN_PASTA` overrides).
///
/// # Errors
/// As [`find`].
pub fn pasta() -> Result<Option<PathBuf>, String> {
    find("PLAYPEN_PASTA", "pasta")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_executable_file_is_found_and_others_are_passed_over() {
        let dir = std::env::temp_dir().join(format!("bn-1nil-find-{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("d"));
        // Made by a child process: a descriptor this process opened for
        // writing would be inherited by another test's fork (bn-dhm8).
        crate::sandbox::tests::write_script(&dir.join("x"), "true");
        let plain = dir.join("plain");
        let made = std::process::Command::new("touch")
            .arg(&plain)
            .status()
            .map(|s| s.success());
        assert_eq!(made.ok(), Some(true));
        let paths = vec![
            dir.join("missing"),
            plain,
            dir.join("d"),
            dir.join("x"),
            PathBuf::from("/bin/sh"),
        ];
        assert_eq!(check_within(&paths, FIND_WAIT), Ok(Some(3)));
        assert_eq!(check_within(&paths[..3], FIND_WAIT), Ok(None));
        assert_eq!(check_within(&[], FIND_WAIT), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
