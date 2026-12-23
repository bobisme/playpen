//! A pass file that can stop answering, for tests of a re-read that stalls
//! (bn-111o): one regular file served over FUSE and mounted on the pass
//! file itself, so its directory, and the ledger in it, stay on the real
//! filesystem. A hung NFS mount, or a mount of one, waits the same way.
//!
//! The server knows who asks (the kernel names the calling thread), and
//! holds the reads of the callers it is told to: it answers none of them
//! until [`FusePass::release`]. Everything else it answers from
//! [`FusePass::set`]'s content, uncached, so each read sees the file as it
//! is then.
//!
//! [`FusePass::link`] serves a directory instead, with one symbolic link in
//! it, and holds lookups of that link the same way: a path through it
//! stalls, and what it leads to does not.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Who reads the pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// playpen itself, the supervisor.
    Playpen,
    /// The broker's first re-read, in its main thread.
    BrokerMain,
    /// The broker's periodic re-read.
    BrokerWatch,
    /// The broker on playpen's `stop` line.
    BrokerControl,
    /// The broker answering a client: a spend, or `pass`.
    BrokerConn,
    /// Anyone else.
    Other,
}

/// One read asked for.
#[derive(Clone, Debug)]
pub struct Asked {
    pub at: Instant,
    pub who: Who,
    pub tid: i32,
    pub offset: u64,
    pub held: bool,
}

struct Held {
    unique: u64,
    offset: usize,
    size: usize,
    /// The content when it was asked for.
    old: Vec<u8>,
}

type Stall = Box<dyn FnMut(&Asked) -> bool + Send>;

struct State {
    /// The file's content; for a link's directory, the reply to a lookup.
    content: Vec<u8>,
    /// What one reader gets in place of `content`.
    only: Option<(Who, Vec<u8>)>,
    /// What the link in the directory leads to; `None` serves the file.
    link: Option<Vec<u8>>,
    mtime: u64,
    /// playpen's PID.
    playpen: i32,
    stall: Stall,
    held: Vec<Held>,
    asked: Vec<Asked>,
    /// Whether playpen's and its descendants' `stat`s are held too.
    hold_stats: bool,
    /// Those held, with their answers.
    stats: Vec<(u64, Vec<u8>)>,
}

impl State {
    fn content_for(&self, who: Who) -> &Vec<u8> {
        match &self.only {
            Some((w, content)) if *w == who => content,
            _ => &self.content,
        }
    }
}

/// The mounted pass; dropping it ends the connection, so every read still
/// held fails, and unmounts it.
pub struct FusePass {
    at: PathBuf,
    state: Arc<Mutex<State>>,
    dev: Arc<OwnedFd>,
    ended: std::sync::atomic::AtomicBool,
}

const LOOKUP: u32 = 1;
const GETATTR: u32 = 3;
const READLINK: u32 = 5;
const OPEN: u32 = 14;
const READ: u32 = 15;
const RELEASE: u32 = 18;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const IN_HEADER: usize = 40;

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The mounted `/dev/fuse` from `fusermount3`, which mounts for a user
/// without root and passes the descriptor back over a socket.
fn mount_as_user(at: &Path) -> OwnedFd {
    let mut fds = [0_i32; 2];
    // SAFETY: socketpair(2) into a local array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
        0
    );
    // SAFETY: two new descriptors this process owns.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: fcntl(2) on this process's own descriptor.
    unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    let st = std::process::Command::new("fusermount3")
        .args(["-o", "fsname=playpen-test-pass", "--"])
        .arg(at)
        .env("_FUSE_COMMFD", theirs.as_raw_fd().to_string())
        .status()
        .unwrap_or_else(|e| panic!("fusermount3: {e}"));
    assert!(st.success(), "fusermount3: {st}");
    drop(theirs);
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut space = [0_u64; 8];
    // SAFETY: recvmsg(2) into live buffers; the control message read is the
    // one the kernel wrote, checked before its descriptor is taken.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = space.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&space) as _;
        assert!(libc::recvmsg(ours.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) > 0);
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        assert!(!c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS);
        OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<i32>().read_unaligned())
    }
}

fn who(tid: i32, playpen: i32) -> Who {
    let read = |f: &str| std::fs::read_to_string(format!("/proc/{tid}/{f}")).unwrap_or_default();
    let process: i32 = read("status")
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if process == playpen {
        return Who::Playpen;
    }
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).unwrap_or_default();
    let parent = status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse::<i32>().ok());
    if parent != Some(playpen) {
        return Who::Other;
    }
    match read("comm").trim() {
        "watch" => Who::BrokerWatch,
        "control" => Who::BrokerControl,
        "conn" => Who::BrokerConn,
        _ => Who::BrokerMain,
    }
}

/// Whether the process or thread `id` is `playpen` or a descendant of it.
fn under(mut id: i32, playpen: i32) -> bool {
    while id > 1 && playpen > 1 {
        let status = std::fs::read_to_string(format!("/proc/{id}/status")).unwrap_or_default();
        let field = |name: &str| -> i32 {
            let line = status.lines().find_map(|l| l.strip_prefix(name));
            line.and_then(|v| v.trim().parse().ok()).unwrap_or(0)
        };
        if field("Tgid:") == playpen {
            return true;
        }
        id = field("PPid:");
    }
    false
}

fn answer(dev: &OwnedFd, unique: u64, error: i32, body: &[u8]) {
    let len = u32::try_from(16 + body.len()).expect("a short reply");
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&error.to_ne_bytes());
    out.extend_from_slice(&unique.to_ne_bytes());
    out.extend_from_slice(body);
    // SAFETY: write(2) of a live buffer; a reply to a request that has gone
    // fails and changes nothing.
    unsafe { libc::write(dev.as_raw_fd(), out.as_ptr().cast(), out.len()) };
}

fn slice(content: &[u8], offset: usize, size: usize) -> &[u8] {
    let from = offset.min(content.len());
    &content[from..from.saturating_add(size).min(content.len())]
}

/// A `struct fuse_attr`.
fn attr(ino: u64, size: usize, mtime: u64, mode: u32, uid: u32) -> Vec<u8> {
    let mut o = Vec::with_capacity(88);
    for v in [ino, size as u64, 1, mtime, mtime, mtime] {
        o.extend_from_slice(&v.to_ne_bytes()); // ino, size, blocks, times
    }
    // Nanoseconds, mode, nlink, uid, gid, rdev, blksize, flags.
    for v in [0, 0, 0, mode, 1, uid, uid, 0, 4096, 0] {
        o.extend_from_slice(&v.to_ne_bytes());
    }
    o
}

fn serve(dev: &OwnedFd, state: &Mutex<State>, uid: u32) {
    let mut buf = vec![0_u8; 1 << 17];
    loop {
        // SAFETY: read(2) into a live buffer.
        let n = unsafe { libc::read(dev.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // ENODEV: unmounted or aborted.
            return;
        }
        let n = usize::try_from(n).unwrap_or(0);
        if n < IN_HEADER {
            return;
        }
        let ne32 = |o: usize| u32::from_ne_bytes(buf[o..o + 4].try_into().expect("4 bytes"));
        let ne64 = |o: usize| u64::from_ne_bytes(buf[o..o + 8].try_into().expect("8 bytes"));
        let (opcode, unique) = (ne32(4), ne64(8));
        match opcode {
            // FORGET, INTERRUPT, BATCH_FORGET: no reply. An interrupted read
            // stays held, as one a server has already begun does.
            2 | 36 | 42 => {}
            INIT => {
                let mut o = Vec::with_capacity(64);
                for v in [7_u32, 31, 0, 0] {
                    o.extend_from_slice(&v.to_ne_bytes());
                }
                o.extend_from_slice(&64_u16.to_ne_bytes()); // max_background
                o.extend_from_slice(&48_u16.to_ne_bytes()); // congestion_threshold
                o.extend_from_slice(&4096_u32.to_ne_bytes()); // max_write
                o.extend_from_slice(&1_u32.to_ne_bytes()); // time_gran
                o.resize(64, 0);
                answer(dev, unique, 0, &o);
            }
            GETATTR => {
                let mut o = vec![0_u8; 16]; // attr_valid 0: asked each time
                let mut s = lock(state);
                o.extend_from_slice(&match &s.link {
                    None => {
                        let tid = i32::try_from(ne32(32)).unwrap_or(0);
                        let len = s.content_for(who(tid, s.playpen)).len();
                        attr(1, len, s.mtime, 0o100_600, uid)
                    }
                    Some(_) if ne64(16) == 1 => attr(1, 0, s.mtime, 0o040_700, uid),
                    Some(to) => attr(2, to.len(), s.mtime, 0o120_777, uid),
                });
                if s.hold_stats && under(i32::try_from(ne32(32)).unwrap_or(0), s.playpen) {
                    s.stats.push((unique, o));
                    continue;
                }
                drop(s);
                answer(dev, unique, 0, &o);
            }
            OPEN => {
                let mut o = vec![0_u8; 16];
                o[8..12].copy_from_slice(&1_u32.to_ne_bytes()); // FOPEN_DIRECT_IO
                answer(dev, unique, 0, &o);
            }
            READLINK => {
                let to = lock(state).link.clone().unwrap_or_default();
                answer(dev, unique, 0, &to);
            }
            // A lookup's reply is the content, asked for each time.
            READ | LOOKUP => {
                let tid = i32::try_from(ne32(32)).unwrap_or(0);
                let (offset, size) = if opcode == LOOKUP {
                    (0, usize::MAX)
                } else {
                    (
                        usize::try_from(ne64(IN_HEADER + 8)).unwrap_or(usize::MAX),
                        usize::try_from(ne32(IN_HEADER + 16)).unwrap_or(0),
                    )
                };
                let mut s = lock(state);
                let mut a = Asked {
                    at: Instant::now(),
                    who: who(tid, s.playpen),
                    tid,
                    offset: offset as u64,
                    held: false,
                };
                a.held = (s.stall)(&a);
                if a.held {
                    let old = s.content_for(a.who).clone();
                    s.held.push(Held {
                        unique,
                        offset,
                        size,
                        old,
                    });
                } else {
                    answer(dev, unique, 0, slice(s.content_for(a.who), offset, size));
                }
                s.asked.push(a);
            }
            FLUSH | RELEASE => answer(dev, unique, 0, &[]),
            _ => answer(dev, unique, -libc::ENOSYS, &[]),
        }
    }
}

impl FusePass {
    /// Mounts `content` on the existing file `at` as the calling user.
    pub fn mount(at: &Path, content: &str) -> Self {
        Self::serve_at(at, content.as_bytes().to_vec(), None)
    }

    /// Mounts on the existing directory `at` one with a link to `to` in it;
    /// every name looked up is that link.
    pub fn link(at: &Path, to: &Path) -> Self {
        let to = to.as_os_str().as_encoded_bytes().to_vec();
        // A struct fuse_entry_out: node 2, nothing cached.
        let mut entry = vec![0_u8; 40];
        entry[..8].copy_from_slice(&2_u64.to_ne_bytes());
        // SAFETY: getuid(2) cannot fail.
        entry.extend_from_slice(&attr(2, to.len(), 0, 0o120_777, unsafe { libc::getuid() }));
        Self::serve_at(at, entry, Some(to))
    }

    fn serve_at(at: &Path, content: Vec<u8>, link: Option<Vec<u8>>) -> Self {
        // SAFETY: getuid(2) cannot fail.
        let uid = unsafe { libc::getuid() };
        let dev = Arc::new(mount_as_user(at));
        let hour_ago = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() - 3600);
        let state = Arc::new(Mutex::new(State {
            content,
            only: None,
            link,
            mtime: hour_ago,
            playpen: 0,
            stall: Box::new(|_| false),
            held: Vec::new(),
            asked: Vec::new(),
            hold_stats: false,
            stats: Vec::new(),
        }));
        let (d, s) = (Arc::clone(&dev), Arc::clone(&state));
        std::thread::spawn(move || serve(&d, &s, uid));
        Self {
            at: at.to_owned(),
            state,
            dev,
            ended: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The PID [`Who::Playpen`] is; the broker is its child.
    pub fn playpen(&self, pid: u32) {
        lock(&self.state).playpen = i32::try_from(pid).expect("a PID");
    }

    /// The pass's content from now on.
    pub fn set(&self, content: &str) {
        let mut s = lock(&self.state);
        s.content = content.as_bytes().to_vec();
        s.mtime += 1;
    }

    /// The pass's content now.
    #[allow(dead_code, reason = "only tests/pass_stuck.rs edits what it finds")]
    pub fn content(&self) -> String {
        String::from_utf8_lossy(&lock(&self.state).content).into_owned()
    }

    /// What `who` alone reads from now on; `None`: the same as everyone.
    pub fn set_for(&self, who: Who, content: Option<&str>) {
        let mut s = lock(&self.state);
        s.only = content.map(|c| (who, c.as_bytes().to_vec()));
        s.mtime += 1;
    }

    /// Holds each read from now on that `stall` picks.
    pub fn stall(&self, stall: impl FnMut(&Asked) -> bool + Send + 'static) {
        lock(&self.state).stall = Box::new(stall);
    }

    /// Answers nothing of the run's own processes from now on, as a hung
    /// mount: neither a read nor a `stat`, which a walk over the host's
    /// mounts asks for too. Only theirs: the mount is there for every
    /// process of the host.
    #[allow(dead_code, reason = "tests/pass_stuck.rs stalls reads only")]
    pub fn silence(&self) {
        let mut s = lock(&self.state);
        s.stall = Box::new(|_| true);
        s.hold_stats = true;
    }

    /// Answers every held read, with the content of when it was asked for
    /// (`old`) or the content now, and holds no more.
    pub fn release(&self, old: bool) {
        let mut s = lock(&self.state);
        s.stall = Box::new(|_| false);
        s.hold_stats = false;
        drop(s);
        self.answer_held(old);
    }

    /// How many reads and `stat`s are held now.
    pub fn held(&self) -> usize {
        let s = lock(&self.state);
        s.held.len() + s.stats.len()
    }

    /// As [`FusePass::release`], but goes on holding what `stall` picks.
    pub fn answer_held(&self, old: bool) {
        let mut s = lock(&self.state);
        for h in std::mem::take(&mut s.held) {
            let from = if old { &h.old } else { &s.content };
            answer(&self.dev, h.unique, 0, slice(from, h.offset, h.size));
        }
        for (unique, body) in std::mem::take(&mut s.stats) {
            answer(&self.dev, unique, 0, &body);
        }
    }

    /// Every read so far.
    pub fn asked(&self) -> Vec<Asked> {
        lock(&self.state).asked.clone()
    }

    /// Ends the server: held reads fail, and the mount is gone.
    pub fn end(&self) {
        if self.ended.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        // The detached mount keeps the connection while a read waits on it:
        // abort it, by failing every held read, first.
        {
            let mut s = lock(&self.state);
            s.stall = Box::new(|_| false);
            for h in std::mem::take(&mut s.held) {
                answer(&self.dev, h.unique, -libc::EIO, &[]);
            }
            s.hold_stats = false;
            for (unique, _) in std::mem::take(&mut s.stats) {
                answer(&self.dev, unique, -libc::EIO, &[]);
            }
        }
        let _ = std::process::Command::new("fusermount3")
            .args(["-u", "-z", "-q", "--"])
            .arg(&self.at)
            .status();
    }
}

impl Drop for FusePass {
    fn drop(&mut self) {
        self.end();
    }
}

/// The state and kernel wait of each thread of `pid`: `tid comm S wchan`.
pub fn threads(pid: i32) -> Vec<String> {
    let read = |p: String| {
        let mut s = String::new();
        if let Ok(mut f) = std::fs::File::open(p) {
            let _ = f.read_to_string(&mut s);
        }
        s.trim().to_owned()
    };
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|t| {
            let tid = t.file_name().to_string_lossy().into_owned();
            let at = format!("/proc/{pid}/task/{tid}");
            let stat = read(format!("{at}/stat"));
            let state = stat
                .rsplit_once(") ")
                .and_then(|(_, r)| r.chars().next())
                .unwrap_or('?');
            format!(
                "{tid} {} {state} {}",
                read(format!("{at}/comm")),
                read(format!("{at}/wchan"))
            )
        })
        .collect()
}

/// Writes `line` to stderr at once, whatever else is printed.
pub fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}
