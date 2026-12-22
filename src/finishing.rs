//! Stop signals before and after a hostile run (bn-3car).
//!
//! While the guest runs, playpen takes `SIGINT`, `SIGTERM`, `SIGHUP` and
//! `SIGQUIT` from a signalfd and ends the run in order. Before and after,
//! their default action would end playpen on the spot: with an empty
//! `--report` file, the run's folder left behind, and after a run that had
//! finished, its result lost. So [`Held`] blocks them from before the report
//! file is made until playpen exits, and says what each does:
//!
//! - **Before the run** one stops it: nothing is run, and the report says so.
//! - **After the run** the first changes nothing and is answered with a line
//!   on stderr. A second gives up on what is left.
//!
//! What can take long or hang is done in a child ([`crate::bounded`]) that
//! playpen can kill and leave: the images' hashes, the run's files, their
//! removal. The output and the report playpen writes itself, and there a
//! second signal ends it at once, from a handler ([`Held::last_words`]).
//!
//! A signal that playpen was started to ignore (`nohup`, a script's
//! background job) stays ignored here; the run itself takes all four.

use std::os::fd::{AsFd as _, RawFd};
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, SigmaskHow, Signal};
use nix::sys::signal::{sigaction, sigprocmask};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bounded::{Child, send};

/// The signals that stop a run.
pub const STOP: [Signal; 4] = [
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// Two signals closer than this count as one: a terminal that closes and
/// systemd's stop can each send two at once.
const APART: Duration = Duration::from_millis(500);

/// How long a killed child is waited for before it is left and named.
const REAP: Duration = Duration::from_millis(300);

/// After playpen gave up, or was stopped before the run: what the copy of the
/// output, and then the removal of the run's files, may each still take.
const REMOVE: Duration = Duration::from_secs(2);

/// The same when a child that SIGKILL did not end was left already: the
/// filesystem is likely the same.
const REMOVE_AFTER_STUCK: Duration = Duration::from_millis(500);

/// The most a child may answer.
const ANSWER_MAX: usize = 1 << 20;

/// What a signal does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Nothing has run: it stops the run.
    Before,
    /// The run has ended: the first is answered, the second gives up.
    After,
}

/// The stop signals, held.
#[derive(Debug)]
pub struct Held {
    fd: SignalFd,
    set: SigSet,
    phase: Phase,
    /// Before the run: what stopped it.
    stopped: Option<Signal>,
    /// When the last signal that counted was read.
    last: Option<Instant>,
    /// After the run: the second signal.
    gave_up: Option<(Signal, Instant)>,
    /// Children that SIGKILL did not end, each with why.
    stuck: Vec<String>,
    /// Paths of the run that stay.
    left: Vec<String>,
}

impl Held {
    /// Blocks the stop signals, but those that are ignored, for the life of
    /// this process.
    ///
    /// # Errors
    /// When they cannot be blocked or read; nothing is held then.
    pub fn hold() -> Result<Self, String> {
        let set: SigSet = STOP.into_iter().filter(|s| !ignored(*s)).collect();
        let fd = SignalFd::with_flags(&set, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .map_err(|e| format!("cannot watch for stop signals: signalfd: {e}"))?;
        let mut old = SigSet::empty();
        sigprocmask(SigmaskHow::SIG_BLOCK, Some(&set), Some(&mut old))
            .map_err(|e| format!("cannot hold the stop signals: {e}"))?;
        crate::tool_start::set_tools_mask(Some(old));
        Ok(Self {
            fd,
            set,
            phase: Phase::Before,
            stopped: None,
            last: None,
            gave_up: None,
            stuck: Vec::new(),
            left: Vec::new(),
        })
    }

    /// The run starts now and takes the signals itself; once it has ended,
    /// they are for what is left to do. The programs started from here on
    /// keep this process's mask, as pasta must ([`crate::tool_start`]).
    pub fn run_starts(&mut self) {
        self.phase = Phase::After;
        crate::tool_start::set_tools_mask(None);
    }

    /// Before the run: what stopped it, if anything has by now.
    pub fn stopped(&mut self) -> Option<Signal> {
        if self.phase == Phase::Before {
            self.look();
        }
        self.stopped
    }

    /// After the run: the second signal, if one came.
    pub fn gave_up(&mut self) -> Option<Signal> {
        if self.phase == Phase::After {
            self.look();
        }
        self.gave_up.map(|(s, _)| s)
    }

    /// After the run, between two steps: answers a signal that has come.
    pub fn answer(&mut self) {
        let _ = self.gave_up();
    }

    /// Before the run, a step failed with `why`: nothing when that was for
    /// the stop, which [`crate::hostile::run`] tells.
    #[must_use]
    pub fn unless_stopped(&self, why: String) -> String {
        if self.stopped.is_some() {
            String::new()
        } else {
            why
        }
    }

    /// The children that were left, each with why.
    #[must_use]
    pub fn stuck(&self) -> &[String] {
        &self.stuck
    }

    /// Notes a path of the run that stays, for [`Held::last_words`].
    pub fn leaves(&mut self, path: String) {
        self.left.push(path);
    }

    /// Takes the signals that have come.
    fn look(&mut self) {
        while let Ok(Some(info)) = self.fd.read_signal() {
            let Some(signal) = i32::try_from(info.ssi_signo)
                .ok()
                .and_then(|n| Signal::try_from(n).ok())
            else {
                continue;
            };
            self.count(signal, Instant::now());
        }
    }

    fn count(&mut self, signal: Signal, now: Instant) {
        match self.phase {
            Phase::Before => {
                self.stopped.get_or_insert(signal);
                self.last.get_or_insert(now);
            }
            Phase::After => match self.last {
                None => {
                    self.last = Some(now);
                    say_if_read(
                        format!(
                            "playpen: got {signal}, but the run has ended: its result stands, and playpen is checking the images and removing the run's files; another {signal} gives up on that\n"
                        )
                        .as_bytes(),
                    );
                }
                Some(last) if now.duration_since(last) >= APART => {
                    self.last = Some(now);
                    self.gave_up.get_or_insert((signal, now));
                }
                Some(_) => {}
            },
        }
    }

    /// Runs `work` in a child and returns its answer; a signal that stops
    /// the run, or gives up, kills it with all it has started.
    ///
    /// # Errors
    /// `work`'s own error, or why there is no answer.
    pub fn child<T: Serialize + DeserializeOwned>(
        &mut self,
        keep: &[RawFd],
        work: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.child_within(keep, Duration::ZERO, work)
    }

    /// [`Held::child`] for what is still tried for a while after such a
    /// signal: the copy of the output and the removal of the run's files.
    ///
    /// # Errors
    /// As [`Held::child`].
    pub fn last_try<T: Serialize + DeserializeOwned>(
        &mut self,
        keep: &[RawFd],
        work: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let more = if self.stuck.is_empty() {
            REMOVE
        } else {
            REMOVE_AFTER_STUCK
        };
        self.child_within(keep, more, work)
    }

    fn child_within<T: Serialize + DeserializeOwned>(
        &mut self,
        keep: &[RawFd],
        more: Duration,
        work: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let begun = Instant::now();
        // Before the fork: nothing is started that is given up already.
        if let Some(why) = self.over(begun, more) {
            return Err(why);
        }
        let mut child = Child::start(keep, |out| {
            let answer = serde_json::to_vec(&work())
                .or_else(|e| serde_json::to_vec(&Err::<(), _>(format!("cannot be told: {e}"))))
                .unwrap_or_default();
            i32::from(!send(out, &answer))
        })?;
        let ended = loop {
            if let Err(e) = child.take(ANSWER_MAX) {
                break Err(e);
            }
            if child.ended()
                && let Some(status) = child.status()
            {
                break status;
            }
            if let Some(why) = self.over(begun, more) {
                break Err(why);
            }
            let mut fds = vec![PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
            let wait = child.pipe().map_or(1u16, |pipe| {
                fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
                50
            });
            let _ = poll(&mut fds, PollTimeout::from(wait));
        };
        match ended {
            Ok(()) => serde_json::from_slice::<Result<T, String>>(child.said())
                .map_err(|e| format!("its answer cannot be read: {e}"))?,
            Err(why) => match child.reap_all(REAP) {
                Ok(()) => Err(why),
                Err(left) => {
                    self.stuck.push(left.clone());
                    Err(format!("{why}; a child that did it was left: {left}"))
                }
            },
        }
    }

    /// Why the work begun at `begun`, which may take `more` after a signal
    /// that ends it, is over.
    fn over(&mut self, begun: Instant, more: Duration) -> Option<String> {
        self.look();
        let (why, since) = match (self.stopped, self.gave_up) {
            (Some(s), _) if self.phase == Phase::Before => (format!("playpen got {s}"), begun),
            (_, Some((s, at))) => (
                format!("playpen got {s} again and gave up on it"),
                at.max(begun),
            ),
            _ => return None,
        };
        (since.elapsed() >= more).then_some(why)
    }

    /// From here on playpen writes its output and its report itself. The
    /// next signal is answered with a line on stderr, and the one after it
    /// ends playpen at once with exit status 1, whatever it waits in short
    /// of an uninterruptible sleep. One that was answered already counts.
    /// When the handler cannot be set, that is said, and they stay blocked.
    pub fn last_words(&self) {
        if let Err(e) = self.set_handler() {
            sayln!("playpen: stop signals have no effect while it finishes: {e}");
        }
    }

    fn set_handler(&self) -> Result<(), String> {
        // One that has not been read yet stays pending, for the handler:
        // read here, nothing would act on it.
        if let Some(last) = self.last {
            let ago = u64::try_from(last.elapsed().as_millis()).unwrap_or(u64::MAX);
            LAST_MS.store(now_ms().saturating_sub(ago), Ordering::Relaxed);
            COUNT.store(1, Ordering::Relaxed);
        }
        self.say(
            "playpen is writing the report and showing the output",
            "the --report file and the output may be cut off or empty",
        );
        let act = SigAction::new(
            SigHandler::Handler(on_signal),
            SaFlags::SA_RESTART,
            self.set,
        );
        let default = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
        // SAFETY: `on_signal` makes async-signal-safe calls only; the default
        // action of SIGALRM, which only that handler asks for, runs no code.
        unsafe {
            sigaction(Signal::SIGALRM, &default).map_err(|e| format!("sigaction: {e}"))?;
            for s in &self.set {
                sigaction(s, &act).map_err(|e| format!("sigaction: {e}"))?;
            }
        }
        let mut open = self.set;
        open.add(Signal::SIGALRM);
        sigprocmask(SigmaskHow::SIG_UNBLOCK, Some(&open), None)
            .map_err(|e| format!("sigprocmask: {e}"))
    }

    /// The report is written: only the output is left to show.
    pub fn report_written(&self) {
        self.say(
            "the report is written, and playpen is showing the output",
            "the report is written, but the output may be cut off; exit status 1",
        );
    }

    /// Sets what the handler says from now on.
    fn say(&self, doing: &str, cut_off: &str) {
        let mut last =
            format!("playpen: ended by another stop signal before it was done: {cut_off}");
        if !self.left.is_empty() {
            last.push_str("; left behind: ");
            last.push_str(&self.left.join(", "));
        }
        let words = Box::new(Words {
            first: line(format!(
                "playpen: got a stop signal, but there is no run to stop any more: {doing}; another one ends it at once"
            )),
            last: line(last),
        });
        // Never freed: the handler may read it until the process ends.
        WORDS.store(Box::into_raw(words), Ordering::Release);
    }

    /// All is written: no signal changes the exit status any more.
    pub fn done(&self) {
        let _ = sigprocmask(SigmaskHow::SIG_BLOCK, Some(&self.set), None);
    }
}

/// Whether this process ignores `signal`.
fn ignored(signal: Signal) -> bool {
    // SAFETY: sigaction(2) with no new action only fills `now`.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal as i32, std::ptr::null(), &raw mut now) == 0
            && now.sa_sigaction == libc::SIG_IGN
    }
}

/// What the handler says.
struct Words {
    first: Vec<u8>,
    last: Vec<u8>,
}

static WORDS: AtomicPtr<Words> = AtomicPtr::new(std::ptr::null_mut());
/// Signals counted, and when the last of them came.
static COUNT: AtomicU32 = AtomicU32::new(0);
static LAST_MS: AtomicU64 = AtomicU64::new(0);

/// `text` as one line that a pipe with room takes whole.
fn line(mut text: String) -> Vec<u8> {
    let mut end = text.len().min(libc::PIPE_BUF - 1);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push('\n');
    text.into_bytes()
}

/// Milliseconds of the monotonic clock. Async-signal-safe.
fn now_ms() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime(2) into a local.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0) * 1000 + u64::try_from(t.tv_nsec).unwrap_or(0) / 1_000_000
}

/// Writes `text`, at most `PIPE_BUF` bytes, to stderr if it takes them now:
/// a reader that has stopped reading must not hold playpen here.
/// Async-signal-safe.
fn say_if_read(text: &[u8]) {
    let mut p = libc::pollfd {
        fd: 2,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll(2) and write(2) on this process's stderr and `text`.
    unsafe {
        if libc::poll(&raw mut p, 1, 0) == 1 && p.revents & libc::POLLOUT != 0 {
            libc::write(2, text.as_ptr().cast(), text.len());
        }
    }
}

/// The handler of [`Held::last_words`]. Async-signal-safe: atomics,
/// `clock_gettime`, `alarm`, `poll`, `write` and `_exit`.
extern "C" fn on_signal(_: libc::c_int) {
    // SAFETY: errno is this thread's own.
    let errno = unsafe { *libc::__errno_location() };
    let now = now_ms();
    // SAFETY: null, or a box that is never freed.
    let words = unsafe { WORDS.load(Ordering::Acquire).as_ref() };
    if COUNT.load(Ordering::Relaxed) == 0 {
        COUNT.store(1, Ordering::Relaxed);
        LAST_MS.store(now, Ordering::Relaxed);
        if let Some(w) = words {
            // No alarm: it would end playpen for a signal that is to change
            // nothing. Should another process fill the pipe since the poll,
            // this waits for its reader, as playpen's own lines do.
            say_if_read(&w.first);
        }
    } else if u128::from(now.saturating_sub(LAST_MS.load(Ordering::Relaxed))) >= APART.as_millis() {
        // SAFETY: alarm(2) and _exit(2). The alarm ends a write that blocks
        // after all, when another process has filled the pipe since the poll.
        unsafe {
            libc::alarm(1);
            if let Some(w) = words {
                say_if_read(&w.last);
            }
            libc::_exit(1)
        }
    }
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = errno };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(phase: Phase) -> Held {
        let set = SigSet::empty();
        Held {
            fd: SignalFd::with_flags(&set, SfdFlags::SFD_NONBLOCK).expect("signalfd"),
            set,
            phase,
            stopped: None,
            last: None,
            gave_up: None,
            stuck: Vec::new(),
            left: Vec::new(),
        }
    }

    #[test]
    fn before_the_run_the_first_signal_stops_it() {
        let mut h = held(Phase::Before);
        let t = Instant::now();
        assert_eq!(h.over(t, Duration::ZERO), None);
        h.count(Signal::SIGHUP, t);
        h.count(Signal::SIGINT, t + APART * 3);
        assert_eq!(h.stopped(), Some(Signal::SIGHUP));
        assert_eq!(
            h.over(t, Duration::ZERO).as_deref(),
            Some("playpen got SIGHUP")
        );
        assert_eq!(h.over(Instant::now(), REMOVE), None, "a removal goes on");
    }

    #[test]
    fn after_the_run_only_a_second_signal_that_is_not_the_first_s_twin_gives_up() {
        let mut h = held(Phase::After);
        let t = Instant::now();
        h.count(Signal::SIGTERM, t);
        assert_eq!((h.gave_up(), h.stopped), (None, None));
        h.count(Signal::SIGHUP, t + Duration::from_millis(499));
        assert_eq!(h.gave_up(), None, "two at once are one");
        h.count(Signal::SIGINT, t + APART);
        assert_eq!(h.gave_up(), Some(Signal::SIGINT));
    }

    #[test]
    fn a_refusals_own_reason_is_kept_and_a_stops_is_not() {
        let mut h = held(Phase::Before);
        assert_eq!(h.unless_stopped("the pin".into()), "the pin");
        h.count(Signal::SIGTERM, Instant::now());
        assert_eq!(h.unless_stopped("playpen got SIGTERM".into()), "");
    }

    #[test]
    fn a_line_fits_a_pipe_and_is_not_cut_inside_a_character() {
        for n in [10, 4094, 4095, 4096, 9000] {
            let l = line("é".repeat(n / 2 + 1));
            assert!(l.len() <= libc::PIPE_BUF && l.ends_with(b"\n"), "{n}");
            assert!(std::str::from_utf8(&l).is_ok(), "{n}");
        }
    }
}
