//! The re-reads of a pass while a hostile run goes on (bn-2nj6;
//! docs/sandbox-plan.md 14.18).
//!
//! A pass on a filesystem that stops answering holds whoever reads it, and
//! SIGKILL may not end that wait. So playpen (P) never reads it itself once
//! the guest may run: each re-read is a child process ([`Reread`]) that
//! reads the pass, judges it as [`PassWatch::recheck`] does, and says what
//! it found over a pipe. P waits for that in its loop, for at most
//! [`READ_WITHIN`].
//!
//! **One thing is good news** ([`Answer::Good`]): a complete, well-formed
//! message that says so, then the pipe's end, then exit status 0. The pipe
//! is made for the one re-read and only its child holds the writing end, so
//! a message cannot be another re-read's. Anything else renews nothing.
//!
//! **Against the pass, or not checked.** A complete message against the pass
//! ends the run at once ([`Answer::Stop`]). A child that could not be
//! started, or that ended without a complete message, has found nothing
//! ([`Answer::Nothing`]): P tries again every [`RETRY`], and when the lease
//! ([`crate::lease`]) runs out before a re-read has answered, the run ends
//! and says why none could.
//!
//! **What a re-read changes.** The child judges a copy of P's
//! [`PassWatch`], as the fork leaves it. `recheck` changes one field of it,
//! `digest`, when it accepts an edit, so the message carries that back.
//! Every other field is fixed at the start: an edit is always compared with
//! the approval the run began under, never with an earlier edit.

use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::time::Duration;

use hallpass::Digest;
use time::OffsetDateTime;

use crate::bounded::{Child, send};
use crate::lease::{LEASE, READ_WITHIN, nanos};
use crate::pass::{PassWatch, Recheck};
use crate::sandbox::REAP_WAIT;

/// When a re-read that found nothing is tried again.
const RETRY: Duration = Duration::from_millis(250);
/// The start of every message.
const HEAD: &str = "playpen-reread 1 ";
/// The longest reason a message carries; a longer one is cut.
const WHY_MAX: usize = 8 << 10;
/// More than any message.
const MESSAGE_MAX: usize = 16 << 10;

/// What a re-read came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The pass still allows the run; the digest of an edit it accepted.
    Good(Option<Digest>),
    /// The pass no longer allows the run.
    Stop(String),
    /// It found nothing out, and why.
    Nothing(String),
}

/// The message for what a re-read found.
fn message(found: &Recheck, digest: Digest) -> String {
    match found {
        Recheck::Unchanged => format!("{HEAD}unchanged\n"),
        Recheck::Edited(_) => format!("{HEAD}edited {digest}\n"),
        Recheck::Stop(why) => {
            let mut out = format!("{HEAD}stop ");
            for c in why.chars() {
                if out.len() >= WHY_MAX {
                    break;
                }
                let _ = write!(out, "{}", if c.is_control() { ' ' } else { c });
            }
            out.push('\n');
            out
        }
    }
}

/// The complete message `bytes` are, if they are exactly one.
fn parse(bytes: &[u8]) -> Option<Answer> {
    let line = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    if line.contains('\n') {
        return None;
    }
    let said = line.strip_prefix(HEAD)?;
    if said == "unchanged" {
        Some(Answer::Good(None))
    } else if let Some(digest) = said.strip_prefix("edited ") {
        digest.parse().ok().map(|d| Answer::Good(Some(d)))
    } else {
        said.strip_prefix("stop ")
            .filter(|why| !why.is_empty())
            .map(|why| Answer::Stop(why.to_owned()))
    }
}

/// One re-read under way, or ended and not yet reaped.
#[derive(Debug)]
pub struct Reread {
    child: Child,
    /// When it was begun, on [`crate::lease::monotonic`]: taken before the
    /// fork, so before anything of the pass was read.
    started: u64,
}

impl Reread {
    /// Starts a re-read of `watch`'s pass. `started` is the monotonic clock
    /// read before this call; `ended` is when the run ended, if it has: the
    /// pass's window is then judged at that time.
    ///
    /// # Errors
    /// As [`Child::start`]: this process has another thread, for one.
    pub fn start(
        watch: &PassWatch,
        started: u64,
        ended: Option<OffsetDateTime>,
    ) -> Result<Self, String> {
        let child = Child::start(&watch.descriptors(), |out| reread(watch, ended, out))?;
        Ok(Self { child, started })
    }

    /// The pipe to wait on; `None` once it has ended and only the exit
    /// status is due.
    #[must_use]
    pub fn pipe(&self) -> Option<&OwnedFd> {
        self.child.pipe()
    }

    /// Takes what is there, without waiting: the answer, if it is complete.
    pub fn answer(&mut self) -> Option<Answer> {
        if let Err(e) = self.child.take(MESSAGE_MAX) {
            return Some(Answer::Nothing(e));
        }
        if !self.child.ended() {
            return None;
        }
        let said = parse(self.child.said());
        if let Some(Answer::Stop(why)) = said {
            return Some(Answer::Stop(why));
        }
        // Good only from a child that then ended as it should.
        let status = self.child.status()?;
        Some(match (status, said) {
            (Ok(()), Some(good)) => good,
            (Ok(()), None) => Answer::Nothing(format!(
                "its answer of {} bytes is not a complete one",
                self.child.said().len()
            )),
            (Err(how), _) => Answer::Nothing(how),
        })
    }

    /// Kills it; the caller reaps it with [`Reread::reap`].
    fn kill(&self) {
        self.child.kill();
    }

    /// Kills it and reaps it, within [`REAP_WAIT`]; why it was left,
    /// otherwise.
    fn reap(self) -> Result<(), String> {
        self.child.reap(REAP_WAIT)
    }
}

/// The child's work; its exit status.
fn reread(watch: &PassWatch, ended: Option<OffsetDateTime>, out: &OwnedFd) -> i32 {
    let mut watch = watch.clone();
    let now = OffsetDateTime::now_utc();
    let found = watch.recheck(ended.map_or(now, |at| at.min(now)));
    let message = message(&found, watch.digest());
    i32::from(!send(out, message.as_bytes()))
}

/// [`Ending::lapse`]: playpen was not run in time.
pub const PLAYPEN_SLOW: &str = "playpen-slow";
/// [`Ending::lapse`]: that, and the pass had not answered either.
pub const PASS_UNANSWERED: &str = "pass-unanswered";
/// [`Ending::lapse`]: no re-read could be made.
pub const NOT_CHECKED: &str = "not-checked";

/// Why the pass, or its silence, ends the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    pub why: String,
    /// The pass's own doing: it no longer allows the run, or did not
    /// answer.
    pub by_pass: bool,
    /// When the lease ran out: which of the three it was.
    pub lapse: Option<&'static str>,
}

/// What P is to do after a [`Rereads::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// Renew the lease, to end at this time of the monotonic clock.
    Renew(u64),
    End(Ending),
}

/// P's re-reads of one run. Every time is of [`crate::lease::monotonic`].
#[derive(Debug)]
pub struct Rereads {
    watch: PassWatch,
    interval: Duration,
    current: Option<Reread>,
    /// When the next one is due.
    next: u64,
    /// When the last one that found the pass good began; until one has,
    /// when the first was due.
    since: u64,
    /// That time on the wall clock; `None` until one has.
    good_at: Option<OffsetDateTime>,
    /// Why the last one found nothing.
    fault: Option<String>,
    /// When the run ended, once it has.
    ended: Option<OffsetDateTime>,
}

impl Rereads {
    /// Re-reads from `now` on, the first at once.
    #[must_use]
    pub const fn new(watch: PassWatch, interval: Duration, now: u64) -> Self {
        Self {
            watch,
            interval,
            current: None,
            next: now,
            since: now,
            good_at: None,
            fault: None,
            ended: None,
        }
    }

    /// The run ended at `at`. A pass that expires after that is no reason
    /// against it: one begun before `at` was judged by its own start, and
    /// one begun later is judged at `at`. All else a re-read finds counts.
    pub const fn run_ended(&mut self, at: OffsetDateTime) {
        self.ended = Some(at);
    }

    /// The pipe P is to wait on.
    #[must_use]
    pub fn pipe(&self) -> Option<&OwnedFd> {
        self.current.as_ref().and_then(Reread::pipe)
    }

    /// Whether only an exit status is due, which no descriptor announces.
    #[must_use]
    pub fn ending(&self) -> bool {
        self.current.as_ref().is_some_and(|r| r.child.ended())
    }

    /// Whether the last re-read begun has not found the pass good, or not
    /// yet: one is under way, or found nothing and is to be made again.
    #[must_use]
    pub const fn unconfirmed(&self) -> bool {
        self.current.is_some() || self.fault.is_some()
    }

    /// Takes an answer that is there. It comes before every look at a
    /// timer: an answer that came while P was stopped counts.
    fn take(&mut self, now: u64) -> Option<Step> {
        let current = self.current.as_mut()?;
        let answer = current.answer()?;
        let started = current.started;
        match answer {
            Answer::Good(edited) => {
                if let Some(digest) = edited {
                    self.watch.accept(digest);
                }
                self.current = None;
                self.fault = None;
                self.since = started;
                self.good_at = Some(
                    OffsetDateTime::now_utc() - Duration::from_nanos(now.saturating_sub(started)),
                );
                self.next = started + nanos(self.interval);
                Some(Step::Renew(started + nanos(LEASE)))
            }
            // Left in place, for `finish` to reap.
            Answer::Stop(why) => Some(Step::End(Ending {
                why,
                by_pass: true,
                lapse: None,
            })),
            Answer::Nothing(why) => {
                // Ended, or killed here: it never waits on the pass after
                // this, unless SIGKILL cannot end it.
                if let Some(r) = self.current.take()
                    && let Err(stuck) = r.reap()
                {
                    self.fault = Some(format!("{why}; {stuck}"));
                } else {
                    self.fault = Some(why);
                }
                self.next = now + nanos(RETRY);
                Some(Step::Nothing)
            }
        }
    }

    /// What is due at `now`.
    pub fn step(&mut self, now: u64) -> Step {
        match self.take(now) {
            None | Some(Step::Nothing) => {}
            Some(step) => return step,
        }
        if now >= self.since + nanos(LEASE) {
            return Step::End(self.lapsed(now, None));
        }
        match &self.current {
            Some(r) if now.saturating_sub(r.started) >= nanos(READ_WITHIN) => Step::End(Ending {
                why: format!(
                    "the pass {} did not answer a re-read within {} s, so it may have been revoked",
                    self.watch.shown().display(),
                    READ_WITHIN.as_secs()
                ),
                by_pass: true,
                lapse: None,
            }),
            None if now >= self.next => {
                match Reread::start(&self.watch, now, self.ended) {
                    Ok(r) => self.current = Some(r),
                    Err(e) => {
                        self.fault = Some(e);
                        self.next = now + nanos(RETRY);
                    }
                }
                Step::Nothing
            }
            _ => Step::Nothing,
        }
    }

    /// The lease has run out: why, as far as P can tell. `detail` is S's.
    pub fn lapsed(&mut self, now: u64, detail: Option<&str>) -> Ending {
        if let Some(Step::End(ending)) = self.take(now) {
            return ending;
        }
        let pass = self.watch.shown().display();
        let within = LEASE.as_secs();
        // The run's own end closed it otherwise.
        let closed = if self.ended.is_some() {
            ""
        } else {
            ", so the run's network was closed"
        };
        if let Some(r) = &self.current {
            let waited = now.saturating_sub(r.started);
            if waited >= nanos(READ_WITHIN) {
                return Ending {
                    why: format!(
                        "the pass {pass} has not answered a re-read for {} s, and playpen was stopped or too slow to act on that at {} s; it may have been revoked",
                        waited / 1_000_000_000,
                        READ_WITHIN.as_secs()
                    ),
                    by_pass: true,
                    lapse: Some(PASS_UNANSWERED),
                };
            }
        }
        if let Some(fault) = &self.fault {
            return Ending {
                why: format!(
                    "the pass {pass} could not be re-read for {within} s{closed}; it was not found revoked, but it was not checked: {fault}"
                ),
                by_pass: false,
                lapse: Some(NOT_CHECKED),
            };
        }
        let last = self
            .good_at
            .and_then(|at| {
                at.replace_nanosecond(0)
                    .ok()?
                    .format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .map_or_else(
                || "not re-read yet".to_owned(),
                |at| format!("last read at {at}"),
            );
        let detail = detail
            .filter(|d| !d.is_empty())
            .map_or_else(String::new, |d| format!(": {d}"));
        Ending {
            why: format!(
                "playpen was stopped or too slow to confirm the pass {pass} within {within} s{closed}; the pass was not found revoked ({last}){detail}"
            ),
            by_pass: false,
            lapse: Some(PLAYPEN_SLOW),
        }
    }

    /// The run is stopping: the re-read under way is of no use any more.
    pub fn abandon(&self) {
        if let Some(r) = &self.current {
            r.kill();
        }
    }

    /// Ends the re-read under way, if any, and reaps it.
    ///
    /// # Errors
    /// It did not end: its PID and what it waits in.
    pub fn finish(self) -> Result<(), String> {
        self.current.map_or(Ok(()), |r| {
            r.reap()
                .map_err(|e| format!("a re-read of the pass was left: {e}"))
        })
    }
}

#[cfg(test)]
mod tests;
