//! The lease of a hostile run's network (bn-2nj6; docs/sandbox-plan.md
//! 14.18).
//!
//! The forward gate of a run on a pass forwards only while its lease set
//! ([`crate::ruleset::LEASE_SET`]) holds an element, and that element has a
//! timeout. Each re-read that finds the pass good renews it, to end
//! [`LEASE`] after that re-read **began**. When nothing renews it, whatever
//! the reason, the kernel closes the network by itself.
//!
//! The supervisor stage S, which owns the gate, renews over netlink
//! ([`crate::netlink::put_lease`]) and starts no program for it. It is told
//! when the lease is to end, on the monotonic clock, and works out the
//! timeout from that just before it sends. A renewal that was held up
//! after the clock was read would end late by as much, so S reads the clock
//! again after: past [`MARGIN`] it sends the renewal again, worked out anew,
//! at most [`CORRECTIONS`] times, and then gives up, and the caller cuts.
//!
//! An element that has expired cannot be renewed: the kernel refuses the
//! deletion that comes first, and the whole transaction with it. A lease that
//! has lapsed stays so.

use std::time::Duration;

use crate::netlink::LeaseAnswer;

/// How long the network stays open after the start of the last re-read
/// that found the pass good.
pub const LEASE: Duration = Duration::from_secs(7);
/// How long one re-read of the pass may take.
pub const READ_WITHIN: Duration = Duration::from_secs(3);
/// How late the kernel's end of a lease may be against the end meant.
pub const MARGIN: Duration = Duration::from_millis(100);
/// How often a renewal that would end late is sent again.
pub const CORRECTIONS: u32 = 3;
/// When a renewal that failed is tried again.
pub const RETRY: Duration = Duration::from_millis(50);

/// What a renewal may take to reach the kernel in the worst case that must
/// not lapse: two re-reads in a row that each take nearly [`READ_WITHIN`],
/// the second begun as the first ends.
const SPARE: Duration = Duration::from_millis(900);
const _: () = assert!(
    LEASE.as_millis() >= 2 * READ_WITHIN.as_millis() + SPARE.as_millis()
        && READ_WITHIN.as_millis() > crate::pass::RECHECK_INTERVAL.as_millis(),
    "two slow re-reads in a row must fit in one lease"
);
const _: () = assert!(
    LEASE.as_millis() + MARGIN.as_millis() <= 7100,
    "the README promises that the network is closed within 7.1 s"
);

/// The monotonic clock, in nanoseconds. It is one clock for every process
/// of the host, so P can name a time to S. It stands still in a suspend, as
/// the kernel's timeouts do.
#[must_use]
pub fn monotonic() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec that outlives the call. It cannot
    // fail for this clock; 0 would only end every lease at once.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    let part = |n: i64| u64::try_from(n).unwrap_or(0);
    part(ts.tv_sec) * 1_000_000_000 + part(ts.tv_nsec)
}

/// `d` in nanoseconds.
#[must_use]
pub fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// What became of a renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Renewal {
    /// The kernel's lease ends at the end asked for, at most [`MARGIN`]
    /// late.
    Held,
    /// Nothing sent: the end asked for has passed, or is no later than the
    /// one held.
    Dropped,
    /// It may not have been applied. The lease held before counts; try
    /// again after [`RETRY`].
    Again(String),
    /// The kernel's element is gone: the lease has lapsed.
    Lapsed,
    /// The kernel's lease may end late and could not be corrected: cut.
    Cut(String),
}

/// S's record of the lease.
#[derive(Debug, Default)]
pub struct Lease {
    /// The end last confirmed, on [`monotonic`]; `None` before the grant.
    end: Option<u64>,
}

impl Lease {
    /// When the lease ends; `None` before the grant.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.end
    }

    /// Renews the lease, or grants it the first time, to end at `end`.
    /// `now` is [`monotonic`]; `put` sends one transaction with a timeout
    /// in milliseconds, replacing the element when its second argument is
    /// true.
    pub fn renew(
        &mut self,
        end: u64,
        mut now: impl FnMut() -> u64,
        mut put: impl FnMut(u64, bool) -> LeaseAnswer,
    ) -> Renewal {
        if self.end.is_some_and(|held| end <= held) {
            return Renewal::Dropped;
        }
        let mut granted = self.end.is_some();
        for attempt in 0..=CORRECTIONS {
            let before = now();
            let left = end.saturating_sub(before) / 1_000_000;
            if left == 0 {
                return if attempt == 0 {
                    Renewal::Dropped
                } else {
                    Renewal::Cut("a renewal reached the kernel after the lease's end".into())
                };
            }
            match put(left, granted) {
                LeaseAnswer::Done => {}
                LeaseAnswer::Gone => return Renewal::Lapsed,
                LeaseAnswer::Failed(e) if attempt == 0 => return Renewal::Again(e),
                LeaseAnswer::Failed(e) => {
                    return Renewal::Cut(format!("a late renewal could not be corrected: {e}"));
                }
            }
            granted = true;
            if now().saturating_sub(before) <= nanos(MARGIN) {
                self.end = Some(end);
                return Renewal::Held;
            }
        }
        Renewal::Cut(format!(
            "a renewal took more than {} ms to reach the kernel, {} times in a row",
            MARGIN.as_millis(),
            CORRECTIONS + 1
        ))
    }
}

/// What S must do after a [`Keeper::act`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Due {
    Nothing,
    /// The lease has run out: end the VMM. With why its last renewal
    /// failed, if it did.
    Lapsed(Option<String>),
    /// The kernel's lease may end late: cut, and why.
    Cut(String),
    /// The first grant failed until the first end asked for, and why: the
    /// VMM is not to start.
    NotGranted(String),
}

/// S's side of the lease: what P asked for, and what is still to be sent.
/// Every time is of [`monotonic`].
#[derive(Debug, Default)]
pub struct Keeper {
    lease: Lease,
    want: Option<u64>,
    /// The first end asked for: until the lease is granted, its limit.
    first: Option<u64>,
    /// Not before this: a renewal that failed.
    again_at: u64,
    failure: Option<String>,
    /// Lapsed, given up, or the cut was asked for: nothing is sent again.
    over: bool,
}

impl Keeper {
    /// P asks for a lease to `end`.
    pub fn ask(&mut self, end: u64) {
        self.want = self.want.max(Some(end));
        self.first.get_or_insert(end);
    }

    /// The cut was asked for. No renewal is sent after it.
    pub const fn close(&mut self) {
        self.over = true;
    }

    /// Whether P has asked for a lease that is still to be sent.
    #[must_use]
    pub const fn wanted(&self) -> bool {
        self.want.is_some()
    }

    /// Whether the lease has been granted.
    #[must_use]
    pub const fn granted(&self) -> bool {
        self.lease.end().is_some()
    }

    /// The lease's end, or before its grant the end of the time for that.
    fn end(&self) -> Option<u64> {
        self.lease.end().or(self.first)
    }

    /// Sends what is to be sent, and says whether the lease has ended.
    pub fn act(
        &mut self,
        mut now: impl FnMut() -> u64,
        put: impl FnMut(u64, bool) -> LeaseAnswer,
    ) -> Due {
        if self.over {
            return Due::Nothing;
        }
        if let Some(end) = self.want
            && now() >= self.again_at
        {
            match self.lease.renew(end, &mut now, put) {
                Renewal::Held => {
                    self.want = None;
                    self.failure = None;
                }
                // Too late: what failed before is why.
                Renewal::Dropped => self.want = None,
                Renewal::Again(e) => {
                    self.failure = Some(e);
                    self.again_at = now() + nanos(RETRY);
                }
                Renewal::Lapsed => {
                    self.over = true;
                    return Due::Lapsed(self.failure.take());
                }
                Renewal::Cut(why) => {
                    self.over = true;
                    return Due::Cut(why);
                }
            }
        }
        if self.end().is_some_and(|end| end <= now()) {
            self.over = true;
            return match self.failure.take() {
                Some(why) if !self.granted() => Due::NotGranted(why),
                why => Due::Lapsed(why),
            };
        }
        Due::Nothing
    }

    /// How long S may wait before the next [`Keeper::act`]; `None`: until
    /// P asks for something.
    #[must_use]
    pub fn wait(&self, now: u64) -> Option<Duration> {
        if self.over {
            return None;
        }
        let again = self.want.map(|_| self.again_at);
        [self.end(), again]
            .into_iter()
            .flatten()
            .min()
            .map(|at| Duration::from_nanos(at.saturating_sub(now)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const MS: u64 = 1_000_000;
    const S: u64 = 1000 * MS;

    /// A kernel with one element and a clock both read: `before[i]` is how
    /// long S is held up between its clock and send `i`, `after[i]` between
    /// send `i` and its second look.
    struct Host {
        clock: Cell<u64>,
        element: Cell<Option<u64>>,
        sent: RefCell<Vec<(u64, bool)>>,
        before: Vec<u64>,
        after: Vec<u64>,
        /// Answers in place of the kernel's, by send.
        answers: Vec<Option<LeaseAnswer>>,
    }

    impl Host {
        fn new(element: Option<u64>) -> Self {
            Self {
                clock: Cell::new(100 * S),
                element: Cell::new(element.map(|left| 100 * S + left)),
                sent: RefCell::default(),
                before: Vec::new(),
                after: Vec::new(),
                answers: Vec::new(),
            }
        }

        fn put(&self, ms: u64, replace: bool) -> LeaseAnswer {
            let i = self.sent.borrow().len();
            self.sent.borrow_mut().push((ms, replace));
            let held = |v: &[u64]| v.get(i).copied().unwrap_or(0);
            self.clock.set(self.clock.get() + held(&self.before));
            let answer = match self.answers.get(i).cloned().flatten() {
                Some(answer) => answer,
                None if replace && self.element.get().is_none_or(|end| end <= self.clock.get()) => {
                    LeaseAnswer::Gone
                }
                None => {
                    self.element.set(Some(self.clock.get() + ms * MS));
                    LeaseAnswer::Done
                }
            };
            self.clock.set(self.clock.get() + held(&self.after));
            answer
        }

        fn renew(&self, lease: &mut Lease, left: u64) -> Renewal {
            let end = 100 * S + left;
            lease.renew(
                end,
                || self.clock.get(),
                |ms, replace| self.put(ms, replace),
            )
        }

        /// The kernel's end, from the start.
        fn ends(&self) -> u64 {
            self.element.get().map_or(0, |end| end - 100 * S)
        }
    }

    fn held(left: u64) -> Lease {
        Lease {
            end: Some(100 * S + left),
        }
    }

    #[test]
    fn a_grant_adds_and_a_renewal_replaces() {
        let host = Host::new(None);
        let mut lease = Lease::default();
        assert_eq!(lease.end(), None);
        assert_eq!(host.renew(&mut lease, 7 * S), Renewal::Held);
        assert_eq!(host.renew(&mut lease, 9 * S), Renewal::Held);
        assert_eq!(*host.sent.borrow(), [(7000, false), (9000, true)]);
        assert_eq!((lease.end(), host.ends()), (Some(109 * S), 9 * S));
    }

    /// What was late on its way: it cannot shorten what is held, nor grant
    /// anything after its end.
    #[test]
    fn a_renewal_past_its_end_or_older_than_the_one_held_is_dropped() {
        let host = Host::new(Some(5 * S));
        let mut lease = held(5 * S);
        assert_eq!(host.renew(&mut lease, 5 * S), Renewal::Dropped);
        assert_eq!(host.renew(&mut lease, 4 * S), Renewal::Dropped);
        host.clock.set(110 * S);
        assert_eq!(host.renew(&mut lease, 7 * S), Renewal::Dropped);
        assert_eq!(
            host.renew(&mut Lease::default(), 7 * S),
            Renewal::Dropped,
            "a first grant too"
        );
        assert!(host.sent.borrow().is_empty());
    }

    /// The table of the design's 8.2, with the times of its experiment.
    #[test]
    fn a_renewal_held_up_is_corrected_and_its_lease_ends_on_time() {
        for (before, after, want, sends) in [
            (vec![50 * MS], vec![], Renewal::Held, 1),
            (vec![300 * MS], vec![], Renewal::Held, 2),
            (vec![], vec![300 * MS], Renewal::Held, 2),
            (vec![300 * MS; 3], vec![], Renewal::Held, 4),
            (vec![4900 * MS], vec![], Renewal::Held, 2),
            (vec![6 * S], vec![], Renewal::Lapsed, 1),
        ] {
            let mut host = Host::new(Some(5 * S));
            (host.before, host.after) = (before, after);
            let mut lease = held(5 * S);
            assert_eq!(host.renew(&mut lease, 7 * S), want, "{:?}", host.before);
            assert_eq!(host.sent.borrow().len(), sends, "{:?}", host.before);
            // Held to the end asked for, else to the older one.
            let end = if want == Renewal::Held { 7 * S } else { 5 * S };
            assert_eq!(lease.end(), Some(100 * S + end));
            assert!(
                host.ends() <= end + nanos(MARGIN),
                "{} ms",
                host.ends() / MS
            );
        }
    }

    #[test]
    fn a_renewal_that_stays_late_is_cut() {
        for (before, after) in [
            (vec![300 * MS; 4], vec![]),
            // Held up again before the second look, past the lease's end.
            (vec![4900 * MS], vec![20 * S]),
        ] {
            let mut host = Host::new(Some(5 * S));
            (host.before, host.after) = (before, after);
            let mut lease = held(5 * S);
            let got = host.renew(&mut lease, 7 * S);
            assert!(matches!(got, Renewal::Cut(_)), "{got:?}");
            assert_eq!(lease.end(), Some(105 * S), "not taken as renewed");
        }
    }

    /// A failure counts as no renewal, and one that hits a correction,
    /// when the kernel's lease is known to end late, cuts.
    #[test]
    fn a_failed_renewal_is_tried_again_and_a_failed_correction_cuts() {
        let failed = || Some(LeaseAnswer::Failed("no answer".into()));
        let mut host = Host::new(Some(5 * S));
        host.answers = vec![failed(), failed()];
        let mut lease = held(5 * S);
        for _ in 0..2 {
            assert_eq!(
                host.renew(&mut lease, 7 * S),
                Renewal::Again("no answer".into())
            );
            assert_eq!(lease.end(), Some(105 * S));
        }
        assert_eq!(host.renew(&mut lease, 7 * S), Renewal::Held);
        for (answer, lapsed) in [(failed(), false), (Some(LeaseAnswer::Gone), true)] {
            let mut host = Host::new(Some(5 * S));
            host.before = vec![300 * MS];
            host.answers = vec![None, answer];
            let got = host.renew(&mut held(5 * S), 7 * S);
            assert_eq!(got == Renewal::Lapsed, lapsed, "{got:?}");
            assert_eq!(matches!(got, Renewal::Cut(_)), !lapsed, "{got:?}");
        }
    }

    fn act(keeper: &mut Keeper, host: &Host) -> Due {
        keeper.act(|| host.clock.get(), |ms, replace| host.put(ms, replace))
    }

    /// Two failures and then a success, each 50 ms after the last, and the
    /// run goes on; failures to the lease's end are a lapse that names them.
    #[test]
    fn the_keeper_tries_a_failed_renewal_again_until_the_lease_ends() {
        let failed = || Some(LeaseAnswer::Failed("no answer".into()));
        let mut host = Host::new(None);
        host.answers = vec![None, failed(), failed()];
        let mut keeper = Keeper::default();
        assert_eq!(keeper.wait(host.clock.get()), None);
        keeper.ask(105 * S);
        assert!(!keeper.granted());
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        assert!(keeper.granted());
        assert_eq!(
            keeper.wait(host.clock.get()),
            Some(Duration::from_secs(5)),
            "until the lease's end"
        );
        keeper.ask(107 * S);
        for sends in [2, 3] {
            assert_eq!(act(&mut keeper, &host), Due::Nothing);
            assert_eq!(act(&mut keeper, &host), Due::Nothing);
            assert_eq!(host.sent.borrow().len(), sends, "not before its time");
            assert_eq!(keeper.wait(host.clock.get()), Some(RETRY));
            host.clock.set(host.clock.get() + nanos(RETRY));
        }
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        assert_eq!(
            (host.sent.borrow().len(), host.ends()),
            (4, 7 * S - 100 * MS + 100 * MS)
        );

        host.answers = vec![failed(); 1000];
        keeper.ask(109 * S);
        let lapsed = loop {
            match act(&mut keeper, &host) {
                Due::Nothing => host.clock.set(host.clock.get() + nanos(RETRY)),
                due => break due,
            }
        };
        assert_eq!(lapsed, Due::Lapsed(Some("no answer".into())));
        assert_eq!(host.clock.get(), 107 * S);
        // For good.
        host.answers.clear();
        keeper.ask(120 * S);
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        assert_eq!(keeper.wait(host.clock.get()), None);
        assert_eq!(host.ends(), 7 * S);
    }

    /// A grant that keeps failing is given up at the first end asked for,
    /// though P goes on asking for later ones; one that works by then is
    /// a grant like any other.
    #[test]
    fn the_keeper_gives_a_first_grant_up_at_its_first_end() {
        let failed = || Some(LeaseAnswer::Failed("no answer".into()));
        for works_at in [None, Some(100)] {
            let mut host = Host::new(None);
            host.answers = vec![failed(); works_at.unwrap_or(1000)];
            let mut keeper = Keeper::default();
            keeper.ask(107 * S);
            let due = loop {
                match act(&mut keeper, &host) {
                    Due::Nothing if keeper.granted() => break Due::Nothing,
                    Due::Nothing => {
                        let wait = keeper.wait(host.clock.get());
                        assert_eq!(wait, Some(RETRY), "never without a limit");
                        host.clock.set(host.clock.get() + nanos(RETRY));
                        // As P does, every 2 s.
                        let since = host.clock.get() - 100 * S;
                        keeper.ask(107 * S + since / (2 * S) * (2 * S));
                    }
                    due => break due,
                }
                assert!(host.clock.get() < 200 * S, "no limit");
            };
            if works_at.is_some() {
                assert_eq!((due, host.ends()), (Due::Nothing, 11 * S));
            } else {
                assert_eq!(due, Due::NotGranted("no answer".into()));
                assert_eq!(host.clock.get(), 107 * S);
                assert_eq!(act(&mut keeper, &host), Due::Nothing);
                assert_eq!(keeper.wait(host.clock.get()), None);
            }
        }
    }

    /// S held up past that end between two tries: the reason is kept.
    #[test]
    fn a_first_grant_given_up_late_still_names_its_failure() {
        let mut host = Host::new(None);
        host.answers = vec![Some(LeaseAnswer::Failed("no answer".into()))];
        let mut keeper = Keeper::default();
        keeper.ask(107 * S);
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        host.clock.set(108 * S);
        assert_eq!(act(&mut keeper, &host), Due::NotGranted("no answer".into()));
        assert_eq!(host.sent.borrow().len(), 1);
    }

    #[test]
    fn the_keeper_sends_nothing_once_the_cut_was_asked_for() {
        let host = Host::new(None);
        let mut keeper = Keeper::default();
        keeper.ask(105 * S);
        keeper.close();
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        assert!(host.sent.borrow().is_empty() && !keeper.granted());
    }

    #[test]
    fn the_keeper_ends_a_lease_that_is_not_renewed_or_stays_late() {
        let host = Host::new(None);
        let mut keeper = Keeper::default();
        keeper.ask(105 * S);
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
        host.clock.set(105 * S);
        assert_eq!(act(&mut keeper, &host), Due::Lapsed(None));
        let mut host = Host::new(None);
        host.before = vec![300 * MS; 4];
        let mut keeper = Keeper::default();
        keeper.ask(105 * S);
        assert!(matches!(act(&mut keeper, &host), Due::Cut(_)));
        assert_eq!(act(&mut keeper, &host), Due::Nothing);
    }

    #[test]
    fn the_clock_runs() {
        let a = monotonic();
        std::thread::sleep(Duration::from_millis(5));
        let gone = monotonic() - a;
        assert!((5 * MS..10 * S).contains(&gone), "{gone}");
    }
}
