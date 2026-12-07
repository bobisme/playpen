//! The run registry: one durable file per run in the journal directory,
//! written before the run's root is released (docs/sandbox-plan.md 14.14,
//! S08's registration rule; bn-2g38).
//!
//! S08 kept its registry in a BPF map, lost with the maps: only the
//! collector's status log let a run with no journal be reported
//! incomplete rather than absent. Here the registry is a store of the
//! service's own: `run-<id>.reg` beside the run's journal, written by a
//! temporary file, `fsync`, `renameat` and a directory `fsync`
//! ([`super::journal::Journals::put_registration`]), so a registration is
//! either whole on disk or not there. The collector writes it in
//! [`super::collect::Collector::register`], before the journal, and again
//! with `state=ended` at the supervisor's end
//! ([`super::collect::Collector::end`]). On start,
//! [`super::collect::Collector::recover`] reads every registration: a
//! registered run with no journal is reported incomplete, and a run of
//! this load's epoch can be taken up again, since the registration holds
//! the claim its closure fence is checked against.
//!
//! A registration is one line of ASCII words, all of them, in this order:
//!
//! ```text
//! PPRG1 run=<16 hex> epoch=<16 hex> slot=<n> role=run|helper holder=<n> start=<n> state=open|ended
//! ```
//!
//! `holder` is the pidfs inode of the run's root, the slot's claim in the
//! sensor; `start` the run's sequence counter at enrollment. A file whose
//! bytes are not exactly the encoding of the values they parse to is not a
//! registration.

use super::collect::Role;
use super::journal::RunId;

/// The first word of a registration.
const TAG: &str = "PPRG1";

/// The longest registration file read.
pub const MAX_LEN: usize = 512;

/// Where a registered run stands, as the supervisor said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Registered; the supervisor has not ended it.
    Open,
    /// The supervisor ended it: its root exited. Its closure waits for the
    /// sensor's live count to reach 0.
    Ended,
}

/// One run's registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    /// The run.
    pub run: RunId,
    /// The epoch of the sensor load it was enrolled in.
    pub epoch: u64,
    /// Its sensor slot.
    pub slot: u64,
    /// What the slot is.
    pub role: Role,
    /// The pidfs inode of its root: the slot's claim.
    pub holder: u64,
    /// Its sequence counter at enrollment.
    pub start: u64,
    /// Whether the supervisor ended it.
    pub state: State,
}

impl Registration {
    /// The file's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        format!(
            "{TAG} run={} epoch={:016x} slot={} role={} holder={} start={} state={}\n",
            self.run,
            self.epoch,
            self.slot,
            match self.role {
                Role::Run => "run",
                Role::Helper => "helper",
            },
            self.holder,
            self.start,
            match self.state {
                State::Open => "open",
                State::Ended => "ended",
            }
        )
        .into_bytes()
    }

    /// The registration `b` holds, if it is exactly one.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(b).ok()?;
        let line = text.strip_suffix('\n')?;
        let mut words = line.split(' ');
        if words.next()? != TAG {
            return None;
        }
        let mut field = |name: &str| {
            words
                .next()?
                .strip_prefix(name)?
                .strip_prefix('=')
                .map(str::to_owned)
        };
        let run = u64::from_str_radix(&field("run")?, 16).ok()?;
        let epoch = u64::from_str_radix(&field("epoch")?, 16).ok()?;
        let slot = field("slot")?.parse().ok()?;
        let role = match field("role")?.as_str() {
            "run" => Role::Run,
            "helper" => Role::Helper,
            _ => return None,
        };
        let holder = field("holder")?.parse().ok()?;
        let start = field("start")?.parse().ok()?;
        let state = match field("state")?.as_str() {
            "open" => State::Open,
            "ended" => State::Ended,
            _ => return None,
        };
        let r = Self {
            run: RunId(run),
            epoch,
            slot,
            role,
            holder,
            start,
            state,
        };
        // Canonical only: no sign, leading zero, extra word or other case.
        (r.encode() == b).then_some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg() -> Registration {
        Registration {
            run: RunId(0xab),
            epoch: 0x1234_5678_9abc_def0,
            slot: 3,
            role: Role::Run,
            holder: 4242,
            start: 17,
            state: State::Open,
        }
    }

    #[test]
    fn a_registration_round_trips() {
        let r = reg();
        let b = r.encode();
        assert_eq!(
            std::str::from_utf8(&b).expect("ascii"),
            "PPRG1 run=00000000000000ab epoch=123456789abcdef0 slot=3 role=run holder=4242 \
             start=17 state=open\n"
        );
        assert_eq!(Registration::decode(&b), Some(r));
        let e = Registration {
            state: State::Ended,
            role: Role::Helper,
            ..r
        };
        assert_eq!(Registration::decode(&e.encode()), Some(e));
    }

    #[test]
    fn anything_but_the_exact_encoding_is_refused() {
        let good = String::from_utf8(reg().encode()).expect("ascii");
        for bad in [
            good.trim_end().to_owned(),
            format!("{good}\n"),
            good.replace("PPRG1", "PPRG2"),
            good.replace("slot=3", "slot=03"),
            good.replace("slot=3", "slot=+3"),
            good.replace("run=00000000000000ab", "run=ab"),
            good.replace("run=00000000000000ab", "run=00000000000000AB"),
            good.replace("state=open", "state=closed"),
            good.replace("role=run", "role=root"),
            good.replace(" holder=4242", ""),
            good.replace("state=open", "state=open extra=1"),
            good.replace(' ', "  "),
            String::new(),
        ] {
            assert_eq!(Registration::decode(bad.as_bytes()), None, "{bad:?}");
        }
    }
}
