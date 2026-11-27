//! Host-scope quarantine (start step 5, stop verification) in a confined
//! child.
//!
//! The owner never parses an nf_tables reply itself: a forked,
//! parent-death-bound, `no_new_privs` child that keeps only CAP_NET_ADMIN
//! builds `vprouter_netfilter::Policy::host_quarantine` for every exit of the
//! public allocation record, then either installs the absent deny tables and
//! reads both back ([`Mode::Install`]) or only reads them back
//! ([`Mode::Verify`]). The verdict travels as the exit code, as admission's
//! does. Nothing here can remove a quarantine table: it is retained across
//! stop and owner death, and `finish` only verifies it.
use super::super::Result;
use super::child::{self, Confine, Ended};
use super::status::Blocked;
use super::{Seam, Unavailable};
use std::time::Duration;
use vprouter_core::allocation::AllocationRecord;

/// The child must answer within this bound or it is killed. Shorter than the
/// feed interval, so one quarantine step cannot starve the watchdog.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Create absent tables in one batch, then read both back.
    Install,
    /// Read-only: both tables of every exit must already match.
    Verify,
}

/// What the child read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Readback {
    /// Every exit's emergency + deny table matches exactly.
    Matching,
    /// A table of ours exists with another owner's marker.
    Foreign,
    /// A table exists but differs (or is absent under `Verify`).
    Drifted,
    /// Timeout, signal, panic, confinement failure, allocation refusal or an
    /// unknown code.
    Unknown,
}
impl Readback {
    /// Start-step mapping: only `Matching` proceeds. A foreign table is an
    /// ambiguous resource; anything else is the producer seam.
    pub(crate) fn require(self) -> std::result::Result<(), Blocked> {
        match self {
            Self::Matching => Ok(()),
            Self::Foreign => Err(Blocked::Ambiguous),
            Self::Drifted | Self::Unknown => Err(Unavailable(Seam::HostQuarantine).blocked()),
        }
    }
}

const MATCHING: i32 = 0;
const FOREIGN: i32 = 1;
const DRIFTED: i32 = 2;
const OTHER: i32 = 3;
fn encode(result: vprouter_netfilter::Result<()>) -> i32 {
    match result {
        Ok(()) => MATCHING,
        Err(vprouter_netfilter::Error::Foreign) => FOREIGN,
        Err(vprouter_netfilter::Error::Drifted) => DRIFTED,
        Err(_) => OTHER,
    }
}
pub(crate) fn decode(ended: Ended) -> Readback {
    match ended {
        Ended::Exited(MATCHING) => Readback::Matching,
        Ended::Exited(FOREIGN) => Readback::Foreign,
        Ended::Exited(DRIFTED) => Readback::Drifted,
        Ended::Exited(_) | Ended::Signalled => Readback::Unknown,
    }
}

/// The child body: every exit, in record order; the first refusal wins.
fn body(mode: Mode, record: &AllocationRecord) -> vprouter_netfilter::Result<()> {
    for exit in &record.exits {
        let policy =
            vprouter_netfilter::Policy::host_quarantine(record, &record.deployment_id, exit)?;
        match mode {
            Mode::Install => vprouter_netfilter::install_host_quarantine(&policy)?,
            Mode::Verify => vprouter_netfilter::verify_host_quarantine(&policy)?,
        }
    }
    Ok(())
}

/// Fork the confined child and wait for it, bounded. A fork refusal (not
/// single-threaded, not pristine) is an error, never a readback.
pub(crate) fn run(mode: Mode, record: &AllocationRecord) -> Result<Readback> {
    run_with(move || body(mode, record))
}
/// Injectable child body (lab harness and the netns-scoped lab scenarios).
pub(crate) fn run_with(body: impl FnOnce() -> vprouter_netfilter::Result<()>) -> Result<Readback> {
    let mut child = child::fork(Confine::NetAdminOnly, || encode(body()))?;
    Ok(match child.wait_bounded(BOUND) {
        Ok(ended) => decode(ended),
        Err(_) => {
            let _ = child.kill();
            Readback::Unknown
        }
    })
}

/// What `finish` proved about the retained host quarantine. Stop and
/// `finish` only ever read it: no path in the owner removes a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retention {
    /// Every exit's emergency + deny tables are still installed and ours.
    Retained,
    /// No allocation was ever committed for this deployment: start step 5
    /// never ran, so nothing was installed and nothing is exposed by it.
    NeverInstalled,
    /// The committed record could not be read, the child could not run, or
    /// the readback was anything but `Matching`.
    Unverified(Option<Readback>),
}
impl Retention {
    pub(crate) const fn proven(self) -> bool {
        matches!(self, Self::Retained | Self::NeverInstalled)
    }
}

/// Classify `finish`'s read-only quarantine check. `stored` is the committed
/// record (never committed here); `verify` is [`run`] in `Mode::Verify`.
pub(crate) fn retention(
    stored: std::result::Result<Option<AllocationRecord>, ()>,
    verify: impl FnOnce(&AllocationRecord) -> Result<Readback>,
) -> Retention {
    match stored {
        Err(()) => Retention::Unverified(None),
        Ok(None) => Retention::NeverInstalled,
        Ok(Some(record)) => match verify(&record) {
            Ok(Readback::Matching) => Retention::Retained,
            Ok(other) => Retention::Unverified(Some(other)),
            Err(_) => Retention::Unverified(None),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vprouter_netfilter::Error as Nf;

    #[test]
    fn readback_codes_round_trip_and_only_matching_proceeds() {
        let cases = [
            (Ok(()), Readback::Matching),
            (Err(Nf::Foreign), Readback::Foreign),
            (Err(Nf::Drifted), Readback::Drifted),
            (Err(Nf::InvalidAllocation), Readback::Unknown),
            (Err(Nf::KernelRejected), Readback::Unknown),
            (Err(Nf::Deadline), Readback::Unknown),
        ];
        for (result, readback) in cases {
            assert_eq!(decode(Ended::Exited(encode(result))), readback);
        }
        for unknown in [4, 99, child::PANICKED, -1] {
            assert_eq!(decode(Ended::Exited(unknown)), Readback::Unknown);
        }
        assert_eq!(decode(Ended::Signalled), Readback::Unknown);
        // Readback refusal: nothing but an exact match passes the step.
        assert_eq!(Readback::Matching.require(), Ok(()));
        assert_eq!(Readback::Foreign.require(), Err(Blocked::Ambiguous));
        for refused in [Readback::Drifted, Readback::Unknown] {
            assert_eq!(
                refused.require(),
                Err(Blocked::Seam(Seam::HostQuarantine)),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn fork_is_refused_under_libtest_threads() {
        assert!(run_with(|| Ok(())).is_err());
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn finish_only_proves_retention_from_an_exact_readback() {
        let record = super::super::super::tests::record();
        assert_eq!(
            retention(Ok(Some(record.clone())), |_| Ok(Readback::Matching)),
            Retention::Retained
        );
        for other in [Readback::Foreign, Readback::Drifted, Readback::Unknown] {
            let got = retention(Ok(Some(record.clone())), |_| Ok(other));
            assert_eq!(got, Retention::Unverified(Some(other)));
            assert!(!got.proven());
        }
        let refused = retention(Ok(Some(record)), |_| {
            Err(super::super::super::Error::Deadline)
        });
        assert_eq!(refused, Retention::Unverified(None));
        assert_eq!(
            retention(Err(()), |_| unreachable!("no record, no child")),
            Retention::Unverified(None)
        );
        let never = retention(Ok(None), |_| {
            unreachable!("nothing committed, nothing to read")
        });
        assert_eq!(never, Retention::NeverInstalled);
        assert!(never.proven());
    }
}
