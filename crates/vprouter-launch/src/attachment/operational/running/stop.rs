#![forbid(unsafe_code)]
//! The ladder's stop verbs: the O-ladder's half of the guard's `STOP_ORDER`
//! (`guard_lifecycle/engine.rs`), wired by `impl Ladder for Running` in
//! `guard_lifecycle/product.rs` (WP-Q request R1).
//!
//! Four verbs, in the engine's order, each one idempotent and bounded, each
//! one ending in a readback rather than a claim:
//!
//! 1. [`StopVerb::Withdraw`] - the LocalAPI this parent offers is withdrawn
//!    and latched shut. Read back: the daemon no longer hands one out.
//! 2. [`StopVerb::Offline`] - the three scopes go to Offline. Read back: the
//!    policy stage re-read through the retained namespace sockets.
//! 3. [`StopVerb::Monitor`] - the status monitor is stopped and reaped. Read
//!    back: the reap, and the handle is gone afterwards.
//! 4. [`StopVerb::Daemon`] - tailscaled stops inside the gateway with its
//!    state kept. Read back: the pinned main process is gone AND `/state`
//!    still holds the same directory and the same `tailscaled.state`.
//!
//! The container stop (`StopStage::ContainerStop`) is not here: the guard owns
//! the container verb, this ladder never created one.
//!
//! **A verb for something this ladder never created answers
//! [`Stop::Absent`]**, which is not the same as a refusal: "Absent" is not
//! "unsafe" (wave-2 lesson). A verb that cannot PROVE what it did refuses with
//! a typed error instead, and the engine then stops the stop half at that
//! stage, before the container.
//!
//! Nothing here relaxes a timing constant. Every bound below is either an
//! existing constant (`kernel`'s 3 s reap, the 5 s provider cadence) or a new
//! grace small enough that the whole stop half, container included, still fits
//! the owner's 45 s heartbeat contract; the arithmetic is asserted at the
//! bottom of this header and written out in `docs/rust-v2/guard-lifecycle.md`.
use super::super::super::super::guard_lifecycle::{
    engine::{HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL},
    product::{STOP_GRACE, STOP_SLACK},
};
use super::*;

/// What one stop verb did. Mirrors `guard_lifecycle::engine::Stopped`, which
/// `Running::stop` maps onto; this module does not depend on the engine's
/// trait types, so the ladder stays testable without a guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The resource existed in this lifecycle and is now stopped, proven by
    /// this verb's own readback.
    Done,
    /// This ladder never created the resource (or already stopped it), so
    /// there is nothing to stop and nothing to prove.
    Absent,
}
/// The stop stages the O-ladder owns a verb for, in `STOP_ORDER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopVerb {
    /// `StopStage::LocalApiWithdraw`.
    Withdraw,
    /// `StopStage::ScopesOffline`.
    Offline,
    /// `StopStage::MonitorStop`.
    Monitor,
    /// `StopStage::DaemonStop`.
    Daemon,
}
/// The ladder's stop verbs in the engine's order. `StopStage::ContainerStop`
/// has no entry: it is the guard's verb, not the ladder's.
pub(crate) const VERBS: [StopVerb; 4] = [
    StopVerb::Withdraw,
    StopVerb::Offline,
    StopVerb::Monitor,
    StopVerb::Daemon,
];

/// Withdrawing the offer closes one descriptor and re-reads one option. The
/// bound exists so the stage has an arithmetic, not because it can block.
const WITHDRAW_BOUND: Duration = Duration::from_secs(1);
/// One second per scope for `Enforcement::offline`, whose `install_quarantine`
/// re-inspects each scope's table before it returns.
const OFFLINE_BOUND: Duration = Duration::from_secs(3);
/// SIGTERM grace for the status monitor. It holds no lease and has nothing to
/// flush: its exchange is a fixed three-phase publication that is already over
/// by the time a stop can run.
const MONITOR_GRACE: Duration = Duration::from_secs(2);
/// SIGTERM grace for tailscaled, which does have state to flush.
const DAEMON_GRACE: Duration = Duration::from_secs(3);
/// SIGTERM grace for the launch child that hosts the daemon, spent only when
/// it is a different process from the pinned main one and that one is already
/// gone.
const LAUNCHER_GRACE: Duration = Duration::from_secs(1);
/// `kernel::Child::terminate`'s existing reap bound (`kernel.rs` `reap`:
/// `wait_ready(.., 3 s)`). Named, not introduced. `pub(crate)` for the
/// privileged `ladder_lab`, which reaps its own peers to the same bound.
pub(crate) const REAP_BOUND: Duration = Duration::from_secs(3);
/// How often a grace re-polls a retained pidfd. Not a budget.
const STOP_POLL: Duration = Duration::from_millis(50);

impl StopVerb {
    /// The verb's own bound, as the engine sees it: it takes a forced beat
    /// immediately before each stage, so this is what the stage may spend.
    pub(crate) const fn bound(self) -> Duration {
        match self {
            Self::Withdraw => WITHDRAW_BOUND,
            Self::Offline => OFFLINE_BOUND,
            Self::Monitor => Duration::from_secs(MONITOR_GRACE.as_secs() + REAP_BOUND.as_secs()),
            Self::Daemon => Duration::from_secs(
                DAEMON_GRACE.as_secs() + LAUNCHER_GRACE.as_secs() + REAP_BOUND.as_secs(),
            ),
        }
    }
}
/// Everything the four ladder verbs may spend together: 1 + 3 + (2+3) +
/// (3+1+3) = 16 s.
pub(crate) const STOP_VERB_BUDGET: Duration = Duration::from_secs(
    WITHDRAW_BOUND.as_secs()
        + OFFLINE_BOUND.as_secs()
        + MONITOR_GRACE.as_secs()
        + REAP_BOUND.as_secs()
        + DAEMON_GRACE.as_secs()
        + LAUNCHER_GRACE.as_secs()
        + REAP_BOUND.as_secs(),
);
/// The container stop's bound as `product.rs` derives it from the frozen
/// `STOP_GRACE`: three transport stages of `3 s + grace`, plus [`STOP_SLACK`].
/// 3 * (3 + 6) + 1 = 28 s.
const CONTAINER_STOP: u64 = 3 * (3 + STOP_GRACE as u64) + STOP_SLACK.as_secs();

// The whole stop half against the owner's contract: 16 + 28 = 44 <= 45.
// Nothing here may be relaxed to make this hold - if a verb needs more, the
// stop half no longer fits and the guard would be declared lost mid-stop.
const _: () = assert!(STOP_VERB_BUDGET.as_secs() == 16 && CONTAINER_STOP == 28);
const _: () = assert!(STOP_VERB_BUDGET.as_secs() + CONTAINER_STOP <= HEARTBEAT_CONTRACT.as_secs());
// And per stage, the rule `stop_container` already enforces for the container:
// a stage's bound plus one beat interval must fit the contract. The widest
// ladder verb is `Daemon` at 7 s: 7 + 15 <= 45.
const _: () = assert!(
    StopVerb::Daemon.bound().as_secs() + HEARTBEAT_INTERVAL.as_secs()
        <= HEARTBEAT_CONTRACT.as_secs()
);
const _: () = assert!(
    StopVerb::Withdraw.bound().as_secs() <= StopVerb::Daemon.bound().as_secs()
        && StopVerb::Offline.bound().as_secs() <= StopVerb::Daemon.bound().as_secs()
        && StopVerb::Monitor.bound().as_secs() <= StopVerb::Daemon.bound().as_secs()
);

/// A process a stop verb may stop: one retained pidfd, one bounded reap.
///
/// It exists so that the stop algorithm - ask, watch, force, prove - is
/// written once and can be exercised against a REAL process by the privileged
/// `ladder_lab`. No `kernel::Child` can be minted on a bare host (the gateway
/// container is refused at admission there), so without this seam the only
/// code the lab could run would be a copy of the real thing.
pub(crate) trait StopTarget {
    /// `Ok(true)` while the process is still running. Exited, or already
    /// reaped, is `Ok(false)` and not an error; every other refusal stays one.
    fn live(&self) -> Result<bool>;
    /// Ask it to stop: SIGTERM through the retained pidfd, never to a PID
    /// number, so a recycled PID cannot be signalled.
    fn ask_stop(&self) -> Result<()>;
    /// SIGKILL and reap within [`REAP_BOUND`]. Consuming: the handle is gone
    /// afterwards, which is what makes a second verb call [`Stop::Absent`].
    fn force(self) -> Result<()>
    where
        Self: Sized;
}
impl StopTarget for kernel::Child {
    fn live(&self) -> Result<bool> {
        match self.require_live() {
            Ok(()) => Ok(true),
            // `require_live` has exactly one not-live answer: reaped, or the
            // pidfd already readable. For a stop verb that is the goal, not a
            // failure. A foreign creator stays a refusal.
            Err(Error::PlacementFailed) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn ask_stop(&self) -> Result<()> {
        self.signal(libc::SIGTERM)
    }
    fn force(self) -> Result<()> {
        self.terminate()
    }
}

/// What one [`stop_and_reap`] did, for the lab's per-stage record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reaped {
    /// The target exited on its own within the grace, so SIGKILL found it
    /// already dead. `false` means the grace expired and the kill was what
    /// ended it - recorded, never hidden.
    pub(crate) graceful: bool,
}
/// Ask, watch, force, prove - the one stop algorithm.
///
/// `grace` bounds the SIGTERM wait and [`REAP_BOUND`] the reap inside
/// `force`, so the whole call is bounded by `grace + REAP_BOUND`. The reap IS
/// the readback: a `Child` that cannot be reaped refuses instead of reporting
/// a stop, and the caller keeps every other resource retained.
pub(crate) fn stop_and_reap<T: StopTarget>(target: T, grace: Duration) -> Result<Reaped> {
    let mut graceful = !target.live()?;
    if !graceful {
        target.ask_stop()?;
        let end = Instant::now() + grace;
        loop {
            if !target.live()? {
                graceful = true;
                break;
            }
            if Instant::now() >= end {
                break;
            }
            std::thread::sleep(STOP_POLL);
        }
    }
    target.force()?;
    Ok(Reaped { graceful })
}

impl<D: Driver> Native<'_, D> {
    /// Stop verb 1: the exit is no longer offered.
    ///
    /// What this parent offers is the ONE connected, peer-checked LocalAPI
    /// stream a parked `Unenrolled` daemon exposes through
    /// [`PendingOperation::unenrolled`]. The verb shuts it down, closes it and
    /// latches the daemon so nothing can connect again, which is what takes
    /// the exit off the table: with no endpoint there is no enrollment context
    /// to mint and no role that can be handed a way into the daemon.
    ///
    /// It deliberately does NOT speak LocalAPI to clear `AdvertiseRoutes`.
    /// Two reasons, both load-bearing:
    ///
    /// * On a SERVING ladder the withdraw belongs to the worker, which owns
    ///   that conversation (`vprouter_worker::localapi::withdraw`, called from
    ///   `Runner::fail_closed` and from the operational loop once this parent
    ///   has gone Offline). A parent-side PATCH would also be undone within
    ///   one sample: the live monitor re-advertises whenever it observes
    ///   itself unadvertised (`vprouter_worker::engine` `Recovering &&
    ///   !local.advertised`). The stage that actually removes egress here is
    ///   the next one, [`StopVerb::Offline`].
    /// * An HTTP client in this parent could not be exercised at all on a host
    ///   where no reviewed tailscaled image exists, and an untested stop path
    ///   is worse than an honest `Absent`.
    ///
    /// A serving ladder therefore has no LocalAPI custody of its own and
    /// answers [`Stop::Absent`]. Idempotent: the latch makes every later call
    /// `Absent` too.
    ///
    /// Ordering note for the caller: the enrollment role child must already be
    /// gone (`Driver::stop` drops it first, integrator D2). The role holds its
    /// own inherited copy of this descriptor; closing ours does not close
    /// theirs.
    fn withdraw_localapi(&mut self) -> Result<Stop> {
        let Some(daemon) = self.daemon.as_mut() else {
            return Ok(Stop::Absent);
        };
        if !daemon.withdraw_localapi()? {
            return Ok(Stop::Absent);
        }
        // Readback: the offer is gone for good, not merely unused.
        if daemon.localapi().is_ok() {
            return Err(Error::DescriptorPolicy);
        }
        Ok(Stop::Done)
    }
    /// Stop verb 2: the three scopes Offline, with a readback.
    ///
    /// With a `Handoff` (O1 has run) this is the existing one-shot
    /// `Native::fail` path - quarantine first, then latch - followed by
    /// `Handoff::operational_phase`, which re-reads the policy stage through
    /// the retained namespace sockets and must now map to `Phase::Blocked`.
    /// Offline is attempted exactly once per lifecycle (`offline_entered`), so
    /// a second call is a pure readback: `Done`, no new effect.
    ///
    /// Before O1 there is no audit to read a stage back through, and none can
    /// be built here (`namespace_identities` lives in the audit). The verb
    /// falls back to `Enforcement::offline`, whose `install_quarantine`
    /// re-inspects each scope's own table and refuses anything that is not
    /// `Reconciliation::Matching` - a per-scope readback, just not a mapped
    /// phase. Never `Absent`: the owner staged the three scopes before this
    /// guard existed (integrator D1), so they are never missing, and a ladder
    /// that cannot prove Offline must refuse.
    fn enter_offline_verb(&mut self) -> Result<Stop> {
        if self.handoff.is_some() {
            self.reason = Some(StatusReason::Stopping);
            if self.fail(Error::Interrupted) == Error::NetworkPolicy {
                return Err(Error::NetworkPolicy);
            }
            let handoff = self.handoff.as_mut().ok_or(Error::Interrupted)?;
            if handoff.operational_phase()? != Phase::Blocked {
                return Err(Error::NetworkPolicy);
            }
            return Ok(Stop::Done);
        }
        let bundle = self.bundle.as_mut().ok_or(Error::Interrupted)?;
        bundle
            .enforcement
            .offline()
            .map_err(|_| Error::NetworkPolicy)?;
        self.offline_entered = true;
        self.reason = Some(StatusReason::Stopping);
        self.phase = Phase::Blocked;
        Ok(Stop::Done)
    }
    /// Stop verb 3: the status monitor is stopped and reaped.
    ///
    /// Taken out of the handle first, so the reap happens exactly once and a
    /// second call is [`Stop::Absent`]. An unenrolled ladder never launched a
    /// monitor (it parks before O4) and answers `Absent` too.
    ///
    /// The publisher is deliberately left alone: it is this parent's own
    /// status writer, not the monitor's, and the stop half still has stages to
    /// publish through.
    fn stop_monitor(&mut self) -> Result<Stop> {
        let Some(monitor) = self.monitor.take() else {
            return Ok(Stop::Absent);
        };
        stop_and_reap(monitor, MONITOR_GRACE)?;
        Ok(Stop::Done)
    }
    /// Stop verb 4: tailscaled stops inside the gateway, with its state kept.
    ///
    /// Order matters and is proven, not assumed:
    ///
    /// 1. `/state` is MEASURED FIRST, through the pin's retained container
    ///    root. That root is `/proc/<tailscaled>/root`, so it stops resolving
    ///    the moment the daemon dies; the measurement retains an `O_PATH`
    ///    directory descriptor, which keeps resolving afterwards.
    /// 2. SIGTERM to the pinned main process through its retained pidfd, then
    ///    a bounded watch of that pidfd ([`DAEMON_GRACE`]).
    /// 3. The launch child is stopped and reaped. When it IS the pinned main
    ///    process it is already gone, so the grace is not spent twice.
    /// 4. Readbacks: the pinned main process has exited, and `/state` still
    ///    holds the same directory with the same `tailscaled.state` inode.
    ///    A daemon whose state file vanished refuses with `Error::MountState`
    ///    rather than reporting a clean stop.
    /// 5. The pin is revoked and dropped, so a second call is `Absent`.
    ///
    /// Idempotent and `Absent` when this ladder never launched a daemon (it
    /// failed before O3).
    fn stop_daemon(&mut self) -> Result<Stop> {
        let Some(mut daemon) = self.daemon.take() else {
            // No pin, but possibly a launch child from a failed O3: that
            // process still has to stop, and it is still a stop, not an
            // absence.
            let Some(child) = self.daemon_child.take() else {
                return Ok(Stop::Absent);
            };
            stop_and_reap(child, DAEMON_GRACE)?;
            return Ok(Stop::Done);
        };
        let state = daemon.state_directory()?;
        let stopped = daemon.stop_target(DAEMON_GRACE)?;
        if let Some(child) = self.daemon_child.take() {
            stop_and_reap(
                child,
                if stopped {
                    LAUNCHER_GRACE
                } else {
                    DAEMON_GRACE
                },
            )?;
        }
        // Readback 1: the process this pin named is gone. Asked AFTER the
        // launch child was reaped, so a daemon that outlived its own SIGTERM
        // is still reported as stopped once its host is gone.
        if !daemon.target_exited()? {
            return Err(Error::PlacementFailed);
        }
        // Readback 2: the state the daemon wrote is still there.
        if !state.kept()? {
            return Err(Error::MountState);
        }
        daemon.revoke();
        drop(daemon);
        Ok(Stop::Done)
    }
    /// One stop verb. The creator gate applies as it does to every method
    /// here; a LATCHED FAILURE deliberately does not, because a stop is
    /// exactly what a failed ladder still owes.
    fn stop_verb(&mut self, verb: StopVerb) -> Result<Stop> {
        self.require_creator()?;
        match verb {
            StopVerb::Withdraw => self.withdraw_localapi(),
            StopVerb::Offline => self.enter_offline_verb(),
            StopVerb::Monitor => self.stop_monitor(),
            StopVerb::Daemon => self.stop_daemon(),
        }
    }
}

impl<D: Driver> PendingOperation<'_, D> {
    /// Run one stop verb on a ladder that has not reached O5: pre-O1, mid-O3,
    /// or PARKED at `enrollment_required` with an `Unenrolled` daemon alive.
    ///
    /// A hollow handle - one whose native was moved into an `OperationalExit`
    /// by `poll` - holds nothing to stop and answers [`Stop::Absent`]. That is
    /// what lets `Running::stop` try the pending side without having to know
    /// which half of itself is live.
    pub(crate) fn stop(&mut self, verb: StopVerb) -> Result<Stop> {
        match self.native.as_mut() {
            Some(native) => native.stop_verb(verb),
            None => Ok(Stop::Absent),
        }
    }
}
impl<D: Driver> OperationalExit<'_, D> {
    /// Run one stop verb on a serving ladder. The same four verbs: the
    /// difference between serving and parked is which resources exist, and
    /// each verb answers that for itself.
    pub(crate) fn stop(&mut self, verb: StopVerb) -> Result<Stop> {
        match self.native.as_mut() {
            Some(native) => native.stop_verb(verb),
            None => Ok(Stop::Absent),
        }
    }
}

#[cfg(test)]
mod tests;
