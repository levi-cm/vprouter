//! `run`, `check`, `finish` over WP-A supervision.
//!
//! Start order (P55 §3.3), each step only after the previous one succeeded:
//! 1. `Manager::detect` / `install` / `probe_removal`;
//! 2. runit only: fork the ManagerWatchdog first (its death is fatal);
//! 3. `OwnerDomain::capture` + verify;
//! 4. host admission in a confined child ([`super::admission`]);
//! 5. host quarantine install + readback;
//! 6. journal replay, then [`super::reconcile`];
//! 7. `PendingOwner` + three expiry executors;
//! 8. `SupervisedContained::attest`, a fresh read-only host-quarantine
//!    readback, then `READY=1` / runit supervised stamp.
//!
//! There is no owner step 9 (D11): the guard forked at step 7 continues the
//! lifecycle past READY (activation intent A1 through result A6 over the
//! owner-served journal), and from the next tick its `GuardProgress` is the
//! published condition. Until it reports, a successful step 8 settles as
//! supervised with activation pending, never as active.
//!
//! Steps 4–8 are the pure [`advance`] over a [`Start`] implementation, so the
//! ordering rules are unit-tested: an admission refusal stops before any
//! host-netns write (step 5), and readiness is only ever sent after attest,
//! which itself is only reached after quarantine read back. Product step 7
//! has no fork producer today and reports `Unavailable`, so the product
//! owner publishes BLOCKED (`guard_unavailable`), stays up, keeps feeding its
//! watchdog and re-probes admission on [`super::admission::Backoff`].
//!
//! Readiness is bounded: once admission said `Admitted`, the owner must reach
//! SUPERVISED within [`READINESS_BOUND`] or it exits non-zero (the manager
//! restarts it); it never sits admitted-but-unsupervised. An admission
//! refusal is not a start attempt: the owner stays up, BLOCKED with the typed
//! host reason, and re-probes. The bound is one absolute CLOCK_BOOTTIME
//! [`Deadline`] from the first admission: [`advance`] starts a step only if
//! its success-path worst case and every later step's still fit
//! ([`Budget`]), and step 8 re-checks it immediately before READY.
//!
//! Once step 7 produced a guard ([`super::guard::Slot`]), every tick services
//! it, folds its `GuardProgress` into the published condition
//! ([`status::guard_condition`]), gates the watchdog feed on it, forwards
//! `control.sock` enrollments to it unread. A terminal guard is classified
//! by [`guard::classify`] (integrator decision D3): exit 0 without an owner
//! stop starts a new lifecycle at once; a failed report, nonzero exit,
//! signal or lost heartbeat takes the guard-death path (executors proven,
//! new lifecycle after backoff). Unproven executors stop the owner, exit 1.
//! A lifecycle is never resumed.
use super::super::supervision::{
    Domains, Manager, ManagerKind, Notification, Notify, OwnerDomain, Role, RunitPaths,
    SupervisedContained, runit,
};
use super::super::{Error, Result};
use super::admission::{Backoff, Probe, Verdict};
use super::argv::{Argv, FinishArgs};
use super::control::{self, Listener, PeerPolicy};
use super::dir::RuntimeDir;
use super::guard::{self, Slot};
use super::reconcile::{self, Outcome};
use super::status::{self, Blocked, Clock, Condition, Identity};
use super::stop;
use super::watchdog::{Cadence, Feed, Guard, Timing};
use super::{Seam, Unavailable};
use super::{quarantine, replay, staging};
use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};
use vprouter_core::allocation::AllocationRecord;
use vprouter_core::status_document::{ExitStatus, ManagerName, StatusDocument, StatusReason};

/// Operator public configuration (schema 2). Profiles are never opened.
pub(crate) const CONFIG: &str = "/etc/vprouter/v2/config.json";
const TICK: Duration = Duration::from_millis(250);
/// Admitted → SUPERVISED bound. Shorter than the 90 s manager watchdog so the
/// owner's own non-zero exit, not a watchdog kill, reports a stuck start.
pub(crate) const READINESS_BOUND: Duration = Duration::from_secs(60);

/// The readiness bound as a pure state machine over verdict times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Readiness {
    admitted_at: Option<Instant>,
    supervised: bool,
    /// The invocation's absolute deadline, fixed at the first admission.
    deadline: Option<Deadline>,
}
impl Readiness {
    /// The deadline `advance` runs under (review finding 4). Fixed at the
    /// first `Admitted` verdict, from the tick-start boot time (the same tick
    /// `settled` stamps), and kept across every later attempt and backoff, so
    /// no attempt ever restarts the clock; only a new lifecycle
    /// (`Readiness::default()`) clears it. Before any admission the returned
    /// deadline is unused: `advance` refuses non-`Admitted` verdicts first.
    pub(crate) fn admit(&mut self, verdict: Verdict, boot: Duration) -> Deadline {
        if verdict == Verdict::Admitted && self.deadline.is_none() {
            self.deadline = Some(Deadline::after(boot));
        }
        self.deadline.unwrap_or_else(|| Deadline::after(boot))
    }
    /// Record one settled start attempt.
    pub(crate) fn settled(&mut self, verdict: Verdict, settled: Settled, now: Instant) {
        if matches!(settled, Settled::Supervised(_)) {
            self.supervised = true;
        } else if verdict == Verdict::Admitted && self.admitted_at.is_none() {
            self.admitted_at = Some(now);
        }
    }
    /// True once admitted for at least `bound` without reaching SUPERVISED.
    pub(crate) fn overdue(&self, now: Instant, bound: Duration) -> bool {
        !self.supervised
            && self
                .admitted_at
                .is_some_and(|at| now.saturating_duration_since(at) >= bound)
    }
}

/// CLOCK_BOOTTIME now: it counts suspend, like the manager watchdogs and the
/// custody spine's `boot_seconds()` windows.
pub(crate) fn boot_clock() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    )
}

/// Admitted → SUPERVISED as one absolute boot-clock instant: the first
/// admission plus [`READINESS_BOUND`]. Never moved, never relaxed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    at: Duration,
    clock: fn() -> Duration,
}
impl PartialEq for Deadline {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}
impl Eq for Deadline {}
impl Deadline {
    /// `admitted` is the boot-clock time of the first `Admitted` verdict.
    pub(crate) fn after(admitted: Duration) -> Self {
        Self::with_clock(admitted, boot_clock)
    }
    pub(crate) fn with_clock(admitted: Duration, clock: fn() -> Duration) -> Self {
        Self {
            at: admitted.saturating_add(READINESS_BOUND),
            clock,
        }
    }
    pub(crate) fn remaining(&self) -> Duration {
        self.at.saturating_sub((self.clock)())
    }
    /// Whether work that may take `budget` still ends before the deadline.
    /// An expired deadline admits nothing, not even zero-length work.
    pub(crate) fn admits(&self, budget: Duration) -> bool {
        let remaining = self.remaining();
        !remaining.is_zero() && remaining >= budget
    }
}

/// The success-path worst case of each start step the [`Deadline`] gates,
/// in start order. Only a step that succeeds can lead to READY in the same
/// attempt, so the gate sums success paths. A refusing path may run longer:
/// a killed Docker child is reaped for up to [`REAP`], a killed quarantine
/// child by a blocking `waitpid`. That tail never precedes a READY: the
/// attempt settles BLOCKED, and the loop's readiness-expiry exit fires on
/// the first tick after it (see `refusing_paths_overrun_only_into_the_exit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Budget {
    /// Step 5: the allocation commit, then the quarantine `Install` child,
    /// which replies within `quarantine::BOUND` or is killed (a refusal).
    Quarantine,
    /// Step 6: read-only journal files, no child.
    Replay,
    /// Step 6b: `container::WORST_CASE` (35.5 s, including the abort stop a
    /// success never runs).
    Container,
    /// Step 7 as wired today: the staged-pair read, no child. The 6c spine
    /// ([`SPINE`]) is not in it, see `the_custody_spine_does_not_fit`.
    Executors,
    /// Step 8: leaf reads, `attest`, and the fresh `Verify` child.
    Ready,
}
impl Budget {
    const ORDER: [Self; 5] = [
        Self::Quarantine,
        Self::Replay,
        Self::Container,
        Self::Executors,
        Self::Ready,
    ];
    /// This step alone.
    pub(crate) const fn worst(self) -> Duration {
        match self {
            Self::Quarantine | Self::Ready => quarantine::BOUND,
            Self::Replay | Self::Executors => Duration::ZERO,
            Self::Container => super::container::WORST_CASE,
        }
    }
    /// This step and every later one: what must still fit to start it.
    pub(crate) const fn rest(self) -> Duration {
        let mut total = Duration::ZERO;
        let mut i = self as usize;
        while i < Self::ORDER.len() {
            total = total.saturating_add(Self::ORDER[i].worst());
            i += 1;
        }
        total
    }
}
/// How long a killed Docker child may still be waited for: the reap loops in
/// `kernel::docker_inspect` and `kernel::docker_lifecycle` poll 1024 times
/// with a 10 ms wait each. Only refusing paths kill.
pub(crate) const REAP: Duration = Duration::from_millis(1024 * 10);
/// The 6c custody spine's worst case, as W5-B's chain bounds it: 26
/// sequential kernel-reply windows of `boot_seconds() + 2.0` each
/// (validation 1, inspection 1, attachment 1, transport 1, transport mount 1,
/// provision 3, data sockets 1, movement 1, quarantine 6, producer 1,
/// binding 1, host addition 5, bootstrap 3).
pub(crate) const SPINE_WINDOWS: u32 = 26;
pub(crate) const SPINE: Duration = Duration::from_secs(2 * SPINE_WINDOWS as u64);

// The success path of steps 5-8 as wired fits the readiness bound (55.5 s of
// 60 s), and the synchronous `advance` fits between two watchdog feeds.
// Wiring the 6c spine into `Budget::Executors` fails this assertion at
// compile time: it needs the integrator decision the report asks for.
const _: () = assert!(Budget::Quarantine.rest().as_millis() <= READINESS_BOUND.as_millis());
const _: () = assert!(Budget::Quarantine.rest().as_millis() == 55_500);
const _: () = assert!(
    super::watchdog::FEED_INTERVAL
        .saturating_add(Budget::Quarantine.rest())
        .as_millis()
        < super::watchdog::WATCHDOG.as_millis()
);

// ---------------------------------------------------------------------------
// Pure start order (steps 5-9).

/// What a start step reports. A refusal is the typed `Blocked` reason the
/// owner publishes: a seam that has no product producer, an ambiguous
/// resource, or an image pin mismatch.
pub(crate) trait Start {
    /// Step 5. Only called after admission said `Admitted`.
    fn quarantine(&mut self) -> std::result::Result<(), Blocked>;
    /// Step 6: replay + gather reconciliation inputs.
    fn replay(&mut self) -> std::result::Result<reconcile::Inputs, Blocked>;
    /// Step 6b (D1): owner-side container create-or-start and staging, for a
    /// reconcile outcome that proceeds.
    fn container(&mut self, outcome: Outcome) -> std::result::Result<(), Blocked>;
    /// Step 7: journal + attempt from the staged spec, guard, executors.
    fn executors(&mut self) -> std::result::Result<(), Blocked>;
    /// Step 8: attest, re-read the host quarantine, re-check `deadline`,
    /// then send `READY=1` / the supervised stamp ([`attest_gate`]). On
    /// `Err` nothing was sent.
    fn attest_and_notify(&mut self, deadline: &Deadline) -> std::result::Result<(), NotReady>;
}

/// Why step 8 sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotReady {
    /// Steps 5 and 7 did not both read back, a leaf or `attest` refused, or
    /// the send itself failed.
    Unproven,
    /// The fresh read-only quarantine readback right before READY was not
    /// `Matching`: the containment step 5 read back is no longer proven.
    QuarantineLost,
    /// Every proof held, but the readiness deadline passed meanwhile: READY
    /// is never sent after it.
    Late,
}

/// Where the start sequence settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// Not supervised; keep re-probing on backoff.
    Blocked(Blocked),
    /// Reconciliation is waiting for old scopes; retry soon.
    Waiting,
    /// Attested and notified. `advance` settles activation-pending; only the
    /// guard's progress (D11) ever makes it `None`.
    Supervised(Option<Blocked>),
    /// Quarantine was lost after being read back (step 8's fresh readback).
    Failed,
}
impl Settled {
    pub(crate) fn condition(self) -> Condition {
        match self {
            Self::Blocked(b) => Condition::Blocked(b),
            Self::Waiting => Condition::Starting,
            Self::Supervised(b) => Condition::Supervised(b),
            Self::Failed => Condition::Failed(StatusReason::GuardUnavailable),
        }
    }
}

/// Steps 4 (verdict already known) to 8, under the invocation's readiness
/// `deadline`: a step starts only if its success path and every later one's
/// still fit ([`Budget::rest`]); otherwise the attempt settles BLOCKED
/// (`readiness_deadline`) before that step touches anything.
pub(crate) fn advance(verdict: Verdict, start: &mut dyn Start, deadline: Deadline) -> Settled {
    match verdict {
        Verdict::Admitted => {}
        Verdict::Refused(refusal) => return Settled::Blocked(Blocked::Host(refusal)),
        Verdict::Unknown => return Settled::Blocked(Blocked::AdmissionUnknown),
    }
    let late = Settled::Blocked(Unavailable(Seam::ReadinessDeadline).blocked());
    if !deadline.admits(Budget::Quarantine.rest()) {
        return late;
    }
    if let Err(b) = start.quarantine() {
        return Settled::Blocked(b);
    }
    if !deadline.admits(Budget::Replay.rest()) {
        return late;
    }
    let inputs = match start.replay() {
        Ok(inputs) => inputs,
        Err(b) => return Settled::Blocked(b),
    };
    let outcome = reconcile::reconcile(inputs);
    match outcome {
        Outcome::Blocked => return Settled::Blocked(Blocked::Ambiguous),
        Outcome::WaitOldScopes { .. } => {
            eprintln!("vprouter-owner: phase=starting reason=waiting_for_old_scopes");
            return Settled::Waiting;
        }
        Outcome::Fresh | Outcome::TerminalByReboot | Outcome::RestartContainer => {}
    }
    if !deadline.admits(Budget::Container.rest()) {
        return late;
    }
    if let Err(b) = start.container(outcome) {
        return Settled::Blocked(b);
    }
    if !deadline.admits(Budget::Executors.rest()) {
        return late;
    }
    if let Err(b) = start.executors() {
        return Settled::Blocked(b);
    }
    if !deadline.admits(Budget::Ready.rest()) {
        return late;
    }
    match start.attest_and_notify(&deadline) {
        // D11: READY is the end of the owner's start. The guard continues
        // (A1 is served only to an attested owner, see `owner.rs`), and its
        // progress replaces this condition from the next tick.
        Ok(()) => Settled::Supervised(Some(Unavailable(Seam::Activation).blocked())),
        Err(NotReady::Unproven) => Settled::Blocked(Blocked::Seam(Seam::GuardExecutors)),
        Err(NotReady::QuarantineLost) => Settled::Failed,
        Err(NotReady::Late) => late,
    }
}

// ---------------------------------------------------------------------------
// Step 8: SupervisedContained over the real leaves, then READY / the stamp.

/// What steps 5 and 7 read back in this start attempt. Step 8 refuses unless
/// both are set; each is cleared when its step is re-entered, so a later
/// refusal never leaves a stale `true` behind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ReadBack {
    /// Step 5: the host quarantine was installed and read back. Only a gate:
    /// step 8 never trusts it as current and reads the tables back again
    /// right before READY (`attest_gate`'s `contained`).
    pub(crate) quarantine: bool,
    /// Step 7: the guard was forked and the three expiry executors are
    /// installed on its owner.
    pub(crate) executors: bool,
}
impl ReadBack {
    pub(crate) const fn complete(self) -> bool {
        self.quarantine && self.executors
    }
}

/// One cgroup leaf the step-8 proof verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Leaf {
    /// The owner's own domain (`OwnerDomain::verify`, inside `attest`).
    Owner,
    /// The guard scope or one expiry executor scope (`Slot::verify_leaf`).
    Role(Role),
    /// runit only: the ManagerWatchdog leaf.
    Watchdog,
}

/// Every leaf step 8 verifies before attesting, in order. systemd has no
/// owner-forked watchdog (the manager's `WatchdogSec=` is the watchdog).
pub(super) const fn leaves(kind: ManagerKind) -> &'static [Leaf] {
    const SYSTEMD: [Leaf; 5] = [
        Leaf::Owner,
        Leaf::Role(Role::Guard),
        Leaf::Role(Role::ExpiryHost),
        Leaf::Role(Role::ExpiryTransport),
        Leaf::Role(Role::ExpiryData),
    ];
    const RUNIT: [Leaf; 6] = [
        Leaf::Owner,
        Leaf::Role(Role::Guard),
        Leaf::Role(Role::ExpiryHost),
        Leaf::Role(Role::ExpiryTransport),
        Leaf::Role(Role::ExpiryData),
        Leaf::Watchdog,
    ];
    match kind {
        ManagerKind::Systemd => &SYSTEMD,
        ManagerKind::Runit => &RUNIT,
    }
}

/// Step 8 as a pure order: nothing is verified before steps 5 and 7 read
/// back, `attest` is reached only after every leaf of `kind` verified,
/// `contained` (a fresh read-only host-quarantine readback, never step 5's
/// stale bit) runs after `attest`, `in_time` (the readiness deadline) is
/// re-checked after that, and `ready` (READY=1 / the runit `supervised`
/// stamp) is sent only with every proof and in time. `Ok` only once `ready`
/// succeeded.
pub(super) fn attest_gate(
    kind: ManagerKind,
    read_back: ReadBack,
    mut verify: impl FnMut(Leaf) -> Result<()>,
    attest: impl FnOnce() -> Result<SupervisedContained>,
    contained: impl FnOnce() -> bool,
    in_time: impl FnOnce() -> bool,
    ready: impl FnOnce(&SupervisedContained) -> Result<()>,
) -> std::result::Result<(), NotReady> {
    if !read_back.complete() {
        return Err(NotReady::Unproven);
    }
    if leaves(kind).iter().any(|leaf| verify(*leaf).is_err()) {
        return Err(NotReady::Unproven);
    }
    let proof = attest().map_err(|_| NotReady::Unproven)?;
    if !contained() {
        return Err(NotReady::QuarantineLost);
    }
    if !in_time() {
        return Err(NotReady::Late);
    }
    ready(&proof).map_err(|_| NotReady::Unproven)
}

/// What step 8 needs from `run`: the owner domain captured at step 3, the
/// manager's notifier (shared with the loop's STATUS/WATCHDOG sends) and,
/// on runit, the watchdog forked at step 2.
pub(super) struct ReadyContext {
    kind: ManagerKind,
    domains: Domains,
    owner: OwnerDomain,
    notify: Rc<RefCell<Notify>>,
    watchdog: Option<u32>,
}
impl ReadyContext {
    fn verify(&self, leaf: Leaf, guard: Option<&dyn Slot>) -> Result<()> {
        match leaf {
            Leaf::Owner => self.owner.verify(&self.domains),
            Leaf::Role(role) => guard
                .ok_or(Error::LaunchUnavailable)?
                .verify_leaf(&self.domains, role),
            Leaf::Watchdog => match (self.domains.manager(), self.watchdog) {
                (Manager::Runit(runit), Some(pid)) => {
                    super::super::supervision::verify_leaf(pid, &runit.paths().watchdog_cgroup())
                }
                _ => Err(Error::CgroupMismatch),
            },
        }
    }
}

/// The allocation store as the owner holds it. Its one directory handle is
/// owner-private in the descriptor inventory while the store lives, so the
/// confined children 6b runs while holding it (the Docker inspect and
/// lifecycle verbs) pass `inventory::verify()`. Steps 5 and 6b open it
/// transiently; nothing holds it across ticks.
pub(super) struct OwnerStore {
    store: vprouter_core::allocation::AllocationStore,
    _inventory: super::super::inventory::Registration,
}
impl std::ops::Deref for OwnerStore {
    type Target = vprouter_core::allocation::AllocationStore;
    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

/// Product start. Steps 5 and 6 are real: the allocation is committed (or
/// re-derived) in the primary exit's records directory, the host quarantine
/// is installed and read back by a confined child, and the journal is
/// replayed into reconcile. Step 6b stops typed before any Docker write: the
/// owner has no confined image-identity or container pid/start-time reader
/// yet (both Docker replies taint the reading process), so it cannot mint a
/// launch spec for a container it would create, and a container without a
/// spec would be an unsupervised one.
pub(crate) struct ProductStart {
    digest: String,
    /// The public-configuration allocation at generation 1; the committed
    /// generation is decided by the store.
    derived: AllocationRecord,
    scope_parent: String,
    record: Option<AllocationRecord>,
    /// Steps 5 and 7 of the current attempt.
    read_back: ReadBack,
    /// Step 7's guard, handed to the owner loop after `advance` settled
    /// (`take_guard`); step 8 verifies its leaves first.
    guard: Option<Box<dyn Slot>>,
    /// `None` in `finish` and the labs: step 8 then never notifies.
    ready: Option<ReadyContext>,
}
impl ProductStart {
    fn new(digest: &str, derived: AllocationRecord, domains: &Domains) -> Self {
        Self {
            digest: digest.to_owned(),
            derived,
            scope_parent: domains.scope_parent(),
            record: None,
            read_back: ReadBack::default(),
            guard: None,
            ready: None,
        }
    }
    /// The guard step 7 forked, once; the loop services it every tick.
    fn take_guard(&mut self) -> Option<Box<dyn Slot>> {
        self.guard.take()
    }
    /// Step 7's staged read (D6): the pair `staging::write` left for this
    /// exit, read through the protected loaders the guard uses
    /// (`staging::load` + `staging::load_evidence`) and accepted against the
    /// allocation step 5 committed (`staging::accept`: `bind_staging`, the
    /// gateway artifact kind, the same allocation). Nothing staged is the
    /// custody seam, never `UnsafeInput`. `staging::write` puts the evidence
    /// first, so a spec whose evidence is absent, truncated, substituted or
    /// for another allocation or generation is a torn or foreign pair:
    /// ambiguous.
    fn staged(
        &self,
    ) -> std::result::Result<
        (
            super::super::spec::LaunchSpec,
            super::super::spec::StagingEvidence,
        ),
        Blocked,
    > {
        let record = self
            .record
            .as_ref()
            .ok_or(Unavailable(Seam::GuardExecutors).blocked())?;
        let exit = record
            .exits
            .first()
            .ok_or(Unavailable(Seam::GuardExecutors).blocked())?;
        let spec = staging::load(&self.digest, &exit.exit_id).map_err(|e| match e {
            Error::LaunchUnavailable => Unavailable(Seam::GuardExecutors).blocked(),
            _ => Blocked::Ambiguous,
        })?;
        let evidence =
            staging::load_evidence(&self.digest, &exit.exit_id).map_err(|_| Blocked::Ambiguous)?;
        staging::accept(&spec, &evidence, record).map_err(|_| Blocked::Ambiguous)?;
        if spec.generation != record.generation {
            return Err(Blocked::Ambiguous);
        }
        Ok((spec, evidence))
    }
    fn store(&self) -> std::result::Result<OwnerStore, Blocked> {
        let primary = self
            .derived
            .exits
            .first()
            .ok_or(Unavailable(Seam::HostQuarantine).blocked())?;
        // The records directory is host provisioning; a missing or unsafe one
        // is the quarantine producer's typed refusal, never created here. An
        // inventory refusal (a second new descriptor) is refused the same way.
        let (store, inventory) = super::super::inventory::Registration::store(|| {
            vprouter_core::allocation::AllocationStore::open(
                &primary.state_dir,
                &self.derived.deployment_id,
            )
            .map_err(|_| Error::LaunchUnavailable)
        })
        .map_err(|_| Unavailable(Seam::HostQuarantine).blocked())?;
        Ok(OwnerStore {
            store,
            _inventory: inventory,
        })
    }
    fn derive(&self, generation: u64) -> Result<AllocationRecord> {
        let mut record = self.derived.clone();
        record.generation = generation;
        record
            .validate(&self.derived.deployment_id, &[])
            .map_err(|_| Error::AllocationMismatch)?;
        Ok(record)
    }
    fn allocation(&self) -> std::result::Result<AllocationRecord, Blocked> {
        let store = self.store()?;
        staging::commit_allocation(&store, |generation| self.derive(generation)).map_err(
            |e| match e {
                Error::AllocationMismatch => Blocked::Ambiguous,
                _ => Unavailable(Seam::HostQuarantine).blocked(),
            },
        )
    }
    /// Read-only (`finish`): the committed record, never committing one.
    fn stored(&self) -> std::result::Result<Option<AllocationRecord>, ()> {
        let store = self.store().map_err(|_| ())?;
        staging::stored_allocation(&store, |generation| self.derive(generation)).map_err(|_| ())
    }
}
impl Start for ProductStart {
    fn quarantine(&mut self) -> std::result::Result<(), Blocked> {
        let record = self.allocation()?;
        self.read_back = ReadBack::default();
        quarantine::run(quarantine::Mode::Install, &record)
            .map_err(|_| Unavailable(Seam::HostQuarantine).blocked())?
            .require()?;
        self.record = Some(record);
        self.read_back.quarantine = true;
        Ok(())
    }
    fn replay(&mut self) -> std::result::Result<reconcile::Inputs, Blocked> {
        let record = self
            .record
            .as_ref()
            .ok_or(Unavailable(Seam::JournalReplay).blocked())?;
        let container = staging::container(&self.digest, record);
        replay::replay(record, &self.scope_parent, container)
    }
    fn container(&mut self, outcome: Outcome) -> std::result::Result<(), Blocked> {
        let store = self.store()?;
        super::container::product(&self.digest, self.record.as_ref(), &store, outcome)
    }
    fn executors(&mut self) -> std::result::Result<(), Blocked> {
        self.read_back.executors = false;
        let _pair = self.staged()?;
        // The staged pair is present and names this allocation. The fork
        // (`PendingOwner::fork_product` with `ProductGuardInputs`) needs a
        // `PlannedAttempt` + owned `JournalServer`, and the journal plans an
        // attempt only in `Phase::Bootstrap`, which needs links and a
        // producer the guard binds after the fork (D8). No guard and no
        // executors exist, so step 8 stays unreachable: typed, never faked.
        Err(Unavailable(Seam::GuardExecutors).blocked())
    }
    fn attest_and_notify(&mut self, deadline: &Deadline) -> std::result::Result<(), NotReady> {
        let Some(ready) = self.ready.as_ref() else {
            return Err(NotReady::Unproven);
        };
        let guard = self.guard.as_deref();
        let record = self.record.as_ref();
        attest_gate(
            ready.kind,
            self.read_back,
            |leaf| ready.verify(leaf, guard),
            || SupervisedContained::attest(&ready.domains, &ready.owner),
            // Read-only (`Mode::Verify`), in a confined child bounded by
            // `quarantine::BOUND`; anything but `Matching` is a loss.
            || {
                record.is_some_and(|record| {
                    matches!(
                        quarantine::run(quarantine::Mode::Verify, record),
                        Ok(quarantine::Readback::Matching)
                    )
                })
            },
            || deadline.admits(Duration::ZERO),
            |proof| ready.notify.borrow_mut().send(Notification::Ready(proof)),
        )
    }
}

// ---------------------------------------------------------------------------
// Inputs that never touch a profile or a secret.

struct Deployment {
    rows: Vec<ExitStatus>,
    enabled: Vec<(String, bool)>,
    domains: Domains,
    allocation: AllocationRecord,
}

fn load(argv: &Argv) -> Result<Deployment> {
    let bytes = vprouter_linux::storage::read(
        std::path::Path::new(CONFIG),
        vprouter_linux::storage::Kind::PublicFile,
        vprouter_core::config::MAX_PUBLIC_CONFIGURATION_BYTES,
    )
    .map_err(|_| Error::InvalidSpec)?;
    deployment(argv, &bytes)
}

fn deployment(argv: &Argv, bytes: &[u8]) -> Result<Deployment> {
    let structured = vprouter_core::config::Configuration::parse(bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|_| Error::InvalidSpec)?;
    let config = structured.configuration();
    if vprouter_core::status_document::deployment_digest(&config.deployment_id) != argv.deployment {
        return Err(Error::OwnershipMismatch);
    }
    // The core schema also accepts a bare `sha256:<hex>` image id (migration
    // reads it); the owner pulls nothing and pins by repository digest only
    // (`<name>@sha256:<hex>`, the predicate `container::Plan::new` uses), so
    // a bare id is refused here, before any host write (W4-A).
    if !super::super::spec::image_ref(&config.gateway_image) {
        return Err(Error::InvalidSpec);
    }
    // Generation 0 is invalid by construction. The per-exit names do not
    // depend on the generation; the committed one is read from the store at
    // start step 5 (`ProductStart::allocation`).
    let allocation = vprouter_core::allocation::AllocationRecord::from_structure(&structured, 1)
        .map_err(|_| Error::InvalidSpec)?;
    let first = config.exits.first().ok_or(Error::InvalidSpec)?;
    // `Domains` has no digest-only constructor (report request); the
    // lifecycle slot names this owner invocation, never a member lifecycle.
    let lifecycle = vprouter_worker::bootstrap::digest(
        format!(
            "vprouter-v2-owner-invocation-v1:{}:{}",
            status::boot_id()?,
            std::process::id()
        )
        .as_bytes(),
    );
    let domains = Domains::from_record(&allocation, &first.id, &lifecycle)?;
    Ok(Deployment {
        rows: status::exit_rows(config),
        enabled: config
            .exits
            .iter()
            .map(|e| (e.id.clone(), e.enabled))
            .collect(),
        domains,
        allocation,
    })
}

const fn manager_name(kind: ManagerKind) -> ManagerName {
    match kind {
        ManagerKind::Systemd => ManagerName::Systemd,
        ManagerKind::Runit => ManagerName::Runit,
    }
}

// ---------------------------------------------------------------------------
// The owner loop.

struct Owner {
    identity: Identity,
    rows: Vec<ExitStatus>,
    enabled: Vec<(String, bool)>,
    dir: RuntimeDir,
    condition: Condition,
    document: Option<StatusDocument>,
    stopping: bool,
    /// Step 7's guard, once forked (`ProductStart::take_guard`). Empty in the
    /// product owner today: step 7 refuses typed before the fork.
    guard: Option<Box<dyn Slot>>,
    /// `SupervisedContained` was attested in this invocation.
    attested: bool,
}
impl Owner {
    fn publish(&mut self, condition: Condition) -> Result<()> {
        let document = status::document(&self.identity, &self.rows, condition, Clock::now())?;
        let bytes = document.encode().map_err(|_| Error::InvalidSpec)?;
        self.dir.write_status(&bytes)?;
        self.condition = condition;
        self.document = Some(document);
        Ok(())
    }
}
impl control::Context for Owner {
    fn document(&self) -> Option<StatusDocument> {
        self.document.clone()
    }
    fn exit_enabled(&self, exit: &str) -> Option<bool> {
        self.enabled
            .iter()
            .find(|(id, _)| id == exit)
            .map(|(_, enabled)| *enabled)
    }
    fn stopping(&self) -> bool {
        self.stopping
    }
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> std::result::Result<(), Unavailable> {
        guard::enroll(
            self.guard.as_deref_mut().map(|g| g as &mut dyn Slot),
            exit,
            key,
        )
    }
}

/// `STATUS=` / runit status text: `phase` or `phase reason`.
fn status_line(condition: Condition) -> String {
    let (phase, reason) = match condition {
        Condition::Starting => ("starting", None),
        Condition::Blocked(b) | Condition::Supervised(Some(b)) => ("blocked", Some(b.reason())),
        Condition::Supervised(None) => ("supervised", None),
        Condition::Stopping => ("stopping", None),
        Condition::Failed(r) => ("failed", Some(r)),
    };
    match reason.and_then(|r| serde_json::to_value(r).ok()) {
        Some(serde_json::Value::String(r)) => format!("{phase} {r}"),
        _ => phase.into(),
    }
}

fn fail(stage: &str, error: Error) -> i32 {
    eprintln!("vprouter-owner: {stage}: {error:?}");
    1
}

/// Runit step 2: fork the ManagerWatchdog into its own leaf.
fn fork_watchdog(manager: &Manager) -> Result<(Feed, super::child::Child)> {
    let Manager::Runit(runit) = manager else {
        return Err(Error::UnsupportedPlatform);
    };
    let paths = runit.paths().clone();
    let (feed, watcher) = Feed::pair()?;
    let pidfd = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .map_err(|_| Error::ChildFailed)?;
    // The child inherits a copy of the feeder end; the watchdog detects
    // owner death through the pidfd, so that copy is harmless.
    let child = super::child::fork(super::child::Confine::DeathBound, move || {
        let run = || -> Result<()> {
            super::super::supervision::ManagerWatchdog::enter_leaf(&paths)?;
            super::super::supervision::ManagerWatchdog::adopt(&paths, watcher, pidfd)?.run()?;
            Ok(())
        };
        i32::from(run().is_err())
    })?;
    Ok((feed, child))
}

pub(super) fn run(argv: &Argv) -> i32 {
    let deployment = match load(argv) {
        Ok(d) => d,
        Err(e) => return fail("configuration", e),
    };
    // Step 1.
    let manager = match Manager::detect(argv.manager, &deployment.domains) {
        Ok(m) => m,
        Err(e) => return fail("detect", e),
    };
    if let Err(e) = manager.clone().install() {
        return fail("install", e);
    }
    let domains = deployment.domains.clone().with_manager(manager.clone());
    let mut start = ProductStart::new(&argv.deployment, deployment.allocation.clone(), &domains);
    if let Err(e) = manager.probe_removal(&domains) {
        return fail("probe_removal", e);
    }
    // Timing is captured before `SdNotify::from_env` strips the env.
    let timing = match argv.manager {
        ManagerKind::Systemd => Timing::systemd(std::env::var_os("WATCHDOG_USEC").as_deref()),
        ManagerKind::Runit => Timing::Exact,
    };
    // Step 2 (runit): the watchdog exists before anything else can wedge.
    let mut watchdog = match argv.manager {
        ManagerKind::Runit => match fork_watchdog(&manager) {
            Ok(pair) => Some(pair),
            Err(e) => return fail("watchdog", e),
        },
        ManagerKind::Systemd => None,
    };
    let notify = match manager.notifier(None) {
        Ok(n) => Rc::new(RefCell::new(n)),
        Err(e) => return fail("notifier", e),
    };
    // Step 3.
    let owner_domain = match OwnerDomain::capture(&domains) {
        Ok(o) => o,
        Err(e) => return fail("owner_domain", e),
    };
    if let Err(e) = owner_domain.verify(&domains) {
        return fail("owner_domain", e);
    }
    let invocation = match &manager {
        Manager::Runit(runit) => runit.invocation().to_owned(),
        Manager::Systemd(_) => match owner_domain.record(&domains) {
            Ok(record) => record.invocation,
            Err(e) => return fail("invocation", e),
        },
    };
    // Step 8's inputs: the owner domain is re-verified, never re-captured.
    start.ready = Some(ReadyContext {
        kind: argv.manager,
        domains: domains.clone(),
        owner: owner_domain,
        notify: Rc::clone(&notify),
        watchdog: watchdog.as_ref().map(|(_, child)| child.pid()),
    });
    let signals = match super::super::kernel::OwnerSignals::new() {
        Ok(s) => s,
        Err(e) => return fail("signals", e),
    };
    let dir = match RuntimeDir::product(&argv.deployment) {
        Ok(d) => d,
        Err(e) => return fail("runtime_dir", e),
    };
    let boot_id = match status::boot_id() {
        Ok(b) => b,
        Err(e) => return fail("boot_id", e),
    };
    let mut owner = Owner {
        identity: Identity {
            deployment: argv.deployment.clone(),
            invocation,
            boot_id,
            manager: manager_name(argv.manager),
        },
        rows: deployment.rows,
        enabled: deployment.enabled,
        dir,
        condition: Condition::Starting,
        document: None,
        stopping: false,
        guard: None,
        attested: false,
    };
    if let Err(e) = owner.publish(Condition::Starting) {
        return fail("publish", e);
    }
    let listener = match Listener::bind(&owner.dir) {
        Ok(l) => l,
        Err(e) => return fail("control", e),
    };
    let mut cadence = Cadence::new(Instant::now());
    let mut seq = 0u64;
    let mut backoff = Backoff::new();
    let mut probe: Option<Probe> = None;
    let mut next_probe = Instant::now();
    let mut lifecycle_started = false;
    let mut readiness = Readiness::default();
    let mut guard_failed = false;
    let mut terminal: Option<guard::Next> = None;
    loop {
        let now = Instant::now();
        let boot = boot_clock();
        // Runit: the watchdog's death is fatal.
        if let Some((_, child)) = watchdog.as_mut()
            && !matches!(child.try_wait(), Ok(None))
        {
            eprintln!("vprouter-owner: watchdog exited");
            return 1;
        }
        if signals.stop_requested().unwrap_or(true) {
            break;
        }
        if readiness.overdue(now, READINESS_BOUND) {
            eprintln!(
                "vprouter-owner: not supervised {}s after admission: {}",
                READINESS_BOUND.as_secs(),
                status_line(owner.condition)
            );
            return 1;
        }
        // The guard: one service turn, then its progress is the condition.
        if let Some(slot) = owner.guard.as_mut() {
            let condition = match slot.service() {
                Some(_) => status::guard_condition(
                    super::super::guard_link::GuardProgress::Failed {
                        step: slot
                            .progress()
                            .map_or(super::super::guard_link::GuardStep::Container, guard_step),
                    },
                    owner.attested,
                ),
                None => slot.progress().map_or(owner.condition, |p| {
                    status::guard_condition(p, owner.attested)
                }),
            };
            if matches!(condition, Condition::Failed(_)) {
                terminal = Some(guard::classify(
                    slot.ended(),
                    slot.progress(),
                    signals.stop_requested().unwrap_or(true),
                ));
            }
            if condition != owner.condition {
                let _ = notify
                    .borrow_mut()
                    .send(Notification::Status(&status_line(condition)));
                if let Err(e) = owner.publish(condition) {
                    return fail("publish", e);
                }
            }
        }
        // D3: a terminal guard never resumes. The executors already fired
        // inside the slot; prove them, drop the lifecycle and start a new one
        // through admission + host quarantine readback (the fresh host audit).
        match terminal.take() {
            None => {}
            Some(guard::Next::Stop) => break,
            Some(next) => {
                let executors = owner
                    .guard
                    .as_mut()
                    .map_or(stop::StepStatus::NotStarted, |g| g.finish_terminal());
                let delay = match after_terminal(next, executors, &mut backoff) {
                    AfterTerminal::Stop => break,
                    AfterTerminal::Unproven => {
                        // The guard-death stop path, exit 1; the manager
                        // restarts the owner.
                        guard_failed = true;
                        break;
                    }
                    AfterTerminal::NewLifecycle(delay) => delay,
                };
                owner.guard = None;
                owner.attested = false;
                readiness = Readiness::default();
                next_probe = now + delay;
                eprintln!("vprouter-owner: guard ended ({next:?}); new lifecycle");
                let _ = notify
                    .borrow_mut()
                    .send(Notification::Status(&status_line(Condition::Starting)));
                if let Err(e) = owner.publish(Condition::Starting) {
                    return fail("publish", e);
                }
            }
        }
        // Step 4 and onwards: one admission probe at a time.
        if probe.is_none()
            && now >= next_probe
            && !matches!(owner.condition, Condition::Supervised(_))
        {
            if super::pristine_single_threaded().is_err() {
                return fail("pristine", Error::ConfinementPolicy);
            }
            probe = Probe::start().ok();
            if probe.is_none() {
                next_probe = now + backoff.next_delay();
                let _ = owner.publish(Condition::Blocked(Blocked::AdmissionUnknown));
            }
        }
        if let Some(verdict) = probe.as_mut().and_then(|p| p.poll(now)) {
            probe = None;
            let deadline = readiness.admit(verdict, boot);
            let settled = advance(verdict, &mut start, deadline);
            // Step 7's guard (only ever forked before a successful step 8)
            // is serviced by the loop from the next tick on.
            if let Some(slot) = start.take_guard() {
                owner.guard = Some(slot);
            }
            readiness.settled(verdict, settled, now);
            lifecycle_started |= matches!(settled, Settled::Supervised(_));
            owner.attested |= matches!(settled, Settled::Supervised(_));
            match settled {
                Settled::Waiting => next_probe = now + Duration::from_secs(5),
                Settled::Supervised(_) => backoff.reset(),
                Settled::Blocked(_) | Settled::Failed => next_probe = now + backoff.next_delay(),
            }
            let condition = settled.condition();
            if condition != owner.condition {
                let _ = notify
                    .borrow_mut()
                    .send(Notification::Status(&status_line(condition)));
            }
            if let Err(e) = owner.publish(condition) {
                return fail("publish", e);
            }
            if matches!(settled, Settled::Failed) {
                break;
            }
        }
        listener.serve_pending(PeerPolicy::Root, &mut owner);
        cadence.progress(Instant::now());
        // Watchdog gating: a forked guard must still be heartbeating.
        let heartbeat = owner
            .guard
            .as_ref()
            .map_or(Guard::NotStarted, |g| g.heartbeat());
        if cadence.should_feed(now, heartbeat, timing) {
            seq += 1;
            let fed = match watchdog.as_mut() {
                Some((feed, _)) => feed.feed().map(drop),
                None => Ok(()),
            };
            if fed.is_err()
                || notify
                    .borrow_mut()
                    .send(Notification::Watchdog { seq })
                    .is_err()
            {
                eprintln!("vprouter-owner: watchdog feed failed");
                return 1;
            }
            cadence.fed(now);
            // Re-publish so the document never expires while the owner lives.
            if let Err(e) = owner.publish(owner.condition) {
                return fail("publish", e);
            }
        }
        let _ = rustix::event::poll(
            &mut [rustix::event::PollFd::new(
                &listener.fd(),
                rustix::event::PollFlags::IN,
            )],
            rustix::time::Timespec::try_from(TICK).ok().as_ref(),
        );
    }
    let code = stop_sequence(
        &mut owner,
        &mut notify.borrow_mut(),
        lifecycle_started,
        (&argv.deployment, domains.exit_id()),
    );
    if guard_failed { 1 } else { code }
}

/// What the owner does with a terminal guard after `finish_terminal` (D3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfterTerminal {
    /// The operator asked to stop: the stop sequence runs.
    Stop,
    /// The executors are not proven to have fired: containment is unproven,
    /// so the owner takes the stop path and exits 1 (the manager restarts it).
    Unproven,
    /// Drop the lifecycle; the next admission probe is due after this delay
    /// (zero for a clean guard exit, the admission backoff otherwise).
    NewLifecycle(Duration),
}
/// D3 over a classified guard end. A new lifecycle (now or after backoff)
/// needs the executors `Verified`; `NotTested` is not proof.
pub(super) fn after_terminal(
    next: guard::Next,
    executors: stop::StepStatus,
    backoff: &mut Backoff,
) -> AfterTerminal {
    match next {
        guard::Next::Stop => AfterTerminal::Stop,
        _ if executors != stop::StepStatus::Verified => AfterTerminal::Unproven,
        guard::Next::NewLifecycleNow => AfterTerminal::NewLifecycle(Duration::ZERO),
        guard::Next::GuardDeathBackoff => AfterTerminal::NewLifecycle(backoff.next_delay()),
    }
}

fn guard_step(
    progress: super::super::guard_link::GuardProgress,
) -> super::super::guard_link::GuardStep {
    use super::super::guard_link::GuardProgress as P;
    match progress {
        P::Running { step } | P::Blocked { step, .. } | P::Failed { step } => step,
    }
}

fn stop_sequence(
    owner: &mut Owner,
    notify: &mut Notify,
    lifecycle_started: bool,
    (digest, exit): (&str, &str),
) -> i32 {
    // The slot (and every handle it retains) outlives the stop report.
    let mut guard = owner.guard.take();
    let mut latch = || {
        owner.stopping = true;
        owner.publish(Condition::Stopping).is_ok()
    };
    let mut notify_stop = || notify.send(Notification::Stopping).is_ok();
    let mut container = || owner_container_stop(digest, exit);
    let report = stop::run(&mut stop::Product {
        lifecycle_started,
        latch: &mut latch,
        guard: guard.as_deref_mut().map(|g| g as &mut dyn Slot),
        guard_wait: guard::STOP_WAIT,
        notify: &mut notify_stop,
        container: Some(&mut container),
        guard_stopped: None,
    });
    owner.guard = guard;
    if let Ok(line) = serde_json::to_string(&report) {
        eprintln!("vprouter-owner: stop {line}");
    }
    report.exit_code()
}

/// The engine's stop grace for the owner's fallback: the guard's own value,
/// so a fallback stop is never gentler or harsher than the guard's.
pub(super) const OWNER_STOP_GRACE: u8 = super::super::guard_lifecycle::product::STOP_GRACE;

/// Stop step 8 when the guard could not: the owner stops the staged
/// container itself, bounded by the verb's own budget. Without a staged spec
/// there is no container identity to act on, so the step stays typed.
fn owner_container_stop(digest: &str, exit: &str) -> stop::StepStatus {
    // The staged container, else one created at step 6b but never staged
    // (W4-A): a crash between create and stage still names its container.
    let target = match staging::stop_target(digest, exit) {
        Ok(Some(target)) => target,
        Ok(None) => return stop::StepStatus::NotTested(Seam::Container),
        Err(_) => return stop::StepStatus::Failed,
    };
    let Ok(id) = vprouter_linux::docker::lifecycle::ContainerId::parse(&target) else {
        return stop::StepStatus::Failed;
    };
    let request = super::super::kernel::docker_lifecycle::Request::Stop(id, OWNER_STOP_GRACE);
    let Ok(budget) = request.budget() else {
        return stop::StepStatus::Failed;
    };
    let end = vprouter_core::health::boot_seconds() + (budget + STOP_SLACK).as_secs_f64();
    match super::super::kernel::docker_lifecycle::run(&request, end) {
        Ok(outcome) if outcome.container.is_none() => stop::StepStatus::Verified,
        _ => stop::StepStatus::Failed,
    }
}
/// Transport slack on top of the stop verb's budget, so the reply never
/// races the deadline `docker_lifecycle::run` checks.
pub(super) const STOP_SLACK: Duration = Duration::from_secs(1);

/// Lab only: the product start for the synthetic test configuration.
#[cfg(test)]
pub(super) fn lab_product_start() -> Result<ProductStart> {
    let config = status::tests::config();
    let bytes = serde_json::to_vec(&config).map_err(|_| Error::InvalidSpec)?;
    let argv = Argv {
        command: super::argv::Command::Run,
        manager: ManagerKind::Runit,
        deployment: vprouter_core::status_document::deployment_digest(&config.deployment_id),
    };
    let d = deployment(&argv, &bytes)?;
    Ok(ProductStart::new(
        &argv.deployment,
        d.allocation,
        &d.domains,
    ))
}
/// Lab only: steps 5-8 of the product start after a lab verdict.
#[cfg(test)]
pub(super) fn lab_product_settle(verdict: Verdict) -> Settled {
    match lab_product_start() {
        Ok(mut start) => advance(verdict, &mut start, Deadline::after(boot_clock())),
        Err(_) => Settled::Failed,
    }
}
/// Lab only: a product start whose step 5 allocation is committed in the
/// (lab-mounted) records directory, as step 7 sees it. The host quarantine is
/// not installed and not marked read back.
#[cfg(test)]
pub(super) fn lab_committed_start() -> Result<(ProductStart, OwnerStore, AllocationRecord)> {
    let mut start = lab_product_start()?;
    let record = start.allocation().map_err(|_| Error::AllocationMismatch)?;
    let store = start.store().map_err(|_| Error::LaunchUnavailable)?;
    start.record = Some(record.clone());
    Ok((start, store, record))
}
#[cfg(test)]
impl ProductStart {
    pub(super) fn lab_digest(&self) -> &str {
        &self.digest
    }
    pub(super) fn lab_read_back(&self) -> ReadBack {
        self.read_back
    }
    pub(super) fn lab_guard(&mut self) -> bool {
        self.take_guard().is_some()
    }
}
/// Lab only: the product `Domains` for the synthetic test configuration.
#[cfg(test)]
pub(super) fn lab_domains() -> Result<Domains> {
    let config = status::tests::config();
    let bytes = serde_json::to_vec(&config).map_err(|_| Error::InvalidSpec)?;
    let argv = Argv {
        command: super::argv::Command::Run,
        manager: ManagerKind::Runit,
        deployment: vprouter_core::status_document::deployment_digest(&config.deployment_id),
    };
    deployment(&argv, &bytes).map(|d| d.domains)
}

/// Test and lab only: every descriptor the product owner holds open from
/// `run`'s step 3 to its exit, opened the way `run` opens them: the runtime
/// directory, the bound control listener, the runit feed socket (its watcher
/// end leaves with the watchdog fork and closes here, as in `fork_watchdog`)
/// and a notify socket. Each one is owner-private in the descriptor
/// inventory, so `inventory::verify()` (the 6b Docker inspect child, every
/// spine native, `GuardInputs::seal`) sees exactly what a product owner
/// would. The allocation store is not held across steps: steps 5 and 6b open
/// it transiently (`ProductStart::store`) and close it before returning.
#[cfg(test)]
pub(super) struct OwnerDescriptors {
    _dir: RuntimeDir,
    _listener: Listener,
    _feed: Feed,
    _notify: super::super::supervision::SdNotify,
}
#[cfg(test)]
pub(super) fn lab_owner_descriptors(root: &std::path::Path) -> Result<OwnerDescriptors> {
    use super::super::supervision::{NotifyTarget, SdNotify};
    let config = status::tests::config();
    let digest = vprouter_core::status_document::deployment_digest(&config.deployment_id);
    let dir = RuntimeDir::at(root, &digest)?;
    let listener = Listener::bind(&dir)?;
    let (feed, watcher) = Feed::pair()?;
    drop(watcher);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let name = format!("vprouter-v2-test-owner-{}-{nanos:x}", std::process::id());
    let notify = SdNotify::connect(&NotifyTarget::Abstract(name.into_bytes()))?;
    Ok(OwnerDescriptors {
        _dir: dir,
        _listener: listener,
        _feed: feed,
        _notify: notify,
    })
}

// ---------------------------------------------------------------------------
// check / finish (read-only verifiers).

pub(super) fn check(argv: &Argv) -> i32 {
    match argv.manager {
        // WP-A: the current invocation stamped `supervised` < 45 s ago and
        // its owner still lives in the owner leaf.
        ManagerKind::Runit => {
            let verdict = RunitPaths::product(&argv.deployment)
                .map_err(|_| None)
                .and_then(|paths| runit::check(&paths).map_err(Some));
            match verdict {
                Ok(_) => 0,
                Err(refusal) => {
                    eprintln!("vprouter-owner: check: {refusal:?}");
                    1
                }
            }
        }
        ManagerKind::Systemd => {
            let verdict = RuntimeDir::product(&argv.deployment)
                .and_then(|dir| dir.read_status())
                .ok()
                .flatten()
                .and_then(|bytes| StatusDocument::decode(&bytes).ok())
                .zip(status::boot_id().ok())
                .is_some_and(|(document, boot)| {
                    supervised_now(&document, Clock::now().realtime, &boot, &argv.deployment)
                });
            i32::from(!verdict)
        }
    }
}

/// `check` succeeds only for a fresh, same-boot, same-deployment document
/// that says the owner was attested supervised.
pub(crate) fn supervised_now(
    document: &StatusDocument,
    now: f64,
    boot_id: &str,
    deployment: &str,
) -> bool {
    let assessment = vprouter_core::status_document::assess(document, now, boot_id, deployment);
    assessment.fresh && assessment.supervised
}

pub(super) fn finish(argv: &Argv, exit: Option<FinishArgs>) -> i32 {
    let delay = match argv.manager {
        ManagerKind::Runit => runit_finish(&argv.deployment, exit.as_ref()),
        ManagerKind::Systemd => Duration::ZERO,
    };
    // Host quarantine is read back, never removed. The veth and journal
    // readers do not exist yet on either manager, so the stop state as a
    // whole is still unproven and the document says so.
    let retention = match load(argv) {
        Ok(d) => {
            let start = ProductStart::new(&argv.deployment, d.allocation, &d.domains);
            quarantine::retention(start.stored(), |record| {
                quarantine::run(quarantine::Mode::Verify, record)
            })
        }
        Err(_) => quarantine::Retention::Unverified(None),
    };
    eprintln!(
        "vprouter-owner: finish: host_quarantine={retention:?} unverified ({:?})",
        Seam::StopVerifier
    );
    if let Ok(dir) = RuntimeDir::product(&argv.deployment) {
        let _ = write_failed(&dir, Clock::now());
    }
    std::thread::sleep(delay);
    1
}

/// runit `./finish`: WP-A stamps `stopped` and kill+drains+removes the owner
/// and watchdog leaves (never a role scope), then the restart backoff is
/// slept (the returned delay). A malformed pair touches nothing.
fn runit_finish(digest: &str, exit: Option<&FinishArgs>) -> Duration {
    let Some(args) = exit else {
        eprintln!("vprouter-owner: finish: no runsv exit pair");
        return Duration::ZERO;
    };
    let (Ok(paths), Ok(exit)) = (
        RunitPaths::product(digest),
        runit::parse_finish_args(&args.as_array()),
    ) else {
        eprintln!("vprouter-owner: finish: invalid runsv exit pair");
        return Duration::ZERO;
    };
    let report = runit::finish(&paths, exit);
    eprintln!(
        "vprouter-owner: finish: {:?} stamped={} owner_removed={} watchdog_removed={} code={}",
        report.exit,
        report.stamped,
        report.owner_removed,
        report.watchdog_removed,
        report.exit_code()
    );
    report.delay
}

/// Rewrite the last document as `FAILED/stop_quarantine_unverified`, keeping
/// its identity and exit rows. Absent or unreadable: nothing is written.
pub(crate) fn write_failed(dir: &RuntimeDir, clock: Clock) -> Result<()> {
    let bytes = dir.read_status()?.ok_or(Error::InvalidSpec)?;
    let previous = StatusDocument::decode(&bytes).map_err(|_| Error::InvalidSpec)?;
    let identity = Identity {
        deployment: previous.deployment.clone(),
        invocation: previous.invocation.clone(),
        boot_id: previous.boot_id.clone(),
        manager: previous.manager,
    };
    let rows: Vec<ExitStatus> = previous
        .exits
        .iter()
        .map(|e| ExitStatus::unknown(e.exit_id.clone(), e.display_name.clone(), e.mode, e.enabled))
        .collect();
    let document = status::document(
        &identity,
        &rows,
        Condition::Failed(StatusReason::StopQuarantineUnverified),
        clock,
    )?;
    dir.write_status(&document.encode().map_err(|_| Error::InvalidSpec)?)
}

#[cfg(test)]
mod tests {
    use super::super::reconcile::{Boot, Container, Inputs, Journal, Scopes};
    use super::*;
    use vprouter_linux::platform::Refusal;

    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        quarantine: Option<Blocked>,
        inputs: Option<Inputs>,
        container: Option<Blocked>,
        executors: Option<Blocked>,
        attest: Option<NotReady>,
    }
    const FRESH: Inputs = Inputs {
        journal: Journal::None,
        boot: Boot::Same,
        scopes: Scopes::Absent,
        container: Container::Absent,
        deadline_passed: false,
    };
    impl Start for Fake {
        fn quarantine(&mut self) -> std::result::Result<(), Blocked> {
            self.calls.push("quarantine");
            self.quarantine.map_or(Ok(()), Err)
        }
        fn replay(&mut self) -> std::result::Result<reconcile::Inputs, Blocked> {
            self.calls.push("replay");
            self.inputs.ok_or(Blocked::Seam(Seam::JournalReplay))
        }
        fn container(&mut self, _outcome: Outcome) -> std::result::Result<(), Blocked> {
            self.calls.push("container");
            self.container.map_or(Ok(()), Err)
        }
        fn executors(&mut self) -> std::result::Result<(), Blocked> {
            self.calls.push("executors");
            self.executors.map_or(Ok(()), Err)
        }
        fn attest_and_notify(&mut self, _deadline: &Deadline) -> std::result::Result<(), NotReady> {
            self.calls.push("attest");
            self.attest.map_or(Ok(()), Err)
        }
    }
    fn happy() -> Fake {
        Fake {
            inputs: Some(FRESH),
            ..Fake::default()
        }
    }
    /// A deadline with the whole bound left (the clock stands at admission).
    fn roomy() -> Deadline {
        Deadline::with_clock(Duration::ZERO, || Duration::ZERO)
    }
    thread_local! {
        static NOW: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
    }
    /// A deadline admitted at boot time 0, read on this thread's `NOW`.
    fn at(now: Duration) -> Deadline {
        NOW.with(|n| n.set(now));
        Deadline::with_clock(Duration::ZERO, || NOW.with(std::cell::Cell::get))
    }

    #[test]
    fn admission_refusal_stops_before_any_host_write() {
        for refusal in [
            Refusal::HostFirewallLegacyUnsupported,
            Refusal::HostIpv4ForwardingDisabled,
            Refusal::HostFirewallUnknown,
        ] {
            let mut fake = happy();
            let settled = advance(Verdict::Refused(refusal), &mut fake, roomy());
            assert_eq!(settled, Settled::Blocked(Blocked::Host(refusal)));
            assert!(fake.calls.is_empty(), "no step after a refusal");
            assert!(!matches!(settled.condition(), Condition::Supervised(_)));
        }
        let mut fake = happy();
        assert_eq!(
            advance(Verdict::Unknown, &mut fake, roomy()),
            Settled::Blocked(Blocked::AdmissionUnknown)
        );
        assert!(fake.calls.is_empty());
        assert_eq!(
            Blocked::Host(Refusal::HostFirewallLegacyUnsupported).reason(),
            StatusReason::HostFirewallLegacyUnsupported
        );
    }

    #[test]
    fn readiness_is_only_sent_after_quarantine_and_attest() {
        // Product today: quarantine unavailable -> BLOCKED, never attested.
        // Product without a provisioned records directory: the allocation
        // cannot be committed, so the quarantine producer refuses typed.
        let settled = advance(
            Verdict::Admitted,
            &mut lab_product_start().unwrap(),
            roomy(),
        );
        assert_eq!(
            settled,
            Settled::Blocked(Blocked::Seam(Seam::HostQuarantine))
        );
        assert_eq!(
            Blocked::Seam(Seam::HostQuarantine).reason(),
            StatusReason::GuardUnavailable
        );
        for (fake, expect, calls) in [
            (
                Fake {
                    quarantine: Some(Blocked::Seam(Seam::HostQuarantine)),
                    ..happy()
                },
                Settled::Blocked(Blocked::Seam(Seam::HostQuarantine)),
                &["quarantine"][..],
            ),
            (
                Fake {
                    inputs: None,
                    ..happy()
                },
                Settled::Blocked(Blocked::Seam(Seam::JournalReplay)),
                &["quarantine", "replay"][..],
            ),
            (
                Fake {
                    quarantine: Some(Blocked::Ambiguous),
                    ..happy()
                },
                Settled::Blocked(Blocked::Ambiguous),
                &["quarantine"][..],
            ),
            (
                Fake {
                    container: Some(Blocked::Seam(Seam::Lifecycle)),
                    ..happy()
                },
                Settled::Blocked(Blocked::Seam(Seam::Lifecycle)),
                &["quarantine", "replay", "container"][..],
            ),
            (
                Fake {
                    container: Some(Blocked::ImagePin),
                    ..happy()
                },
                Settled::Blocked(Blocked::ImagePin),
                &["quarantine", "replay", "container"][..],
            ),
            (
                Fake {
                    executors: Some(Blocked::Seam(Seam::GuardExecutors)),
                    ..happy()
                },
                Settled::Blocked(Blocked::Seam(Seam::GuardExecutors)),
                &["quarantine", "replay", "container", "executors"][..],
            ),
            (
                Fake {
                    attest: Some(NotReady::Unproven),
                    ..happy()
                },
                Settled::Blocked(Blocked::Seam(Seam::GuardExecutors)),
                &["quarantine", "replay", "container", "executors", "attest"][..],
            ),
            // Step 8's fresh readback lost the quarantine: Failed (the stop
            // path), never READY and never a retry over a lost table.
            (
                Fake {
                    attest: Some(NotReady::QuarantineLost),
                    ..happy()
                },
                Settled::Failed,
                &["quarantine", "replay", "container", "executors", "attest"][..],
            ),
            // D11: READY ends the owner's start. No owner step 9 runs; the
            // guard's progress drives the condition from the next tick, so
            // the owner itself never settles active.
            (
                happy(),
                Settled::Supervised(Some(Blocked::Seam(Seam::Activation))),
                &["quarantine", "replay", "container", "executors", "attest"][..],
            ),
        ] {
            let mut fake = fake;
            assert_eq!(advance(Verdict::Admitted, &mut fake, roomy()), expect);
            assert_eq!(fake.calls, calls);
        }
        // Activation pending is supervised (attested) but BLOCKED, not READY.
        let doc = status::document(
            &status::tests::identity(),
            &status::exit_rows(&status::tests::config()),
            Settled::Supervised(Some(Blocked::Seam(Seam::Activation))).condition(),
            status::tests::CLOCK,
        )
        .unwrap();
        assert_eq!(doc.phase, vprouter_core::status_document::Phase::Blocked);
        assert_eq!(doc.reason, Some(StatusReason::ActivationPending));
        assert!(doc.supervised);
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn reconciliation_gates_the_executors() {
        let mut fake = Fake {
            inputs: Some(Inputs {
                journal: Journal::Ambiguous,
                ..FRESH
            }),
            ..happy()
        };
        assert_eq!(
            advance(Verdict::Admitted, &mut fake, roomy()),
            Settled::Blocked(Blocked::Ambiguous)
        );
        assert_eq!(fake.calls, ["quarantine", "replay"]);
        let mut fake = Fake {
            inputs: Some(Inputs {
                journal: Journal::Live,
                scopes: Scopes::Populated,
                ..FRESH
            }),
            ..happy()
        };
        assert_eq!(
            advance(Verdict::Admitted, &mut fake, roomy()),
            Settled::Waiting
        );
        assert_eq!(fake.calls, ["quarantine", "replay"]);
        assert_eq!(Settled::Waiting.condition(), Condition::Starting);
    }

    /// Step 8 over a recording sink: what was verified, attested, sent.
    fn gate(
        kind: ManagerKind,
        read_back: ReadBack,
        fail: Option<Leaf>,
        attest_ok: bool,
    ) -> (std::result::Result<(), NotReady>, Vec<String>) {
        gate_contained(kind, read_back, fail, attest_ok, (true, true))
    }
    fn gate_contained(
        kind: ManagerKind,
        read_back: ReadBack,
        fail: Option<Leaf>,
        attest_ok: bool,
        (contained, in_time): (bool, bool),
    ) -> (std::result::Result<(), NotReady>, Vec<String>) {
        let calls = RefCell::new(Vec::new());
        let ok = attest_gate(
            kind,
            read_back,
            |leaf| {
                calls.borrow_mut().push(format!("{leaf:?}"));
                if Some(leaf) == fail {
                    Err(Error::CgroupMismatch)
                } else {
                    Ok(())
                }
            },
            || {
                calls.borrow_mut().push("attest".into());
                if attest_ok {
                    Ok(SupervisedContained::for_test())
                } else {
                    Err(Error::CgroupMismatch)
                }
            },
            || {
                calls.borrow_mut().push("quarantine".into());
                contained
            },
            || {
                calls.borrow_mut().push("deadline".into());
                in_time
            },
            |_| {
                calls.borrow_mut().push("ready".into());
                Ok(())
            },
        );
        (ok, calls.into_inner())
    }
    const READ_BACK: ReadBack = ReadBack {
        quarantine: true,
        executors: true,
    };

    #[test]
    fn step8_attests_only_after_read_back_and_every_leaf_on_both_managers() {
        let role = |r| format!("{:?}", Leaf::Role(r));
        let systemd: Vec<String> = vec![
            "Owner".into(),
            role(Role::Guard),
            role(Role::ExpiryHost),
            role(Role::ExpiryTransport),
            role(Role::ExpiryData),
        ];
        let mut runit = systemd.clone();
        runit.push("Watchdog".into());
        for (kind, expect) in [(ManagerKind::Systemd, systemd), (ManagerKind::Runit, runit)] {
            assert_eq!(leaves(kind).len(), expect.len());
            // Nothing is touched before steps 5 and 7 read back.
            for read_back in [
                ReadBack::default(),
                ReadBack {
                    quarantine: true,
                    executors: false,
                },
                ReadBack {
                    quarantine: false,
                    executors: true,
                },
            ] {
                assert_eq!(
                    gate(kind, read_back, None, true),
                    (Err(NotReady::Unproven), vec![])
                );
            }
            // Every leaf, then attest, then the fresh quarantine readback,
            // then the deadline, then READY / the stamp.
            let (ok, calls) = gate(kind, READ_BACK, None, true);
            let mut full = expect.clone();
            full.extend([
                "attest".into(),
                "quarantine".into(),
                "deadline".into(),
                "ready".into(),
            ]);
            assert_eq!(ok, Ok(()));
            assert_eq!(calls, full);
            // A leaf that fails stops before attest; nothing is sent.
            for (i, leaf) in leaves(kind).iter().enumerate() {
                let (ok, calls) = gate(kind, READ_BACK, Some(*leaf), true);
                assert_eq!(ok, Err(NotReady::Unproven));
                assert_eq!(calls, expect[..=i]);
            }
            // A failed attest sends nothing and reads nothing back.
            let (ok, calls) = gate(kind, READ_BACK, None, false);
            let mut attested = expect.clone();
            attested.push("attest".into());
            assert_eq!(ok, Err(NotReady::Unproven));
            assert_eq!(calls, attested);
            // Step 5's bit is never trusted as current: a fresh readback that
            // is not `Matching` sends nothing, after a successful attest.
            let (ok, calls) = gate_contained(kind, READ_BACK, None, true, (false, true));
            attested.push("quarantine".into());
            assert_eq!(ok, Err(NotReady::QuarantineLost));
            assert_eq!(calls, attested);
            // Every proof held but the deadline passed meanwhile: no READY.
            let (ok, calls) = gate_contained(kind, READ_BACK, None, true, (true, false));
            attested.push("deadline".into());
            assert_eq!(ok, Err(NotReady::Late));
            assert_eq!(calls, attested);
        }
        assert!(!leaves(ManagerKind::Systemd).contains(&Leaf::Watchdog));
        assert!(leaves(ManagerKind::Runit).contains(&Leaf::Watchdog));
    }

    /// Integrator ask 3: the product owner's whole descriptor set passes
    /// `inventory::verify()`, an unregistered descriptor beside it still
    /// fails, and dropping the set leaves no stale registration behind. A
    /// fresh process: libtest's own threads and other tests' descriptors
    /// would otherwise be open too.
    #[test]
    fn the_product_owner_descriptor_set_passes_inventory_verify() {
        use super::super::super::inventory;
        const CHILD: &str = "VPROUTER_OWNER_INVENTORY_PROBE";
        if std::env::var_os(CHILD).is_none() {
            let name = std::thread::current().name().unwrap().to_owned();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        // SAFETY: this re-executed process runs only this test, and nothing
        // in it owns a descriptor above stdio yet; the harness's inherited
        // ones (a jobserver, say) are closed so the inventory starts empty.
        #[allow(unsafe_code)]
        unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                0 as libc::c_uint,
            );
        }
        inventory::verify().unwrap();
        let scratch = super::super::dir::tests::Scratch::new("owner-inventory");
        let set = lab_owner_descriptors(&scratch.runtime()).unwrap();
        inventory::verify().unwrap();
        // The rejection of unknown descriptors is kept.
        let stray = std::fs::File::open("/dev/null").unwrap();
        assert!(matches!(inventory::verify(), Err(Error::DescriptorPolicy)));
        drop(stray);
        inventory::verify().unwrap();
        // Each registration leaves with its descriptor.
        drop(set);
        inventory::verify().unwrap();
    }

    #[test]
    fn step8_ready_reaches_a_lab_notify_socket_only_with_its_proof() {
        use super::super::super::supervision::NotifyTarget;
        use super::super::super::supervision::SdNotify;
        let name = format!("vprouter-v2-test-step8-{}", std::process::id());
        let server = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::DGRAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(
            &server,
            &rustix::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap(),
        )
        .unwrap();
        let sd = SdNotify::connect(&NotifyTarget::Abstract(name.into_bytes())).unwrap();
        let notify = RefCell::new(Notify::systemd(sd));
        let send = |read_back, fail, contained| {
            attest_gate(
                ManagerKind::Systemd,
                read_back,
                |leaf| {
                    if Some(leaf) == fail {
                        Err(Error::CgroupMismatch)
                    } else {
                        Ok(())
                    }
                },
                || Ok(SupervisedContained::for_test()),
                || contained,
                || true,
                |proof| notify.borrow_mut().send(Notification::Ready(proof)),
            )
            .is_ok()
        };
        let recv = || {
            let mut buf = [0u8; 64];
            rustix::net::recv(&server, &mut buf, rustix::net::RecvFlags::DONTWAIT)
                .ok()
                .map(|(n, _)| String::from_utf8(buf[..n].to_vec()).unwrap())
        };
        assert!(!send(ReadBack::default(), None, true));
        assert!(!send(READ_BACK, Some(Leaf::Role(Role::ExpiryData)), true));
        assert!(!send(READ_BACK, None, false));
        assert_eq!(
            recv(),
            None,
            "no READY without read-back, every leaf and a fresh quarantine readback"
        );
        assert!(send(READ_BACK, None, true));
        assert_eq!(recv().as_deref(), Some("READY=1"));
        assert_eq!(recv(), None);
    }

    #[test]
    fn d3_new_lifecycle_needs_proven_executors() {
        use super::super::admission::BACKOFF_FIRST;
        use guard::Next;
        use stop::StepStatus as S;
        let decide = |next, executors| after_terminal(next, executors, &mut Backoff::new());
        for executors in [
            S::Verified,
            S::Failed,
            S::NotStarted,
            S::NotTested(Seam::Executors),
        ] {
            assert_eq!(decide(Next::Stop, executors), AfterTerminal::Stop);
        }
        assert_eq!(
            decide(Next::NewLifecycleNow, S::Verified),
            AfterTerminal::NewLifecycle(Duration::ZERO)
        );
        assert_eq!(
            decide(Next::GuardDeathBackoff, S::Verified),
            AfterTerminal::NewLifecycle(BACKOFF_FIRST)
        );
        for next in [Next::NewLifecycleNow, Next::GuardDeathBackoff] {
            for executors in [S::Failed, S::NotStarted, S::NotTested(Seam::Executors)] {
                assert_eq!(decide(next, executors), AfterTerminal::Unproven);
            }
        }
        // Repeated guard deaths walk the admission backoff, never zero.
        let mut backoff = Backoff::new();
        let first = after_terminal(Next::GuardDeathBackoff, S::Verified, &mut backoff);
        let second = after_terminal(Next::GuardDeathBackoff, S::Verified, &mut backoff);
        assert_eq!(first, AfterTerminal::NewLifecycle(BACKOFF_FIRST));
        assert!(matches!(second, AfterTerminal::NewLifecycle(d) if d > BACKOFF_FIRST));
    }

    #[test]
    fn product_step7_refuses_typed_and_step8_never_notifies() {
        let mut start = lab_product_start().unwrap();
        // No committed allocation: step 7 has no staged pair to look for.
        assert_eq!(start.executors(), Err(Blocked::Seam(Seam::GuardExecutors)));
        assert!(!start.read_back.executors);
        assert!(start.take_guard().is_none());
        // Without step 5's read-back or a ready context nothing is sent.
        assert_eq!(start.attest_and_notify(&roomy()), Err(NotReady::Unproven));
        start.read_back = READ_BACK;
        assert_eq!(
            start.attest_and_notify(&roomy()),
            Err(NotReady::Unproven),
            "no ReadyContext in labs"
        );
    }

    #[test]
    fn status_lines_are_valid_manager_text() {
        for condition in [
            Condition::Starting,
            Condition::Blocked(Blocked::Host(Refusal::HostFirewallLegacyUnsupported)),
            Condition::Supervised(None),
            Condition::Supervised(Some(Blocked::Seam(Seam::Activation))),
            Condition::Stopping,
            Condition::Failed(StatusReason::StopQuarantineUnverified),
        ] {
            let line = status_line(condition);
            assert!(Notification::Status(&line).encode().is_ok(), "{line}");
        }
        assert_eq!(
            status_line(Condition::Blocked(Blocked::Seam(Seam::HostQuarantine))),
            "blocked guard_unavailable"
        );
    }

    #[test]
    fn configuration_must_match_the_argv_digest() {
        let config = status::tests::config();
        let json = serde_json::to_vec(&config).unwrap();
        let bytes = json.as_slice();
        let id = config.deployment_id;
        let good = Argv {
            command: super::super::argv::Command::Run,
            manager: ManagerKind::Systemd,
            deployment: vprouter_core::status_document::deployment_digest(&id),
        };
        let d = deployment(&good, bytes).unwrap();
        assert_eq!(d.rows.len(), 3);
        assert_eq!(d.domains.owner_digest(), good.deployment);
        let bad = Argv {
            deployment: super::super::dir::tests::D.into(),
            ..good
        };
        assert!(matches!(
            deployment(&bad, bytes),
            Err(Error::OwnershipMismatch)
        ));
        assert!(deployment(&bad, b"{}").is_err());
        // W4-A: core accepts a bare image id; the owner refuses it at load.
        let mut bare = status::tests::config();
        bare.gateway_image = format!("sha256:{}", "a".repeat(64));
        let bytes = serde_json::to_vec(&bare).unwrap();
        assert!(vprouter_core::config::Configuration::parse(&bytes).is_ok());
        let argv = Argv {
            command: super::super::argv::Command::Run,
            manager: ManagerKind::Systemd,
            deployment: vprouter_core::status_document::deployment_digest(&bare.deployment_id),
        };
        assert!(matches!(deployment(&argv, &bytes), Err(Error::InvalidSpec)));
    }

    #[test]
    fn check_and_finish_verifiers() {
        let rows = status::exit_rows(&status::tests::config());
        let identity = status::tests::identity();
        let clock = status::tests::CLOCK;
        let doc = |c| status::document(&identity, &rows, c, clock).unwrap();
        let now = clock.realtime + 1.;
        let (boot, dep) = (identity.boot_id.as_str(), identity.deployment.as_str());
        assert!(supervised_now(
            &doc(Condition::Supervised(None)),
            now,
            boot,
            dep
        ));
        assert!(supervised_now(
            &doc(Condition::Supervised(Some(Blocked::Seam(Seam::Activation)))),
            now,
            boot,
            dep
        ));
        for c in [
            Condition::Starting,
            Condition::Blocked(Blocked::Seam(Seam::HostQuarantine)),
            Condition::Stopping,
        ] {
            assert!(!supervised_now(&doc(c), now, boot, dep));
        }
        let sup = doc(Condition::Supervised(None));
        assert!(!supervised_now(&sup, now + status::LIFETIME, boot, dep));
        assert!(!supervised_now(
            &sup,
            now,
            "00000000-0000-0000-0000-000000000000",
            dep
        ));
        let foreign = "f".repeat(64);
        assert!(!supervised_now(&sup, now, boot, &foreign));

        // finish rewrites FAILED/stop_quarantine_unverified, keeping identity.
        let scratch = super::super::dir::tests::Scratch::new("fin");
        let dir = RuntimeDir::at(&scratch.runtime(), super::super::dir::tests::D).unwrap();
        assert!(write_failed(&dir, clock).is_err(), "nothing to rewrite");
        dir.write_status(&sup.encode().unwrap()).unwrap();
        write_failed(&dir, clock).unwrap();
        let after = StatusDocument::decode(&dir.read_status().unwrap().unwrap()).unwrap();
        assert_eq!(after.phase, vprouter_core::status_document::Phase::Failed);
        assert_eq!(after.reason, Some(StatusReason::StopQuarantineUnverified));
        assert_eq!(after.invocation, sup.invocation);
        assert!(!after.supervised);
        assert_eq!(after.exits.len(), sup.exits.len());
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn readiness_is_bounded_from_admission_to_supervised() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let blocked = Settled::Blocked(Blocked::Seam(Seam::HostQuarantine));
        // A refused host is not a start attempt: never overdue.
        let mut r = Readiness::default();
        let refused = Verdict::Refused(Refusal::HostFirewallLegacyUnsupported);
        r.settled(
            refused,
            Settled::Blocked(Blocked::Host(Refusal::HostFirewallLegacyUnsupported)),
            t0,
        );
        assert!(!r.overdue(at(3600), READINESS_BOUND));
        // Admitted but stuck: overdue exactly at the bound, from the FIRST
        // admitted attempt (re-probes do not restart the clock).
        r.settled(Verdict::Admitted, blocked, at(10));
        r.settled(Verdict::Admitted, blocked, at(40));
        assert!(!r.overdue(at(69), READINESS_BOUND));
        assert!(r.overdue(at(70), READINESS_BOUND));
        // Supervised in time: never overdue afterwards.
        let mut r = Readiness::default();
        r.settled(Verdict::Admitted, blocked, t0);
        r.settled(
            Verdict::Admitted,
            Settled::Supervised(Some(Blocked::Guard(StatusReason::EnrollmentRequired))),
            at(5),
        );
        assert!(!r.overdue(at(3600), READINESS_BOUND));
        // The bound fires before the 90 s manager watchdog would.
        assert!(READINESS_BOUND < super::super::super::supervision::WATCHDOG);
    }

    #[test]
    fn the_readiness_deadline_is_fixed_at_the_first_admission() {
        let s = Duration::from_secs;
        let mut r = Readiness::default();
        // Refusals fix nothing.
        let refused = Verdict::Refused(Refusal::HostFirewallLegacyUnsupported);
        let first = r.admit(refused, s(5));
        assert_eq!(r.deadline, None);
        assert_eq!(first, Deadline::after(s(5)));
        // The first admission fixes it; later attempts never move it.
        let fixed = r.admit(Verdict::Admitted, s(10));
        assert_eq!(fixed, Deadline::after(s(10)));
        assert_eq!(r.admit(Verdict::Admitted, s(40)), fixed);
        assert_eq!(r.admit(Verdict::Unknown, s(45)), fixed);
        // A new lifecycle (`Readiness::default()`) clears it.
        assert_eq!(Readiness::default().deadline, None);
        // Remaining time is never negative; expired admits nothing.
        assert_eq!(at(s(0)).remaining(), READINESS_BOUND);
        assert!(at(s(59)).admits(s(1)));
        assert!(!at(s(59)).admits(s(2)));
        assert!(!at(s(60)).admits(Duration::ZERO));
        assert_eq!(at(s(3600)).remaining(), Duration::ZERO);
    }

    #[test]
    fn the_readiness_deadline_gates_every_step() {
        // Each step starts only if it and every later step still fit; a
        // refused step touches nothing.
        let calls_before = |budget: Budget| -> Vec<&'static str> {
            let all = ["quarantine", "replay", "container", "executors", "attest"];
            let i = Budget::ORDER.iter().position(|b| *b == budget).unwrap();
            all[..i].to_vec()
        };
        for budget in Budget::ORDER {
            // Just short of what this step still needs, measured from the
            // deadline: refused at this step, after every earlier one ran.
            let short = READINESS_BOUND - budget.rest() + Duration::from_millis(1);
            let mut fake = happy();
            let settled = advance(Verdict::Admitted, &mut fake, at(short));
            if budget.rest().is_zero() {
                // A zero-budget step fits while any time is left.
                assert_eq!(fake.calls.len(), 5);
                continue;
            }
            // Steps whose own budget is zero run before the refusal moves
            // to the next non-zero step: compare with the first step that
            // needs more than is left.
            let refused_at = Budget::ORDER
                .into_iter()
                .find(|b| b.rest() > READINESS_BOUND - short)
                .unwrap();
            assert_eq!(
                settled,
                Settled::Blocked(Blocked::Seam(Seam::ReadinessDeadline)),
                "{budget:?}"
            );
            assert_eq!(fake.calls, calls_before(refused_at), "{budget:?}");
        }
        // Exactly enough left: the whole start runs and settles supervised.
        let mut fake = happy();
        let exact = READINESS_BOUND - Budget::Quarantine.rest();
        assert_eq!(
            advance(Verdict::Admitted, &mut fake, at(exact)),
            Settled::Supervised(Some(Blocked::Seam(Seam::Activation)))
        );
        // Step 8 reports `Late` when the deadline passed during it.
        let mut fake = Fake {
            attest: Some(NotReady::Late),
            ..happy()
        };
        assert_eq!(
            advance(Verdict::Admitted, &mut fake, roomy()),
            Settled::Blocked(Blocked::Seam(Seam::ReadinessDeadline))
        );
        assert_eq!(
            Blocked::Seam(Seam::ReadinessDeadline).reason(),
            StatusReason::GuardUnavailable
        );
    }

    /// Review finding 4's numbers. The success path the deadline gates:
    /// 10 (step 5) + 0 (6) + 35.5 (6b) + 0 (7 as wired) + 10 (8) = 55.5 s of
    /// 60 s. Refusing paths are longer, by reaps the success path never pays.
    #[test]
    fn refusing_paths_overrun_only_into_the_exit() {
        let ms = Duration::from_millis;
        assert_eq!(Budget::Quarantine.rest(), ms(55_500));
        assert_eq!(Budget::Container.rest(), ms(45_500));
        assert_eq!(Budget::Ready.rest(), ms(10_000));
        assert_eq!(READINESS_BOUND - Budget::Quarantine.rest(), ms(4_500));
        // The longest refusing 6b: every child times out and its reap runs
        // the full loop (inspect x2 + verb x3 = five children).
        let refusing_6b = super::super::container::WORST_CASE + REAP * 5;
        assert_eq!(REAP, ms(10_240));
        assert_eq!(refusing_6b, ms(86_700));
        // Admitted at the last instant 6b may start, the refusing tail ends
        // this far past the deadline; nothing is notified (the attempt is
        // BLOCKED) and the loop's expiry exit runs on the next tick.
        let latest_6b_start = READINESS_BOUND - Budget::Container.rest();
        assert_eq!(latest_6b_start + refusing_6b - READINESS_BOUND, ms(41_200));
        // The watchdog: one synchronous success path fits between feeds;
        // the worst refusing attempt (5 + 6b, all reaps, the quarantine
        // child's blocking reap not bounded) does not. Reported, not
        // relaxed: it ends in the manager's watchdog restart.
        use super::super::watchdog::{FEED_INTERVAL, WATCHDOG};
        assert!(FEED_INTERVAL + Budget::Quarantine.rest() < WATCHDOG);
        assert!(FEED_INTERVAL + quarantine::BOUND + refusing_6b > WATCHDOG);
    }

    /// D11 item 5's proof, and why it is a report: the 6c spine alone is
    /// 52 s, so 6b + 6c + 7 + 8 cannot fit the 60 s bound.
    #[test]
    fn the_custody_spine_does_not_fit() {
        let ms = Duration::from_millis;
        assert_eq!(SPINE, ms(52_000));
        let with_spine = Budget::Quarantine.rest() + SPINE;
        assert_eq!(with_spine, ms(107_500));
        assert!(with_spine > READINESS_BOUND);
        // Even without step 5 and step 8's children, 6b + 6c is 87.5 s.
        assert_eq!(super::super::container::WORST_CASE + SPINE, ms(87_500));
        // What 6c may take inside the bound today: 4.5 s, i.e. two windows.
        let room = READINESS_BOUND - Budget::Quarantine.rest();
        assert_eq!(room, ms(4_500));
        assert_eq!(room.as_millis() / 2_000, 2);
    }

    #[test]
    fn enrollment_wait_is_still_a_ready_service() {
        // Guard BLOCKED at enrollment_required after attest: READY was sent,
        // the document is supervised, and `check` accepts it.
        use super::super::super::guard_link::{GuardProgress, GuardStep};
        let condition = status::guard_condition(
            GuardProgress::Blocked {
                step: GuardStep::Operation,
                reason: StatusReason::EnrollmentRequired,
            },
            true,
        );
        assert_eq!(status_line(condition), "blocked enrollment_required");
        let identity = status::tests::identity();
        let clock = status::tests::CLOCK;
        let doc = status::document(
            &identity,
            &status::exit_rows(&status::tests::config()),
            condition,
            clock,
        )
        .unwrap();
        assert!(supervised_now(
            &doc,
            clock.realtime + 1.,
            &identity.boot_id,
            &identity.deployment
        ));
    }
}
