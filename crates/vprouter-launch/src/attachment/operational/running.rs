#![forbid(unsafe_code)]
#![allow(dead_code)]
//! The operational continuation: O1-O5 (runtime-plan.md §1 "Operation").
//!
//! [`PendingOperation`] takes custody of an [`ActivatedOwner`] slot and walks
//! the fixed ladder exactly once:
//!
//! * **O1** `Handoff::prepare` over an [`ActiveAudit`] built from the owner's
//!   PUBLIC activation receipts, never from an `ActiveLinks` dump: a dump
//!   issues a WireGuard GetDevice and taints this process permanently, after
//!   which `vprouter_native_role` preflight refuses every confined fork the
//!   exit still needs (`audit.rs` module docs).
//! * **O2** install the three independent expiry executors and prove their
//!   `Registered` acks before anything can reach Ready.
//! * **O3** `launch_daemon` -> `discover_daemon` -> `pin_daemon`.
//! * **O4** `launch_monitor` as the operational monitor under an
//!   `AuthorizedEnrollment`; without enrollment the daemon configuration is
//!   `Unenrolled` and the exit is BLOCKED `enrollment_required`.
//! * **O5** the `serve_operational` session loop, where Ready is reachable only
//!   through a `ReadyLease` plus a lease recheck after `Enforcement::ready`.
//!
//! House style, as the rest of `attachment/**`: a one-pointer handle whose
//! `Drop` quarantines and retains custody instead of releasing anything, a
//! `creator` process-id guard on every method, and typed errors only.
//!
//! Failure at any step drives the three scopes back to Offline and latches the
//! failure. There is no path from Offline back to Bootstrap inside one
//! lifecycle: recovery needs a fresh lifecycle (a new `Executors` set with a
//! new lease clock), which this handle cannot mint.
use super::super::super::{
    Admission, Error, Result,
    audit::{ActiveAudit, AuditAuthority},
    daemon::LiveDaemon,
    enrollment::AuthorizedEnrollment,
    handoff::Handoff,
    kernel,
    owned::{OwnedNamespaces, Transaction},
    producer::ProducerGroup,
    programs::ReviewedBundle,
    publisher::Publisher,
};
use super::activation::{ActivatedOwner, Driver};
use std::net::Ipv4Addr;
use vprouter_core::{
    health::{Binding, Snapshot, boot_seconds},
    state::VerificationResult,
    status_document::{Field, Phase, StatusReason},
};
use vprouter_netfilter::{Enforcement, Stage};

/// Host-scope inputs the operational continuation needs and `ActivatedOwner`
/// does not carry.
///
/// This is the seam WP-H's `owner.rs` fills in. The activation continuation
/// hands over namespace identities, link indices and a public audit digest, but
/// `Handoff::prepare` additionally requires the retained admission pointer,
/// producer group, journal transaction, owned namespaces, the live three-scope
/// `Enforcement` and the network `Plan`. None of those are derivable from
/// `ActivatedOwner`, and none of them may be re-opened here: re-deriving
/// authority in the operational parent is exactly the duplication the custody
/// chain exists to prevent.
pub(crate) struct OperationalBundle<'g> {
    pub(crate) admission: &'g Admission,
    pub(crate) programs: &'g ReviewedBundle,
    pub(crate) producer: &'g ProducerGroup,
    pub(crate) transaction: &'g Transaction,
    pub(crate) namespaces: &'g OwnedNamespaces,
    pub(crate) authority: &'g AuditAuthority,
    pub(crate) enforcement: &'g mut Enforcement,
    pub(crate) plan: &'g vprouter_network::Plan,
    pub(crate) resolver: Ipv4Addr,
    /// Absent means the exit cannot become operational: the daemon
    /// configuration is `Unenrolled` and O2 publishes BLOCKED
    /// `enrollment_required` instead of installing executors.
    pub(crate) enrollment: Option<AuthorizedEnrollment>,
}

/// The fixed ladder. Each value names the step that runs NEXT.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Step {
    /// O1 `Handoff::prepare` over the public audit.
    Prepare,
    /// O2 three registered expiry executors.
    Executors,
    /// O3 launch, discover and pin the daemon.
    Daemon,
    /// O4 the operational monitor and its publisher.
    Monitor,
    /// O5 reached: the ladder is complete and `OperationalExit` serves.
    Serve,
}

/// Public per-exit publication input. Every field maps 1:1 onto WP-I's
/// `status_document::ExitStatus`, and every one is either
/// `{value, verified_at_boot}` for an observation made in THIS boot or
/// `not_tested`. There is deliberately no way to express "assumed", "cached"
/// or "carried over from the previous boot": a field that was not verified in
/// the current boot must not be written at all.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ExitPublication {
    pub(crate) phase: Phase,
    pub(crate) reason: Option<StatusReason>,
    pub(crate) online: Field<bool>,
    pub(crate) server: Field<String>,
    pub(crate) egress_ipv4: Field<Ipv4Addr>,
    pub(crate) node_id: Field<String>,
    pub(crate) handshake_age_seconds: Field<f64>,
    pub(crate) dns_guard: Field<bool>,
    pub(crate) ipv6_blocked: Field<bool>,
    pub(crate) quarantine_installed: Field<bool>,
    pub(crate) enrolled: Field<bool>,
}
impl ExitPublication {
    /// An honest all-unknown row: what the exit publishes before any worker
    /// evidence exists, and after any failure.
    pub(crate) fn untested(phase: Phase, reason: Option<StatusReason>) -> Self {
        Self {
            phase,
            reason,
            online: Field::not_tested(),
            server: Field::not_tested(),
            egress_ipv4: Field::not_tested(),
            node_id: Field::not_tested(),
            handshake_age_seconds: Field::not_tested(),
            dns_guard: Field::not_tested(),
            ipv6_blocked: Field::not_tested(),
            quarantine_installed: Field::not_tested(),
            enrolled: Field::not_tested(),
        }
    }
    /// True when no field claims a value. The tests use this to prove that a
    /// failed step publishes nothing it did not verify.
    pub(crate) fn fully_untested(&self) -> bool {
        self.online.is_not_tested()
            && self.server.is_not_tested()
            && self.egress_ipv4.is_not_tested()
            && self.node_id.is_not_tested()
            && self.handshake_age_seconds.is_not_tested()
            && self.dns_guard.is_not_tested()
            && self.ipv6_blocked.is_not_tested()
            && self.quarantine_installed.is_not_tested()
            && self.enrolled.is_not_tested()
    }
}

/// `VerificationResult` -> `Field<bool>`: only a check actually executed in
/// this boot becomes a value. `NotTested` must never become `false`, because a
/// guard that was never run is not a guard that was observed to fail.
fn guard_field(result: VerificationResult, verified_at: Option<f64>) -> Field<bool> {
    match (result, verified_at) {
        (VerificationResult::Verified, Some(at)) => Field::verified(true, at),
        (VerificationResult::Failed, Some(at)) => Field::verified(false, at),
        _ => Field::not_tested(),
    }
}

/// Map one worker snapshot plus the guard's own facts onto the publication.
///
/// `quarantine_installed` and `enrolled` are NOT worker claims: they are what
/// this parent verified itself (three registered expiry executors, and an
/// `AuthorizedEnrollment` behind the daemon's `PreservedEnrollment`
/// configuration). A worker cannot assert either about its own containment.
fn publication(
    snapshot: &Snapshot,
    phase: Phase,
    reason: Option<StatusReason>,
    quarantine_installed: Field<bool>,
    enrolled: Field<bool>,
) -> ExitPublication {
    let mut row = ExitPublication::untested(phase, reason);
    row.quarantine_installed = quarantine_installed;
    row.enrolled = enrolled;
    let Some(evidence) = snapshot.evidence.as_ref() else {
        return row;
    };
    // `verified_at` is the worker's egress verification instant. Without it
    // there is no verified observation in this boot, whatever else is claimed.
    if let Some(verified_at) = evidence.verified_at {
        row.online = Field::verified(evidence.online, verified_at);
        if let Some(server) = evidence.server.clone() {
            row.server = Field::verified(server, verified_at);
        }
        if let Some(egress) = evidence.egress {
            row.egress_ipv4 = Field::verified(egress, verified_at);
        }
        if let Some(node) = evidence.node_id.clone() {
            row.node_id = Field::verified(node, verified_at);
        }
        row.dns_guard = guard_field(evidence.dns, Some(verified_at));
        row.ipv6_blocked = guard_field(evidence.ipv6, Some(verified_at));
    }
    // The handshake age is structural evidence on its own instant, bounded by
    // the same 180 s contract WP-I's validator enforces. An out-of-range age is
    // not clamped into range: it is dropped, because a clamped number would
    // read as a verified observation that nobody made.
    if let Some(age) = evidence.handshake_age_seconds
        && age.is_finite()
        && (0. ..=180.).contains(&age)
    {
        row.handshake_age_seconds = Field::verified(age, evidence.structural_at);
    }
    row
}

struct Native<'g, D: Driver> {
    creator: u32,
    step: Step,
    binding: Binding,
    /// Taken by O1 and moved into the audit. The slot stays on the caller's
    /// stack, so `ActivatedOwner`'s own `Drop` keeps retaining the activation
    /// chain while this handle retains only the operational children.
    owner: Option<&'g mut ActivatedOwner<D>>,
    bundle: Option<OperationalBundle<'g>>,
    programs: Option<&'g ReviewedBundle>,
    enrolled: bool,
    handoff: Option<Handoff<'g>>,
    daemon_child: Option<kernel::Child>,
    daemon: Option<LiveDaemon<'g>>,
    monitor: Option<kernel::Child>,
    publisher: Option<Publisher>,
    phase: Phase,
    reason: Option<StatusReason>,
    /// Latched: the ladder is one-shot and never restarts in this lifecycle.
    failure: Option<Error>,
    offline_entered: bool,
    sessions: u64,
    #[cfg(test)]
    anchor: std::rc::Rc<()>,
}
impl<D: Driver> Native<'_, D> {
    fn require_creator(&self) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    /// Quarantine first, then latch. Offline is attempted exactly once; if it
    /// cannot be restored the lifecycle is drifted and every resource stays
    /// retained for the parent to report, never released.
    fn fail(&mut self, error: Error) -> Error {
        if self.creator != std::process::id() {
            return error;
        }
        let mut latched = error;
        if !self.offline_entered {
            self.offline_entered = true;
            if let Some(handoff) = &mut self.handoff
                && handoff.enter_offline().is_err()
            {
                latched = Error::NetworkPolicy;
            }
        }
        self.failure.get_or_insert(latched);
        self.phase = Phase::Failed;
        if self.reason.is_none() {
            self.reason = Some(StatusReason::GuardUnavailable);
        }
        self.failure.unwrap_or(latched)
    }
}

/// One-pointer continuation handle. `size_of` is exactly one pointer, enforced
/// by `attachment.rs`'s
/// `continuation_handles_do_not_inline_the_retained_owner_chain`.
/// FROZEN wave-3 contract (integrator): what the enrollment role needs from a
/// parked `Unenrolled` ladder. Both descriptors are borrowed from the retained
/// handoff; neither is ever duplicated out of it.
pub(crate) struct UnenrolledDaemon<'a> {
    /// The connected, peer-checked LocalAPI stream of the `Unenrolled`
    /// tailscaled (`EnrollmentContext::localapi`).
    pub(crate) localapi: std::os::fd::BorrowedFd<'a>,
    /// The DATA network namespace (`Placement::DataNamespace`).
    pub(crate) data: std::os::fd::BorrowedFd<'a>,
}

pub(crate) struct PendingOperation<'g, D: Driver = super::activation::Product> {
    native: Option<Box<Native<'g, D>>>,
}
/// Reached only once O1-O4 have all completed. Holds the same bundle.
pub(crate) struct OperationalExit<'g, D: Driver = super::activation::Product> {
    native: Option<Box<Native<'g, D>>>,
}

impl<'g, D: Driver> PendingOperation<'g, D> {
    /// Take custody of an activated owner slot.
    ///
    /// The slot is BORROWED, not emptied: `OperationalExit` must hold a
    /// `Handoff<'g>` whose audit reads the owner's receipts, so taking the
    /// owner by value would make this handle self-referential. Splitting
    /// custody this way keeps both `Drop`s honest - `ActivatedOwner` retains
    /// the activation chain, this handle retains the operational children.
    pub(crate) fn new(
        owner: &'g mut Option<ActivatedOwner<D>>,
        bundle: OperationalBundle<'g>,
        binding: Binding,
    ) -> Result<Self> {
        super::super::super::process::single_threaded()?;
        if !vprouter_core::secret_boundary::pristine() {
            // This parent forks confined roles for the lifetime of the exit.
            // A tainted process can never be that parent, and the taint has no
            // reset: refusing here is the only honest outcome.
            return Err(Error::OwnershipMismatch);
        }
        let enrolled = bundle.enrollment.is_some();
        let owner = owner.as_mut().ok_or(Error::Interrupted)?;
        Ok(Self {
            native: Some(Box::new(Native {
                creator: std::process::id(),
                step: Step::Prepare,
                binding,
                owner: Some(owner),
                bundle: Some(bundle),
                programs: None,
                enrolled,
                handoff: None,
                daemon_child: None,
                daemon: None,
                monitor: None,
                publisher: None,
                phase: Phase::Starting,
                reason: Some(StatusReason::ActivationPending),
                failure: None,
                offline_entered: false,
                sessions: 0,
                #[cfg(test)]
                anchor: std::rc::Rc::new(()),
            })),
        })
    }
    /// FROZEN wave-3 contract (integrator): `Some` only while this ladder is
    /// parked at BLOCKED `enrollment_required` with an `Unenrolled` daemon
    /// running in DATA (P55 WP7 step 3). While parked, `poll` keeps returning
    /// `Err(Error::DescriptorPolicy)` and the caller must RETAIN this
    /// `PendingOperation`: dropping it stops the daemon. WP-R owns the body;
    /// WP-Q only calls it to build the `EnrollmentContext`. Until WP-R lands
    /// it is always `None`.
    pub(crate) fn unenrolled(&self) -> Option<UnenrolledDaemon<'_>> {
        None
    }
    /// FROZEN wave-3 contract (integrator): one bounded, nonblocking service
    /// turn for a ladder parked at `enrollment_required` (whatever the parked
    /// daemon and any installed executors need on their cadence). WP-Q calls
    /// it on every guard engine tick while parked; WP-R owns the body. It
    /// never relaxes a timing constant.
    pub(crate) fn service_parked(&mut self) -> Result<()> {
        Ok(())
    }
    /// Advance the ladder by exactly one step. `Ok(Some(..))` only once O1-O4
    /// have all completed; any failure quarantines and latches first.
    pub(crate) fn poll(&mut self) -> Result<Option<OperationalExit<'g, D>>> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        if let Some(error) = n.failure {
            return Err(error);
        }
        let result = match n.step {
            Step::Prepare => n.prepare(),
            Step::Executors => n.executors(),
            Step::Daemon => n.daemon(),
            Step::Monitor => n.monitor(),
            Step::Serve => {
                return Ok(Some(OperationalExit {
                    native: self.native.take(),
                }));
            }
        };
        match result {
            Ok(()) => Ok(None),
            Err(error) => Err(n.fail(error)),
        }
    }
    /// What this exit may publish right now. Never Ready: Ready exists only
    /// inside `OperationalExit::step`, under a live lease.
    pub(crate) fn publication(&self) -> Result<ExitPublication> {
        let n = self.native.as_ref().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        Ok(ExitPublication::untested(n.phase, n.reason))
    }
    pub(crate) fn step(&self) -> Result<Step> {
        let n = self.native.as_ref().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        Ok(n.step)
    }
    #[cfg(test)]
    pub(crate) fn lab_anchor(&self) -> Result<std::rc::Weak<()>> {
        Ok(std::rc::Rc::downgrade(
            &self.native.as_ref().ok_or(Error::Interrupted)?.anchor,
        ))
    }
}

impl<'g, D: Driver> Native<'g, D> {
    /// O1: one audit over PUBLIC receipts, then the bootstrap handoff.
    fn prepare(&mut self) -> Result<()> {
        let bundle = self.bundle.take().ok_or(Error::Interrupted)?;
        let owner = self.owner.take().ok_or(Error::Interrupted)?;
        let programs = bundle.programs;
        let audit = ActiveAudit::over_receipts(
            bundle.authority,
            &bundle.admission.spec,
            bundle.producer,
            bundle.transaction,
            bundle.namespaces,
            owner,
            bundle.enforcement,
            bundle.plan,
            Stage::Bootstrap,
        )?;
        let handoff = Handoff::prepare(
            bundle.admission,
            bundle.producer,
            bundle.transaction,
            bundle.namespaces,
            bundle.plan,
            bundle.resolver,
            programs,
            audit,
            Some(self.binding.clone()),
            bundle.enrollment,
        )?;
        self.programs = Some(programs);
        self.handoff = Some(handoff);
        self.phase = Phase::Starting;
        self.reason = Some(StatusReason::SupervisionUnverified);
        self.step = Step::Executors;
        Ok(())
    }
    /// O2: three registered expiry executors before any Ready is representable.
    ///
    /// `Handoff::install_executors` blocks on each scope's `Ack::Registered`
    /// and records the executor in the journal BEFORE trusting the ack, so the
    /// ordering "Registered acks before any Ready" is structural here: after
    /// this step `Enforcement::ready` is reachable only through a `ReadyLease`,
    /// which borrows these same `Executors`.
    fn executors(&mut self) -> Result<()> {
        if !self.enrolled {
            // No enrollment: the daemon configuration will be `Unenrolled` and
            // there is nothing to supervise into Ready. Publish the refusal
            // rather than a generic guard failure.
            self.phase = Phase::Blocked;
            self.reason = Some(StatusReason::EnrollmentRequired);
            return Err(Error::DescriptorPolicy);
        }
        let handoff = self.handoff.as_mut().ok_or(Error::Interrupted)?;
        handoff.install_executors()?;
        if !handoff.executors_registered() {
            return Err(Error::Interrupted);
        }
        self.phase = Phase::Supervised;
        self.reason = Some(StatusReason::ActivationPending);
        self.step = Step::Daemon;
        Ok(())
    }
    /// O3: launch, discover and pin the daemon.
    fn daemon(&mut self) -> Result<()> {
        let programs = self.programs.ok_or(Error::Interrupted)?;
        let handoff = self.handoff.as_mut().ok_or(Error::Interrupted)?;
        let child = handoff.launch_daemon(programs)?;
        let pid = handoff.discover_daemon(&child)?;
        let daemon = handoff.pin_daemon(programs, &child, pid)?;
        self.daemon_child = Some(child);
        self.daemon = Some(daemon);
        self.phase = Phase::Supervised;
        self.reason = Some(StatusReason::ProviderUnverified);
        self.step = Step::Monitor;
        Ok(())
    }
    /// O4: the operational monitor under its authorized enrollment, plus the
    /// host publisher it reports through.
    fn monitor(&mut self) -> Result<()> {
        let programs = self.programs.ok_or(Error::Interrupted)?;
        self.publisher = Some(Publisher::spawn(self.binding.clone())?);
        let daemon = self.daemon.as_mut().ok_or(Error::Interrupted)?;
        let handoff = self.handoff.as_mut().ok_or(Error::Interrupted)?;
        self.monitor = Some(handoff.launch_monitor(programs, daemon)?);
        self.phase = Phase::Supervised;
        self.reason = Some(StatusReason::HandshakeIncomplete);
        self.step = Step::Serve;
        Ok(())
    }
}

impl<D: Driver> OperationalExit<'_, D> {
    /// One operational session.
    ///
    /// Ready is reachable only inside `serve_operational`: a `ReadyLease` is
    /// taken, `Enforcement::ready` runs, and the lease is rechecked afterwards.
    /// The phase returned here is not a claim about that path - it is the
    /// policy stage read back through the retained namespace sockets after the
    /// session, so a stage that does not read back is never published.
    ///
    /// A failure quarantines and latches. It never reopens Bootstrap: that
    /// needs a new lifecycle, which this handle cannot mint.
    pub(crate) fn step(&mut self) -> Result<Phase> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        if let Some(error) = n.failure {
            return Err(error);
        }
        let programs = n.programs.ok_or(Error::Interrupted)?;
        let result = (|| {
            let daemon = n.daemon.as_mut().ok_or(Error::Interrupted)?;
            let publisher = n.publisher.as_mut().ok_or(Error::Interrupted)?;
            let handoff = n.handoff.as_mut().ok_or(Error::Interrupted)?;
            handoff.serve_operational(programs, daemon, publisher)?;
            handoff.operational_phase()
        })();
        match result {
            Ok(phase) => {
                n.sessions += 1;
                n.phase = phase;
                n.reason = match phase {
                    Phase::Ready => None,
                    Phase::Blocked => Some(StatusReason::ProviderUnverified),
                    _ => Some(StatusReason::HandshakeIncomplete),
                };
                Ok(phase)
            }
            Err(error) => Err(n.fail(error)),
        }
    }
    /// The public publication for this exit, mapped 1:1 onto WP-I's per-exit
    /// fields. `snapshot` is the worker evidence this parent has just enforced;
    /// without one, every observation field stays `not_tested`.
    pub(crate) fn publication(&self, snapshot: Option<&Snapshot>) -> Result<ExitPublication> {
        let n = self.native.as_ref().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        let now = boot_seconds();
        if !now.is_finite() || now < 0. {
            return Err(Error::Deadline);
        }
        // Both of these are facts about THIS parent in THIS boot: three
        // registered executors, and an authorized enrollment behind the
        // daemon's `PreservedEnrollment` configuration.
        let quarantine = match &n.handoff {
            Some(handoff) if handoff.executors_registered() => Field::verified(true, now),
            _ => Field::not_tested(),
        };
        let enrolled = if n.enrolled && n.monitor.is_some() {
            Field::verified(true, now)
        } else {
            Field::not_tested()
        };
        let Some(snapshot) = snapshot else {
            let mut row = ExitPublication::untested(n.phase, n.reason);
            row.quarantine_installed = quarantine;
            row.enrolled = enrolled;
            return Ok(row);
        };
        Ok(publication(
            snapshot, n.phase, n.reason, quarantine, enrolled,
        ))
    }
    pub(crate) fn sessions(&self) -> Result<u64> {
        let n = self.native.as_ref().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        Ok(n.sessions)
    }
    /// Quarantine on demand (a supervisor stop), keeping every resource.
    pub(crate) fn enter_offline(&mut self) -> Result<()> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        n.reason = Some(StatusReason::Stopping);
        if n.fail(Error::Interrupted) == Error::NetworkPolicy {
            return Err(Error::NetworkPolicy);
        }
        Ok(())
    }
    pub(crate) fn publisher_poll(&mut self) -> Result<Option<u64>> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        n.publisher.as_mut().ok_or(Error::Interrupted)?.poll()
    }
}

impl<D: Driver> Drop for PendingOperation<'_, D> {
    fn drop(&mut self) {
        retain(self.native.take());
    }
}
impl<D: Driver> Drop for OperationalExit<'_, D> {
    fn drop(&mut self) {
        retain(self.native.take());
    }
}
/// Retention, not release.
///
/// A dropped operational handle quarantines the three scopes first, then lets
/// the bundle fall. Every child inside it is a `kernel::Child`, whose own
/// `Drop` moves the process into `kernel`'s retired-children queue (SIGKILL
/// plus a deferred reap through the kernel's own poll) rather than abandoning
/// it, so this module keeps no second retention queue: one owner per resource.
///
/// In a forked child the bundle is leaked deliberately. A fork copy shares
/// none of the creator's authority, and running these destructors there would
/// kill and reap the PARENT's daemon, monitor and publisher.
fn retain<D: Driver>(native: Option<Box<Native<'_, D>>>) {
    let Some(mut n) = native else {
        return;
    };
    if n.creator != std::process::id() {
        std::mem::forget(n);
        return;
    }
    n.fail(Error::Interrupted);
    drop(n);
}

#[cfg(test)]
mod tests;
