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
//!   `Registered` acks before anything can reach Ready. An UNENROLLED bundle
//!   installs none, and cannot: see [`Native::executors`].
//! * **O3** `launch_daemon` -> `discover_daemon` -> `pin_daemon`, with
//!   `DaemonConfiguration::PreservedEnrollment` or, without enrollment,
//!   `Unenrolled`.
//! * **O4** `launch_monitor` as the operational monitor under an
//!   `AuthorizedEnrollment`. An unenrolled ladder never gets here: it PARKS
//!   after O3 at BLOCKED `enrollment_required` with its `Unenrolled` daemon
//!   alive (integrator D2), waiting for the guard to run the confined
//!   enrollment role over [`PendingOperation::unenrolled`].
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
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use vprouter_core::{
    health::{Binding, Snapshot, boot_seconds},
    state::VerificationResult,
    status_document::{Field, Phase, StatusReason},
};
use vprouter_netfilter::Enforcement;

/// How often a parked ladder re-proves what it is holding: the existing
/// provider cadence (`vprouter_core::state::PROVIDER_CADENCE_SECONDS`, 5 s),
/// reused rather than invented, so a park introduces no new timing budget.
const PARK_CADENCE: f64 = vprouter_core::state::PROVIDER_CADENCE_SECONDS as f64;
/// Deadline for the one LocalAPI connect a park performs. The same five
/// seconds `Handoff::discover_daemon` already allows for reaching this exact
/// socket, and by park time O3 has already connected to it once.
const PARK_CONNECT: Duration = Duration::from_secs(5);

/// Host-scope inputs the operational continuation needs and `ActivatedOwner`
/// does not carry.
///
/// This is the seam WP-H's `owner.rs` fills in. The activation continuation
/// hands over namespace identities, link indices and a public audit digest, but
/// `Handoff::prepare` additionally requires the retained admission pointer,
/// producer group, journal transaction, owned namespaces and the network
/// `Plan`. None of those are derivable from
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
    /// Terminal for an UNENROLLED ladder (integrator D2): O1 and O3 ran, the
    /// `Unenrolled` daemon is alive in DATA, and the exit is parked at BLOCKED
    /// `enrollment_required`. `poll` refuses from here on without latching
    /// anything, `unenrolled()` is `Some`, and `service_parked()` does the
    /// bounded per-tick work. There is no step after this one: enrollment
    /// produces a durable `Document` and the owner starts a FRESH lifecycle,
    /// which takes the `PreservedEnrollment` path instead.
    Parked,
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
    /// Both move into the audit at O1. Before O1 this handle owns Offline.
    owner: Option<ActivatedOwner<D>>,
    enforcement: Option<Enforcement>,
    bundle: Option<OperationalBundle<'g>>,
    programs: Option<&'g ReviewedBundle>,
    enrolled: bool,
    handoff: Option<Handoff<'g>>,
    daemon_child: Option<kernel::Child>,
    daemon: Option<LiveDaemon<'g>>,
    daemon_stop_failure: Option<Error>,
    monitor: Option<kernel::Child>,
    publisher: Option<Publisher>,
    phase: Phase,
    reason: Option<StatusReason>,
    /// Boot seconds of the last completed [`Native::service`] turn, for the
    /// park cadence. Never a deadline: a park has no expiry, and nothing it
    /// holds can become Ready.
    serviced_at: f64,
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
            let offline = if let Some(handoff) = &mut self.handoff {
                handoff.enter_offline()
            } else if let Some(enforcement) = &mut self.enforcement {
                enforcement.offline().map_err(|_| Error::NetworkPolicy)
            } else {
                Ok(())
            };
            if offline.is_err() {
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
    /// Take enforcement from the activated owner once, then consume the
    /// slot. The O1 audit owns both pieces with no self-reference.
    pub(crate) fn new(
        owner: &mut Option<ActivatedOwner<D>>,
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
        let enforcement = owner
            .as_mut()
            .ok_or(Error::Interrupted)?
            .take_enforcement()
            .map_err(|error| error.launch())?;
        let owner = owner.take().ok_or(Error::Interrupted)?;
        Ok(Self {
            native: Some(Box::new(Native {
                creator: std::process::id(),
                step: Step::Prepare,
                binding,
                owner: Some(owner),
                enforcement: Some(enforcement),
                bundle: Some(bundle),
                programs: None,
                enrolled,
                handoff: None,
                daemon_child: None,
                daemon: None,
                daemon_stop_failure: None,
                monitor: None,
                publisher: None,
                phase: Phase::Starting,
                reason: Some(StatusReason::ActivationPending),
                serviced_at: 0.,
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
    /// `PendingOperation`: dropping it stops the daemon.
    ///
    /// Both descriptors are BORROWED from this pin, so the lifetime is the
    /// enforcement: the enrollment role's context cannot outlive the daemon it
    /// was built from, and neither descriptor is ever duplicated out. `None`
    /// for anything that is not a live park - a different step, a latched
    /// failure, a foreign process, a remotely inspected daemon, or a stream
    /// that no longer peers to the pinned process - because an absent
    /// enrollment context is the honest answer and a stale one is not.
    pub(crate) fn unenrolled(&self) -> Option<UnenrolledDaemon<'_>> {
        let n = self.native.as_ref()?;
        if n.creator != std::process::id() || n.failure.is_some() || n.step != Step::Parked {
            return None;
        }
        let daemon = n.daemon.as_ref()?;
        Some(UnenrolledDaemon {
            localapi: daemon.localapi().ok()?,
            data: daemon.data_namespace().ok()?,
        })
    }
    /// FROZEN wave-3 contract (integrator): one bounded, nonblocking service
    /// turn for a ladder parked at `enrollment_required`. WP-Q calls it on
    /// every guard engine tick while parked.
    ///
    /// Bounded means bounded: at most one `/proc` and descriptor re-proof of
    /// the pinned daemon plus one three-scope stage readback, and only once
    /// per [`PARK_CADENCE`]; in between it is a clock read and a return. It
    /// relaxes nothing, because it has nothing to relax - a parked ladder
    /// holds no lease, no watchdog and no heartbeat contract, and the cadence
    /// it does use is the existing 5 s provider cadence, not a new budget.
    ///
    /// A failure here quarantines and latches like any other ladder failure:
    /// if the park cannot be KEPT, the exit does not get to stay parked.
    pub(crate) fn service_parked(&mut self) -> Result<()> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        n.require_creator()?;
        if let Some(error) = n.failure {
            return Err(error);
        }
        if n.step != Step::Parked {
            return Err(Error::DescriptorPolicy);
        }
        match n.service() {
            Ok(()) => Ok(()),
            Err(error) => Err(n.fail(error)),
        }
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
            // Parked, NOT failed: nothing is latched and nothing is
            // quarantined, so the `Unenrolled` daemon stays alive and
            // `unenrolled()` stays `Some` for as long as the guard retains
            // this handle. The refusal is the ladder saying it cannot go on
            // without an enrollment, which is exactly what the guard parks on.
            Step::Parked => return Err(Error::DescriptorPolicy),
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
    /// inside `OperationalExit::step`, under a live lease. A parked ladder is
    /// therefore not merely "not Ready" - with no `Executors` behind it there
    /// is no `ReadyLease` to take and no Ready to publish, and every
    /// observation field stays `not_tested`.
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
        let enforcement = self.enforcement.take().ok_or(Error::Interrupted)?;
        let audit = ActiveAudit::over_owned_receipts(
            bundle.authority,
            &bundle.admission.spec,
            bundle.producer,
            bundle.transaction,
            bundle.namespaces,
            owner,
            enforcement,
            bundle.plan,
        )?;
        let handoff = Handoff::prepare_rebound(
            bundle.admission,
            bundle.producer,
            bundle.transaction,
            bundle.namespaces,
            bundle.plan,
            bundle.resolver,
            programs,
            audit,
            self.binding.clone(),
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
            // INTEGRATOR D2, "whatever O2 means without enrollment": it means
            // NO executors, and that is the stronger answer, not the weaker
            // one.
            //
            // 1. The executors exist to expire a Ready stage back to Offline.
            //    `Enforcement::ready` is reachable only through a `ReadyLease`
            //    that borrows an `Executors` set, so with none installed Ready
            //    is not representable at all - there is no Ready for them to
            //    bound. The fail-closed property an unenrolled exit needs is
            //    already held, structurally: A2/A3/A4 proved three-scope
            //    Offline and then DATA at exactly lo + the WireGuard link, O1
            //    put the three scopes at Bootstrap, and nothing below ever
            //    advertises, because O4's monitor is what advertises and an
            //    unenrolled ladder never launches it.
            // 2. Installing them anyway would manufacture an obligation the
            //    park cannot honour. An executor set is a lease clock, and a
            //    lease must be renewed: `gate::MAX_RENEWALS` is 256 at a 1.5 s
            //    renewal window, so `service_parked` would exhaust the set in
            //    minutes and quarantine a perfectly healthy parked exit for
            //    the sole reason that nobody had typed an auth key yet. A park
            //    waits for a human; it must not carry a human-scale deadline.
            // 3. `Handoff::install_executors` refuses without enrollment
            //    anyway (`handoff.rs`), because the lease clock is derived
            //    from the health binding of an enrolled exit. Forcing it would
            //    mean weakening that refusal.
            self.step = Step::Daemon;
            return Ok(());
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
        self.daemon_child = Some(handoff.launch_daemon(programs)?);
        let child = self.daemon_child.as_ref().ok_or(Error::Interrupted)?;
        let pid = handoff.discover_daemon(child)?;
        let daemon = handoff.pin_daemon(programs, child, pid)?;
        self.daemon = Some(daemon);
        if !self.enrolled {
            return self.park();
        }
        self.phase = Phase::Supervised;
        self.reason = Some(StatusReason::ProviderUnverified);
        self.step = Step::Monitor;
        Ok(())
    }
    /// Park an unenrolled ladder after O3 (integrator D2).
    ///
    /// O3 has already launched, discovered, pinned and VERIFIED an
    /// `Unenrolled` daemon - `pin_daemon` bound its shape through
    /// `ActiveAudit::pin()` and re-audited it through `verify_daemon`, which is
    /// the same proof an enrolled ladder gets minus the enrollment's
    /// `DaemonDeclaration`. What is left is to open the one thing the confined
    /// enrollment role needs and cannot open for itself (this parent holds the
    /// container root descriptor; the role holds nothing), and then to publish
    /// the refusal.
    ///
    /// No publisher is spawned. The publisher is O4's, it exists to carry
    /// worker evidence, and a parked exit has no worker and no evidence: the
    /// guard reports BLOCKED `enrollment_required` through its own link.
    fn park(&mut self) -> Result<()> {
        let programs = self.programs.ok_or(Error::Interrupted)?;
        let daemon = self.daemon.as_mut().ok_or(Error::Interrupted)?;
        daemon.open_localapi(programs, Instant::now() + PARK_CONNECT)?;
        let now = boot_seconds();
        if !now.is_finite() || now < 0. {
            return Err(Error::Deadline);
        }
        self.serviced_at = now;
        self.phase = Phase::Blocked;
        self.reason = Some(StatusReason::EnrollmentRequired);
        self.step = Step::Parked;
        Ok(())
    }
    /// One bounded park service turn. See
    /// [`PendingOperation::service_parked`].
    ///
    /// Due or not, this never relaxes anything and never extends anything: the
    /// cadence only decides whether the re-proof runs on THIS tick. When it
    /// does run it is the full pin re-proof - the daemon child is still live,
    /// the pinned chain, confinement, executable, root, `Unenrolled`
    /// configuration bytes and DATA namespace all still verify, the retained
    /// LocalAPI stream still peers to the pinned process (folded into
    /// `revalidate` by `daemon.rs`) - plus a three-scope stage readback, which
    /// must still read back as Bootstrap. Not Ready, which a park cannot
    /// reach, and not Offline, which would mean the park had already lost its
    /// own quarantine and must not be published as a healthy park.
    fn service(&mut self) -> Result<()> {
        let now = boot_seconds();
        if !now.is_finite() || now < 0. || now < self.serviced_at {
            return Err(Error::Deadline);
        }
        if now - self.serviced_at < PARK_CADENCE {
            return Ok(());
        }
        let programs = self.programs.ok_or(Error::Interrupted)?;
        self.daemon_child
            .as_ref()
            .ok_or(Error::Interrupted)?
            .require_live()?;
        self.daemon
            .as_mut()
            .ok_or(Error::Interrupted)?
            .revalidate(programs)?;
        if self
            .handoff
            .as_mut()
            .ok_or(Error::Interrupted)?
            .operational_phase()?
            != Phase::Supervised
        {
            return Err(Error::NetworkPolicy);
        }
        self.serviced_at = now;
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

/// The ladder's four stop verbs: `STOP_ORDER` minus the container stage, which
/// belongs to the guard. Separate file, because the stop half is its own
/// algorithm with its own budget (WP-Q request R1).
pub(crate) mod stop;

#[cfg(test)]
mod tests;
