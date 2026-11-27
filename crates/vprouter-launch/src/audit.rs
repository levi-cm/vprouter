#![forbid(unsafe_code)]
//! Audit functions over PUBLIC receipts.
//!
//! This module holds what used to be `transport.rs`'s `ObservationAudit`,
//! `ReadyPublication`, `lease_health` and `ready_with_executors`, lifted out so
//! that the operational continuation (`attachment/operational/running.rs`) and
//! the lab `GuardTransport` call the SAME code with the same ordering rules.
//!
//! The structural evidence itself comes through [`Structure`], never from this
//! module directly. That seam exists for one reason: runtime-plan.md §1
//! ("Activation") requires the operational parent to stay
//! `secret_boundary::pristine()` for life, because `vprouter_native_role`
//! preflight refuses to fork a confined role from a tainted process. A
//! `NativeNetwork::observe_with_wireguard` on a namespace that holds WireGuard
//! issues a GetDevice and taints the caller permanently (native.rs
//! `device_reply`: the boundary is marked BEFORE the request, so even a failed
//! or discarded reply taints). The product implementation therefore reads only
//! WP-D's secret-free path - `observe_public` plus a `PublicWireguard` projected
//! inside a confined one-shot child - while the privileged `ActiveLinks` dumps
//! stay behind the lab implementation.
//!
//! [`ActiveAudit`] enforces that structurally rather than by convention: it
//! records `pristine()` at construction and refuses any observation that
//! changed it. An audit that taints a pristine parent is a failed audit, so
//! Ready can never be reached through a tainting observation.
use super::{
    Error, LaunchSpec, Result, kernel,
    owned::{Identity, OwnedNamespaces, Transaction},
    producer::ProducerGroup,
};
use std::os::fd::AsFd;
use vprouter_netfilter::{Enforcement, Policy, Stage};
use vprouter_network::Plan;

/// Local guard authority, or the independent host-audit peer of a remote owner.
pub(super) enum AuditAuthority {
    Local,
    Remote(super::owner::HostAuditClient),
}
/// Host-scope evidence with a fixed lifetime. Local evidence is valid for
/// exactly two seconds; a remote receipt carries its own peer-set window.
#[derive(Clone)]
pub(super) enum HostEvidence {
    Local(f64),
    Remote(super::owner::HostAuditReceipt),
}
impl HostEvidence {
    pub(super) fn checked_at(&self) -> f64 {
        match self {
            Self::Local(at) => *at,
            Self::Remote(receipt) => receipt.checked_at(),
        }
    }
    pub(super) fn expires_at(&self) -> f64 {
        match self {
            Self::Local(at) => *at + 2.,
            Self::Remote(receipt) => receipt.expires_at(),
        }
    }
}
impl AuditAuthority {
    pub(super) fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }
    pub(super) fn expiry(
        &self,
        transaction: &Transaction,
        spec: &LaunchSpec,
        binding: vprouter_core::health::Binding,
        lifecycle: &str,
        scopes: [(Policy, std::os::fd::BorrowedFd<'_>); 3],
    ) -> Result<super::expiry::Executors> {
        match self {
            Self::Local => {
                super::expiry::Executors::spawn(transaction, spec, binding, lifecycle, scopes)
            }
            Self::Remote(client) => super::expiry::Executors::spawn_remote(
                transaction,
                spec,
                binding,
                lifecycle,
                scopes,
                client,
            ),
        }
    }
    pub(super) fn begin(&self, spec: &LaunchSpec) -> Result<HostEvidence> {
        match self {
            Self::Local => Ok(HostEvidence::Local(vprouter_core::health::boot_seconds())),
            Self::Remote(client) => Ok(HostEvidence::Remote(client.audit(spec)?)),
        }
    }
    pub(super) fn check(&self, evidence: &HostEvidence, spec: &LaunchSpec) -> Result<()> {
        match (self, evidence) {
            (Self::Remote(client), HostEvidence::Remote(receipt)) => client.check(spec, receipt),
            (Self::Local, HostEvidence::Local(at)) => {
                let now = vprouter_core::health::boot_seconds();
                if !at.is_finite() || !now.is_finite() || *at < 0. || now < *at || now >= *at + 2. {
                    Err(Error::Deadline)
                } else {
                    Ok(())
                }
            }
            _ => Err(Error::OwnershipMismatch),
        }
    }
}

/// Private proof minted only AFTER native Ready and independent lease readback.
/// It binds exact snapshot bytes and the original executor deadline.
#[derive(Clone)]
pub(super) struct ReadyPublication {
    digest: String,
    expires_at: f64,
}
impl ReadyPublication {
    pub(super) fn expires_at(&self) -> f64 {
        self.expires_at
    }
    pub(super) fn check_time(&self) -> Result<()> {
        let now = vprouter_core::health::boot_seconds();
        if !self.expires_at.is_finite() || !now.is_finite() || now >= self.expires_at {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
    pub(super) fn check(&self, snapshot: &vprouter_core::health::Snapshot) -> Result<()> {
        self.check_time()?;
        if snapshot.state != vprouter_core::state::HealthState::Ready
            || vprouter_core::health::boot_seconds() >= self.expires_at
            || vprouter_worker::bootstrap::digest(
                &serde_json::to_vec(snapshot).map_err(|_| Error::DescriptorPolicy)?,
            ) != self.digest
        {
            return Err(Error::DescriptorPolicy);
        }
        Ok(())
    }
}

/// The three-scope structural evidence seam.
///
/// Object safe on purpose: [`ActiveAudit`] stays one concrete type with one
/// lifetime, so `Handoff` and the operational continuation do not have to carry
/// a type parameter for an implementation detail of where dumps come from.
pub(super) trait Structure {
    /// HOST, TRANSPORT and DATA namespace identities, for the policy readback.
    /// These come from the chain's ownership record, never from a live dump.
    fn namespace_identities(&self) -> Result<[(u64, u64); 3]>;
    /// The host veth, transport veth and DATA WireGuard ifindex, as the
    /// ownership record has them. Read back against the durable journal, so a
    /// renumbered or substituted link fails the audit before any observation.
    fn link_indices(&self) -> Result<(u32, u32, u32)>;
    /// Full three-scope structural audit: every link, address, route and rule
    /// of TRANSPORT and DATA plus the host baseline and owned additions.
    fn audit(&mut self) -> Result<()>;
    /// Pin the actual daemon shape, optionally binding a public identity
    /// declaration (the operational pin).
    fn pin(&mut self, declaration: Option<vprouter_network::DaemonDeclaration>) -> Result<Shape>;
    /// Re-audit the pinned shape.
    fn verify(&mut self, shape: &Shape) -> Result<()>;
    /// Fresh structural evidence: `(checked_at, handshake_age_seconds)`. The
    /// handshake age is bounded by the 180 s contract inside the implementation.
    fn health(&mut self, shape: &Shape) -> Result<(f64, f64)>;
}

/// A pinned daemon shape. The variants exist because the privileged pin and the
/// secret-free pin are produced by different code paths; both are public facts.
pub(super) enum Shape {
    /// Privileged `ActiveLinks::pin_daemon_*` receipt (lab only: those methods
    /// dump with `observe_with_wireguard` and taint their caller).
    Links(vprouter_network::DaemonLinks),
}
impl Shape {
    pub(super) fn links(&self) -> Result<&vprouter_network::DaemonLinks> {
        match self {
            Self::Links(links) => Ok(links),
        }
    }
}

/// Privileged structural evidence from the retained `ActiveLinks`.
///
/// Every method here reaches `NativeNetwork::observe_with_wireguard`, so it
/// taints its process for life and may only be used from a process that will
/// never fork a confined role: the lab `GuardTransport`, which has already
/// tainted itself in `activate`. [`ActiveAudit`] refuses it in a pristine
/// parent, which is exactly the production refusal.
pub(super) struct LinksStructure<'g> {
    authority: &'g AuditAuthority,
    host: &'g mut vprouter_network::NativeNetwork,
    transport: &'g mut vprouter_network::NativeNetwork,
    data: &'g mut vprouter_network::NativeNetwork,
    active: &'g vprouter_network::ActiveLinks,
}
impl<'g> LinksStructure<'g> {
    pub(super) fn new(
        authority: &'g AuditAuthority,
        host: &'g mut vprouter_network::NativeNetwork,
        transport: &'g mut vprouter_network::NativeNetwork,
        data: &'g mut vprouter_network::NativeNetwork,
        active: &'g vprouter_network::ActiveLinks,
    ) -> Self {
        Self {
            authority,
            host,
            transport,
            data,
            active,
        }
    }
}
impl Structure for LinksStructure<'_> {
    fn namespace_identities(&self) -> Result<[(u64, u64); 3]> {
        Ok([
            self.host.namespace_identity(),
            self.transport.namespace_identity(),
            self.data.namespace_identity(),
        ])
    }
    fn link_indices(&self) -> Result<(u32, u32, u32)> {
        Ok(self.active.indices())
    }
    fn audit(&mut self) -> Result<()> {
        network(
            "three_scope_structure",
            if self.authority.is_local() {
                self.active.audit(self.host, self.transport, self.data)
            } else {
                self.active
                    .audit_namespaces(self.host, self.transport, self.data)
            },
        )
    }
    fn pin(&mut self, declaration: Option<vprouter_network::DaemonDeclaration>) -> Result<Shape> {
        let links = network(
            "pin_actual_daemon_shape",
            match (self.authority.is_local(), declaration) {
                (true, None) => {
                    self.active
                        .pin_daemon_metadata(self.host, self.transport, self.data)
                }
                (true, Some(declaration)) => self.active.pin_operational_metadata(
                    self.host,
                    self.transport,
                    self.data,
                    declaration,
                ),
                (false, declaration) => self.active.pin_daemon_namespaces(
                    self.host,
                    self.transport,
                    self.data,
                    declaration,
                ),
            },
        )?;
        Ok(Shape::Links(links))
    }
    fn verify(&mut self, shape: &Shape) -> Result<()> {
        let daemon = shape.links()?;
        network(
            "audit_actual_daemon_shape",
            if self.authority.is_local() {
                self.active
                    .audit_daemon_metadata(self.host, self.transport, self.data, daemon)
            } else {
                self.active
                    .audit_daemon_namespaces(self.host, self.transport, self.data, daemon)
            },
        )
    }
    fn health(&mut self, shape: &Shape) -> Result<(f64, f64)> {
        let daemon = shape.links()?;
        network(
            "operational_structure",
            if self.authority.is_local() {
                self.active
                    .audit_daemon_health(self.host, self.transport, self.data, daemon)
            } else {
                self.active.audit_daemon_namespace_health(
                    self.host,
                    self.transport,
                    self.data,
                    daemon,
                )
            },
        )
    }
}

/// Secret-free structural evidence over the A4 receipt (`BoundLinks`) and the
/// confined DATA observer (`ObservedData`).
///
/// This is the product O1/O3 grammar. Every read it makes is on WP-D's
/// secret-free path - `observe_metadata` for HOST and TRANSPORT, and for DATA
/// an observer read plus one bounded `WireguardObserver` sample plus a second
/// read, joined by `PublicSnapshot::with_observed_wireguard` - so a parent
/// that audits through it stays `pristine()` and can still fork the confined
/// roles every later sample needs. There is no GetDevice behind any of these
/// calls: `BoundLinks` holds the A4 baseline and the plan, and the identity
/// check is `Plan::check_public_wireguard`, which has no socket to use.
///
/// `samples` is the only knob: an audit joins one DATA observation, a daemon
/// pin needs two agreeing ones so a transitional shape cannot become the
/// retained baseline.
pub(super) struct BoundStructure<'g> {
    authority: &'g AuditAuthority,
    host: &'g mut vprouter_network::NativeNetwork,
    transport: &'g mut vprouter_network::NativeNetwork,
    observed: &'g mut vprouter_network::ObservedData,
    bound: &'g vprouter_network::BoundLinks,
}
impl<'g> BoundStructure<'g> {
    pub(super) fn new(
        authority: &'g AuditAuthority,
        host: &'g mut vprouter_network::NativeNetwork,
        transport: &'g mut vprouter_network::NativeNetwork,
        observed: &'g mut vprouter_network::ObservedData,
        bound: &'g vprouter_network::BoundLinks,
    ) -> Self {
        Self {
            authority,
            host,
            transport,
            observed,
            bound,
        }
    }
    /// One evidence set. A remote owner proves HOST through its independent
    /// host-audit peer, so the local host model is not re-audited here; the
    /// local authority audits all three scopes.
    fn evidence(
        &mut self,
        stage: &'static str,
        samples: usize,
    ) -> Result<vprouter_network::PublicEvidence> {
        let host = self.authority.is_local().then_some(&mut *self.host);
        network(
            stage,
            self.bound
                .observe(host, self.transport, self.observed, samples),
        )
    }
}
impl Structure for BoundStructure<'_> {
    fn namespace_identities(&self) -> Result<[(u64, u64); 3]> {
        Ok(self.bound.namespaces())
    }
    fn link_indices(&self) -> Result<(u32, u32, u32)> {
        Ok(self.bound.indices())
    }
    fn audit(&mut self) -> Result<()> {
        let evidence = self.evidence("three_scope_structure", 1)?;
        network(
            "three_scope_structure",
            self.bound.audit_observed(&evidence).map(|_| ()),
        )
    }
    fn pin(&mut self, declaration: Option<vprouter_network::DaemonDeclaration>) -> Result<Shape> {
        let evidence = self.evidence("pin_actual_daemon_shape", 2)?;
        let links = network(
            "pin_actual_daemon_shape",
            self.bound.pin_daemon_observed(&evidence, declaration),
        )?;
        Ok(Shape::Links(links))
    }
    fn verify(&mut self, shape: &Shape) -> Result<()> {
        let daemon = shape.links()?;
        let evidence = self.evidence("audit_actual_daemon_shape", 1)?;
        network(
            "audit_actual_daemon_shape",
            self.bound
                .audit_daemon_observed(&evidence, daemon)
                .map(|_| ()),
        )
    }
    fn health(&mut self, shape: &Shape) -> Result<(f64, f64)> {
        let daemon = shape.links()?;
        let evidence = self.evidence("operational_structure", 1)?;
        network(
            "operational_structure",
            self.bound.audit_daemon_observed_health(&evidence, daemon),
        )
    }
}

/// Secret-free structural evidence from the activation continuation's public
/// receipts (`attachment/operational/activation.rs` A4/A5).
///
/// `ActivatedOwner::reaudit` re-runs the A5 seam, which is contractually
/// secret-free (`kernel/activation.rs`: "Must stay secret-free: never
/// `NativeNetwork::observe()` on DATA" - its product wiring is `observe_public`
/// plus `PublicWireguard`). What reaches this process is a digest over the
/// public observation of all three scopes, an observation timestamp, and the
/// audited `PublicEvidence` together with the socket-free `PublicBaseline`
/// that A4 bound - public facts only, nothing that could taint the parent and
/// no socket, host model or key.
///
/// Holding that pair is not a verdict. Every method below re-judges the
/// freshly collected evidence against the baseline in THIS process, with the
/// same grammar [`BoundStructure`] uses: `audit_observed` before a daemon
/// exists, `pin_daemon_observed` over two agreeing shapes to pin one, and
/// `audit_daemon_observed`/`audit_daemon_observed_health` afterwards. On top
/// of that it keeps two fences `BoundStructure` has no need for: the A5 digest
/// must not have changed, and the observation must be under two seconds old.
type Activated<D> = super::attachment::operational::activation::ActivatedOwner<D>;

enum StructuralOwner<'g, D: super::attachment::operational::activation::Driver> {
    Borrowed(&'g mut Activated<D>),
    Owned(Activated<D>),
}
impl<D: super::attachment::operational::activation::Driver> std::ops::Deref
    for StructuralOwner<'_, D>
{
    type Target = Activated<D>;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Owned(owner) => owner,
        }
    }
}
impl<D: super::attachment::operational::activation::Driver> std::ops::DerefMut
    for StructuralOwner<'_, D>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Owned(owner) => owner,
        }
    }
}

pub(super) struct PublicStructure<'g, D: super::attachment::operational::activation::Driver> {
    owner: StructuralOwner<'g, D>,
    /// The A5 digest this audit is bound to. Structural drift is a digest
    /// change, so a re-audit that hashes differently is a refusal, not a new
    /// baseline.
    accepted: [u8; 32],
}
impl<'g, D: super::attachment::operational::activation::Driver> PublicStructure<'g, D> {
    /// Bind to the owner's last accepted A5 audit.
    pub(super) fn new(owner: &'g mut Activated<D>) -> Result<Self> {
        Self::with_owner(StructuralOwner::Borrowed(owner))
    }
    fn with_owner(owner: StructuralOwner<'g, D>) -> Result<Self> {
        if !vprouter_core::secret_boundary::pristine() {
            // A tainted parent cannot be the operational parent at all: it can
            // no longer fork the confined roles every later sample needs.
            return Err(Error::OwnershipMismatch);
        }
        let accepted = owner.audit().map_err(|e| e.launch())?.digest();
        Ok(Self { owner, accepted })
    }
    /// One fresh secret-free audit, bound to the accepted A5 digest and to a
    /// two-second observation window (the same window host evidence gets).
    fn fresh(&mut self) -> Result<kernel::activation::PublicAudit> {
        let audit = self.owner.reaudit().map_err(|e| e.launch())?;
        let now = vprouter_core::health::boot_seconds();
        let at = audit.observed_at();
        if audit.digest() != self.accepted {
            return Err(Error::NetworkOperation);
        }
        if !at.is_finite() || !now.is_finite() || at < 0. || now < at || now >= at + 2. {
            return Err(Error::Deadline);
        }
        if !vprouter_core::secret_boundary::pristine() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(audit)
    }
    /// The fresh evidence and the baseline that must accept it.
    ///
    /// A fake driver's `PublicAudit::lab` carries neither: it has no plan, no
    /// namespace and no observation to project, so it can never pin, verify or
    /// health-check a daemon shape. That is a typed refusal, not a bypass -
    /// falling back to the privileged `pin_daemon_metadata` would issue a
    /// GetDevice and taint the operational parent for life, ending every later
    /// confined sample.
    fn observed(&mut self) -> Result<kernel::activation::PublicAudit> {
        let audit = self.fresh()?;
        if audit.public().is_none() {
            return Err(Error::LaunchUnavailable);
        }
        Ok(audit)
    }
}
impl<D: super::attachment::operational::activation::Driver> Structure for PublicStructure<'_, D> {
    fn namespace_identities(&self) -> Result<[(u64, u64); 3]> {
        let receipts = self.owner.receipts().map_err(|e| e.launch())?;
        Ok(receipts.namespaces.map(|i| (i.dev, i.ino)))
    }
    fn link_indices(&self) -> Result<(u32, u32, u32)> {
        let [host, transport, data] = self.owner.receipts().map_err(|e| e.launch())?.links;
        Ok((host, transport, data))
    }
    /// O1: the three-scope bootstrap audit, re-judged here.
    ///
    /// A fake driver's audit carries no observation to re-judge, so for it the
    /// digest, the window and the taint fence in `fresh` are the whole verdict.
    fn audit(&mut self) -> Result<()> {
        let audit = self.fresh()?;
        match audit.public() {
            Some(public) => network(
                "three_scope_structure",
                public
                    .baseline()
                    .audit_observed(public.evidence())
                    .map(|_| ()),
            ),
            None => Ok(()),
        }
    }
    fn pin(&mut self, declaration: Option<vprouter_network::DaemonDeclaration>) -> Result<Shape> {
        let audit = self.observed()?;
        let public = audit.public().ok_or(Error::LaunchUnavailable)?;
        // Two agreeing DATA observations from ONE collection: `audit_public`
        // always samples `MAX_EVIDENCE_SAMPLES`, so a transitional shape
        // cannot become the retained daemon baseline.
        let links = network(
            "pin_actual_daemon_shape",
            public
                .baseline()
                .pin_daemon_observed(public.evidence(), declaration),
        )?;
        Ok(Shape::Links(links))
    }
    fn verify(&mut self, shape: &Shape) -> Result<()> {
        let daemon = shape.links()?;
        let audit = self.observed()?;
        let public = audit.public().ok_or(Error::LaunchUnavailable)?;
        network(
            "audit_actual_daemon_shape",
            public
                .baseline()
                .audit_daemon_observed(public.evidence(), daemon)
                .map(|_| ()),
        )
    }
    fn health(&mut self, shape: &Shape) -> Result<(f64, f64)> {
        let daemon = shape.links()?;
        let audit = self.observed()?;
        let public = audit.public().ok_or(Error::LaunchUnavailable)?;
        network(
            "operational_structure",
            public
                .baseline()
                .audit_daemon_observed_health(public.evidence(), daemon),
        )
    }
}

enum AuditEnforcement<'g> {
    Borrowed(&'g mut Enforcement),
    Owned {
        enforcement: Box<Enforcement>,
        creator: u32,
    },
}
impl std::ops::Deref for AuditEnforcement<'_> {
    type Target = Enforcement;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(enforcement) => enforcement,
            Self::Owned { enforcement, .. } => enforcement,
        }
    }
}
impl std::ops::DerefMut for AuditEnforcement<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Borrowed(enforcement) => enforcement,
            Self::Owned { enforcement, .. } => enforcement,
        }
    }
}

/// An audit bound to live three-scope enforcement and one structural source.
///
/// Every mutating method keeps the original ordering rule: the whole body runs
/// inside a closure and ANY failure drives the three scopes back to Offline
/// before the error is returned. A caller never sees a failed audit with a
/// permit still installed.
pub(super) struct ActiveAudit<'g> {
    authority: &'g AuditAuthority,
    spec: &'g LaunchSpec,
    producer: &'g ProducerGroup,
    transaction: &'g Transaction,
    namespaces: &'g OwnedNamespaces,
    structural_host: Option<HostEvidence>,
    structure: Box<dyn Structure + 'g>,
    enforcement: AuditEnforcement<'g>,
    plan: &'g Plan,
    stage: Stage,
    /// `pristine()` as of construction. Not a permission: a refusal fence. An
    /// observation that flips this parent from pristine to tainted has broken
    /// the activation contract, so the audit fails even if the dump succeeded.
    pristine: bool,
}
impl<'g> ActiveAudit<'g> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        structure: Box<dyn Structure + 'g>,
        enforcement: &'g mut Enforcement,
        plan: &'g Plan,
        stage: Stage,
    ) -> Self {
        Self::with_enforcement(
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            structure,
            AuditEnforcement::Borrowed(enforcement),
            plan,
            stage,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_enforcement(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        structure: Box<dyn Structure + 'g>,
        enforcement: AuditEnforcement<'g>,
        plan: &'g Plan,
        stage: Stage,
    ) -> Self {
        Self {
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            structural_host: None,
            structure,
            enforcement,
            plan,
            stage,
            pristine: vprouter_core::secret_boundary::pristine(),
        }
    }
    /// Privileged lab construction over the retained `ActiveLinks`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn over_links(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        host: &'g mut vprouter_network::NativeNetwork,
        transport: &'g mut vprouter_network::NativeNetwork,
        data: &'g mut vprouter_network::NativeNetwork,
        enforcement: &'g mut Enforcement,
        active: &'g vprouter_network::ActiveLinks,
        plan: &'g Plan,
        stage: Stage,
    ) -> Self {
        Self::new(
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            Box::new(LinksStructure::new(
                authority, host, transport, data, active,
            )),
            enforcement,
            plan,
            stage,
        )
    }
    /// Secret-free construction over the A4 receipt and the DATA observer.
    ///
    /// This is the product structural source for O1-O5: the caller holds
    /// `BoundLinks` plus the `ObservedData` A5 adopted, and never a keyed DATA
    /// handle, so it keeps the audit on WP-D's secret-free path for life.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn over_bound(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        host: &'g mut vprouter_network::NativeNetwork,
        transport: &'g mut vprouter_network::NativeNetwork,
        observed: &'g mut vprouter_network::ObservedData,
        enforcement: &'g mut Enforcement,
        bound: &'g vprouter_network::BoundLinks,
        plan: &'g Plan,
        stage: Stage,
    ) -> Self {
        Self::new(
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            Box::new(BoundStructure::new(
                authority, host, transport, observed, bound,
            )),
            enforcement,
            plan,
            stage,
        )
    }
    /// Secret-free construction over the activation continuation's receipts.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn over_receipts<D>(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        owner: &'g mut super::attachment::operational::activation::ActivatedOwner<D>,
        enforcement: &'g mut Enforcement,
        plan: &'g Plan,
        stage: Stage,
    ) -> Result<Self>
    where
        D: super::attachment::operational::activation::Driver,
    {
        let structure = PublicStructure::new(owner)?;
        Ok(Self::new(
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            Box::new(structure),
            enforcement,
            plan,
            stage,
        ))
    }
    /// Own the original A5 continuation and A6 enforcement for the handoff.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn over_owned_receipts<D>(
        authority: &'g AuditAuthority,
        spec: &'g LaunchSpec,
        producer: &'g ProducerGroup,
        transaction: &'g Transaction,
        namespaces: &'g OwnedNamespaces,
        owner: Activated<D>,
        mut enforcement: Enforcement,
        plan: &'g Plan,
    ) -> Result<Self>
    where
        D: super::attachment::operational::activation::Driver,
    {
        let structure = match PublicStructure::with_owner(StructuralOwner::Owned(owner)) {
            Ok(structure) => structure,
            Err(error) => {
                enforcement.offline().map_err(|_| Error::NetworkPolicy)?;
                return Err(error);
            }
        };
        Ok(Self::with_enforcement(
            authority,
            spec,
            producer,
            transaction,
            namespaces,
            Box::new(structure),
            AuditEnforcement::Owned {
                enforcement: Box::new(enforcement),
                creator: std::process::id(),
            },
            plan,
            Stage::Bootstrap,
        ))
    }

    pub(super) fn stage(&self) -> Stage {
        self.stage
    }
    pub(super) fn verify_rebound_inputs(
        &mut self,
        spec: &LaunchSpec,
        producer: &ProducerGroup,
        transaction: &Transaction,
        namespaces: &OwnedNamespaces,
        plan: &Plan,
    ) -> Result<()> {
        if !std::ptr::eq(self.spec, spec)
            || !std::ptr::eq(self.producer, producer)
            || !std::ptr::eq(self.transaction, transaction)
            || !std::ptr::eq(self.namespaces, namespaces)
            || !std::ptr::eq(self.plan, plan)
            || self.authority.is_local()
            || transaction.inspection_client(spec)?.is_none()
            || self.stage != Stage::Bootstrap
        {
            return Err(Error::OwnershipMismatch);
        }
        self.audit_stage(Stage::Bootstrap)
    }
    /// The taint fence. Called around every structural observation.
    fn fence(&self) -> Result<()> {
        if self.pristine && !vprouter_core::secret_boundary::pristine() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    fn observe(&mut self, f: impl FnOnce(&mut dyn Structure) -> Result<()>) -> Result<()> {
        self.fence()?;
        let result = f(self.structure.as_mut());
        self.fence()?;
        result
    }
    fn host_evidence(&self) -> Result<&HostEvidence> {
        let evidence = self
            .structural_host
            .as_ref()
            .ok_or(Error::OwnershipMismatch)?;
        self.authority.check(evidence, self.spec)?;
        Ok(evidence)
    }
    fn policy_at(&mut self, stage: Stage) -> Result<()> {
        let [host, transport, data] = self.structure.namespace_identities()?;
        self.enforcement
            .verify(
                self.plan.ownership_alias(),
                self.plan.endpoint(),
                host,
                transport,
                data,
                stage,
            )
            .map_err(|_| Error::NetworkPolicy)
    }
    fn policy(&mut self) -> Result<()> {
        let stage = self.stage;
        self.policy_at(stage)
    }
    #[cfg(test)]
    pub(super) fn assert_offline(&mut self) -> Result<()> {
        self.policy_at(Stage::Offline)
    }
    /// Lab-only: bind fresh host evidence so a publication check can run
    /// without the preceding structural read that normally mints it.
    #[cfg(test)]
    pub(super) fn lab_begin_host_evidence(&mut self) -> Result<()> {
        self.structural_host = Some(self.authority.begin(self.spec)?);
        Ok(())
    }
    /// The stage this audit last drove, re-read through the retained
    /// namespace sockets behind the taint fence. A stage that does not read
    /// back is not a stage, so this never reports a remembered transition.
    pub(super) fn verified_stage(&mut self) -> Result<Stage> {
        self.fence()?;
        self.policy()?;
        Ok(self.stage)
    }
    pub(super) fn offline(&mut self) -> Result<()> {
        self.enforcement
            .offline()
            .map_err(|_| Error::NetworkPolicy)?;
        self.stage = Stage::Offline;
        self.policy()
    }
    pub(super) fn offline_for_stop(&mut self, deadline: std::time::Instant) -> Result<()> {
        self.fence()?;
        let namespaces = self.structure.namespace_identities()?;
        self.enforcement
            .offline_until(deadline)
            .map_err(super::handoff::stop_policy_error)?;
        self.enforcement
            .verify_offline_until(
                self.plan.ownership_alias(),
                self.plan.endpoint(),
                namespaces,
                deadline,
            )
            .map_err(super::handoff::stop_policy_error)?;
        self.stage = Stage::Offline;
        Ok(())
    }
    /// Report only the policy read back through retained namespace sockets.
    /// The serializable receipt itself grants no policy transition authority.
    pub(super) fn policy_receipt(
        &mut self,
        binding: &vprouter_core::health::Binding,
    ) -> Result<vprouter_worker::operation::PolicyReceipt> {
        self.policy()?;
        use vprouter_worker::operation::{PolicyReceipt, PolicyState};
        let state = match self.stage {
            Stage::Offline => PolicyState::Offline,
            Stage::Bootstrap => PolicyState::Bootstrap,
            Stage::Ready => PolicyState::Ready,
        };
        Ok(PolicyReceipt {
            binding: binding.clone(),
            state,
        })
    }
    pub(super) fn expiry(
        &self,
        binding: vprouter_core::health::Binding,
        lifecycle: &str,
    ) -> Result<super::expiry::Executors> {
        let host = kernel::network()?;
        let _inventory = super::inventory::Registration::owned(&[host.as_fd()])?;
        let [h, t, d] = self.enforcement.terminal_policies();
        self.authority.expiry(
            self.transaction,
            self.spec,
            binding,
            lifecycle,
            [
                (h, host.as_fd()),
                (t, self.namespaces.transport.as_fd()),
                (d, self.namespaces.data.as_fd()),
            ],
        )
    }
    pub(super) fn apply_health(
        &mut self,
        executors: &mut super::expiry::Executors,
        snapshot: &vprouter_core::health::Snapshot,
    ) -> Result<()> {
        use vprouter_worker::operation::PolicyState;
        let state = PolicyState::publication(snapshot);
        let (transaction, spec) = (self.transaction, self.spec);
        let result = (|| {
            executors.check(transaction, spec)?;
            if state == PolicyState::Ready {
                self.host_evidence()?;
                let mut lease = executors.ready(transaction, spec)?;
                lease.check()?;
                self.host_evidence()?;
                if self.stage != Stage::Ready {
                    self.enforcement.ready().map_err(|_| Error::NetworkPolicy)?;
                    self.stage = Stage::Ready;
                }
                self.policy()?;
                self.host_evidence()?;
                lease.check()?;
            } else if state == PolicyState::Bootstrap {
                self.enforcement
                    .bootstrap()
                    .map_err(|_| Error::NetworkPolicy)?;
                self.stage = Stage::Bootstrap;
                self.policy()?;
            } else {
                self.offline()?;
            }
            executors.check(transaction, spec)?;
            if state == PolicyState::Ready {
                self.host_evidence()?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.offline()?;
        }
        result
    }
    pub(super) fn ready_publication(
        &mut self,
        executors: &mut super::expiry::Executors,
        snapshot: &vprouter_core::health::Snapshot,
    ) -> Result<ReadyPublication> {
        if snapshot.state != vprouter_core::state::HealthState::Ready {
            return Err(Error::DescriptorPolicy);
        }
        let (transaction, spec) = (self.transaction, self.spec);
        self.apply_health(executors, snapshot)?;
        let mut lease = executors.ready(transaction, spec)?;
        lease.check()?;
        let proof = ReadyPublication {
            digest: vprouter_worker::bootstrap::digest(
                &serde_json::to_vec(snapshot).map_err(|_| Error::DescriptorPolicy)?,
            ),
            expires_at: lease.expires_at().min(self.host_evidence()?.expires_at()),
        };
        proof.check(snapshot)?;
        lease.check()?;
        Ok(proof)
    }
    pub(super) fn pin(&mut self) -> Result<Shape> {
        self.pin_inner(None)
    }
    pub(super) fn pin_operational(
        &mut self,
        declaration: vprouter_network::DaemonDeclaration,
    ) -> Result<Shape> {
        self.pin_inner(Some(declaration))
    }
    fn pin_inner(
        &mut self,
        declaration: Option<vprouter_network::DaemonDeclaration>,
    ) -> Result<Shape> {
        let result = (|| {
            let host_evidence = self.authority.begin(self.spec)?;
            self.policy()?;
            self.fence()?;
            let mut pinned = None;
            self.observe(|structure| {
                pinned = Some(structure.pin(declaration)?);
                Ok(())
            })?;
            let shape = pinned.ok_or(Error::Interrupted)?;
            self.policy()?;
            self.authority.check(&host_evidence, self.spec)?;
            Ok(shape)
        })();
        if result.is_err() {
            self.offline()?;
        }
        result
    }
    pub(super) fn structural(
        &mut self,
        shape: &Shape,
    ) -> Result<vprouter_worker::operation::StructuralEvidence> {
        let result = (|| {
            let host_evidence = self.authority.begin(self.spec)?;
            self.policy()?;
            let mut sample = None;
            self.observe(|structure| {
                sample = Some(structure.health(shape)?);
                Ok(())
            })?;
            let (checked_at, handshake_age) = sample.ok_or(Error::Interrupted)?;
            self.policy()?;
            self.authority.check(&host_evidence, self.spec)?;
            let checked_at = checked_at.min(host_evidence.checked_at());
            self.structural_host = Some(host_evidence);
            Ok(vprouter_worker::operation::StructuralEvidence {
                checked_at,
                handshake_age,
            })
        })();
        if result.is_err() {
            self.offline()?;
        }
        result
    }
    pub(super) fn verify(&mut self, shape: &Shape) -> Result<()> {
        let result = (|| {
            let host_evidence = self.authority.begin(self.spec)?;
            self.policy()?;
            self.authority.check(&host_evidence, self.spec)?;
            self.observe(|structure| structure.verify(shape))?;
            self.policy()?;
            self.authority.check(&host_evidence, self.spec)
        })();
        if result.is_err() {
            self.offline()?;
        }
        result
    }
    /// The full three-scope audit at the audit's current stage.
    pub(super) fn audit(&mut self) -> Result<()> {
        let stage = self.stage;
        self.audit_stage(stage)
    }
    pub(super) fn audit_stage(&mut self, stage: Stage) -> Result<()> {
        let result = (|| {
            let evidence = self.authority.begin(self.spec)?;
            // Retained producer and allocation authority first: an audit of a
            // shape whose ownership record no longer verifies is not evidence.
            let [host, _, _] = self.structure.namespace_identities()?;
            let indices = self.structure.link_indices()?;
            self.producer.verify(self.transaction, self.spec)?;
            self.transaction.verify_links(
                self.spec,
                self.namespaces,
                Identity {
                    dev: host.0,
                    ino: host.1,
                },
                indices,
            )?;
            self.observe(|structure| structure.audit())?;
            self.policy_at(stage)?;
            self.authority.check(&evidence, self.spec)
        })();
        if result.is_err() {
            self.enforcement
                .offline()
                .map_err(|_| Error::NetworkPolicy)?;
            self.stage = Stage::Offline;
        }
        result
    }
}

impl Drop for ActiveAudit<'_> {
    fn drop(&mut self) {
        if self.stage != Stage::Offline
            && let AuditEnforcement::Owned {
                enforcement,
                creator,
            } = &mut self.enforcement
            && *creator == std::process::id()
        {
            let _ = enforcement.offline();
        }
    }
}

/// Health publication under an executor lease. Lifted verbatim from
/// `GuardTransport::lease_health` so the lab and the operational continuation
/// share one implementation: Blocked quarantines FIRST and only health/control
/// bootstrap is restored, and that restoration requires a fresh producer check.
pub(super) fn lease_health(
    audit: &mut ActiveAudit<'_>,
    executors: &mut super::expiry::Executors,
    message: &vprouter_core::health::HealthMessage,
) -> Result<()> {
    let (transaction, spec, producer) = (audit.transaction, audit.spec, audit.producer);
    let blocked = message
        .snapshot
        .as_ref()
        .is_some_and(|s| s.state == vprouter_core::state::HealthState::Blocked);
    if blocked {
        // Ordinary provider failure is recoverable within the ORIGINAL
        // lifetime. Quarantine first; restore only health/control bootstrap.
        audit
            .enforcement
            .offline()
            .map_err(|_| Error::NetworkPolicy)?;
        audit.stage = Stage::Offline;
    }
    let result = executors.health(transaction, spec, message);
    if result.is_err() {
        audit
            .enforcement
            .offline()
            .map_err(|_| Error::NetworkPolicy)?;
        audit.stage = Stage::Offline;
    } else if blocked {
        producer.verify(transaction, spec)?;
        audit
            .enforcement
            .bootstrap()
            .map_err(|_| Error::NetworkPolicy)?;
        audit.stage = Stage::Bootstrap;
    }
    result
}

/// Native Ready behind registered executors. Lifted verbatim from
/// `GuardTransport::ready_with_executors`; the order is the contract:
///
/// host evidence -> full audit -> host check -> `ReadyLease` -> lease check ->
/// host check -> `Enforcement::ready` -> lease check -> Ready readback ->
/// lease check -> host check. Any failure quarantines before returning.
pub(super) fn ready_with_executors(
    audit: &mut ActiveAudit<'_>,
    executors: &mut super::expiry::Executors,
) -> Result<()> {
    let (transaction, spec) = (audit.transaction, audit.spec);
    let result = (|| {
        let evidence = audit.authority.begin(spec)?;
        audit.audit()?;
        audit.authority.check(&evidence, spec)?;
        let mut lease = executors.ready(transaction, spec)?;
        lease.check()?;
        audit.authority.check(&evidence, spec)?;
        audit
            .enforcement
            .ready()
            .map_err(|_| Error::NetworkPolicy)?;
        audit.stage = Stage::Ready;
        lease.check()?;
        audit.audit_stage(Stage::Ready)?;
        lease.check()?;
        audit.authority.check(&evidence, spec)
    })();
    if result.is_err() {
        audit
            .enforcement
            .offline()
            .map_err(|_| Error::NetworkPolicy)?;
        audit.stage = Stage::Offline;
    }
    result
}

fn network<T>(stage: &'static str, result: vprouter_network::Result<T>) -> Result<T> {
    result.map_err(|e| {
        #[cfg(test)]
        eprintln!("LAB_NATIVE_FAILURE stage={stage} reason={e}");
        #[cfg(not(test))]
        let _ = (stage, e);
        Error::NetworkOperation
    })
}

#[cfg(test)]
mod tests;
