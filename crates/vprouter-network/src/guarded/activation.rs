//! P55 §1.3 A4: bound activation of the three DOWN resources held by the launch
//! custody chain. This is `activate_quarantined` without a `Profile`, without an
//! in-process `Enforcement`, and without any WireGuard GetDevice: every read is
//! `observe_metadata`, so the calling parent stays `secret_boundary::pristine()`.
//! The WireGuard public identity audit is A5: `BoundLinks::audit_public` over
//! `ObservedData`, a confined `WireguardObserver` sample, never GetDevice here.
use super::*;
use crate::{PublicWireguard, WireguardObserver};
use std::os::fd::BorrowedFd;

/// Independent three-scope Offline evidence. Product: the fixed netfilter_role
/// child (A2); tests: a fault-injecting fake. `verify_offline` must be a fresh
/// readback, never a cached verdict; `restore_offline` reinstalls quarantine on
/// every scope even when one scope fails.
pub trait OfflineWitness {
    fn verify_offline(&mut self, step: ActivationStep) -> Result<()>;
    fn restore_offline(&mut self) -> Result<()>;
}

/// Every A4 mutation, in kernel order. Each is preceded by `verify_offline`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActivationStep {
    Baseline,
    HostIpv6AutoconfNone,
    TransportIpv6AutoconfNone,
    DataIpv6AutoconfNone,
    HostAddress,
    TransportAddress,
    DataAddress,
    DataLoopbackUp,
    TransportLoopbackUp,
    DataWireguardUp,
    TransportVethUp,
    HostVethUp,
    HostPeerRoute,
    TransportHostRoute,
    TransportEndpointRoute,
    DataDefault,
    Final,
}
impl ActivationStep {
    pub const ALL: [Self; 17] = [
        Self::Baseline,
        Self::HostIpv6AutoconfNone,
        Self::TransportIpv6AutoconfNone,
        Self::DataIpv6AutoconfNone,
        Self::HostAddress,
        Self::TransportAddress,
        Self::DataAddress,
        Self::DataLoopbackUp,
        Self::TransportLoopbackUp,
        Self::DataWireguardUp,
        Self::TransportVethUp,
        Self::HostVethUp,
        Self::HostPeerRoute,
        Self::TransportHostRoute,
        Self::TransportEndpointRoute,
        Self::DataDefault,
        Self::Final,
    ];
    /// Stable fixed name, identical to the `activate_quarantined` step labels.
    pub fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::HostIpv6AutoconfNone => "host_ipv6_autoconf_none",
            Self::TransportIpv6AutoconfNone => "transport_ipv6_autoconf_none",
            Self::DataIpv6AutoconfNone => "data_ipv6_autoconf_none",
            Self::HostAddress => "host_address",
            Self::TransportAddress => "transport_address",
            Self::DataAddress => "data_address",
            Self::DataLoopbackUp => "data_loopback_up",
            Self::TransportLoopbackUp => "transport_loopback_up",
            Self::DataWireguardUp => "data_wg_up",
            Self::TransportVethUp => "transport_veth_up",
            Self::HostVethUp => "host_veth_up",
            Self::HostPeerRoute => "host_peer_route",
            Self::TransportHostRoute => "transport_host_route",
            Self::TransportEndpointRoute => "transport_endpoint_route",
            Self::DataDefault => "data_default",
            Self::Final => "final",
        }
    }
}

/// Borrowed chain receipts: the moved HOST veth end, the TRANSPORT veth end
/// and the WireGuard device moved TRANSPORT -> DATA. Borrowed, never consumed:
/// the launch receipts keep custody for retained cleanup on every outcome.
#[derive(Clone, Copy)]
pub struct BoundReceipts<'a> {
    pub host: &'a DownLink,
    pub transport: &'a DownLink,
    pub wireguard: &'a DownLink,
}

impl<'a> BoundReceipts<'a> {
    /// The chain's moved DOWN receipts, borrowed from the verified moves that
    /// keep custody of them. Same-plan pairing is checked again by A4.
    pub fn from_moves(
        veth: &'a crate::VerifiedVethHostMove,
        wireguard: &'a crate::VerifiedWireguardMove,
    ) -> Result<Self> {
        let (host, transport) = veth.down_links()?;
        Ok(Self {
            host,
            transport,
            wireguard: wireguard.down_link()?,
        })
    }
    /// (HOST, TRANSPORT, DATA) namespace identities and (host veth, transport
    /// veth, DATA WireGuard) indices: the facts journalled by A1.
    pub fn identities(&self) -> ([(u64, u64); 3], [u32; 3]) {
        (
            [
                self.host.namespace,
                self.transport.namespace,
                self.wireguard.namespace,
            ],
            [
                self.host.link.index,
                self.transport.link.index,
                self.wireguard.link.index,
            ],
        )
    }
}

/// The real three-scope Offline witness over retained netfilter enforcement:
/// `restore_offline` installs full quarantine on every scope (each attempted
/// even when another fails) and `verify_offline` is a fresh emergency-policy
/// readback of all three scopes bound to this plan and these namespaces.
pub struct EnforcementOffline<'a> {
    enforcement: &'a mut Enforcement,
    plan: crate::Plan,
    namespaces: [(u64, u64); 3],
}
impl<'a> EnforcementOffline<'a> {
    pub fn new(
        enforcement: &'a mut Enforcement,
        host: &NativeNetwork,
        transport: &NativeNetwork,
        data: &NativeNetwork,
    ) -> Result<Self> {
        if host.plan != transport.plan || host.plan != data.plan {
            return Err(Error::NamespaceUnverified);
        }
        Ok(Self {
            enforcement,
            plan: host.plan.clone(),
            namespaces: [host.namespace, transport.namespace, data.namespace],
        })
    }
}
impl OfflineWitness for EnforcementOffline<'_> {
    fn verify_offline(&mut self, _step: ActivationStep) -> Result<()> {
        let [h, t, d] = self.namespaces;
        self.enforcement
            .verify(
                self.plan.ownership_alias(),
                self.plan.endpoint(),
                h,
                t,
                d,
                Stage::Offline,
            )
            .map_err(|_| Error::Drifted)
    }
    fn restore_offline(&mut self) -> Result<()> {
        self.enforcement.offline().map_err(|_| Error::Drifted)?;
        self.verify_offline(ActivationStep::Baseline)
    }
}

/// Exact post-activation metadata shapes. No tokens, no readiness boolean, no
/// public constructor. WireGuard peer/key identity is NOT covered (A5).
pub struct BoundLinks {
    host: Link,
    transport: Link,
    wireguard: Link,
    namespaces: [(u64, u64); 3],
    host_authority: HostAuthority,
    transport_expected: Snapshot,
    data_expected: Snapshot,
    /// The plan all three scopes were proved to share by A4. Retained so the
    /// public grammar (`Plan::check_public_wireguard`, `bootstrap_structure`)
    /// can be applied to pre-joined evidence with no live socket in reach.
    plan: crate::Plan,
}
impl std::fmt::Debug for BoundLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundLinks")
            .field("indices", &self.indices())
            .finish_non_exhaustive()
    }
}
impl BoundLinks {
    /// (host veth, transport veth, data WireGuard) interface indices.
    pub fn indices(&self) -> (u32, u32, u32) {
        (self.host.index, self.transport.index, self.wireguard.index)
    }
    /// (host, transport, data) namespace identities.
    pub fn namespaces(&self) -> [(u64, u64); 3] {
        self.namespaces
    }
    /// Metadata-only exact audit of all three scopes. Never GetDevice.
    pub fn audit_metadata(
        &self,
        host: &mut NativeNetwork,
        transport: &mut NativeNetwork,
        data: &mut NativeNetwork,
    ) -> Result<()> {
        if [host.namespace, transport.namespace, data.namespace] != self.namespaces
            || host.plan != transport.plan
            || host.plan != data.plan
        {
            return Err(Error::NamespaceUnverified);
        }
        self.audit_host(host)?;
        exact(&metadata(transport)?, &self.transport_expected)?;
        exact(&metadata(data)?, &self.data_expected).map_err(|_| Error::DataDrift)
    }
    /// The exact host model, owned member included, by metadata only.
    pub fn audit_host(&self, host: &mut NativeNetwork) -> Result<()> {
        if host.namespace != self.namespaces[0] {
            return Err(Error::NamespaceUnverified);
        }
        self.host_authority.bind(host)?;
        let hs = metadata(host)?;
        let model = self
            .host_authority
            .model
            .try_borrow()
            .map_err(|_| Error::Interrupted)?;
        if model
            .members
            .get(host.plan.ownership_alias())
            .map(|m| &m.links[..])
            != Some(std::slice::from_ref(&self.host))
        {
            return Err(Error::Foreign);
        }
        exact(&hs, &model.expected(None, None)).map_err(|_| Error::HostDrift)
    }
    /// A5. Host model plus `audit_namespaces_public`.
    pub fn audit_public(
        &self,
        host: &mut NativeNetwork,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
    ) -> Result<PublicWireguard> {
        self.audit_observed(&self.observe(Some(host), transport, data, 1)?)
    }
    /// One operational-grade evidence set plus the socket-free baseline it is
    /// judged against, for a continuation that must keep auditing after
    /// `BoundLinks` itself is out of reach.
    ///
    /// This is a COLLECTION, not a verdict: it audits the live host model (the
    /// one fact no snapshot can carry) and binds the public DATA observer, and
    /// then hands back facts. The caller still has to accept them -
    /// [`PublicBaseline::audit_observed`] for the A4 bootstrap shape,
    /// [`PublicBaseline::audit_identity`] for the stage-independent part,
    /// [`PublicBaseline::pin_daemon_observed`] and the two
    /// `audit_daemon_observed*` verdicts for a daemon shape.
    ///
    /// Collected with [`MAX_EVIDENCE_SAMPLES`] DATA observations instead of
    /// one, so the same set is admissible to
    /// [`PublicBaseline::pin_daemon_observed`], which must see two agreeing
    /// shapes before a transitional one can become a retained baseline. The
    /// second sample is one more bounded confined child: it issues no
    /// GetDevice in this process and so cannot taint it either.
    pub fn observe_public_evidence(
        &self,
        host: &mut NativeNetwork,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
    ) -> Result<(PublicEvidence, PublicBaseline)> {
        let evidence = self.observe(Some(host), transport, data, MAX_EVIDENCE_SAMPLES)?;
        Ok((evidence, self.public_baseline()))
    }
    /// The socket-free, authority-free public projection of this A4 baseline
    /// (see [`PublicBaseline`]). Clones public facts only; it moves no custody
    /// and hands out no socket, host model or key.
    pub fn public_baseline(&self) -> PublicBaseline {
        PublicBaseline {
            wireguard: self.wireguard.clone(),
            namespaces: self.namespaces,
            transport_expected: self.transport_expected.clone(),
            data_expected: self.data_expected.clone(),
            plan: self.plan.clone(),
        }
    }
    /// A5, namespace scopes only (does NOT prove the host). Transport by
    /// metadata; DATA by observer read + one bounded confined sample + read,
    /// joined, then exact shape, bootstrap structure and the planned public
    /// device identity (key, single peer, endpoint, allowed IPs). Never
    /// GetDevice in this process: the caller stays `pristine()`.
    pub fn audit_namespaces_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
    ) -> Result<PublicWireguard> {
        self.audit_observed(&self.observe(None, transport, data, 1)?)
    }
    /// Pin the daemon TUN as retained metadata after two agreeing DATA reads.
    pub fn pin_daemon_namespaces_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        declaration: Option<DaemonDeclaration>,
    ) -> Result<DaemonLinks> {
        self.pin_daemon_observed(&self.observe(None, transport, data, 2)?, declaration)
    }
    pub fn audit_daemon_namespaces_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        daemon: &DaemonLinks,
    ) -> Result<PublicWireguard> {
        self.audit_daemon_observed(&self.observe(None, transport, data, 1)?, daemon)
    }
    /// (check start, last-handshake age) from the observer's public projection;
    /// the original check start stays the age anchor.
    pub fn audit_daemon_namespace_health_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        daemon: &DaemonLinks,
    ) -> Result<(f64, f64)> {
        self.audit_daemon_observed_health(&self.observe(None, transport, data, 1)?, daemon)
    }

    /// Collect one [`PublicEvidence`] set: the only step that needs live
    /// sockets, and the only step that can taint nothing. `samples` is 1 for an
    /// audit and 2 for a pin, which must see two agreeing DATA shapes before a
    /// transitional one becomes the retained baseline.
    ///
    /// `host` present means the live host model was audited here, by the bound
    /// `HostAuthority`; the host verdict cannot be re-derived from a snapshot,
    /// because the model lives with the authority and not in the evidence.
    pub fn observe(
        &self,
        host: Option<&mut NativeNetwork>,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        samples: usize,
    ) -> Result<PublicEvidence> {
        let observed_at = vprouter_core::health::boot_seconds();
        if samples == 0 || samples > MAX_EVIDENCE_SAMPLES || !observed_at.is_finite() {
            return Err(Error::InvalidInput);
        }
        let host = match host {
            Some(host) => {
                self.audit_host(host)?;
                Some(metadata(host)?)
            }
            None => None,
        };
        self.bind_public(transport, data)?;
        let transport = metadata(transport)?;
        let mut rows = Vec::with_capacity(samples);
        for _ in 0..samples {
            rows.push(data.snapshot()?);
        }
        let evidence = PublicEvidence {
            host,
            transport,
            data: rows,
            observed_at,
        };
        evidence.validate()?;
        Ok(evidence)
    }
    /// A5 over pre-joined evidence. Identical verdict to `audit_public` /
    /// `audit_namespaces_public`, with no read of its own.
    pub fn audit_observed(&self, e: &PublicEvidence) -> Result<PublicWireguard> {
        self.baseline().audit_observed(e)
    }
    /// The operational pin over pre-joined evidence: exactly two agreeing DATA
    /// observations, the second checked against the TUN the first proposed.
    pub fn pin_daemon_observed(
        &self,
        e: &PublicEvidence,
        declaration: Option<DaemonDeclaration>,
    ) -> Result<DaemonLinks> {
        self.baseline().pin_daemon_observed(e, declaration)
    }
    /// Re-audit of a pinned daemon shape over pre-joined evidence.
    pub fn audit_daemon_observed(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<PublicWireguard> {
        self.baseline().audit_daemon_observed(e, daemon)
    }
    /// (check start, last-handshake age) over pre-joined evidence. The anchor
    /// is the evidence's own collection start, never a later clock read.
    pub fn audit_daemon_observed_health(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<(f64, f64)> {
        self.baseline().audit_daemon_observed_health(e, daemon)
    }
    fn bind_public(&self, transport: &NativeNetwork, data: &ObservedData) -> Result<()> {
        if transport.namespace != self.namespaces[1]
            || data.namespace != self.namespaces[2]
            || transport.plan != data.plan
            || transport.plan != self.plan
            || data.observer.link()?.index != self.wireguard.index
            || data.observer.link()?.name != self.wireguard.name
        {
            return Err(Error::NamespaceUnverified);
        }
        Ok(())
    }
    fn baseline(&self) -> Baseline<'_> {
        Baseline {
            wireguard: &self.wireguard,
            namespaces: &self.namespaces,
            transport_expected: &self.transport_expected,
            data_expected: &self.data_expected,
            plan: &self.plan,
        }
    }
}

/// The socket-free half of an A4 baseline: everything the pre-joined
/// daemon-shape grammar compares evidence against, and nothing that could read
/// a kernel, mutate a scope or prove the HOST scope.
///
/// [`BoundLinks`] also holds live custody - the [`HostAuthority`] whose model
/// is the only thing that can audit HOST - and stays inside the activation
/// continuation. A5 therefore hands the operational continuation this
/// projection instead, so the four `*_observed` verdicts can be reached from a
/// process that holds no `BoundLinks` at all.
///
/// Holding one is not a verdict and not custody. It carries public facts only
/// (no key, no socket, no host model, no readiness boolean), it cannot observe
/// anything, and every verdict below still has to be given pre-joined
/// [`PublicEvidence`] that some live collection produced.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicBaseline {
    wireguard: Link,
    namespaces: [(u64, u64); 3],
    transport_expected: Snapshot,
    data_expected: Snapshot,
    plan: crate::Plan,
}
impl PublicBaseline {
    /// (host, transport, data) namespace identities, as A4 bound them.
    pub fn namespaces(&self) -> [(u64, u64); 3] {
        self.namespaces
    }
    /// The DATA WireGuard ifindex this baseline is bound to.
    pub fn wireguard_index(&self) -> u32 {
        self.wireguard.index
    }
    /// A5 over pre-joined evidence. Identical verdict to
    /// [`BoundLinks::audit_observed`].
    pub fn audit_observed(&self, e: &PublicEvidence) -> Result<PublicWireguard> {
        self.baseline().audit_observed(e)
    }
    /// The STAGE-INDEPENDENT part of the public audit: the evidence is
    /// well-formed and bounded, TRANSPORT still matches its A4 baseline
    /// exactly, and the observed DATA device still has the planned public
    /// identity at the planned ifindex (`Plan::check_public_wireguard`).
    ///
    /// It deliberately makes NO claim about DATA's link shape. That verdict
    /// belongs to whoever holds the stage baseline and is always applied to
    /// this same evidence: [`PublicBaseline::audit_observed`] before a daemon
    /// exists, [`PublicBaseline::pin_daemon_observed`] when one is pinned, and
    /// [`PublicBaseline::audit_daemon_observed`] afterwards. Holding this
    /// verdict alone therefore admits nothing: it cannot pin a shape, and
    /// every operational caller re-judges the shape it already pinned.
    pub fn audit_identity(&self, e: &PublicEvidence) -> Result<PublicWireguard> {
        self.baseline().audit_identity(e)
    }
    /// Identical verdict to [`BoundLinks::pin_daemon_observed`]: exactly two
    /// agreeing DATA observations, the second checked against the TUN the
    /// first proposed.
    pub fn pin_daemon_observed(
        &self,
        e: &PublicEvidence,
        declaration: Option<DaemonDeclaration>,
    ) -> Result<DaemonLinks> {
        self.baseline().pin_daemon_observed(e, declaration)
    }
    /// Identical verdict to [`BoundLinks::audit_daemon_observed`].
    pub fn audit_daemon_observed(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<PublicWireguard> {
        self.baseline().audit_daemon_observed(e, daemon)
    }
    /// Identical verdict to [`BoundLinks::audit_daemon_observed_health`].
    pub fn audit_daemon_observed_health(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<(f64, f64)> {
        self.baseline().audit_daemon_observed_health(e, daemon)
    }
    fn baseline(&self) -> Baseline<'_> {
        Baseline {
            wireguard: &self.wireguard,
            namespaces: &self.namespaces,
            transport_expected: &self.transport_expected,
            data_expected: &self.data_expected,
            plan: &self.plan,
        }
    }
    /// A baseline assembled from already-public values, for tests and labs
    /// outside this crate that must drive the grammar without a live
    /// namespace. It mints no verdict and carries no authority: the DATA
    /// WireGuard link is taken from `data_expected` BY THE PLANNED NAME, so a
    /// caller cannot nominate some other link as the device under audit, and
    /// every verdict still has to accept the evidence it is handed.
    #[cfg(any(test, feature = "lab"))]
    pub fn from_public_parts(
        plan: crate::Plan,
        namespaces: [(u64, u64); 3],
        transport_expected: Snapshot,
        data_expected: Snapshot,
    ) -> Result<Self> {
        let [host, transport, data] = namespaces;
        if host == transport || host == data || transport == data {
            return Err(Error::NamespaceUnverified);
        }
        let wireguard = data_expected
            .links
            .iter()
            .find(|l| l.name == plan.wireguard_name() && l.kind == "wireguard" && l.index != 0)
            .ok_or(Error::NamespaceUnverified)?
            .clone();
        Ok(Self {
            wireguard,
            namespaces,
            transport_expected,
            data_expected,
            plan,
        })
    }
}

/// The borrowed baseline the four `*_observed` verdicts are written against.
/// [`BoundLinks`] and [`PublicBaseline`] both produce one, so the grammar
/// exists exactly once and the two cannot drift apart.
struct Baseline<'a> {
    wireguard: &'a Link,
    namespaces: &'a [(u64, u64); 3],
    transport_expected: &'a Snapshot,
    data_expected: &'a Snapshot,
    plan: &'a crate::Plan,
}
impl Baseline<'_> {
    /// See [`PublicBaseline::audit_identity`]. The same three checks every
    /// other verdict in this impl opens with, and nothing else.
    fn audit_identity(&self, e: &PublicEvidence) -> Result<PublicWireguard> {
        e.validate()?;
        exact(&e.transport, self.transport_expected).map_err(|_| Error::TransportDrift)?;
        let (_, observed) = e.newest()?;
        self.observed_identity(observed)?;
        Ok(observed.clone())
    }
    fn audit_observed(&self, e: &PublicEvidence) -> Result<PublicWireguard> {
        e.validate()?;
        exact(&e.transport, self.transport_expected).map_err(|_| Error::TransportDrift)?;
        let (shape, observed) = e.newest()?;
        exact(shape, self.data_expected).map_err(|_| Error::DataDrift)?;
        self.observed_identity(observed)?;
        self.plan.bootstrap_structure(shape, self.wireguard.index)?;
        Ok(observed.clone())
    }
    fn pin_daemon_observed(
        &self,
        e: &PublicEvidence,
        declaration: Option<DaemonDeclaration>,
    ) -> Result<DaemonLinks> {
        e.validate()?;
        if e.data.len() != MAX_EVIDENCE_SAMPLES {
            return Err(Error::InvalidInput);
        }
        exact(&e.transport, self.transport_expected).map_err(|_| Error::TransportDrift)?;
        let (first, _) = &e.data[0];
        let tun = daemon_data_authorized(first, self.data_expected, None, declaration.as_ref())?;
        // Transitional DOWN or changing shapes cannot become the baseline.
        let (second, observed) = &e.data[1];
        daemon_data_authorized(second, self.data_expected, Some(&tun), declaration.as_ref())?;
        self.observed_identity(observed)?;
        Ok(DaemonLinks {
            namespace: self.namespaces[2],
            wg_index: self.wireguard.index,
            alias: self.wireguard.alias.clone(),
            tun,
            declaration,
        })
    }
    fn audit_daemon_observed(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<PublicWireguard> {
        e.validate()?;
        if daemon.namespace != self.namespaces[2]
            || daemon.wg_index != self.wireguard.index
            || daemon.alias != self.wireguard.alias
        {
            return Err(Error::NamespaceUnverified);
        }
        exact(&e.transport, self.transport_expected).map_err(|_| Error::TransportDrift)?;
        let (shape, observed) = e.newest()?;
        daemon_data_authorized(
            shape,
            self.data_expected,
            Some(&daemon.tun),
            daemon.declaration.as_ref(),
        )?;
        self.observed_identity(observed)?;
        Ok(observed.clone())
    }
    fn audit_daemon_observed_health(
        &self,
        e: &PublicEvidence,
        daemon: &DaemonLinks,
    ) -> Result<(f64, f64)> {
        let observed = self.audit_daemon_observed(e, daemon)?;
        Ok((e.observed_at, handshake_age(&observed.device)?))
    }
    /// Planned public identity of the observed device, against the plan A4
    /// proved all three scopes share. Socket-free: see
    /// `Plan::check_public_wireguard`.
    fn observed_identity(&self, w: &PublicWireguard) -> Result<()> {
        self.plan
            .check_public_wireguard(&w.device, self.wireguard.index)
    }
}

/// Upper bound on DATA observations in one evidence set: an audit needs one,
/// a pin needs two, and nothing in this crate needs a third.
pub const MAX_EVIDENCE_SAMPLES: usize = 2;
/// Upper bound on rows per table in one evidence snapshot. A report from a
/// confined child and a dump of a namespace a daemon writes to are both
/// foreign input; an audit refuses an oversized one instead of walking it.
pub const MAX_EVIDENCE_ROWS: usize = 4096;

/// Pre-joined secret-free evidence for one audit of an activated chain.
///
/// Every row here came from a read that cannot taint its process:
/// `observe_metadata` for HOST and TRANSPORT, and for DATA the observer's
/// `observe_public` joined with one confined child's `PublicWireguard`
/// (`ObservedData::snapshot`). Collecting it is the only step that needs live
/// sockets, so every audit over it is a pure function of public facts - which
/// is what lets the daemon-shape grammar be tested without a kernel.
///
/// Holding one is not a verdict. `BoundLinks::{audit_observed,
/// pin_daemon_observed, audit_daemon_observed, audit_daemon_observed_health}`
/// still have to accept it against the baseline A4 retained.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicEvidence {
    /// Present only when the live host model was audited at collection.
    host: Option<Snapshot>,
    transport: Snapshot,
    /// One or two DATA observations, oldest first.
    data: Vec<(Snapshot, PublicWireguard)>,
    observed_at: f64,
}
impl PublicEvidence {
    /// BOOTTIME seconds at the start of collection: the age anchor, taken
    /// before the first read rather than after the last.
    pub fn observed_at(&self) -> f64 {
        self.observed_at
    }
    pub fn samples(&self) -> usize {
        self.data.len()
    }
    /// Whether this set carries a host scope whose model was audited live.
    pub fn audited_host(&self) -> bool {
        self.host.is_some()
    }
    /// The newest DATA observation's public device projection.
    pub fn wireguard(&self) -> Result<&PublicWireguard> {
        Ok(self.newest()?.1)
    }
    fn newest(&self) -> Result<(&Snapshot, &PublicWireguard)> {
        let (shape, observed) = self.data.last().ok_or(Error::Absent)?;
        Ok((shape, observed))
    }
    /// Bounded, internally consistent and actually joined, or a refusal. Every
    /// audit calls this first, including on evidence it collected itself.
    fn validate(&self) -> Result<()> {
        fn bounded(s: &Snapshot) -> Result<()> {
            if s.links.len() > MAX_EVIDENCE_ROWS
                || s.addresses.len() > MAX_EVIDENCE_ROWS
                || s.routes.len() > MAX_EVIDENCE_ROWS
                || s.rules.len() > MAX_EVIDENCE_ROWS
            {
                return Err(Error::Oversized);
            }
            Ok(())
        }
        if !self.observed_at.is_finite()
            || self.observed_at < 0.
            || self.data.is_empty()
            || self.data.len() > MAX_EVIDENCE_SAMPLES
        {
            return Err(Error::InvalidInput);
        }
        if let Some(host) = &self.host {
            bounded(host)?;
            if host.wireguard.is_some() {
                // A host snapshot carrying a device could only have come from
                // a tainting read; it is never evidence this crate produced.
                return Err(Error::Foreign);
            }
        }
        bounded(&self.transport)?;
        if self.transport.wireguard.is_some() {
            return Err(Error::Foreign);
        }
        let mut index = None;
        for (shape, observed) in &self.data {
            bounded(shape)?;
            observed.validate()?;
            // The join must have happened, and against this exact projection.
            if shape.wireguard.as_ref() != Some(&observed.device) {
                return Err(Error::Drifted);
            }
            if *index.get_or_insert(observed.device.index) != observed.device.index {
                return Err(Error::Drifted);
            }
        }
        Ok(())
    }
    /// Evidence assembled from already-public values, for tests and labs that
    /// must drive the grammar without a live namespace. It mints no verdict:
    /// every audit still validates and compares it against the A4 baseline.
    #[cfg(any(test, feature = "lab"))]
    pub fn from_public_parts(
        host: Option<Snapshot>,
        transport: Snapshot,
        data: Vec<(Snapshot, PublicWireguard)>,
        observed_at: f64,
    ) -> Self {
        Self {
            host,
            transport,
            data,
            observed_at,
        }
    }
}

/// Last-handshake age in seconds; inside (0, 180) or drift.
pub(crate) fn handshake_age(w: &crate::Wireguard) -> Result<f64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Drifted)?
        .as_secs_f64();
    let handshake = w
        .peers
        .first()
        .and_then(|peer| peer.handshake_unix)
        .ok_or(Error::Drifted)?;
    let age = now - handshake;
    if !handshake.is_finite() || handshake <= 0. || !age.is_finite() || !(0.0..180.).contains(&age)
    {
        return Err(Error::Drifted);
    }
    Ok(age)
}

/// The DATA scope of an activated chain, read only through a confined
/// `WireguardObserver`: the observer owns DATA's sockets, so no code path can
/// issue a tainting GetDevice there while this exists.
pub struct ObservedData {
    observer: WireguardObserver,
    plan: crate::Plan,
    namespace: (u64, u64),
    /// See [`ObservedData::activation_unaudited`].
    activation_unaudited: bool,
}
impl std::fmt::Debug for ObservedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservedData")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}
impl ObservedData {
    /// Adopt DATA's WireGuard link from a fresh secret-free read. Takes the
    /// network from the slot only on success.
    pub fn adopt(data: &mut Option<NativeNetwork>, namespace: BorrowedFd<'_>) -> Result<Self> {
        let network = data.as_mut().ok_or(Error::Interrupted)?;
        let (plan, identity) = (network.plan.clone(), network.namespace);
        let read = network.observe_public()?;
        let observer = WireguardObserver::adopt(data, namespace, &read)?;
        Ok(Self {
            observer,
            plan,
            namespace: identity,
            activation_unaudited: true,
        })
    }
    pub fn namespace_identity(&self) -> (u64, u64) {
        self.namespace
    }
    /// True until [`ObservedData::claim_activation_audit`] is called: no audit
    /// has yet been accepted over this adopted DATA scope.
    ///
    /// This exists because an A5 producer and an operational re-audit are the
    /// same call through the same seam, and only one of them may require DATA
    /// to be at the A4 bootstrap shape. The observer is adopted inside the A5
    /// step itself and lives exactly as long as the activation, so "no audit
    /// has been accepted yet" and "this is A5" are the same fact. Later
    /// callers are re-audits of an activated scope, in which the ladder has by
    /// then launched the pinned daemon: their DATA verdict is the daemon shape
    /// the operational stage pinned, applied by the stage itself.
    ///
    /// It is a one-way latch and never grants anything: a false value removes
    /// only the bootstrap-shape requirement, and the host model, the TRANSPORT
    /// baseline and the planned public device identity are re-proved on every
    /// single audit either way.
    pub fn activation_unaudited(&self) -> bool {
        self.activation_unaudited
    }
    /// Latch [`ObservedData::activation_unaudited`] to false. Called by the A5
    /// producer only after its own audit was accepted, so a refused A5 cannot
    /// turn the next attempt into a re-audit.
    pub fn claim_activation_audit(&mut self) {
        self.activation_unaudited = false;
    }
    pub fn observer(&self) -> &WireguardObserver {
        &self.observer
    }
    /// Give DATA's sockets back; refused by a poisoned observer.
    pub fn retire(self) -> Result<NativeNetwork> {
        self.observer.retire()
    }
    /// read, one bounded sample, read: both reads must agree, then join.
    pub(crate) fn snapshot(&mut self) -> Result<(Snapshot, PublicWireguard)> {
        let before = self.observer.read()?;
        let observed = self.observer.sample()?;
        let after = self.observer.read()?;
        if before != after {
            return Err(Error::Drifted);
        }
        Ok((after.with_observed_wireguard(&observed)?, observed))
    }
}

/// The only read in this module: a secret-free metadata dump.
fn metadata(n: &mut NativeNetwork) -> Result<Snapshot> {
    let m = n.observe_metadata()?;
    Ok(Snapshot {
        links: m.links,
        addresses: m.addresses,
        routes: m.routes,
        rules: m.rules,
        wireguard: None,
    })
}

impl NativeNetwork {
    /// A4. Caller precondition (launch A1-A3): durable ActivationIntent, fresh
    /// three-scope Offline, forwarding and DATA IPv6 admission readback. Every
    /// mutation is preceded by `offline.verify_offline`. Any error calls
    /// `restore_offline` and returns; resources stay with the receipts and the
    /// host model keeps the DOWN member, so later audits fail closed.
    pub fn activate_bound(
        host: &mut Self,
        transport: &mut Self,
        data: &mut Self,
        links: BoundReceipts<'_>,
        offline: &mut impl OfflineWitness,
        authority: &HostAuthority,
    ) -> Result<BoundLinks> {
        let result = activate(host, transport, data, links, offline, authority);
        if result.is_err() {
            offline.restore_offline().map_err(|_| Error::Drifted)?;
        }
        result
    }
}

fn activate(
    host: &mut NativeNetwork,
    transport: &mut NativeNetwork,
    data: &mut NativeNetwork,
    links: BoundReceipts<'_>,
    offline: &mut impl OfflineWitness,
    authority: &HostAuthority,
) -> Result<BoundLinks> {
    use ActivationStep as S;
    offline.verify_offline(S::Baseline)?;
    let plan = host.plan.clone();
    let (h, t, w) = (
        &links.host.link,
        &links.transport.link,
        &links.wireguard.link,
    );
    if plan != transport.plan
        || plan != data.plan
        || host.namespace != links.host.namespace
        || transport.namespace != links.transport.namespace
        || data.namespace != links.wireguard.namespace
        || host.namespace == transport.namespace
        || host.namespace == data.namespace
        || transport.namespace == data.namespace
        || h.peer_index != Some(t.index)
        || t.peer_index != Some(h.index)
        || h.kind != "veth"
        || t.kind != "veth"
        || w.kind != "wireguard"
        || h.name != plan.host_name()
        || t.name != plan.transport_name()
        || w.name != plan.wireguard_name()
    {
        return Err(Error::NamespaceUnverified);
    }
    let owner = plan.ownership_alias().to_owned();
    let end = deadline();
    host.owned_down(links.host, end)?;
    transport.owned_down(links.transport, end)?;
    data.owned_down(links.wireguard, end)?;
    // The chain's host addition already declared the DOWN endpoint as a member.
    authority.bind(host)?;
    let mut hb = metadata(host)?;
    {
        let model = authority
            .model
            .try_borrow()
            .map_err(|_| Error::Interrupted)?;
        let member = model.members.get(&owner).ok_or(Error::Foreign)?;
        if member.links[..] != [h.clone()]
            || !member.addresses.is_empty()
            || !member.routes.is_empty()
            || !member.rules.is_empty()
        {
            return Err(Error::Foreign);
        }
        exact(&hb, &model.expected(None, None)).map_err(|_| Error::HostDrift)?;
    }
    hb.links.retain(|l| l.index != h.index);
    let tl = pristine(&metadata(transport)?, t)?;
    let dl = pristine(&metadata(data)?, w)?;
    let (hip, tip) = plan.transport_addresses();
    let (address, endpoint) = (plan.address(), *plan.endpoint().ip());
    let (hi, ti, wi) = (h.index, t.index, w.index);
    macro_rules! step {
        ($step:expr, $op:expr) => {{
            offline.verify_offline($step)?;
            $op.map_err(|e| match e {
                Error::KernelErrno(errno) => Error::ActivationKernel {
                    step: $step.name(),
                    errno,
                },
                other => other,
            })?;
        }};
    }
    step!(S::HostIpv6AutoconfNone, host.no_ipv6_autoconf(hi, end));
    step!(
        S::TransportIpv6AutoconfNone,
        transport.no_ipv6_autoconf(ti, end)
    );
    step!(S::DataIpv6AutoconfNone, data.no_ipv6_autoconf(wi, end));
    step!(S::HostAddress, host.add_address(hi, hip, end));
    step!(S::TransportAddress, transport.add_address(ti, tip, end));
    step!(S::DataAddress, data.add_address(wi, address, end));
    step!(S::DataLoopbackUp, data.up(dl, end));
    step!(S::TransportLoopbackUp, transport.up(tl, end));
    step!(S::DataWireguardUp, data.up(wi, end));
    step!(S::TransportVethUp, transport.up(ti, end));
    step!(S::HostVethUp, host.up(hi, end));
    step!(
        S::HostPeerRoute,
        host.add_route(tip, 32, hi, Some(hip), None, end)
    );
    step!(
        S::TransportHostRoute,
        transport.add_route(hip, 32, ti, Some(tip), None, end)
    );
    step!(
        S::TransportEndpointRoute,
        transport.add_route(endpoint, 32, ti, Some(tip), Some(hip), end)
    );
    step!(
        S::DataDefault,
        data.add_route(Ipv4Addr::UNSPECIFIED, 0, wi, Some(address), None, end)
    );
    // Carrier and the IPv6 device-up multicast routes are applied by deferred
    // kernel linkwatch work after both veth ends are UP. Settle by read-only
    // metadata polls until the exact shapes hold, bounded by the same deadline;
    // nothing is learned. Then a fresh Offline readback and one strict check.
    let shapes =
        |host: &mut NativeNetwork, transport: &mut NativeNetwork, data: &mut NativeNetwork| {
            let (hs, ts, ds) = (metadata(host)?, metadata(transport)?, metadata(data)?);
            data_shape(&ds, &data.plan, w, dl)?;
            transport_shape(&ts, &transport.plan, t, tl)?;
            host_shape(&hs, &hb, h, hip, tip)?;
            Ok::<_, Error>((hs, ts, ds))
        };
    while shapes(host, transport, data).is_err() {
        if Instant::now() >= end {
            return Err(Error::Drifted);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    offline.verify_offline(S::Final)?;
    let (hs, ts, ds) = shapes(host, transport, data)?;
    let delta = host_delta(h, hip, tip);
    let up = delta.links[0].clone();
    authority
        .model
        .try_borrow_mut()
        .map_err(|_| Error::Interrupted)?
        .promote(&owner, delta, &hs)?;
    let mut transport_link = t.clone();
    transport_link.up = true;
    let mut wireguard = w.clone();
    wireguard.up = true;
    Ok(BoundLinks {
        host: up,
        transport: transport_link,
        wireguard,
        namespaces: [host.namespace, transport.namespace, data.namespace],
        host_authority: authority.clone(),
        transport_expected: ts,
        data_expected: ds,
        plan: host.plan.clone(),
    })
}

/// Metadata-only equivalent of `Plan::bootstrap_structure`: same link,
/// address, IPv4-only route and rule grammar, no WireGuard device read.
fn data_shape(s: &Snapshot, p: &crate::Plan, token: &Link, lo: u32) -> Result<()> {
    let mut wg = token.clone();
    wg.up = true;
    let loopback = s
        .links
        .iter()
        .find(|l| l.index == lo)
        .ok_or(Error::Drifted)?;
    if s.links.len() != 2
        || !s.links.contains(&wg)
        || loopback.name != "lo"
        || !loopback.kind.is_empty()
        || loopback.hardware_type != 772
        || !loopback.up
        || s.links.iter().any(|l| {
            l.controller != 0
                || !l.port_kind.is_empty()
                || l.promiscuity != 0
                || l.all_multicast != 0
                || !l.alternate_names.is_empty()
        })
        || s.addresses.iter().any(|a| a.address.is_ipv6())
        || s.routes.iter().any(|r| r.destination.is_ipv6())
        || s.wireguard.is_some()
    {
        return Err(Error::Drifted);
    }
    let own = Address {
        broadcast: None,
        route_priority: None,
        flags: 0x80,
        index: wg.index,
        address: p.address().into(),
        prefix: 32,
        scope: 0,
    };
    let loopback_v4 = |a: &Address| {
        a.index == lo
            && a.address == IpAddr::V4(Ipv4Addr::LOCALHOST)
            && a.prefix == 8
            && a.scope == 254
            && a.broadcast.is_none()
            && a.route_priority.is_none()
            && a.flags & !0x80 == 0
    };
    if s.addresses.len() != 2 || !s.addresses.contains(&own) || !s.addresses.iter().any(loopback_v4)
    {
        return Err(Error::Drifted);
    }
    let mut expected = crate::audit::expected_routes(p, &s.addresses, lo, wg.index);
    expected.retain(|r| r.destination.is_ipv4());
    if !same(&s.routes, &expected) || !same(&s.rules, &expected_rules()) {
        return Err(Error::Drifted);
    }
    Ok(())
}

impl HostModel {
    /// Replace the chain-declared DOWN host member by its exact active delta:
    /// same link with only `up` changed, plus the fixed address and routes.
    fn promote(&mut self, owner: &str, delta: Snapshot, actual: &Snapshot) -> Result<()> {
        self.owner(owner)?;
        if self.removing.is_some() || self.adding.is_some() {
            return Err(Error::Foreign);
        }
        let down = self.members.get(owner).ok_or(Error::Foreign)?;
        if down.links.len() != 1
            || down.links[0].up
            || !down.addresses.is_empty()
            || !down.routes.is_empty()
            || !down.rules.is_empty()
            || delta.links.len() != 1
            || !delta.rules.is_empty()
            || delta.wireguard.is_some()
        {
            return Err(Error::Foreign);
        }
        let mut up = down.links[0].clone();
        up.up = true;
        if delta.links[0] != up
            || delta.addresses.iter().any(|a| a.index != up.index)
            || delta.routes.iter().any(|r| r.output != up.index)
        {
            return Err(Error::Foreign);
        }
        let proposed = self.expected(Some(owner), Some(&delta));
        crate::HostObservation::from_snapshot(self.namespace, proposed.clone()).encode()?;
        exact(actual, &proposed).map_err(|_| Error::HostDrift)?;
        self.revision = self.revision.checked_add(1).ok_or(Error::Interrupted)?;
        self.current_read = None;
        self.members.insert(owner.into(), delta);
        Ok(())
    }
}

#[cfg(feature = "lab")]
pub mod lab;
#[cfg(test)]
mod tests;
