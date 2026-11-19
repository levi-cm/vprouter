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
        self.audit_host(host)?;
        self.audit_namespaces_public(transport, data)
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
        self.bind_public(transport, data)?;
        exact(&metadata(transport)?, &self.transport_expected)
            .map_err(|_| Error::TransportDrift)?;
        let (d, observed) = data.snapshot()?;
        exact(&d, &self.data_expected).map_err(|_| Error::DataDrift)?;
        self.wireguard_identity(transport, &observed)?;
        transport
            .plan
            .bootstrap_structure(&d, self.wireguard.index)?;
        Ok(observed)
    }
    /// Pin the daemon TUN as retained metadata after two agreeing DATA reads.
    pub fn pin_daemon_namespaces_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        declaration: Option<DaemonDeclaration>,
    ) -> Result<DaemonLinks> {
        self.bind_public(transport, data)?;
        exact(&metadata(transport)?, &self.transport_expected)
            .map_err(|_| Error::TransportDrift)?;
        let (first, _) = data.snapshot()?;
        let tun = daemon_data_authorized(&first, &self.data_expected, None, declaration.as_ref())?;
        // Transitional DOWN or changing shapes cannot become the baseline.
        let (second, observed) = data.snapshot()?;
        daemon_data_authorized(
            &second,
            &self.data_expected,
            Some(&tun),
            declaration.as_ref(),
        )?;
        self.wireguard_identity(transport, &observed)?;
        Ok(DaemonLinks {
            namespace: data.namespace,
            wg_index: self.wireguard.index,
            alias: self.wireguard.alias.clone(),
            tun,
            declaration,
        })
    }
    pub fn audit_daemon_namespaces_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        daemon: &DaemonLinks,
    ) -> Result<PublicWireguard> {
        self.bind_public(transport, data)?;
        if daemon.namespace != data.namespace
            || daemon.wg_index != self.wireguard.index
            || daemon.alias != self.wireguard.alias
        {
            return Err(Error::NamespaceUnverified);
        }
        exact(&metadata(transport)?, &self.transport_expected)
            .map_err(|_| Error::TransportDrift)?;
        let (d, observed) = data.snapshot()?;
        daemon_data_authorized(
            &d,
            &self.data_expected,
            Some(&daemon.tun),
            daemon.declaration.as_ref(),
        )?;
        self.wireguard_identity(transport, &observed)?;
        Ok(observed)
    }
    /// (check start, last-handshake age) from the observer's public projection;
    /// the original check start stays the age anchor.
    pub fn audit_daemon_namespace_health_public(
        &self,
        transport: &mut NativeNetwork,
        data: &mut ObservedData,
        daemon: &DaemonLinks,
    ) -> Result<(f64, f64)> {
        let checked_at = vprouter_core::health::boot_seconds();
        let observed = self.audit_daemon_namespaces_public(transport, data, daemon)?;
        Ok((checked_at, handshake_age(&observed.device)?))
    }
    fn bind_public(&self, transport: &NativeNetwork, data: &ObservedData) -> Result<()> {
        if transport.namespace != self.namespaces[1]
            || data.namespace != self.namespaces[2]
            || transport.plan != data.plan
            || data.observer.link()?.index != self.wireguard.index
            || data.observer.link()?.name != self.wireguard.name
        {
            return Err(Error::NamespaceUnverified);
        }
        Ok(())
    }
    /// Planned public identity of the observed device. `bind_public` proved
    /// the transport scope carries the same plan as DATA, so its plan decides.
    fn wireguard_identity(&self, same_plan: &NativeNetwork, w: &PublicWireguard) -> Result<()> {
        same_plan.check_public_wireguard(&w.device, self.wireguard.index)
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
        })
    }
    pub fn namespace_identity(&self) -> (u64, u64) {
        self.namespace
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
