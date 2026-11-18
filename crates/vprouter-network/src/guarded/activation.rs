//! P55 §1.3 A4: bound activation of the three DOWN resources held by the launch
//! custody chain. This is `activate_quarantined` without a `Profile`, without an
//! in-process `Enforcement`, and without any WireGuard GetDevice: every read is
//! `observe_metadata`, so the calling parent stays `secret_boundary::pristine()`.
//! The WireGuard public identity audit is A5 and is deliberately not done here.
use super::*;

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
        exact(&hs, &model.expected(None, None)).map_err(|_| Error::HostDrift)?;
        drop(model);
        exact(&metadata(transport)?, &self.transport_expected)?;
        exact(&metadata(data)?, &self.data_expected).map_err(|_| Error::DataDrift)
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

#[cfg(test)]
mod tests;
