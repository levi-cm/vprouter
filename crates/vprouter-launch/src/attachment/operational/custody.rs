//! Brief item 2: the owning implementation of the activation [`Custody`].
//!
//! [`RetainedCustody`] OWNS every piece A1–A6 borrow: the two verified moves
//! (whose DOWN receipts are lent as `BoundReceipts`), the three scope networks,
//! the DATA namespace descriptor, the host authority and the retained
//! netfilter `Enforcement`. Nothing here creates, deletes or releases a
//! resource; dropping it drops handles only (`Enforcement` has no Drop, so the
//! last installed policy stays in force on every scope).
//!
//! **Offline witness.** `EnforcementOffline` (vprouter-network) is kept as the
//! semantics: [`OwnedOffline`] is the same check over an OWNED `Enforcement`,
//! because `Parts` lends `host`/`transport`/`data` mutably at the same time as
//! the witness, and after A5 `data` has been adopted into `ObservedData`, so a
//! borrowing `EnforcementOffline` cannot be rebuilt per step. Its
//! `verify_offline` is the identical fresh `Enforcement::verify(.., Offline)`
//! readback and its `restore_offline` the identical `offline()` + verify. No
//! dedicated netfilter_role Offline job is introduced (guard-lifecycle.md).
//!
//! **A6.** [`Custody::fresh_bootstrap`] installs a fresh three-scope Bootstrap
//! with `Enforcement::bootstrap` (which itself restores Offline on error),
//! reads it back with `verify(.., Bootstrap)`, and returns one
//! [`FreshScope`] per scope binding scope, namespace identity, ownership alias
//! and endpoint. On any failure Offline is restored and read back before the
//! error is returned; a lost Offline is `OfflineLost`.
//!
//! The D11 rebind constructs this only after verifying the original links,
//! the HOST baseline and all three Bootstrap scopes.
#![cfg_attr(not(test), allow(dead_code))]
use super::super::super::{
    kernel::activation::ActivationError,
    owned::preparation::activation::{FreshLifecycle, FreshScope},
};
use super::activation::{Custody, Parts, Result};
use sha2::Digest;
use std::net::SocketAddrV4;
use std::os::fd::AsFd;
use std::rc::Rc;
use vprouter_netfilter::{Enforcement, Stage};
use vprouter_network::{
    ActivationStep, BoundReceipts, DownLink, EnforcementOffline, HostAuthority, NativeNetwork,
    ObservedData, OfflineWitness, Plan,
};

/// `EnforcementOffline` over an owned `Enforcement`, bound to one plan's
/// ownership alias and endpoint and to the chain's three namespace identities.
pub(crate) struct OwnedOffline {
    enforcement: Option<Enforcement>,
    alias: String,
    endpoint: SocketAddrV4,
    /// HOST, TRANSPORT, DATA.
    namespaces: [(u64, u64); 3],
}
impl OwnedOffline {
    fn verify(&mut self, stage: Stage) -> vprouter_netfilter::Result<()> {
        let [h, t, d] = self.namespaces;
        self.enforcement
            .as_mut()
            .ok_or(vprouter_netfilter::Error::QuarantineRequired)?
            .verify(&self.alias, self.endpoint, h, t, d, stage)
    }
    /// After any failure: Offline restored AND read back, or `OfflineLost`.
    fn settle(&mut self, refusal: ActivationError) -> ActivationError {
        match self.restore_offline() {
            Ok(()) => refusal,
            Err(_) => ActivationError::OfflineLost,
        }
    }
}
impl OfflineWitness for OwnedOffline {
    fn verify_offline(&mut self, _step: ActivationStep) -> vprouter_network::Result<()> {
        self.verify(Stage::Offline)
            .map_err(|_| vprouter_network::Error::Drifted)
    }
    fn restore_offline(&mut self) -> vprouter_network::Result<()> {
        self.enforcement
            .as_mut()
            .ok_or(vprouter_network::Error::Drifted)?
            .offline()
            .map_err(|_| vprouter_network::Error::Drifted)?;
        self.verify_offline(ActivationStep::Baseline)
    }
}

const SCOPE_DOMAIN: &[u8] = b"vprouter-v2-fresh-bootstrap-scope-v1\0";
/// Digest of what one scope's verified Bootstrap is bound to. Never zero in
/// practice (SHA-256), and distinct per scope, namespace, alias and endpoint.
pub(crate) fn scope_binding(
    scope: u8,
    namespace: (u64, u64),
    alias: &str,
    endpoint: SocketAddrV4,
) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(SCOPE_DOMAIN);
    h.update([scope]);
    h.update(namespace.0.to_be_bytes());
    h.update(namespace.1.to_be_bytes());
    // Length-prefixed so (alias, endpoint) pairs never collide by shifting.
    h.update(u32::try_from(alias.len()).unwrap_or(u32::MAX).to_be_bytes());
    h.update(alias.as_bytes());
    h.update(endpoint.ip().octets());
    h.update(endpoint.port().to_be_bytes());
    h.finalize().into()
}

/// The retained custody chain, owned.
pub(crate) struct RetainedCustody {
    moves: [DownLink; 3],
    _sockets: super::super::super::inventory::Registration,
    host: NativeNetwork,
    transport: NativeNetwork,
    data: Option<NativeNetwork>,
    observed: Option<ObservedData>,
    namespaces: Rc<super::super::super::owned::OwnedNamespaces>,
    offline: OwnedOffline,
    authority: HostAuthority,
}
impl RetainedCustody {
    /// Takes custody of a BOOTSTRAPPED chain. Refused unless the three scope
    /// networks share one plan (`EnforcementOffline::new`) and a live
    /// `verify(.., Bootstrap)` binds `plan`'s alias and endpoint and the
    /// receipts' namespace identities to the policies actually installed.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super) fn new(
        moves: [DownLink; 3],
        sockets: super::super::super::inventory::Registration,
        host: NativeNetwork,
        transport: NativeNetwork,
        data: NativeNetwork,
        namespaces: Rc<super::super::super::owned::OwnedNamespaces>,
        mut enforcement: Enforcement,
        plan: &Plan,
        authority: HostAuthority,
    ) -> Result<Self> {
        EnforcementOffline::new(&mut enforcement, &host, &transport, &data)
            .map_err(ActivationError::Network)?;
        let [host_link, transport_link, wireguard] = &moves;
        let (identities, _) = BoundReceipts {
            host: host_link,
            transport: transport_link,
            wireguard,
        }
        .identities();
        let mut offline = OwnedOffline {
            enforcement: Some(enforcement),
            alias: plan.ownership_alias().to_owned(),
            endpoint: plan.endpoint(),
            namespaces: identities,
        };
        offline
            .verify(Stage::Bootstrap)
            .map_err(|_| ActivationError::Refused)?;
        Ok(Self {
            moves,
            _sockets: sockets,
            host,
            transport,
            data: Some(data),
            observed: None,
            namespaces,
            offline,
            authority,
        })
    }
}
impl Custody for RetainedCustody {
    fn parts(&mut self) -> Result<Parts<'_>> {
        let [host, transport, wireguard] = &self.moves;
        Ok(Parts {
            receipts: BoundReceipts {
                host,
                transport,
                wireguard,
            },
            host: &mut self.host,
            transport: &mut self.transport,
            data: &mut self.data,
            observed: &mut self.observed,
            data_namespace: self.namespaces.data.as_fd(),
            offline: &mut self.offline,
            authority: &self.authority,
        })
    }
    fn fresh_bootstrap(&mut self) -> Result<Option<FreshLifecycle>> {
        // The continuation reaches A6 only from a read-back Offline (A2) after
        // the full A5 audit; refuse to install permits from anything else.
        if self.offline.verify(Stage::Offline).is_err() {
            return Err(self.offline.settle(ActivationError::Refused));
        }
        let enforcement = self
            .offline
            .enforcement
            .as_mut()
            .ok_or(ActivationError::Refused)?;
        if enforcement.bootstrap().is_err() || self.offline.verify(Stage::Bootstrap).is_err() {
            return Err(self.offline.settle(ActivationError::Refused));
        }
        // One readback covers all three scopes, so all three completed at the
        // same instant; `Outcome` requires only nondecreasing completions.
        let at = vprouter_core::health::boot_seconds();
        let o = &self.offline;
        Ok(Some(std::array::from_fn(|i| {
            let scope = u8::try_from(i).unwrap_or(u8::MAX);
            FreshScope::new(
                scope_binding(scope, o.namespaces[i], &o.alias, o.endpoint),
                at,
            )
        })))
    }
    fn stop_offline_until(&mut self, end: std::time::Instant) -> super::super::Result<()> {
        use super::super::super::{Error, handoff::stop_policy_error};
        let offline = &mut self.offline;
        let enforcement = offline.enforcement.as_mut().ok_or(Error::NetworkPolicy)?;
        enforcement.offline_until(end).map_err(stop_policy_error)?;
        enforcement
            .verify_offline_until(&offline.alias, offline.endpoint, offline.namespaces, end)
            .map_err(stop_policy_error)
    }

    fn take_enforcement(&mut self) -> Result<Enforcement> {
        self.offline
            .enforcement
            .take()
            .ok_or(ActivationError::Refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EP: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 7), 51820);
    #[test]
    fn each_fresh_scope_binding_covers_scope_namespace_alias_and_endpoint() {
        let base = scope_binding(0, (4, 10), "vp-a", EP);
        assert_ne!(base, [0; 32]);
        for other in [
            scope_binding(1, (4, 10), "vp-a", EP),
            scope_binding(0, (4, 11), "vp-a", EP),
            scope_binding(0, (5, 10), "vp-a", EP),
            scope_binding(0, (4, 10), "vp-b", EP),
            scope_binding(0, (4, 10), "vp-a", SocketAddrV4::new(*EP.ip(), 51821)),
            scope_binding(
                0,
                (4, 10),
                "vp-a",
                SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 8), 51820),
            ),
        ] {
            assert_ne!(base, other);
        }
        assert_eq!(base, scope_binding(0, (4, 10), "vp-a", EP), "deterministic");
    }
}
