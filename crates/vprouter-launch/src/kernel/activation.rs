//! Product producers for the activation continuation (P55 §1.3 A1–A5).
//!
//! Every producer here works on borrowed custody: the chain's verified move
//! receipts, the three scope networks, the DATA observer and an Offline
//! witness. Nothing here creates, deletes or releases a resource. The parent
//! stays `secret_boundary::pristine()`: DATA is read only through
//! `ObservedData` (a confined, bounded `WireguardObserver` sample), never
//! through `NativeNetwork::observe`, `configuration` or `wireguard`
//! (runtime-plan.md "Activation"; native.rs GetDevice marks ingress).
use super::super::{Error, owned::Identity};
use std::os::fd::AsFd;
use vprouter_linux::platform::{ForwardingAdmission, Refusal};
use vprouter_network::{
    ActivationStep, BoundLinks, BoundReceipts, HostAuthority, NativeNetwork, ObservedData,
    OfflineWitness,
};

/// Typed activation failure. Carries no external payload or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivationError {
    /// Product wiring for this step is owned by another work package.
    Unavailable,
    /// Ordering or custody refusal inside the continuation.
    Refused,
    /// Three-scope Offline could not be restored after a failure. Every
    /// resource stays retained and the lifecycle must be treated as drifted.
    OfflineLost,
    /// A3 read-only forwarding admission refused (`scope`: 0 host, 2 DATA).
    Forwarding {
        scope: u8,
        refusal: Refusal,
    },
    /// A3: DATA IPv6 is not disabled (kernel.rs `data_ipv6_disabled`).
    DataIpv6,
    /// A5 ran but the parent is no longer `pristine()`.
    Tainted,
    Network(vprouter_network::Error),
    Launch(Error),
}
// No `From` impls either way: any extra `From` pair involving launch `Error`
// makes existing `?` sites inside closures ambiguous (E0282).
impl ActivationError {
    /// Fixed launch error for callers that report through `crate::Error`.
    pub(crate) fn launch(self) -> Error {
        match self {
            ActivationError::Unavailable => Error::LaunchUnavailable,
            ActivationError::Refused => Error::OwnershipMismatch,
            ActivationError::OfflineLost
            | ActivationError::Forwarding { .. }
            | ActivationError::DataIpv6 => Error::NetworkPolicy,
            ActivationError::Tainted => Error::UnsafeInput,
            ActivationError::Network(_) => Error::NetworkOperation,
            ActivationError::Launch(e) => e,
        }
    }
}

/// Public chain receipts consumed by A1 (journal) and A4 (`activate_bound`):
/// HOST/TRANSPORT/DATA namespace identities and the host veth, transport veth
/// and DATA WireGuard ifindex as moved and verified DOWN by the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Receipts {
    pub(crate) namespaces: [Identity; 3],
    pub(crate) links: [u32; 3],
}

/// A5 result: a digest over the secret-free public observation of all three
/// scopes plus the stable projection of DATA's `PublicWireguard`, carrying the
/// audited evidence and the baseline that accepted it.
///
/// Not `Copy`: the evidence owns its snapshot rows. `Clone` instead, so the
/// operational continuation can keep an audit while the owner keeps its own.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PublicAudit {
    digest: [u8; 32],
    observed_at: f64,
    /// The audited evidence and the socket-free A4 baseline it was accepted
    /// against. The operational continuation reaches the daemon-shape grammar
    /// through these (`audit.rs` `PublicStructure`), because `BoundLinks`
    /// itself keeps live custody and stays inside this continuation.
    ///
    /// `None` only for [`PublicAudit::lab`]: a synthesized audit has no plan,
    /// no namespace and no observation to project, so it can never pin, verify
    /// or health-check a daemon shape. That is a typed refusal, not a bypass.
    public: Option<Public>,
}

/// The public, socket-free pair A5 retains: one audited evidence set and the
/// baseline that accepted it, kept together so the two cannot desync.
///
/// Public facts only: no key, no socket, no host model, no readiness boolean.
/// Holding one is not a verdict - every method on the baseline still has to
/// accept the evidence again.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Public {
    baseline: vprouter_network::PublicBaseline,
    evidence: vprouter_network::PublicEvidence,
}
impl Public {
    pub(crate) fn baseline(&self) -> &vprouter_network::PublicBaseline {
        &self.baseline
    }
    pub(crate) fn evidence(&self) -> &vprouter_network::PublicEvidence {
        &self.evidence
    }
}
impl PublicAudit {
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(crate) fn observed_at(&self) -> f64 {
        self.observed_at
    }
    /// The audited evidence and its baseline, or `None` for a lab audit.
    pub(crate) fn public(&self) -> Option<&Public> {
        self.public.as_ref()
    }
    /// The audited public evidence alone (WP-N request (a)).
    pub(crate) fn evidence(&self) -> Option<&vprouter_network::PublicEvidence> {
        self.public.as_ref().map(Public::evidence)
    }
    #[cfg(test)]
    pub(crate) fn lab(digest: [u8; 32], observed_at: f64) -> Self {
        Self {
            digest,
            observed_at,
            public: None,
        }
    }
    /// A widened audit over real, already-collected public parts, for the
    /// privileged `ladder_lab`. It mints no verdict: the baseline still has to
    /// accept the evidence, and the evidence came from
    /// `BoundLinks::observe_public_evidence` in a live chain.
    #[cfg(test)]
    pub(crate) fn lab_observed(
        digest: [u8; 32],
        observed_at: f64,
        baseline: vprouter_network::PublicBaseline,
        evidence: vprouter_network::PublicEvidence,
    ) -> Self {
        Self {
            digest,
            observed_at,
            public: Some(Public { baseline, evidence }),
        }
    }
}

fn network(e: vprouter_network::Error) -> ActivationError {
    ActivationError::Network(e)
}

/// A1 receipts from the chain's verified moves (`BoundReceipts::from_moves`):
/// three distinct namespaces and three nonzero indices, or a refusal.
pub(crate) fn chain_receipts(links: &BoundReceipts<'_>) -> Result<Receipts, ActivationError> {
    receipts_from(links.identities())
}
type Identities = ([(u64, u64); 3], [u32; 3]);
fn receipts_from((namespaces, indices): Identities) -> Result<Receipts, ActivationError> {
    let [h, t, d] = namespaces;
    if h == t || h == d || t == d || indices.contains(&0) {
        return Err(ActivationError::Refused);
    }
    Ok(Receipts {
        namespaces: namespaces.map(|(dev, ino)| Identity { dev, ino }),
        links: indices,
    })
}

/// A2: leave Bootstrap for three-scope Offline (quarantine reinstalled on
/// every scope), then a fresh Offline readback. `Ok(true)` only after it.
pub(crate) fn enter_offline(
    w: &mut (impl OfflineWitness + ?Sized),
) -> Result<bool, ActivationError> {
    w.restore_offline().map_err(network)?;
    w.verify_offline(ActivationStep::Baseline)
        .map_err(network)?;
    Ok(true)
}

/// Rollback for every failure at or after A2. Idempotent: the same fixed
/// three-scope Offline install plus readback.
pub(crate) fn restore_offline(
    w: &mut (impl OfflineWitness + ?Sized),
) -> Result<(), ActivationError> {
    w.restore_offline()
        .map_err(|_| ActivationError::OfflineLost)
}

/// Pure A3 verdict over the three read-only facts. Kept separate so the
/// refusal mapping is testable without entering a namespace.
fn forwarding_verdict(
    host: vprouter_linux::platform::Admitted<ForwardingAdmission>,
    data: vprouter_linux::platform::Admitted<ForwardingAdmission>,
    data_ipv6_disabled: bool,
) -> Result<bool, ActivationError> {
    host.and_then(ForwardingAdmission::admit)
        .map_err(|refusal| ActivationError::Forwarding { scope: 0, refusal })?;
    data.and_then(ForwardingAdmission::admit)
        .map_err(|refusal| ActivationError::Forwarding { scope: 2, refusal })?;
    if !data_ipv6_disabled {
        return Err(ActivationError::DataIpv6);
    }
    Ok(true)
}

/// A3: read-only forwarding/IPv6 admission: host `ip_forward == 1` (current
/// namespace), DATA `ip_forward == 1` and DATA IPv6 disabled (kernel.rs
/// `data_ipv6_disabled`, the same check as the chain's DATA preparation).
/// Opens procfs read-only; never writes a sysctl. Requires one thread.
pub(crate) fn admit_forwarding(data_namespace: impl AsFd) -> Result<bool, ActivationError> {
    let host = ForwardingAdmission::probe();
    let (data, ipv6) = super::network_scope(data_namespace, || {
        Ok((
            ForwardingAdmission::probe(),
            super::data_ipv6_disabled().is_ok(),
        ))
    })
    .map_err(ActivationError::Launch)?;
    forwarding_verdict(host, data, ipv6)
}

/// A4: `NativeNetwork::activate_bound` over the chain's moved DOWN links,
/// behind the A2 Offline witness. Receipts that do not match the journalled
/// A1 receipts (a foreign chain, a swapped link) are refused before any read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_links(
    receipts: &Receipts,
    links: BoundReceipts<'_>,
    host: &mut NativeNetwork,
    transport: &mut NativeNetwork,
    data: &mut NativeNetwork,
    offline: &mut (impl OfflineWitness + ?Sized),
    authority: &HostAuthority,
) -> Result<BoundLinks, ActivationError> {
    require_journalled(receipts, links.identities())?;
    let mut offline = Witness(offline);
    NativeNetwork::activate_bound(host, transport, data, links, &mut offline, authority)
        .map_err(network)
}
/// The receipts presented at A4 must be exactly the ones journalled at A1.
fn require_journalled(journal: &Receipts, presented: Identities) -> Result<(), ActivationError> {
    if receipts_from(presented)? != *journal {
        return Err(ActivationError::Refused);
    }
    Ok(())
}
/// Sized adapter so an unsized witness can be passed to `activate_bound`.
struct Witness<'a, W: OfflineWitness + ?Sized>(&'a mut W);
impl<W: OfflineWitness + ?Sized> OfflineWitness for Witness<'_, W> {
    fn verify_offline(&mut self, step: ActivationStep) -> vprouter_network::Result<()> {
        self.0.verify_offline(step)
    }
    fn restore_offline(&mut self) -> vprouter_network::Result<()> {
        self.0.restore_offline()
    }
}

/// Stable digest input: bound identities plus the planned public identity
/// (handshake times and byte counters are volatile and excluded).
fn audit_digest(
    links: &BoundLinks,
    observed: &vprouter_network::PublicWireguard,
) -> Result<[u8; 32], ActivationError> {
    use sha2::Digest;
    let mut device = observed.device.clone();
    for p in &mut device.peers {
        p.handshake_unix = None;
    }
    let bytes = serde_json::to_vec(&(links.namespaces(), links.indices(), &device))
        .map_err(|_| ActivationError::Refused)?;
    Ok(sha2::Sha256::digest(&bytes).into())
}

/// A5: host model + transport metadata + DATA through `ObservedData` (read,
/// bounded confined sample, read), then the planned public identity.
/// Must leave the parent `pristine()`; a tainted parent is a refusal.
///
/// Collects `MAX_EVIDENCE_SAMPLES` (2) DATA observations, not one. An audit
/// needs one, but the operational pin (`PublicBaseline::pin_daemon_observed`)
/// needs exactly two agreeing shapes in **one** evidence set before a
/// transitional one can become the retained daemon baseline, and this is the
/// only collection the `Driver` seam performs. Both reads are on the
/// `observe_public`/`WireguardObserver` path, so the second sample is one more
/// bounded confined child and issues no GetDevice here either: the taint
/// inventory is unchanged and the fences below still hold.
///
/// A5 and the operational re-audits reach this producer through the SAME
/// `Driver::audit` seam, and only A5 may require DATA to still be at the A4
/// bootstrap shape: by the time the ladder re-audits, it has launched the
/// pinned daemon into DATA and that shape is gone. The two are told apart by
/// the one fact that distinguishes them structurally - the DATA observer is
/// adopted inside the A5 step itself and lives exactly as long as the
/// activation, so `ObservedData::activation_unaudited` is true for A5 and for
/// nothing else. A re-audit therefore drops only the bootstrap-shape
/// requirement; the live host model, the TRANSPORT baseline and the planned
/// public device identity are re-proved on every call, and the DATA shape is
/// re-judged against the shape the stage pinned by `audit.rs`
/// `PublicStructure::{pin, verify, health}` over this very evidence. Nothing
/// is relaxed: the composite operational verdict is the same one
/// `BoundStructure` reaches with `BoundLinks` in hand.
pub(crate) fn audit_public(
    links: &BoundLinks,
    host: &mut NativeNetwork,
    transport: &mut NativeNetwork,
    data: &mut ObservedData,
) -> Result<PublicAudit, ActivationError> {
    if !vprouter_core::secret_boundary::pristine() {
        return Err(ActivationError::Tainted);
    }
    let activation = data.activation_unaudited();
    let (evidence, baseline) = links
        .observe_public_evidence(host, transport, data)
        .map_err(network)?;
    let observed = if activation {
        baseline.audit_observed(&evidence)
    } else {
        baseline.audit_identity(&evidence)
    }
    .map_err(network)?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err(ActivationError::Tainted);
    }
    let audit = PublicAudit {
        digest: audit_digest(links, &observed)?,
        observed_at: vprouter_core::health::boot_seconds(),
        public: Some(Public { baseline, evidence }),
    };
    if activation {
        // Only after the strict A5 verdict was accepted: a refused A5 must not
        // turn the next attempt into a re-audit.
        data.claim_activation_audit();
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vprouter_network::Error as N;
    #[derive(Default)]
    struct Fake {
        log: Vec<&'static str>,
        restore: Option<N>,
        verify: Option<N>,
    }
    impl OfflineWitness for Fake {
        fn verify_offline(&mut self, step: ActivationStep) -> vprouter_network::Result<()> {
            assert_eq!(step, ActivationStep::Baseline);
            self.log.push("verify");
            self.verify.map_or(Ok(()), Err)
        }
        fn restore_offline(&mut self) -> vprouter_network::Result<()> {
            self.log.push("restore");
            self.restore.map_or(Ok(()), Err)
        }
    }
    fn ids() -> Identities {
        ([(1, 10), (1, 11), (1, 12)], [4, 5, 6])
    }
    /// The widened A5 result: the digest and the observation anchor are the
    /// audit's identity, and the audited evidence travels with it so a
    /// continuation that has lost reach of `BoundLinks` can still re-judge a
    /// daemon shape. A synthesized lab audit carries no evidence at all, which
    /// is why `audit.rs` `PublicStructure::{pin, verify, health}` refuse for a
    /// fake driver instead of falling back to a tainting read.
    #[test]
    fn a_public_audit_round_trips_its_digest_anchor_and_evidence() {
        let audit = PublicAudit::lab([7; 32], 12.5);
        assert_eq!(audit.digest(), [7; 32]);
        assert_eq!(audit.observed_at(), 12.5);
        assert!(audit.public().is_none());
        assert!(audit.evidence().is_none());
        // Not `Copy` any more: a clone is a full, equal copy of the audit.
        assert_eq!(audit.clone(), audit);
        assert_ne!(PublicAudit::lab([8; 32], 12.5), audit);
        assert_ne!(PublicAudit::lab([7; 32], 12.6), audit);
    }

    #[test]
    fn receipts_are_distinct_nonzero_and_must_match_the_journal() {
        let r = receipts_from(ids()).unwrap();
        assert_eq!(r.links, [4, 5, 6]);
        assert_eq!(r.namespaces[2], Identity { dev: 1, ino: 12 });
        let (mut ns, mut ix) = ids();
        ns[2] = ns[0];
        assert_eq!(receipts_from((ns, ix)), Err(ActivationError::Refused));
        ix[1] = 0;
        assert_eq!(receipts_from((ids().0, ix)), Err(ActivationError::Refused));
        assert_eq!(require_journalled(&r, ids()), Ok(()));
        // A foreign chain (other DATA namespace, other WireGuard index) or a
        // swapped pair is refused before activate_bound reads anything.
        let (mut ns, mut ix) = ids();
        ns[2] = (1, 99);
        assert_eq!(
            require_journalled(&r, (ns, ids().1)),
            Err(ActivationError::Refused)
        );
        ix[2] = 7;
        assert_eq!(
            require_journalled(&r, (ids().0, ix)),
            Err(ActivationError::Refused)
        );
        let (_, ix) = ids();
        assert_eq!(
            require_journalled(&r, (ids().0, [ix[1], ix[0], ix[2]])),
            Err(ActivationError::Refused)
        );
    }
    #[test]
    fn offline_is_installed_then_read_back_and_restore_failure_is_lost() {
        let mut w = Fake::default();
        assert_eq!(enter_offline(&mut w), Ok(true));
        assert_eq!(w.log, ["restore", "verify"]);
        let mut w = Fake {
            verify: Some(N::Drifted),
            ..Fake::default()
        };
        assert_eq!(
            enter_offline(&mut w),
            Err(ActivationError::Network(N::Drifted))
        );
        let mut w = Fake {
            restore: Some(N::Interrupted),
            ..Fake::default()
        };
        assert_eq!(
            enter_offline(&mut w),
            Err(ActivationError::Network(N::Interrupted))
        );
        assert_eq!(w.log, ["restore"]);
        assert_eq!(restore_offline(&mut w), Err(ActivationError::OfflineLost));
        let w: &mut dyn OfflineWitness = &mut Fake::default();
        assert_eq!(restore_offline(w), Ok(()));
    }
    #[test]
    fn forwarding_admission_is_read_only_and_maps_each_refusal() {
        let on = || Ok(ForwardingAdmission { host_ipv4: true });
        let off = || Ok(ForwardingAdmission { host_ipv4: false });
        assert_eq!(forwarding_verdict(on(), on(), true), Ok(true));
        assert_eq!(
            forwarding_verdict(off(), on(), true),
            Err(ActivationError::Forwarding {
                scope: 0,
                refusal: Refusal::HostIpv4ForwardingDisabled
            })
        );
        assert_eq!(
            forwarding_verdict(on(), Err(Refusal::HostIpv4ForwardingUnreadable), true),
            Err(ActivationError::Forwarding {
                scope: 2,
                refusal: Refusal::HostIpv4ForwardingUnreadable
            })
        );
        assert_eq!(
            forwarding_verdict(on(), off(), true),
            Err(ActivationError::Forwarding {
                scope: 2,
                refusal: Refusal::HostIpv4ForwardingDisabled
            })
        );
        assert_eq!(
            forwarding_verdict(on(), on(), false),
            Err(ActivationError::DataIpv6)
        );
        // The producer has no write path: only probe() reads appear in it.
        let src = include_str!("activation.rs");
        let body = &src[src.find("fn admit_forwarding").unwrap()..src.find("/// A4:").unwrap()];
        assert!(!body.contains("write") && !body.contains("OpenOptions"));
    }
    #[test]
    fn activation_errors_map_to_fixed_launch_errors() {
        for (a, e) in [
            (ActivationError::Unavailable, Error::LaunchUnavailable),
            (ActivationError::Refused, Error::OwnershipMismatch),
            (ActivationError::OfflineLost, Error::NetworkPolicy),
            (ActivationError::DataIpv6, Error::NetworkPolicy),
            (
                ActivationError::Forwarding {
                    scope: 0,
                    refusal: Refusal::HostIpv4ForwardingDisabled,
                },
                Error::NetworkPolicy,
            ),
            (ActivationError::Tainted, Error::UnsafeInput),
            (
                ActivationError::Network(N::Drifted),
                Error::NetworkOperation,
            ),
            (ActivationError::Launch(Error::Deadline), Error::Deadline),
        ] {
            assert_eq!(a.launch(), e);
        }
    }
}
