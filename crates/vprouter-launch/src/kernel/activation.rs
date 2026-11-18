//! Product seams for the activation continuation (P55 §1.3 A2–A6). Safe code
//! only: no fork, descriptor or namespace entry happens here yet.
//!
//! Each seam whose product wiring lives in another work package returns
//! `Err(ActivationError::Unavailable)`, so the product continuation keeps
//! refusing before any Offline transition or link change. The parent stays
//! `secret_boundary::pristine()`: no seam may call `NativeNetwork::observe`,
//! `configuration` or `wireguard` on a namespace that holds WireGuard
//! (runtime-plan.md "Activation"; native.rs GetDevice marks ingress).
use super::super::{Error, owned::Identity};

/// Typed activation failure. Carries no external payload or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivationError {
    /// Product wiring for this seam is owned by another work package.
    Unavailable,
    /// Ordering or custody refusal inside the continuation.
    Refused,
    /// Three-scope Offline could not be restored after a failure. Every
    /// resource stays retained and the lifecycle must be treated as drifted.
    OfflineLost,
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
            ActivationError::OfflineLost => Error::NetworkPolicy,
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
/// scopes plus the projected `PublicWireguard` of DATA.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PublicAudit {
    digest: [u8; 32],
    observed_at: f64,
}
impl PublicAudit {
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(crate) fn observed_at(&self) -> f64 {
        self.observed_at
    }
    #[cfg(test)]
    pub(crate) fn lab(digest: [u8; 32], observed_at: f64) -> Self {
        Self {
            digest,
            observed_at,
        }
    }
}

/// Receipts for A1/A4 from the chain's verified moves.
pub(crate) fn chain_receipts() -> Result<Receipts, ActivationError> {
    // integration (WP-D): VerifiedWireguardMove / VerifiedVethHostMove
    // accessors for the moved DownLink and its verified namespace.
    Err(ActivationError::Unavailable)
}

/// A2: leave Bootstrap for three-scope Offline via the fixed netfilter_role
/// child, then read Offline back. `Ok(true)` only after the readback.
pub(crate) fn enter_offline() -> Result<bool, ActivationError> {
    // integration (netfilter_role): fixed Offline job + Offline readback.
    Err(ActivationError::Unavailable)
}

/// Rollback for every failure at or after A2. Must be idempotent.
pub(crate) fn restore_offline() -> Result<(), ActivationError> {
    // integration (netfilter_role): same fixed Offline job, readback only.
    Err(ActivationError::Unavailable)
}

/// A3: read-only forwarding/IPv6 admission (host ip_forward==1, DATA
/// ip_forward==1, DATA IPv6 disabled). Never writes a host sysctl.
pub(crate) fn admit_forwarding() -> Result<bool, ActivationError> {
    // integration (WP-B): ForwardingAdmission readback.
    Err(ActivationError::Unavailable)
}

/// A4: `NativeNetwork::activate_bound` over the chain's moved DOWN links,
/// behind the A2 Offline witness.
pub(crate) fn bind_links(
    _receipts: &Receipts,
) -> Result<Option<vprouter_network::BoundLinks>, ActivationError> {
    // integration (WP-D): BoundReceipts from the moved DownLink receipts and
    // an OfflineWitness over the netfilter_role readback.
    Err(ActivationError::Unavailable)
}

/// A5 seam. Must stay secret-free: never `NativeNetwork::observe()` on DATA.
pub(crate) fn audit_public(
    _links: &vprouter_network::BoundLinks,
) -> Result<PublicAudit, ActivationError> {
    // integration (WP-D): observe_public + PublicWireguard
    Err(ActivationError::Unavailable)
}

/// A6: fresh three-scope Bootstrap through the kernel/bootstrap.rs release
/// gate. Returns the digest journalled in `ActivationResult`.
pub(crate) fn rebootstrap() -> Result<Option<[u8; 32]>, ActivationError> {
    // integration (kernel/bootstrap.rs): fresh lifecycle, not the consumed chain.
    Err(ActivationError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_seams_refuse_and_stay_pristine() {
        let before = vprouter_core::secret_boundary::pristine();
        assert_eq!(chain_receipts(), Err(ActivationError::Unavailable));
        assert_eq!(enter_offline(), Err(ActivationError::Unavailable));
        assert_eq!(restore_offline(), Err(ActivationError::Unavailable));
        assert_eq!(admit_forwarding(), Err(ActivationError::Unavailable));
        assert_eq!(rebootstrap(), Err(ActivationError::Unavailable));
        let receipts = Receipts {
            namespaces: [Identity { dev: 1, ino: 2 }; 3],
            links: [1, 2, 3],
        };
        assert!(matches!(
            bind_links(&receipts),
            Err(ActivationError::Unavailable)
        ));
        assert_eq!(vprouter_core::secret_boundary::pristine(), before);
    }
    #[test]
    fn activation_errors_map_to_fixed_launch_errors() {
        for (a, e) in [
            (ActivationError::Unavailable, Error::LaunchUnavailable),
            (ActivationError::Refused, Error::OwnershipMismatch),
            (ActivationError::OfflineLost, Error::NetworkPolicy),
            (
                ActivationError::Network(vprouter_network::Error::Drifted),
                Error::NetworkOperation,
            ),
            (ActivationError::Launch(Error::Deadline), Error::Deadline),
        ] {
            assert_eq!(a.launch(), e);
        }
    }
}
