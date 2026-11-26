//! Guard-side lifecycle (P55 §2.2/§2.4): container → staging → spine →
//! activation → operation, plus enrollment and the guard half of stop.
//!
//! Owned by WP-M. The signature of [`run`] and [`GuardStart::new`] is frozen
//! by the integrator: WP-L calls exactly these from the guard closure of
//! `PendingOwner::fork`. WP-M may add private fields to [`GuardStart`] and
//! fill them inside `new` from what `GuardOwner` and the domains provide.
use super::guard_link::{GuardProgress, GuardStep, OwnerLink};
use super::owner::GuardOwner;
use super::{Error, Result};
use vprouter_core::status_document::StatusReason;

/// What the guard needs to start a lifecycle that the owner can give it
/// without reading profiles or secrets.
#[derive(Clone, Debug)]
pub(crate) struct GuardStart {
    /// The deployment digest from argv, re-verified by the owner.
    deployment: [u8; 32],
}
impl GuardStart {
    pub(crate) fn new(deployment: [u8; 32]) -> Self {
        Self { deployment }
    }
    pub(crate) fn deployment(&self) -> &[u8; 32] {
        &self.deployment
    }
}

/// Guard lifecycle entry. Returns when the lifecycle is terminal (stop, or a
/// failure after terminalization). Until WP-M lands, it reports BLOCKED at the
/// first step and returns `LaunchUnavailable`.
pub(crate) fn run(owner: &GuardOwner, link: &dyn OwnerLink, start: GuardStart) -> Result<()> {
    let _ = (owner, start);
    link.report(GuardProgress::Blocked {
        step: GuardStep::Container,
        reason: StatusReason::GuardUnavailable,
    })?;
    Err(Error::LaunchUnavailable)
}
