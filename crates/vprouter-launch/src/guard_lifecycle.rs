//! Guard-side lifecycle (P55 §2.2/§2.4): container → staging → spine →
//! activation → operation, plus enrollment and the guard half of stop.
//!
//! Owned by WP-M. The signature of [`run`] and [`GuardStart::new`] is frozen
//! by the integrator: WP-L calls exactly these from the guard closure of
//! `PendingOwner::fork`. WP-M may add private fields to [`GuardStart`] and
//! fill them inside `new` from what `GuardOwner` and the domains provide.
//!
//! [`engine`] owns ordering, progress, request servicing and the heartbeat;
//! [`product`] owns resources and names every dependency it cannot reach as a
//! typed seam. See `docs/rust-v2/guard-lifecycle.md`.
use super::Result;
use super::guard_link::OwnerLink;
use super::owner::GuardOwner;

pub(crate) mod chain;
pub(crate) mod engine;
#[cfg(test)]
pub(crate) mod lab;
pub(crate) mod product;
pub(crate) mod spine;
#[cfg(test)]
mod tests;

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

impl engine::Heart for GuardOwner {
    fn beat(&self) -> Result<()> {
        self.heartbeat()
    }
}
/// CLOCK_BOOTTIME and a bounded blocking sleep (never a spin).
pub(crate) struct BootClock;
impl engine::Clock for BootClock {
    fn now(&self) -> f64 {
        vprouter_core::health::boot_seconds()
    }
    fn sleep(&self, duration: std::time::Duration) {
        std::thread::sleep(duration);
    }
}

/// Guard lifecycle entry. Returns `Ok(())` only after a complete guard stop
/// half; a failed step is reported as `Failed{step}` and returned as `Err`.
/// A BLOCKED step parks the guard (heartbeat and requests still serviced)
/// until `Stop`, or until `Enroll` resolves an `enrollment_required` park.
pub(crate) fn run(owner: &GuardOwner, link: &dyn OwnerLink, start: GuardStart) -> Result<()> {
    // Loaded once per lifecycle and lent to every continuation the driver
    // starts; it outlives the driver, so no handle borrows the driver itself.
    let loaded = product::Loaded::default();
    let mut driver =
        product::Product::new(owner, &loaded, start.deployment, owner.domains().exit_id());
    engine::Engine::new(link, owner, &BootClock).run(&mut driver)
}
