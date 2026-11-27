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
#[derive(Debug)]
pub(crate) struct GuardStart {
    /// The deployment digest from argv, re-verified by the owner.
    deployment: [u8; 32],
    /// FROZEN wave-5 handoff (integrator, D12): the owner's spine result,
    /// fork-copied into this guard. `None` until W5-A forks with custody.
    custody: Option<InheritedCustody>,
}
impl GuardStart {
    pub(crate) fn new(deployment: [u8; 32]) -> Self {
        Self {
            deployment,
            custody: None,
        }
    }
    /// FROZEN (D12): called by the owner side (W5-A) inside the fork closure.
    pub(crate) fn with_custody(deployment: [u8; 32], custody: InheritedCustody) -> Self {
        Self {
            deployment,
            custody: Some(custody),
        }
    }
    pub(crate) fn deployment(&self) -> &[u8; 32] {
        &self.deployment
    }
    /// FROZEN (D12): the guard side (W5-B) takes the custody exactly once.
    pub(crate) fn take_custody(&mut self) -> Option<InheritedCustody> {
        self.custody.take()
    }
}

/// FROZEN wave-5 handoff (integrator, D11/D12). The owner runs the custody
/// spine (start step 6c) and forks the guard with the resulting
/// `BootstrappedOwner`. The fork copy is inert in the guard: every spine
/// native checks `creator == getpid()`. The guard must rebind it (remote
/// journal, descriptor identities re-verified, natives re-homed) before any
/// use. The private contents and the rebind belong to W5-B; the owner side
/// (W5-A) only calls [`InheritedCustody::new`]. Dropping it unrebound retains
/// every resource (`BootstrappedOwner`'s own `Drop`), it never deletes one.
pub(crate) struct InheritedCustody {
    #[allow(dead_code)] // W5-B: consumed by the guard-side rebind.
    owner: super::attachment::operational::bootstrap::BootstrappedOwner,
}
impl InheritedCustody {
    /// FROZEN (D12).
    pub(crate) fn new(owner: super::attachment::operational::bootstrap::BootstrappedOwner) -> Self {
        Self { owner }
    }
}
impl std::fmt::Debug for InheritedCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InheritedCustody { .. }")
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
    // D12: until W5-B lands the rebind, any inherited custody is held unused
    // for the whole lifecycle and retained on drop; `ProductChain` still ends
    // `Unavailable(OwnerCustody)`.
    let GuardStart {
        deployment,
        custody: _held,
    } = start;
    // Loaded once per lifecycle and lent to every continuation the driver
    // starts; it outlives the driver, so no handle borrows the driver itself.
    let loaded = product::Loaded::default();
    let mut driver = product::Product::new(owner, &loaded, deployment, owner.domains().exit_id());
    engine::Engine::new(link, owner, &BootClock).run(&mut driver)
}
