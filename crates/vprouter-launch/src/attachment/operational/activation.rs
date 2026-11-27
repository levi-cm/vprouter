//! Activation continuation (P55 §1.3):
//! `BootstrappedOwner -> PendingActivation -> ActivatedOwner`.
//!
//! A1 journal `ActivationIntent` (durable) -> A2 three-scope Offline + readback
//! -> A3 read-only forwarding admission -> A4 `activate_bound` over chain
//! receipts -> A5 secret-free public audit -> A6 fresh Bootstrap, then
//! journal `ActivationResult`. Bootstrap is left (A2) before any link change
//! and re-entered (A6) only after the full public audit, so links never change
//! while a permit is installed. Every failure at or after A2 restores Offline
//! before custody is retained; nothing is released, deleted or reused.
//!
//! Both handles are one pointer and retain custody on Drop (bootstrap.rs
//! style). The parent never reads WireGuard state (`pristine()` for life).
use super::super::super::{
    kernel::activation::{self as seam, ActivationError, PublicAudit, Receipts},
    owned::preparation::activation::{FreshLifecycle, Intent, Outcome},
};
use super::bootstrap::BootstrappedOwner;
use std::cell::RefCell;

pub(crate) type Result<T> = std::result::Result<T, ActivationError>;

/// Seam for A1–A6. The product implementation is [`Product`]; tests inject
/// faults through a fake. `Ok(false)`/`Ok(None)` means "still pending".
pub(crate) trait Driver: 'static {
    type Links: 'static;
    fn receipts(&mut self) -> Result<Receipts>;
    fn start_intent(&mut self, receipts: &Receipts) -> Result<Intent>;
    fn poll_intent(&mut self, intent: &Intent) -> Result<bool>;
    fn offline(&mut self) -> Result<bool>;
    fn restore_offline(&mut self) -> Result<()>;
    fn forwarding(&mut self) -> Result<bool>;
    fn links(&mut self, receipts: &Receipts) -> Result<Option<Self::Links>>;
    fn audit(&mut self, links: &Self::Links) -> Result<Option<PublicAudit>>;
    fn rebootstrap(&mut self) -> Result<Option<FreshLifecycle>>;
    fn start_result(&mut self, intent: &Intent, outcome: &Outcome) -> Result<()>;
    fn poll_result(&mut self, intent: &Intent, outcome: &Outcome) -> Result<bool>;
    fn fail(&mut self, e: ActivationError);
    fn collect(&mut self);
    fn reaped(&self) -> bool;
    fn take_enforcement(&mut self) -> Result<vprouter_netfilter::Enforcement> {
        Err(ActivationError::Refused)
    }
}

/// Everything A1–A6 borrow from the retained custody chain, lent for one step
/// at a time. The receipts are borrowed from the chain's verified moves
/// (`BoundReceipts::from_moves`) and stay with them on every outcome; DATA is
/// handed over as a network only until A5 adopts it into `observed`.
pub(crate) struct Parts<'a> {
    pub(crate) receipts: vprouter_network::BoundReceipts<'a>,
    pub(crate) host: &'a mut vprouter_network::NativeNetwork,
    pub(crate) transport: &'a mut vprouter_network::NativeNetwork,
    pub(crate) data: &'a mut Option<vprouter_network::NativeNetwork>,
    pub(crate) observed: &'a mut Option<vprouter_network::ObservedData>,
    pub(crate) data_namespace: std::os::fd::BorrowedFd<'a>,
    /// Three-scope Offline: `vprouter_network::EnforcementOffline` in product.
    pub(crate) offline: &'a mut dyn vprouter_network::OfflineWitness,
    pub(crate) authority: &'a vprouter_network::HostAuthority,
}
/// Lends [`Parts`] from the custody chain that holds them. Implemented by the
/// chain's owner: the move receipts live in `HostAddedPrimary`, the scope
/// networks and `Enforcement` with the transport owner.
pub(crate) trait Custody: 'static {
    fn parts(&mut self) -> Result<Parts<'_>>;
    /// A6: a fresh three-scope Bootstrap lifecycle (never the consumed chain).
    /// `Ok(Some(lifecycle))` once every scope is installed AND read back as
    /// Bootstrap. It is journalled inside `ActivationResult` (A6), never as
    /// further `preparation.bootstrap` histories, which stay capped at the
    /// three chain histories the intent digests. On `Err` the implementation
    /// has already restored three-scope Offline (`Enforcement::bootstrap`).
    fn fresh_bootstrap(&mut self) -> Result<Option<FreshLifecycle>>;
    fn take_enforcement(&mut self) -> Result<vprouter_netfilter::Enforcement> {
        Err(ActivationError::Refused)
    }
    fn stop_offline_until(&mut self, _deadline: std::time::Instant) -> super::super::Result<()> {
        Err(super::super::Error::NetworkPolicy)
    }
}

/// Product driver: owns the consumed `BootstrappedOwner` (its journal service
/// and retained chain) and calls the kernel/activation.rs producers over the
/// borrowed custody.
enum Journal {
    Owner(BootstrappedOwner),
    Guard(super::super::super::owner::JournalClient),
}

pub(crate) struct Product {
    journal: Journal,
    custody: Box<dyn Custody>,
}
impl Product {
    fn stop_offline_until(&mut self, end: std::time::Instant) -> super::super::Result<()> {
        self.custody.stop_offline_until(end)
    }
}
impl Driver for Product {
    type Links = vprouter_network::BoundLinks;
    fn receipts(&mut self) -> Result<Receipts> {
        if let Journal::Owner(owner) = &self.journal {
            owner.require_complete().map_err(ActivationError::Launch)?;
        }
        seam::chain_receipts(&self.custody.parts()?.receipts)
    }
    fn start_intent(&mut self, r: &Receipts) -> Result<Intent> {
        match &mut self.journal {
            Journal::Owner(owner) => owner
                .service_mut()
                .map_err(ActivationError::Launch)?
                .start_activation_intent(r.namespaces, r.links),
            Journal::Guard(client) => client.start_activation_intent(r.namespaces, r.links),
        }
        .map_err(ActivationError::Launch)
    }
    fn poll_intent(&mut self, intent: &Intent) -> Result<bool> {
        match &mut self.journal {
            Journal::Owner(owner) => owner
                .service_mut()
                .map_err(ActivationError::Launch)?
                .poll_activation_intent(intent),
            Journal::Guard(client) => client.poll_activation_intent(intent),
        }
        .map_err(ActivationError::Launch)
    }
    fn offline(&mut self) -> Result<bool> {
        seam::enter_offline(self.custody.parts()?.offline)
    }
    fn restore_offline(&mut self) -> Result<()> {
        seam::restore_offline(self.custody.parts()?.offline)
    }
    fn forwarding(&mut self) -> Result<bool> {
        seam::admit_forwarding(self.custody.parts()?.data_namespace)
    }
    fn links(&mut self, r: &Receipts) -> Result<Option<Self::Links>> {
        let p = self.custody.parts()?;
        let data = p.data.as_mut().ok_or(ActivationError::Refused)?;
        seam::bind_links(
            r,
            p.receipts,
            p.host,
            p.transport,
            data,
            p.offline,
            p.authority,
        )
        .map(Some)
    }
    fn audit(&mut self, links: &Self::Links) -> Result<Option<PublicAudit>> {
        let p = self.custody.parts()?;
        if p.observed.is_none() {
            let adopted = vprouter_network::ObservedData::adopt(p.data, p.data_namespace)
                .map_err(ActivationError::Network)?;
            *p.observed = Some(adopted);
        }
        let observed = p.observed.as_mut().ok_or(ActivationError::Refused)?;
        seam::audit_public(links, p.host, p.transport, observed).map(Some)
    }
    fn rebootstrap(&mut self) -> Result<Option<FreshLifecycle>> {
        self.custody.fresh_bootstrap()
    }
    fn start_result(&mut self, intent: &Intent, outcome: &Outcome) -> Result<()> {
        match &mut self.journal {
            Journal::Owner(owner) => owner
                .service_mut()
                .map_err(ActivationError::Launch)?
                .start_activation_result(intent, outcome.clone()),
            Journal::Guard(client) => client.start_activation_result(intent, outcome.clone()),
        }
        .map_err(ActivationError::Launch)
    }
    fn poll_result(&mut self, intent: &Intent, outcome: &Outcome) -> Result<bool> {
        match &mut self.journal {
            Journal::Owner(owner) => owner
                .service_mut()
                .map_err(ActivationError::Launch)?
                .poll_activation_result(intent, outcome),
            Journal::Guard(client) => client.poll_activation_result(intent, outcome),
        }
        .map_err(ActivationError::Launch)
    }
    fn fail(&mut self, e: ActivationError) {
        if let Journal::Owner(owner) = &mut self.journal {
            owner.fail(e.launch());
        }
    }
    fn collect(&mut self) {
        if let Journal::Owner(owner) = &mut self.journal {
            owner.collect();
        }
    }
    fn reaped(&self) -> bool {
        match &self.journal {
            Journal::Owner(owner) => owner.reaped(),
            Journal::Guard(_) => true,
        }
    }
    fn take_enforcement(&mut self) -> Result<vprouter_netfilter::Enforcement> {
        self.custody.take_enforcement()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Receipts,
    Intent,
    IntentDurable,
    Offline,
    Forwarding,
    Links,
    Audit,
    Bootstrap,
    Result,
    ResultDurable,
    Complete,
}
struct Native<D: Driver> {
    creator: u32,
    driver: D,
    step: Step,
    receipts: Option<Receipts>,
    intent: Option<Intent>,
    /// Set before A2 is first attempted: any later failure restores Offline.
    offline_entered: bool,
    links: Option<D::Links>,
    audit: Option<PublicAudit>,
    outcome: Option<Outcome>,
    failure: Option<ActivationError>,
    #[cfg(test)]
    anchor: std::rc::Rc<()>,
}
pub(crate) struct PendingActivation<D: Driver = Product> {
    native: Option<Box<Native<D>>>,
}
pub(crate) struct ActivatedOwner<D: Driver = Product> {
    native: Option<Box<Native<D>>>,
}
trait Retained {
    fn creator(&self) -> u32;
    fn collect(&mut self);
    fn reaped(&self) -> bool;
}
// Same heap-owned bundle on retention; the pointee never moves to the stack.
thread_local! {static RETAINED: RefCell<Vec<Box<dyn Retained>>> = const { RefCell::new(Vec::new()) };}

impl<D: Driver> Native<D> {
    fn new(driver: D) -> Box<Self> {
        Box::new(Self {
            creator: std::process::id(),
            driver,
            step: Step::Receipts,
            receipts: None,
            intent: None,
            offline_entered: false,
            links: None,
            audit: None,
            outcome: None,
            failure: None,
            #[cfg(test)]
            anchor: std::rc::Rc::new(()),
        })
    }
    fn require_creator(&self) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(ActivationError::Refused);
        }
        Ok(())
    }
    /// Fail closed: restore Offline once if A2 was ever attempted. A failed
    /// restore escalates to `OfflineLost`; custody is kept either way.
    fn fail(&mut self, e: ActivationError) {
        if self.creator != std::process::id() || self.failure.is_some() {
            return;
        }
        let e = if self.offline_entered && self.driver.restore_offline().is_err() {
            ActivationError::OfflineLost
        } else {
            e
        };
        self.failure = Some(e);
        self.driver.fail(e);
    }
    fn advance(&mut self) -> Result<()> {
        loop {
            let next = match self.step {
                Step::Receipts => {
                    self.receipts = Some(self.driver.receipts()?);
                    true
                }
                Step::Intent => {
                    let r = self.receipts.as_ref().ok_or(ActivationError::Refused)?;
                    let intent = self.driver.start_intent(r)?;
                    if intent.namespaces() != r.namespaces || intent.links() != r.links {
                        return Err(ActivationError::Refused);
                    }
                    self.intent = Some(intent);
                    true
                }
                Step::IntentDurable => {
                    let i = self.intent.as_ref().ok_or(ActivationError::Refused)?;
                    self.driver.poll_intent(i)?
                }
                Step::Offline => {
                    self.offline_entered = true;
                    self.driver.offline()?
                }
                Step::Forwarding => self.driver.forwarding()?,
                Step::Links => {
                    let r = self.receipts.as_ref().ok_or(ActivationError::Refused)?;
                    match self.driver.links(r)? {
                        Some(l) => {
                            self.links = Some(l);
                            true
                        }
                        None => false,
                    }
                }
                Step::Audit => {
                    let l = self.links.as_ref().ok_or(ActivationError::Refused)?;
                    match self.driver.audit(l)? {
                        Some(a) => {
                            self.audit = Some(a);
                            true
                        }
                        None => false,
                    }
                }
                Step::Bootstrap => match self.driver.rebootstrap()? {
                    Some(fresh) => {
                        let a = self.audit.as_ref().ok_or(ActivationError::Refused)?;
                        let now = vprouter_core::health::boot_seconds();
                        self.outcome = Some(Outcome::new(a.digest(), fresh, now));
                        true
                    }
                    None => false,
                },
                Step::Result => {
                    let i = self.intent.as_ref().ok_or(ActivationError::Refused)?;
                    let o = self.outcome.as_ref().ok_or(ActivationError::Refused)?;
                    self.driver.start_result(i, o)?;
                    true
                }
                Step::ResultDurable => {
                    let i = self.intent.as_ref().ok_or(ActivationError::Refused)?;
                    let o = self.outcome.as_ref().ok_or(ActivationError::Refused)?;
                    self.driver.poll_result(i, o)?
                }
                Step::Complete => return Ok(()),
            };
            if !next {
                return Ok(());
            }
            self.step = match self.step {
                Step::Receipts => Step::Intent,
                Step::Intent => Step::IntentDurable,
                Step::IntentDurable => Step::Offline,
                Step::Offline => Step::Forwarding,
                Step::Forwarding => Step::Links,
                Step::Links => Step::Audit,
                Step::Audit => Step::Bootstrap,
                Step::Bootstrap => Step::Result,
                Step::Result => Step::ResultDurable,
                Step::ResultDurable | Step::Complete => Step::Complete,
            };
        }
    }
}
impl<D: Driver> Retained for Native<D> {
    fn creator(&self) -> u32 {
        self.creator
    }
    fn collect(&mut self) {
        if self.creator == std::process::id() {
            self.driver.collect();
        }
    }
    fn reaped(&self) -> bool {
        self.driver.reaped()
    }
}
fn retain<D: Driver>(mut n: Box<Native<D>>) {
    if n.creator != std::process::id() {
        std::mem::forget(n);
        return;
    }
    n.fail(ActivationError::Launch(super::super::Error::Interrupted));
    RETAINED.with(|r| r.borrow_mut().push(n));
}
pub(super) fn poll_retained() {
    RETAINED.with(|r| {
        for n in r.borrow_mut().iter_mut() {
            n.collect();
        }
    });
}
pub(super) fn children_reaped() -> bool {
    RETAINED.with(|r| {
        r.borrow()
            .iter()
            .all(|n| n.creator() != std::process::id() || n.reaped())
    })
}

impl PendingActivation<Product> {
    pub(in super::super::super) fn from_guard(
        custody: super::custody::RetainedCustody,
        client: super::super::super::owner::JournalClient,
    ) -> Self {
        Self::with_driver(Product {
            journal: Journal::Guard(client),
            custody: Box::new(custody),
        })
    }

    pub(crate) fn stop_offline_until(
        &mut self,
        end: std::time::Instant,
    ) -> super::super::Result<()> {
        stop_owned_custody(self.native.as_deref_mut(), end)
    }

    /// Consumes the completed Bootstrap owner only once it verifies complete;
    /// on refusal the slot is left untouched.
    pub(crate) fn new(
        slot: &mut Option<BootstrappedOwner>,
        custody: Box<dyn Custody>,
    ) -> Result<Self> {
        let owner = slot
            .as_ref()
            .ok_or(ActivationError::Launch(super::super::Error::Interrupted))?;
        owner.require_complete().map_err(ActivationError::Launch)?;
        let owner = slot
            .take()
            .ok_or(ActivationError::Launch(super::super::Error::Interrupted))?;
        Ok(Self::with_driver(Product {
            journal: Journal::Owner(owner),
            custody,
        }))
    }
}
impl<D: Driver> PendingActivation<D> {
    fn with_driver(driver: D) -> Self {
        Self {
            native: Some(Native::new(driver)),
        }
    }
    pub(crate) fn poll(&mut self) -> Result<Option<ActivatedOwner<D>>> {
        let n = self
            .native
            .as_mut()
            .ok_or(ActivationError::Launch(super::super::Error::Interrupted))?;
        n.require_creator()?;
        if let Some(e) = n.failure {
            n.driver.collect();
            return Err(e);
        }
        match n.advance() {
            Ok(()) if n.step == Step::Complete => Ok(Some(ActivatedOwner {
                native: self.native.take(),
            })),
            Ok(()) => Ok(None),
            Err(e) => {
                n.fail(e);
                n.driver.collect();
                Err(n.failure.unwrap_or(e))
            }
        }
    }
}
/// Public API consumed by `PendingOperation` (WP-F). All accessors refuse in a
/// forked child and after any failure; none grants READY or a permit.
impl<D: Driver> ActivatedOwner<D> {
    fn live(&self) -> Result<&Native<D>> {
        let n = self
            .native
            .as_deref()
            .ok_or(ActivationError::Launch(super::super::Error::Interrupted))?;
        n.require_creator()?;
        match n.failure {
            Some(e) => Err(e),
            None => Ok(n),
        }
    }
    /// Durable A1 record.
    pub(crate) fn intent(&self) -> Result<&Intent> {
        self.live()?.intent.as_ref().ok_or(ActivationError::Refused)
    }
    /// Durable A6 record.
    pub(crate) fn outcome(&self) -> Result<&Outcome> {
        self.live()?
            .outcome
            .as_ref()
            .ok_or(ActivationError::Refused)
    }
    pub(crate) fn receipts(&self) -> Result<Receipts> {
        self.live()?.receipts.ok_or(ActivationError::Refused)
    }
    /// Retained UP links from A4 (`vprouter_network::BoundLinks` in product).
    pub(crate) fn links(&self) -> Result<&D::Links> {
        self.live()?.links.as_ref().ok_or(ActivationError::Refused)
    }
    /// Last accepted A5 public audit.
    pub(crate) fn audit(&self) -> Result<PublicAudit> {
        self.live()?.audit.clone().ok_or(ActivationError::Refused)
    }
    /// Hand the same verified actuators to O1. The receiving audit owns
    /// Offline recovery from this point, including failures constructing O1.
    pub(crate) fn take_enforcement(&mut self) -> Result<vprouter_netfilter::Enforcement> {
        self.live()?;
        let native = self.native.as_deref_mut().ok_or(ActivationError::Refused)?;
        let enforcement = native.driver.take_enforcement()?;
        native.offline_entered = false;
        Ok(enforcement)
    }
    /// Fresh A5 public audit. Any failure (including `Unavailable`) restores
    /// Offline and poisons this owner; it keeps custody until dropped.
    pub(crate) fn reaudit(&mut self) -> Result<PublicAudit> {
        self.live()?;
        let n = self
            .native
            .as_deref_mut()
            .ok_or(ActivationError::Launch(super::super::Error::Interrupted))?;
        let result = match n.links.as_ref() {
            Some(l) => n.driver.audit(l),
            None => Err(ActivationError::Refused),
        }
        .and_then(|audit| audit.ok_or(ActivationError::Refused));
        match result {
            Ok(a) => {
                n.audit = Some(a.clone());
                Ok(a)
            }
            Err(e) => {
                n.fail(e);
                n.driver.collect();
                Err(n.failure.unwrap_or(e))
            }
        }
    }
    /// Poll-driven child collection for the retained chain.
    pub(crate) fn collect(&mut self) {
        if let Some(n) = self.native.as_deref_mut() {
            Retained::collect(n);
        }
    }
}
impl ActivatedOwner<Product> {
    pub(crate) fn stop_offline_until(
        &mut self,
        end: std::time::Instant,
    ) -> super::super::Result<()> {
        stop_owned_custody(self.native.as_deref_mut(), end)
    }
}

fn stop_owned_custody(
    native: Option<&mut Native<Product>>,
    end: std::time::Instant,
) -> super::super::Result<()> {
    let native = native.ok_or(super::super::Error::Interrupted)?;
    native.require_creator().map_err(|error| error.launch())?;
    native.driver.stop_offline_until(end)?;
    native.offline_entered = false;
    Ok(())
}

impl<D: Driver> Drop for PendingActivation<D> {
    fn drop(&mut self) {
        if let Some(n) = self.native.take() {
            retain(n);
        }
    }
}
impl<D: Driver> Drop for ActivatedOwner<D> {
    fn drop(&mut self) {
        if let Some(n) = self.native.take() {
            retain(n);
        }
    }
}

#[cfg(test)]
mod tests;
