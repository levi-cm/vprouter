//! Fake-driver ordering and fault-injection proofs for A1–A6. The fake models
//! the policy state (Bootstrap permit vs Offline), link state and journal; it
//! records any ordering violation instead of panicking inside the driver.
use super::super::super::super::owned::Identity;
use super::super::super::super::owned::preparation::activation::FreshScope;
use super::*;
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ev {
    Receipts,
    StartIntent,
    PollIntent,
    Offline,
    Forwarding,
    Links,
    Audit,
    Rebootstrap,
    StartResult,
    PollResult,
}
const ALL: [Ev; 10] = [
    Ev::Receipts,
    Ev::StartIntent,
    Ev::PollIntent,
    Ev::Offline,
    Ev::Forwarding,
    Ev::Links,
    Ev::Audit,
    Ev::Rebootstrap,
    Ev::StartResult,
    Ev::PollResult,
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Bootstrap,
    Offline,
}
const FAULT: ActivationError = ActivationError::Network(vprouter_network::Error::KernelErrno(1));
const NS: [Identity; 3] = [
    Identity { dev: 9, ino: 1 },
    Identity { dev: 9, ino: 2 },
    Identity { dev: 9, ino: 3 },
];
struct World {
    log: Vec<Ev>,
    fail_at: Option<Ev>,
    pend_once: Option<Ev>,
    pended: bool,
    restore_fails: bool,
    restores: usize,
    policy: Policy,
    links_up: bool,
    audited: bool,
    journal_receipts: Option<Receipts>,
    intent_durable: bool,
    result_durable: bool,
    violations: Vec<&'static str>,
    collected: usize,
    failed: Option<ActivationError>,
    reaped: bool,
}
struct Fake(Rc<RefCell<World>>);
fn world() -> Rc<RefCell<World>> {
    Rc::new(RefCell::new(World {
        log: Vec::new(),
        fail_at: None,
        pend_once: None,
        pended: false,
        restore_fails: false,
        restores: 0,
        policy: Policy::Bootstrap,
        links_up: false,
        audited: false,
        journal_receipts: None,
        intent_durable: false,
        result_durable: false,
        violations: Vec::new(),
        collected: 0,
        failed: None,
        reaped: true,
    }))
}
impl Fake {
    /// Returns `Ok(true)` to proceed with the effect, `Ok(false)` if pending.
    fn enter(&self, ev: Ev) -> Result<bool> {
        let mut w = self.0.borrow_mut();
        w.log.push(ev);
        if w.failed.is_some() {
            w.violations.push("driver used after fail");
        }
        if w.fail_at == Some(ev) {
            return Err(FAULT);
        }
        if w.pend_once == Some(ev) && !w.pended {
            w.pended = true;
            return Ok(false);
        }
        Ok(true)
    }
    fn require(&self, ok: bool, what: &'static str) {
        if !ok {
            self.0.borrow_mut().violations.push(what);
        }
    }
}
impl Driver for Fake {
    type Links = [u32; 3];
    fn receipts(&mut self) -> Result<Receipts> {
        self.enter(Ev::Receipts)?;
        Ok(Receipts {
            namespaces: NS,
            links: [11, 12, 13],
        })
    }
    fn start_intent(&mut self, r: &Receipts) -> Result<Intent> {
        self.enter(Ev::StartIntent)?;
        let r = self.0.borrow().journal_receipts.unwrap_or(*r);
        Ok(Intent::lab(r.namespaces, r.links, 50.))
    }
    fn poll_intent(&mut self, i: &Intent) -> Result<bool> {
        if !self.enter(Ev::PollIntent)? {
            return Ok(false);
        }
        self.require(i.links() == [11, 12, 13], "intent links");
        self.0.borrow_mut().intent_durable = true;
        Ok(true)
    }
    fn offline(&mut self) -> Result<bool> {
        let w = self.0.borrow();
        self.require(w.intent_durable, "offline before durable intent");
        drop(w);
        if !self.enter(Ev::Offline)? {
            return Ok(false);
        }
        self.0.borrow_mut().policy = Policy::Offline;
        Ok(true)
    }
    fn restore_offline(&mut self) -> Result<()> {
        let mut w = self.0.borrow_mut();
        w.restores += 1;
        if w.restore_fails {
            return Err(FAULT);
        }
        w.policy = Policy::Offline;
        Ok(())
    }
    fn forwarding(&mut self) -> Result<bool> {
        self.require(self.0.borrow().policy == Policy::Offline, "forwarding");
        self.enter(Ev::Forwarding)
    }
    fn links(&mut self, r: &Receipts) -> Result<Option<[u32; 3]>> {
        let ok = {
            let w = self.0.borrow();
            w.policy == Policy::Offline && w.intent_durable && w.log.contains(&Ev::Forwarding)
        };
        self.require(ok, "link change outside Offline");
        if !self.enter(Ev::Links)? {
            return Ok(None);
        }
        self.0.borrow_mut().links_up = true;
        Ok(Some(r.links))
    }
    fn audit(&mut self, links: &[u32; 3]) -> Result<Option<PublicAudit>> {
        self.require(self.0.borrow().links_up && *links == [11, 12, 13], "audit");
        if !self.enter(Ev::Audit)? {
            return Ok(None);
        }
        self.0.borrow_mut().audited = true;
        Ok(Some(PublicAudit::lab([5; 32], 60.)))
    }
    fn rebootstrap(&mut self) -> Result<Option<FreshLifecycle>> {
        let ok = {
            let w = self.0.borrow();
            w.audited && w.policy == Policy::Offline
        };
        self.require(ok, "permit before full audit");
        if !self.enter(Ev::Rebootstrap)? {
            return Ok(None);
        }
        self.0.borrow_mut().policy = Policy::Bootstrap;
        let at = vprouter_core::health::boot_seconds();
        Ok(Some([FreshScope::new([6; 32], at); 3]))
    }
    fn start_result(&mut self, i: &Intent, _: &Outcome) -> Result<()> {
        self.require(self.0.borrow().policy == Policy::Bootstrap, "result order");
        self.require(i.requested_at() == 50., "result intent");
        self.enter(Ev::StartResult).map(drop)
    }
    fn poll_result(&mut self, _: &Intent, _: &Outcome) -> Result<bool> {
        if !self.enter(Ev::PollResult)? {
            return Ok(false);
        }
        self.0.borrow_mut().result_durable = true;
        Ok(true)
    }
    fn fail(&mut self, e: ActivationError) {
        self.0.borrow_mut().failed.get_or_insert(e);
    }
    fn collect(&mut self) {
        self.0.borrow_mut().collected += 1;
    }
    fn reaped(&self) -> bool {
        self.0.borrow().reaped
    }
}
fn pending(w: &Rc<RefCell<World>>) -> PendingActivation<Fake> {
    PendingActivation::with_driver(Fake(w.clone()))
}
fn run(p: &mut PendingActivation<Fake>) -> Result<ActivatedOwner<Fake>> {
    for _ in 0..32 {
        if let Some(owner) = p.poll()? {
            return Ok(owner);
        }
    }
    panic!("activation did not settle");
}

#[test]
fn handles_are_one_pointer() {
    let word = std::mem::size_of::<usize>();
    assert_eq!(std::mem::size_of::<PendingActivation>(), word);
    assert_eq!(std::mem::size_of::<ActivatedOwner>(), word);
    assert_eq!(std::mem::size_of::<PendingActivation<Fake>>(), word);
    assert_eq!(std::mem::size_of::<ActivatedOwner<Fake>>(), word);
}

#[test]
fn activation_orders_journal_offline_links_audit_then_permit() {
    let w = world();
    let mut p = pending(&w);
    let mut owner = run(&mut p).expect("activated");
    {
        let w = w.borrow();
        assert_eq!(w.log, ALL);
        assert!(w.violations.is_empty(), "{:?}", w.violations);
        assert_eq!(
            (w.policy, w.links_up, w.restores),
            (Policy::Bootstrap, true, 0)
        );
        assert!(w.intent_durable && w.result_durable);
    }
    assert!(matches!(p.poll(), Err(ActivationError::Launch(_))));
    assert_eq!(owner.receipts().map(|r| r.links), Ok([11, 12, 13]));
    assert_eq!(owner.links(), Ok(&[11, 12, 13]));
    assert_eq!(owner.intent().map(Intent::links), Ok([11, 12, 13]));
    assert_eq!(owner.audit().map(|a| a.digest()), Ok([5; 32]));
    assert!(owner.outcome().is_ok());
    assert_eq!(owner.reaudit().map(|a| a.observed_at()), Ok(60.));
    // A failed re-audit restores Offline and poisons.
    w.borrow_mut().fail_at = Some(Ev::Audit);
    assert_eq!(owner.reaudit(), Err(FAULT));
    assert_eq!(w.borrow().policy, Policy::Offline);
    assert_eq!(w.borrow().restores, 1);
    assert_eq!(owner.links(), Err(FAULT));
    assert_eq!(owner.audit(), Err(FAULT));
    drop(owner);
    // Retained, not released: the fake (and its world) is still held.
    assert_eq!(Rc::strong_count(&w), 2);
    assert_eq!(w.borrow().restores, 1);
}

#[test]
fn mismatched_journal_intent_cannot_enter_offline() {
    for receipt in [
        Receipts {
            namespaces: [NS[0], NS[2], NS[1]],
            links: [11, 12, 13],
        },
        Receipts {
            namespaces: NS,
            links: [11, 12, 14],
        },
    ] {
        let w = world();
        w.borrow_mut().journal_receipts = Some(receipt);
        assert_eq!(pending(&w).poll().err(), Some(ActivationError::Refused));
        let w = w.borrow();
        assert_eq!(w.log, [Ev::Receipts, Ev::StartIntent]);
        assert_eq!((w.policy, w.restores), (Policy::Bootstrap, 0));
        assert!(!w.links_up);
    }
}

#[test]
fn unavailable_reaudit_restores_offline_and_latches() {
    let w = world();
    let mut owner = run(&mut pending(&w)).unwrap();
    w.borrow_mut().pend_once = Some(Ev::Audit);
    assert_eq!(owner.reaudit(), Err(ActivationError::Refused));
    assert_eq!(owner.reaudit(), Err(ActivationError::Refused));
    let w = w.borrow();
    assert_eq!((w.policy, w.restores), (Policy::Offline, 1));
}

#[test]
fn a_refused_enforcement_move_preserves_the_activated_owner() {
    let w = world();
    let mut owner = run(&mut pending(&w)).unwrap();
    assert!(matches!(
        owner.take_enforcement(),
        Err(ActivationError::Refused)
    ));
    assert!(owner.outcome().is_ok());
    drop(owner);
    assert_eq!(w.borrow().policy, Policy::Offline);
}

#[test]
fn every_pending_step_stops_without_advancing() {
    // Receipts, StartIntent and StartResult are one-shot; the rest poll.
    for ev in [
        Ev::PollIntent,
        Ev::Offline,
        Ev::Forwarding,
        Ev::Links,
        Ev::Audit,
        Ev::Rebootstrap,
        Ev::PollResult,
    ] {
        let w = world();
        w.borrow_mut().pend_once = Some(ev);
        let mut p = pending(&w);
        assert!(p.poll().expect("pending").is_none(), "{ev:?}");
        assert_eq!(w.borrow().log.last(), Some(&ev));
        let owner = run(&mut p).expect("activated");
        let w2 = w.borrow();
        assert_eq!(w2.log.iter().filter(|e| **e == ev).count(), 2, "{ev:?}");
        assert!(w2.violations.is_empty(), "{ev:?}: {:?}", w2.violations);
        drop(w2);
        drop(owner);
    }
}

#[test]
fn fault_at_every_step_restores_offline_and_retains_custody() {
    for ev in ALL {
        let w = world();
        w.borrow_mut().fail_at = Some(ev);
        let mut p = pending(&w);
        assert_eq!(run(&mut p).err(), Some(FAULT), "{ev:?}");
        {
            let w = w.borrow();
            let at = ALL.iter().position(|e| *e == ev).unwrap_or(0);
            assert_eq!(w.log, ALL[..=at], "{ev:?}");
            assert!(w.violations.is_empty(), "{ev:?}: {:?}", w.violations);
            assert_eq!(w.failed, Some(FAULT));
            assert!(!w.result_durable, "{ev:?}");
            // The journal is unambiguous: intent is durable iff A2 may have run.
            assert_eq!(w.intent_durable, ev > Ev::PollIntent, "{ev:?}");
            if ev >= Ev::Offline {
                assert_eq!((w.restores, w.policy), (1, Policy::Offline), "{ev:?}");
            } else {
                assert_eq!((w.restores, w.policy), (0, Policy::Bootstrap), "{ev:?}");
                assert!(!w.links_up);
            }
        }
        // Sticky: no new driver work after failure.
        let len = w.borrow().log.len();
        assert_eq!(p.poll().err(), Some(FAULT));
        assert_eq!(w.borrow().log.len(), len);
        drop(p);
        assert_eq!(Rc::strong_count(&w), 2, "{ev:?} retained");
        assert_eq!(w.borrow().restores, usize::from(ev >= Ev::Offline));
        let collected = w.borrow().collected;
        poll_retained();
        assert!(w.borrow().collected > collected);
        assert!(children_reaped());
        w.borrow_mut().reaped = false;
        assert!(!children_reaped());
        w.borrow_mut().reaped = true;
    }
}

#[test]
fn failed_offline_restore_escalates_to_offline_lost() {
    let w = world();
    {
        let mut w = w.borrow_mut();
        w.fail_at = Some(Ev::Links);
        w.restore_fails = true;
    }
    let mut p = pending(&w);
    assert_eq!(run(&mut p).err(), Some(ActivationError::OfflineLost));
    assert_eq!(p.poll().err(), Some(ActivationError::OfflineLost));
    assert_eq!(w.borrow().failed, Some(ActivationError::OfflineLost));
    assert_eq!(w.borrow().restores, 1);
}

#[test]
fn dropping_activated_owner_or_pending_after_offline_restores_offline() {
    let w = world();
    let mut p = pending(&w);
    let owner = run(&mut p).expect("activated");
    assert_eq!(w.borrow().policy, Policy::Bootstrap);
    drop(owner);
    assert_eq!(w.borrow().policy, Policy::Offline);
    assert_eq!(w.borrow().restores, 1);
    assert!(matches!(
        w.borrow().failed,
        Some(ActivationError::Launch(_))
    ));

    let w = world();
    w.borrow_mut().pend_once = Some(Ev::Audit);
    let mut p = pending(&w);
    assert!(p.poll().expect("pending").is_none());
    assert!(w.borrow().links_up);
    drop(p);
    assert_eq!(
        (w.borrow().policy, w.borrow().restores),
        (Policy::Offline, 1)
    );
    assert_eq!(Rc::strong_count(&w), 2);

    // Before A2 nothing changed; Drop retains without an Offline transition.
    let w = world();
    w.borrow_mut().pend_once = Some(Ev::PollIntent);
    let mut p = pending(&w);
    assert!(p.poll().expect("pending").is_none());
    drop(p);
    assert_eq!(
        (w.borrow().policy, w.borrow().restores),
        (Policy::Bootstrap, 0)
    );
}

#[test]
fn product_requires_a_bootstrapped_owner_and_leaves_slot_untouched() {
    struct Lent;
    impl Custody for Lent {
        fn parts(&mut self) -> Result<Parts<'_>> {
            Err(ActivationError::Refused)
        }
        fn fresh_bootstrap(&mut self) -> Result<Option<FreshLifecycle>> {
            Err(ActivationError::Refused)
        }
    }
    let mut slot = None;
    assert!(matches!(
        PendingActivation::new(&mut slot, Box::new(Lent)),
        Err(ActivationError::Launch(
            super::super::super::super::Error::Interrupted
        ))
    ));
    assert!(slot.is_none());
}
