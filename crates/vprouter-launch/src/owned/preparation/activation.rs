//! Journal kinds for the activation continuation (P55 §1.3 A1/A6):
//! `ActivationIntent` is durable before any Offline transition or link change,
//! and `ActivationResult` only after the public audit and fresh Bootstrap.
//! Public metadata only; parsing it grants no link, permit or custody.
//!
//! Recovery contract: an intent without a result is ambiguous progress. Its
//! only admissible recovery is to restore three-scope Offline and audit again;
//! it never authorises UP, READY or Bootstrap re-entry by itself.
use super::*;

/// Fixed activation budget from intent to result (A1..A6, including the
/// bounded link settle in `NativeNetwork::activate_bound`).
pub(crate) const ACTIVATION_SECONDS: f64 = 30.;
const INTENT: &str = "activation_intent";
const RESULT: &str = "activation_result";

/// A1 `ActivationIntent{lifecycle, namespace identities, link indices}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent {
    /// Digest of the exact three completed Bootstrap histories.
    lifecycle: [u8; 32],
    /// HOST, TRANSPORT, DATA namespace identities.
    namespaces: [Identity; 3],
    /// Host veth, transport veth and DATA WireGuard ifindex from chain receipts.
    links: [u32; 3],
    requested_at: f64,
    deadline: f64,
}
/// A6 `ActivationResult`: public audit and the fresh Bootstrap lifecycle.
///
/// The fresh lifecycle is journalled HERE, not as further
/// `preparation.bootstrap` histories: that list is capped at exactly the three
/// chain histories (`preparation.rs` refuses a fourth, and the activation
/// intent's `lifecycle` digests exactly those three). `bootstrap` is the
/// digest of `fresh` and is re-derived on every read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Outcome {
    audit: [u8; 32],
    fresh: FreshLifecycle,
    bootstrap: [u8; 32],
    verified_at: f64,
}
/// One scope of the A6 fresh Bootstrap: the digest of the verified Bootstrap
/// policy binding for that scope and when its readback completed.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreshScope {
    policy: [u8; 32],
    completed_at: f64,
}
/// HOST, TRANSPORT, DATA, in that order.
pub(crate) type FreshLifecycle = [FreshScope; 3];
impl FreshScope {
    pub(crate) fn new(policy: [u8; 32], completed_at: f64) -> Self {
        Self {
            policy,
            completed_at,
        }
    }
}
const FRESH_DOMAIN: &[u8] = b"vprouter-v2-activation-fresh-bootstrap-v1\0";
/// Fixed-width, infallible encoding (no JSON float formatting involved).
fn fresh_digest(fresh: &FreshLifecycle) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(FRESH_DOMAIN.len() + 3 * 40);
    bytes.extend_from_slice(FRESH_DOMAIN);
    for scope in fresh {
        bytes.extend_from_slice(&scope.policy);
        bytes.extend_from_slice(&scope.completed_at.to_bits().to_be_bytes());
    }
    record_digest(&bytes)
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    intent: Intent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Outcome>,
}
impl Intent {
    pub(crate) fn namespaces(&self) -> [Identity; 3] {
        self.namespaces
    }
    pub(crate) fn links(&self) -> [u32; 3] {
        self.links
    }
    pub(crate) fn requested_at(&self) -> f64 {
        self.requested_at
    }
    pub(crate) fn deadline(&self) -> f64 {
        self.deadline
    }
}
#[cfg(test)]
impl Intent {
    pub(crate) fn lab(namespaces: [Identity; 3], links: [u32; 3], requested_at: f64) -> Self {
        Self {
            lifecycle: [7; 32],
            namespaces,
            links,
            requested_at,
            deadline: requested_at + ACTIVATION_SECONDS,
        }
    }
}
impl Outcome {
    pub(crate) fn new(audit: [u8; 32], fresh: FreshLifecycle, verified_at: f64) -> Self {
        Self {
            audit,
            bootstrap: fresh_digest(&fresh),
            fresh,
            verified_at,
        }
    }
    /// A fresh lifecycle that completed inside the activation frame, scope by
    /// scope in order, before the result was taken.
    fn fresh_admissible(&self, requested_at: f64) -> bool {
        let mut prior = requested_at;
        for scope in &self.fresh {
            if scope.policy == [0; 32]
                || !scope.completed_at.is_finite()
                || scope.completed_at < prior
                || scope.completed_at > self.verified_at
            {
                return false;
            }
            prior = scope.completed_at;
        }
        self.bootstrap == fresh_digest(&self.fresh)
    }
}
fn lifecycle(bootstrap: &[bootstrap::History]) -> Result<[u8; 32]> {
    let bytes = serde_json::to_vec(bootstrap).map_err(|_| Error::OwnershipMismatch)?;
    Ok(record_digest(&bytes))
}
impl History {
    /// Pure structural check, separated from record lookup for unit tests.
    fn check(&self, namespaces: [Identity; 3], lifecycle: [u8; 32], prior: f64) -> Result<()> {
        let i = &self.intent;
        let distinct = namespaces[0] != namespaces[1]
            && namespaces[1] != namespaces[2]
            && namespaces[0] != namespaces[2];
        if i.lifecycle != lifecycle
            || i.namespaces != namespaces
            || !distinct
            || i.links.contains(&0)
            || !prior.is_finite()
            || !i.requested_at.is_finite()
            || i.requested_at < prior
            || i.deadline != i.requested_at + ACTIVATION_SECONDS
        {
            return Err(Error::OwnershipMismatch);
        }
        match &self.result {
            None => Ok(()),
            Some(r)
                if r.audit != [0; 32]
                    && r.verified_at.is_finite()
                    && r.verified_at >= i.requested_at
                    && r.verified_at < i.deadline
                    && r.fresh_admissible(i.requested_at) =>
            {
                Ok(())
            }
            Some(_) => Err(Error::OwnershipMismatch),
        }
    }
    /// Requires the exact completed three-scope Bootstrap chain (P55 §1.3:
    /// activation continues only from `BootstrappedOwner`).
    pub(super) fn validate(
        &self,
        record: &Record,
        entry: &Entry,
        p: &super::History,
    ) -> Result<()> {
        if p.bootstrap.len() != 3 {
            return Err(Error::OwnershipMismatch);
        }
        let mut prior = f64::NEG_INFINITY;
        for h in &p.bootstrap {
            prior = prior.max(h.completed_at()?);
        }
        let namespaces = [
            record.owner_network.ok_or(Error::OwnershipMismatch)?,
            entry.transport.ok_or(Error::OwnershipMismatch)?,
            entry.data.ok_or(Error::OwnershipMismatch)?,
        ];
        self.check(namespaces, lifecycle(&p.bootstrap)?, prior)
    }
}
impl Native {
    fn activation_history(&self) -> Result<Option<History>> {
        self.require_creator()?;
        Ok(self
            .transaction
            .shared
            .journal
            .borrow()
            .record
            .entries
            .iter()
            .find(|e| e.exit_id == self.history.member)
            .and_then(|e| e.preparation.as_ref())
            .ok_or(Error::OwnershipMismatch)?
            .activation
            .clone())
    }
    /// Same queue discipline as `queue_bootstrap`; no quarantine origin is
    /// carried because activation never changes quarantine policy itself.
    fn queue_activation(
        &mut self,
        history: History,
        started_at: f64,
        phase: &'static str,
    ) -> Result<()> {
        self.require_creator()?;
        kernel::owner_admission_permitted()?;
        original_frame(started_at, vprouter_core::health::boot_seconds())?;
        if self.failure.is_some()
            || self.pending.is_some()
            || self.queued_at.is_some()
            || self.continuation.is_some()
            || !self.result_issued
        {
            return Err(Error::OwnershipMismatch);
        }
        let shared = &self.transaction.shared;
        if !mutation_slot_available(shared.pending.borrow().is_some(), shared.fenced.get())? {
            return Err(Error::LockBusy);
        }
        let mut proposed = shared.journal.borrow().record.clone();
        let before = record_digest(&encode_record(&proposed)?);
        let entry = proposed
            .entries
            .iter_mut()
            .find(|e| e.exit_id == self.history.member)
            .ok_or(Error::OwnershipMismatch)?;
        entry
            .preparation
            .as_mut()
            .ok_or(Error::OwnershipMismatch)?
            .activation = Some(history);
        proposed.bind_anchor(
            &proposed.allocation,
            &proposed.primary_exit_id,
            proposed.base_network,
            proposed.owner_network,
        )?;
        shared.queue.borrow_mut().push(&self.history.member)?;
        self.continuation = Some(Continuation {
            quarantine_origin: None,
            before,
            proposed,
            started_at,
            phase,
            publication: None,
            transport_publication: None,
        });
        self.queued_at = Some(vprouter_core::health::boot_seconds());
        Ok(())
    }
}
impl Server {
    /// A1: queue `ActivationIntent`. Refused unless the three Bootstrap
    /// histories are complete and no activation history exists yet.
    pub(crate) fn start_activation_intent(
        &mut self,
        namespaces: [Identity; 3],
        links: [u32; 3],
    ) -> Result<Intent> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        let j = n.transaction.shared.journal.borrow();
        let p = j
            .record
            .entries
            .iter()
            .find(|e| e.exit_id == n.history.member)
            .and_then(|e| e.preparation.as_ref())
            .ok_or(Error::OwnershipMismatch)?;
        if p.bootstrap.len() != 3 || p.activation.is_some() {
            return Err(Error::OwnershipMismatch);
        }
        let lifecycle = lifecycle(&p.bootstrap)?;
        drop(j);
        let requested_at = vprouter_core::health::boot_seconds();
        let intent = Intent {
            lifecycle,
            namespaces,
            links,
            requested_at,
            deadline: requested_at + ACTIVATION_SECONDS,
        };
        n.queue_activation(
            History {
                intent: intent.clone(),
                result: None,
            },
            requested_at,
            INTENT,
        )?;
        Ok(intent)
    }
    /// Durable when `Ok(true)`; the stored intent must equal `expected`.
    pub(crate) fn poll_activation_intent(&mut self, expected: &Intent) -> Result<bool> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        if !n.poll_inspection(INTENT)? {
            return Ok(false);
        }
        match n.activation_history()? {
            Some(h) if h.intent == *expected && h.result.is_none() => Ok(true),
            _ => Err(Error::OwnershipMismatch),
        }
    }
    /// A6: queue `ActivationResult` for the durable intent.
    pub(crate) fn start_activation_result(
        &mut self,
        expected: &Intent,
        outcome: Outcome,
    ) -> Result<()> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        let mut h = n.activation_history()?.ok_or(Error::OwnershipMismatch)?;
        if h.intent != *expected || h.result.is_some() {
            return Err(Error::OwnershipMismatch);
        }
        let started_at = outcome.verified_at;
        h.result = Some(outcome);
        n.queue_activation(h, started_at, RESULT)
    }
    pub(crate) fn poll_activation_result(
        &mut self,
        expected: &Intent,
        outcome: &Outcome,
    ) -> Result<bool> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        if !n.poll_inspection(RESULT)? {
            return Ok(false);
        }
        match n.activation_history()? {
            Some(h) if h.intent == *expected && h.result.as_ref() == Some(outcome) => Ok(true),
            _ => Err(Error::OwnershipMismatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NS: [Identity; 3] = [
        Identity { dev: 4, ino: 10 },
        Identity { dev: 4, ino: 11 },
        Identity { dev: 4, ino: 12 },
    ];
    fn history() -> History {
        History {
            intent: Intent {
                lifecycle: [7; 32],
                namespaces: NS,
                links: [3, 4, 5],
                requested_at: 100.,
                deadline: 100. + ACTIVATION_SECONDS,
            },
            result: None,
        }
    }
    fn fresh(at: [f64; 3]) -> FreshLifecycle {
        [
            FreshScope::new([2; 32], at[0]),
            FreshScope::new([3; 32], at[1]),
            FreshScope::new([4; 32], at[2]),
        ]
    }
    #[test]
    fn activation_history_round_trips_and_refuses_unknown_fields() {
        let mut h = history();
        h.check(NS, [7; 32], 99.).unwrap();
        let text = serde_json::to_string(&h).unwrap();
        assert!(!text.contains("result"));
        assert_eq!(serde_json::from_str::<History>(&text).unwrap(), h);
        h.result = Some(Outcome::new([1; 32], fresh([100., 100.5, 101.]), 101.));
        let text = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<History>(&text).unwrap(), h);
        let extra = text.replacen('{', "{\"permit\":true,", 1);
        assert!(serde_json::from_str::<History>(&extra).is_err());
        let nested = text.replacen("\"audit\"", "\"ready\":true,\"audit\"", 1);
        assert!(serde_json::from_str::<History>(&nested).is_err());
    }
    #[test]
    fn activation_history_binds_chain_namespaces_links_and_frame() {
        let ok = history();
        ok.check(NS, [7; 32], 100.).unwrap();
        let refuse = |h: &History, ns: [Identity; 3], life: [u8; 32], prior: f64| {
            assert_eq!(h.check(ns, life, prior), Err(Error::OwnershipMismatch));
        };
        refuse(&ok, NS, [8; 32], 99.);
        refuse(&ok, [NS[0], NS[2], NS[1]], [7; 32], 99.);
        refuse(&ok, [NS[0], NS[0], NS[2]], [7; 32], 99.);
        refuse(&ok, NS, [7; 32], 100.5);
        refuse(&ok, NS, [7; 32], f64::NAN);
        let mut h = ok.clone();
        h.intent.links[2] = 0;
        refuse(&h, NS, [7; 32], 99.);
        let mut h = ok.clone();
        h.intent.deadline += 1.;
        refuse(&h, NS, [7; 32], 99.);
        let mut h = ok.clone();
        h.intent.requested_at = f64::INFINITY;
        refuse(&h, NS, [7; 32], 99.);
        let good = fresh([101., 102., 103.]);
        for (audit, f, at) in [
            ([0; 32], good, 104.),
            ([1; 32], good, 99.),
            ([1; 32], good, 100. + ACTIVATION_SECONDS),
            ([1; 32], good, f64::NAN),
        ] {
            let mut h = ok.clone();
            h.result = Some(Outcome::new(audit, f, at));
            refuse(&h, NS, [7; 32], 99.);
        }
        let mut h = ok;
        h.result = Some(Outcome::new([1; 32], fresh([100., 120., 129.]), 129.));
        h.check(NS, [7; 32], 99.).unwrap();
    }
    #[test]
    fn the_fresh_bootstrap_is_journalled_in_the_result_not_the_capped_chain() {
        let ok = history();
        let refuse = |f: FreshLifecycle, at: f64| {
            let mut h = ok.clone();
            h.result = Some(Outcome::new([1; 32], f, at));
            assert_eq!(h.check(NS, [7; 32], 99.), Err(Error::OwnershipMismatch));
        };
        // Before the intent, after the result, out of scope order, non-finite.
        refuse(fresh([99., 102., 103.]), 104.);
        refuse(fresh([101., 102., 105.]), 104.);
        refuse(fresh([101., 103., 102.]), 104.);
        refuse(fresh([101., f64::NAN, 103.]), 104.);
        refuse(fresh([101., 102., f64::INFINITY]), 104.);
        // A scope with no verified policy is not a completed Bootstrap.
        let mut f = fresh([101., 102., 103.]);
        f[1] = FreshScope::new([0; 32], 102.);
        refuse(f, 104.);
        // A stored digest that does not cover the stored lifecycle.
        let mut h = ok.clone();
        let mut o = Outcome::new([1; 32], fresh([101., 102., 103.]), 104.);
        o.fresh[2].completed_at = 103.5;
        h.result = Some(o);
        assert_eq!(h.check(NS, [7; 32], 99.), Err(Error::OwnershipMismatch));
        // The digest binds every policy and every completion instant.
        let base = fresh_digest(&fresh([101., 102., 103.]));
        assert_ne!(base, fresh_digest(&fresh([101., 102., 103.25])));
        let mut f = fresh([101., 102., 103.]);
        f[0].policy[31] ^= 1;
        assert_ne!(base, fresh_digest(&f));
        // Serialized result carries the lifecycle and nothing else new.
        let mut h = ok;
        h.result = Some(Outcome::new([1; 32], fresh([101., 102., 103.]), 104.));
        h.check(NS, [7; 32], 99.).unwrap();
        let text = serde_json::to_string(&h).unwrap();
        assert!(text.contains("\"fresh\""));
        let back: History = serde_json::from_str(&text).unwrap();
        back.check(NS, [7; 32], 99.).unwrap();
        let forged = text.replacen("\"policy\"", "\"permit\":1,\"policy\"", 1);
        assert!(serde_json::from_str::<History>(&forged).is_err());
    }
}
