//! Long-lived secret-free WireGuard observation.
//!
//! The observer's owner never issues a GetDevice. Each sample is one confined
//! one-shot child in the namespace that reads the device, drops the private key
//! (device attribute 3) and every preshared key (peer attribute 2) inside
//! itself, and sends back only a `PublicWireguard`. The owner therefore stays
//! `secret_boundary::pristine()` across unbounded sampling and remains eligible
//! to fork further confined roles.
//!
//! Why one child per sample rather than one child for the observer's life: a
//! role's whole existence is capped at 2 s from preparation by
//! `vprouter_native_role::linux::deadline`, re-checked by
//! `ConfinedWireguard::require` on every operation, and the role's seccomp
//! policy (`filter::wireguard`) permits `recvfrom` on the gate only, never on
//! the result channel, so a live child cannot be asked for a second sample.
//! The long-lived part is this parent-side handle: it retains the namespace's
//! dedicated sockets, its verified namespace FD, the adopted link identity and
//! the sample count across samples, and each sample runs the audited
//! prepare -> validate -> birth -> identify -> release -> poll -> reap protocol.
use super::{end_instant, mapped};
use crate::{Error, Link, NativeNetwork, PublicSnapshot, PublicWireguard, Result};
use std::{
    cell::RefCell,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};
use vprouter_native_role::{
    Birth, Completed, ConfinedWireguard, ForkOutcome, PreparedWireguard, ReapWitness,
    WireguardChild, WireguardChildGate, WireguardDescriptors,
};

/// Per-sample window. Every role is capped at 2 s from preparation by
/// `linux::deadline`; this leaves headroom on a contended host while keeping a
/// stuck sample from holding the namespace's sockets for the whole cap.
pub const SAMPLE_WINDOW: f64 = 1.5;
/// What one renewal buys, measured from the moment it is sent. It is a new
/// deadline, so the same 2 s cap applies to it as to the first window: a
/// renewed sample never holds a window longer than an unrenewed one.
pub const RENEWAL_WINDOW: f64 = 1.5;
/// Total life of one sample, renewals included, measured from preparation.
///
/// It is deliberately below the provider check cadence
/// (`vprouter_core::state::PROVIDER_CADENCE_SECONDS`, 5 s): a sample that has
/// to be renewed to the horizon still finishes, or dies, inside the cadence
/// that consumes it, so renewal can never silently relax the operational
/// timings. The handshake horizon (180 s) is the separate absolute ceiling
/// `vprouter_native_role` enforces on any renewed role.
pub const SAMPLE_HORIZON: f64 = 4.5;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationReport {
    sequences: [u32; 2],
    link: Link,
    wireguard: PublicWireguard,
}

/// Domain-separated request identity for one sample. It binds the child's
/// protocol header to this exact link and sample ordinal, so a report cannot be
/// replayed into a later sample. It is a digest of public facts, never keys.
fn digest(link: &Link, sample: u64) -> Result<[u8; 32]> {
    use sha2::Digest;
    let bytes = serde_json::to_vec(&("vprouter-v2/wireguard-observation", link, sample))
        .map_err(|_| Error::Malformed)?;
    Ok(sha2::Sha256::digest(&bytes).into())
}

/// Retained custody of a sample whose child was born but never verifiably
/// accepted. Its sockets may still be in use by a live or unreaped child, so
/// neither they nor the network ever return to an owner.
struct Abandoned {
    creator: u32,
    _network: NativeNetwork,
    child: Option<WireguardChild>,
    _completed: Option<Completed>,
}
impl Abandoned {
    fn collect(&mut self) {
        if self.creator == std::process::id()
            && let Some(child) = &mut self.child
        {
            let _ = child.collect();
        }
    }
    fn reaped(&self) -> bool {
        if self.creator != std::process::id() {
            return false;
        }
        self.child.as_ref().is_none_or(|child| {
            child
                .reap_witness()
                .and_then(|w| w.actual_status())
                .ok()
                .flatten()
                .is_some()
        })
    }
}
thread_local! {static RETAINED:RefCell<Vec<Abandoned>>=const{RefCell::new(Vec::new())};}
pub(crate) fn poll_retained() {
    RETAINED.with(|r| {
        for a in r.borrow_mut().iter_mut() {
            a.collect();
        }
    });
}
pub(crate) fn children_reaped() -> bool {
    RETAINED.with(|r| {
        r.borrow()
            .iter()
            .all(|a| a.creator != std::process::id() || a.reaped())
    })
}

/// Secret-free observer of one namespace's planned WireGuard device.
///
/// Holds that namespace's dedicated native sockets, its verified namespace FD
/// and the adopted link identity between samples. A sample that cannot be
/// verified poisons the observer: its sockets are retained forever instead of
/// reused, because an unaccepted child may still hold them.
pub struct WireguardObserver {
    creator: u32,
    network: Option<NativeNetwork>,
    namespace: OwnedFd,
    identity: (u64, u64),
    link: Link,
    samples: u64,
    poisoned: Option<Error>,
}
impl WireguardObserver {
    /// Adopt the WireGuard link a secret-free read just saw in this namespace.
    /// The read, the namespace FD and the sockets must all describe the same
    /// namespace, and the caller must still be pristine: an observer is only
    /// meaningful for an owner that has never touched key material.
    pub fn adopt(
        network_slot: &mut Option<NativeNetwork>,
        namespace: BorrowedFd<'_>,
        read: &PublicSnapshot,
    ) -> Result<Self> {
        let network = network_slot.as_ref().ok_or(Error::Interrupted)?;
        if !vprouter_core::secret_boundary::pristine() {
            return Err(Error::Foreign);
        }
        let identity = network.namespace_identity();
        let stat = rustix::fs::fstat(namespace).map_err(|_| Error::NamespaceUnverified)?;
        if (stat.st_dev, stat.st_ino) != identity {
            return Err(Error::NamespaceUnverified);
        }
        let link = read.wireguard_link.clone().ok_or(Error::Absent)?;
        if !network.owns_wireguard_link(&link) {
            return Err(Error::Foreign);
        }
        // Keep the adopt-time verified namespace, so no later sample depends on
        // a caller re-supplying a descriptor that could name another namespace.
        let namespace = rustix::io::fcntl_dupfd_cloexec(namespace, 0).map_err(|_| Error::Io)?;
        let stat = rustix::fs::fstat(&namespace).map_err(|_| Error::NamespaceUnverified)?;
        if (stat.st_dev, stat.st_ino) != identity {
            return Err(Error::NamespaceUnverified);
        }
        Ok(Self {
            creator: std::process::id(),
            network: Some(network_slot.take().ok_or(Error::Interrupted)?),
            namespace,
            identity,
            link,
            samples: 0,
            poisoned: None,
        })
    }
    fn usable(&self) -> Result<()> {
        if self.creator != std::process::id() || !vprouter_core::secret_boundary::pristine() {
            return Err(Error::NamespaceUnverified);
        }
        match self.poisoned {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
    pub fn link(&self) -> Result<&Link> {
        self.usable()?;
        Ok(&self.link)
    }
    pub fn namespace_identity(&self) -> (u64, u64) {
        self.identity
    }
    /// Verified samples this observer has accepted.
    pub fn samples(&self) -> u64 {
        self.samples
    }
    /// The sockets and namespace this observer retains, for an owner that must
    /// register its descriptor inventory.
    pub fn descriptors(&self) -> Result<Vec<BorrowedFd<'_>>> {
        self.usable()?;
        let network = self.network.as_ref().ok_or(Error::Interrupted)?;
        Ok(network
            .descriptors()
            .into_iter()
            .chain([self.namespace.as_fd()])
            .collect())
    }
    /// The next sample's request identity, for an owner that prepares the gate.
    pub fn next_request(&self) -> Result<[u8; 32]> {
        self.usable()?;
        digest(&self.link, self.samples)
    }
    /// The secret-free read of this observer's namespace, taken with the same
    /// retained sockets a sample uses. Pairing it with `sample` is the whole
    /// secret-free observation pattern: this read, that sample, and
    /// `PublicSnapshot::with_observed_wireguard` to join them.
    pub fn read(&mut self) -> Result<PublicSnapshot> {
        self.usable()?;
        let read = self
            .network
            .as_mut()
            .ok_or(Error::Interrupted)?
            .observe_public()?;
        // The adopted identity is the observer's whole premise: an index reuse
        // or rename means this is no longer the device that was adopted.
        if read.wireguard_link.as_ref() != Some(&self.link) {
            return Err(Error::Drifted);
        }
        Ok(read)
    }
    /// Give the namespace's sockets back. Only an observer whose every sample
    /// was accepted can do this; a poisoned one never releases resources a
    /// child may still hold.
    pub fn retire(mut self) -> Result<NativeNetwork> {
        self.usable()?;
        self.network.take().ok_or(Error::Interrupted)
    }
    /// One complete sample, driven to completion inside its own window. The
    /// observer creates and holds the release gate, so a pure observation needs
    /// no launch plumbing; `start_sample` is the entry for an owner that holds
    /// the gate itself.
    pub fn sample(&mut self) -> Result<PublicWireguard> {
        let request = self.next_request()?;
        let end = vprouter_core::health::boot_seconds() + SAMPLE_WINDOW;
        let (mut release, child_gate) =
            vprouter_native_role::prepare_wireguard_gate(request, end).map_err(mapped)?;
        let mut pending = self.start_sample(request, end, child_gate)?;
        let result = (|| {
            pending.validate_prepared()?;
            let witness = pending.birth()?;
            pending.identify()?;
            release.release(&witness).map_err(mapped)?;
            loop {
                if let Some(observed) = pending.poll()? {
                    return Ok(observed);
                }
                // The child owns the device query; there is nothing to do here
                // but let it run and keep its window alive while the horizon
                // allows. Every poll re-checks the window's absolute BOOTTIME
                // end and renewal stops at `SAMPLE_HORIZON`, so this loop
                // terminates whether or not the child ever answers.
                pending.renew_if_due(&mut release)?;
                std::thread::yield_now();
            }
        })();
        if result.is_err() {
            release.cancel();
        }
        result
    }
    /// Launch-driven entry: the caller owns the release endpoint of
    /// `prepare_wireguard_gate(self.next_request()?, end)` and releases the
    /// child only after registering the birth this returns.
    pub fn start_sample(
        &mut self,
        request: [u8; 32],
        end: f64,
        child_gate: WireguardChildGate,
    ) -> Result<PendingWireguardObservation<'_>> {
        self.usable()?;
        if RETAINED.with(|r| {
            r.borrow()
                .iter()
                .filter(|a| a.creator == std::process::id())
                .count()
        }) >= 64
        {
            return Err(Error::Oversized);
        }
        if request != digest(&self.link, self.samples)? {
            return Err(Error::Foreign);
        }
        end_instant(end)?;
        let network = self.network.as_mut().ok_or(Error::Interrupted)?;
        let [route, generic] = network.descriptors();
        let prepared = PreparedWireguard::new(
            WireguardDescriptors {
                profiles: &[],
                route,
                generic,
                namespace: self.namespace.as_fd(),
            },
            request,
            end,
            child_gate,
        )
        .map_err(mapped)?;
        let network = self.network.take().ok_or(Error::Interrupted)?;
        let link = self.link.clone();
        Ok(PendingWireguardObservation {
            observer: self,
            inner: Some(Sample {
                creator: std::process::id(),
                network,
                link,
                started: vprouter_core::health::boot_seconds(),
                end,
                timer: None,
                prepared: Some(prepared),
                child: None,
                completed: None,
                validated: false,
                failure: None,
            }),
        })
    }
}

struct Sample {
    creator: u32,
    network: NativeNetwork,
    link: Link,
    /// Preparation time. The sample's whole life, renewals included, is bounded
    /// by `started + SAMPLE_HORIZON`.
    started: f64,
    end: f64,
    /// The role's own armed kill timer, retained from validation so a renewal
    /// can prove it is extending the window that timer enforces.
    timer: Option<std::sync::Arc<OwnedFd>>,
    prepared: Option<PreparedWireguard>,
    child: Option<WireguardChild>,
    completed: Option<Completed>,
    validated: bool,
    failure: Option<Error>,
}
impl Sample {
    fn creator(&self) -> Result<()> {
        if self.creator != std::process::id() || !vprouter_core::secret_boundary::pristine() {
            return Err(Error::NamespaceUnverified);
        }
        Ok(())
    }
    fn fail(&mut self, error: Error) {
        if self.creator != std::process::id() {
            return;
        }
        self.failure.get_or_insert(error);
        if let Some(child) = &mut self.child {
            child.cancel(vprouter_native_role::Error::Interrupted);
        }
    }
}

/// One sample in flight, borrowing its observer for the sample's life.
///
/// Dropping it before acceptance poisons that observer and retains the
/// namespace's sockets forever: an unaccepted child may still be using them.
pub struct PendingWireguardObservation<'a> {
    observer: &'a mut WireguardObserver,
    inner: Option<Sample>,
}
impl PendingWireguardObservation<'_> {
    fn get(&self) -> Result<&Sample> {
        let s = self.inner.as_ref().ok_or(Error::Interrupted)?;
        s.creator()?;
        Ok(s)
    }
    /// Bind this sample's window to the role's own armed timer before birth, so
    /// the shared sockets cannot outlive the operation that lends them out.
    pub fn validate_prepared(&mut self) -> Result<()> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        let result = (|| {
            if s.validated || s.failure.is_some() || s.child.is_some() {
                return Err(Error::Interrupted);
            }
            let timer = s
                .prepared
                .as_ref()
                .ok_or(Error::Interrupted)?
                .timer_owner()
                .map_err(mapped)?;
            // Renewable, because this sample's window is the one a renewal
            // moves forward; the timer stays the same object throughout.
            s.network
                .bind_renewable_cleanup_deadline(s.end, timer.clone())?;
            s.timer = Some(timer);
            end_instant(s.end)?;
            s.validated = true;
            Ok(())
        })();
        if let Err(error) = result {
            s.fail(error);
        }
        result
    }
    pub fn descriptors(&self) -> Result<Vec<BorrowedFd<'_>>> {
        let s = self.get()?;
        let mut fds = s.network.descriptors().to_vec();
        if let Some(prepared) = &s.prepared {
            fds.extend(prepared.descriptors().map_err(mapped)?);
        }
        if let Some(completed) = &s.completed {
            fds.extend(completed.descriptors().map_err(mapped)?);
        } else if let Some(child) = &s.child {
            fds.extend(child.descriptors().map_err(mapped)?);
        }
        Ok(fds)
    }
    pub fn child_channel_before_birth(&self) -> Result<BorrowedFd<'_>> {
        self.get()?
            .prepared
            .as_ref()
            .ok_or(Error::Interrupted)?
            .child_channel()
            .map_err(mapped)
    }
    pub fn child_gate_before_birth(&self) -> Result<BorrowedFd<'_>> {
        self.get()?
            .prepared
            .as_ref()
            .ok_or(Error::Interrupted)?
            .child_gate()
            .map_err(mapped)
    }
    pub fn birth(&mut self) -> Result<ReapWitness> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        if !s.validated || s.failure.is_some() || s.child.is_some() {
            return Err(Error::Interrupted);
        }
        let prepared = s.prepared.take().ok_or(Error::Interrupted)?;
        match prepared.birth().map_err(mapped) {
            Err(error) => {
                s.fail(error);
                Err(error)
            }
            Ok(ForkOutcome::Child(role)) => run_observation(s, role),
            Ok(ForkOutcome::Parent(child, witness)) => {
                s.child = Some(child); // Before any fallible registration work.
                Ok(witness)
            }
        }
    }
    /// Called only after the owner has registered the freshly returned pidfd.
    pub fn identify(&mut self) -> Result<Birth> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        let result = s
            .child
            .as_mut()
            .ok_or(Error::Interrupted)?
            .identify()
            .map_err(mapped);
        if let Err(error) = result {
            s.fail(error);
        }
        result
    }
    pub fn pidfd(&self) -> Result<BorrowedFd<'_>> {
        self.get()?
            .child
            .as_ref()
            .ok_or(Error::Interrupted)?
            .pidfd()
            .map_err(mapped)
    }
    pub fn cancel(&mut self, error: Error) {
        if let Some(s) = self.inner.as_mut() {
            s.fail(error);
        }
    }
    /// Lab-only: collect the child's own exit status without failing the
    /// sample.
    ///
    /// It is how an isolated scenario proves that a child whose renewal was
    /// missed died on the timer its creator armed, rather than by a later
    /// cancellation from this side. No product path needs it: `poll` already
    /// refuses any child that exited non-zero.
    #[cfg(feature = "lab")]
    pub fn lab_child_status(&mut self) -> Result<Option<i32>> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        s.child
            .as_mut()
            .ok_or(Error::Interrupted)?
            .collect()
            .map_err(mapped)
    }
    /// The end this sample is currently running under.
    pub fn deadline(&self) -> Result<f64> {
        Ok(self.get()?.end)
    }
    /// Extend this sample's whole window by one bounded renewal: the child's
    /// timer and deadline through its gate, then this side's socket binding.
    ///
    /// `gate` is the release endpoint of the gate this sample was started with;
    /// nothing else can renew it, because the child only adopts an end that
    /// arrives with its own pre-birth request identity. A sample can be renewed
    /// only after birth: before it, the only window that exists is the armed
    /// one in the prepared role, and a caller that needs a longer one prepares
    /// a new sample instead. Every renewal is capped at `RENEWAL_WINDOW` and
    /// refused past `SAMPLE_HORIZON`, so the sample's total life stays inside
    /// the provider cadence that consumes it. A refused or failed renewal fails
    /// the sample, which kills the child and poisons the observer: a window
    /// this side could not extend is never one the child may keep using.
    pub fn renew(&mut self, gate: &mut vprouter_native_role::WireguardReleaseGate) -> Result<f64> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        let result = (|| {
            if s.failure.is_some() || !s.validated {
                return Err(Error::Interrupted);
            }
            let now = vprouter_core::health::boot_seconds();
            let end = now + RENEWAL_WINDOW;
            if !now.is_finite() || !end.is_finite() || end > s.started + SAMPLE_HORIZON {
                return Err(Error::Deadline);
            }
            // The same per-interval cap the first window was built under.
            end_instant(end)?;
            let timer = s.timer.clone().ok_or(Error::Interrupted)?;
            let granted = s
                .child
                .as_mut()
                .ok_or(Error::Interrupted)?
                .renew(gate, end)
                .map_err(mapped)?;
            if granted != end {
                return Err(Error::Deadline);
            }
            s.network.extend_cleanup_deadline(end, &timer)?;
            s.end = end;
            Ok(end)
        })();
        if let Err(error) = result {
            s.fail(error);
        }
        result
    }
    /// Renew only when this sample's window is nearly spent and the horizon
    /// still allows it. Returns the end now in force, unchanged when nothing
    /// was due: a sample that cannot be renewed any further simply runs out.
    pub fn renew_if_due(
        &mut self,
        gate: &mut vprouter_native_role::WireguardReleaseGate,
    ) -> Result<f64> {
        let s = self.get()?;
        let (started, end, born) = (s.started, s.end, s.child.is_some());
        let now = vprouter_core::health::boot_seconds();
        if !born
            || !now.is_finite()
            || end - now > RENEWAL_WINDOW / 3.
            || now + RENEWAL_WINDOW > started + SAMPLE_HORIZON
        {
            return Ok(end);
        }
        self.renew(gate)
    }
    /// One non-blocking step. `Ok(None)` means the child has not finished.
    ///
    /// Acceptance is the only path that returns the namespace's sockets to the
    /// observer, and it requires: the child's own terminal protocol completion
    /// (status 0, EOF, one bounded report), a report whose link is exactly the
    /// adopted link, the child's end sequence numbers accepted onto both
    /// sockets with empty receive queues, and the window still open.
    pub fn poll(&mut self) -> Result<Option<PublicWireguard>> {
        let s = self.inner.as_mut().ok_or(Error::Interrupted)?;
        s.creator()?;
        if let Some(error) = s.failure {
            if let Some(child) = &mut s.child {
                let _ = child.collect();
            }
            return Err(error);
        }
        let result = (|| {
            if s.completed.is_none() {
                let Some(completed) = s
                    .child
                    .as_mut()
                    .ok_or(Error::Interrupted)?
                    .poll()
                    .map_err(mapped)?
                else {
                    return Ok(None);
                };
                s.completed = Some(completed);
            }
            let completed = s.completed.as_ref().ok_or(Error::Interrupted)?;
            completed.require_current().map_err(mapped)?;
            let report: ObservationReport =
                serde_json::from_slice(completed.public_report().map_err(mapped)?)
                    .map_err(|_| Error::Malformed)?;
            if report.link != s.link {
                return Err(Error::Drifted);
            }
            report.wireguard.validate()?;
            if report.wireguard.device.index != s.link.index
                || report.wireguard.device.name != s.link.name
            {
                return Err(Error::Drifted);
            }
            s.network.accept_sequences(completed, report.sequences)?;
            // Unbind this sample's window from the sockets, so the next sample
            // can bind its own. The old armed timer stays in this completion.
            s.network.finish_operation(completed)?;
            end_instant(s.end)?;
            Ok(Some(report.wireguard))
        })();
        match result {
            Ok(None) => Ok(None),
            Ok(Some(observed)) => {
                let s = self.inner.take().ok_or(Error::Interrupted)?;
                // Dropping the completion retires the child-capacity charge and
                // closes its channel and pidfd; the reaped child holds nothing.
                drop(s.completed);
                self.observer.network = Some(s.network);
                self.observer.samples += 1;
                Ok(Some(observed))
            }
            Err(error) => {
                s.fail(error);
                Err(error)
            }
        }
    }
}
impl Drop for PendingWireguardObservation<'_> {
    fn drop(&mut self) {
        if let Some(mut s) = self.inner.take() {
            if s.creator != std::process::id() {
                std::mem::forget(s);
                return;
            }
            s.fail(Error::Interrupted);
            // The sockets were lent to a child that never completed verifiably.
            // They never go back to the observer, which is poisoned for life.
            self.observer
                .poisoned
                .get_or_insert(s.failure.unwrap_or(Error::Interrupted));
            let mut held = Some(Abandoned {
                creator: s.creator,
                _network: s.network,
                child: s.child.take(),
                _completed: s.completed.take(),
            });
            // `try_with`, because a destructor that runs at thread teardown may
            // find this list already gone. Then the resources are leaked
            // outright, which is the same outcome as retaining them and never
            // the one a panic in a destructor would give: an abort.
            let _ = RETAINED.try_with(|r| r.borrow_mut().extend(held.take()));
            std::mem::forget(held);
        }
    }
}

/// One renewal checkpoint inside the child: adopt whatever the creator has
/// queued on the gate, extend this child's own socket window to the end it now
/// runs under, and return the instant its next step must finish by.
///
/// No renewal is not a failure: the child keeps working under the end it has,
/// and if that end passes mid-step its sockets, its deadline check and its
/// armed timer each stop it. The child cannot touch the timer at all.
fn renewed(
    role: &ConfinedWireguard,
    network: &mut NativeNetwork,
    timer: &std::sync::Arc<OwnedFd>,
) -> Result<std::time::Instant> {
    let before = role.deadline();
    let end = role.renew().map_err(mapped)?;
    if end > before {
        network.extend_cleanup_deadline(end, timer)?;
    }
    end_instant(end)
}

/// The confined child. It reads the link, the device and the link again, then
/// sends one bounded public report and dies. No raw reply, Zeroizing receive
/// buffer or typed secret attribute outlives this function, and no ordinary
/// parent destructor runs after `finish`/`fail`.
fn run_observation(original: &Sample, role: ConfinedWireguard) -> ! {
    let result = (|| {
        let mut network = original.network.confined(&role)?;
        let timer = role.timer_owner().map_err(mapped)?;
        let mut end = end_instant(role.deadline())?;
        let before = network.same_link(&original.link, end)?;
        end = renewed(&role, &mut network, &timer)?;
        let wireguard = network.checked_public_wireguard(original.link.index, end)?;
        end = renewed(&role, &mut network, &timer)?;
        let after = network.same_link(&original.link, end)?;
        if before != after {
            return Err(Error::Drifted);
        }
        role.require().map_err(mapped)?;
        serde_json::to_vec(&ObservationReport {
            sequences: network.sequences()?,
            link: after,
            wireguard,
        })
        .map_err(|_| Error::Malformed)
    })();
    match result {
        Ok(bytes) => role.finish(&bytes),
        Err(_) => role.fail(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_role::observation_lab::{self, Failure};
    use std::time::{Duration, Instant};

    /// Sampling through a confined child is reachable only from the isolated
    /// lab entry, and that entry refuses an ordinary test process. This is not
    /// a limitation of the observer: `vprouter_native_role::linux::preflight`
    /// (linux.rs:70-89) requires exactly one entry in `/proc/self/task` before
    /// any role is prepared, and libtest runs every test body on a thread it
    /// spawns, so no libtest process may fork a role at all.
    #[test]
    fn the_isolated_entry_refuses_an_ordinary_test_process() {
        let refusal = observation_lab::sampled_observation(1).expect_err("no role under libtest");
        assert!(
            matches!(
                refusal,
                Failure::NotRoot | Failure::HostNamespace | Failure::Threaded
            ),
            "{refusal}"
        );
        assert!(
            observation_lab::tasks().expect("tasks") > 1,
            "libtest is expected to run this body on a spawned thread"
        );
    }

    /// Disposable-namespace admission for the privileged half. Deliberately
    /// NOT `lab::admit`: this test creates only its own WireGuard device inside
    /// an already unshared network namespace and needs no persistent host
    /// marker. It refuses to run in PID 1's namespace, so it can never touch
    /// host networking.
    fn admit() {
        assert_eq!(
            rustix::process::geteuid().as_raw(),
            0,
            "run as: sudo -n nice -n 10 unshare -n -- <test binary> --ignored --exact <name>"
        );
        let own = rustix::fs::stat("/proc/self/ns/net").expect("own netns");
        let init = rustix::fs::stat("/proc/1/ns/net").expect("pid1 netns");
        assert_ne!(
            (own.st_dev, own.st_ino),
            (init.st_dev, init.st_ino),
            "refusing to create links in the host network namespace"
        );
    }
    const READS: usize = 1000;
    fn quantile(sorted: &[Duration], q: f64) -> Duration {
        sorted[((sorted.len() - 1) as f64 * q) as usize]
    }

    /// The half of the WP-D claim that libtest can carry on a live device: a
    /// thousand secret-free reads of a real WireGuard-bearing namespace leave
    /// the owner `secret_boundary::pristine()`, an observer adopts that device,
    /// and a multi-threaded owner's sample attempt fails closed instead of
    /// producing an unconfined read. The thousand-sample measurement itself is
    /// `observation_lab::sampled_observation`, run from a single-threaded
    /// harness (see `docs/rust-v2/network.md`).
    #[test]
    #[ignore = "privileged: euid 0 inside a disposable network namespace"]
    fn pristine_owner_reads_a_live_device_a_thousand_times() {
        admit();
        assert!(vprouter_core::secret_boundary::pristine());
        let device = observation_lab::synthetic_device().expect("synthetic device");
        assert!(vprouter_core::secret_boundary::pristine());
        let namespace = std::fs::File::open("/proc/self/ns/net").expect("own netns");
        let mut slot = Some(NativeNetwork::open(device.plan.clone()).expect("open sockets"));
        let mut durations = Vec::with_capacity(READS);
        let mut last = None;
        for index in 0..READS {
            let started = Instant::now();
            let read = slot
                .as_mut()
                .expect("slot")
                .observe_public()
                .expect("secret-free read");
            durations.push(started.elapsed());
            assert!(read.wireguard_link.is_some());
            assert!(
                vprouter_core::secret_boundary::pristine(),
                "read {index} tainted the owner"
            );
            last = Some(read);
        }
        durations.sort_unstable();
        let (p50, p99) = (quantile(&durations, 0.5), quantile(&durations, 0.99));
        println!(
            "{{\"observe_public\":{},\"p50_ms\":{:.3},\"p99_ms\":{:.3},\"max_ms\":{:.3}}}",
            durations.len(),
            p50.as_secs_f64() * 1e3,
            p99.as_secs_f64() * 1e3,
            durations[durations.len() - 1].as_secs_f64() * 1e3
        );
        // The WP-D per-sample budget is a release-build claim measured by
        // `observation_lab` (docs/rust-v2/network.md); this debug-build bound
        // only catches a pathological regression such as a per-read timeout.
        assert!(p50 < Duration::from_millis(200), "p50 {p50:?}");
        assert!(p99 < Duration::from_millis(500), "p99 {p99:?}");

        let read = last.expect("read");
        let mut observer =
            WireguardObserver::adopt(&mut slot, namespace.as_fd(), &read).expect("adopt");
        assert!(slot.is_none());
        assert_eq!(observer.namespace_identity(), {
            let stat = rustix::fs::fstat(&namespace).expect("stat");
            (stat.st_dev, stat.st_ino)
        });
        assert_eq!(observer.link().expect("link").kind, "wireguard");
        // Fail closed: this process has two tasks, so the gate's own preflight
        // refuses before any child exists, and no unconfined device read is
        // ever attempted instead.
        assert_eq!(observer.sample(), Err(Error::NamespaceUnverified));
        assert_eq!(observer.samples(), 0);
        assert_eq!(
            observation_lab::sampled_observation(1).err(),
            Some(Failure::Threaded)
        );
        // A refusal at the gate is not a poisoning: the observer still holds
        // the namespace's sockets and still reads.
        let read = observer.read().expect("secret-free read");
        assert_eq!(read.wireguard_link.as_ref(), Some(observer.link().unwrap()));
        assert!(vprouter_core::secret_boundary::pristine());
        let mut network = observer.retire().expect("retire");
        assert!(network.observe_public().is_ok());
        crate::poll_retained_secret_roles();
        assert!(crate::retained_secret_children_reaped());
        assert!(vprouter_core::secret_boundary::pristine());
        // `Device::drop` deletes the link it created.
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    /// The renewal arithmetic. These are not restatements of the constants:
    /// each one is an operational timing that a future widening of a window
    /// would silently relax, which is exactly what the brief forbids.
    #[test]
    fn renewal_windows_stay_inside_the_operational_timings() {
        // Every window, first or renewed, is at most one role interval, which
        // is what `vprouter_native_role::linux::deadline` enforces per
        // renewal. A missed renewal therefore leaves at most this much time.
        for window in [SAMPLE_WINDOW, RENEWAL_WINDOW] {
            assert!(window > 0. && window <= 2., "{window}");
        }
        // One sample's whole renewed life stays strictly inside the provider
        // check cadence that consumes its observations, and inside the
        // handshake horizon that is the role machinery's absolute ceiling.
        assert!(SAMPLE_HORIZON < vprouter_core::state::PROVIDER_CADENCE_SECONDS as f64);
        const { assert!(SAMPLE_HORIZON < vprouter_core::state::HANDSHAKE_MAX_SECONDS) };
        // The horizon must buy at least one renewal beyond the first window,
        // or `renew` could never succeed at all.
        const { assert!(SAMPLE_WINDOW + RENEWAL_WINDOW <= SAMPLE_HORIZON) };
        // `renew_if_due` fires with a third of a window left, so a renewal is
        // always attempted while the current window is still open, and the
        // attempt itself is bounded by that same remaining window.
        const { assert!(RENEWAL_WINDOW / 3. > 0. && RENEWAL_WINDOW / 3. < RENEWAL_WINDOW) };
    }
}
