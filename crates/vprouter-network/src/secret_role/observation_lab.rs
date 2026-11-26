//! Isolated long-lived observation regression: a pristine owner samples a live
//! WireGuard device through confined children and never touches key material.
//!
//! Why this is a lab scenario and not a `#[test]`:
//! `vprouter_native_role::linux::preflight` (linux.rs:38-90) requires exactly
//! one entry in `/proc/self/task` before any confined role is prepared, and
//! libtest runs each test function on a thread it spawns, so a libtest process
//! always has two tasks and can never fork a role. The scenario therefore
//! lives in the library and is driven by a single-threaded `fn main`, exactly
//! like the `harness = false` lab targets of `vprouter-launch`. The runner is
//! documented in `docs/rust-v2/network.md`.
//!
//! Nothing here is a product path. It creates one synthetic device whose keys
//! are generated in-process from `/dev/urandom`, inside an already unshared
//! network namespace, and it refuses to run in PID 1's namespace, so it can
//! never observe or disturb host networking. The private key reaches `wg`
//! through a 0600 file in a 0700 directory, never argv or the environment.
use crate::{Error, NativeNetwork, Plan, PublicSnapshot, PublicWireguard, WireguardObserver};
use std::{
    io::{Read, Write},
    os::{
        fd::AsFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    process::Command,
    time::{Duration, Instant},
};

/// Median per-sample budget (WP-D): one fork, one confined device query, one
/// bounded report. The p99 bound is deliberately loose: a fork on a contended
/// host has a tail this scenario does not own, but a per-sample timeout or
/// retry regression still breaks it.
pub const SAMPLE_BUDGET: Duration = Duration::from_millis(5);
pub const SAMPLE_TAIL_BUDGET: Duration = Duration::from_millis(50);

/// Typed refusal reasons. No reason carries an external error, a payload or a
/// key, and admission reasons are distinguishable so a libtest process can
/// assert that this entry refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    NotRoot,
    HostNamespace,
    /// More than one task: this process cannot fork a confined role at all.
    Threaded,
    Tainted,
    Entropy,
    Tool(&'static str),
    Public(&'static str),
    Unexpected(&'static str),
    Network(Error),
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Failure {}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Network(error)
    }
}

/// Measured evidence of one scenario run. Durations are microseconds so the
/// harness can print them without a float format.
#[derive(Clone, Copy, Debug)]
pub struct Evidence {
    pub samples: usize,
    pub sample_p50_micros: u64,
    pub sample_p99_micros: u64,
    pub sample_max_micros: u64,
    pub read_p50_micros: u64,
    pub read_p99_micros: u64,
}
impl Evidence {
    /// Whether the run met the WP-D budget. The scenario reports its numbers
    /// either way; only the runner decides that a regression is fatal.
    pub fn within_budget(&self) -> bool {
        u128::from(self.sample_p50_micros) < SAMPLE_BUDGET.as_micros()
            && u128::from(self.sample_p99_micros) < SAMPLE_TAIL_BUDGET.as_micros()
    }
}

/// How many tasks this process has. One is the precondition for forking any
/// confined role.
pub(crate) fn tasks() -> Result<usize, Failure> {
    Ok(std::fs::read_dir("/proc/self/task")
        .map_err(|_| Failure::Unexpected("task directory"))?
        .count())
}

/// Disposable-namespace admission. Deliberately not `lab::admit`: this
/// scenario creates only its own WireGuard device and needs no persistent host
/// marker, but it must never run in PID 1's network namespace.
pub(crate) fn admit() -> Result<(), Failure> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(Failure::NotRoot);
    }
    let own =
        rustix::fs::stat("/proc/self/ns/net").map_err(|_| Failure::Unexpected("own netns"))?;
    let init = rustix::fs::stat("/proc/1/ns/net").map_err(|_| Failure::Unexpected("init netns"))?;
    if (own.st_dev, own.st_ino) == (init.st_dev, init.st_ino) {
        return Err(Failure::HostNamespace);
    }
    if tasks()? != 1 {
        return Err(Failure::Threaded);
    }
    // The owner must START pristine: `Profile::parse` marks secret ingress
    // (vprouter-core profile.rs:133,146), which would make this process
    // ineligible to fork a confined role at all.
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    Ok(())
}

fn run(program: &'static str, args: &[&str]) -> Result<(), Failure> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|_| Failure::Tool(program))?;
    if !output.status.success() {
        return Err(Failure::Tool(program));
    }
    Ok(())
}

/// Local encoder, so no key, synthetic or not, is ever a source literal.
fn base64(bytes: &[u8; 32]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = [0u8; 3];
        word[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, word[0], word[1], word[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(SET[(bits >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One synthetic device, and the public facts an observer is allowed to know
/// about it. Dropping this deletes the link it created; destroying the
/// namespace is the controller's own cleanup.
pub(crate) struct Device {
    pub(crate) plan: Plan,
    pub(crate) public_key: [u8; 32],
    pub(crate) peer: [u8; 32],
    pub(crate) endpoint: std::net::SocketAddrV4,
    /// The exact serialized form the synthetic private key would take if it
    /// ever leaked into a report, so every report can be searched for it.
    pub(crate) private_needle: String,
}
impl Drop for Device {
    fn drop(&mut self) {
        let _ = run("ip", &["link", "delete", self.plan.wireguard_name()]);
    }
}

/// Build the plan from public facts only and configure the device with the
/// kernel's own tools, so this process never sees a `GetDevice` reply.
pub(crate) fn synthetic_device() -> Result<Device, Failure> {
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    let mut other = zeroize::Zeroizing::new([0u8; 32]);
    for key in [&mut secret, &mut other] {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(key.as_mut_slice()))
            .map_err(|_| Failure::Entropy)?;
    }
    let public_key = x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let peer = x25519_dalek::x25519(*other, x25519_dalek::X25519_BASEPOINT_BYTES);
    drop(other);
    // 185.65.134.88 is a real Mullvad endpoint address and, unlike the
    // documentation ranges, is accepted by `PublicProfile::validate`.
    let endpoint: std::net::SocketAddrV4 = "185.65.134.88:51820"
        .parse()
        .map_err(|_| Failure::Unexpected("endpoint"))?;
    let configuration = serde_json::to_vec(&serde_json::json!({
        "schema_version": 2,
        "deployment_id": "networklab",
        "site": "debdev",
        "gateway_image": format!("sha256:{}", "a".repeat(64)),
        "exits": [{
            "id": "primary",
            "enabled": true,
            "state_dir": "/state/primary",
            "mode": {
                "kind": "mullvad",
                "profile": "/synthetic/profile.conf",
                "expected_server": "de-fra-wg-401",
            },
        }],
        "dependency_adapters": [],
        "client_policies": [],
    }))
    .map_err(|_| Failure::Unexpected("configuration json"))?;
    let structure = vprouter_core::config::Configuration::parse(&configuration)
        .map_err(|_| Failure::Public("configuration"))?
        .validate_structure()
        .map_err(|_| Failure::Public("structure"))?;
    let record = vprouter_core::allocation::AllocationRecord::from_structure(&structure, 7)
        .map_err(|_| Failure::Public("allocation"))?;
    let metadata = vprouter_core::profile::PublicProfile::parse_public(
        &serde_json::to_vec(&serde_json::json!({
            "peer_public_key": peer,
            "device_public_key": public_key,
            "address": "10.64.1.2",
            "endpoint": endpoint,
            "dns": [],
            "resolvers": [],
            "expected_server": "de-fra-wg-401",
            "server_hint_verified": false,
        }))
        .map_err(|_| Failure::Unexpected("profile json"))?,
    )
    .map_err(|_| Failure::Public("public profile"))?;
    let plan = Plan::from_public(&record, "networklab", &record.exits[0], &metadata)
        .map_err(|_| Failure::Public("plan"))?;
    if plan.device_public_key() != public_key {
        return Err(Failure::Public("planned device key"));
    }
    let private_needle = {
        let json = serde_json::to_string(&*secret).map_err(|_| Failure::Unexpected("needle"))?;
        json[1..json.len() - 1].to_owned()
    };
    let name = plan.wireguard_name().to_owned();
    run("ip", &["link", "add", &name, "type", "wireguard"])?;
    // From here the link exists, so every exit must delete it.
    let device = Device {
        plan,
        public_key,
        peer,
        endpoint,
        private_needle,
    };
    run(
        "ip",
        &["link", "set", &name, "alias", device.plan.ownership_alias()],
    )?;
    let directory = std::env::temp_dir().join(format!("vprt-observation-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|_| Failure::Unexpected("private directory"))?;
    let path = directory.join("private");
    let configured = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| Failure::Unexpected("private key file"))?;
        file.write_all(base64(&secret).as_bytes())
            .map_err(|_| Failure::Unexpected("private key write"))?;
        drop(file);
        drop(secret);
        run(
            "wg",
            &[
                "set",
                &name,
                "private-key",
                path.to_str().ok_or(Failure::Unexpected("path"))?,
                "peer",
                &base64(&device.peer),
                "endpoint",
                &device.endpoint.to_string(),
                "allowed-ips",
                "0.0.0.0/0",
            ],
        )
    })();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&directory);
    configured?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    Ok(device)
}

/// Everything a sample must be: the planned device, exactly one peer with the
/// planned key and endpoint, no handshake and no traffic on a device nothing
/// routes to, no key material anywhere in the report, and a public read that
/// joins onto it.
pub(crate) fn check(
    device: &Device,
    read: PublicSnapshot,
    observed: &PublicWireguard,
) -> Result<(), Failure> {
    if observed.device.public_key != device.public_key {
        return Err(Failure::Public("device key"));
    }
    if observed.peers().len() != 1 || observed.counters.len() != 1 {
        return Err(Failure::Public("peer count"));
    }
    if observed.peers()[0].public_key != device.peer
        || observed.counters[0].public_key != device.peer
    {
        return Err(Failure::Public("peer key"));
    }
    if observed.peers()[0].endpoint != device.endpoint.into() {
        return Err(Failure::Public("peer endpoint"));
    }
    // Nothing routes to this device and no peer answers, so the kernel's
    // LastHandshake attribute stays at the zero timestamp it reports for a
    // never-handshaken peer.
    if observed.peers()[0]
        .handshake_unix
        .is_some_and(|seconds| seconds != 0.0)
    {
        return Err(Failure::Public("handshake"));
    }
    if (observed.counters[0].rx, observed.counters[0].tx) != (0, 0) {
        return Err(Failure::Public("counters"));
    }
    let text = serde_json::to_string(observed).map_err(|_| Failure::Unexpected("report json"))?;
    if text.contains(&device.private_needle) {
        return Err(Failure::Public("key material in report"));
    }
    let joined = read.with_observed_wireguard(observed)?;
    if joined.wireguard.as_ref() != Some(&observed.device) {
        return Err(Failure::Public("joined device"));
    }
    Ok(())
}

fn quantile(sorted: &[Duration], q: f64) -> u64 {
    let index = ((sorted.len() - 1) as f64 * q) as usize;
    sorted[index].as_micros().min(u128::from(u64::MAX)) as u64
}

/// The whole WP-D claim on a live kernel device: an owner that reads publicly
/// and samples through confined children stays `secret_boundary::pristine()`,
/// and so keeps its right to fork further roles, for as many samples as it
/// likes.
pub fn sampled_observation(samples: usize) -> Result<Evidence, Failure> {
    admit()?;
    if samples == 0 {
        return Err(Failure::Unexpected("samples"));
    }
    let device = synthetic_device()?;
    // The link is deleted by `Device::drop`, whatever the outcome below is.
    sample_through_children(&device, samples)
}

fn sample_through_children(device: &Device, samples: usize) -> Result<Evidence, Failure> {
    let namespace =
        std::fs::File::open("/proc/self/ns/net").map_err(|_| Failure::Unexpected("own netns"))?;
    let mut slot = Some(NativeNetwork::open(device.plan.clone())?);
    let first = slot
        .as_mut()
        .ok_or(Failure::Unexpected("slot"))?
        .observe_public()?;
    if first.wireguard_link.is_none() {
        return Err(Failure::Public("planned link absent"));
    }
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    let mut observer = WireguardObserver::adopt(&mut slot, namespace.as_fd(), &first)?;
    if slot.is_some() {
        return Err(Failure::Unexpected("sockets not adopted"));
    }
    let mut reads = Vec::with_capacity(samples);
    let mut sampled = Vec::with_capacity(samples);
    for index in 0..samples as u64 {
        let started = Instant::now();
        let read = observer.read()?;
        reads.push(started.elapsed());
        let started = Instant::now();
        let observed = observer.sample()?;
        sampled.push(started.elapsed());
        check(device, read, &observed)?;
        // The point of the whole work package: no sample ever taints the
        // owner, so sample 1000 is as eligible to fork as sample 1.
        if !vprouter_core::secret_boundary::pristine() {
            return Err(Failure::Tainted);
        }
        if observer.samples() != index + 1 {
            return Err(Failure::Unexpected("sample count"));
        }
    }
    // An observer whose every sample was accepted gives the sockets back, and
    // they still work.
    let mut network = observer.retire()?;
    network.observe_public()?;
    crate::poll_retained_secret_roles();
    if !crate::retained_secret_children_reaped() {
        return Err(Failure::Unexpected("retained children"));
    }
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    reads.sort_unstable();
    sampled.sort_unstable();
    Ok(Evidence {
        samples,
        sample_p50_micros: quantile(&sampled, 0.5),
        sample_p99_micros: quantile(&sampled, 0.99),
        sample_max_micros: quantile(&sampled, 1.0),
        read_p50_micros: quantile(&reads, 0.5),
        read_p99_micros: quantile(&reads, 0.99),
    })
}

/// The deliberately short first window the renewal scenarios open, well under
/// the ordinary `SAMPLE_WINDOW`. Both scenarios wait until it has passed, so a
/// child that is still working afterwards can only be working because a
/// renewal moved the deadline it was born with, and a child that is gone can
/// only have been killed by that deadline.
#[cfg(feature = "lab")]
const SHORT_WINDOW: f64 = 0.4;

/// What the renewal scenarios observed. The ends are BOOTTIME seconds, the
/// same clock every deadline in the role machinery is expressed in.
#[cfg(feature = "lab")]
#[derive(Clone, Copy, Debug)]
pub struct RenewalEvidence {
    /// The end the renewed child was born with.
    pub initial_end: f64,
    /// The end it finished under. Always strictly greater than `initial_end`.
    pub final_end: f64,
    /// Renewals the renewed sample needed, including the one before release.
    pub renewals: u32,
    /// Whether that sample was accepted after `initial_end` had passed. This
    /// is the renewal claim itself: without a renewal there is no such sample.
    pub survived_initial_end: bool,
    /// Raw wait status of the child whose renewal was missed. It is
    /// `linux::die(122)` through the role's own armed timer, collected before
    /// anything on this side cancelled or released it.
    pub missed_status: Option<i32>,
    /// Whether the missed renewal poisoned its observer for life.
    pub observer_poisoned: bool,
}

/// Sleep until the BOOTTIME deadline `end` has certainly passed.
#[cfg(feature = "lab")]
fn wait_past(end: f64) {
    loop {
        let now = vprouter_core::health::boot_seconds();
        if !now.is_finite() || now > end {
            return;
        }
        std::thread::sleep(Duration::from_millis(((end - now) * 1e3) as u64 + 5));
    }
}

/// Both halves of the renewable-deadline claim (WP-D request 3), in one
/// process, on one synthetic device: a renewed child outlives the window it
/// was born with and is still accepted, and a child whose renewal never
/// arrives is killed by that window instead.
#[cfg(feature = "lab")]
pub fn renewal_scenarios() -> Result<RenewalEvidence, Failure> {
    admit()?;
    let device = synthetic_device()?;
    // The link is deleted by `Device::drop`, whatever the outcome below is.
    let (initial_end, final_end, renewals, survived_initial_end) = renewed_sample(&device)?;
    let (missed_status, observer_poisoned) = missed_renewal_sample(&device)?;
    Ok(RenewalEvidence {
        initial_end,
        final_end,
        renewals,
        survived_initial_end,
        missed_status,
        observer_poisoned,
    })
}

/// One sample driven the way an owner drives it, with a short first window and
/// a renewal sent while the child is still waiting on its gate: the child must
/// adopt the new end there, and the one release must still be the only
/// release. Returns the initial end, the final end, the renewals used, and
/// whether acceptance happened after the initial end had passed.
#[cfg(feature = "lab")]
fn renewed_sample(device: &Device) -> Result<(f64, f64, u32, bool), Failure> {
    let namespace =
        std::fs::File::open("/proc/self/ns/net").map_err(|_| Failure::Unexpected("own netns"))?;
    let mut slot = Some(NativeNetwork::open(device.plan.clone())?);
    let first = slot
        .as_mut()
        .ok_or(Failure::Unexpected("slot"))?
        .observe_public()?;
    let mut observer = WireguardObserver::adopt(&mut slot, namespace.as_fd(), &first)?;
    let read = observer.read()?;
    let request = observer.next_request()?;
    let initial = vprouter_core::health::boot_seconds() + SHORT_WINDOW;
    let (mut release, child_gate) = vprouter_native_role::prepare_wireguard_gate(request, initial)
        .map_err(|_| Failure::Unexpected("gate"))?;
    let outcome = (|| {
        let mut pending = observer.start_sample(request, initial, child_gate)?;
        pending.validate_prepared()?;
        let witness = pending.birth()?;
        pending.identify()?;
        if pending.deadline()? != initial {
            return Err(Failure::Unexpected("initial end"));
        }
        let mut renewals = 1;
        let mut end = pending.renew(&mut release)?;
        if end <= initial || pending.deadline()? != end {
            return Err(Failure::Unexpected("renewal did not move the end"));
        }
        wait_past(initial);
        // Only now, past the end it was born with, is the child released.
        release
            .release(&witness)
            .map_err(|_| Failure::Unexpected("release"))?;
        let observed = loop {
            if let Some(observed) = pending.poll()? {
                break observed;
            }
            let current = pending.renew_if_due(&mut release)?;
            if current > end {
                renewals += 1;
                end = current;
            }
            std::thread::yield_now();
        };
        let accepted_at = vprouter_core::health::boot_seconds();
        Ok((observed, end, renewals, accepted_at > initial))
    })();
    let (observed, end, renewals, survived) = outcome?;
    check(device, read, &observed)?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    if observer.samples() != 1 {
        return Err(Failure::Unexpected("sample count"));
    }
    // Accepted, so the sockets come back and still work.
    let mut network = observer.retire()?;
    network.observe_public()?;
    Ok((initial, end, renewals, survived))
}

/// The same short window with no renewal at all. The child is never released
/// and never told a new end, so the timer its creator armed for the initial
/// end fires while it waits on its gate and it dies there. Returns the raw
/// wait status and whether the abandoned sample poisoned its observer.
#[cfg(feature = "lab")]
fn missed_renewal_sample(device: &Device) -> Result<(Option<i32>, bool), Failure> {
    let namespace =
        std::fs::File::open("/proc/self/ns/net").map_err(|_| Failure::Unexpected("own netns"))?;
    let mut slot = Some(NativeNetwork::open(device.plan.clone())?);
    let first = slot
        .as_mut()
        .ok_or(Failure::Unexpected("slot"))?
        .observe_public()?;
    let mut observer = WireguardObserver::adopt(&mut slot, namespace.as_fd(), &first)?;
    let request = observer.next_request()?;
    let initial = vprouter_core::health::boot_seconds() + SHORT_WINDOW;
    let (mut release, child_gate) = vprouter_native_role::prepare_wireguard_gate(request, initial)
        .map_err(|_| Failure::Unexpected("gate"))?;
    let status = (|| {
        let mut pending = observer.start_sample(request, initial, child_gate)?;
        pending.validate_prepared()?;
        let witness = pending.birth()?;
        pending.identify()?;
        wait_past(initial);
        // Bounded, because this side never kills the child: either its own
        // timer already did or the claim is false.
        let give_up = vprouter_core::health::boot_seconds() + 1.;
        let mut status = pending.lab_child_status()?;
        while status.is_none() && vprouter_core::health::boot_seconds() < give_up {
            std::thread::sleep(Duration::from_millis(5));
            status = pending.lab_child_status()?;
        }
        if !status.is_some_and(|raw| raw != 0) {
            return Err(Failure::Unexpected("missed renewal left the child alive"));
        }
        // A window that has closed is never reopened, and nothing about this
        // sample can succeed any more.
        if pending.renew(&mut release).is_ok() {
            return Err(Failure::Unexpected("renewal past the end"));
        }
        if release.release(&witness).is_ok() {
            return Err(Failure::Unexpected("release past the end"));
        }
        if pending.poll().is_ok() {
            return Err(Failure::Unexpected("acceptance past the end"));
        }
        Ok(status)
    })();
    let status = status?;
    // Dropping that sample retained its sockets forever and poisoned the
    // observer: it never reads, samples, or gives the sockets back again.
    let poisoned =
        observer.read().is_err() && observer.sample().is_err() && observer.retire().is_err();
    crate::poll_retained_secret_roles();
    if !crate::retained_secret_children_reaped() {
        return Err(Failure::Unexpected("retained children"));
    }
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Failure::Tainted);
    }
    Ok((status, poisoned))
}
