//! Privileged `ladder_lab` (harness = false, `--ignored` only): the widened A5
//! `PublicAudit` over REAL kernel evidence, including a real `tailscale0`.
//!
//! What this target adds to `activation_lab`, which it drives:
//!
//! 1. The non-persistent TUN the daemon-shape grammar demands. A pinned
//!    daemon's `tailscale0` must report `IFLA_TUN_PERSIST = 0`, `PI = 0` and
//!    `VNET_HDR = 1` (`vprouter_network::project::fixed_tun_info`), which
//!    `ip tuntap add` cannot produce: some process has to hold the descriptor.
//!    That is one `ioctl(TUNSETIFF)`, and `vprouter-network` is
//!    `forbid(unsafe_code)`, so the hook is supplied by this target's runner
//!    (`ladder_lab_main.rs`, since `attachment.rs` is `forbid(unsafe_code)`
//!    too) and called on a thread joined into the chain's disposable DATA
//!    namespace.
//! 2. The launch-side half of WP-R: each real evidence/baseline pair is put
//!    into a real widened [`PublicAudit`] and re-judged HERE, in the crate
//!    that owns `audit.rs`, with exactly the calls `PublicStructure::{audit,
//!    pin, verify, health}` make - after every holder, `BoundLinks`,
//!    `HostAuthority` and `Enforcement` of the collecting chain is gone. That
//!    is the position the operational continuation is in, and the reason the
//!    audit was widened to carry its evidence at all.
//!
//! NOT reached here, and NOT faked (see the WP-R report): `PublicStructure`
//! itself, because an `ActivatedOwner` can only be built by
//! `PendingActivation::with_driver`, which is private to
//! `attachment/operational/activation.rs`; and every O2-O5 fault case, because
//! they need a real `Unenrolled` daemon, which needs the pinned tailscaled
//! image and an admissible host.
use super::super::super::daemon::StateDirectory;
use super::super::super::kernel::activation::PublicAudit;
use super::super::{Error, Result};
use super::running::stop::{REAP_BOUND, StopTarget, StopVerb, VERBS, stop_and_reap};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};
use vprouter_network::activation_lab::{LadderPair, TunHook, ladder_chain};

type LabResult<T> = std::result::Result<T, String>;

fn case(name: &str, detail: &str) {
    println!("{{\"case\":\"{name}\",\"result\":\"pass\",\"detail\":\"{detail}\"}}");
}
fn not_run(name: &str, detail: &str) {
    println!("{{\"case\":\"{name}\",\"result\":\"NOT_RUN\",\"detail\":\"{detail}\"}}");
}
fn digest_of(evidence: &vprouter_network::PublicEvidence) -> [u8; 32] {
    use sha2::Digest;
    // Stands in for `kernel::audit_public`'s digest over the same public
    // observation: a pure function of the evidence, so structural drift
    // changes it and `PublicStructure`'s digest fence would fire.
    sha2::Sha256::digest(format!("{evidence:?}").as_bytes()).into()
}

/// The launch-side verdicts over one real pair, through a real widened audit.
///
/// Every call below is the body of a `PublicStructure` method with its fences
/// (digest, two-second window, `pristine()`) already satisfied: `audit` for
/// O1, `pin` for O3, `verify` for O4 and `health` for O5.
fn judge(pair: &LadderPair) -> LabResult<()> {
    let digest = digest_of(&pair.evidence);
    let audit = PublicAudit::lab_observed(
        digest,
        pair.evidence.observed_at(),
        pair.baseline.clone(),
        pair.evidence.clone(),
    );
    if audit.digest() != digest || audit.observed_at() != pair.evidence.observed_at() {
        return Err("the audit lost its digest or its observation anchor".into());
    }
    if audit.clone() != audit {
        return Err("a cloned audit is not equal to itself".into());
    }
    let public = audit
        .public()
        .ok_or("a widened audit must carry its evidence")?;
    if public.evidence() != &pair.evidence {
        return Err("the audit altered the evidence it carries".into());
    }
    let (base, evidence) = (public.baseline(), public.evidence());
    let daemon = pair.daemon.as_ref();
    // `Structure::audit` (O1): the A4 bootstrap verdict. It holds before a
    // daemon exists and MUST refuse once one has put a TUN in DATA.
    match (base.audit_observed(evidence), daemon.is_some()) {
        (Ok(_), false) | (Err(vprouter_network::Error::DataDrift), true) => (),
        (got, _) => return Err(format!("{} audit_observed: {got:?}", pair.stage)),
    }
    // `Structure::pin` (O3) over two agreeing samples, then `verify` (O4) and
    // `health` (O5) over the shape it pinned.
    match (base.pin_daemon_observed(evidence, None), daemon.is_some()) {
        (Err(vprouter_network::Error::DataDrift), false) => (),
        (Err(e), _) => return Err(format!("{} pin_daemon_observed: {e:?}", pair.stage)),
        (Ok(_), false) => {
            return Err(format!("{}: pinned a daemon with no TUN", pair.stage));
        }
        (Ok(pinned), true) => {
            base.audit_daemon_observed(evidence, &pinned)
                .map_err(|e| format!("verify: {e:?}"))?;
            // O5's health verdict also needs a last handshake inside the
            // 180s horizon; a synthetic device has no peer to handshake with,
            // so its typed refusal is the honest outcome, not a failure.
            match base.audit_daemon_observed_health(evidence, &pinned) {
                Ok((anchor, age)) if anchor == evidence.observed_at() && age.is_finite() => (),
                Err(vprouter_network::Error::Drifted) => not_run(
                    "launch_judges_daemon_health",
                    "no handshake: a synthetic WireGuard device never handshakes",
                ),
                other => return Err(format!("health: {other:?}")),
            }
            // The shape the collecting chain pinned is the shape pinned here.
            let same = daemon.ok_or("daemon")?;
            base.audit_daemon_observed(evidence, same)
                .map_err(|e| format!("verify against the chain's pin: {e:?}"))?;
        }
    }
    let age = vprouter_core::health::boot_seconds() - evidence.observed_at();
    case(
        &format!("launch_judges_{}", pair.stage),
        &format!(
            "{} samples re-judged after the chain ended, {age:.3}s after collection",
            evidence.samples()
        ),
    );
    Ok(())
}

/// A synthesized audit carries no evidence, so it can project nothing: this is
/// the `LaunchUnavailable` refusal `PublicStructure::observed` returns for a
/// fake driver, and the reason the fallback is never a tainting read.
fn judge_refuses_without_evidence() -> LabResult<()> {
    let audit = PublicAudit::lab([9; 32], 1.5);
    if audit.public().is_some() || audit.evidence().is_some() {
        return Err("a lab audit must carry no evidence".into());
    }
    case(
        "launch_refuses_without_evidence",
        "a synthesized audit projects nothing and can pin nothing",
    );
    Ok(())
}

/// Is this pidfd readable (the process has exited) within `within`?
fn ready(fd: BorrowedFd<'_>, within: Duration) -> Result<bool> {
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    let span = Timespec::try_from(within).map_err(|_| Error::Deadline)?;
    Ok(poll(&mut fds, Some(&span)).map_err(|_| Error::DescriptorPolicy)? > 0)
}

/// `(exit code, terminating signal)` of a reaped peer, shared out of the
/// handle because [`StopTarget::force`] consumes it.
type ReapStatus = std::rc::Rc<std::cell::Cell<Option<(Option<i32>, Option<i32>)>>>;
/// A REAL process the ladder's stop algorithm can be run against.
///
/// `kernel::Child` cannot be minted on a bare host - its charge comes from a
/// placed container, and O3's gateway container is refused at admission here -
/// so without this the only stop code the lab could execute would be a copy of
/// the real one. [`StopTarget`] exists exactly so that this peer and a
/// `kernel::Child` run the SAME `stop_and_reap`: ask once through a retained
/// pidfd, watch that pidfd for the grace, then kill and reap within
/// [`REAP_BOUND`].
///
/// Every script below self-limits to about 60 s, so a lab that dies between
/// the spawn and the stop cannot leave a loop behind on the host.
struct LabPeer {
    pid: u32,
    pidfd: OwnedFd,
    child: std::process::Child,
    /// `(code, signal)` of the reap, written by `force` so the caller can read
    /// back HOW the peer ended after the handle is consumed.
    status: ReapStatus,
}
impl LabPeer {
    fn spawn(script: &str) -> LabResult<Self> {
        let child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn lab peer: {e}"))?;
        let pid = child.id();
        let raw = i32::try_from(pid).map_err(|_| "lab peer pid".to_string())?;
        let pidfd = pidfd_open(
            Pid::from_raw(raw).ok_or("lab peer pid 0")?,
            PidfdFlags::NONBLOCK,
        )
        .map_err(|e| format!("pidfd_open: {e}"))?;
        Ok(Self {
            pid,
            pidfd,
            child,
            status: std::rc::Rc::new(std::cell::Cell::new(None)),
        })
    }
}
impl StopTarget for LabPeer {
    fn live(&self) -> Result<bool> {
        Ok(!ready(self.pidfd.as_fd(), Duration::ZERO)?)
    }
    fn ask_stop(&self) -> Result<()> {
        pidfd_send_signal(&self.pidfd, Signal::TERM).map_err(|_| Error::PlacementFailed)
    }
    fn force(mut self, end: Instant) -> Result<()> {
        // Exactly what `kernel::Child::terminate` does: SIGKILL through the
        // retained pidfd, then a reap bounded by the same three seconds.
        let _ = pidfd_send_signal(&self.pidfd, Signal::KILL);
        if !ready(
            self.pidfd.as_fd(),
            REAP_BOUND.min(end.saturating_duration_since(Instant::now())),
        )? {
            return Err(Error::Deadline);
        }
        use std::os::unix::process::ExitStatusExt;
        let status = self.child.wait().map_err(|_| Error::ChildFailed)?;
        self.status.set(Some((status.code(), status.signal())));
        Ok(())
    }
}

/// SIGTERM's bit in `/proc/<pid>/status`'s signal masks.
const SIGTERM_BIT: u64 = 1 << (libc::SIGTERM as u64 - 1);
/// `(SigIgn, SigCgt)` for a live pid: which signals it ignores, and which it
/// has a handler for.
fn signal_masks(pid: u32) -> LabResult<(u64, u64)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("/proc/{pid}/status: {e}"))?;
    let mut ignored = None;
    let mut caught = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("SigIgn:") {
            ignored = u64::from_str_radix(rest.trim(), 16).ok();
        } else if let Some(rest) = line.strip_prefix("SigCgt:") {
            caught = u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    Ok((
        ignored.ok_or_else(|| format!("pid {pid}: no SigIgn"))?,
        caught.ok_or_else(|| format!("pid {pid}: no SigCgt"))?,
    ))
}
/// Wait until the peer has actually INSTALLED the SIGTERM disposition its
/// script asks for, read back from `/proc/<pid>/status`.
///
/// Without this readback the stop races the peer's own shell startup: a peer
/// meant to refuse SIGTERM dies of the default action instead, and the case
/// records a graceful stop that never happened. The lab found exactly that on
/// its first run, which is the reason this function exists.
fn await_sigterm_disposition(pid: u32, ignored_not_caught: bool) -> LabResult<(u64, u64)> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let (ignored, caught) = signal_masks(pid)?;
        let wanted = if ignored_not_caught { ignored } else { caught };
        if wanted & SIGTERM_BIT != 0 {
            return Ok((ignored, caught));
        }
        if Instant::now() >= end {
            return Err(format!(
                "pid {pid} never installed a SIGTERM {} (SigIgn {ignored:#018x}, \
                 SigCgt {caught:#018x})",
                if ignored_not_caught {
                    "ignore"
                } else {
                    "handler"
                }
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A peer that honours SIGTERM, and one that refuses it. Both must end up
/// stopped AND reaped, and the difference must be reported, not smoothed over.
fn stop_real_peers() -> LabResult<()> {
    for (name, script, grace, want_graceful) in [
        (
            "stop_monitor_mechanism_on_a_real_peer",
            "trap 'exit 0' TERM; i=0; while [ $i -lt 300 ]; do sleep 0.2; i=$((i+1)); done",
            StopVerb::Monitor,
            true,
        ),
        (
            "stop_daemon_mechanism_on_a_peer_that_refuses_sigterm",
            "trap '' TERM; i=0; while [ $i -lt 300 ]; do sleep 0.2; i=$((i+1)); done",
            StopVerb::Daemon,
            false,
        ),
    ] {
        let peer = LabPeer::spawn(script)?;
        let (pid, status) = (peer.pid, std::rc::Rc::clone(&peer.status));
        // The peer must be RUNNING before the stop, or the case proves nothing.
        if !peer.live().map_err(|e| format!("{name}: live: {e}"))? {
            return Err(format!("{name}: the lab peer was never running"));
        }
        // ... and it must already hold the SIGTERM disposition under test.
        let (ignored, caught) =
            await_sigterm_disposition(pid, !want_graceful).map_err(|e| format!("{name}: {e}"))?;
        let started = Instant::now();
        let reaped = stop_and_reap(
            peer,
            grace.bound() - REAP_BOUND,
            Instant::now() + grace.bound(),
        )
        .map_err(|e| format!("{name}: stop_and_reap: {e}"))?;
        let took = started.elapsed();
        let ended = status.get().ok_or(format!("{name}: no reap status"))?;
        if reaped.graceful != want_graceful {
            return Err(format!(
                "{name}: graceful={} want {want_graceful}",
                reaped.graceful
            ));
        }
        // Readback: the process is gone, and it is gone the way the report
        // says. A graceful stop exited 0; a refused SIGTERM died of SIGKILL.
        let wanted = if want_graceful {
            (Some(0), None)
        } else {
            (None, Some(libc::SIGKILL))
        };
        if ended != wanted {
            return Err(format!("{name}: reaped {ended:?}, want {wanted:?}"));
        }
        if std::path::Path::new(&format!("/proc/{pid}")).exists() {
            return Err(format!("{name}: /proc/{pid} still exists after the reap"));
        }
        if took > grace.bound() {
            return Err(format!("{name}: took {took:?}, bound {:?}", grace.bound()));
        }
        case(
            name,
            &format!(
                "pid {pid} (SigIgn {ignored:#x}, SigCgt {caught:#x}) asked through its \
                 pidfd, {} in {:.3}s (stage bound {:?}), reaped {ended:?}, \
                 /proc/{pid} gone",
                if reaped.graceful {
                    "exited on SIGTERM"
                } else {
                    "outlived the grace and was killed"
                },
                took.as_secs_f64(),
                grace.bound(),
            ),
        );
    }
    Ok(())
}

/// The `stop_daemon` verb's "state kept" readback, over a REAL directory and a
/// REAL process stop.
///
/// This is the daemon-side readback with the daemon's own pin left out: the
/// `/state` tree, the `O_PATH` measurement taken before the stop, and the
/// re-read after the process is gone and reaped.
fn stop_keeps_the_state_directory() -> LabResult<()> {
    let root = std::env::temp_dir().join(format!("vpr-ladder-stop-{}", std::process::id()));
    let state = root.join("state");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&state).map_err(|e| format!("state dir: {e}"))?;
    let file = state.join("tailscaled.state");
    std::fs::write(&file, b"lab").map_err(|e| format!("state file: {e}"))?;
    let dir = rustix::fs::open(
        &root,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("open root: {e}"))?;
    let measured = StateDirectory::measure(&dir).map_err(|e| format!("measure: {e}"))?;
    if !measured.had_state() {
        return Err("the measurement missed a state file that exists".into());
    }
    // A peer that writes its state on the way out, the way a stopping
    // tailscaled does, and keeps the same inode while doing it.
    let peer = LabPeer::spawn(&format!(
        "trap 'printf flushed >> {} ; exit 0' TERM; i=0; while [ $i -lt 300 ]; \
         do sleep 0.2; i=$((i+1)); done",
        file.display()
    ))?;
    await_sigterm_disposition(peer.pid, false).map_err(|e| format!("state peer: {e}"))?;
    let started = Instant::now();
    let reaped = stop_and_reap(
        peer,
        StopVerb::Daemon.bound() - REAP_BOUND,
        Instant::now() + StopVerb::Daemon.bound(),
    )
    .map_err(|e| format!("state peer: {e}"))?;
    let took = started.elapsed();
    if !reaped.graceful {
        return Err("the state peer had to be killed; its flush is unproven".into());
    }
    if !measured.kept().map_err(|e| format!("kept: {e}"))? {
        return Err("the state directory did not read back after the stop".into());
    }
    let written = std::fs::read(&file).map_err(|e| format!("read state: {e}"))?;
    if written != b"labflushed" {
        return Err("the stopped peer did not flush into the kept state file".into());
    }
    // And the negative: a state file that disappears during the stop must NOT
    // read back as kept. "Absent" is not "safe" for state.
    std::fs::remove_file(&file).map_err(|e| format!("remove state: {e}"))?;
    if measured
        .kept()
        .map_err(|e| format!("kept after removal: {e}"))?
    {
        return Err("a removed tailscaled.state still read back as kept".into());
    }
    std::fs::remove_dir_all(&root).map_err(|e| format!("cleanup: {e}"))?;
    case(
        "stop_daemon_keeps_the_state_directory",
        &format!(
            "measured before the stop, re-read after a real {:.3}s graceful stop: \
             same directory, same tailscaled.state inode, flush visible; a removed \
             state file reads back as NOT kept",
            took.as_secs_f64()
        ),
    );
    Ok(())
}

/// The `withdraw_localapi` verb's mechanism, over a REAL connected pair.
///
/// The verb shuts the retained stream down in both directions, closes it and
/// latches the daemon. The readback inside the verb is that `localapi()`
/// refuses afterwards; the readback HERE is the other half of that - the peer
/// sees the offer end, so nothing can still be spoken over it.
fn stop_withdraw_ends_a_real_offer() -> LabResult<()> {
    use rustix::net;
    let (ours, theirs) = net::socketpair(
        net::AddressFamily::UNIX,
        net::SocketType::STREAM,
        net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("socketpair: {e}"))?;
    let mut fds = [PollFd::new(&theirs, PollFlags::IN)];
    let span = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if poll(&mut fds, Some(&span)).map_err(|e| format!("poll: {e}"))? != 0 {
        return Err("a live offer already reads as finished".into());
    }
    net::shutdown(&ours, net::Shutdown::Both).map_err(|e| format!("shutdown: {e}"))?;
    drop(ours);
    let mut fds = [PollFd::new(&theirs, PollFlags::IN)];
    let span = Timespec::try_from(Duration::from_secs(1)).map_err(|_| "span".to_string())?;
    if poll(&mut fds, Some(&span)).map_err(|e| format!("poll: {e}"))? == 0 {
        return Err("the peer did not see the offer end".into());
    }
    let revents = fds[0].revents();
    if !revents.intersects(PollFlags::IN | PollFlags::HUP) {
        return Err(format!("the peer saw {revents:?}, not an end"));
    }
    case(
        "stop_withdraw_ends_a_real_offer",
        &format!("the peer of a shut-down and closed stream reads back {revents:?}"),
    );
    Ok(())
}

/// The stop half against the owner's heartbeat contract, with the engine's
/// forced beat before every stage.
fn stop_budget() -> LabResult<()> {
    use super::super::super::guard_lifecycle::engine::{
        HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, STOP_ORDER, StopStage,
    };
    use super::super::super::guard_lifecycle::product::{STOP_GRACE, STOP_SLACK};
    if STOP_ORDER.len() != VERBS.len() + 1
        || STOP_ORDER[STOP_ORDER.len() - 1] != StopStage::ContainerStop
    {
        return Err("STOP_ORDER is no longer four ladder verbs plus the container".into());
    }
    let verbs: u64 = VERBS.iter().map(|v| v.bound().as_secs()).sum();
    let container = 3 * (3 + u64::from(STOP_GRACE)) + STOP_SLACK.as_secs();
    for verb in VERBS {
        if verb.bound().as_secs() + HEARTBEAT_INTERVAL.as_secs() > HEARTBEAT_CONTRACT.as_secs() {
            return Err(format!("{verb:?} does not fit a beat interval"));
        }
    }
    if verbs + container > HEARTBEAT_CONTRACT.as_secs() {
        return Err(format!("{verbs}s + {container}s exceeds the contract"));
    }
    case(
        "stop_verb_windows_fit_the_heartbeat_contract",
        &format!(
            "withdraw {}s + offline {}s + monitor {}s + daemon {}s = {verbs}s, \
             container stop {container}s, verb windows total {}s <= {}s contract",
            StopVerb::Withdraw.bound().as_secs(),
            StopVerb::Offline.bound().as_secs(),
            StopVerb::Monitor.bound().as_secs(),
            StopVerb::Daemon.bound().as_secs(),
            verbs + container,
            HEARTBEAT_CONTRACT.as_secs(),
        ),
    );
    Ok(())
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let last = sorted.len() - 1;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let index = ((p * last as f64).round() as usize).min(last);
    sorted[index]
}

/// Fresh sockets prepared by the lab owner inside one disposable namespace.
pub(crate) struct LabScope {
    pub(crate) identity: (u64, u64),
    pub(crate) owner: vprouter_netfilter::Actuator,
    pub(crate) guard: vprouter_netfilter::Actuator,
    pub(crate) network: vprouter_network::NativeNetwork,
}
pub(crate) type CreateScope =
    fn(vprouter_network::Plan, vprouter_netfilter::Policy, bool) -> LabResult<LabScope>;
pub(crate) type ForkGuard = fn(&mut dyn FnMut() -> LabResult<()>) -> LabResult<()>;

fn scope_handoff(create_scope: CreateScope, fork_guard: ForkGuard) -> LabResult<()> {
    use super::super::super::{guard_lifecycle::GuardCustodyInputs, inventory::Registration};
    use vprouter_netfilter::{Endpoint, Enforcement, Policy, Scope, Stage};
    use vprouter_network::Plan;

    let (record, profile): (_, vprouter_core::profile::PublicProfile) = serde_json::from_str(
        include_str!("../../../../vprouter-network/src/guarded/activation/public_fixture.json"),
    )
    .map_err(|error| format!("public fixture: {error}"))?;
    let record: vprouter_core::allocation::AllocationRecord = record;
    let exit = record.exits.first().ok_or("scope fixture exit")?;
    let plan = Plan::from_public(&record, &record.deployment_id, exit, &profile)
        .map_err(|error| format!("scope plan: {error:?}"))?;
    let policy = |scope| {
        Policy::new(
            &record,
            &record.deployment_id,
            exit,
            Endpoint::new(plan.endpoint()).map_err(|error| format!("endpoint: {error:?}"))?,
            scope,
            "vrt-wan0",
            "wireguard",
        )
        .map_err(|error| format!("policy: {error:?}"))
    };
    let host_policy = policy(Scope::Host)?;
    let host_digest = host_policy
        .initial_digest()
        .map_err(|error| format!("host policy digest: {error:?}"))?;
    let [host, transport, data] = [
        create_scope(plan.clone(), host_policy, true)?,
        create_scope(plan.clone(), policy(Scope::Transport)?, false)?,
        create_scope(plan.clone(), policy(Scope::Data)?, false)?,
    ];
    let identities = [host.identity, transport.identity, data.identity];
    let [h, t, d] = identities;
    let mut original = Enforcement::quarantine(host.owner, transport.owner, data.owner)
        .map_err(|error| format!("owner quarantine: {error:?}"))?;
    let _original_registration = Registration::owned(&original.descriptors())
        .map_err(|error| format!("owner registration: {error:?}"))?;
    original
        .bootstrap()
        .map_err(|error| format!("owner Bootstrap: {error:?}"))?;
    let mut inputs = Some(
        GuardCustodyInputs::new(
            [host.network, transport.network, data.network],
            [host.guard, transport.guard, data.guard],
            None,
        )
        .map_err(|error| format!("guard inputs: {error:?}"))?,
    );
    let mut boundary = Some(
        inputs
            .as_ref()
            .ok_or("inputs")?
            .lab_scope_boundary()
            .map_err(|error| format!("boundary: {error:?}"))?,
    );
    fork_guard(&mut || {
        boundary
            .take()
            .ok_or("second boundary")?
            .enter()
            .map_err(|error| format!("enter custody boundary: {error:?}"))?;
        let (sockets, operation) = inputs
            .take()
            .ok_or("second custody")?
            .into_guard()
            .map_err(|error| format!("selected sockets: {error:?}"))?;
        if operation.is_some() {
            return Err("lab owner unexpectedly supplied O1 pins".into());
        }
        let [host, transport, data] = sockets.actuators;
        if host.verify_guard_policy([0; 32], None) != Err(vprouter_netfilter::Error::Foreign)
            || host.verify_guard_policy(host_digest, Some((1, 1)))
                != Err(vprouter_netfilter::Error::Foreign)
        {
            return Err("guard admitted a foreign policy digest or group".into());
        }
        host.verify_guard_policy(host_digest, None)
            .map_err(|error| format!("exact host policy: {error:?}"))?;
        let mut adopted = Enforcement::adopt_bound(
            host,
            transport,
            data,
            plan.ownership_alias(),
            plan.endpoint(),
            identities,
        )
        .map_err(|error| format!("guard adopt: {error:?}"))?;
        if adopted.offline_until(Instant::now()) != Err(vprouter_netfilter::Error::Deadline) {
            return Err("expired Offline window admitted".into());
        }
        adopted
            .verify(
                plan.ownership_alias(),
                plan.endpoint(),
                h,
                t,
                d,
                Stage::Bootstrap,
            )
            .map_err(|error| format!("expired Offline modified Bootstrap: {error:?}"))?;
        let end = Instant::now() + StopVerb::Offline.bound();
        adopted
            .offline_until(end)
            .map_err(|error| format!("guard stop Offline: {error:?}"))?;
        adopted
            .verify_offline_until(plan.ownership_alias(), plan.endpoint(), identities, end)
            .map_err(|error| format!("guard stop Offline readback: {error:?}"))?;
        Ok(())
    })?;
    original
        .verify(
            plan.ownership_alias(),
            plan.endpoint(),
            h,
            t,
            d,
            Stage::Offline,
        )
        .map_err(|error| format!("owner readback: {error:?}"))?;
    case(
        "owner_double_scope_handoff",
        "fork selects twelve scope sockets, rejects foreign policy and group, adopts Bootstrap and proves bounded Offline",
    );
    Ok(())
}

pub(crate) fn run(
    tun: TunHook<'_>,
    create_scope: CreateScope,
    fork_guard: ForkGuard,
) -> LabResult<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("ladder_lab must run as uid 0 inside a disposable user+net namespace".into());
    }
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!("ladder_lab: loadavg before {}", load.trim());
    scope_handoff(create_scope, fork_guard)?;
    let (evidence, pairs) = ladder_chain(tun)?;
    println!("ladder_lab: chain {evidence:?}");
    if pairs.len() != 2 {
        return Err(format!(
            "{} evidence pairs; want the bootstrap and the daemon shape",
            pairs.len()
        ));
    }
    if digest_of(&pairs[0].evidence) == digest_of(&pairs[1].evidence) {
        return Err("a daemon-shaped DATA namespace digested the same as the bootstrap".into());
    }
    for pair in &pairs {
        judge(pair)?;
    }
    judge_refuses_without_evidence()?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err("the lab tainted its own process".into());
    }
    let mut micros = evidence.ladder_micros.clone();
    micros.sort_unstable();
    println!(
        "ladder_lab: two-sample collections n={} p50={}us p99={}us max={}us \
         (wall time of a WHOLE collection: host + transport metadata and two \
         confined DATA samples; the 5ms SAMPLE_BUDGET is per observation_lab \
         sample, reported separately)",
        micros.len(),
        percentile(&micros, 0.5),
        percentile(&micros, 0.99),
        micros.last().copied().unwrap_or(0),
    );
    println!(
        "ladder_lab: loadavg after {}",
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    stop_budget()?;
    stop_withdraw_ends_a_real_offer()?;
    stop_real_peers()?;
    stop_keeps_the_state_directory()?;
    not_run(
        "stop_from_a_parked_ladder_with_a_real_daemon",
        "the four verbs were run over the shapes they refuse and over real \
         peers, but a parked ladder's own Done side needs a pinned LiveDaemon \
         behind a real tailscaled, and no reviewable tailscaled image exists \
         on this host (O3's gateway container is refused at admission: \
         iptables 1.8.11 legacy, host_firewall_legacy_unsupported); never \
         bypassed",
    );
    not_run(
        "stop_from_serving_with_a_real_monitor",
        "MonitorStop's Done side needs a kernel::Child monitor under an \
         AuthorizedEnrollment, which needs that same container; the stop \
         algorithm it would run is exercised above against real peers through \
         the same StopTarget seam",
    );
    not_run(
        "scopes_offline_readback_through_a_real_audit",
        "ScopesOffline reads the stage back through Handoff::operational_phase \
         over a live three-scope Enforcement; this bare host refuses the host \
         scope (host_firewall_legacy_unsupported), so the mapped-phase readback \
         belongs to the KVM guests",
    );
    not_run(
        "unenrolled_park_with_a_real_daemon",
        "no pinned tailscaled image is reviewable on this host and O3's \
         gateway container is refused at admission (iptables 1.8.11 legacy, \
         host_firewall_legacy_unsupported); never bypassed",
    );
    not_run(
        "o2_o5_fault_cases",
        "monitor kill, guard SIGSTOP, stale lease and replay all need a live \
         OperationalExit, which needs that same daemon and an enrollment",
    );
    println!("ladder_lab: passed");
    Ok(())
}
