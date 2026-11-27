//! Live fork scenarios for the owner runtime. libtest runs `#[test]` bodies
//! on spawned threads, so the single-threaded fork gate refuses there; these
//! run from `owner_runtime_lab` (`harness = false`) on the main thread.
//! Unprivileged: no netns, cgroup, docker or runit state is touched.
//!
//! WP-L scenarios fork a lab guard child that runs over the real owner/guard
//! wire (`GuardOwner: OwnerLink`, SCM_RIGHTS enrollment), including WP-M's
//! current `guard_lifecycle::run` body, and drive the owner's status mapping,
//! readiness bound and stop sequence against it.
use super::admission::{BOUND, Probe, Verdict};
use super::child::{self, Confine, Ended};
use std::time::{Duration, Instant};
use vprouter_linux::platform::Refusal;

fn require(ok: bool, what: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what.into()) }
}

fn settle(mut probe: Probe) -> Verdict {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(verdict) = probe.poll(Instant::now()) {
            return verdict;
        }
        if Instant::now() > end {
            return probe
                .poll(Instant::now() + BOUND)
                .unwrap_or(Verdict::Unknown);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pristine(step: &str) -> Result<(), String> {
    super::pristine_single_threaded().map_err(|e| format!("{step}: not pristine: {e:?}"))
}

/// The owner's descriptor inventory, as every confined child and the guard
/// fork check it (`inventory::verify()`).
fn owner_inventory(step: &str) -> Result<(), String> {
    super::super::inventory::verify().map_err(|e| format!("{step}: inventory: {e:?}"))
}

pub fn run() -> Result<(), String> {
    pristine("entry")?;
    // Verdicts travel only as exit codes.
    let admitted = Probe::start_with(|| Ok(())).map_err(|e| format!("fork: {e:?}"))?;
    require(settle(admitted) == Verdict::Admitted, "admitted verdict")?;
    pristine("admitted")?;
    for refusal in [
        Refusal::HostFirewallLegacyUnsupported,
        Refusal::HostFirewallDockerNftablesUnsupported,
        Refusal::HostFirewallUnknown,
        Refusal::HostIpv4ForwardingDisabled,
        Refusal::HostIpv4ForwardingUnreadable,
    ] {
        let probe = Probe::start_with(move || Err(refusal)).map_err(|e| format!("{e:?}"))?;
        require(
            settle(probe) == Verdict::Refused(refusal),
            "refusal verdict",
        )?;
        pristine("refused")?;
    }
    // A panicking probe is Unknown, never Admitted.
    let panics = Probe::start_with(|| panic!("synthetic")).map_err(|e| format!("{e:?}"))?;
    require(settle(panics) == Verdict::Unknown, "panic verdict")?;
    // A wedged probe is killed at the bound and is Unknown.
    let mut wedged = Probe::start_with(|| {
        std::thread::sleep(Duration::from_secs(600));
        Ok(())
    })
    .map_err(|e| format!("{e:?}"))?;
    require(
        wedged.poll(Instant::now()).is_none(),
        "wedged still running",
    )?;
    require(
        wedged.poll(Instant::now() + BOUND + Duration::from_secs(1)) == Some(Verdict::Unknown),
        "wedged killed at bound",
    )?;
    pristine("wedged")?;
    // Confinement is in force inside the child.
    let mut confined = child::fork(Confine::NetAdminOnly, || {
        let nnp = rustix::thread::no_new_privs().unwrap_or(false);
        let caps = rustix::thread::capabilities(None).ok();
        let narrow = caps.is_some_and(|c| {
            (c.permitted & !rustix::thread::CapabilitySet::NET_ADMIN).is_empty()
                && c.inheritable.is_empty()
        });
        i32::from(!(nnp && narrow))
    })
    .map_err(|e| format!("{e:?}"))?;
    require(
        confined.wait_bounded(Duration::from_secs(5)) == Ok(Ended::Exited(0)),
        "child confinement",
    )?;
    // Drop kills and reaps an unfinished child.
    let sleeper = child::fork(Confine::DeathBound, || {
        std::thread::sleep(Duration::from_secs(600));
        0
    })
    .map_err(|e| format!("{e:?}"))?;
    let pid = sleeper.pid();
    drop(sleeper);
    require(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "dropped child reaped",
    )?;
    pristine("guard")?;
    readiness_bound_after_lab_admission()?;
    product_guard_parks_blocked_then_stops()?;
    enrollment_descriptor_crosses_unread()?;
    term_stops_the_guard_first_and_retains_quarantine()?;
    guard_kill_is_the_guard_death_path()?;
    guard_exit_zero_is_an_immediate_new_lifecycle()?;
    // Steps 5-7 run with the product owner's own descriptors open (runtime
    // dir, control listener, runit feed socket, notify socket), opened by the
    // product constructors, so an owner descriptor that drops out of the
    // inventory fails `inventory::verify()` here as it would in the product.
    let scratch = super::dir::tests::Scratch::new("owner-lab");
    let held = super::manager::lab_owner_descriptors(&scratch.runtime())
        .map_err(|e| format!("owner descriptors: {e:?}"))?;
    owner_inventory("owner descriptors held")?;
    // W4-B: the staged pair (D6) in a private mount namespace.
    let staged = staged_pair_scenarios()?;
    // Last: it moves this lab process into a fresh network namespace.
    host_quarantine_in_a_disposable_netns()?;
    owner_inventory("after steps 5-7")?;
    drop(held);
    drop(scratch);
    pristine("exit")?;
    println!("owner_runtime_lab: {} scenarios ok", 19 + staged);
    Ok(())
}

// ---------------------------------------------------------------------------
// WP-L: owner/guard seams.

use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep};
use super::super::owner::{GuardOwner, LabTurn, lab_serve};
use super::guard::Slot;
use super::status::{Blocked, Condition};
use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use vprouter_core::status_document::{Phase, StatusReason};

const LAB_DIGEST: [u8; 32] = [0x5a; 32];

fn pair() -> Result<(OwnedFd, OwnedFd), String> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|e| format!("socketpair: {e:?}"))
}

/// Fork a lab guard: `body` gets the guard-side `GuardOwner` link.
fn fork_guard(body: impl FnOnce(&GuardOwner) -> i32) -> Result<(child::Child, OwnedFd), String> {
    let domains = super::manager::lab_domains().map_err(|e| format!("domains: {e:?}"))?;
    let (guard_end, owner_end) = pair()?;
    let child = child::fork(Confine::DeathBound, move || {
        // The product guard holds only its gate channel. Close every other
        // inherited descriptor (this owner end, other lab slots' ends) so the
        // guard's inventory check sees what a product guard would.
        use std::os::fd::AsRawFd;
        let keep = guard_end.as_raw_fd() as libc::c_uint;
        // SAFETY: the forked child is single-threaded; no Rust object in it
        // other than `guard_end` (kept) is used after these descriptors close.
        #[allow(unsafe_code)]
        unsafe {
            if keep > 3 {
                libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    keep - 1,
                    0 as libc::c_uint,
                );
            }
            libc::syscall(
                libc::SYS_close_range,
                keep + 1,
                libc::c_uint::MAX,
                0 as libc::c_uint,
            );
        }
        match GuardOwner::lab_over(guard_end, domains) {
            Ok(owner) => body(&owner),
            Err(_) => 90,
        }
    })
    .map_err(|e| format!("fork guard: {e:?}"))?;
    Ok((child, owner_end))
}

/// The owner side of a lab guard, as the runtime drives a forked guard.
struct LabSlot {
    child: child::Child,
    server: OwnedFd,
    queue: VecDeque<GuardRequest>,
    progress: Option<GuardProgress>,
    ended: Option<Ended>,
    takes: usize,
    beats: usize,
}
impl LabSlot {
    fn new((child, server): (child::Child, OwnedFd)) -> Self {
        Self {
            child,
            server,
            queue: VecDeque::new(),
            progress: None,
            ended: None,
            takes: 0,
            beats: 0,
        }
    }
}
impl Slot for LabSlot {
    fn service(&mut self) -> Option<super::super::Error> {
        // Drain every pending guard message before looking at its exit.
        while let Ok(Some(turn)) = lab_serve(&self.server, &mut self.queue) {
            match turn {
                LabTurn::Beat => self.beats += 1,
                LabTurn::Report(progress) => self.progress = Some(progress),
                LabTurn::Take => self.takes += 1,
            }
        }
        if self.ended.is_none() {
            self.ended = self.child.try_wait().ok().flatten();
        }
        self.ended.map(|_| super::super::Error::ChildFailed)
    }
    fn progress(&self) -> Option<GuardProgress> {
        self.progress
    }
    fn request(&mut self, request: GuardRequest) -> Result<(), GuardRequest> {
        if self.ended.is_some() {
            return Err(request);
        }
        self.queue.push_back(request);
        Ok(())
    }
    fn heartbeat(&self) -> super::watchdog::Guard {
        match self.ended {
            Some(_) => super::watchdog::Guard::Lost,
            None => super::watchdog::Guard::Heartbeat(Duration::ZERO),
        }
    }
    fn finish_terminal(&mut self) -> super::stop::StepStatus {
        // No expiry executors exist in this lab.
        super::stop::StepStatus::NotTested(super::Seam::Executors)
    }
    fn ended(&self) -> Option<super::guard::GuardEnd> {
        self.ended
    }
    fn verify_leaf(
        &self,
        _domains: &super::super::supervision::Domains,
        _role: super::super::supervision::Role,
    ) -> Result<(), super::super::Error> {
        // A lab guard is a plain fork with no role scope: never contained.
        Err(super::super::Error::LaunchUnavailable)
    }
}

fn until(what: &str, bound: Duration, mut done: impl FnMut() -> bool) -> Result<(), String> {
    let end = Instant::now() + bound;
    while !done() {
        if Instant::now() > end {
            return Err(format!("{what}: timed out"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn document(
    condition: Condition,
) -> Result<vprouter_core::status_document::StatusDocument, String> {
    super::status::document(
        &super::status::tests::identity(),
        &super::status::exit_rows(&super::status::tests::config()),
        condition,
        super::status::tests::CLOCK,
    )
    .map_err(|e| format!("document: {e:?}"))
}

/// Lab admission says Admitted; the product steps after it are seams, so
/// the owner is BLOCKED (not supervised) and the readiness bound trips.
fn readiness_bound_after_lab_admission() -> Result<(), String> {
    use super::manager::{READINESS_BOUND, Readiness, Settled};
    let probe = Probe::start_with(|| Ok(())).map_err(|e| format!("{e:?}"))?;
    let verdict = settle(probe);
    require(verdict == Verdict::Admitted, "lab admission")?;
    let started = Instant::now();
    let settled = super::manager::lab_product_settle(verdict);
    require(
        settled == Settled::Blocked(Blocked::Seam(super::Seam::HostQuarantine)),
        "product start blocks at host quarantine",
    )?;
    let doc = document(settled.condition())?;
    require(
        doc.phase == Phase::Blocked
            && !doc.supervised
            && doc.reason == Some(StatusReason::GuardUnavailable),
        "blocked, never supervised",
    )?;
    let mut readiness = Readiness::default();
    readiness.settled(verdict, settled, started);
    require(
        !readiness.overdue(started, READINESS_BOUND),
        "not yet overdue",
    )?;
    require(
        readiness.overdue(started + READINESS_BOUND, READINESS_BOUND),
        "overdue at the bound: owner exits non-zero",
    )?;
    println!("owner_runtime_lab: readiness_bound_after_lab_admission ok");
    Ok(())
}

/// WP-M's product guard body over the real wire. There is no protected
/// configuration in the lab, so it heartbeats, reports `Running{Container}`,
/// parks at `Blocked{Container, guard_unavailable}` (supervised BLOCKED), and
/// on `Stop` reports `Running{Stopping}` and returns `Ok(())`.
fn product_guard_parks_blocked_then_stops() -> Result<(), String> {
    let mut slot = LabSlot::new(fork_guard(
        |owner| match super::super::guard_lifecycle::run(
            owner,
            owner,
            super::super::guard_lifecycle::GuardStart::new(LAB_DIGEST),
        ) {
            Ok(()) => 0,
            Err(_) => 4,
        },
    )?);
    let blocked = GuardProgress::Blocked {
        step: GuardStep::Container,
        reason: StatusReason::GuardUnavailable,
    };
    until("product report", Duration::from_secs(5), || {
        slot.service();
        slot.progress == Some(blocked) || slot.ended.is_some()
    })?;
    require(
        slot.progress == Some(blocked),
        "product guard parks blocked",
    )?;
    require(slot.beats >= 1, "guard heartbeats before its first report")?;
    let attested = super::status::guard_condition(blocked, true);
    require(
        attested == Condition::Supervised(Some(Blocked::Guard(StatusReason::GuardUnavailable))),
        "attested park maps to supervised BLOCKED",
    )?;
    let doc = document(attested)?;
    require(
        doc.supervised && doc.phase == Phase::Blocked,
        "supervised BLOCKED document",
    )?;
    // Parked, not dead: it keeps servicing the link until asked to stop.
    std::thread::sleep(Duration::from_millis(300));
    require(
        slot.service().is_none() && slot.takes >= 1,
        "parked guard stays alive and polls for requests",
    )?;
    require(
        super::guard::stop(Some(&mut slot), super::guard::STOP_WAIT)
            == super::stop::StepStatus::Verified,
        "guard stop verified",
    )?;
    until("product stop", Duration::from_secs(10), || {
        slot.service().is_some()
    })?;
    require(
        slot.progress
            == Some(GuardProgress::Running {
                step: GuardStep::Stopping,
            }),
        "guard acknowledged Stop",
    )?;
    require(
        slot.ended == Some(Ended::Exited(0)),
        "guard stop half returned Ok",
    )?;
    let dead = super::status::guard_condition(
        GuardProgress::Failed {
            step: GuardStep::Container,
        },
        true,
    );
    require(
        document(dead)?.phase == Phase::Failed,
        "guard death is FAILED",
    )?;
    println!("owner_runtime_lab: product_guard_parks_blocked_then_stops ok");
    Ok(())
}

/// `control.sock` enroll → `GuardRequest::Enroll` → the guard's `Take`
/// receives the same open file, unread (offset 0), across a real fork.
fn enrollment_descriptor_crosses_unread() -> Result<(), String> {
    use rustix::fs::{SeekFrom, fstat, seek};
    use std::os::unix::fs::PermissionsExt;
    let scratch = super::dir::tests::Scratch::new("labkey");
    let path = scratch.0.join("k");
    std::fs::write(&path, b"tskey-synthetic-not-a-secret").map_err(|e| e.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let key: OwnedFd = std::fs::File::open(&path)
        .map_err(|e| e.to_string())?
        .into();
    let stat = fstat(&key).map_err(|e| e.to_string())?;
    let (dev, ino) = (stat.st_dev, stat.st_ino);
    let mut slot = LabSlot::new(fork_guard(move |owner| {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match super::super::guard_link::OwnerLink::next_request(owner) {
                Ok(Some(GuardRequest::Enroll { exit, key })) => {
                    let same = fstat(&key).is_ok_and(|s| (s.st_dev, s.st_ino) == (dev, ino));
                    let unread = seek(&key, SeekFrom::Current(0)).is_ok_and(|o| o == 0);
                    return if exit == "a" && same && unread { 0 } else { 5 };
                }
                Ok(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
                _ => return 6,
            }
        }
    })?);
    super::guard::enroll(Some(&mut slot), "a", key).map_err(|e| format!("enroll: {e:?}"))?;
    until("guard exit", Duration::from_secs(5), || {
        slot.service().is_some()
    })?;
    require(
        slot.ended == Some(Ended::Exited(0)),
        "guard got the unread key",
    )?;
    require(slot.queue.is_empty(), "handed over")?;
    require(vprouter_core::secret_boundary::pristine(), "owner pristine")?;
    // Another exit's enrollment never reaches this guard.
    let mut slot = LabSlot::new(fork_guard(|_| 0)?);
    until("exit", Duration::from_secs(5), || slot.service().is_some())?;
    let key: OwnedFd = std::fs::File::open(&path)
        .map_err(|e| e.to_string())?
        .into();
    require(
        super::guard::enroll(Some(&mut slot), "a", key).is_err(),
        "dead guard refuses enrollment",
    )?;
    println!("owner_runtime_lab: enrollment_descriptor_crosses_unread ok");
    Ok(())
}

/// TERM: the stop sequence asks the guard first, waits for `Stopping`, then
/// runs the owner half; host quarantine is never released.
fn term_stops_the_guard_first_and_retains_quarantine() -> Result<(), String> {
    let mut slot = LabSlot::new(fork_guard(|owner| {
        use super::super::guard_link::OwnerLink;
        let running = GuardProgress::Running {
            step: GuardStep::Serving,
        };
        if owner.report(running).is_err() {
            return 7;
        }
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            match owner.next_request() {
                Ok(Some(GuardRequest::Stop)) => {
                    let stopping = GuardProgress::Running {
                        step: GuardStep::Stopping,
                    };
                    // Stay alive after acknowledging: the owner must not
                    // need the exit to proceed.
                    if owner.report(stopping).is_err() {
                        return 8;
                    }
                    std::thread::sleep(Duration::from_secs(600));
                }
                Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return 9,
            }
        }
        10
    })?);
    until("serving", Duration::from_secs(5), || {
        slot.service();
        slot.progress.is_some()
    })?;
    let mut order = Vec::new();
    let mut latch = || true;
    let mut notify = || true;
    let report = super::stop::run(&mut super::stop::Product {
        lifecycle_started: true,
        latch: &mut latch,
        guard: Some(&mut slot),
        guard_wait: super::guard::STOP_WAIT,
        notify: &mut notify,
        container: None,
        guard_stopped: None,
    });
    order.extend(report.steps.iter().map(|(s, _)| *s));
    require(order == super::stop::SEQUENCE, "fixed order")?;
    require(
        report.steps[1]
            == (
                super::stop::Step::GuardStop,
                super::stop::StepStatus::Verified,
            ),
        "guard acknowledged Stop",
    )?;
    require(
        slot.ended.is_none(),
        "acknowledged by Stopping, not by exit",
    )?;
    require(
        slot.progress
            == Some(GuardProgress::Running {
                step: GuardStep::Stopping,
            }),
        "guard is stopping",
    )?;
    require(report.host_quarantine_retained, "quarantine retained")?;
    require(report.exit_code() == 0, "stop exit 0")?;
    // The retained slot is dropped only now: kill + reap.
    let pid = slot.child.pid();
    drop(slot);
    require(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "guard reaped",
    )?;
    println!("owner_runtime_lab: term_stops_the_guard_first_and_retains_quarantine ok");
    Ok(())
}

/// kill -9 of a serving guard: the owner sees the death on its next service
/// turn, publishes FAILED (never supervised) and gates the watchdog feed.
fn guard_kill_is_the_guard_death_path() -> Result<(), String> {
    let mut slot = LabSlot::new(fork_guard(|owner| {
        use super::super::guard_link::OwnerLink;
        let _ = owner.report(GuardProgress::Running {
            step: GuardStep::Serving,
        });
        std::thread::sleep(Duration::from_secs(600));
        11
    })?);
    until("serving", Duration::from_secs(5), || {
        slot.service();
        slot.progress.is_some()
    })?;
    require(
        super::status::guard_condition(slot.progress.ok_or("no progress")?, true)
            == Condition::Supervised(None),
        "serving guard is supervised",
    )?;
    require(
        matches!(slot.heartbeat(), super::watchdog::Guard::Heartbeat(_)),
        "live guard feeds",
    )?;
    let pid = slot.child.pid();
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid as i32).ok_or("pid")?,
        rustix::process::Signal::KILL,
    )
    .map_err(|e| format!("kill: {e:?}"))?;
    until("death seen", Duration::from_secs(5), || {
        slot.service().is_some()
    })?;
    require(slot.ended == Some(Ended::Signalled), "SIGKILL observed")?;
    // D3: a killed guard is the guard-death path with backoff, never a
    // resumed lifecycle and never an immediate restart.
    require(
        super::guard::classify(slot.ended(), slot.progress(), false)
            == super::guard::Next::GuardDeathBackoff,
        "kill -9 takes the backoff path",
    )?;
    require(
        slot.heartbeat() == super::watchdog::Guard::Lost,
        "dead guard stops the feed",
    )?;
    let dead = super::status::guard_condition(
        GuardProgress::Failed {
            step: GuardStep::Serving,
        },
        true,
    );
    let doc = document(dead)?;
    require(
        doc.phase == Phase::Failed && !doc.supervised,
        "FAILED, not supervised",
    )?;
    require(
        super::guard::enroll(Some(&mut slot), "a", {
            let (a, _b) = pair()?;
            a
        })
        .is_err(),
        "a dead guard takes no request",
    )?;
    println!("owner_runtime_lab: guard_kill_is_the_guard_death_path ok");
    Ok(())
}

/// D3: a guard that exits 0 on its own (after enrollment, D2) is terminalized
/// and a new lifecycle starts at once; any other exit is the guard-death path.
fn guard_exit_zero_is_an_immediate_new_lifecycle() -> Result<(), String> {
    use super::guard::{Next, classify};
    let exits = |code: i32| -> Result<LabSlot, String> {
        let mut slot = LabSlot::new(fork_guard(move |owner| {
            use super::super::guard_link::OwnerLink;
            let _ = owner.report(GuardProgress::Running {
                step: GuardStep::Serving,
            });
            code
        })?);
        until("guard exit", Duration::from_secs(5), || {
            slot.service().is_some()
        })?;
        Ok(slot)
    };
    let clean = exits(0)?;
    require(clean.ended == Some(Ended::Exited(0)), "exit 0 reaped")?;
    require(
        clean.progress
            == Some(GuardProgress::Running {
                step: GuardStep::Serving,
            }),
        "last report drained before the exit",
    )?;
    require(
        classify(clean.ended(), clean.progress(), false) == Next::NewLifecycleNow,
        "exit 0 starts a new lifecycle now",
    )?;
    require(
        classify(clean.ended(), clean.progress(), true) == Next::Stop,
        "an owner stop wins over a clean exit",
    )?;
    require(
        clean.heartbeat() == super::watchdog::Guard::Lost,
        "an exited guard never feeds",
    )?;
    let failed = exits(3)?;
    require(failed.ended == Some(Ended::Exited(3)), "exit 3 reaped")?;
    require(
        classify(failed.ended(), failed.progress(), false) == Next::GuardDeathBackoff,
        "nonzero exit takes the backoff path",
    )?;
    println!("owner_runtime_lab: guard_exit_zero_is_an_immediate_new_lifecycle ok");
    Ok(())
}

/// The lab configuration's allocation, public fields only and without its
/// `direct` exit: every v2 layer refuses direct mode (`DirectUnsupported`).
fn mullvad_record() -> Result<vprouter_core::allocation::AllocationRecord, String> {
    let mut config =
        serde_json::to_value(super::status::tests::config()).map_err(|e| format!("config: {e}"))?;
    config["exits"]
        .as_array_mut()
        .ok_or("exits")?
        .retain(|exit| exit["mode"]["kind"] == "mullvad");
    let bytes = serde_json::to_vec(&config).map_err(|e| format!("config: {e}"))?;
    let structured = vprouter_core::config::Configuration::parse(&bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|e| format!("structure: {e:?}"))?;
    let record = vprouter_core::allocation::AllocationRecord::from_structure(&structured, 1)
        .map_err(|e| format!("allocation: {e:?}"))?;
    require(record.exits.len() == 2, "two mullvad exits")?;
    Ok(record)
}

fn netns_inode() -> Result<u64, String> {
    std::fs::metadata("/proc/self/ns/net")
        .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        .map_err(|e| format!("netns: {e}"))
}

/// Item 1: the confined quarantine child installs and reads back the host
/// tables, `finish`'s read-only check proves retention, and a foreign or
/// absent table is refused. Runs only after this process has moved into a
/// fresh network namespace: the host's nftables are never touched.
fn host_quarantine_in_a_disposable_netns() -> Result<(), String> {
    use super::quarantine::{Mode, Readback, Retention, retention, run};
    pristine("before netns")?;
    let before = netns_inode()?;
    // SAFETY: the lab process is single-threaded (`pristine` above), so no
    // other thread observes the namespace change; nothing is shared.
    #[allow(unsafe_code)]
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        return Err("unshare(CLONE_NEWNET) failed".into());
    }
    require(netns_inode()? != before, "fresh network namespace")?;
    pristine("netns")?;
    let record = mullvad_record()?;
    let readback = |mode, record| run(mode, record).map_err(|e| format!("fork: {e:?}"));
    // Nothing installed yet: a read-only verify is refused, never Matching.
    let absent = readback(Mode::Verify, &record)?;
    require(
        absent == Readback::Drifted,
        &format!("absent tables are refused under Verify: {absent:?}"),
    )?;
    require(
        retention(Ok(Some(record.clone())), |r| run(Mode::Verify, r))
            == Retention::Unverified(Some(Readback::Drifted)),
        "finish does not prove an absent quarantine",
    )?;
    require(
        readback(Mode::Install, &record)? == Readback::Matching,
        "install reads back Matching",
    )?;
    require(
        readback(Mode::Install, &record)? == Readback::Matching,
        "a second install over matching tables is a no-op",
    )?;
    require(
        retention(Ok(Some(record.clone())), |r| run(Mode::Verify, r)) == Retention::Retained,
        "finish proves the retained quarantine",
    )?;
    // Another generation's marker on our tables: never adopted.
    let mut other = record.clone();
    other.generation += 1;
    for mode in [Mode::Verify, Mode::Install] {
        let got = readback(mode, &other)?;
        require(
            got == Readback::Foreign,
            &format!("{mode:?} over another generation's tables: {got:?}"),
        )?;
        require(
            got.require() == Err(Blocked::Ambiguous),
            "foreign tables are ambiguous resources",
        )?;
    }
    // The refusals changed nothing: ours is still installed and exact.
    require(
        readback(Mode::Verify, &record)? == Readback::Matching,
        "quarantine retained after the refusals",
    )?;
    println!("owner_runtime_lab: host_quarantine_in_a_disposable_netns ok");
    Ok(())
}

// ---------------------------------------------------------------------------
// W4-B: steps 7-8 over a staged pair written by `staging::write` (D6).

/// True when this process runs in a user namespace that does not map the
/// host root (`unshare -Un --map-users=0:<uid>:1`): host-owned ancestors of
/// `/var/lib` then read as the overflow uid and every store refuses them.
fn partial_userns() -> bool {
    std::fs::read_to_string("/proc/self/uid_map").map_or(true, |map| {
        map.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"]
    })
}

/// A private mount namespace with a fresh tmpfs over `/var/lib`, so the
/// records directory and `/var/lib/vprouter-v2` exist only for this process.
fn private_var_lib() -> Result<(), String> {
    pristine("before mount namespace")?;
    // SAFETY: single-threaded (`pristine`); the strings are NUL-terminated
    // literals; nothing else observes the namespace change.
    #[allow(unsafe_code)]
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err("unshare(CLONE_NEWNS) failed".into());
        }
        if libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err("make / rprivate failed".into());
        }
        if libc::mount(
            c"tmpfs".as_ptr(),
            c"/var/lib".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"mode=0755,size=4m".as_ptr().cast(),
        ) != 0
        {
            return Err("tmpfs over /var/lib failed".into());
        }
    }
    use std::os::unix::fs::DirBuilderExt;
    for dir in [
        "/var/lib/v",
        "/var/lib/v/a",
        "/var/lib/.etc",
        "/var/lib/.etc/upper",
        "/var/lib/.etc/work",
    ] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{dir}: {e}"))?;
    }
    // The guard reads the protected configuration at the fixed product path
    // (`manager::CONFIG`, frozen `guard_lifecycle::run`). It goes into an
    // overlay of /etc that exists only in this private mount namespace; the
    // host's /etc is never written.
    // SAFETY: as above; the options string is a NUL-terminated literal.
    #[allow(unsafe_code)]
    unsafe {
        if libc::mount(
            c"overlay".as_ptr(),
            c"/etc".as_ptr(),
            c"overlay".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"lowerdir=/etc,upperdir=/var/lib/.etc/upper,workdir=/var/lib/.etc/work"
                .as_ptr()
                .cast(),
        ) != 0
        {
            return Err("overlay over /etc failed".into());
        }
    }
    let config = std::path::Path::new(super::manager::CONFIG);
    let parent = config.parent().ok_or("config parent")?;
    std::fs::DirBuilder::new()
        .mode(0o755)
        .recursive(true)
        .create(parent)
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    let bytes =
        serde_json::to_vec(&super::status::tests::config()).map_err(|e| format!("config: {e}"))?;
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(config)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|e| format!("{}: {e}", config.display()))?;
    }
    Ok(())
}

/// The lab deployment's 32-byte owner digest, decoded from its hex form.
fn lab_deployment() -> Result<[u8; 32], String> {
    let config = super::status::tests::config();
    let hex = vprouter_core::status_document::deployment_digest(&config.deployment_id);
    let mut out = [0u8; 32];
    if hex.len() != 64 {
        return Err("digest length".into());
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| format!("digest: {e}"))?;
    }
    Ok(out)
}

/// The staged-pair scenarios; returns how many ran.
fn staged_pair_scenarios() -> Result<usize, String> {
    if partial_userns() {
        println!(
            "owner_runtime_lab: staged pair scenarios NOT exercised: host root is \
             unmapped in this user namespace, so the records store refuses its \
             ancestors (run the sudo form)"
        );
        return Ok(0);
    }
    private_var_lib()?;
    step7_reads_the_staged_pair_and_refuses_typed()?;
    staged_guard_parks_blocked_at_staging_then_terms()?;
    staged_guard_ends_take_d3()?;
    Ok(3)
}

fn mint(
    record: &vprouter_core::allocation::AllocationRecord,
) -> Result<(super::super::LaunchSpec, super::super::StagingEvidence), String> {
    let exit = record.exits.first().ok_or("no exit")?;
    let producer = super::super::spec::StagingProducer::new(
        record,
        exit,
        // The guard's Container step binds spec.image_ref to the
        // configuration's gateway_image (`product::bind_spec`).
        &super::status::tests::config().gateway_image,
        &format!("sha256:{}", "d".repeat(64)),
    )
    .map_err(|e| format!("producer: {e:?}"))?;
    let spec = producer
        .spec(&"a".repeat(64), "2026-11-18T09:15:00.000000001Z", 4242)
        .map_err(|e| format!("spec: {e:?}"))?;
    let evidence = producer
        .evidence()
        .map_err(|e| format!("evidence: {e:?}"))?;
    Ok((spec, evidence))
}

/// Step 7 over the staged pair: nothing staged is the custody seam, the real
/// pair is read and bound to the committed allocation, the fork still
/// refuses typed (`Seam::GuardExecutors`), a torn pair is ambiguous, and step
/// 8 never notifies.
fn step7_reads_the_staged_pair_and_refuses_typed() -> Result<(), String> {
    use super::manager::Start;
    let (mut start, store, record) =
        super::manager::lab_committed_start().map_err(|e| format!("commit: {e:?}"))?;
    // The held store is owner-private in the inventory (`OwnerStore`).
    owner_inventory("step 7 with the store held")?;
    let unavailable = Err(Blocked::Seam(super::Seam::GuardExecutors));
    require(
        start.executors() == unavailable,
        "nothing staged: typed custody seam, not Ambiguous",
    )?;
    let (spec, evidence) = mint(&record)?;
    super::staging::write(start.lab_digest(), &store, &spec, &evidence)
        .map_err(|e| format!("staging::write: {e:?}"))?;
    let exit = &record.exits[0].exit_id;
    require(
        super::staging::load(start.lab_digest(), exit).is_ok(),
        "staged spec loads",
    )?;
    require(
        start.executors() == unavailable,
        "staged pair read; the fork refuses typed (journal needs Bootstrap)",
    )?;
    require(
        !start.lab_read_back().executors && !start.lab_guard(),
        "no executors read back, no guard handed to the loop",
    )?;
    let deadline = super::manager::Deadline::after(super::manager::boot_clock());
    require(
        start.attest_and_notify(&deadline).is_err(),
        "step 8 never notifies",
    )?;
    // A spec without its evidence is a torn pair: ambiguous, fail-closed.
    let evidence_path =
        super::staging::evidence_path(start.lab_digest(), exit).map_err(|e| format!("{e:?}"))?;
    let saved = std::fs::read(&evidence_path).map_err(|e| format!("read evidence: {e}"))?;
    std::fs::remove_file(&evidence_path).map_err(|e| format!("rm evidence: {e}"))?;
    require(
        start.executors() == Err(Blocked::Ambiguous),
        "torn pair is ambiguous",
    )?;
    // A truncated evidence file beside the spec is torn too: the owner reads
    // it through the guard's protected loader, never by file type alone.
    std::fs::write(&evidence_path, b"").map_err(|e| format!("truncate evidence: {e}"))?;
    require(
        start.executors() == Err(Blocked::Ambiguous),
        "zero-length evidence is ambiguous",
    )?;
    // Evidence for another artifact (substituted beside a valid spec) fails
    // `staging::accept`'s `bind_staging`.
    let mut foreign: serde_json::Value =
        serde_json::from_slice(&saved).map_err(|e| format!("parse evidence: {e}"))?;
    let image = foreign
        .get_mut("image_ref")
        .ok_or("evidence has no image_ref")?;
    *image = serde_json::Value::String(format!("vprouter-gateway-lab@sha256:{}", "e".repeat(64)));
    std::fs::write(
        &evidence_path,
        serde_json::to_vec(&foreign).map_err(|e| format!("encode evidence: {e}"))?,
    )
    .map_err(|e| format!("substitute evidence: {e}"))?;
    require(
        start.executors() == Err(Blocked::Ambiguous),
        "substituted evidence is ambiguous",
    )?;
    std::fs::write(&evidence_path, saved).map_err(|e| format!("restore evidence: {e}"))?;
    require(start.executors() == unavailable, "restored pair")?;
    println!("owner_runtime_lab: step7_reads_the_staged_pair_and_refuses_typed ok");
    Ok(())
}

fn staged_guard() -> Result<LabSlot, String> {
    let deployment = lab_deployment()?;
    Ok(LabSlot::new(fork_guard(
        move |owner| match super::super::guard_lifecycle::run(
            owner,
            owner,
            super::super::guard_lifecycle::GuardStart::new(deployment),
        ) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("owner_runtime_lab: staged guard ended {e:?}");
                STAGED_STOP_UNVERIFIED
            }
        },
    )?))
}

/// The staged guard body's exit when `guard_lifecycle::run` returns Err.
const STAGED_STOP_UNVERIFIED: i32 = 4;

const STAGING_BLOCKED: GuardProgress = GuardProgress::Blocked {
    step: GuardStep::Staging,
    reason: StatusReason::GuardUnavailable,
};

/// The product guard body over the staged pair: it gets past `Container`
/// (the spec is staged and binds this allocation) and parks at
/// `Blocked{Staging, guard_unavailable}` (D7: `GuardOwner::staging` refuses
/// until W4-A). Unattested, the owner publishes BLOCKED, never SUPERVISED.
/// TERM then runs the stop sequence guard-first and retains quarantine.
fn staged_guard_parks_blocked_at_staging_then_terms() -> Result<(), String> {
    let mut slot = staged_guard()?;
    until("staging park", Duration::from_secs(10), || {
        slot.service();
        slot.progress == Some(STAGING_BLOCKED) || slot.ended.is_some()
    })
    .map_err(|e| format!("{e}: {:?} {:?}", slot.progress, slot.ended))?;
    require(
        slot.progress == Some(STAGING_BLOCKED),
        &format!("guard parks at Staging: {:?}", slot.progress),
    )?;
    let unattested = super::status::guard_condition(STAGING_BLOCKED, false);
    let doc = document(unattested)?;
    require(
        doc.phase == Phase::Blocked
            && !doc.supervised
            && doc.reason == Some(StatusReason::GuardUnavailable),
        "unattested: BLOCKED guard_unavailable, not supervised",
    )?;
    require(
        super::status::guard_condition(STAGING_BLOCKED, true)
            == Condition::Supervised(Some(Blocked::Guard(StatusReason::GuardUnavailable))),
        "the same park after an attest would be SUPERVISED+BLOCKED",
    )?;
    let mut latch = || true;
    let mut notify = || true;
    let report = super::stop::run(&mut super::stop::Product {
        lifecycle_started: true,
        latch: &mut latch,
        guard: Some(&mut slot),
        guard_wait: super::guard::STOP_WAIT,
        notify: &mut notify,
        container: None,
        guard_stopped: None,
    });
    require(
        report
            .steps
            .iter()
            .map(|(s, _)| *s)
            .eq(super::stop::SEQUENCE),
        "fixed stop order",
    )?;
    require(
        report.steps[1]
            == (
                super::stop::Step::GuardStop,
                super::stop::StepStatus::Verified,
            ),
        "staged guard acknowledged Stop",
    )?;
    require(report.host_quarantine_retained, "quarantine retained")?;
    until("staged guard exit", Duration::from_secs(10), || {
        slot.service().is_some()
    })?;
    // Past Container the guard holds the spec-named container, so its stop
    // half runs the confined ContainerStop verb. This lab has no reviewed
    // static role image, so the verb's child fails (`ChildFailed`) and the
    // stop half returns Err (exit 4): an unverified container stop is never
    // reported as a clean end. ContainerStop success is NOT exercised here.
    require(
        slot.ended == Some(Ended::Exited(STAGED_STOP_UNVERIFIED)),
        &format!("unverified container stop is exit 4: {:?}", slot.ended),
    )?;
    println!("owner_runtime_lab: staged_guard_parks_blocked_at_staging_then_terms ok");
    Ok(())
}

/// D3 over real ends of staged guards: kill -9 and an unverified stop end
/// (exit 4) take the backoff path; exit 0 is a new lifecycle now. Either
/// needs proven executors first. This lab has no expiry executors
/// (`finish_terminal` is `NotTested`), so the owner's decision is
/// `Unproven` (exit 1), never a new lifecycle on faith.
fn staged_guard_ends_take_d3() -> Result<(), String> {
    use super::admission::Backoff;
    use super::guard::{Next, classify};
    use super::manager::{AfterTerminal, after_terminal};
    let mut killed = staged_guard()?;
    until("staging park", Duration::from_secs(10), || {
        killed.service();
        killed.progress == Some(STAGING_BLOCKED)
    })?;
    let pid = killed.child.pid();
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid as i32).ok_or("pid")?,
        rustix::process::Signal::KILL,
    )
    .map_err(|e| format!("kill: {e:?}"))?;
    until("death seen", Duration::from_secs(5), || {
        killed.service().is_some()
    })?;
    let next = classify(killed.ended(), killed.progress(), false);
    require(next == Next::GuardDeathBackoff, "kill -9: guard-death path")?;
    let executors = killed.finish_terminal();
    let mut backoff = Backoff::new();
    require(
        after_terminal(next, executors, &mut backoff) == AfterTerminal::Unproven,
        "no proven executors: Unproven, owner exits 1",
    )?;
    require(
        after_terminal(next, super::stop::StepStatus::Verified, &mut Backoff::new())
            == AfterTerminal::NewLifecycle(super::admission::BACKOFF_FIRST),
        "proven executors: new lifecycle after backoff",
    )?;
    // A staged guard asked to stop without an owner stop: its stop half
    // cannot verify ContainerStop here (no reviewed role image), so it ends
    // exit 4, which D3 sends through backoff, never a new lifecycle now.
    let mut stopped = staged_guard()?;
    until("staging park", Duration::from_secs(10), || {
        stopped.service();
        stopped.progress == Some(STAGING_BLOCKED)
    })?;
    require(
        super::guard::stop(Some(&mut stopped), super::guard::STOP_WAIT)
            == super::stop::StepStatus::Verified,
        "stop acknowledged",
    )?;
    until("staged stop end", Duration::from_secs(10), || {
        stopped.service().is_some()
    })?;
    require(
        stopped.ended == Some(Ended::Exited(STAGED_STOP_UNVERIFIED)),
        &format!("unverified stop reaped as exit 4: {:?}", stopped.ended),
    )?;
    let next = classify(stopped.ended(), stopped.progress(), false);
    require(
        next == Next::GuardDeathBackoff,
        "non-zero end: backoff path",
    )?;
    let unproven = stopped.finish_terminal();
    require(
        after_terminal(next, unproven, &mut Backoff::new()) == AfterTerminal::Unproven,
        "non-zero end without proven executors: Unproven",
    )?;
    require(
        after_terminal(next, super::stop::StepStatus::Verified, &mut Backoff::new())
            == AfterTerminal::NewLifecycle(super::admission::BACKOFF_FIRST),
        "non-zero end with proven executors: backoff, not now",
    )?;
    // Exit 0 of a real guard process is `guard_exit_zero_is_an_immediate_new_lifecycle`;
    // here its D3 decision over proven and unproven executors.
    let zero = classify(Some(Ended::Exited(0)), Some(STAGING_BLOCKED), false);
    require(zero == Next::NewLifecycleNow, "exit 0: new lifecycle now")?;
    require(
        after_terminal(zero, unproven, &mut Backoff::new()) == AfterTerminal::Unproven,
        "exit 0 without proven executors: Unproven",
    )?;
    require(
        after_terminal(zero, super::stop::StepStatus::Verified, &mut Backoff::new())
            == AfterTerminal::NewLifecycle(Duration::ZERO),
        "exit 0 with proven executors: no backoff",
    )?;
    println!("owner_runtime_lab: staged_guard_ends_take_d3 ok");
    Ok(())
}
