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
    // Last: it moves this lab process into a fresh network namespace.
    host_quarantine_in_a_disposable_netns()?;
    pristine("exit")?;
    println!("owner_runtime_lab: 19 scenarios ok");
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
