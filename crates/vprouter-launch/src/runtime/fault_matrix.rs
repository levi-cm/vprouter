//! Crash checkpoints for the recovery components that can run on this host.
//! Service-managed faults and a running gateway require admitted guests.
use super::super::super::{kernel::OwnerSignals, supervision::Domains};
use super::super::container::lab::faults::{self as containers, Fault};
use super::super::{
    child,
    dir::RuntimeDir,
    quarantine,
    reconcile::{Outcome, reconcile},
    status,
};
use super::*;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::fs::{self as file, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

#[path = "fault_data.rs"]
mod data;

type Lab<T> = Result<T, Box<dyn std::error::Error>>;
const BOUND: Duration = Duration::from_secs(30);

fn require(ok: bool, message: &str) -> Lab<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn process(body: impl FnOnce() -> Lab<()>) -> Lab<child::Child> {
    Ok(child::fork(child::Confine::DeathBound, || match body() {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("fault_matrix_lab child: {err}");
            1
        }
    })?)
}

fn exited(child: &mut child::Child, bound: Duration) -> Lab<()> {
    require(
        child.wait_bounded(bound)? == child::Ended::Exited(0),
        "child did not exit 0",
    )
}

fn checkpoint(path: &Path, child: &mut child::Child, bound: Duration) -> Lab<()> {
    let end = Instant::now() + bound;
    loop {
        match file::read(path) {
            Ok(bytes) if bytes == b"ready" => return Ok(()),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        require(
            child.try_wait()?.is_none(),
            "child exited before checkpoint",
        )?;
        require(Instant::now() < end, "checkpoint timed out")?;
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn quarantine(mode: quarantine::Mode, record: &AllocationRecord) -> Lab<()> {
    require(
        quarantine::run(mode, record)? == quarantine::Readback::Matching,
        "quarantine readback failed",
    )
}

fn allocation(dir: &Path) -> Lab<AllocationRecord> {
    let mut config = status::tests::config();
    let case = vprouter_worker::bootstrap::digest(dir.as_os_str().as_encoded_bytes());
    config.deployment_id = format!("w5d-{}", &case[..16]);
    config.exits.truncate(1);
    config.exits[0].state_dir = dir.into();
    Ok(AllocationRecord::from_structure(
        &config.validate_structure()?,
        1,
    )?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    AfterQuarantine,
    AfterReplay,
    DuringWait,
    LiveDeadline,
    TermDuringWait,
    SimulatedReboot,
    Docker(Fault),
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = file::remove_dir_all(&self.0);
    }
}

struct Leaf {
    path: PathBuf,
    _inventory: super::super::super::inventory::Registration,
    pin: file::File,
}
impl Leaf {
    fn create(path: PathBuf) -> Lab<Self> {
        file::create_dir(&path)?;
        let pin = file::File::open(&path)?;
        let inventory = super::super::super::inventory::Registration::owned(&[pin.as_fd()])?;
        Ok(Self {
            path,
            _inventory: inventory,
            pin,
        })
    }
}
impl Drop for Leaf {
    fn drop(&mut self) {
        if let (Ok(pin), Ok(named)) = (self.pin.metadata(), file::symlink_metadata(&self.path))
            && (pin.dev(), pin.ino()) == (named.dev(), named.ino())
        {
            let _ = file::remove_dir(&self.path);
        }
    }
}

fn no_entry(path: &Path) -> bool {
    matches!(file::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

fn output(program: &str, args: &[&str]) -> Lab<String> {
    let result = Command::new(program).args(args).output()?;
    require(result.status.success(), program)?;
    Ok(String::from_utf8(result.stdout)?)
}

fn host_links(bare_host: bool) -> Lab<String> {
    let links = output("ip", &["-br", "link"])?;
    let names: Vec<_> = links
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    require(
        names.contains(&"lo") && (!bare_host || names == ["lo", "enp3s0", "tailscale0", "docker0"]),
        "host link inventory differs from W5-D baseline",
    )?;
    Ok(links)
}

// A historical offline record with synthetic durable namespace identities.
// Only this test target can supply the simulated journal boot.
fn reboot_record(record: &AllocationRecord, boot: &str) -> Lab<Vec<u8>> {
    let exit = &record.exits[0];
    let domains = Domains::from_record(record, &exit.exit_id, &"9".repeat(64))?;
    Ok(serde_json::to_vec(&serde_json::json!({
        "schema_version":1, "allocation":record, "primary_exit_id":exit.exit_id,
        "owner_epoch":{"boot":boot,"unit":domains.owner_unit(),"pid":std::process::id(),
            "start":1,"invocation":"1".repeat(32),"cgroup":{"dev":1,"ino":3}},
        "base_network":{"dev":4,"ino":10},
        "entries":[{"exit_id":exit.exit_id,"data_name":exit.data_namespace,
            "transport_name":exit.transport_namespace,"phase":"offline",
            "data":{"dev":4,"ino":10}, "transport":{"dev":4,"ino":11}}]
    }))?)
}

fn scenario(
    case: Case,
    dir: &Path,
    nonce: &str,
    scope: &str,
    wait: bool,
    bound: Duration,
) -> Lab<()> {
    let host = file::metadata("/proc/self/ns/net")?.ino();
    super::super::pristine_single_threaded()?;
    let docker_case = matches!(case, Case::Docker(_));
    let mut flags = rustix::thread::UnshareFlags::NEWNET;
    if docker_case {
        flags |= rustix::thread::UnshareFlags::NEWNS;
    }
    #[allow(unsafe_code)]
    // SAFETY: the isolated single-threaded case child has created no other
    // threads. Each Docker case also isolates its staging tree before writes.
    unsafe {
        rustix::thread::unshare_unsafe(flags)?;
    }
    let netns = file::metadata("/proc/self/ns/net")?.ino();
    require(netns != host, "netns unchanged")?;
    file::write(dir.join("netns"), netns.to_string())?;
    if docker_case {
        let mnt = file::metadata("/proc/self/ns/mnt")?.ino();
        require(
            mnt != file::metadata("/proc/1/ns/mnt")?.ino(),
            "mount namespace unchanged",
        )?;
        output("mount", &["--make-rprivate", "/"])?;
        for name in ["upper", "work"] {
            file::create_dir(dir.join(name))?;
        }
        // The real protected loaders see the guest's installed image pin.
        // Only the disposable upper holds the product's staged files.
        let opts = format!(
            "lowerdir=/var/lib,upperdir={0}/upper,workdir={0}/work,nosuid,nodev,noexec",
            dir.display()
        );
        output(
            "mount",
            &["-t", "overlay", "overlay", "-o", &opts, "/var/lib"],
        )?;
        file::write(dir.join("mntns"), mnt.to_string())?;
    }
    let record = allocation(dir)?;
    let boot = status::boot_id()?;
    let group = Path::new("/sys/fs/cgroup").join(nonce);
    let mut holder = if wait {
        let task = process(|| {
            let end = Instant::now() + bound;
            while no_entry(&dir.join("release")) {
                require(Instant::now() < end, "holder was not released")?;
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        })?;
        file::write(
            group.join(scope).join("cgroup.procs"),
            task.pid().to_string(),
        )?;
        require(
            file::read_to_string(format!("/proc/{}/cgroup", task.pid()))?
                == format!("0::/{nonce}/{scope}\n"),
            "holder placement",
        )?;
        Some(task)
    } else {
        None
    };
    let mut history = History {
        members: vec![Replayed::Live {
            boot: boot.clone(),
            scopes: vec![scope.into()],
        }],
        placed: Placements::new(),
        ..History::default()
    };
    if wait {
        history.placed.insert(
            scope.into(),
            Placement::Guard(owned::Identity::of(file::File::open(group.join(scope))?)?),
        );
    }
    let runtime_dir = || {
        RuntimeDir::at(
            &dir.join("runtime"),
            &vprouter_core::status_document::deployment_digest(&record.deployment_id),
        )
    };
    let wait_poll = || -> Lab<Outcome> {
        let inputs = observed(&record, &history, nonce, &boot, Container::Absent);
        let outcome = reconcile(inputs);
        if matches!(outcome, Outcome::WaitOldScopes { .. }) {
            return Ok(reconcile(
                time_wait(&runtime_dir()?, inputs, &history.members, &boot)
                    .map_err(|b| format!("{b:?}"))?,
            ));
        }
        Ok(outcome)
    };
    let waiting = Outcome::WaitOldScopes {
        kill_at_deadline: false,
    };
    let ready = dir.join("checkpoint");
    let mut old = process(|| {
        let signals = OwnerSignals::new()?;
        let store = vprouter_core::allocation::AllocationStore::open(dir, &record.deployment_id)?;
        let record = super::super::staging::commit_allocation(&store, |_| Ok(record.clone()))?;
        drop(store);
        quarantine(quarantine::Mode::Install, &record)?;
        match case {
            Case::AfterQuarantine => (),
            Case::Docker(fault) => {
                containers::before(fault, dir, &record)?;
                if fault == Fault::RunningWithoutJournal {
                    data::fixture(dir, true, &containers::digest(&record)[..16])?;
                }
            }
            Case::AfterReplay => {
                require(
                    reconcile(
                        replay(&record, nonce, Container::Absent).map_err(|b| format!("{b:?}"))?,
                    ) == Outcome::Fresh,
                    "pre-crash replay",
                )?;
            }
            Case::DuringWait | Case::TermDuringWait | Case::LiveDeadline => {
                require(wait_poll()? == waiting, "expected populated old scope")?
            }
            Case::SimulatedReboot => {
                use std::io::Write;
                let mut journal = file::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(JOURNAL))?;
                let previous_boot = "00000000-0000-4000-8000-000000000001";
                require(previous_boot != boot, "simulation needs distinct boot ids")?;
                journal.write_all(&reboot_record(&record, previous_boot)?)?;
                journal.sync_all()?;
            }
        }
        file::write(&ready, b"ready")?;
        let end = Instant::now() + BOUND;
        loop {
            if signals.stop_requested()? {
                require(
                    case == Case::TermDuringWait && wait_poll()? == waiting,
                    "TERM outside wait",
                )?;
                return quarantine(quarantine::Mode::Verify, &record);
            }
            require(Instant::now() < end, "fault injection timed out")?;
            std::thread::sleep(Duration::from_millis(10));
        }
    })?;
    checkpoint(&ready, &mut old, bound)?;
    let stamp = || runtime_dir()?.read_small("old-scopes-wait.json");
    let first = if wait {
        Some(stamp()?.ok_or("wait stamp absent")?)
    } else {
        None
    };
    let mut pids = vec![old.pid(), std::process::id()];
    let at = Instant::now();
    if case == Case::TermDuringWait {
        let pid = Pid::from_raw(old.pid() as i32).ok_or("invalid child pid")?;
        pidfd_send_signal(pidfd_open(pid, PidfdFlags::empty())?, Signal::TERM)?;
        exited(&mut old, BOUND)?;
    } else {
        require(
            old.kill()? == child::Ended::Signalled,
            "SIGKILL did not reap the original child",
        )?;
    }
    require(
        no_entry(&Path::new("/proc").join(old.pid().to_string())),
        "original child still exists",
    )?;
    let mut next = process(|| {
        let store = vprouter_core::allocation::AllocationStore::open(dir, &record.deployment_id)?;
        let record = super::super::staging::stored_allocation(&store, |_| Ok(record.clone()))?
            .ok_or("commit lost on restart")?;
        drop(store);
        quarantine(quarantine::Mode::Verify, &record)?;
        if wait {
            require(
                wait_poll()? == waiting && stamp()? == first,
                "recovery renewed the wait or lost its holder",
            )?;
            if case == Case::LiveDeadline {
                let end = Instant::now() + bound;
                loop {
                    match wait_poll()? {
                        Outcome::Blocked => break,
                        result if result == waiting && Instant::now() < end => {
                            std::thread::sleep(Duration::from_millis(250))
                        }
                        _ => return Err("live deadline did not block".into()),
                    }
                }
                let inputs = observed(&record, &history, nonce, &boot, Container::Absent);
                let tick = time_wait(&runtime_dir()?, inputs, &history.members, &boot)
                    .map_err(|b| format!("{b:?}"))?;
                require(
                    tick.scopes == Scopes::Populated && tick.deadline_passed && stamp()? == first,
                    "live deadline unproven",
                )?;
                let saved: serde_json::Value =
                    serde_json::from_slice(first.as_deref().ok_or("no original stamp")?)?;
                let began: Duration = serde_json::from_value(saved["first_boottime"].clone())?;
                let now = Duration::try_from(rustix::time::clock_gettime(
                    rustix::time::ClockId::Boottime,
                ))?;
                require(
                    now.checked_sub(began)
                        .is_some_and(|age| age >= super::super::reconcile::WAIT_OLD_SCOPES),
                    "live wait expired early",
                )?;
            }
        } else if let Case::Docker(fault) = case {
            // The old 6b did not reach 6c, so replay sees the real absent journal.
            let container = super::super::staging::container(&containers::digest(&record), &record);
            let next = reconcile(replay(&record, nonce, container).map_err(|b| format!("{b:?}"))?);
            containers::recover(fault, dir, &record, next)?;
            if fault == Fault::RunningWithoutJournal {
                data::fixture(dir, false, &containers::digest(&record)[..16])?;
            }
        } else if case == Case::SimulatedReboot {
            // The product samples the actual kernel boot UUID. Only the
            // historical boot in the lab writer was overridden.
            let inputs = replay(&record, nonce, Container::Absent).map_err(|b| format!("{b:?}"))?;
            require(
                inputs.boot == Boot::Previous && reconcile(inputs) == Outcome::TerminalByReboot,
                "reboot did not terminalize",
            )?;
        } else {
            require(
                reconcile(replay(&record, nonce, Container::Absent).map_err(|b| format!("{b:?}"))?)
                    == Outcome::Fresh,
                "recovery did not reach Fresh",
            )?;
        }
        if case == Case::AfterReplay {
            use std::io::Write;
            let valid = reboot_record(&record, &boot)?;
            let mut foreign: serde_json::Value = serde_json::from_slice(&valid)?;
            foreign["allocation"]["generation"] = 2.into();
            for bytes in [
                b"malformed".to_vec(),
                valid[..valid.len() - 1].to_vec(),
                serde_json::to_vec(&foreign)?,
            ] {
                let path = dir.join(JOURNAL);
                let mut journal = file::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                journal.write_all(&bytes)?;
                journal.sync_all()?;
                require(
                    replay(&record, nonce, Container::Absent) == Err(Blocked::Ambiguous),
                    "invalid journal permitted recovery",
                )?;
                quarantine(quarantine::Mode::Verify, &record)?;
                file::remove_file(path)?;
            }
            // A crash before rename can leave only the temporary file, or
            // leave it alongside a perfectly readable older commit.
            for committed in [false, true] {
                if committed {
                    let mut journal = file::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(dir.join(JOURNAL))?;
                    journal.write_all(&valid)?;
                    journal.sync_all()?;
                    require(
                        reconcile(
                            replay(&record, nonce, Container::Absent)
                                .map_err(|b| format!("{b:?}"))?,
                        ) == Outcome::Fresh,
                        "older commit was not readable",
                    )?;
                }
                for name in [
                    ".owner-journal.pending".into(),
                    format!(".namespaces-{}", old.pid()),
                ] {
                    let pending = dir.join(name);
                    file::write(&pending, b"{")?;
                    require(
                        replay(&record, nonce, Container::Absent) == Err(Blocked::Ambiguous)
                            && file::read(&pending)? == b"{",
                        "interrupted transaction was accepted or consumed",
                    )?;
                    quarantine(quarantine::Mode::Verify, &record)?;
                    file::remove_file(pending)?;
                }
            }
        }
        Ok(())
    })?;
    pids.push(next.pid());
    exited(&mut next, bound)?;
    if let Some(holder) = &mut holder {
        require(
            holder.try_wait()?.is_none(),
            "old holder exited before lab release",
        )?;
        file::write(dir.join("release"), b"release")?;
        exited(holder, BOUND)?;
        pids.push(holder.pid());
        require(wait_poll()? == Outcome::Fresh, "scope did not drain")?;
        let original = file::File::open(group.join(scope))?;
        file::remove_dir(group.join(scope))?;
        let _replacement = Leaf::create(group.join(scope))?;
        require(
            owned::Identity::of(&original)?
                != owned::Identity::of(file::File::open(group.join(scope))?)?
                && wait_poll()? == Outcome::Blocked,
            "replacement scope accepted",
        )?;
    }
    quarantine(quarantine::Mode::Verify, &record)?;
    file::write(dir.join("pids.json"), serde_json::to_vec(&pids)?)?;
    file::write(dir.join("elapsed_ms"), at.elapsed().as_millis().to_string())?;
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Lab<()> {
    let guest = matches!(args, [mode] if mode == "guest-running-restart");
    match args {
        [mode, digest, exit] if mode == "data-before" => return data::run(digest, exit, None),
        [mode, digest, exit, file] if mode == "data-after" => {
            return data::run(digest, exit, Some(Path::new(file)));
        }
        [] => (),
        [mode] if guest || mode == "docker-crash" || mode == "owner-crash" => (),
        _ => {
            return Err(
                "expected owner-crash, docker-crash, guest-running-restart, data-before DIGEST EXIT or data-after DIGEST EXIT BEFORE_FILE".into(),
            );
        }
    }
    require(rustix::process::geteuid().is_root(), "root required")?;
    let initial_links = host_links(!guest)?;
    let bare = [
        Case::AfterQuarantine,
        Case::AfterReplay,
        Case::DuringWait,
        Case::LiveDeadline,
        Case::TermDuringWait,
        Case::SimulatedReboot,
        Case::Docker(Fault::UnrecordedCreate),
        Case::Docker(Fault::RemovedBeforeClear),
    ];
    let cases: &[Case] = match args.first().map(String::as_str) {
        Some("guest-running-restart") => &[Case::Docker(Fault::RunningWithoutJournal)],
        Some("docker-crash") => &bare[6..],
        Some("owner-crash") => &bare[..6],
        _ => &bare,
    };
    for &case in cases {
        let tag = match case {
            Case::Docker(fault) => format!("{fault:?}"),
            _ => format!("{case:?}"),
        };
        let nonce = format!("vprouter-v2-test-w5d-{}-{tag}", std::process::id());
        let path = Path::new("/run").join(&nonce);
        DirBuilder::new().mode(0o700).create(&path)?;
        let scratch = Scratch(path.clone());
        let wait = matches!(
            case,
            Case::DuringWait | Case::TermDuringWait | Case::LiveDeadline
        );
        let bound = if case == Case::LiveDeadline {
            super::super::reconcile::WAIT_OLD_SCOPES + BOUND
        } else if matches!(case, Case::Docker(_)) {
            // Fixture creation followed by up to two full recovery calls.
            super::super::container::WORST_CASE * 3 + BOUND
        } else {
            BOUND
        };
        let record = allocation(&path)?;
        let scope = Domains::from_record(&record, &record.exits[0].exit_id, &"7".repeat(64))?
            .unit(Role::Guard);
        let group = Path::new("/sys/fs/cgroup").join(&nonce);
        let parent = Leaf::create(group.clone())?;
        let leaf = if wait {
            Some(Leaf::create(group.join(&scope))?)
        } else {
            None
        };
        let mut worker = process(|| scenario(case, &path, &nonce, &scope, wait, bound))?;
        let result = exited(&mut worker, bound);
        let docker_cleanup = if matches!(case, Case::Docker(_)) {
            containers::cleanup(&path, &record)
        } else {
            Ok(())
        };
        let evidence = (|| -> Lab<_> {
            if matches!(case, Case::Docker(_)) {
                let mnt: u64 = file::read_to_string(path.join("mntns"))?.parse()?;
                let mounts = output("lsns", &["-n", "-t", "mnt", "-o", "NS"])?;
                let ids = mounts
                    .lines()
                    .map(|s| s.trim().parse())
                    .collect::<Result<Vec<u64>, _>>()?;
                require(
                    ids.contains(&file::metadata("/proc/self/ns/mnt")?.ino())
                        && !ids.contains(&mnt),
                    "mount namespace cleanup unverified",
                )?;
            }
            if case == Case::Docker(Fault::RunningWithoutJournal) {
                data::fixture_clean(&path)?;
            }
            let netns: u64 = file::read_to_string(path.join("netns"))?.parse()?;
            let pids: Vec<u32> = serde_json::from_slice(&file::read(path.join("pids.json"))?)?;
            let ms: u128 = file::read_to_string(path.join("elapsed_ms"))?.parse()?;
            let ns_list = output("lsns", &["-n", "-t", "net", "-o", "NS"])?;
            let namespaces: Vec<u64> = ns_list
                .lines()
                .map(|l| l.trim().parse())
                .collect::<Result<_, _>>()?;
            require(
                namespaces.contains(&file::metadata("/proc/self/ns/net")?.ino())
                    && !namespaces.contains(&netns),
                "namespace cleanup unverified",
            )?;
            require(
                pids.contains(&worker.pid())
                    && pids.len() >= 3
                    && pids
                        .iter()
                        .all(|pid| no_entry(&Path::new("/proc").join(pid.to_string()))),
                "child cleanup unverified",
            )?;
            Ok(ms)
        })();
        drop(leaf);
        drop(parent);
        drop(scratch);
        let links = host_links(!guest)?;
        require(
            links == initial_links
                && no_entry(&path)
                && no_entry(&Path::new("/sys/fs/cgroup").join(&nonce)),
            "host cleanup unverified",
        )?;
        docker_cleanup?;
        result?;
        let elapsed = evidence?;
        let outcome = match case {
            Case::AfterQuarantine | Case::AfterReplay => {
                "SIGKILL -> fresh owner component -> Fresh"
            }
            Case::DuringWait => "SIGKILL -> original wait deadline -> holder drained -> Fresh",
            Case::LiveDeadline => {
                "SIGKILL -> resumed 90s live deadline -> Blocked, holder preserved"
            }
            Case::TermDuringWait => {
                "SIGTERM -> owner stop latch -> holder preserved -> lab release"
            }
            Case::SimulatedReboot => "SIGKILL -> simulated next boot -> TerminalByReboot",
            Case::Docker(Fault::UnrecordedCreate) => {
                "SIGKILL during 6b -> exact-name lookup recovered ID -> removed and absence verified"
            }
            Case::Docker(Fault::RemovedBeforeClear) => {
                "SIGKILL during 6b -> exact-ID absence verified -> cleared record"
            }
            Case::Docker(Fault::RunningWithoutJournal) => {
                "SIGKILL after staging -> verified stop and fresh init on same ID"
            }
        };
        println!(
            "fault_matrix_lab: {case:?} component outcome={outcome}, resolution_ms={elapsed}, quarantine=Matching, cleanup=verified (pids, netns, cgroup, /run, host links)"
        );
    }
    println!(
        "fault_matrix_lab: NOT_RUN service-managed owner, guard SIGKILL and executor SIGKILL: require admitted R1/R2 with product guard and expiry writers"
    );
    Ok(())
}
