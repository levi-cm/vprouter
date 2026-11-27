//! Crash checkpoints for the recovery components that can run on this host.
//! The service manager, Docker and the expiry writers are guest cases.
use super::super::super::{kernel::OwnerSignals, supervision::Domains};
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

fn exited(child: &mut child::Child) -> Lab<()> {
    require(
        child.wait_bounded(BOUND)? == child::Ended::Exited(0),
        "child did not exit 0",
    )
}

fn checkpoint(path: &Path, child: &mut child::Child) -> Lab<()> {
    let end = Instant::now() + BOUND;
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
    TermDuringWait,
    SimulatedReboot,
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = file::remove_dir_all(&self.0);
    }
}

struct Leaf(PathBuf);
impl Leaf {
    fn create(path: PathBuf) -> Lab<Self> {
        file::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Leaf {
    fn drop(&mut self) {
        let _ = file::remove_dir(&self.0);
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

fn host_links() -> Lab<String> {
    let links = output("ip", &["-br", "link"])?;
    let names: Vec<_> = links
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    require(
        names == ["lo", "enp3s0", "tailscale0", "docker0"],
        "host link inventory differs from W5-D baseline",
    )?;
    Ok(links)
}

// A historical offline record with synthetic durable namespace identities.
// The simulated current boot is supplied only by this test target.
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

fn scenario(case: Case, dir: &Path, nonce: &str) -> Lab<()> {
    let host = file::metadata("/proc/self/ns/net")?.ino();
    super::super::pristine_single_threaded()?;
    #[allow(unsafe_code)]
    // SAFETY: the isolated single-threaded case child has created no other
    // threads. Only its network namespace changes. Each case verifies the
    // new inode before the first quarantine child and checks its disposal.
    unsafe {
        rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNET)?;
    }
    let netns = file::metadata("/proc/self/ns/net")?.ino();
    require(netns != host, "netns unchanged")?;
    file::write(dir.join("netns"), netns.to_string())?;
    let record = allocation(dir)?;
    let boot = status::boot_id()?;
    let wait = matches!(case, Case::DuringWait | Case::TermDuringWait);
    let scope =
        Domains::from_record(&record, &record.exits[0].exit_id, &"7".repeat(64))?.unit(Role::Guard);
    let group = Path::new("/sys/fs/cgroup").join(nonce);
    let _parent = if wait {
        Some(Leaf::create(group.clone())?)
    } else {
        None
    };
    let _leaf = if wait {
        Some(Leaf::create(group.join(&scope))?)
    } else {
        None
    };
    let mut holder = if wait {
        let task = process(|| {
            let end = Instant::now() + BOUND;
            while no_entry(&dir.join("release")) {
                require(Instant::now() < end, "holder was not released")?;
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        })?;
        file::write(
            group.join(&scope).join("cgroup.procs"),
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
            scopes: vec![scope.clone()],
        }],
        placed: Placements::new(),
    };
    if wait {
        history.placed.insert(
            scope.clone(),
            Some(owned::Identity::of(file::File::open(group.join(&scope))?)?),
        );
    }
    let runtime_dir = || {
        RuntimeDir::at(
            &dir.join("runtime"),
            &vprouter_core::status_document::deployment_digest(&record.deployment_id),
        )
    };
    let wait_poll = || -> Lab<Outcome> {
        let inputs = observed(&history, nonce, &boot, Container::Absent);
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
        quarantine(quarantine::Mode::Install, &record)?;
        match case {
            Case::AfterQuarantine => (),
            Case::AfterReplay => {
                require(
                    reconcile(
                        replay(&record, nonce, Container::Absent).map_err(|b| format!("{b:?}"))?,
                    ) == Outcome::Fresh,
                    "pre-crash replay",
                )?;
            }
            Case::DuringWait | Case::TermDuringWait => {
                require(wait_poll()? == waiting, "expected populated old scope")?
            }
            Case::SimulatedReboot => {
                use std::io::Write;
                let mut journal = file::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(JOURNAL))?;
                journal.write_all(&reboot_record(&record, &boot)?)?;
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
    checkpoint(&ready, &mut old)?;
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
        exited(&mut old)?;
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
        quarantine(quarantine::Mode::Verify, &record)?;
        if wait {
            require(
                wait_poll()? == waiting && stamp()? == first,
                "recovery renewed the wait or lost its holder",
            )?;
        } else if case == Case::SimulatedReboot {
            let bytes = read_journal(dir)
                .map_err(|b| format!("{b:?}"))?
                .ok_or("lost reboot journal")?;
            let members = members(&record, Some(&bytes)).map_err(|b| format!("{b:?}"))?;
            let simulated_boot = "00000000-0000-4000-8000-000000000001";
            require(simulated_boot != boot, "simulation needs distinct boot ids")?;
            require(
                reconcile(observed(&members, nonce, simulated_boot, Container::Absent))
                    == Outcome::TerminalByReboot,
                "reboot did not terminalize",
            )?;
        } else {
            require(
                reconcile(replay(&record, nonce, Container::Absent).map_err(|b| format!("{b:?}"))?)
                    == Outcome::Fresh,
                "recovery did not reach Fresh",
            )?;
        }
        Ok(())
    })?;
    pids.push(next.pid());
    exited(&mut next)?;
    if let Some(holder) = &mut holder {
        require(
            holder.try_wait()?.is_none(),
            "old holder exited before lab release",
        )?;
        file::write(dir.join("release"), b"release")?;
        exited(holder)?;
        pids.push(holder.pid());
        require(wait_poll()? == Outcome::Fresh, "scope did not drain")?;
    }
    quarantine(quarantine::Mode::Verify, &record)?;
    file::write(dir.join("pids.json"), serde_json::to_vec(&pids)?)?;
    file::write(dir.join("elapsed_ms"), at.elapsed().as_millis().to_string())?;
    Ok(())
}

pub(crate) fn run() -> Lab<()> {
    require(rustix::process::geteuid().is_root(), "root required")?;
    let initial_links = host_links()?;
    for case in [
        Case::AfterQuarantine,
        Case::AfterReplay,
        Case::DuringWait,
        Case::TermDuringWait,
        Case::SimulatedReboot,
    ] {
        let nonce = format!("vprouter-v2-test-w5d-{}-{case:?}", std::process::id());
        let path = Path::new("/run").join(&nonce);
        DirBuilder::new().mode(0o700).create(&path)?;
        let scratch = Scratch(path.clone());
        let mut worker = process(|| scenario(case, &path, &nonce))?;
        let result = exited(&mut worker);
        let evidence = (|| -> Lab<_> {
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
        drop(scratch);
        let links = host_links()?;
        require(
            links == initial_links
                && no_entry(&path)
                && no_entry(&Path::new("/sys/fs/cgroup").join(&nonce)),
            "host cleanup unverified",
        )?;
        result?;
        let elapsed = evidence?;
        let outcome = match case {
            Case::AfterQuarantine | Case::AfterReplay => {
                "SIGKILL -> fresh owner component -> Fresh"
            }
            Case::DuringWait => "SIGKILL -> original wait deadline -> holder drained -> Fresh",
            Case::TermDuringWait => {
                "SIGTERM -> owner stop latch -> holder preserved -> lab release"
            }
            Case::SimulatedReboot => "SIGKILL -> simulated next boot -> TerminalByReboot",
        };
        println!(
            "fault_matrix_lab: {case:?} component outcome={outcome}, resolution_ms={elapsed}, quarantine=Matching, cleanup=verified (pids, netns, cgroup, /run, host links)"
        );
    }
    println!(
        "fault_matrix_lab: NOT_RUN service-managed owner, owner SIGKILL during 6b, guard SIGKILL and executor SIGKILL: require admitted R1/R2 with product guard and expiry writers"
    );
    Ok(())
}
