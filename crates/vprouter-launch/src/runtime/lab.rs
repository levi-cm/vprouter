//! Live fork scenarios for the owner runtime. libtest runs `#[test]` bodies
//! on spawned threads, so the single-threaded fork gate refuses there; these
//! run from `owner_runtime_lab` (`harness = false`) on the main thread.
//! Unprivileged: no netns, cgroup, docker or runit state is touched.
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
    pristine("exit")?;
    println!("owner_runtime_lab: 12 scenarios ok");
    Ok(())
}
