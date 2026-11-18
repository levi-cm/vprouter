//! Privileged tests (`--ignored`, root, `VPROUTER_V2_PRIV_NONCE=<hex>`).
//!
//! Confinement: cgroups only under `/sys/fs/cgroup/vprouter-v2-test-<nonce>/`
//! (the root subtree-control file is read before/after and must be
//! unchanged), one runit service `/etc/sv/vprouter-v2-test-<nonce>` linked
//! into `/var/service` only while the live test runs, state only under
//! `/run/vprouter-v2-test-<nonce>`. Only PIDs started here are killed. Without
//! the env gate or root every test returns immediately.
//!
//! The `entry_*` functions are the bodies of the test service's
//! `run`/`check`/`finish` scripts (they exec this test binary with
//! `--exact <entry> --ignored` and `VPROUTER_V2_LIVE_ROLE`).
use super::cgroup;
use super::notify::{Notification, Notify, SupervisedContained};
use super::runit::{
    self, FEED_INTERVAL, ManagerWatchdog, RunitPaths, WATCHDOG, WatchdogExit, check, finish,
    parse_finish_args,
};
use std::{
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const DIGEST: &str = "00ff";

fn nonce() -> Option<String> {
    let nonce = std::env::var("VPROUTER_V2_PRIV_NONCE").ok()?;
    let valid = (4..=16).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    assert!(valid, "VPROUTER_V2_PRIV_NONCE must be 4..16 lowercase hex");
    Some(nonce)
}
/// Privileged-test gate: nonce present and euid 0.
fn gate() -> Option<String> {
    let nonce = nonce()?;
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipping: not root");
        return None;
    }
    Some(nonce)
}
fn role(expected: &str) -> Option<(String, RunitPaths)> {
    if std::env::var("VPROUTER_V2_LIVE_ROLE").ok().as_deref() != Some(expected) {
        return None;
    }
    let nonce = gate()?;
    let paths = RunitPaths::test(&nonce, DIGEST).unwrap();
    Some((nonce, paths))
}
fn root_subtree_control() -> String {
    std::fs::read_to_string(format!("{}/cgroup.{}", cgroup::ROOT, "subtree_control")).unwrap()
}
fn test_root(nonce: &str) -> String {
    format!("vprouter-v2-test-{nonce}")
}
/// Recursively kill, drain and rmdir everything under the test root (only).
fn remove_tree(relative: &str) {
    assert!(relative.starts_with("vprouter-v2-test-"));
    let path = Path::new(cgroup::ROOT).join(relative);
    let Ok(entries) = std::fs::read_dir(&path) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            remove_tree(&format!(
                "{relative}/{}",
                entry.file_name().to_string_lossy()
            ));
        }
    }
    if let Ok(group) = cgroup::open(relative) {
        let _ = cgroup::kill_and_drain(group.as_fd());
    }
    let _ = std::fs::remove_dir(&path);
}
struct TreeGuard(String);
impl Drop for TreeGuard {
    fn drop(&mut self) {
        remove_tree(&self.0);
        assert!(!Path::new(cgroup::ROOT).join(&self.0).exists());
    }
}
fn ensure_base(relative: &str) -> OwnedFd {
    let mut dir = cgroup::root().unwrap();
    for part in relative.split('/') {
        dir = cgroup::ensure(dir.as_fd(), part).unwrap();
    }
    dir
}
fn membership(pid: u32) -> Option<String> {
    let body = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    cgroup::parse_membership(&body).ok().map(str::to_owned)
}
fn pidfd(pid: u32) -> OwnedFd {
    rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid as i32).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap()
}

#[test]
#[ignore = "privileged: VPROUTER_V2_PRIV_NONCE + root"]
fn priv_cgroup_leaf_place_kill_and_removal_probe() {
    let Some(nonce) = gate() else { return };
    let before = root_subtree_control();
    let root = test_root(&nonce);
    let _guard = TreeGuard(root.clone());
    let base = format!("{root}/{DIGEST}");
    let base_fd = ensure_base(&base);

    // Leaf create (fresh only), place an unreaped holder, kill + drain, rmdir.
    let leaf = cgroup::create(base_fd.as_fd(), "leaf").unwrap();
    assert!(
        cgroup::create(base_fd.as_fd(), "leaf").is_err(),
        "EEXIST reused"
    );
    let holder = cgroup::Holder::spawn().unwrap();
    cgroup::place(leaf.as_fd(), holder.pid()).unwrap();
    assert_eq!(membership(holder.pid()).unwrap(), format!("{base}/leaf"));
    assert_eq!(cgroup::procs(leaf.as_fd()).unwrap(), vec![holder.pid()]);
    assert!(
        cgroup::remove(base_fd.as_fd(), "leaf").is_err(),
        "populated rmdir"
    );
    cgroup::kill_and_drain(leaf.as_fd()).unwrap();
    assert!(holder.release().is_err(), "holder must have been SIGKILLed");
    assert!(cgroup::procs(leaf.as_fd()).unwrap().is_empty());
    cgroup::remove(base_fd.as_fd(), "leaf").unwrap();

    // The behavioural removed-scope probe passes on this kernel and leaves
    // nothing behind; the cached contract then grants RemovedOriginal.
    assert_eq!(super::removal::probe_at(&base), Ok(()));
    assert_eq!(super::removal::probe(&base), Ok(()));
    assert_eq!(super::removal::contract(), Some(Ok(())));
    assert!(super::removed_scope_contract().unwrap());
    let left: Vec<_> = std::fs::read_dir(Path::new(cgroup::ROOT).join(&base))
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .collect();
    assert!(left.is_empty(), "probe leaf left behind: {left:?}");
    assert_eq!(root_subtree_control(), before);
}

#[test]
#[ignore = "privileged: VPROUTER_V2_PRIV_NONCE + root"]
fn priv_watchdog_feeding_keeps_alive_and_hangup_kills() {
    let Some(nonce) = gate() else { return };
    let root = test_root(&nonce);
    let _guard = TreeGuard(root.clone());
    let leaf = format!("{root}/{DIGEST}/owner");
    ensure_base(&leaf);
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("1000")
        .spawn()
        .unwrap();
    cgroup::place(cgroup::open(&leaf).unwrap().as_fd(), child.id()).unwrap();
    let (mut feeder, watchdog) =
        ManagerWatchdog::arm_for_test(&leaf, pidfd(child.id()), Duration::from_secs(2)).unwrap();
    let run = std::thread::spawn(move || watchdog.run());
    for _ in 0..10 {
        feeder.feed().unwrap();
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(child.try_wait().unwrap().is_none(), "fed owner was killed");
    drop(feeder);
    assert_eq!(run.join().unwrap().unwrap(), WatchdogExit::OwnerClosed);
    let status = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
}

#[test]
#[ignore = "privileged: VPROUTER_V2_PRIV_NONCE + root; takes 90 s"]
fn priv_watchdog_real_90s_expiry_kills_owner_leaf() {
    let Some(nonce) = gate() else { return };
    let root = test_root(&nonce);
    let _guard = TreeGuard(root.clone());
    let leaf = format!("{root}/{DIGEST}/owner");
    ensure_base(&leaf);
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("1000")
        .spawn()
        .unwrap();
    cgroup::place(cgroup::open(&leaf).unwrap().as_fd(), child.id()).unwrap();
    let (mut feeder, watchdog) = runit::arm_for_leaf(&leaf, pidfd(child.id())).unwrap();
    assert_eq!(watchdog.period(), WATCHDOG);
    let run = std::thread::spawn(move || watchdog.run());
    feeder.feed().unwrap();
    let fed = Instant::now();
    let status = child.wait().unwrap();
    let elapsed = fed.elapsed();
    assert_eq!(run.join().unwrap().unwrap(), WatchdogExit::Expired);
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
    eprintln!("watchdog expiry after {elapsed:?}");
    assert!(
        elapsed >= WATCHDOG && elapsed < WATCHDOG + Duration::from_secs(5),
        "{elapsed:?}"
    );
    drop(feeder);
}

// ------------------------------------------------------------ live runit

fn service_dir(nonce: &str) -> PathBuf {
    PathBuf::from(format!("/etc/sv/vprouter-v2-test-{nonce}"))
}
fn write_json(path: PathBuf, value: serde_json::Value) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, value.to_string()).unwrap();
    std::fs::rename(tmp, path).unwrap();
}

/// `./run`: the runit owner. Detects (provenance + own leaf), spawns this
/// binary again as the separate watchdog process in the `watchdog` leaf,
/// becomes ready, and feeds every 15 s until told to stop feeding.
#[test]
#[ignore = "entry point for the live runit service"]
fn entry_owner() {
    let Some((nonce, paths)) = role("owner") else {
        return;
    };
    let svc = service_dir(&nonce);
    let runit = Arc::new(runit::Runit::detect(paths.clone()).unwrap());
    let (feeder, socket) = runit::feed_pair().unwrap();
    // Never waited: the owner is only ever killed (watchdog, sv down), and
    // finish kills and removes the watchdog leaf.
    #[allow(clippy::zombie_processes)]
    let watchdog = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "supervision::live_tests::entry_watchdog",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("VPROUTER_V2_LIVE_ROLE", "watchdog")
        .env("VPROUTER_V2_OWNER_PID", std::process::id().to_string())
        .stdin(std::process::Stdio::from(socket))
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while membership(watchdog.id()) != Some(paths.watchdog_cgroup()) {
        assert!(Instant::now() < end, "watchdog never entered its leaf");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut notify = Notify::runit(Arc::clone(&runit), Some(feeder));
    let mut seq = 1;
    notify.send(Notification::Watchdog { seq }).unwrap();
    // The test stands in for WP-H's verified-containment attestation.
    let proof = SupervisedContained::for_test();
    notify.send(Notification::Ready(&proof)).unwrap();
    loop {
        write_json(
            svc.join(format!("last-feed-{}", runit.invocation())),
            serde_json::json!({"boot_seconds": runit::boot_seconds(), "seq": seq}),
        );
        std::thread::sleep(FEED_INTERVAL);
        let stop = std::fs::read_to_string(svc.join("stop-feeding")).unwrap_or_default();
        if stop.trim() == runit.invocation() {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        seq += 1;
        notify.send(Notification::Watchdog { seq }).unwrap();
    }
}

#[test]
#[ignore = "entry point for the live runit service"]
fn entry_watchdog() {
    let Some((nonce, paths)) = role("watchdog") else {
        return;
    };
    let owner: u32 = std::env::var("VPROUTER_V2_OWNER_PID")
        .unwrap()
        .parse()
        .unwrap();
    let parent = rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32;
    assert_eq!(parent, owner, "watchdog must be the owner's child");
    ManagerWatchdog::enter_leaf(&paths).unwrap();
    let owner_fd = pidfd(owner);
    let socket = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
    let watchdog = ManagerWatchdog::adopt(&paths, socket, owner_fd).unwrap();
    let exit = watchdog.run();
    write_json(
        service_dir(&nonce).join(format!("watchdog-exit-{}", std::process::id())),
        serde_json::json!({"exit": format!("{exit:?}"), "boot_seconds": runit::boot_seconds()}),
    );
}

#[test]
#[ignore = "entry point for the live runit service"]
fn entry_check() {
    let Some((_, paths)) = role("check") else {
        return;
    };
    if let Err(refusal) = check(&paths) {
        panic!("not ready: {refusal:?}");
    }
}

#[test]
#[ignore = "entry point for the live runit service"]
fn entry_finish() {
    let Some((nonce, paths)) = role("finish") else {
        return;
    };
    let args = std::env::var("VPROUTER_V2_FINISH_ARGS").unwrap();
    let args: Vec<&str> = args.split(' ').collect();
    let exit = parse_finish_args(&args).unwrap();
    let report = finish(&paths, exit);
    let svc = service_dir(&nonce);
    let index = (0..)
        .find(|i| !svc.join(format!("finish-{i}.json")).exists())
        .unwrap();
    write_json(
        svc.join(format!("finish-{index}.json")),
        serde_json::json!({
            "exit": format!("{:?}", report.exit),
            "stamped": report.stamped,
            "owner_removed": report.owner_removed,
            "watchdog_removed": report.watchdog_removed,
            "delay": report.delay.as_secs(),
            "boot_seconds": runit::boot_seconds(),
        }),
    );
    std::thread::sleep(report.delay);
    assert_eq!(report.exit_code(), 0, "{report:?}");
}

fn script(exe: &Path, nonce: &str, role: &str, entry: &str, extra: &str) -> String {
    format!(
        "#!/bin/sh\n{extra}exec /usr/bin/env -i PATH=/usr/bin:/bin VPROUTER_V2_PRIV_NONCE={nonce} \
         VPROUTER_V2_LIVE_ROLE={role} {finish}{exe} --exact supervision::live_tests::{entry} \
         --ignored --test-threads=1 --nocapture >>{log} 2>&1\n",
        exe = exe.display(),
        finish = if role == "finish" {
            "VPROUTER_V2_FINISH_ARGS=\"$1 $2\" "
        } else {
            ""
        },
        log = if role == "check" {
            "/dev/null".to_owned()
        } else {
            format!("/etc/sv/vprouter-v2-test-{nonce}/{role}.log")
        },
    )
}
fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}
fn wait_for<T>(what: &str, bound: Duration, mut probe: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + bound;
    loop {
        if let Some(value) = probe() {
            return value;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}
fn sv(args: &[&str]) -> bool {
    std::process::Command::new("/usr/bin/sv")
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}
fn runsv_for(svc: &Path) -> Option<u32> {
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid: u32 = e.file_name().to_str()?.parse().ok()?;
        (std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()? == "runsv\n"
            && std::fs::read_link(format!("/proc/{pid}/cwd")).ok()? == svc)
            .then_some(pid)
    })
}
/// Unlink, stop, and remove everything this test created (exact paths only).
struct ServiceGuard {
    nonce: String,
}
impl Drop for ServiceGuard {
    fn drop(&mut self) {
        let svc = service_dir(&self.nonce);
        let link = PathBuf::from(format!("/var/service/vprouter-v2-test-{}", self.nonce));
        let svc_str = svc.to_string_lossy().into_owned();
        // `down` first: a runsv restarted by a racing runsvdir scan must not
        // start the service again before the link is gone.
        if svc.is_dir() {
            let _ = std::fs::write(svc.join("down"), "");
        }
        if std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
            std::fs::remove_file(&link).unwrap();
        }
        sv(&["-w", "30", "down", &svc_str]);
        sv(&["exit", &svc_str]);
        let end = Instant::now() + Duration::from_secs(30);
        while runsv_for(&svc).is_some() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(
            runsv_for(&svc).is_none(),
            "runsv for the test service survived"
        );
        remove_tree(&test_root(&self.nonce));
        assert!(svc.starts_with("/etc/sv") && svc_str.contains("vprouter-v2-test-"));
        let _ = std::fs::remove_dir_all(&svc);
        let _ = std::fs::remove_dir_all(format!("/run/vprouter-v2-test-{}", self.nonce));
    }
}

#[test]
#[ignore = "privileged: VPROUTER_V2_PRIV_NONCE + root; links one test runit service; ~3 min"]
fn priv_runit_live_service_check_watchdog_and_finish() {
    let Some(nonce) = gate() else { return };
    let before = root_subtree_control();
    let svc = service_dir(&nonce);
    let link = PathBuf::from(format!("/var/service/vprouter-v2-test-{nonce}"));
    assert!(!svc.exists() && std::fs::symlink_metadata(&link).is_err());
    let paths = RunitPaths::test(&nonce, DIGEST).unwrap();
    let exe = std::env::current_exe().unwrap();
    std::fs::create_dir(&svc).unwrap();
    let guard = ServiceGuard {
        nonce: nonce.clone(),
    };
    for (file, role, entry) in [
        ("run", "owner", "entry_owner"),
        ("check", "check", "entry_check"),
        ("finish", "finish", "entry_finish"),
    ] {
        let path = svc.join(file);
        std::fs::write(&path, script(&exe, &nonce, role, entry, "")).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
    }
    std::os::unix::fs::symlink(&svc, &link).unwrap();

    // 1. ./check readiness: supervised stamp, owner in its leaf, runsv parent.
    let first = wait_for("first readiness", Duration::from_secs(60), || {
        check(&paths).ok()
    });
    assert!(sv(&["-w", "30", "check", &svc.to_string_lossy()]));
    assert_eq!(membership(first.pid), Some(paths.owner_cgroup()));
    let parent = std::fs::read_to_string(format!("/proc/{}/stat", first.pid)).unwrap();
    let ppid: u32 = parent
        .rsplit_once(") ")
        .unwrap()
        .1
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(Some(ppid), runsv_for(&svc));
    let watchdog_procs =
        cgroup::procs(cgroup::open(&paths.watchdog_cgroup()).unwrap().as_fd()).unwrap();
    assert_eq!(watchdog_procs.len(), 1, "exactly one watchdog process");

    // 2. Stop feeding this invocation: the separate watchdog must kill the
    //    owner leaf 90 s after the last feed; finish cleans; runsv restarts.
    std::fs::write(svc.join("stop-feeding"), &first.invocation).unwrap();
    let report = wait_for("watchdog kill + finish", Duration::from_secs(150), || {
        read_json(&svc.join("finish-0.json"))
    });
    std::fs::remove_file(svc.join("stop-feeding")).unwrap();
    let last = read_json(&svc.join(format!("last-feed-{}", first.invocation))).unwrap();
    let gap = report["boot_seconds"].as_f64().unwrap() - last["boot_seconds"].as_f64().unwrap();
    eprintln!("finish report {report}; {gap:.1}s after last feed");
    assert_eq!(report["exit"], "Signalled(9)");
    assert_eq!(report["owner_removed"], true);
    assert_eq!(report["watchdog_removed"], true);
    assert_eq!(report["stamped"], true);
    assert_eq!(report["delay"], 5);
    assert!((90.0..97.0).contains(&gap), "watchdog gap {gap}");
    let expired = std::fs::read_dir(&svc)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("watchdog-exit-")
        })
        .filter_map(|e| read_json(&e.path()))
        .any(|v| v["exit"] == "Ok(Expired)");
    assert!(expired, "watchdog did not report Expired");

    // 3. Restarted owner: fresh invocation, ready again.
    let second = wait_for("restart readiness", Duration::from_secs(60), || {
        check(&paths)
            .ok()
            .filter(|s| s.invocation != first.invocation)
    });
    assert_ne!(second.pid, first.pid);

    // 4. sv down: TERM → finish stamps stopped and removes owner/watchdog.
    assert!(sv(&["-w", "30", "down", &svc.to_string_lossy()]));
    let down = wait_for("finish after down", Duration::from_secs(30), || {
        read_json(&svc.join("finish-1.json"))
    });
    eprintln!("down finish report {down}");
    assert_eq!(down["exit"], "Signalled(15)");
    assert_eq!(down["owner_removed"], true);
    assert_eq!(down["watchdog_removed"], true);
    let stopped = runit::read_stamp(&paths).unwrap();
    assert_eq!(stopped.phase, runit::Phase::Stopped);
    assert!(check(&paths).is_err());
    assert!(!Path::new(cgroup::ROOT).join(paths.owner_cgroup()).exists());
    assert!(
        !Path::new(cgroup::ROOT)
            .join(paths.watchdog_cgroup())
            .exists()
    );

    drop(guard);
    assert!(!svc.exists() && std::fs::symlink_metadata(&link).is_err());
    assert!(!Path::new(cgroup::ROOT).join(test_root(&nonce)).exists());
    assert_eq!(root_subtree_control(), before);
}
