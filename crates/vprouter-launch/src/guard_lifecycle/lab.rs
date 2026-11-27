//! Privileged `operational_lab` (harness = false, `--ignored` only).
//!
//! Runs the REAL [`Engine`] over the REAL product [`Product`] (with the
//! product [`OwnerChain`] and the product enrollment starter) and the real
//! [`BootClock`], inside a disposable network namespace, against Docker
//! resources this lab creates and labels `vprouter.test=<nonce>`. The owner
//! is a [`LabOwner`]: the lab stages the launch spec exactly where the owner
//! would hand one over (a root-owned `0600` file read by `LaunchSpec::load`),
//! naming the container the lab started (D1: the guard creates nothing).
//!
//! 1. `configuration_unavailable`: no staged spec →
//!    `Blocked{Container, guard_unavailable}` (`LaunchUnavailable`); a staged
//!    spec but no configuration → the same public reason; each time a complete
//!    stop half that touches nothing.
//! 2. `configuration_refusals`: a foreign deployment digest and a disabled
//!    exit → `Failed{Container}` with the typed error, no stop half.
//! 3. `blocked_then_stopped`: a staged spec naming a running, labelled,
//!    `NetworkMode none` container plus a valid root-owned configuration →
//!    Container binds (spec ↔ configuration ↔ exit) and Staging blocks on the
//!    owner's staging accessor (`Blocked{Staging, guard_unavailable}`); an
//!    `Enroll` is routed but cannot unpark it; `Stop` runs the stop half and
//!    the SPEC-NAMED container is stopped through the confined
//!    `kernel::docker_lifecycle` child. The heartbeat never misses.
//! 4. `stop_fault`: the spec names a container that no longer exists →
//!    `Failed{Stopping}` after the four earlier stop stages.
//!
//! 5. `spine_entry` (W4-C): the product `ProductChain::bootstrap` run
//!    directly over a lab-owned protected configuration, two synthetic
//!    TEST-NET profiles and the owner's allocation store (record committed
//!    first): BLOCKED on `OwnerCustody` with the lock held, `LockBusy` for a
//!    second lifecycle and for the owner, `DaemonStop` releases, an absent
//!    profile is `Unavailable(Configuration)`.
//!
//! Cleanup is by recorded ID first and then by label, and is checked.
//! Activation (a real `RetainedCustody` through A6) and Operation are NOT
//! reached: the custody entry needs the owner's `OwnerDomain` and the
//! custody inputs are held by modules launch's guard cannot reach here
//! (guard-lifecycle.md, "W4-C requests").
use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep, OwnerLink};
use super::super::{Error, LaunchSpec, StagingEvidence, audit::AuditAuthority};
use super::BootClock;
use super::engine::{Clock, Engine, HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, Heart, TICK};
use super::product::{self, OwnerChain, Product};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use vprouter_core::status_document::StatusReason;
use vprouter_linux::docker::lifecycle::ContainerId;

type LabResult<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------
// Link, heart.

enum Request {
    Enroll(&'static str),
    Stop,
}
struct LabLink {
    reports: RefCell<Vec<GuardProgress>>,
    requests: RefCell<VecDeque<(f64, Request)>>,
}
impl OwnerLink for LabLink {
    fn report(&self, progress: GuardProgress) -> super::super::Result<()> {
        println!("operational_lab:   report {progress:?}");
        self.reports.borrow_mut().push(progress);
        Ok(())
    }
    fn next_request(&self) -> super::super::Result<Option<GuardRequest>> {
        let now = BootClock.now();
        let mut queue = self.requests.borrow_mut();
        if !queue.front().is_some_and(|(at, _)| *at <= now) {
            return Ok(None);
        }
        let Some((_, request)) = queue.pop_front() else {
            return Ok(None);
        };
        Ok(Some(match request {
            Request::Stop => GuardRequest::Stop,
            Request::Enroll(exit) => GuardRequest::Enroll {
                exit: exit.into(),
                key: std::fs::File::open("/dev/null")
                    .map_err(|_| super::super::Error::DescriptorPolicy)?
                    .into(),
            },
        }))
    }
}
#[derive(Default)]
struct LabHeart(RefCell<Vec<f64>>);
impl Heart for LabHeart {
    fn beat(&self) -> super::super::Result<()> {
        self.0.borrow_mut().push(BootClock.now());
        Ok(())
    }
}

struct Driven {
    result: super::super::Result<()>,
    reports: Vec<GuardProgress>,
    beats: Vec<f64>,
}
fn drive(product: &mut Product<'_>, requests: Vec<(f64, Request)>) -> Driven {
    let start = BootClock.now();
    let link = LabLink {
        reports: RefCell::default(),
        requests: RefCell::new(
            requests
                .into_iter()
                .map(|(at, r)| (start + at, r))
                .collect(),
        ),
    };
    let heart = LabHeart::default();
    let result = Engine::new(&link, &heart, &BootClock).run(product);
    Driven {
        result,
        reports: link.reports.take(),
        beats: heart.0.take(),
    }
}
fn expect<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> LabResult<()> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}
fn running(step: GuardStep) -> GuardProgress {
    GuardProgress::Running { step }
}

// ---------------------------------------------------------------------------
// Owner.

/// The lab's owner side: the staged spec is read from disk with the same
/// `LaunchSpec::load` (root-owned `0600`, single link) any owner-staged spec
/// must pass. There is no journal in the lab, so `binds` accepts; staging
/// evidence and host audit are refused exactly as the product owner refuses
/// them today.
struct LabOwner {
    spec: PathBuf,
}
impl product::Owner for LabOwner {
    fn launch_spec(&self) -> super::super::Result<LaunchSpec> {
        if !self.spec.exists() {
            return Err(Error::LaunchUnavailable);
        }
        LaunchSpec::load(&self.spec)
    }
    fn binds(&self, _spec: &LaunchSpec) -> super::super::Result<()> {
        Ok(())
    }
    fn staging(&self, _spec: &LaunchSpec) -> super::super::Result<StagingEvidence> {
        Err(Error::LaunchUnavailable)
    }
    fn authority(&self, _spec: &LaunchSpec) -> super::super::Result<AuditAuthority> {
        Err(Error::LaunchUnavailable)
    }
}
fn lab_product<'g>(
    owner: &'g LabOwner,
    loaded: &'g product::Loaded,
    deployment: [u8; 32],
    exit: &str,
    config: &Path,
) -> Product<'g> {
    Product::with(
        owner,
        loaded,
        deployment,
        exit,
        config.to_owned(),
        Box::new(OwnerChain),
        product::start_reviewed,
    )
}

// ---------------------------------------------------------------------------
// Host plumbing (all resources named or labelled with the nonce).

fn tool(program: &str, args: &[&str]) -> LabResult<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {}: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
fn docker(args: &[&str]) -> LabResult<String> {
    tool("/usr/bin/docker", args)
}
fn threads() -> LabResult<String> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    Ok(status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .unwrap_or("")
        .trim()
        .to_owned())
}

/// Move this single-threaded process into a fresh, empty network namespace.
/// Nothing the lab runs can then reach a host-netns link, route or table; the
/// namespace has no other reference and disappears with the process.
#[allow(unsafe_code)]
fn private_network_namespace() -> LabResult<()> {
    expect("threads before unshare", threads()?, "1".to_owned())?;
    let host = std::fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
    // SAFETY: unshare(2) takes one flag word and no pointers; the process is
    // single-threaded (checked above), so the whole process moves.
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        return Err("unshare(CLONE_NEWNET) failed".into());
    }
    let private = std::fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
    if private == host {
        return Err("network namespace did not change".into());
    }
    let links = tool("/usr/bin/ip", &["-br", "link"])?;
    let names: Vec<_> = links
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    expect("private netns links", names, vec!["lo"])?;
    println!("operational_lab: private netns {}", private.display());
    Ok(())
}

struct Resources {
    nonce: String,
    dir: PathBuf,
    image: Option<String>,
    containers: Vec<String>,
}
impl Resources {
    fn new() -> LabResult<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .subsec_nanos();
        let nonce = format!("{:x}{:08x}", std::process::id(), nanos);
        Ok(Self {
            dir: PathBuf::from(format!("/run/vprouter-v2-test-{nonce}")),
            nonce,
            image: None,
            containers: Vec::new(),
        })
    }
    fn label(&self) -> String {
        format!("vprouter.test={}", self.nonce)
    }
    /// Root-owned 0755 directory, 0644 file, single link: the shape the
    /// protected `storage::read(PublicFile)` requires.
    fn write_config(&self, bytes: &[u8]) -> LabResult<PathBuf> {
        self.write("config.json", 0o644, bytes)
    }
    /// The owner-staged spec: root-owned `0600`, the shape `LaunchSpec::load`
    /// requires. Replaced per scenario (a fresh file, never edited in place).
    fn stage_spec(&self, spec: &LaunchSpec) -> LabResult<PathBuf> {
        let path = self.spec_path();
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| format!("rm spec: {e}"))?;
        }
        let bytes = serde_json::to_vec(spec).map_err(|e| e.to_string())?;
        self.write("spec.json", 0o600, &bytes)
    }
    fn spec_path(&self) -> PathBuf {
        self.dir.join("spec.json")
    }
    fn write(&self, name: &str, mode: u32, bytes: &[u8]) -> LabResult<PathBuf> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if !self.dir.exists() {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(&self.dir)
                .map_err(|e| format!("mkdir: {e}"))?;
        }
        let path = self.dir.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .map_err(|e| format!("{name}: {e}"))?;
        std::io::Write::write_all(&mut file, bytes).map_err(|e| e.to_string())?;
        Ok(path)
    }
    /// A labelled image of the host's busybox and its shared objects, built by
    /// `docker import` from a local tar: no registry, no pull. The objects go
    /// in `/usr/lib64`, the loader's only built-in path (the image has no
    /// ld.so.cache); the interpreter stays at its ELF path `/lib64`.
    fn image(&mut self) -> LabResult<String> {
        let root = self.dir.join("rootfs");
        for (from, to) in [
            ("/usr/bin/busybox", "bin/busybox"),
            ("/usr/lib/libc.so.6", "usr/lib64/libc.so.6"),
            ("/usr/lib/libm.so.6", "usr/lib64/libm.so.6"),
            ("/usr/lib/libresolv.so.2", "usr/lib64/libresolv.so.2"),
            (
                "/usr/lib64/ld-linux-x86-64.so.2",
                "lib64/ld-linux-x86-64.so.2",
            ),
        ] {
            let to = root.join(to);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::copy(from, &to).map_err(|e| format!("copy {from}: {e}"))?;
        }
        let tar = self.dir.join("rootfs.tar");
        let (tar_s, root_s) = (tar.to_string_lossy(), root.to_string_lossy());
        tool("/usr/bin/tar", &["-C", &root_s, "-cf", &tar_s, "."])?;
        let change = format!("LABEL {}", self.label());
        let reference = format!("vprouter-v2-test-{}:lab", self.nonce);
        let id = docker(&["import", "--change", &change, &tar_s, &reference])?;
        self.image = Some(id.clone());
        Ok(reference)
    }
    fn container(&mut self, image: &str, start: bool) -> LabResult<ContainerId> {
        let label = self.label();
        let script = "trap 'exit 0' TERM; while :; do /bin/busybox sleep 1; done";
        let verb = if start { "run" } else { "create" };
        let mut args = vec![verb];
        if start {
            args.push("-d");
        }
        args.extend([
            "--label",
            &label,
            "--network",
            "none",
            image,
            "/bin/busybox",
            "sh",
            "-c",
            script,
        ]);
        let id = docker(&args)?;
        self.containers.push(id.clone());
        ContainerId::parse(&id).map_err(|_| format!("container id {id:?}"))
    }
    fn labelled_containers(&self) -> LabResult<Vec<String>> {
        let filter = format!("label={}", self.label());
        Ok(docker(&["ps", "-aq", "--no-trunc", "--filter", &filter])?
            .lines()
            .map(str::to_owned)
            .collect())
    }
    /// By recorded ID first, then a label sweep; every leftover is an error.
    fn cleanup(&mut self) -> LabResult<()> {
        let mut problems = Vec::new();
        for id in std::mem::take(&mut self.containers) {
            // A container the stop-fault scenario already removed is fine.
            if docker(&["inspect", "--format", "{{.Id}}", &id]).is_ok()
                && let Err(e) = docker(&["rm", "-f", &id])
            {
                problems.push(e);
            }
        }
        match self.labelled_containers() {
            Ok(left) => {
                for id in left {
                    problems.push(format!("container {id} survived its ID removal"));
                    let _ = docker(&["rm", "-f", &id]);
                }
            }
            Err(e) => problems.push(e),
        }
        if let Some(image) = self.image.take()
            && let Err(e) = docker(&["rmi", &image])
        {
            problems.push(e);
        }
        let filter = format!("label={}", self.label());
        match docker(&["images", "-q", "--filter", &filter]) {
            Ok(left) if left.is_empty() => {}
            Ok(left) => problems.push(format!("labelled images remain: {left}")),
            Err(e) => problems.push(e),
        }
        if self.dir.starts_with("/run")
            && self.dir.exists()
            && let Err(e) = std::fs::remove_dir_all(&self.dir)
        {
            problems.push(format!("rm {}: {e}", self.dir.display()));
        }
        if problems.is_empty() {
            println!("operational_lab: cleanup complete ({})", self.label());
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

// ---------------------------------------------------------------------------
// Scenarios.

/// Configuration bound to the fixture spec (deployment `launchlab`, exit
/// `one`), plus a disabled exit `b`.
fn fixture() -> (Vec<u8>, [u8; 32]) {
    let (bytes, deployment) = super::tests::spec_config(None);
    let mut config: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if let Some(exits) = config["exits"].as_array_mut() {
        exits.push(serde_json::json!({
            "id": "b", "enabled": false, "state_dir": "/var/lib/launchlab/b",
            "mode": {"kind": "direct"}
        }));
    }
    (serde_json::to_vec(&config).unwrap_or_default(), deployment)
}
/// The fixture spec naming a container this lab started, with the start time
/// Docker reports for it. Not an identity proof: the owner's confined
/// inspection (Staging) is what binds the rest, and it is blocked here.
fn spec_for(id: &ContainerId) -> LabResult<LaunchSpec> {
    let (mut spec, _) = super::tests::spec_and_staging();
    spec.container_id = id.as_str().to_owned();
    let started = docker(&["inspect", "--format", "{{.State.StartedAt}}", id.as_str()])?;
    if super::super::spec::valid_start(&started) {
        spec.started_at = started;
    }
    Ok(spec)
}

fn check_heartbeat(beats: &[f64]) -> LabResult<()> {
    // Real scheduling adds latency; the contract is still far away.
    let limit = HEARTBEAT_INTERVAL.as_secs_f64() + TICK.as_secs_f64() + 0.5;
    for pair in beats.windows(2) {
        let gap = pair[1] - pair[0];
        if gap > limit || gap >= HEARTBEAT_CONTRACT.as_secs_f64() {
            return Err(format!("heartbeat gap {gap:.3}s"));
        }
    }
    if beats.len() < 6 {
        return Err(format!("{} beats; want first + five forced", beats.len()));
    }
    Ok(())
}

fn blocked_at(step: GuardStep) -> GuardProgress {
    GuardProgress::Blocked {
        step,
        reason: StatusReason::GuardUnavailable,
    }
}

fn configuration_unavailable(r: &Resources) -> LabResult<()> {
    let (_, deployment) = fixture();
    let owner = LabOwner {
        spec: r.spec_path(),
    };
    // No staged spec, then a staged spec without a configuration file.
    for staged in [false, true] {
        if staged {
            let (spec, _) = super::tests::spec_and_staging();
            r.stage_spec(&spec)?;
        }
        let loaded = product::Loaded::default();
        let mut product = lab_product(
            &owner,
            &loaded,
            deployment,
            "one",
            &r.dir.join("absent.json"),
        );
        let d = drive(&mut product, vec![(1.0, Request::Stop)]);
        expect("result", d.result, Ok(()))?;
        expect(
            "reports",
            d.reports,
            vec![
                running(GuardStep::Container),
                blocked_at(GuardStep::Container),
                running(GuardStep::Stopping),
            ],
        )?;
        expect("container held", product.holds_container(), false)?;
        check_heartbeat(&d.beats)?;
    }
    Ok(())
}

fn configuration_refusals(r: &Resources, config: &Path) -> LabResult<()> {
    let (_, deployment) = fixture();
    let mut foreign = deployment;
    foreign[31] ^= 1;
    let owner = LabOwner {
        spec: r.spec_path(),
    };
    for (deployment, exit, error) in [
        (foreign, "one", Error::OwnershipMismatch),
        (deployment, "b", Error::UnsupportedConfiguration),
    ] {
        let loaded = product::Loaded::default();
        let mut product = lab_product(&owner, &loaded, deployment, exit, config);
        let d = drive(&mut product, vec![(30.0, Request::Stop)]);
        expect("result", d.result, Err(error))?;
        expect(
            "reports",
            d.reports,
            vec![
                running(GuardStep::Container),
                GuardProgress::Failed {
                    step: GuardStep::Container,
                },
            ],
        )?;
    }
    expect("containers", r.labelled_containers()?.len(), 0)
}

fn blocked_then_stopped(r: &mut Resources, config: &Path, image: &str) -> LabResult<()> {
    let (_, deployment) = fixture();
    let id = r.container(image, true)?;
    expect(
        "running before",
        docker(&["inspect", "--format", "{{.State.Running}}", id.as_str()])?,
        "true".into(),
    )?;
    r.stage_spec(&spec_for(&id)?)?;
    let owner = LabOwner {
        spec: r.spec_path(),
    };
    let loaded = product::Loaded::default();
    let mut product = lab_product(&owner, &loaded, deployment, "one", config);
    let started = BootClock.now();
    let d = drive(
        &mut product,
        vec![(1.0, Request::Enroll("one")), (2.0, Request::Stop)],
    );
    let elapsed = BootClock.now() - started;
    expect("result", d.result, Ok(()))?;
    expect(
        "reports",
        d.reports,
        vec![
            running(GuardStep::Container),
            running(GuardStep::Staging),
            blocked_at(GuardStep::Staging),
            running(GuardStep::Stopping),
        ],
    )?;
    check_heartbeat(&d.beats)?;
    expect("container released", product.holds_container(), false)?;
    expect(
        "running after",
        docker(&["inspect", "--format", "{{.State.Running}}", id.as_str()])?,
        "false".into(),
    )?;
    // The guard created nothing: the only labelled container is the lab's.
    expect(
        "labelled containers",
        r.labelled_containers()?,
        vec![id.as_str().to_owned()],
    )?;
    println!("operational_lab:   stop half completed in {elapsed:.2}s");
    Ok(())
}

fn stop_fault(r: &mut Resources, config: &Path, image: &str) -> LabResult<()> {
    let (_, deployment) = fixture();
    let id = r.container(image, false)?;
    r.stage_spec(&spec_for(&id)?)?;
    docker(&["rm", id.as_str()])?;
    let owner = LabOwner {
        spec: r.spec_path(),
    };
    let loaded = product::Loaded::default();
    let mut product = lab_product(&owner, &loaded, deployment, "one", config);
    let d = drive(&mut product, vec![(0.5, Request::Stop)]);
    if d.result.is_ok() {
        return Err("stop of a removed container succeeded".into());
    }
    println!("operational_lab:   stop fault returned {:?}", d.result);
    expect(
        "reports",
        d.reports,
        vec![
            running(GuardStep::Container),
            running(GuardStep::Staging),
            blocked_at(GuardStep::Staging),
            running(GuardStep::Stopping),
            GuardProgress::Failed {
                step: GuardStep::Stopping,
            },
        ],
    )?;
    // Four earlier stages and the failing container stage each beat first.
    if d.beats.len() < 6 {
        return Err(format!("{} beats before the fault", d.beats.len()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Spine entry (W4-C): the real `ProductChain::bootstrap` over lab-owned inputs.

/// The journal half of the owner: the real `JournalClient::binds` is the
/// owner's answer; here every spec binds and the spine's own checks decide.
struct BindsAll;
impl product::Owner for BindsAll {
    fn launch_spec(&self) -> super::super::Result<LaunchSpec> {
        Err(Error::LaunchUnavailable)
    }
    fn binds(&self, _spec: &LaunchSpec) -> super::super::Result<()> {
        Ok(())
    }
    fn staging(&self, _spec: &LaunchSpec) -> super::super::Result<StagingEvidence> {
        Err(Error::LaunchUnavailable)
    }
    fn authority(&self, _spec: &LaunchSpec) -> super::super::Result<AuditAuthority> {
        Err(Error::LaunchUnavailable)
    }
}

/// A synthetic Mullvad-shaped profile (D9): all-zero keys, a TEST-NET-1
/// peer. Pinned, never read, by the spine.
const LAB_PROFILE: &[u8] =
    b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
Address = 10.64.0.2/32\n\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n";

fn lab_dir(path: &Path, mode: u32) -> LabResult<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(mode)
        .create(path)
        .map_err(|e| format!("mkdir {}: {e}", path.display()))
}
fn lab_file(path: &Path, mode: u32, bytes: &[u8]) -> LabResult<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, bytes).map_err(|e| e.to_string())
}

/// Scenario 5, `spine_entry`: the product chain's Bootstrap over a root-owned
/// configuration, two synthetic protected profiles and the owner's
/// allocation store (committed first, as `staging::commit_allocation` does
/// before the owner forks a guard). Expect the custody entry BLOCKED on
/// `OwnerCustody` with the store lock HELD; a second lifecycle and the
/// owner's own later lock both `LockBusy`; re-entry idempotent; `DaemonStop`
/// releases the lock; an absent profile is `Unavailable(Configuration)`.
fn spine_entry(r: &Resources) -> LabResult<()> {
    use super::chain::ProductChain;
    use super::engine::{STOP_ORDER, Seam, StepError, StopStage, Stopped};
    use super::product::Chain;
    use vprouter_core::allocation::{AllocationRecord, AllocationStore};
    let root = r.dir.join("spine");
    lab_dir(&root, 0o755)?;
    lab_dir(&root.join("profiles"), 0o700)?;
    lab_dir(&root.join("state"), 0o755)?;
    for exit in ["a", "b", "c"] {
        lab_dir(&root.join("state").join(exit), 0o700)?;
    }
    for profile in ["a.conf", "b.conf"] {
        lab_file(&root.join("profiles").join(profile), 0o600, LAB_PROFILE)?;
    }
    let (bytes, deployment) = super::chain::lab_configuration(&root);
    let config = root.join("config.json");
    lab_file(&config, 0o644, &bytes)?;
    let structured = vprouter_core::config::Configuration::parse(&bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|e| format!("lab configuration: {e:?}"))?;
    let record = AllocationRecord::from_structure(&structured, 1)
        .map_err(|e| format!("allocation: {e:?}"))?;
    let primary = record
        .exits
        .first()
        .ok_or("allocation without exits")?
        .state_dir
        .clone();
    let store = AllocationStore::open(&primary, &record.deployment_id)
        .map_err(|e| format!("store: {:?}", e.reason()))?;
    store
        .lock()
        .and_then(|mut tx| tx.commit(None, &record))
        .map_err(|e| format!("commit: {:?}", e.reason()))?;
    let (mut spec, staging) = super::tests::spec_and_staging();
    spec.exit = record
        .exits
        .iter()
        .find(|e| e.exit_id == "a")
        .ok_or("exit a not allocated")?
        .clone();
    spec.generation = record.generation;
    spec.allocation = record;
    let owner = BindsAll;

    let mut chain = ProductChain::new(&owner, deployment, "a", config.clone());
    let started = std::time::Instant::now();
    let entered = chain.bootstrap(&spec, &staging);
    let micros = started.elapsed().as_micros();
    expect(
        "bootstrap",
        entered,
        Err(StepError::Unavailable(Seam::OwnerCustody)),
    )?;
    let held = chain.spine().held().ok_or("spine holds no lock")?;
    expect("held path", held.path().to_owned(), primary.clone())?;
    expect("pinned profiles", held.profiles(), 2)?;
    expect(
        "held record",
        serde_json::to_value(held.record()).ok(),
        serde_json::to_value(&spec.allocation).ok(),
    )?;
    println!("operational_lab:   spine entry {micros}us: store lock held, 2 profiles pinned");

    // P55 §2.3: the guard owns the lock, so the owner's later lock is busy.
    expect(
        "owner lock while held",
        store.lock().err().map(|e| e.reason()),
        Some(vprouter_core::reason::Reason::LockBusy),
    )?;
    let mut second = ProductChain::new(&owner, deployment, "a", config.clone());
    expect(
        "second lifecycle",
        second.bootstrap(&spec, &staging),
        Err(StepError::Failed(Error::LockBusy)),
    )?;
    expect(
        "second holds nothing",
        second.spine().held().is_none(),
        true,
    )?;
    expect(
        "re-entry",
        chain.bootstrap(&spec, &staging),
        Err(StepError::Unavailable(Seam::OwnerCustody)),
    )?;
    expect(
        "re-entry keeps the lock",
        chain.spine().held().is_some(),
        true,
    )?;

    for stage in STOP_ORDER {
        let want = if stage == StopStage::DaemonStop {
            Stopped::Done
        } else {
            Stopped::Absent
        };
        expect(&format!("stop {stage:?}"), chain.stop(stage), Ok(want))?;
    }
    expect("released", chain.spine().held().is_none(), true)?;
    expect("owner lock after stop", store.lock().is_ok(), true)?;

    std::fs::remove_file(root.join("profiles").join("a.conf")).map_err(|e| e.to_string())?;
    let mut absent = ProductChain::new(&owner, deployment, "a", config);
    expect(
        "absent profile",
        absent.bootstrap(&spec, &staging),
        Err(StepError::Unavailable(Seam::Configuration)),
    )?;
    expect(
        "absent holds nothing",
        absent.spine().held().is_none(),
        true,
    )?;
    Ok(())
}

fn scenarios(r: &mut Resources) -> LabResult<()> {
    let (bytes, _) = fixture();
    println!("operational_lab: configuration_unavailable");
    configuration_unavailable(r)?;
    let config = r.write_config(&bytes)?;
    println!("operational_lab: configuration_refusals");
    configuration_refusals(r, &config)?;
    let image = r.image()?;
    println!("operational_lab: blocked_then_stopped");
    blocked_then_stopped(r, &config, &image)?;
    println!("operational_lab: stop_fault");
    stop_fault(r, &config, &image)?;
    println!("operational_lab: spine_entry");
    spine_entry(r)?;
    Ok(())
}

pub(crate) fn run() -> LabResult<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("operational_lab must run as root (sudo -n <bin> --ignored)".into());
    }
    private_network_namespace()?;
    let mut resources = Resources::new()?;
    println!("operational_lab: label {}", resources.label());
    let outcome = scenarios(&mut resources);
    let cleaned = resources.cleanup();
    outcome?;
    cleaned?;
    expect("threads at exit", threads()?, "1".to_owned())?;
    println!("operational_lab: 5 scenarios passed");
    Ok(())
}
