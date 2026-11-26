//! Privileged `operational_lab` (harness = false, `--ignored` only).
//!
//! Runs the REAL [`Engine`] over the REAL product [`Product`] with the real
//! [`BootClock`], inside a disposable network namespace, against Docker
//! resources this lab creates and labels `vprouter.test=<nonce>`:
//!
//! 1. `configuration_unavailable`: no config at the lab path →
//!    `Blocked{Container, guard_unavailable}`, then a complete stop half.
//! 2. `configuration_refusals`: a foreign deployment digest and a disabled
//!    exit → `Failed{Container}` with the typed error, no stop half.
//! 3. `blocked_then_stopped`: a valid root-owned configuration → the real
//!    configuration binding runs and the step stops at image verification
//!    (`Blocked{Container, image_pin_mismatch}`) BEFORE any Docker write; an
//!    `Enroll` is routed but cannot unpark it; `Stop` runs the stop half and
//!    the held, labelled, `NetworkMode none` container is stopped through the
//!    confined `kernel::docker_lifecycle` child. The heartbeat never misses.
//! 4. `stop_fault`: the held container no longer exists → `Failed{Stopping}`
//!    after the four earlier stop stages, and the error is returned.
//!
//! Cleanup is by recorded ID first and then by label, and is checked.
//! Activation/Operation with a real `RetainedCustody` are NOT reached: the
//! verified moves, the `HostAuthority` and an `Enforcement` can only be
//! produced by roles launch cannot drive from here (guard-lifecycle.md).
use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep, OwnerLink};
use super::BootClock;
use super::engine::{Clock, Engine, HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, Heart, TICK};
use super::product::Product;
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
fn drive(mut product: Product, requests: Vec<(f64, Request)>) -> Driven {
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
    let result = Engine::new(&link, &heart, &BootClock).run(&mut product);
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
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&self.dir)
            .map_err(|e| format!("mkdir: {e}"))?;
        let path = self.dir.join("config.json");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&path)
            .map_err(|e| format!("config: {e}"))?;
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

fn fixture() -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let config = super::super::runtime::status::tests::config();
    let deployment: [u8; 32] = sha2::Sha256::digest(
        format!("vprouter-v2-deployment-owner-v1:{}", config.deployment_id).as_bytes(),
    )
    .into();
    (serde_json::to_vec(&config).unwrap_or_default(), deployment)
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

fn configuration_unavailable(r: &Resources) -> LabResult<()> {
    let (_, deployment) = fixture();
    let product = Product::lab(deployment, "a", r.dir.join("absent.json"), None);
    let d = drive(product, vec![(1.0, Request::Stop)]);
    expect("result", d.result, Ok(()))?;
    expect(
        "reports",
        d.reports,
        vec![
            running(GuardStep::Container),
            GuardProgress::Blocked {
                step: GuardStep::Container,
                reason: StatusReason::GuardUnavailable,
            },
            running(GuardStep::Stopping),
        ],
    )?;
    check_heartbeat(&d.beats)
}

fn configuration_refusals(r: &Resources, config: &Path) -> LabResult<()> {
    let (_, deployment) = fixture();
    let mut foreign = deployment;
    foreign[31] ^= 1;
    for (deployment, exit, error) in [
        (foreign, "a", super::super::Error::OwnershipMismatch),
        (
            deployment,
            "b",
            super::super::Error::UnsupportedConfiguration,
        ),
    ] {
        let product = Product::lab(deployment, exit, config.to_owned(), None);
        let d = drive(product, vec![(30.0, Request::Stop)]);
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
    let product = Product::lab(deployment, "a", config.to_owned(), Some(id.clone()));
    let started = BootClock.now();
    let d = drive(
        product,
        vec![(1.0, Request::Enroll("a")), (2.0, Request::Stop)],
    );
    let elapsed = BootClock.now() - started;
    expect("result", d.result, Ok(()))?;
    expect(
        "reports",
        d.reports,
        vec![
            running(GuardStep::Container),
            GuardProgress::Blocked {
                step: GuardStep::Container,
                reason: StatusReason::ImagePinMismatch,
            },
            running(GuardStep::Stopping),
        ],
    )?;
    check_heartbeat(&d.beats)?;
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

fn stop_fault(r: &mut Resources, image: &str) -> LabResult<()> {
    let (_, deployment) = fixture();
    let id = r.container(image, false)?;
    docker(&["rm", id.as_str()])?;
    let product = Product::lab(deployment, "a", r.dir.join("absent.json"), Some(id));
    let d = drive(product, vec![(0.5, Request::Stop)]);
    if d.result.is_ok() {
        return Err("stop of a removed container succeeded".into());
    }
    println!("operational_lab:   stop fault returned {:?}", d.result);
    expect(
        "reports",
        d.reports,
        vec![
            running(GuardStep::Container),
            GuardProgress::Blocked {
                step: GuardStep::Container,
                reason: StatusReason::GuardUnavailable,
            },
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
    stop_fault(r, &image)?;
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
    println!("operational_lab: 4 scenarios passed");
    Ok(())
}
