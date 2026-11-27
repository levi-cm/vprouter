//! runit backend: runsv provenance, an owner-minted invocation id, a private
//! cgroup v2 subtree `/sys/fs/cgroup/vprouter-v2/<digest>/{owner,watchdog,
//! <role scopes>}`, the `supervision.json` readiness stamp consumed by
//! `./check`, `./finish` cleanup, and the [`ManagerWatchdog`].
//!
//! runit has no cgroup or readiness protocol of its own, so "supervised and
//! contained" is proven here: the owner's parent is runsv for exactly
//! `/etc/sv/<service>` (via /proc), the owner placed itself into its own leaf
//! and read the membership back, and a separate watchdog process kills that
//! leaf (`cgroup.kill`) when not fed within 90 s.
#![forbid(unsafe_code)]
use super::super::owned::Identity;
use super::super::{Error, Result};
use super::cgroup;
use rustix::fs::{self as rfs, FileType};
use std::{
    io::{Read, Write},
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    time::Duration,
};

/// Leaf holding exactly the owner process (and nothing it did not fork).
pub(crate) const OWNER_LEAF: &str = "owner";
/// Leaf holding exactly the ManagerWatchdog process.
pub(crate) const WATCHDOG_LEAF: &str = "watchdog";
/// Host watchdog (IMPLEMENTATION.md:26 "host watchdog 90s"). Not relaxable.
pub(crate) const WATCHDOG: Duration = Duration::from_secs(90);
/// Heartbeat freshness bound (IMPLEMENTATION.md:26 "heartbeat <45s";
/// `vprouter_core::state::STALENESS_SECONDS`). `./check` refuses at ≥ 45 s.
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(45);
/// Recommended feed/stamp cadence: a third of [`HEARTBEAT`], so one lost
/// beat never makes `./check` stale and two never reach [`WATCHDOG`].
pub(crate) const FEED_INTERVAL: Duration = Duration::from_secs(15);
/// runsv waits this long before restarting after an abnormal exit.
pub(crate) const RESTART_DELAY: Duration = Duration::from_secs(5);
const STAMP: &str = "supervision.json";
const INVOCATION: &str = "invocation";

fn valid_digest(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Where one deployment's runit state lives. Product paths are fixed; the
/// test layout is confined to `vprouter-v2-test-<nonce>` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunitPaths {
    cgroup: String,
    run: PathBuf,
    service: PathBuf,
}
impl RunitPaths {
    pub(crate) fn product(digest: &str) -> Result<Self> {
        if !valid_digest(digest) {
            return Err(Error::UnsafeInput);
        }
        Ok(Self {
            cgroup: format!("vprouter-v2/{digest}"),
            run: PathBuf::from(format!("/run/vprouter-v2/{digest}")),
            service: PathBuf::from(format!("/etc/sv/vprouter-v2-owner-{digest}")),
        })
    }
    #[cfg(test)]
    pub(crate) fn test(nonce: &str, digest: &str) -> Result<Self> {
        if !valid_digest(nonce) || !valid_digest(digest) {
            return Err(Error::UnsafeInput);
        }
        Ok(Self {
            cgroup: format!("vprouter-v2-test-{nonce}/{digest}"),
            run: PathBuf::from(format!("/run/vprouter-v2-test-{nonce}/{digest}")),
            service: PathBuf::from(format!("/etc/sv/vprouter-v2-test-{nonce}")),
        })
    }
    /// The deployment subtree relative to `/sys/fs/cgroup`.
    pub(crate) fn cgroup(&self) -> &str {
        &self.cgroup
    }
    pub(crate) fn owner_cgroup(&self) -> String {
        format!("{}/{OWNER_LEAF}", self.cgroup)
    }
    pub(crate) fn watchdog_cgroup(&self) -> String {
        format!("{}/{WATCHDOG_LEAF}", self.cgroup)
    }
    /// `/run/vprouter-v2/<digest>` (0700 root): invocation + stamp.
    pub(crate) fn run(&self) -> &Path {
        &self.run
    }
    pub(crate) fn stamp(&self) -> PathBuf {
        self.run.join(STAMP)
    }
    pub(crate) fn invocation(&self) -> PathBuf {
        self.run.join(INVOCATION)
    }
    /// The exact runsv service directory (real path, no symlinks).
    pub(crate) fn service(&self) -> &Path {
        &self.service
    }
    /// Ensure every component of the deployment subtree exists and is trusted.
    pub(crate) fn ensure_base(&self) -> Result<OwnedFd> {
        let mut dir = cgroup::root()?;
        for part in self.cgroup.split('/') {
            dir = cgroup::ensure(dir.as_fd(), part)?;
        }
        Ok(dir)
    }
}

// ---------------------------------------------------------------- provenance

/// Why the owner is not a runsv-supervised child of the expected service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProvenanceRefusal {
    Pid1NotRunit,
    ParentUnavailable,
    ParentNotRunsv,
    ParentExecutable,
    ParentCredentials,
    ServiceDirectory,
    GrandparentNotRunsvdir,
    ParentChanged,
}
impl ProvenanceRefusal {
    /// Crate error for this refusal (no `From` impl: it would break `?`
    /// inference elsewhere in the crate).
    pub(crate) fn error(self) -> Error {
        match self {
            ProvenanceRefusal::Pid1NotRunit => Error::UnsupportedPlatform,
            ProvenanceRefusal::ParentUnavailable | ProvenanceRefusal::ParentChanged => {
                Error::ProcessChanged
            }
            _ => Error::OwnershipMismatch,
        }
    }
}
/// Everything provenance judges, read from /proc while the parent cannot
/// change identity (it is our parent: had it died we would be reparented,
/// which the trailing `getppid` comparison detects).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParentObservation {
    pub pid1_comm: String,
    pub comm: String,
    pub exe: PathBuf,
    pub exe_uid: u32,
    pub exe_mode: u32,
    pub uids: String,
    pub cwd: PathBuf,
    pub grandparent_comm: String,
}
pub(crate) fn judge_provenance(
    observed: &ParentObservation,
    service: &Path,
) -> std::result::Result<(), ProvenanceRefusal> {
    if observed.pid1_comm != "runit\n" {
        return Err(ProvenanceRefusal::Pid1NotRunit);
    }
    if observed.comm != "runsv\n" {
        return Err(ProvenanceRefusal::ParentNotRunsv);
    }
    if observed.exe.file_name() != Some("runsv".as_ref())
        || !observed.exe.is_absolute()
        || observed.exe_uid != 0
        || observed.exe_mode & 0o022 != 0
    {
        return Err(ProvenanceRefusal::ParentExecutable);
    }
    if observed.uids != "0\t0\t0\t0" {
        return Err(ProvenanceRefusal::ParentCredentials);
    }
    if observed.cwd != service {
        return Err(ProvenanceRefusal::ServiceDirectory);
    }
    if observed.grandparent_comm != "runsvdir\n" {
        return Err(ProvenanceRefusal::GrandparentNotRunsvdir);
    }
    Ok(())
}
/// Parent PID from a `/proc/<pid>/stat` body (field 4, after the last `) `).
fn stat_ppid(stat: &str) -> Option<u32> {
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}
fn observe_parent() -> std::result::Result<(u32, ParentObservation), ProvenanceRefusal> {
    use ProvenanceRefusal::ParentUnavailable as U;
    let ppid = rustix::process::getppid().ok_or(U)?.as_raw_nonzero().get() as u32;
    let read = |path: String| std::fs::read_to_string(path).map_err(|_| U);
    let link = |path: String| std::fs::read_link(path).map_err(|_| U);
    let pid1_comm = read("/proc/1/comm".into())?;
    let comm = read(format!("/proc/{ppid}/comm"))?;
    let exe = link(format!("/proc/{ppid}/exe"))?;
    let meta = rfs::stat(&exe).map_err(|_| ProvenanceRefusal::ParentExecutable)?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
        return Err(ProvenanceRefusal::ParentExecutable);
    }
    let status = read(format!("/proc/{ppid}/status"))?;
    let uids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:\t"))
        .ok_or(U)?
        .to_owned();
    let cwd = link(format!("/proc/{ppid}/cwd"))?;
    let grandparent = stat_ppid(&read(format!("/proc/{ppid}/stat"))?).ok_or(U)?;
    let grandparent_comm = read(format!("/proc/{grandparent}/comm"))?;
    Ok((
        ppid,
        ParentObservation {
            pid1_comm,
            comm,
            exe,
            exe_uid: meta.st_uid,
            exe_mode: meta.st_mode,
            uids,
            cwd,
            grandparent_comm,
        },
    ))
}
/// Full provenance check of the calling process against `service`.
pub(crate) fn provenance(service: &Path) -> std::result::Result<(), ProvenanceRefusal> {
    let (ppid, observed) = observe_parent()?;
    judge_provenance(&observed, service)?;
    match rustix::process::getppid() {
        Some(now) if now.as_raw_nonzero().get() as u32 == ppid => Ok(()),
        _ => Err(ProvenanceRefusal::ParentChanged),
    }
}

// ---------------------------------------------------------------- stamp

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Starting,
    Supervised,
    Stopping,
    Stopped,
}
/// `/run/vprouter-v2/<digest>/supervision.json`, written atomically.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisionStamp {
    pub schema: u32,
    pub manager: String,
    pub invocation: String,
    pub pid: u32,
    pub boot_id: String,
    /// CLOCK_BOOTTIME seconds at write (counts suspend, like the watchdog).
    pub boot_seconds: f64,
    pub phase: Phase,
    pub status: String,
}
pub(crate) fn valid_status(status: &str) -> bool {
    status.len() <= 128
        && status
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" -_.:/=,".contains(&c))
}
fn valid_invocation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
pub(crate) fn boot_seconds() -> f64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    now.tv_sec as f64 + now.tv_nsec as f64 / 1e9
}
fn random_hex(bytes: usize) -> Result<String> {
    let mut file = std::fs::File::open("/dev/urandom").map_err(|_| Error::UnsupportedPlatform)?;
    let meta = file.metadata().map_err(|_| Error::UnsupportedPlatform)?;
    if !std::os::unix::fs::FileTypeExt::is_char_device(&meta.file_type()) {
        return Err(Error::UnsupportedPlatform);
    }
    let mut buf = vec![0u8; bytes];
    file.read_exact(&mut buf)
        .map_err(|_| Error::UnsupportedPlatform)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
/// Root-owned directory, created with `mode` if absent; never group/other
/// writable, never a symlink.
fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error::OwnershipMismatch),
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| Error::OwnershipMismatch)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::OwnershipMismatch);
    }
    Ok(())
}
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|_| Error::OwnershipMismatch)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::OwnershipMismatch)?;
    std::fs::rename(&tmp, path).map_err(|_| Error::OwnershipMismatch)
}
fn read_small(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text).ok()?;
    (text.len() <= 4096).then_some(text)
}
pub(crate) fn write_stamp(paths: &RunitPaths, stamp: &SupervisionStamp) -> Result<()> {
    if !valid_status(&stamp.status) || !valid_invocation(&stamp.invocation) {
        return Err(Error::UnsafeInput);
    }
    let body = serde_json::to_vec(stamp).map_err(|_| Error::UnsafeInput)?;
    write_atomic(&paths.stamp(), &body)
}
pub(crate) fn read_stamp(paths: &RunitPaths) -> Option<SupervisionStamp> {
    serde_json::from_str(&read_small(&paths.stamp())?).ok()
}

// ---------------------------------------------------------------- owner

/// A detected runit owner: provenance proven, placed into its own leaf,
/// invocation minted. Only [`Runit::detect`] constructs it.
#[derive(Debug)]
pub(crate) struct Runit {
    paths: RunitPaths,
    invocation: String,
    owner_pid: u32,
    base: Identity,
    owner: Identity,
}
/// A stale `owner`/`watchdog` leaf: removed only if empty, else refused.
fn reset_leaf(base: &OwnedFd, name: &str) -> Result<()> {
    match cgroup::open_beneath(base.as_fd(), name) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(_) => Err(Error::CgroupMismatch),
        Ok(leaf) => {
            let events = cgroup::control(leaf.as_fd(), cgroup::Control::Events, false)?;
            if cgroup::populated_fd(events.as_fd())? {
                // A survivor of a previous owner generation: never adopt it.
                return Err(Error::OwnershipMismatch);
            }
            cgroup::remove(base.as_fd(), name)
        }
    }
}
fn self_membership() -> Result<String> {
    let body = std::fs::read_to_string("/proc/self/cgroup").map_err(|_| Error::CgroupMismatch)?;
    Ok(cgroup::parse_membership(&body)?.to_owned())
}
impl Runit {
    pub(crate) fn detect(paths: RunitPaths) -> Result<Self> {
        provenance(paths.service()).map_err(ProvenanceRefusal::error)?;
        Self::adopt(paths)
    }
    /// Everything after provenance: subtree, own leaf, invocation, stamp.
    fn adopt(paths: RunitPaths) -> Result<Self> {
        let base = paths.ensure_base()?;
        reset_leaf(&base, OWNER_LEAF)?;
        reset_leaf(&base, WATCHDOG_LEAF)?;
        let owner = cgroup::create(base.as_fd(), OWNER_LEAF)?;
        let owner_pid = std::process::id();
        cgroup::place(owner.as_fd(), owner_pid)?;
        if self_membership()? != paths.owner_cgroup() {
            return Err(Error::CgroupMismatch);
        }
        let invocation = random_hex(16)?;
        if let Some(parent) = paths.run().parent() {
            ensure_dir(parent, 0o755)?;
        }
        ensure_dir(paths.run(), 0o700)?;
        write_atomic(&paths.invocation(), format!("{invocation}\n").as_bytes())?;
        let runit = Self {
            base: Identity::of(&base)?,
            owner: Identity::of(&owner)?,
            paths,
            invocation,
            owner_pid,
        };
        runit.stamp(Phase::Starting, "starting")?;
        Ok(runit)
    }
    pub(crate) fn paths(&self) -> &RunitPaths {
        &self.paths
    }
    pub(crate) fn invocation(&self) -> &str {
        &self.invocation
    }
    /// The invocation id is bound to exactly the detecting owner process.
    pub(crate) fn owner_invocation(&self, pid: u32) -> Result<String> {
        if pid != self.owner_pid {
            return Err(Error::OwnershipMismatch);
        }
        Ok(self.invocation.clone())
    }
    fn require_identities(&self) -> Result<OwnedFd> {
        let base = cgroup::open(self.paths.cgroup())?;
        let owner = cgroup::open(&self.paths.owner_cgroup())?;
        if Identity::of(&base)? != self.base || Identity::of(&owner)? != self.owner {
            return Err(Error::CgroupMismatch);
        }
        Ok(base)
    }
    /// Re-proves provenance, owner PID, membership and subtree identity.
    pub(crate) fn verify_owner(&self) -> Result<()> {
        if std::process::id() != self.owner_pid {
            return Err(Error::OwnershipMismatch);
        }
        provenance(self.paths.service()).map_err(ProvenanceRefusal::error)?;
        if self_membership()? != self.paths.owner_cgroup() {
            return Err(Error::CgroupMismatch);
        }
        self.require_identities().map(drop)
    }
    /// Create a fresh role leaf and place the retained, unreaped `child`.
    pub(crate) fn place(&self, unit: &str, child: &super::super::kernel::Survivor) -> Result<()> {
        if !cgroup::valid_name(unit) || matches!(unit, OWNER_LEAF | WATCHDOG_LEAF) {
            return Err(Error::UnsafeInput);
        }
        let base = self.require_identities()?;
        let leaf = cgroup::create(base.as_fd(), unit)?;
        child.require_live()?;
        cgroup::place(leaf.as_fd(), child.pid())?;
        let body = std::fs::read_to_string(format!("/proc/{}/cgroup", child.pid()))
            .map_err(|_| Error::PlacementFailed)?;
        if cgroup::parse_membership(&body)? != format!("{}/{unit}", self.paths.cgroup()) {
            return Err(Error::PlacementFailed);
        }
        Ok(())
    }
    pub(crate) fn stamp(&self, phase: Phase, status: &str) -> Result<()> {
        write_stamp(
            &self.paths,
            &SupervisionStamp {
                schema: 1,
                manager: "runit".into(),
                invocation: self.invocation.clone(),
                pid: self.owner_pid,
                boot_id: super::boot_id()?,
                boot_seconds: boot_seconds(),
                phase,
                status: status.into(),
            },
        )
    }
}

// ---------------------------------------------------------------- ./check

/// Why `./check` reports not-ready (exit 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckRefusal {
    InvocationUnreadable,
    StampUnreadable,
    StampMalformed,
    InvocationMismatch,
    BootMismatch,
    NotSupervised,
    Stale,
    Future,
    OwnerGone,
    OwnerMisplaced,
}
/// Pure readiness judgement over already-read inputs.
pub(crate) fn judge_check(
    invocation: &str,
    stamp: &SupervisionStamp,
    boot_id: &str,
    now: f64,
    owner_membership: Option<&str>,
    owner_cgroup: &str,
) -> std::result::Result<(), CheckRefusal> {
    if stamp.schema != 1
        || stamp.manager != "runit"
        || !valid_invocation(&stamp.invocation)
        || !valid_status(&stamp.status)
        || !stamp.boot_seconds.is_finite()
        || stamp.pid <= 1
    {
        return Err(CheckRefusal::StampMalformed);
    }
    if stamp.invocation != invocation {
        return Err(CheckRefusal::InvocationMismatch);
    }
    if stamp.boot_id != boot_id {
        return Err(CheckRefusal::BootMismatch);
    }
    if stamp.phase != Phase::Supervised {
        return Err(CheckRefusal::NotSupervised);
    }
    if stamp.boot_seconds > now {
        return Err(CheckRefusal::Future);
    }
    if now - stamp.boot_seconds >= HEARTBEAT.as_secs_f64() {
        return Err(CheckRefusal::Stale);
    }
    match owner_membership {
        None => Err(CheckRefusal::OwnerGone),
        Some(path) if path != owner_cgroup => Err(CheckRefusal::OwnerMisplaced),
        Some(_) => Ok(()),
    }
}
/// `./check`: ready iff the current invocation's owner stamped `supervised`
/// less than 45 s ago and still lives in the owner leaf.
pub(crate) fn check(paths: &RunitPaths) -> std::result::Result<SupervisionStamp, CheckRefusal> {
    let invocation = read_small(&paths.invocation())
        .and_then(|s| s.strip_suffix('\n').map(str::to_owned))
        .filter(|s| valid_invocation(s))
        .ok_or(CheckRefusal::InvocationUnreadable)?;
    let text = read_small(&paths.stamp()).ok_or(CheckRefusal::StampUnreadable)?;
    let stamp: SupervisionStamp =
        serde_json::from_str(&text).map_err(|_| CheckRefusal::StampMalformed)?;
    let boot = super::boot_id().map_err(|_| CheckRefusal::BootMismatch)?;
    let membership = std::fs::read_to_string(format!("/proc/{}/cgroup", stamp.pid))
        .ok()
        .and_then(|body| cgroup::parse_membership(&body).ok().map(str::to_owned));
    judge_check(
        &invocation,
        &stamp,
        &boot,
        boot_seconds(),
        membership.as_deref(),
        &paths.owner_cgroup(),
    )?;
    Ok(stamp)
}

// ---------------------------------------------------------------- ./finish

/// runsv calls `./finish <exit code or -1> <wait status low byte>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunExit {
    Clean,
    Failed(i32),
    Signalled(i32),
}
pub(crate) fn parse_finish_args(args: &[&str]) -> Result<RunExit> {
    let [code, status] = args else {
        return Err(Error::UnsafeInput);
    };
    let code: i32 = code.parse().map_err(|_| Error::UnsafeInput)?;
    let status: i32 = status.parse().map_err(|_| Error::UnsafeInput)?;
    match (code, status) {
        (0, _) => Ok(RunExit::Clean),
        (-1, signal) if (1..=127).contains(&(signal & 0x7f)) => {
            Ok(RunExit::Signalled(signal & 0x7f))
        }
        (code, _) if (1..=255).contains(&code) => Ok(RunExit::Failed(code)),
        _ => Err(Error::UnsafeInput),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FinishReport {
    pub exit: RunExit,
    pub stamped: bool,
    pub owner_removed: bool,
    pub watchdog_removed: bool,
    /// How long `./finish` should sleep before returning (restart backoff).
    pub delay: Duration,
}
impl FinishReport {
    /// `./finish` exit status: nonzero when cleanup was not verified.
    pub(crate) fn exit_code(&self) -> i32 {
        i32::from(!(self.owner_removed && self.watchdog_removed))
    }
}
fn drain_and_remove(base: &OwnedFd, name: &str) -> bool {
    match cgroup::open_beneath(base.as_fd(), name) {
        Err(rustix::io::Errno::NOENT) => true,
        Err(_) => false,
        Ok(leaf) => {
            cgroup::kill_and_drain(leaf.as_fd()).is_ok()
                && cgroup::remove(base.as_fd(), name).is_ok()
        }
    }
}
/// `./finish`: stamp `stopped`, then kill+drain+rmdir the owner and watchdog
/// leaves. Role scopes are NEVER touched here: they are journal-owned and
/// only the next owner's recovery may stop/remove them.
pub(crate) fn finish(paths: &RunitPaths, exit: RunExit) -> FinishReport {
    let stamped = match read_stamp(paths) {
        Some(mut stamp) => {
            stamp.phase = Phase::Stopped;
            stamp.boot_seconds = boot_seconds();
            stamp.status = match exit {
                RunExit::Clean => "exit 0".into(),
                RunExit::Failed(code) => format!("exit {code}"),
                RunExit::Signalled(signal) => format!("signal {signal}"),
            };
            write_stamp(paths, &stamp).is_ok()
        }
        None => false,
    };
    let (owner_removed, watchdog_removed) = match cgroup::open(paths.cgroup()) {
        Ok(base) => (
            drain_and_remove(&base, OWNER_LEAF),
            drain_and_remove(&base, WATCHDOG_LEAF),
        ),
        Err(_) => (false, false),
    };
    FinishReport {
        exit,
        stamped,
        owner_removed,
        watchdog_removed,
        delay: if exit == RunExit::Clean {
            Duration::ZERO
        } else {
            RESTART_DELAY
        },
    }
}

// ---------------------------------------------------------------- watchdog

const FEED_MAGIC: &[u8; 8] = b"VPRWDOG1";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchdogExit {
    /// Not fed within the period: owner leaf killed.
    Expired,
    /// Malformed or non-increasing feed: owner leaf killed.
    ProtocolViolation,
    /// Owner closed its end without exiting: owner leaf killed.
    OwnerClosed,
    /// Owner process exited (pidfd readable): runsv owns the restart.
    OwnerExited,
}
/// The owner's half: strictly increasing sequence numbers.
#[derive(Debug)]
pub(crate) struct WatchdogFeeder {
    socket: OwnedFd,
    seq: u64,
}
impl WatchdogFeeder {
    pub(crate) fn feed(&mut self) -> Result<u64> {
        self.seq = self.seq.checked_add(1).ok_or(Error::UnsafeInput)?;
        let mut message = [0u8; 16];
        message[..8].copy_from_slice(FEED_MAGIC);
        message[8..].copy_from_slice(&self.seq.to_le_bytes());
        match rustix::net::send(&self.socket, &message, rustix::net::SendFlags::NOSIGNAL) {
            Ok(16) => Ok(self.seq),
            _ => Err(Error::ChildFailed),
        }
    }
    #[cfg(test)]
    fn raw(&self, bytes: &[u8]) {
        let _ = rustix::net::send(&self.socket, bytes, rustix::net::SendFlags::NOSIGNAL);
    }
}
/// Separate-process watchdog: a CLOCK_BOOTTIME timerfd re-armed by each
/// valid feed; on expiry, violation or hang-up it writes `1` to the owner
/// leaf's `cgroup.kill` (opened at arm time, so later path games are moot).
#[derive(Debug)]
pub(crate) struct ManagerWatchdog {
    socket: OwnedFd,
    timer: OwnedFd,
    kill: OwnedFd,
    owner: OwnedFd,
    period: Duration,
    last: u64,
}
pub(crate) fn arm(
    runit: &Runit,
    owner_pidfd: OwnedFd,
) -> Result<(WatchdogFeeder, ManagerWatchdog)> {
    arm_at(&runit.paths.owner_cgroup(), owner_pidfd, WATCHDOG)
}
/// Test-only: arm the real 90 s watchdog on an arbitrary (test) leaf.
#[cfg(test)]
pub(crate) fn arm_for_leaf(
    leaf: &str,
    owner_pidfd: OwnedFd,
) -> Result<(WatchdogFeeder, ManagerWatchdog)> {
    arm_at(leaf, owner_pidfd, WATCHDOG)
}
fn arm_at(
    leaf: &str,
    owner_pidfd: OwnedFd,
    period: Duration,
) -> Result<(WatchdogFeeder, ManagerWatchdog)> {
    let (feeder, watcher) = feed_pair()?;
    Ok((
        feeder,
        ManagerWatchdog::bind(leaf, watcher, owner_pidfd, period)?,
    ))
}
/// The owner's feeder plus the watchdog's socket end, for handing the latter
/// to a separately spawned watchdog process (e.g. as its stdin).
pub(crate) fn feed_pair() -> Result<(WatchdogFeeder, OwnedFd)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (feeder, watcher) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Error::ChildFailed)?;
    Ok((
        WatchdogFeeder {
            socket: feeder,
            seq: 0,
        },
        watcher,
    ))
}
impl ManagerWatchdog {
    /// In a spawned watchdog process: adopt the inherited feed socket (must
    /// be SEQPACKET) and the owner's pidfd, open the owner leaf's
    /// `cgroup.kill` and arm the fixed 90 s timer.
    pub(crate) fn adopt(paths: &RunitPaths, socket: OwnedFd, owner_pidfd: OwnedFd) -> Result<Self> {
        if rustix::net::sockopt::socket_type(&socket).map_err(|_| Error::ChildFailed)?
            != rustix::net::SocketType::SEQPACKET
        {
            return Err(Error::UnsafeInput);
        }
        Self::bind(&paths.owner_cgroup(), socket, owner_pidfd, WATCHDOG)
    }
    fn bind(leaf: &str, socket: OwnedFd, owner_pidfd: OwnedFd, period: Duration) -> Result<Self> {
        let group = cgroup::open(leaf)?;
        let kill = cgroup::control(group.as_fd(), cgroup::Control::Kill, true)?;
        let timer = rustix::time::timerfd_create(
            rustix::time::TimerfdClockId::Boottime,
            rustix::time::TimerfdFlags::CLOEXEC,
        )
        .map_err(|_| Error::ChildFailed)?;
        let watchdog = Self {
            socket,
            timer,
            kill,
            owner: owner_pidfd,
            period,
            last: 0,
        };
        watchdog.rearm()?;
        Ok(watchdog)
    }
    #[cfg(test)]
    pub(crate) fn arm_for_test(
        leaf: &str,
        owner_pidfd: OwnedFd,
        period: Duration,
    ) -> Result<(WatchdogFeeder, ManagerWatchdog)> {
        arm_at(leaf, owner_pidfd, period)
    }
    pub(crate) fn period(&self) -> Duration {
        self.period
    }
    fn rearm(&self) -> Result<()> {
        let value = rustix::time::Timespec {
            tv_sec: self.period.as_secs() as _,
            tv_nsec: self.period.subsec_nanos() as _,
        };
        rustix::time::timerfd_settime(
            &self.timer,
            rustix::time::TimerfdTimerFlags::empty(),
            &rustix::time::Itimerspec {
                it_interval: rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: value,
            },
        )
        .map(drop)
        .map_err(|_| Error::ChildFailed)
    }
    /// Move the calling (watchdog) process into `<base>/watchdog`.
    pub(crate) fn enter_leaf(paths: &RunitPaths) -> Result<()> {
        let base = cgroup::open(paths.cgroup())?;
        let leaf = cgroup::create(base.as_fd(), WATCHDOG_LEAF)?;
        cgroup::place(leaf.as_fd(), std::process::id())?;
        if self_membership()? != paths.watchdog_cgroup() {
            return Err(Error::CgroupMismatch);
        }
        Ok(())
    }
    /// Validate one feed datagram against the last accepted sequence.
    fn accept(&mut self, message: &[u8]) -> bool {
        let Some(seq) = message
            .strip_prefix(FEED_MAGIC.as_slice())
            .and_then(|tail| <[u8; 8]>::try_from(tail).ok())
            .map(u64::from_le_bytes)
        else {
            return false;
        };
        if seq <= self.last {
            return false;
        }
        self.last = seq;
        true
    }
    fn fire(&self, exit: WatchdogExit) -> Result<WatchdogExit> {
        cgroup::kill_fd(self.kill.as_fd())?;
        Ok(exit)
    }
    /// Block until a terminal event. Every exit except `OwnerExited` has
    /// already written `cgroup.kill`; an `Err` means the kill write failed.
    pub(crate) fn run(mut self) -> Result<WatchdogExit> {
        use rustix::event::{PollFd, PollFlags, poll};
        loop {
            let (socket, timer, owner) = {
                let mut fds = [
                    PollFd::new(&self.socket, PollFlags::IN),
                    PollFd::new(&self.timer, PollFlags::IN),
                    PollFd::new(&self.owner, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => return self.fire(WatchdogExit::ProtocolViolation),
                }
                (fds[0].revents(), fds[1].revents(), fds[2].revents())
            };
            if !owner.is_empty() {
                return Ok(WatchdogExit::OwnerExited);
            }
            if !timer.is_empty() {
                return self.fire(WatchdogExit::Expired);
            }
            if socket.contains(PollFlags::IN) {
                let mut buf = [0u8; 32];
                match rustix::net::recv(&self.socket, &mut buf, rustix::net::RecvFlags::DONTWAIT) {
                    Ok((0, _)) => return self.fire(WatchdogExit::OwnerClosed),
                    Ok((n, len)) if n == len && self.accept(&buf[..n]) => self.rearm()?,
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {}
                    _ => return self.fire(WatchdogExit::ProtocolViolation),
                }
            } else if !socket.is_empty() {
                return self.fire(WatchdogExit::OwnerClosed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> ParentObservation {
        ParentObservation {
            pid1_comm: "runit\n".into(),
            comm: "runsv\n".into(),
            exe: "/usr/bin/runsv".into(),
            exe_uid: 0,
            exe_mode: 0o100755,
            uids: "0\t0\t0\t0".into(),
            cwd: "/etc/sv/vprouter-v2-owner-ab".into(),
            grandparent_comm: "runsvdir\n".into(),
        }
    }

    #[test]
    fn provenance_judge_refuses_every_mismatch() {
        let service = Path::new("/etc/sv/vprouter-v2-owner-ab");
        assert_eq!(judge_provenance(&observation(), service), Ok(()));
        type Mutation = fn(&mut ParentObservation);
        let cases: [(Mutation, ProvenanceRefusal); 10] = [
            (
                |o| o.pid1_comm = "systemd\n".into(),
                ProvenanceRefusal::Pid1NotRunit,
            ),
            (
                |o| o.comm = "sh\n".into(),
                ProvenanceRefusal::ParentNotRunsv,
            ),
            (
                |o| o.exe = "/tmp/runsvx".into(),
                ProvenanceRefusal::ParentExecutable,
            ),
            (
                |o| o.exe = "runsv".into(),
                ProvenanceRefusal::ParentExecutable,
            ),
            (|o| o.exe_uid = 1000, ProvenanceRefusal::ParentExecutable),
            (
                |o| o.exe_mode = 0o100777,
                ProvenanceRefusal::ParentExecutable,
            ),
            (
                |o| o.uids = "0\t1000\t0\t0".into(),
                ProvenanceRefusal::ParentCredentials,
            ),
            (
                |o| o.cwd = "/etc/sv/tailscaled".into(),
                ProvenanceRefusal::ServiceDirectory,
            ),
            (
                |o| o.cwd = "/etc/sv/vprouter-v2-owner-ab/log".into(),
                ProvenanceRefusal::ServiceDirectory,
            ),
            (
                |o| o.grandparent_comm = "init\n".into(),
                ProvenanceRefusal::GrandparentNotRunsvdir,
            ),
        ];
        for (mutate, refusal) in cases {
            let mut o = observation();
            mutate(&mut o);
            assert_eq!(judge_provenance(&o, service), Err(refusal), "{o:?}");
        }
        for refusal in [
            ProvenanceRefusal::Pid1NotRunit,
            ProvenanceRefusal::ParentUnavailable,
            ProvenanceRefusal::ParentChanged,
            ProvenanceRefusal::ParentNotRunsv,
        ] {
            let _: Error = refusal.error();
        }
    }

    #[test]
    fn this_test_process_is_not_runsv_supervised() {
        // Run from a shell/cargo, never under runsv: provenance must refuse.
        let refusal = provenance(Path::new("/etc/sv/vprouter-v2-owner-ab")).unwrap_err();
        assert!(
            matches!(
                refusal,
                ProvenanceRefusal::Pid1NotRunit
                    | ProvenanceRefusal::ParentNotRunsv
                    | ProvenanceRefusal::ServiceDirectory
            ),
            "{refusal:?}"
        );
        assert!(Runit::detect(RunitPaths::product("ab").unwrap()).is_err());
    }

    #[test]
    fn stat_ppid_survives_hostile_comm() {
        assert_eq!(stat_ppid("12 (a) b) S 7 12 12"), Some(7));
        assert_eq!(stat_ppid("12 (x\ny) R 1 2"), Some(1));
        assert_eq!(stat_ppid("garbage"), None);
    }

    #[test]
    fn paths_are_fixed_and_digest_validated() {
        let p = RunitPaths::product("0123abcd").unwrap();
        assert_eq!(p.cgroup(), "vprouter-v2/0123abcd");
        assert_eq!(p.owner_cgroup(), "vprouter-v2/0123abcd/owner");
        assert_eq!(p.watchdog_cgroup(), "vprouter-v2/0123abcd/watchdog");
        assert_eq!(
            p.stamp(),
            Path::new("/run/vprouter-v2/0123abcd/supervision.json")
        );
        assert_eq!(p.service(), Path::new("/etc/sv/vprouter-v2-owner-0123abcd"));
        for bad in ["", "../x", "AB", "a/b", "x".repeat(65).as_str(), "g"] {
            assert!(RunitPaths::product(bad).is_err(), "{bad}");
        }
        let t = RunitPaths::test("ff", "01").unwrap();
        assert_eq!(t.cgroup(), "vprouter-v2-test-ff/01");
        assert_eq!(t.service(), Path::new("/etc/sv/vprouter-v2-test-ff"));
    }

    fn stamp() -> SupervisionStamp {
        SupervisionStamp {
            schema: 1,
            manager: "runit".into(),
            invocation: "0".repeat(32),
            pid: 4242,
            boot_id: "boot".into(),
            boot_seconds: 1000.0,
            phase: Phase::Supervised,
            status: "ok".into(),
        }
    }

    #[test]
    fn check_judge_refuses_every_state() {
        let inv = "0".repeat(32);
        let owner = "vprouter-v2/ab/owner";
        let ok = |s: &SupervisionStamp, now: f64, m: Option<&str>| {
            judge_check(&inv, s, "boot", now, m, owner)
        };
        assert_eq!(ok(&stamp(), 1044.9, Some(owner)), Ok(()));
        assert_eq!(ok(&stamp(), 1045.0, Some(owner)), Err(CheckRefusal::Stale));
        assert_eq!(ok(&stamp(), 999.0, Some(owner)), Err(CheckRefusal::Future));
        assert_eq!(ok(&stamp(), 1001.0, None), Err(CheckRefusal::OwnerGone));
        assert_eq!(
            ok(&stamp(), 1001.0, Some("vprouter-v2/ab/watchdog")),
            Err(CheckRefusal::OwnerMisplaced)
        );
        let mut s = stamp();
        s.phase = Phase::Starting;
        assert_eq!(
            ok(&s, 1001.0, Some(owner)),
            Err(CheckRefusal::NotSupervised)
        );
        s.phase = Phase::Stopped;
        assert_eq!(
            ok(&s, 1001.0, Some(owner)),
            Err(CheckRefusal::NotSupervised)
        );
        let mut s = stamp();
        s.boot_id = "other".into();
        assert_eq!(ok(&s, 1001.0, Some(owner)), Err(CheckRefusal::BootMismatch));
        let mut s = stamp();
        s.invocation = "1".repeat(32);
        assert_eq!(
            ok(&s, 1001.0, Some(owner)),
            Err(CheckRefusal::InvocationMismatch)
        );
        for mutate in [
            (|s: &mut SupervisionStamp| s.schema = 2) as fn(&mut SupervisionStamp),
            |s| s.manager = "systemd".into(),
            |s| s.invocation = "short".into(),
            |s| s.status = "bad\nline".into(),
            |s| s.boot_seconds = f64::NAN,
            |s| s.pid = 1,
        ] {
            let mut s = stamp();
            mutate(&mut s);
            assert_eq!(
                ok(&s, 1001.0, Some(owner)),
                Err(CheckRefusal::StampMalformed)
            );
        }
        // Unknown fields in a stamp never parse.
        let mut v = serde_json::to_value(stamp()).unwrap();
        v["extra"] = 1.into();
        assert!(serde_json::from_value::<SupervisionStamp>(v).is_err());
    }

    #[test]
    fn check_without_state_is_typed_not_ready() {
        let p = RunitPaths::product("deadbeef00").unwrap();
        assert_eq!(check(&p), Err(CheckRefusal::InvocationUnreadable));
    }

    #[test]
    fn finish_args_follow_runsv() {
        assert_eq!(parse_finish_args(&["0", "0"]).unwrap(), RunExit::Clean);
        assert_eq!(parse_finish_args(&["3", "0"]).unwrap(), RunExit::Failed(3));
        assert_eq!(
            parse_finish_args(&["-1", "9"]).unwrap(),
            RunExit::Signalled(9)
        );
        for bad in [
            &["-1", "0"][..],
            &["x", "0"],
            &["0"],
            &["256", "0"],
            &["-2", "9"],
        ] {
            assert!(parse_finish_args(bad).is_err(), "{bad:?}");
        }
        let report = FinishReport {
            exit: RunExit::Signalled(9),
            stamped: true,
            owner_removed: true,
            watchdog_removed: false,
            delay: RESTART_DELAY,
        };
        assert_eq!(report.exit_code(), 1);
    }

    #[test]
    fn timing_constants_are_the_contract() {
        assert_eq!(WATCHDOG, Duration::from_secs(90));
        assert_eq!(HEARTBEAT, Duration::from_secs(45));
        assert_eq!(
            HEARTBEAT.as_secs_f64(),
            vprouter_core::state::STALENESS_SECONDS
        );
        assert!(FEED_INTERVAL * 2 < HEARTBEAT && HEARTBEAT * 2 == WATCHDOG);
    }

    #[test]
    fn feed_protocol_requires_magic_and_strictly_increasing_seq() {
        let (a, b) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let mut w = ManagerWatchdog {
            socket: b,
            timer: rustix::time::timerfd_create(
                rustix::time::TimerfdClockId::Boottime,
                rustix::time::TimerfdFlags::CLOEXEC,
            )
            .unwrap(),
            kill: null.try_clone().unwrap().into(),
            owner: null.into(),
            period: WATCHDOG,
            last: 0,
        };
        let frame = |seq: u64| {
            let mut m = FEED_MAGIC.to_vec();
            m.extend_from_slice(&seq.to_le_bytes());
            m
        };
        assert!(w.accept(&frame(1)));
        assert!(w.accept(&frame(5)));
        assert!(!w.accept(&frame(5)));
        assert!(!w.accept(&frame(4)));
        assert!(!w.accept(b"VPRWDOG1"));
        assert!(!w.accept(b"XXXXXXXX\x06\0\0\0\0\0\0\0"));
        let mut long = frame(9);
        long.push(0);
        assert!(!w.accept(&long));
        let mut feeder = WatchdogFeeder { socket: a, seq: 0 };
        assert_eq!(feeder.feed().unwrap(), 1);
        feeder.raw(b"junk");
        drop(feeder);
    }

    #[test]
    fn status_charset_is_bounded() {
        assert!(valid_status("supervised: guard=ok"));
        assert!(!valid_status("a\nb"));
        assert!(!valid_status("\"quote"));
        assert!(!valid_status(&"a".repeat(129)));
    }
}
