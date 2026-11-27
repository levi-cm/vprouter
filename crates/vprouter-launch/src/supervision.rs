#![deny(unsafe_code)]
//! Native service-manager placement for exact, still-gated lifecycle children.
//! No public path/PID constructor, and no scope kill or cleanup on Drop.
//!
//! Backends (`docs/rust-v2/service-managers.md`): [`Manager::Systemd`] keeps
//! the authenticated PID1 D-Bus transient-scope path unchanged
//! (`supervision/systemd.rs`); [`Manager::Runit`] uses its own cgroup v2
//! subtree `/sys/fs/cgroup/vprouter-v2/<digest>/` with runsv provenance
//! (`supervision/runit.rs`). The only `unsafe` lives in `cgroup::Holder` and
//! `notify::SdNotify::from_env`, each with a `SAFETY:` comment and a test.
use super::owned::Identity;
#[cfg(test)]
use super::owned::preparation::lab_cost::{OwnerKey, OwnerTimer};
use super::{Error, Result};
use rustix::fs::{self, FileType, Mode, OFlags};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    sync::{Arc, OnceLock},
    time::Duration,
};
#[allow(dead_code)]
mod cgroup;
#[cfg(test)]
mod live_tests;
#[allow(dead_code)]
mod notify;
#[allow(dead_code)]
mod removal;
/// Reachable as `supervision::runit::{check, finish, ...}` for the owner
/// runtime's `vprouter-owner check|finish` (WP-L).
#[allow(dead_code)]
pub(super) mod runit;
mod systemd;
#[allow(unused_imports)]
pub(super) use notify::{
    Notification, Notify, NotifyTarget, SdNotify, SupervisedContained, verify_leaf,
};
#[allow(unused_imports)]
pub(super) use removal::RemovalRefusal;
#[allow(unused_imports)]
pub(super) use runit::{
    CheckRefusal, FEED_INTERVAL, FinishReport, HEARTBEAT, ManagerWatchdog, Phase,
    ProvenanceRefusal, RunExit, Runit, RunitPaths, SupervisionStamp, WATCHDOG, WatchdogExit,
    WatchdogFeeder, feed_pair, judge_check, parse_finish_args, read_stamp,
};

/// Service-manager discriminant, from argv (`--manager {systemd,runit}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ManagerKind {
    Systemd,
    Runit,
}
impl ManagerKind {
    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "systemd" => Ok(Self::Systemd),
            "runit" => Ok(Self::Runit),
            _ => Err(Error::UnsupportedPlatform),
        }
    }
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Runit => "runit",
        }
    }
    /// Exact `/proc/1/comm` for this manager.
    fn pid1_comm(self) -> &'static str {
        match self {
            Self::Systemd => "systemd\n",
            Self::Runit => "runit\n",
        }
    }
}
/// Enum dispatch over the two supported managers (no `dyn`). Systemd is a
/// zero-sized handle that re-authenticates PID1 on every call; Runit is only
/// minted by [`Manager::detect`] after runsv provenance and owner-leaf
/// placement succeeded.
#[derive(Clone)]
pub(super) enum Manager {
    Systemd(systemd::Systemd),
    Runit(Arc<Runit>),
}
static INSTALLED: OnceLock<Manager> = OnceLock::new();
impl Manager {
    /// PID1 + provenance. A mismatch with the argv manager is
    /// `UnsupportedPlatform`; the runit owner is placed into its own leaf.
    pub(super) fn detect(expected: ManagerKind, domains: &Domains) -> Result<Self> {
        if std::fs::read_to_string("/proc/1/comm").map_err(|_| Error::UnsupportedPlatform)?
            != expected.pid1_comm()
        {
            return Err(Error::UnsupportedPlatform);
        }
        match expected {
            ManagerKind::Systemd => {
                let manager = Self::Systemd(systemd::Systemd);
                domains
                    .clone()
                    .with_manager(manager.clone())
                    .verify_owner()?;
                Ok(manager)
            }
            ManagerKind::Runit => Ok(Self::Runit(Arc::new(Runit::detect(RunitPaths::product(
                &domains.owner_digest(),
            )?)?))),
        }
    }
    pub(super) fn kind(&self) -> ManagerKind {
        match self {
            Self::Systemd(_) => ManagerKind::Systemd,
            Self::Runit(_) => ManagerKind::Runit,
        }
    }
    /// Bind this manager process-wide (inherited by forked guard/executors).
    /// `Domains::new`/`from_record` then use it. Installing twice is refused.
    pub(super) fn install(self) -> Result<()> {
        INSTALLED.set(self).map_err(|_| Error::OwnershipMismatch)
    }
    /// The installed manager, or the legacy systemd backend when none is
    /// installed (exactly the pre-abstraction behaviour; fails closed off
    /// systemd because every systemd check requires PID1 `systemd`).
    pub(super) fn installed() -> Self {
        INSTALLED
            .get()
            .cloned()
            .unwrap_or(Self::Systemd(systemd::Systemd))
    }
    /// The cgroup directory (relative to `/sys/fs/cgroup`) holding role scopes.
    fn scope_parent(&self) -> String {
        match self {
            Self::Systemd(_) => "system.slice".into(),
            Self::Runit(runit) => runit.paths().cgroup().into(),
        }
    }
    /// Run the behavioural removed-scope probe once per process (see
    /// `removal.rs`); `Scope::population` refuses `RemovedOriginal` until it
    /// has succeeded. Must run in the owner before forking guard/executors.
    pub(super) fn probe_removal(&self, domains: &Domains) -> Result<()> {
        let base = match self {
            // The probe runs in `vprouter-v2/<digest>` under systemd too
            // (service-managers.md), but only the runit path ever created
            // that subtree; on a clean systemd host it was absent and the
            // probe refused `Parent` (found live on R2 by WP-T).
            Self::Systemd(_) => {
                let paths = RunitPaths::product(&domains.owner_digest())?;
                paths.ensure_base()?;
                paths.cgroup().to_owned()
            }
            Self::Runit(runit) => runit.paths().cgroup().to_owned(),
        };
        removal::probe(&base).map_err(|_| Error::UnsupportedPlatform)
    }
    /// Readiness channel. Runit additionally feeds its ManagerWatchdog.
    pub(super) fn notifier(&self, feeder: Option<WatchdogFeeder>) -> Result<Notify> {
        match (self, feeder) {
            (Self::Systemd(_), None) => Ok(Notify::systemd(
                SdNotify::from_env()?.ok_or(Error::UnsupportedPlatform)?,
            )),
            (Self::Runit(runit), feeder) => Ok(Notify::runit(Arc::clone(runit), feeder)),
            (Self::Systemd(_), Some(_)) => Err(Error::UnsupportedPlatform),
        }
    }
    /// Kill every process in a role scope and wait (2 s) for `populated 0`.
    /// Never removes the scope: see [`Manager::remove_scope`].
    pub(super) fn stop_scope(&self, scope: &Scope) -> Result<ScopePopulation> {
        scope.require_pin()?;
        match self {
            Self::Systemd(_) => systemd::stop_unit(&scope.unit)?,
            Self::Runit(_) => cgroup::kill_and_drain(scope.group.as_fd())?,
        }
        let end = std::time::Instant::now() + cgroup::DRAIN;
        loop {
            match scope.population()? {
                ScopePopulation::Populated if std::time::Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                ScopePopulation::Populated => return Err(Error::Deadline),
                quiescent => return Ok(quiescent),
            }
        }
    }
    /// Remove an already-empty role scope; only after journal-terminal. Under
    /// systemd PID1 removes stopped transient scopes, so this only observes.
    pub(super) fn remove_scope(&self, scope: &Scope) -> Result<ScopePopulation> {
        scope.require_pin()?;
        if let Self::Runit(_) = self {
            if scope.population()? != ScopePopulation::LiveEmpty {
                return Err(Error::CgroupMismatch);
            }
            let pins = scope.population.as_ref().ok_or(Error::CgroupMismatch)?;
            let parent = pins.parent.as_ref().ok_or(Error::CgroupMismatch)?;
            cgroup::remove(parent.fd.as_fd(), &scope.unit)?;
        }
        match scope.population()? {
            ScopePopulation::RemovedOriginal => Ok(ScopePopulation::RemovedOriginal),
            _ => Err(Error::CgroupMismatch),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Guard,
    ExpiryHost,
    ExpiryTransport,
    ExpiryData,
}
impl Role {
    fn suffix(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::ExpiryHost => "expiry-host",
            Self::ExpiryTransport => "expiry-transport",
            Self::ExpiryData => "expiry-data",
        }
    }
}
/// Durable evidence of the original preplacement domain. Deserializing this
/// record never grants a native capability or permits adopting its processes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OwnerDomainRecord {
    pub(super) boot: String,
    pub(super) unit: String,
    pub(super) invocation: String,
    pub(super) pid: u32,
    pub(super) start: u64,
    pub(super) cgroup: Identity,
}
impl OwnerDomainRecord {
    pub(super) fn validate(&self, domains: &Domains) -> Result<()> {
        if self.unit != domains.owner_unit()
            || self.pid <= 1
            || self.start == 0
            || self.cgroup.ino == 0
            || !uuid(&self.boot)
            || self.invocation.len() != 32
            || !self
                .invocation
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || self.invocation.bytes().all(|c| c == b'0')
        {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
}
/// Captured once before servicing members; retained, creator-only, and never
/// constructed from the durable record. Every use rechecks native identity.
pub(super) struct OwnerDomain {
    record: OwnerDomainRecord,
    namespaces: [Identity; 4],
    group: OwnedFd,
    _inventory: super::inventory::Registration,
}
impl OwnerDomain {
    pub(super) fn capture(domains: &Domains) -> Result<Self> {
        domains.verify_owner()?;
        let (pid, start) = super::kernel::current_process_identity()?;
        let namespaces = host_namespace_identities()?;
        let unit = domains.owner_unit();
        let pinned = domains.owner_group()?;
        // Nested manager calls inspect the complete native inventory. Retain
        // this trusted pin before any such call or other fallible preparation.
        let inventory = super::inventory::Registration::owned(&[pinned.as_fd()])?;
        let cgroup = Identity::of(&pinned)?;
        let boot = boot_id()?;
        let invocation = match &domains.manager {
            Manager::Systemd(_) => systemd::owner_invocation(unit.clone(), pid)?,
            // Runit has no PID1 attestation: the invocation is our own
            // 128-bit random, bound to this exact owner PID and leaf.
            Manager::Runit(runit) => runit.owner_invocation(pid)?,
        };
        let value = Self {
            record: OwnerDomainRecord {
                boot,
                unit,
                invocation,
                pid,
                start,
                cgroup,
            },
            namespaces,
            group: pinned,
            _inventory: inventory,
        };
        value.verify(domains)?;
        Ok(value)
    }
    pub(super) fn verify(&self, domains: &Domains) -> Result<()> {
        {
            #[cfg(test)]
            let _owner_timer = OwnerTimer::new(OwnerKey::HostPreflight);
            super::process::host_preflight()?;
        }
        {
            #[cfg(test)]
            let _owner_timer = OwnerTimer::new(OwnerKey::RecordValidate);
            self.record.validate(domains)?;
        }
        if {
            #[cfg(test)]
            let _owner_timer = OwnerTimer::new(OwnerKey::NamespaceIdentities);
            host_namespace_identities()?
        } != self.namespaces
        {
            return Err(Error::NamespaceMismatch);
        }
        #[cfg_attr(test, allow(clippy::blocks_in_conditions))]
        if {
            #[cfg(test)]
            let _owner_timer = OwnerTimer::new(OwnerKey::CurrentIdentityChain);
            super::kernel::current_process_identity()? != (self.record.pid, self.record.start)
                || boot_id()? != self.record.boot
                || Identity::of(&self.group)? != self.record.cgroup
                || Identity::of(domains.owner_group()?)? != self.record.cgroup
                || std::fs::read_to_string("/proc/self/cgroup")
                    .map_err(|_| Error::CgroupMismatch)?
                    != format!("0::/{}\n", domains.owner_cgroup())
        } {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    pub(super) fn record(&self, domains: &Domains) -> Result<OwnerDomainRecord> {
        self.verify(domains)?;
        Ok({
            #[cfg(test)]
            let _owner_timer = OwnerTimer::new(OwnerKey::RecordClone);
            self.record.clone()
        })
    }
}
fn host_namespace_identities() -> Result<[Identity; 4]> {
    let mut identities = Vec::new();
    for name in ["mnt", "net", "user", "pid"] {
        let current = fs::open(
            format!("/proc/self/ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::NamespaceMismatch)?;
        let host = fs::open(
            format!("/proc/1/ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::NamespaceMismatch)?;
        let identity = Identity::network(current)?;
        if identity != Identity::network(host)? {
            return Err(Error::NamespaceMismatch);
        }
        identities.push(identity);
    }
    identities.try_into().map_err(|_| Error::NamespaceMismatch)
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}
fn boot_id() -> Result<String> {
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| Error::OwnershipMismatch)?;
    let value = value.strip_suffix('\n').ok_or(Error::OwnershipMismatch)?;
    if !uuid(value) {
        return Err(Error::OwnershipMismatch);
    }
    Ok(value.to_owned())
}
#[derive(Clone)]
pub(super) struct Domains {
    deployment: String,
    allocation: String,
    exit_id: String,
    lifecycle: String,
    manager: Manager,
}
impl Domains {
    pub(super) fn from_record(
        allocation: &vprouter_core::allocation::AllocationRecord,
        exit_id: &str,
        lifecycle: &str,
    ) -> Result<Self> {
        if !super::spec::digest(lifecycle)
            || !allocation
                .exits
                .iter()
                .any(|entry| entry.exit_id == exit_id)
        {
            return Err(Error::OwnershipMismatch);
        }
        Ok(Self {
            deployment: allocation.deployment_id.clone(),
            allocation: vprouter_worker::bootstrap::digest(
                &serde_json::to_vec(allocation).map_err(|_| Error::OwnershipMismatch)?,
            ),
            exit_id: exit_id.into(),
            lifecycle: lifecycle.into(),
            manager: Manager::installed(),
        })
    }
    pub fn new(spec: &super::LaunchSpec, lifecycle: &str) -> Result<Self> {
        spec.validate()?;
        if !super::spec::digest(lifecycle) {
            return Err(Error::InvalidSpec);
        }
        Ok(Self {
            deployment: spec.allocation.deployment_id.clone(),
            exit_id: spec.exit.exit_id.clone(),
            allocation: vprouter_worker::bootstrap::digest(
                &serde_json::to_vec(&spec.allocation).map_err(|_| Error::InvalidSpec)?,
            ),
            lifecycle: lifecycle.into(),
            manager: Manager::installed(),
        })
    }
    /// Rebind to an explicit manager (P55 §3.2 `Domains::manager`).
    pub(super) fn with_manager(mut self, manager: Manager) -> Self {
        self.manager = manager;
        self
    }
    pub(super) fn manager(&self) -> &Manager {
        &self.manager
    }
    /// Deployment-stable owner digest used in unit, leaf and service names.
    pub(super) fn owner_digest(&self) -> String {
        // Single source of truth shared with status.json and the release tool.
        vprouter_core::status_document::deployment_digest(&self.deployment)
    }
    pub fn owner_unit(&self) -> String {
        // Owner identity survives allocation generations; each guard request
        // and sibling scope still binds its complete immutable allocation.
        format!("vprouter-v2-owner@{}.service", self.owner_digest())
    }
    /// The owner's cgroup relative to `/sys/fs/cgroup`.
    fn owner_cgroup(&self) -> String {
        match &self.manager {
            Manager::Systemd(_) => format!("system.slice/{}", self.owner_unit()),
            Manager::Runit(runit) => runit.paths().owner_cgroup(),
        }
    }
    fn owner_group(&self) -> Result<OwnedFd> {
        match &self.manager {
            Manager::Systemd(_) => group("system.slice", &self.owner_unit()),
            Manager::Runit(runit) => group(runit.paths().cgroup(), runit::OWNER_LEAF),
        }
    }
    pub(crate) fn scope_parent(&self) -> String {
        self.manager.scope_parent()
    }
    pub(crate) fn deployment(&self) -> &str {
        &self.deployment
    }
    pub fn exit_id(&self) -> &str {
        &self.exit_id
    }
    pub fn allocation(&self) -> &str {
        &self.allocation
    }
    pub fn lifecycle(&self) -> &str {
        &self.lifecycle
    }
    pub fn verify_guard(&self) -> Result<()> {
        super::process::guard_preflight()?;
        if std::fs::read_to_string("/proc/self/cgroup").map_err(|_| Error::CgroupMismatch)?
            != format!("0::/{}/{}\n", self.scope_parent(), self.unit(Role::Guard))
        {
            return Err(Error::CgroupMismatch);
        }
        group(&self.scope_parent(), &self.unit(Role::Guard))?;
        Ok(())
    }
    pub fn unit(&self, role: Role) -> String {
        format!(
            "vprouter-v2-{}-{}-{}.scope",
            self.allocation,
            self.lifecycle,
            role.suffix()
        )
    }
    fn membership(&self, role: Role, pid: u32, cgroup: &str, members: &str) -> Result<()> {
        if pid <= 1
            || cgroup != format!("0::/{}/{}\n", self.scope_parent(), self.unit(role))
            || members != format!("{pid}\n")
        {
            return Err(Error::CgroupMismatch);
        }
        Ok(())
    }
    /// Requires the fixed owner service in the real host mount/network namespace.
    /// These checks precede namespace pins and every lifecycle fork.
    pub fn verify_owner(&self) -> Result<()> {
        super::process::host_preflight()?;
        if std::fs::read_to_string("/proc/1/comm").map_err(|_| Error::UnsupportedPlatform)?
            != self.manager.kind().pid1_comm()
            || std::fs::read_to_string("/proc/self/cgroup").map_err(|_| Error::CgroupMismatch)?
                != format!("0::/{}\n", self.owner_cgroup())
        {
            return Err(Error::UnsupportedPlatform);
        }
        for ns in ["mnt", "net", "user", "pid"] {
            let a = fs::open(
                format!("/proc/self/ns/{ns}"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::NamespaceMismatch)?;
            let b = fs::open(
                format!("/proc/1/ns/{ns}"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::NamespaceMismatch)?;
            if Identity::network(a)? != Identity::network(b)? {
                return Err(Error::NamespaceMismatch);
            }
        }
        match &self.manager {
            Manager::Systemd(_) => systemd::verify_owner_service(self.owner_unit()),
            Manager::Runit(runit) => runit.verify_owner(),
        }
    }
    /// Only an exact retained fork child may be submitted to PID1. The child is
    /// still behind its private release gate; a successful D-Bus reply is never
    /// sufficient without independent native cgroup membership readback.
    pub fn place(&self, child: &super::kernel::Survivor, role: Role) -> Result<Scope> {
        let mut scope = None;
        self.place_retained(child, role, &mut scope)?;
        scope.ok_or(Error::CgroupMismatch)
    }
    pub(super) fn place_retained(
        &self,
        child: &super::kernel::Survivor,
        role: Role,
        retained: &mut Option<Scope>,
    ) -> Result<()> {
        if retained.is_some() {
            return Err(Error::OwnershipMismatch);
        }

        child.require_live()?;
        #[cfg(test)]
        let pid = child.pid();
        let start = child.start_time()?;
        let unit = self.unit(role);
        #[cfg(test)]
        eprintln!(
            "LAB_GUARD_SCOPE_INTENT {}",
            serde_json::json!({"unit":unit,"lifecycle":self.lifecycle,"exit_id":self.exit_id,"role":role.suffix(),"allocation_digest":self.allocation,"pid":pid,"start_time":start})
        );
        let requested = unit.clone();
        // PID1 receives the kernel process reference, not a numeric PID that
        // could be reused after a cancelled asynchronous placement. Unsupported
        // managers fail closed; there is deliberately no PIDs fallback.
        let pidfd = std::rc::Rc::new(
            child
                .pidfd()
                .try_clone_to_owned()
                .map_err(|_| Error::DescriptorDuplicate)?,
        );
        let _pidfd_inventory = super::inventory::Registration::owned(&[pidfd.as_ref().as_fd()])?;
        let _systemd_pidfd = match &self.manager {
            Manager::Systemd(_) => {
                systemd::start_transient_scope(&requested, std::rc::Rc::clone(&pidfd))?;
                Some(pidfd)
            }
            // runsv creates no cgroups: create the fresh leaf ourselves and
            // write the PID of this exact retained, still-gated child. It is
            // our unreaped child, so the number cannot be reused before the
            // membership and start-time readback below.
            Manager::Runit(runit) => {
                drop(pidfd);
                runit.place(&requested, child)?;
                None
            }
        };
        child.require_live()?;
        if child.start_time()? != start {
            return Err(Error::ProcessChanged);
        }
        let group = group(&self.scope_parent(), &unit)?;
        let identity = Identity::of(&group)?;
        *retained = Some(Scope {
            creator: std::process::id(),
            group,
            identity,
            unit,
            role,
            domains: self.clone(),
            _inventory: None,
            population: None,
        });
        let scope = retained.as_mut().ok_or(Error::CgroupMismatch)?;
        scope._inventory = Some(super::inventory::Registration::owned(&[scope
            .group
            .as_fd()])?);
        scope.verify(child)?;
        scope.capture_population(child)
    }
}

pub(super) fn verify_executor(
    domains: &Domains,
    identity: &super::owned::ExecutorIdentity,
) -> Result<()> {
    pin_executor(domains, identity).map(|_| ())
}
pub(super) fn pin_executor(
    domains: &Domains,
    identity: &super::owned::ExecutorIdentity,
) -> Result<(super::kernel::Survivor, Scope)> {
    let role = match identity.scope {
        0 => Role::ExpiryHost,
        1 => Role::ExpiryTransport,
        2 => Role::ExpiryData,
        _ => return Err(Error::OwnershipMismatch),
    };
    let child = super::kernel::pin_recorded_executor(identity)?;
    let ns = fs::open(
        format!("/proc/{}/ns/net", identity.pid),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::NamespaceMismatch)?;
    if Identity::network(ns)? != identity.namespace {
        return Err(Error::NamespaceMismatch);
    }
    let unit = domains.unit(role);
    let group = group(&domains.scope_parent(), &unit)?;
    let stat = Identity::of(&group)?;
    let inventory = super::inventory::Registration::owned(&[group.as_fd()])?;
    let scope = Scope {
        creator: std::process::id(),
        group,
        identity: stat,
        unit,
        role,
        domains: domains.clone(),
        _inventory: Some(inventory),
        population: None,
    };
    scope.verify(&child)?;
    Ok((child, scope))
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlacementReceipt {
    identity: Identity,
    unit: String,
}
impl Domains {
    pub(super) fn complete_placement(
        &self,
        child: &super::kernel::Survivor,
        role: Role,
        receipt: PlacementReceipt,
    ) -> Result<Scope> {
        let mut retained = None;
        self.complete_placement_retained(child, role, receipt, &mut retained)?;
        retained.ok_or(Error::CgroupMismatch)
    }
    pub(super) fn complete_placement_retained(
        &self,
        child: &super::kernel::Survivor,
        role: Role,
        receipt: PlacementReceipt,
        retained: &mut Option<Scope>,
    ) -> Result<()> {
        if retained.is_some() || receipt.unit != self.unit(role) {
            return Err(Error::CgroupMismatch);
        }
        let group = group(&self.scope_parent(), &receipt.unit)?;
        if Identity::of(&group)? != receipt.identity {
            return Err(Error::CgroupMismatch);
        }
        *retained = Some(Scope {
            creator: std::process::id(),
            group,
            identity: receipt.identity,
            unit: receipt.unit,
            role,
            domains: self.clone(),
            _inventory: None,
            population: None,
        });
        let scope = retained.as_mut().ok_or(Error::CgroupMismatch)?;
        scope._inventory = Some(super::inventory::Registration::owned(&[scope
            .group
            .as_fd()])?);
        scope.verify(child)?;
        scope.capture_population(child)
    }
}
/// Exact retained scope population, never a cleanup/reuse capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScopePopulation {
    Populated,
    LiveEmpty,
    RemovedOriginal,
}
#[derive(Debug, PartialEq, Eq)]
enum OriginalPopulation {
    Live(ScopePopulation),
    Offline,
}
#[cfg(test)]
struct PopulationTrace {
    scope: u8,
    group: Identity,
    phase: &'static str,
    values: std::collections::BTreeMap<String, serde_json::Value>,
    success: bool,
}
#[cfg(test)]
thread_local! {
    static POPULATION_TRACE: std::cell::RefCell<Option<PopulationTrace>> = const { std::cell::RefCell::new(None) };
    static POPULATION_TRACE_COUNT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
struct PopulationTraceGuard {
    active: bool,
}
#[cfg(test)]
impl PopulationTraceGuard {
    fn new(scope: &Scope) -> Self {
        // A copied foreign Scope must fail its original creator predicate without
        // touching diagnostic TLS or emitting from a confined child.
        if scope.creator != std::process::id() {
            return Self { active: false };
        }
        POPULATION_TRACE.with(|trace| {
            *trace.borrow_mut() = Some(PopulationTrace {
                scope: match scope.role {
                    Role::Guard => 3,
                    Role::ExpiryHost => 0,
                    Role::ExpiryTransport => 1,
                    Role::ExpiryData => 2,
                },
                group: scope.identity,
                phase: "begin",
                values: Default::default(),
                success: false,
            })
        });
        Self { active: true }
    }
    fn success(&self) {
        if !self.active {
            return;
        }
        POPULATION_TRACE.with(|trace| {
            if let Some(trace) = trace.borrow_mut().as_mut() {
                trace.success = true;
            }
        });
    }
}
#[cfg(test)]
impl Drop for PopulationTraceGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let trace = POPULATION_TRACE.with(|trace| trace.borrow_mut().take());
        if let Some(trace) = trace
            && !trace.success
            && POPULATION_TRACE_COUNT.with(|count| {
                let before = count.get();
                count.set(before.saturating_add(1));
                before < 4
            })
        {
            eprintln!(
                "LAB_SCOPE_POPULATION_FAILURE {}",
                serde_json::json!({"scope":trace.scope,"group":trace.group,"phase":trace.phase,"observations":trace.values})
            );
        }
    }
}
#[cfg(test)]
fn population_phase(phase: &'static str) {
    POPULATION_TRACE.with(|trace| {
        if let Some(trace) = trace.borrow_mut().as_mut() {
            trace.phase = phase;
        }
    });
}
#[cfg(test)]
fn population_value(name: &'static str, value: impl Into<serde_json::Value>) {
    POPULATION_TRACE.with(|trace| {
        if let Some(trace) = trace.borrow_mut().as_mut()
            && trace.values.len() < 48
        {
            trace
                .values
                .insert(format!("{}:{name}", trace.phase), value.into());
        }
    });
}
#[cfg(test)]
fn population_error(error: rustix::io::Errno) {
    population_value("errno", error.raw_os_error());
}
fn original_population(
    events: std::result::Result<String, rustix::io::Errno>,
    procs: std::result::Result<String, rustix::io::Errno>,
) -> Result<OriginalPopulation> {
    match (events, procs) {
        (Ok(events), Ok(procs)) => {
            let values: Vec<_> = events
                .lines()
                .filter_map(|s| s.strip_prefix("populated "))
                .collect();
            match values.as_slice() {
                ["0"] if procs.is_empty() => {
                    Ok(OriginalPopulation::Live(ScopePopulation::LiveEmpty))
                }
                ["1"] => Ok(OriginalPopulation::Live(ScopePopulation::Populated)),
                _ => Err(Error::CgroupMismatch),
            }
        }
        (Err(rustix::io::Errno::NODEV), Err(rustix::io::Errno::NODEV)) => {
            Ok(OriginalPopulation::Offline)
        }
        _ => Err(Error::CgroupMismatch),
    }
}
fn require_absent(value: std::result::Result<OwnedFd, rustix::io::Errno>) -> Result<()> {
    #[cfg(test)]
    population_value(
        "open_errno",
        value.as_ref().err().map(|error| error.raw_os_error()),
    );
    match value {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        _ => Err(Error::CgroupMismatch),
    }
}
fn require_fd_target(fd: &OwnedFd, expected: &str) -> Result<()> {
    let target =
        fs::readlink(format!("/proc/self/fd/{}", fd.as_raw_fd()), Vec::new()).map_err(|error| {
            #[cfg(test)]
            population_error(error);
            #[cfg(not(test))]
            let _ = error;
            Error::CgroupMismatch
        })?;
    #[cfg(test)]
    {
        population_value("target_matches", target.as_bytes() == expected.as_bytes());
        let live = expected.strip_suffix(" (deleted)").unwrap_or(expected);
        population_value(
            "target_matches_generated_live",
            target.as_bytes() == live.as_bytes(),
        );
        population_value(
            "target_matches_generated_deleted",
            target.as_bytes() == format!("{live} (deleted)").as_bytes(),
        );
    }
    if target.as_bytes() != expected.as_bytes() {
        return Err(Error::CgroupMismatch);
    }
    Ok(())
}
/// Whether `RemovedOriginal` may be granted. Formerly a literal osrelease
/// allowlist (which refused this 6.18 host and current Debian/Arch kernels);
/// now behavioural evidence from `removal::probe`, run once per process in
/// the owner. Unprobed or failed probes keep refusing (fail closed).
fn removed_scope_contract() -> Result<bool> {
    Ok(matches!(removal::contract(), Some(Ok(()))))
}
#[derive(Default)]
struct PopulationPins {
    parent: Option<PopulationPin>,
    events: Option<PopulationPin>,
    procs: Option<PopulationPin>,
}
struct PopulationPin {
    fd: OwnedFd,
    identity: Option<Identity>,
    mode: Option<u32>,
    inventory: Option<super::inventory::Registration>,
}
impl PopulationPin {
    fn capture(slot: &mut Option<Self>, fd: OwnedFd) -> Result<()> {
        if slot.is_some() {
            return Err(Error::CgroupMismatch);
        }
        *slot = Some(Self {
            fd,
            identity: None,
            mode: None,
            inventory: None,
        });
        let pin = slot.as_mut().ok_or(Error::CgroupMismatch)?;
        pin.inventory = Some(super::inventory::Registration::owned(&[pin.fd.as_fd()])?);
        pin.identity = Some(Identity::of(&pin.fd)?);
        pin.mode = Some(
            fs::fstat(&pin.fd)
                .map_err(|_| Error::CgroupMismatch)?
                .st_mode,
        );
        Ok(())
    }
    fn verify(&self, directory: bool) -> Result<()> {
        let stat = fs::fstat(&self.fd).map_err(|error| {
            #[cfg(test)]
            population_error(error);
            #[cfg(not(test))]
            let _ = error;
            Error::CgroupMismatch
        })?;
        #[cfg(test)]
        {
            population_value(
                "stored_identity_matches",
                self.identity
                    == Some(Identity {
                        dev: stat.st_dev,
                        ino: stat.st_ino,
                    }),
            );
            population_value("stored_mode_matches", self.mode == Some(stat.st_mode));
        }
        if !self.inventory.as_ref().is_some_and(|i| {
            let present = i.contains(self.fd.as_fd());
            #[cfg(test)]
            population_value("token_native_matches", present);
            present
        }) || Some(Identity::of(&self.fd)?) != self.identity
            || Some(stat.st_mode) != self.mode
            || fs::fstatfs(&self.fd)
                .inspect(|value| {
                    #[cfg(test)]
                    population_value("fstype", value.f_type as u64);
                    #[cfg(not(test))]
                    let _ = value;
                })
                .map_err(|error| {
                    #[cfg(test)]
                    population_error(error);
                    #[cfg(not(test))]
                    let _ = error;
                    Error::CgroupMismatch
                })?
                .f_type as u64
                != 0x63677270
            || stat.st_uid != 0
            || stat.st_gid != 0
            || stat.st_mode & 0o022 != 0
            || FileType::from_raw_mode(stat.st_mode)
                != if directory {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                }
        {
            return Err(Error::CgroupMismatch);
        }
        Ok(())
    }
}
impl PopulationPins {
    fn verify(&self, base: &str, group: Identity) -> Result<()> {
        let parent = self.parent.as_ref().ok_or(Error::CgroupMismatch)?;
        #[cfg(test)]
        population_phase("parent_pin");
        parent.verify(true)?;
        #[cfg(test)]
        population_phase("parent_current");
        if Some(Identity::of(group_parent(base)?)?) != parent.identity {
            return Err(Error::CgroupMismatch);
        }
        let events = self.events.as_ref().ok_or(Error::CgroupMismatch)?;
        let procs = self.procs.as_ref().ok_or(Error::CgroupMismatch)?;
        #[cfg(test)]
        population_phase("events_pin");
        events.verify(false)?;
        #[cfg(test)]
        population_phase("procs_pin");
        procs.verify(false)?;
        #[cfg(test)]
        population_phase("pin_relationships");
        let identities = [parent.identity, events.identity, procs.identity];
        if identities
            .iter()
            .any(|id| id.is_none_or(|id| id.dev != group.dev || id == group))
            || events.identity == procs.identity
        {
            return Err(Error::CgroupMismatch);
        }
        Ok(())
    }
    fn require_targets(&self, base: &str, unit: &str, removed: bool) -> Result<()> {
        #[cfg(test)]
        {
            population_phase("parent_target");
            population_value("removed", removed);
        }
        require_fd_target(
            &self.parent.as_ref().ok_or(Error::CgroupMismatch)?.fd,
            &format!("/sys/fs/cgroup/{base}"),
        )?;
        let suffix = if removed { " (deleted)" } else { "" };
        for (pin, name) in [
            (&self.events, "cgroup.events"),
            (&self.procs, "cgroup.procs"),
        ] {
            #[cfg(test)]
            population_phase(if name == "cgroup.events" {
                "events_target"
            } else {
                "procs_target"
            });
            require_fd_target(
                &pin.as_ref().ok_or(Error::CgroupMismatch)?.fd,
                &format!("/sys/fs/cgroup/{base}/{unit}/{name}{suffix}"),
            )?;
        }
        Ok(())
    }
}
fn read_population(
    pin: &PopulationPin,
    limit: usize,
) -> std::result::Result<String, rustix::io::Errno> {
    let mut bytes = vec![0; limit + 1];
    let n = rustix::io::pread(&pin.fd, &mut bytes, 0).inspect_err(|error| {
        #[cfg(test)]
        population_value(
            if limit == 4096 {
                "events_pread_errno"
            } else {
                "procs_pread_errno"
            },
            error.raw_os_error(),
        );
        #[cfg(not(test))]
        let _ = error;
    })?;
    #[cfg(test)]
    {
        population_value(
            if limit == 4096 {
                "events_pread_len"
            } else {
                "procs_pread_len"
            },
            n as u64,
        );
        population_value(
            if limit == 4096 {
                "events_pread_errno"
            } else {
                "procs_pread_errno"
            },
            0,
        );
    }
    if n > limit {
        return Err(rustix::io::Errno::OVERFLOW);
    }
    bytes.truncate(n);
    String::from_utf8(bytes).map_err(|_| rustix::io::Errno::ILSEQ)
}
fn group_parent(base: &str) -> Result<OwnedFd> {
    let root = fs::open(
        "/sys/fs/cgroup",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::CgroupMismatch)?;
    fs::openat2(
        root,
        base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        fs::ResolveFlags::BENEATH | fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| Error::CgroupMismatch)
}
/// The complete removed-original proof for a pinned group whose first
/// population pair already read NODEV. Shared verbatim by `Scope::population`
/// and the behavioural `removal::probe`, so the probe exercises exactly the
/// semantics the scope code relies on. `recheck` re-verifies the caller's pins.
fn offline_original(
    group: &OwnedFd,
    pins: &PopulationPins,
    base: &str,
    unit: &str,
    recheck: impl Fn() -> Result<()>,
) -> Result<()> {
    let parent = pins.parent.as_ref().ok_or(Error::CgroupMismatch)?;
    let events = pins.events.as_ref().ok_or(Error::CgroupMismatch)?;
    let procs = pins.procs.as_ref().ok_or(Error::CgroupMismatch)?;
    for name in ["cgroup.events", "cgroup.procs"] {
        #[cfg(test)]
        population_phase(if name == "cgroup.events" {
            "offline_events_open"
        } else {
            "offline_procs_open"
        });
        require_absent(fs::openat(
            group,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ))?;
    }
    // On the characterized Debian kernfs, retained file dentries
    // can keep their live spelling after both original reads return
    // NODEV. Revalidate BOTH children through the original directory
    // before requiring their deleted targets. All original-object
    // predicates, including the second NODEV pair, remain required.
    pins.require_targets(base, unit, true)?;
    #[cfg(test)]
    population_phase("offline_name_absence");
    require_absent(fs::openat(
        &parent.fd,
        unit,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ))?;
    let expected = format!("/sys/fs/cgroup/{base}/{unit} (deleted)");
    #[cfg(test)]
    population_phase("offline_group_target");
    require_fd_target(group, &expected)?;
    // Re-read BOTH original files at offset zero after the directory
    // checks. EOF, missing new opens, or names alone cannot grant it.
    #[cfg(test)]
    population_phase("second_population_pair");
    if !matches!(
        original_population(read_population(events, 4096), read_population(procs, 65536))?,
        OriginalPopulation::Offline
    ) {
        return Err(Error::CgroupMismatch);
    }
    #[cfg(test)]
    population_phase("offline_group_recheck");
    recheck()?;
    pins.require_targets(base, unit, true)?;
    #[cfg(test)]
    population_phase("offline_final_group_target");
    require_fd_target(group, &expected)?;
    #[cfg(test)]
    population_phase("offline_final_name_absence");
    require_absent(fs::openat(
        &parent.fd,
        unit,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ))
}
pub(super) struct Scope {
    creator: u32,
    group: OwnedFd,
    identity: Identity,
    unit: String,
    role: Role,
    domains: Domains,
    _inventory: Option<super::inventory::Registration>,
    population: Option<PopulationPins>,
}
impl Scope {
    /// No-live-userspace observation only. Root actual waitpid, producer, expiry,
    /// journal and canonical retirement are independent requirements.
    pub(super) fn population(&self) -> Result<ScopePopulation> {
        #[cfg(test)]
        let trace = PopulationTraceGuard::new(self);
        #[cfg(test)]
        if trace.active {
            population_phase("group_pin");
        }
        self.require_pin()?;
        let base = self.domains.scope_parent();
        let pins = self.population.as_ref().ok_or(Error::CgroupMismatch)?;
        pins.verify(&base, self.identity)?;
        let events = pins.events.as_ref().ok_or(Error::CgroupMismatch)?;
        let procs = pins.procs.as_ref().ok_or(Error::CgroupMismatch)?;
        #[cfg(test)]
        population_phase("first_population_pair");
        let observed =
            original_population(read_population(events, 4096), read_population(procs, 65536))?;
        match observed {
            OriginalPopulation::Live(value) => {
                // A same-name replacement is never an original object's proof.
                #[cfg(test)]
                {
                    population_phase("live_name");
                    population_value("population", format!("{value:?}"));
                }
                if Identity::of(group(&base, &self.unit)?)? != self.identity {
                    return Err(Error::CgroupMismatch);
                }
                pins.require_targets(&base, &self.unit, false)?;
                #[cfg(test)]
                population_phase("live_group_recheck");
                self.require_pin()?;
                pins.verify(&base, self.identity)?;
                #[cfg(test)]
                trace.success();
                Ok(value)
            }
            OriginalPopulation::Offline => {
                #[cfg(test)]
                population_phase("offline_contract");
                if !removed_scope_contract()? {
                    return Err(Error::UnsupportedPlatform);
                }
                offline_original(&self.group, pins, &base, &self.unit, || {
                    self.require_pin()?;
                    pins.verify(&base, self.identity)
                })?;
                #[cfg(test)]
                trace.success();
                Ok(ScopePopulation::RemovedOriginal)
            }
        }
    }
    pub(super) fn quiescent(&self) -> Result<bool> {
        Ok(matches!(
            self.population()?,
            ScopePopulation::LiveEmpty | ScopePopulation::RemovedOriginal
        ))
    }
    fn capture_population(&mut self, child: &super::kernel::Survivor) -> Result<()> {
        self.verify(child)?;
        if self.population.is_some() {
            return Err(Error::CgroupMismatch);
        }
        // Store partial captures before fallible registration/verification. The
        // surrounding constructor retains this Scope on every failure.
        self.population = Some(PopulationPins::default());
        let base = self.domains.scope_parent();
        let pins = self.population.as_mut().ok_or(Error::CgroupMismatch)?;
        PopulationPin::capture(&mut pins.parent, group_parent(&base)?)?;
        for (slot, name) in [
            (&mut pins.events, "cgroup.events"),
            (&mut pins.procs, "cgroup.procs"),
        ] {
            let fd = fs::openat(
                &self.group,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|_| Error::CgroupMismatch)?;
            PopulationPin::capture(slot, fd)?;
        }
        pins.verify(&base, self.identity)?;
        pins.require_targets(&base, &self.unit, false)?;
        self.verify(child)
    }
    fn require_pin(&self) -> Result<()> {
        if self.creator != std::process::id()
            || !self._inventory.as_ref().is_some_and(|i| {
                let present = i.contains(self.group.as_fd());
                #[cfg(test)]
                population_value("token_native_matches", present);
                present
            })
            || Identity::of(&self.group)? != self.identity
            || fs::fstatfs(&self.group)
                .map_err(|_| Error::CgroupMismatch)?
                .f_type as u64
                != 0x63677270
        {
            return Err(Error::CgroupMismatch);
        }
        let stat = fs::fstat(&self.group).map_err(|_| Error::CgroupMismatch)?;
        if stat.st_uid != 0
            || stat.st_gid != 0
            || stat.st_mode & 0o022 != 0
            || FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        {
            return Err(Error::CgroupMismatch);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn lab_require_inert(&self) -> Result<()> {
        self._inventory
            .as_ref()
            .ok_or(Error::DescriptorInventory)?
            .lab_require_inert()
    }
    pub(super) fn retained_identity(&self) -> Result<Identity> {
        self.require_pin()?;
        Ok(self.identity)
    }
    pub(super) fn retained_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.group.as_fd()
    }
    pub(super) fn registered(&self) -> bool {
        self._inventory.is_some()
    }
    pub(super) fn receipt(&self) -> PlacementReceipt {
        PlacementReceipt {
            identity: self.identity,
            unit: self.unit.clone(),
        }
    }
    pub fn verify(&self, child: &super::kernel::Survivor) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        child.require_live()?;
        if Identity::of(&self.group)? != self.identity
            || Identity::of(group(&self.domains.scope_parent(), &self.unit)?)? != self.identity
        {
            return Err(Error::CgroupMismatch);
        }
        let fd = fs::openat(
            &self.group,
            "cgroup.procs",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| Error::CgroupMismatch)?;
        let mut members = String::new();
        File::from(fd)
            .take(65537)
            .read_to_string(&mut members)
            .map_err(|_| Error::CgroupMismatch)?;
        let current = std::fs::read_to_string(format!("/proc/{}/cgroup", child.pid()))
            .map_err(|_| Error::CgroupMismatch)?;
        self.domains
            .membership(self.role, child.pid(), &current, &members)?;
        child.require_live()
    }
}
fn group(base: &str, unit: &str) -> Result<OwnedFd> {
    let root = fs::open(
        "/sys/fs/cgroup",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| {
        #[cfg(test)]
        population_error(error);
        #[cfg(not(test))]
        let _ = error;
        Error::CgroupMismatch
    })?;
    if fs::fstatfs(&root)
        .map_err(|error| {
            #[cfg(test)]
            population_error(error);
            #[cfg(not(test))]
            let _ = error;
            Error::CgroupMismatch
        })?
        .f_type as u64
        != 0x63677270
    {
        return Err(Error::CgroupMismatch);
    }
    let group = fs::openat2(
        root,
        format!("{base}/{unit}"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        fs::ResolveFlags::BENEATH | fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|error| {
        #[cfg(test)]
        population_error(error);
        #[cfg(not(test))]
        let _ = error;
        Error::CgroupMismatch
    })?;
    let stat = fs::fstat(&group).map_err(|error| {
        #[cfg(test)]
        population_error(error);
        #[cfg(not(test))]
        let _ = error;
        Error::CgroupMismatch
    })?;
    if stat.st_uid != 0
        || stat.st_gid != 0
        || stat.st_mode & 0o022 != 0
        || FileType::from_raw_mode(stat.st_mode) != FileType::Directory
    {
        return Err(Error::CgroupMismatch);
    }
    Ok(group)
}

#[cfg(test)]
pub(super) fn lab_descriptor() -> Result<String> {
    let (spec, _) = super::tests::fixture();
    let domains = Domains::new(&spec, &"a".repeat(64))?;
    serde_json::to_string(&serde_json::json!({"owner_unit": domains.owner_unit(), "guard_role": "lifecycle_scope", "component_only": true})).map_err(|_| Error::InvalidSpec)
}
#[cfg(test)]
pub(super) fn lab_run() -> Result<()> {
    use rustix::net::{self, RecvFlags};
    let bytes = vprouter_linux::storage::read(
        std::path::Path::new("/var/lib/vprouter-v2-lab/owner-domain-nonce"),
        vprouter_linux::storage::Kind::SecretFile,
        64,
    )
    .map_err(|_| Error::LabRequired)?;
    let lifecycle = std::str::from_utf8(&bytes).map_err(|_| Error::LabRequired)?;
    let (spec, _) = super::tests::fixture();
    let domains = Domains::new(&spec, lifecycle)?;
    domains.verify_owner()?;
    let child_domains = domains.clone();
    let child = super::kernel::spawn_owned_guard(
        &domains,
        super::inventory::GuardInputs::for_domains(&domains)?,
        |channel| {
            child_domains.verify_guard()?;
            net::send(channel, b"gated", net::SendFlags::NOSIGNAL)
                .map_err(|_| Error::DescriptorPolicy)?;
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        },
    )?;
    let end = std::time::Instant::now() + Duration::from_secs(3);
    let mut ready = [0; 6];
    loop {
        if std::time::Instant::now() >= end {
            return Err(Error::Deadline);
        }
        match net::recv(
            &child.channel,
            &mut ready,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        ) {
            Ok((5, 5)) if &ready[..5] == b"gated" => break,
            Err(rustix::io::Errno::AGAIN) => std::thread::sleep(Duration::from_millis(5)),
            _ => return Err(Error::DescriptorPolicy),
        }
    }
    let start = child.child.lab_stop_and_witness()?;
    child.child.lab_require_stopped(start)?;
    let pid = child.child.pid();
    println!(
        "{}",
        serde_json::json!({"case":"actual_authenticated_system_bus_pid1_exact_guard_sibling_scope_gated_release_and_stopped_witness", "guard_pid":pid,"guard_start":start,"owner_unit":domains.owner_unit(),"guard_unit":domains.unit(Role::Guard),"component_only":true})
    );
    child.child.lab_signal(libc::SIGKILL)?;
    child.child.lab_wait_killed()?;
    super::process::single_threaded()?;
    super::inventory::verify()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_population_requires_complete_native_pair_and_exact_live_shape() {
        use rustix::io::Errno;
        let text = |s: &str| Ok(s.to_owned());
        assert_eq!(
            original_population(text("populated 0\nfrozen 0\n"), text("")),
            Ok(OriginalPopulation::Live(ScopePopulation::LiveEmpty))
        );
        assert_eq!(
            original_population(text("populated 1\n"), text("123\n")),
            Ok(OriginalPopulation::Live(ScopePopulation::Populated))
        );
        assert_eq!(
            original_population(Err(Errno::NODEV), Err(Errno::NODEV)),
            Ok(OriginalPopulation::Offline)
        );
        for (events, procs) in [
            (text(""), text("")), // EOF is not a kernel offline observation.
            (text("populated 0\n"), text("123\n")),
            (text("populated 0\npopulated 0\n"), text("")),
            (text("populated 2\n"), text("")),
            (Err(Errno::NODEV), text("")),
            (text("populated 0\n"), Err(Errno::NODEV)),
            (Err(Errno::NOENT), Err(Errno::NOENT)),
            (Err(Errno::IO), Err(Errno::NODEV)),
        ] {
            assert_eq!(
                original_population(events, procs),
                Err(Error::CgroupMismatch)
            );
        }
    }
    #[test]
    fn ordinary_deleted_files_and_forged_names_cannot_supply_scope_population_pins() {
        let directory =
            std::env::temp_dir().join(format!("vprouter-scope-population-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("cgroup.events");
        std::fs::write(&file, "populated 0\n").unwrap();
        let fd = fs::open(&file, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let mut pin = None;
        PopulationPin::capture(&mut pin, fd).unwrap();
        let pin = pin.unwrap();
        assert!(pin.verify(false).is_err());
        std::fs::remove_file(&file).unwrap();
        assert!(pin.verify(false).is_err());
        assert!(
            require_fd_target(
                &pin.fd,
                "/sys/fs/cgroup/system.slice/fake.scope/cgroup.events (deleted)"
            )
            .is_err()
        );
        std::fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn owner_identity_is_deployment_stable_while_guard_binding_changes_generation() {
        let (mut spec, _) = super::super::tests::fixture();
        let before = Domains::new(&spec, &"a".repeat(64)).unwrap();
        spec.generation += 1;
        spec.allocation.generation += 1;
        let next = Domains::new(&spec, &"b".repeat(64)).unwrap();
        assert_eq!(
            before.owner_unit(),
            next.owner_unit(),
            "generation transition cannot restart healthy guards' owner"
        );
        assert_ne!(before.allocation(), next.allocation());
        assert_ne!(before.unit(Role::Guard), next.unit(Role::Guard));
    }
    #[test]
    fn role_scopes_bind_exact_allocation_lifecycle_pid_and_exclude_sibling_kill_domains() {
        let (spec, _) = super::super::tests::fixture();
        let domains = Domains::new(&spec, &"a".repeat(64)).unwrap();
        let later = Domains::new(&spec, &"b".repeat(64)).unwrap();
        let mut paths = std::collections::HashSet::new();
        for role in [
            Role::Guard,
            Role::ExpiryHost,
            Role::ExpiryTransport,
            Role::ExpiryData,
        ] {
            let path = format!("0::/system.slice/{}\n", domains.unit(role));
            assert!(paths.insert(path.clone()));
            assert_eq!(domains.membership(role, 123, &path, "123\n"), Ok(()));
            for foreign in [
                format!("0::/system.slice/{}\n", domains.owner_unit()),
                format!("0::/system.slice/{}\n", later.unit(role)),
                path.trim_end().to_owned() + "/child\n",
                path.clone() + &path,
                path.replace("system.slice", "user.slice"),
            ] {
                assert_eq!(
                    domains.membership(role, 123, &foreign, "123\n"),
                    Err(Error::CgroupMismatch)
                );
            }
            for members in ["", "124\n", "123\n124\n", "123\n123\n", "0123\n"] {
                assert_eq!(
                    domains.membership(role, 123, &path, members),
                    Err(Error::CgroupMismatch)
                );
            }
        }
        assert_eq!(paths.len(), 4);
    }
}
