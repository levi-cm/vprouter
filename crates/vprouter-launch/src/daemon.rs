#![forbid(unsafe_code)]
//! Private, revocable actual-daemon identity. Setup acknowledgements, arbitrary
//! snapshots and PID numbers cannot construct this authority or readiness.
use super::{
    Admission, Error, Result, inventory, kernel,
    owned::{Identity, OwnedNamespaces, Transaction},
    producer::ProducerGroup,
    programs::{ReviewedBundle, Role},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, Mode, OFlags},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    time::{Duration, Instant},
};
const RD: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
fn read(root: impl AsFd, path: &str, limit: usize) -> Result<String> {
    let fd = fs::openat(root, path, RD, Mode::empty()).map_err(|_| Error::PlacementFailed)?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::PlacementFailed)?;
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| Error::PlacementFailed)
}
fn alive(fd: impl AsFd) -> Result<()> {
    let mut descriptors = [PollFd::new(&fd, PollFlags::IN)];
    if poll(
        &mut descriptors,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| Error::PlacementFailed)?
        != 0
    {
        return Err(Error::PlacementFailed);
    }
    Ok(())
}
fn parent(status: &str) -> Result<u32> {
    let mut fields = status.lines().filter_map(|line| line.strip_prefix("PPid:"));
    let value = fields
        .next()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|p| *p > 0)
        .ok_or(Error::PlacementFailed)?;
    if fields.next().is_some() {
        return Err(Error::PlacementFailed);
    }
    Ok(value)
}
fn daemon_credentials(status: &str) -> Result<()> {
    let field = |key: &str| {
        let mut fields = status.lines().filter_map(|line| line.strip_prefix(key));
        let value = fields.next().ok_or(Error::CapabilityPolicy)?.trim();
        if fields.next().is_some() {
            return Err(Error::CapabilityPolicy);
        }
        Ok(value)
    };
    for key in ["Uid:", "Gid:"] {
        if field(key)?.split_whitespace().collect::<Vec<_>>() != ["65534"; 4] {
            return Err(Error::CapabilityPolicy);
        }
    }
    if !field("Groups:")?.is_empty() || field("NoNewPrivs:")? != "1" || field("Seccomp:")? != "2" {
        return Err(Error::CapabilityPolicy);
    }
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        if u64::from_str_radix(field(key)?, 16).ok() != Some(1 << 12) {
            return Err(Error::CapabilityPolicy);
        }
    }
    Ok(())
}
/// Connect to a unix socket through the `/proc/self/fd` alias of a descriptor
/// we have already measured, never through the path we measured it at.
///
/// The daemon owns its own writable `/state` as uid 65534, so between an
/// `openat` and a `connect` by name it could replace `tailscaled.sock` with
/// anything. Connecting to `/proc/self/fd/<n>` connects to THAT inode, so the
/// endpoint cannot be swapped under us, and the socket we measured is the
/// socket we reach. (`actual.rs` `connect_pinned_socket` does the same for the
/// O3 pid hint; that one keeps nothing, this one keeps the stream.)
///
/// Nonblocking throughout, under the caller's deadline: a parked ladder is
/// serviced from a guard tick and must never block one.
fn connect_measured(socket: impl AsFd, end: Instant) -> Result<OwnedFd> {
    use rustix::net;
    if Instant::now() >= end {
        return Err(Error::Deadline);
    }
    let stream = net::socket_with(
        net::AddressFamily::UNIX,
        net::SocketType::STREAM,
        net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| Error::DescriptorPolicy)?;
    let address = net::SocketAddrUnix::new(format!("/proc/self/fd/{}", socket.as_fd().as_raw_fd()))
        .map_err(|_| Error::DescriptorPolicy)?;
    match net::connect(&stream, &address) {
        Ok(()) => {}
        Err(rustix::io::Errno::INPROGRESS) => {
            let mut descriptors = [PollFd::new(&stream, PollFlags::OUT)];
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero()
                || poll(
                    &mut descriptors,
                    Some(&Timespec::try_from(remaining).map_err(|_| Error::Deadline)?),
                )
                .map_err(|_| Error::DescriptorPolicy)?
                    == 0
            {
                return Err(Error::Deadline);
            }
            // A zero `SO_ERROR` only means something after the socket polled
            // writable: on UNIX, EAGAIN means no connection was even started.
            net::sockopt::socket_error(&stream)
                .map_err(|_| Error::DescriptorPolicy)?
                .map_err(|_| Error::DescriptorPolicy)?;
        }
        Err(_) => return Err(Error::DescriptorPolicy),
    }
    if Instant::now() >= end {
        return Err(Error::Deadline);
    }
    Ok(stream)
}

pub(super) struct Process {
    proc: OwnedFd,
    pidfd: OwnedFd,
    pid: u32,
    start: u64,
    parent: u32,
}
impl Process {
    pub(super) fn open(pid: u32) -> Result<Self> {
        let pidfd = pidfd_open(
            Pid::from_raw(pid as i32).ok_or(Error::PlacementFailed)?,
            PidfdFlags::NONBLOCK,
        )
        .map_err(|_| Error::PlacementFailed)?;
        alive(&pidfd)?;
        let proc = fs::openat(
            fs::CWD,
            format!("/proc/{pid}"),
            RD | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| Error::PlacementFailed)?;
        if fs::fstatfs(&proc)
            .map_err(|_| Error::PlacementFailed)?
            .f_type as u64
            != 0x9fa0
        {
            return Err(Error::PlacementFailed);
        }
        let start = super::process::stat_start(&read(&proc, "stat", 65536)?, pid)?;
        let result = Self {
            parent: parent(&read(&proc, "status", 16384)?)?,
            proc,
            pidfd,
            pid,
            start,
        };
        result.verify()?;
        Ok(result)
    }
    pub(super) fn exited(&self) -> Result<bool> {
        let mut fds = [PollFd::new(&self.pidfd, PollFlags::IN)];
        poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .map_err(|_| Error::ProcessUnavailable)?;
        Ok(fds[0].revents().intersects(PollFlags::IN))
    }
    pub(super) fn verify(&self) -> Result<()> {
        alive(&self.pidfd)?;
        if super::process::stat_start(&read(&self.proc, "stat", 65536)?, self.pid)? != self.start
            || parent(&read(&self.proc, "status", 16384)?)? != self.parent
            || !super::process::initial_map(&read(&self.proc, "uid_map", 4096)?)
            || !super::process::initial_map(&read(&self.proc, "gid_map", 4096)?)
        {
            return Err(Error::PlacementFailed);
        }
        alive(&self.pidfd)
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    pub(super) fn start(&self) -> u64 {
        self.start
    }
    pub(super) fn parent(&self) -> u32 {
        self.parent
    }
    pub(super) fn proc(&self) -> std::os::fd::BorrowedFd<'_> {
        self.proc.as_fd()
    }
    pub(super) fn fds(&self) -> [std::os::fd::BorrowedFd<'_>; 2] {
        [self.proc.as_fd(), self.pidfd.as_fd()]
    }
    pub(super) fn inspector_role(&self) -> Result<()> {
        self.verify()?;
        let status = read(&self.proc, "status", 16384)?;
        for key in ["Uid:", "Gid:"] {
            let values: Vec<_> = status
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .collect();
            if values.len() != 1 || values[0].split_whitespace().collect::<Vec<_>>() != ["0"; 4] {
                return Err(Error::CapabilityPolicy);
            }
        }
        let groups: Vec<_> = status
            .lines()
            .filter_map(|line| line.strip_prefix("Groups:"))
            .collect();
        if groups.len() != 1
            || !groups[0].trim().is_empty()
            || read(&self.proc, "attr/current", 128)?.trim() != "unconfined"
        {
            return Err(Error::CapabilityPolicy);
        }
        for (key, expected) in [
            ("CapInh:", 0),
            ("CapPrm:", (1 << 2) | (1 << 19)),
            ("CapEff:", (1 << 2) | (1 << 19)),
            ("CapBnd:", (1 << 2) | (1 << 19)),
            ("CapAmb:", 0),
        ] {
            let values: Vec<_> = status
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .collect();
            if values.len() != 1 || u64::from_str_radix(values[0].trim(), 16).ok() != Some(expected)
            {
                return Err(Error::CapabilityPolicy);
            }
        }
        for (key, expected) in [("NoNewPrivs:", "1"), ("Seccomp:", "2"), ("Threads:", "1")] {
            if status
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .collect::<Vec<_>>()
                .as_slice()
                != [format!("\t{expected}")]
            {
                return Err(Error::CapabilityPolicy);
            }
        }
        self.verify()
    }
    pub(super) fn same(&self, other: &Self) -> Result<()> {
        self.verify()?;
        other.verify()?;
        if self.pid != other.pid || self.start != other.start {
            return Err(Error::ProcessChanged);
        }
        Ok(())
    }
    fn namespace(&self, name: &str) -> Result<OwnedFd> {
        fs::openat(
            &self.proc,
            format!("ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::NamespaceMismatch)
    }
}
/// Explicit local or opaque owner peer authority. A remote token never carries
/// a cached native verdict: every verification sends a fresh authenticated job.
pub(super) struct LiveDaemon<'g> {
    state: DaemonState,
    rebound_pin: Option<Box<LocalDaemon>>,
    pid: u32,
    bootstrap_digest: String,
    bundle_digest: String,
    admission: &'g Admission,
    transaction: &'g Transaction,
    owned: &'g OwnedNamespaces,
    producer: &'g ProducerGroup,
    shape: Option<super::audit::Shape>,
    revoked: bool,
}
enum DaemonState {
    Local(LocalDaemon),
    Remote {
        token: super::inspection::Token,
        client: super::owner::JournalClient,
    },
}
struct LocalDaemon {
    native: NativeDaemon,
    guard: LocalGuard,
}
/// The local verifier retains its creator independently of the daemon chain.
/// Keep the exact registration with both native pins until this owner drops.
struct LocalGuard {
    _inventory: inventory::Registration,
    process: Process,
}
impl LocalGuard {
    fn current() -> Result<Self> {
        let process = Process::open(std::process::id())?;
        let inventory = inventory::Registration::owned(&process.fds())?;
        Ok(Self {
            _inventory: inventory,
            process,
        })
    }
}

#[cfg(test)]
pub(super) fn lab_local_guard_inventory() -> Result<()> {
    use std::os::fd::AsRawFd;
    super::process::single_threaded()?;
    inventory::verify()?;
    let guard = LocalGuard::current()?;
    let reused_number = guard.process.pidfd.as_raw_fd();
    guard.process.verify()?;
    inventory::verify()?;
    drop(guard);
    inventory::verify()?;
    let reuse = rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC)
        .map_err(|_| Error::DescriptorPolicy)?;
    if reuse.as_raw_fd() != reused_number {
        return Err(Error::DescriptorPolicy);
    }
    let registration = inventory::Registration::owned(&[reuse.as_fd()])?;
    inventory::verify()?;
    drop(registration);
    drop(reuse);
    inventory::verify()
}
impl<'g> LiveDaemon<'g> {
    #[cfg(test)]
    pub(super) fn lab_remote_token(&self) -> Result<super::inspection::Token> {
        match &self.state {
            DaemonState::Remote { token, .. } => Ok(*token),
            _ => Err(Error::OwnershipMismatch),
        }
    }
    pub(super) fn revoke(&mut self) {
        self.revoked = true;
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin(
        admission: &'g Admission,
        transaction: &'g Transaction,
        owned: &'g OwnedNamespaces,
        producer: &'g ProducerGroup,
        bundle: &ReviewedBundle,
        child: &kernel::Child,
        pid: u32,
        bootstrap_digest: &str,
        configuration_kind: kernel::DaemonConfiguration,
        rebound: bool,
    ) -> Result<Self> {
        child.require_live()?;
        transaction.revalidate(&admission.spec)?;
        producer.verify(transaction, &admission.spec)?;
        let pin_local = || -> Result<LocalDaemon> {
            let guard = LocalGuard::current()?;
            let root = Process::open(child.pid())?;
            let native = NativeDaemon::pin(
                admission,
                owned,
                producer,
                bundle,
                &root,
                &guard.process,
                pid,
                bootstrap_digest,
                configuration_kind,
            )?;
            Ok(LocalDaemon { native, guard })
        };
        let (state, rebound_pin) = match transaction.inspection_client(&admission.spec)? {
            Some(client) => {
                let token = client.inspect(super::inspection::Request::PinDaemon {
                    pid,
                    child: child.pid(),
                    bootstrap: bootstrap_digest.into(),
                })?;
                let local = rebound.then(pin_local).transpose()?.map(Box::new);
                (DaemonState::Remote { token, client }, local)
            }
            None if rebound => return Err(Error::OwnershipMismatch),
            None => (DaemonState::Local(pin_local()?), None),
        };
        child.require_live()?;
        Ok(Self {
            state,
            rebound_pin,
            pid,
            bootstrap_digest: bootstrap_digest.into(),
            bundle_digest: bundle.digest().into(),
            admission,
            transaction,
            owned,
            producer,
            shape: None,
            revoked: false,
        })
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    pub(super) fn bind_shape(&mut self, shape: super::audit::Shape) -> Result<()> {
        if self.revoked || self.shape.is_some() {
            self.revoke();
            return Err(Error::PlacementFailed);
        }
        self.shape = Some(shape);
        Ok(())
    }
    pub(super) fn shape(&self) -> Result<&super::audit::Shape> {
        if self.revoked {
            return Err(Error::PlacementFailed);
        }
        self.shape.as_ref().ok_or(Error::PlacementFailed)
    }
    /// Open and retain this daemon's own LocalAPI stream, once, for a ladder
    /// parked at `enrollment_required` (`running.rs` O3 park, integrator D2).
    ///
    /// The confined enrollment role is handed this CONNECTED stream and never
    /// a path, so nothing the daemon can write into its own writable `/state`
    /// can redirect the endpoint the role talks to. The whole daemon pin is
    /// re-proved first, and the stream is then bound to the pinned main
    /// process by `SO_PEERCRED`; after this every `verify` re-proves that
    /// binding too.
    pub(super) fn open_localapi(&mut self, bundle: &ReviewedBundle, end: Instant) -> Result<()> {
        self.revalidate(bundle)?;
        let result = self
            .native_mut()
            .and_then(|native| native.connect_localapi(end));
        if result.is_err() {
            self.revoked = true;
        }
        result
    }
    /// The retained LocalAPI stream. Borrowed, never duplicated out: the
    /// descriptor lives and dies with this pin.
    pub(super) fn localapi(&self) -> Result<BorrowedFd<'_>> {
        if self.revoked {
            return Err(Error::PlacementFailed);
        }
        self.native()?.localapi()
    }
    /// The daemon's DATA network namespace as pinned. `verify` proves on every
    /// call that this is still `OwnedNamespaces::data` AND still the namespace
    /// the daemon's main process is in, so handing it out borrows the pin
    /// instead of re-deriving the scope.
    pub(super) fn data_namespace(&self) -> Result<BorrowedFd<'_>> {
        if self.revoked {
            return Err(Error::PlacementFailed);
        }
        self.native()?.data_namespace()
    }
    /// Stop offering the LocalAPI: `running.rs`'s `withdraw_localapi` verb.
    ///
    /// Deliberately not gated on `revalidate` or on `revoked`: this closes a
    /// descriptor THIS process owns, and a stop must still be able to withdraw
    /// the offer of a daemon that has already stopped verifying. A remotely
    /// inspected daemon has no descriptor here to withdraw, which is reported
    /// as nothing withdrawn rather than as a withdrawal.
    pub(super) fn withdraw_localapi(&mut self) -> Result<bool> {
        match self.native_mut() {
            Ok(native) => native.withdraw_localapi(),
            Err(Error::OwnershipMismatch) => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// Ask tailscaled to stop and watch its pidfd: `running.rs`'s `stop_daemon`
    /// verb. `Ok(false)` means it outlived its TERM window.
    pub(super) fn stop_target(&mut self, end: Instant) -> Result<bool> {
        self.native()?.stop_target(end)
    }
    /// Has the pinned main process exited? The readback of `stop_daemon`.
    pub(super) fn target_exited(&self) -> Result<bool> {
        self.native()?.target_exited()
    }
    /// Measure `/state` before a stop, for the "state kept" readback.
    pub(super) fn state_directory(&self) -> Result<StateDirectory> {
        self.native()?.state_directory()
    }
    fn native(&self) -> Result<&NativeDaemon> {
        let pin = match &self.state {
            DaemonState::Local(pin) => pin,
            DaemonState::Remote { .. } => {
                self.rebound_pin.as_ref().ok_or(Error::OwnershipMismatch)?
            }
        };
        Ok(&pin.native)
    }
    fn native_mut(&mut self) -> Result<&mut NativeDaemon> {
        let pin = match &mut self.state {
            DaemonState::Local(pin) => pin,
            DaemonState::Remote { .. } => {
                self.rebound_pin.as_mut().ok_or(Error::OwnershipMismatch)?
            }
        };
        Ok(&mut pin.native)
    }
    pub(super) fn revalidate(&mut self, bundle: &ReviewedBundle) -> Result<()> {
        self.verify(bundle, &self.bootstrap_digest.clone())
    }
    pub(super) fn verify(&mut self, bundle: &ReviewedBundle, bootstrap_digest: &str) -> Result<()> {
        if self.revoked {
            return Err(Error::PlacementFailed);
        }
        let result = (|| {
            self.transaction.revalidate(&self.admission.spec)?;
            self.producer
                .verify(self.transaction, &self.admission.spec)?;
            self.owned.bind(&self.admission.spec)?;
            if bundle.digest() != self.bundle_digest || bootstrap_digest != self.bootstrap_digest {
                return Err(Error::ExecutableMismatch);
            }
            let verify_local = |pin: &LocalDaemon| {
                pin.native.verify(
                    self.admission,
                    self.owned,
                    self.producer,
                    bundle,
                    bootstrap_digest,
                    &pin.guard.process,
                )
            };
            match &self.state {
                DaemonState::Local(pin) => verify_local(pin),
                DaemonState::Remote { token, client } => {
                    client.inspect(super::inspection::Request::Reinspect { token: *token })?;
                    self.rebound_pin.as_deref().map_or(Ok(()), verify_local)
                }
            }
        })();
        if result.is_err() {
            self.revoked = true;
        }
        result
    }
}
/// Pure native verifier; it has no Transaction or Journal reference.
pub(super) struct NativeDaemon {
    _inventory: inventory::Registration,
    chain: Vec<Process>,
    namespaces: Vec<(&'static str, OwnedFd)>,
    executable: OwnedFd,
    root: OwnedFd,
    root_id: Identity,
    configuration: OwnedFd,
    configuration_id: Identity,
    configuration_kind: kernel::DaemonConfiguration,
    bundle_digest: String,
    bootstrap_digest: String,
    guard_pid: u32,
    guard_start: u64,
    /// Set once, by [`NativeDaemon::connect_localapi`], for a parked
    /// `Unenrolled` ladder. `verify` re-proves it whenever it is present.
    /// Boxed because only a parked ladder ever has one, and an enrolled
    /// `LiveDaemon` should not grow by its size for a field it never sets.
    localapi: Option<Box<LocalApi>>,
    /// Latched by [`NativeDaemon::withdraw_localapi`]: once this pin has
    /// stopped offering its LocalAPI it never offers one again, so a stop that
    /// is followed by anything at all cannot be handed a fresh endpoint.
    withdrawn: bool,
}
/// The daemon's own LocalAPI endpoint, connected once and retained for the
/// lifetime of a parked `Unenrolled` ladder.
struct LocalApi {
    _inventory: inventory::Registration,
    stream: OwnedFd,
    /// The (device, inode) of the socket we measured and connected to.
    socket_id: Identity,
    /// The pinned main process `SO_PEERCRED` reported, which must stay
    /// `chain[0]` for as long as the stream is held.
    peer: u32,
}
/// How often a stop verb re-polls a pidfd it is waiting on. Not a budget: the
/// budget is the caller's grace (`running/stop.rs`).
const STOP_POLL: Duration = Duration::from_millis(50);

/// The daemon's `/state` as measured BEFORE a stop verb ran, so "tailscaled
/// stopped with its state kept" is a readback instead of an assumption.
///
/// The directory descriptor is retained deliberately: an `O_PATH` directory
/// descriptor keeps resolving on the mount it was opened on, so the identities
/// can be re-measured after tailscaled and its container-side child are both
/// gone, which `/proc/<pid>/root` cannot do.
pub(super) struct StateDirectory {
    dir: OwnedFd,
    directory: Identity,
    /// `state/tailscaled.state` as measured before the stop. `None` means the
    /// daemon had not written one yet; that is recorded, never called "kept".
    state: Option<Identity>,
}
impl StateDirectory {
    /// `pub(super)` for the privileged `ladder_lab`, which measures a real
    /// directory with this exact code rather than a copy of it.
    pub(super) fn measure(root: &OwnedFd) -> Result<Self> {
        let dir = fs::openat(
            root,
            "state",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::DescriptorPolicy)?;
        let directory = Identity::of(&dir)?;
        let state = Self::file(&dir)?;
        Ok(Self {
            dir,
            directory,
            state,
        })
    }
    fn file(dir: &OwnedFd) -> Result<Option<Identity>> {
        match fs::openat(
            dir,
            "tailscaled.state",
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Identity::of(&fd)?)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => Err(Error::DescriptorPolicy),
        }
    }
    /// `true` only if the same directory still holds the same state file (or
    /// still holds no state file, if there was none to keep).
    pub(super) fn kept(&self) -> Result<bool> {
        Ok(Identity::of(&self.dir)? == self.directory && Self::file(&self.dir)? == self.state)
    }
    /// Whether a state file existed when the measurement was taken. A stop
    /// that keeps nothing is reported as keeping nothing.
    pub(super) fn had_state(&self) -> bool {
        self.state.is_some()
    }
}

impl NativeDaemon {
    pub(super) fn target_exited(&self) -> Result<bool> {
        self.chain[0].exited()
    }
    pub(super) fn bootstrap_digest(&self) -> &str {
        &self.bootstrap_digest
    }

    /// The DATA network namespace, as pinned. `verify` proves on every call
    /// that `namespaces[0]` is still `OwnedNamespaces::data` and still the
    /// namespace the daemon's main process is in.
    pub(super) fn data_namespace(&self) -> Result<BorrowedFd<'_>> {
        let (name, fd) = self.namespaces.first().ok_or(Error::NamespaceMismatch)?;
        if *name != "net" {
            return Err(Error::NamespaceMismatch);
        }
        Ok(fd.as_fd())
    }
    /// The daemon's LocalAPI socket, measured through the RETAINED container
    /// root (`/proc/<pid>/root`, whose identity `verify` re-proves) at the one
    /// path `kernel.rs` gives tailscaled on its argv (`--socket=`). Opened
    /// `O_PATH | O_NOFOLLOW` and required to be a socket owned by the nobody
    /// uid the daemon runs as: this is the measurement, never the endpoint.
    fn localapi_socket(&self) -> Result<OwnedFd> {
        let fd = fs::openat(
            &self.root,
            "state/tailscaled.sock",
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::DescriptorPolicy)?;
        let s = fs::fstat(&fd).map_err(|_| Error::DescriptorPolicy)?;
        if fs::FileType::from_raw_mode(s.st_mode) != fs::FileType::Socket
            || s.st_uid != 65534
            || s.st_gid != 65534
        {
            return Err(Error::DescriptorPolicy);
        }
        Ok(fd)
    }
    /// Connect the retained LocalAPI stream. Refuses a second connect: the
    /// enrollment role gets the one stream this pin opened, so there is no way
    /// to accumulate endpoints or to replace one that stopped verifying.
    fn connect_localapi(&mut self, end: Instant) -> Result<()> {
        use rustix::net;
        if self.localapi.is_some() || self.withdrawn {
            return Err(Error::DescriptorPolicy);
        }
        let socket = self.localapi_socket()?;
        let socket_id = Identity::of(&socket)?;
        let stream = connect_measured(&socket, end)?;
        let inventory = inventory::Registration::owned(&[stream.as_fd()])?;
        let peer = net::sockopt::socket_peercred(&stream).map_err(|_| Error::DescriptorPolicy)?;
        let main = self.chain.first().ok_or(Error::PlacementFailed)?;
        // The peer credentials are the whole authority here: they prove this
        // stream reaches the process this pin verifies, not merely something
        // listening at a path inside a container root the daemon can write.
        if peer.uid.as_raw() != 65534
            || peer.gid.as_raw() != 65534
            || peer.pid.as_raw_pid() != main.pid as i32
            || Identity::of(&self.localapi_socket()?)? != socket_id
            || Identity::of(&socket)? != socket_id
        {
            return Err(Error::DescriptorPolicy);
        }
        main.verify()?;
        self.localapi = Some(Box::new(LocalApi {
            _inventory: inventory,
            stream,
            socket_id,
            peer: main.pid,
        }));
        Ok(())
    }
    pub(super) fn localapi(&self) -> Result<BorrowedFd<'_>> {
        Ok(self
            .localapi
            .as_ref()
            .ok_or(Error::DescriptorPolicy)?
            .stream
            .as_fd())
    }
    /// Re-prove the retained stream: still the measured socket inode, still
    /// peered to the pinned main process, and still a live endpoint rather
    /// than a hung-up or errored one. Called from `verify` whenever a stream
    /// is held, so a parked ladder's cadence check covers it for free.
    ///
    /// It never reads a byte from the stream. The enrollment role owns the
    /// LocalAPI conversation; this parent only proves whose stream it is.
    fn verify_localapi(&self) -> Result<()> {
        use rustix::net;
        let Some(api) = &self.localapi else {
            return Ok(());
        };
        let main = self.chain.first().ok_or(Error::PlacementFailed)?;
        let peer =
            net::sockopt::socket_peercred(&api.stream).map_err(|_| Error::DescriptorPolicy)?;
        if api.peer != main.pid
            || peer.uid.as_raw() != 65534
            || peer.gid.as_raw() != 65534
            || peer.pid.as_raw_pid() != api.peer as i32
            || Identity::of(&self.localapi_socket()?)? != api.socket_id
        {
            return Err(Error::DescriptorPolicy);
        }
        let mut descriptors = [PollFd::new(&api.stream, PollFlags::empty())];
        poll(
            &mut descriptors,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .map_err(|_| Error::DescriptorPolicy)?;
        if descriptors[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(Error::DescriptorPolicy);
        }
        Ok(())
    }

    /// Stop offering this daemon's LocalAPI (`running.rs` stop verb 1).
    ///
    /// The retained stream is shut down in both directions and closed, and the
    /// withdrawal is latched so [`NativeDaemon::connect_localapi`] refuses for
    /// the rest of this pin's life. `Ok(true)` means a stream was held and is
    /// gone; `Ok(false)` that this pin never opened one.
    ///
    /// It writes nothing and reads nothing: the parent still never speaks the
    /// LocalAPI conversation (see [`NativeDaemon::verify_localapi`]). What it
    /// withdraws is the OFFER - the one descriptor `UnenrolledDaemon::localapi`
    /// borrows - so after this verb no enrollment context can be minted and no
    /// role can be handed an endpoint into the daemon. The readback is
    /// [`NativeDaemon::localapi`] refusing afterwards.
    fn withdraw_localapi(&mut self) -> Result<bool> {
        self.withdrawn = true;
        let Some(api) = self.localapi.take() else {
            return Ok(false);
        };
        // A peer that already hung up answers `shutdown` with ENOTCONN; the
        // close below is what ends the offer either way.
        let _ = rustix::net::shutdown(&api.stream, rustix::net::Shutdown::Both);
        drop(api);
        if self.localapi().is_ok() {
            return Err(Error::DescriptorPolicy);
        }
        Ok(true)
    }
    /// Ask the pinned main process to stop, then watch its pidfd (`running.rs`
    /// stop verb 4).
    ///
    /// SIGTERM goes to the RETAINED pidfd of `chain[0]`, never to a PID number,
    /// so a recycled PID cannot be signalled by this verb. `Ok(true)` means
    /// tailscaled is gone (including a daemon that had already exited),
    /// `Ok(false)` that it outlived the TERM window and the caller must kill the
    /// container-side child it is descended from.
    fn stop_target(&self, end: Instant) -> Result<bool> {
        if self.target_exited()? {
            return Ok(true);
        }
        match rustix::process::pidfd_send_signal(
            &self.chain[0].pidfd,
            rustix::process::Signal::TERM,
        ) {
            Ok(()) => (),
            // It exited between the poll and the signal; the pidfd keeps that
            // answer exact, so no PID-number fallback is needed.
            Err(_) if self.target_exited()? => return Ok(true),
            Err(_) => return Err(Error::PlacementFailed),
        }
        loop {
            if self.target_exited()? {
                return Ok(true);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            std::thread::sleep(STOP_POLL.min(left));
        }
    }
    /// Measure the daemon's own writable `/state` through the retained
    /// container root, for the "state kept" readback of stop verb 4.
    ///
    /// The root is re-proved by identity first: `/proc/<pid>/root` is the
    /// daemon's own mount view, and this is the only moment it can be measured,
    /// because the path stops resolving the instant the process is gone.
    fn state_directory(&self) -> Result<StateDirectory> {
        if Identity::of(&self.root)? != self.root_id {
            return Err(Error::MountIsolation);
        }
        StateDirectory::measure(&self.root)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin(
        admission: &Admission,
        owned: &OwnedNamespaces,
        producer: &ProducerGroup,
        bundle: &ReviewedBundle,
        child: &Process,
        guard: &Process,
        pid: u32,
        bootstrap_digest: &str,
        configuration_kind: kernel::DaemonConfiguration,
    ) -> Result<Self> {
        child.verify()?;
        if !super::spec::digest(bootstrap_digest) {
            return Err(Error::DescriptorPolicy);
        }
        let mut chain = vec![Process::open(pid)?];
        for _ in 0..3 {
            chain.push(Process::open(
                chain.last().ok_or(Error::PlacementFailed)?.parent,
            )?);
        }
        if chain[3].pid != child.pid
            || chain[3].parent != guard.pid
            || chain
                .iter()
                .map(|p| p.pid)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != 4
        {
            return Err(Error::PlacementFailed);
        }
        chain[3].same(child)?;
        guard.verify()?;
        for process in &chain {
            producer.membership(process.pid, &process.proc, &admission.spec)?;
        }
        let main = &chain[0];
        let executable = fs::openat(
            &main.proc,
            "exe",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::ExecutableMismatch)?;
        bundle.verify(&executable, Role::Tailscaled)?;
        let root = fs::openat(
            &main.proc,
            "root",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::MountIsolation)?;
        let configuration = super::process::readonly_path(&root, "etc/tailscale.json")
            .map_err(|_| Error::MountIsolation)?;
        let root_id = Identity::of(&root)?;
        let configuration_id = Identity::of(&configuration)?;
        let namespaces = ["net", "pid", "mnt", "cgroup", "user"]
            .into_iter()
            .map(|name| Ok((name, main.namespace(name)?)))
            .collect::<Result<Vec<_>>>()?;
        let mut fds = vec![executable.as_fd(), configuration.as_fd(), root.as_fd()];
        for p in &chain {
            fds.extend([p.proc.as_fd(), p.pidfd.as_fd()]);
        }
        fds.extend(namespaces.iter().map(|(_, fd)| fd.as_fd()));
        let inventory = inventory::Registration::owned(&fds)?;
        let result = Self {
            _inventory: inventory,
            chain,
            namespaces,
            executable,
            root,
            root_id,
            configuration,
            configuration_id,
            configuration_kind,
            bundle_digest: bundle.digest().to_owned(),
            bootstrap_digest: bootstrap_digest.to_owned(),
            guard_pid: guard.pid,
            guard_start: guard.start,
            localapi: None,
            withdrawn: false,
        };
        result.verify(admission, owned, producer, bundle, bootstrap_digest, guard)?;
        child.verify()?;
        Ok(result)
    }
    pub(super) fn verify(
        &self,
        a: &Admission,
        owned: &OwnedNamespaces,
        producer: &ProducerGroup,
        bundle: &ReviewedBundle,
        bootstrap_digest: &str,
        guard: &Process,
    ) -> Result<()> {
        if bundle.digest() != self.bundle_digest || bootstrap_digest != self.bootstrap_digest {
            return Err(Error::ExecutableMismatch);
        }
        a.process.revalidate(&a.spec, &a.staging)?;
        owned.bind(&a.spec)?;
        producer.verify_native()?;
        guard.verify()?;
        if guard.pid != self.guard_pid
            || guard.start != self.guard_start
            || self.chain[3].parent != guard.pid
        {
            return Err(Error::PlacementFailed);
        }
        for p in &self.chain {
            p.verify()?;
            producer.membership(p.pid, &p.proc, &a.spec)?;
        }
        for pair in self.chain.windows(2) {
            if pair[0].parent != pair[1].pid {
                return Err(Error::PlacementFailed);
            }
        }
        let main = &self.chain[0];
        daemon_credentials(&read(&main.proc, "status", 16384)?)?;
        if read(&main.proc, "attr/current", 128)?.trim() != "docker-default (enforce)" {
            return Err(Error::ConfinementPolicy);
        }
        for (name, fd) in &self.namespaces {
            if Identity::network(fd)? != Identity::network(main.namespace(name)?)? {
                return Err(Error::NamespaceMismatch);
            }
        }
        if Identity::network(&self.namespaces[0].1)? != Identity::network(&owned.data)?
            || Identity::network(&self.namespaces[1].1)?
                != Identity::network(self.chain[1].namespace("pid")?)?
            || Identity::network(&self.namespaces[1].1)?
                == Identity::network(a.process.launch_fds().pid)?
            || Identity::network(self.chain[2].namespace("pid")?)?
                != Identity::network(a.process.launch_fds().pid)?
            || Identity::network(&self.namespaces[2].1)?
                == Identity::network(self.chain[1].namespace("mnt")?)?
        {
            return Err(Error::NamespaceMismatch);
        }
        let exe = fs::openat(
            &main.proc,
            "exe",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::ExecutableMismatch)?;
        bundle.verify_pinned(&exe, &self.executable, Role::Tailscaled)?;
        let root = fs::openat(
            &main.proc,
            "root",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::MountIsolation)?;
        if Identity::of(&root)? != self.root_id || Identity::of(&self.root)? != self.root_id {
            return Err(Error::MountIsolation);
        }
        let current = super::process::readonly_path(&root, "etc/tailscale.json")
            .map_err(|_| Error::MountIsolation)?;
        if Identity::of(&current)? != self.configuration_id
            || Identity::of(&self.configuration)? != self.configuration_id
        {
            return Err(Error::MountIsolation);
        }
        let stat = fs::fstat(&current).map_err(|_| Error::MountIsolation)?;
        let expected = self.configuration_kind.bytes();
        if stat.st_uid != 0
            || stat.st_gid != 0
            || stat.st_mode & 0o022 != 0
            || fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::RegularFile
            || stat.st_size != expected.len() as i64
        {
            return Err(Error::MountIsolation);
        }
        let mut bytes = vec![0; expected.len() + 1];
        let n = rustix::io::pread(&current, &mut bytes, 0).map_err(|_| Error::MountIsolation)?;
        if n != expected.len() || &bytes[..n] != expected {
            return Err(Error::MountIsolation);
        }
        self.verify_localapi()?;
        for p in &self.chain {
            p.verify()?;
            producer.membership(p.pid, &p.proc, &a.spec)?;
        }
        guard.verify()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_parent_binding_rejects_missing_duplicate_zero_and_malformed_fields() {
        assert_eq!(parent("Name:	comm (unsafe)\nPPid:	123\n"), Ok(123));
        for value in [
            "",
            "PPid: 0\n",
            "PPid: -1\n",
            "PPid: 12 13\n",
            "PPid: 1\nPPid: 1\n",
        ] {
            assert!(parent(value).is_err());
        }
    }
    #[test]
    fn live_daemon_requires_post_exec_uid_groups_capabilities_nnp_and_seccomp() {
        let status = "Uid: 65534 65534 65534 65534\nGid: 65534 65534 65534 65534\nGroups:\nNoNewPrivs: 1\nSeccomp: 2\nCapInh: 1000\nCapPrm: 1000\nCapEff: 1000\nCapBnd: 1000\nCapAmb: 1000\n";
        assert!(daemon_credentials(status).is_ok());
        for (old, new) in [
            ("Uid: 65534", "Uid: 0"),
            ("Gid: 65534", "Gid: 0"),
            ("Groups:", "Groups: 65534"),
            ("NoNewPrivs: 1", "NoNewPrivs: 0"),
            ("Seccomp: 2", "Seccomp: 0"),
            ("CapEff: 1000", "CapEff: 201000"),
            ("CapAmb: 1000", "CapAmb: 0"),
            ("CapBnd: 1000", "CapBnd: ffffffff"),
        ] {
            assert!(
                daemon_credentials(&status.replacen(old, new, 1)).is_err(),
                "{old}"
            );
        }
        assert!(daemon_credentials(&format!("{status}Uid: 65534 65534 65534 65534\n")).is_err());
    }
    /// The "state kept" readback of the `stop_daemon` verb
    /// (`attachment/operational/running/stop.rs`).
    ///
    /// It is measured BEFORE the daemon stops and re-read afterwards, so what
    /// it has to detect is a directory or a state file that was replaced or
    /// removed while tailscaled was being stopped - not merely a path that
    /// still exists.
    #[test]
    fn the_state_directory_readback_detects_a_replaced_or_removed_state_file() {
        let root = std::env::temp_dir().join(format!("vpr-w4d-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let open = |path: &std::path::Path| {
            fs::open(
                path,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        };
        // No `state` at all: a refusal, never "kept".
        let fd = open(&root);
        assert_eq!(
            StateDirectory::measure(&fd).err(),
            Some(Error::DescriptorPolicy)
        );
        let state = root.join("state");
        std::fs::create_dir(&state).unwrap();
        // A daemon that has not written its state yet keeps nothing, and says
        // so instead of claiming otherwise.
        let empty = StateDirectory::measure(&fd).unwrap();
        assert!(!empty.had_state() && empty.kept().unwrap());
        std::fs::write(state.join("tailscaled.state"), b"x").unwrap();
        // ... and now the empty measurement no longer reads back: a state file
        // that APPEARED after the measurement is a change too.
        assert!(!empty.kept().unwrap());
        let measured = StateDirectory::measure(&fd).unwrap();
        assert!(measured.had_state() && measured.kept().unwrap());
        // Rewriting the same inode in place is still the same state.
        std::fs::write(state.join("tailscaled.state"), b"yy").unwrap();
        assert!(measured.kept().unwrap());
        // Replacing it is not.
        std::fs::write(root.join("other"), b"z").unwrap();
        std::fs::rename(root.join("other"), state.join("tailscaled.state")).unwrap();
        assert!(!measured.kept().unwrap());
        // Nor is removing it.
        let replaced = StateDirectory::measure(&fd).unwrap();
        std::fs::remove_file(state.join("tailscaled.state")).unwrap();
        assert!(!replaced.kept().unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
