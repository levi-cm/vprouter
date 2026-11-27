//! The owner's confined read-back of the gateway it is staging (step 6b).
//!
//! Reading a Docker reply taints the secret boundary for the life of the
//! process, so — exactly like `docker_lifecycle` — every GET runs in a
//! fork-and-die child. The parent pre-computes everything the policy needs
//! (the provisional spec, the staging evidence, the local pin record), pins
//! the Docker sockets, forks, and receives one **fixed-width** packet bound to
//! this request by a 32-byte echo. No Docker byte reaches the parent.
//!
//! The child is confined before it touches a socket: parent-death signal,
//! `clearenv`, `/dev/null` on fds 0-2, every other descriptor closed, identity
//! dropped, non-dumpable, `PR_SET_NO_NEW_PRIVS`, and the shared cBPF
//! `query_filter`. Because that filter admits no `open`, the child cannot read
//! a file: the pin record is read by the parent before the fork, and the
//! container's `/proc/<pid>/stat` start time is read by the parent after the
//! child has reported, through a pidfd it opens itself.
//!
//! What the packet carries is exactly what `StagingProducer::spec` needs and
//! nothing invented: whether the container is running, its pid, its Docker
//! `State.StartedAt`, the verified image ID and the daemon's cgroup layout
//! (which the parent needs to bind the pid to the container's own cgroup).
use super::super::evidence::{self, DockerCgroupLayout, ImagePin};
use super::super::image_pin::{self, PinRecord};
use super::super::spec::{LaunchSpec, StagingEvidence, StagingProducer, valid_start};
use super::docker_lifecycle::Sockets;
use super::docker_query::query_filter;
use super::*;
use rustix::net::{self, RecvFlags, SendFlags};
use vprouter_linux::docker::lifecycle::{
    ContainerId, ContainerName, LABEL_DEPLOYMENT, LABEL_EXIT, LABEL_GENERATION, LABEL_ROLE,
    ROLE_GATEWAY,
};
use vprouter_linux::docker::{LaunchContainer, LaunchDaemon, LaunchImage};

/// The whole deadline a caller gives `run`: two or three GETs on a local
/// socket, each with its own version probe, plus fork, reap and the parent's
/// `/proc` reads. Generous for a local daemon and still a hard bound.
pub(crate) const BUDGET: Duration = Duration::from_secs(3);
/// The widest deadline this module accepts. A caller cannot park the owner
/// inside an inspect for longer than this, whatever `end` it passes.
const HORIZON: f64 = 5.;
const ECHO: usize = 32;
/// `State.StartedAt` is at most 35 bytes (`spec::valid_start`).
const STARTED: usize = 35;
const HEX: usize = 64;
/// echo | kind | running | pid u32 LE | layout | started length | started
/// (zero-padded) | image ID hex | container ID hex (zero-filled when absent).
/// Image and gateway queries use the same width.
pub(crate) const PACKET: usize = ECHO + 1 + 1 + 4 + 1 + 1 + STARTED + HEX + HEX;
/// The provisional spec the image check binds against before a container
/// exists. `spec::image_ref`/`bind_staging` only read the reference and the
/// worker digest, so these placeholders never reach a decision or the disk.
const UNCREATED: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const UNSTARTED: &str = "1970-01-01T00:00:00Z";

/// What the owner asks for. There is no free-form variant: the image is the
/// producer's own content ID. A gateway selector always carries its validated
/// fixed name and may also require a specific full ID.
pub(crate) enum Target {
    /// Pre-create: the daemon platform and the local image pin (4 sockets).
    Image,
    /// Post-start: platform, image and the created container (6 sockets).
    Container {
        name: ContainerName,
        id: Option<ContainerId>,
    },
}
pub(crate) struct Request<'a> {
    producer: &'a StagingProducer,
    record: Option<&'a PinRecord>,
    target: Target,
}
/// The child's verified report, decoded from the fixed packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Facts {
    pub(crate) container_id: Option<ContainerId>,
    pub(crate) running: bool,
    pub(crate) pid: u32,
    pub(crate) layout: DockerCgroupLayout,
    pub(crate) started_at: String,
    /// `sha256:<hex>`, equal to the producer's content ID.
    pub(crate) image_id: String,
}
/// `Facts` plus the start time the parent read through its own pidfd. It is
/// `Some` exactly when the container was running and its pid was pinned to
/// the container's cgroup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Report {
    pub(crate) facts: Facts,
    pub(crate) process_start_time: Option<u64>,
}

impl<'a> Request<'a> {
    pub(crate) fn image(producer: &'a StagingProducer, record: Option<&'a PinRecord>) -> Self {
        Self {
            producer,
            record,
            target: Target::Image,
        }
    }
    pub(crate) fn lookup(
        producer: &'a StagingProducer,
        record: Option<&'a PinRecord>,
        name: ContainerName,
        id: Option<ContainerId>,
    ) -> Self {
        Self {
            producer,
            record,
            target: Target::Container { name, id },
        }
    }
    fn kind(&self) -> u8 {
        match self.target {
            Target::Image => 1,
            Target::Container { .. } => 2,
        }
    }
    fn sockets(&self) -> usize {
        match self.target {
            Target::Image => 4,
            Target::Container { .. } => 6,
        }
    }
    fn prepare(&self) -> Result<Prepared> {
        let stage = self.producer.evidence()?;
        let provisional = self.producer.spec(UNCREATED, UNSTARTED, 1)?;
        let echo = self.echo(&stage, &provisional)?;
        Ok(Prepared {
            stage,
            provisional,
            echo,
        })
    }
    /// Binds a report to this exact request: kind, the complete provisional
    /// spec (allocation, exit, image reference, worker digest), the complete
    /// staging evidence, the target container and the pin record bytes.
    fn echo(&self, stage: &StagingEvidence, provisional: &LaunchSpec) -> Result<[u8; ECHO]> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(b"vprouter-v2-owner-inspect-1\0");
        h.update([self.kind()]);
        h.update(serde_json::to_vec(provisional).map_err(|_| Error::InvalidSpec)?);
        h.update(b"\0");
        h.update(serde_json::to_vec(stage).map_err(|_| Error::InvalidSpec)?);
        h.update(b"\0");
        if let Target::Container { name, id } = &self.target {
            h.update(name.as_str());
            h.update(b"\0");
            if let Some(id) = id {
                h.update(id.as_str());
            }
        }
        h.update(b"\0");
        if let Some(record) = self.record {
            h.update(record.encode()?);
        }
        Ok(h.finalize().into())
    }
}
struct Prepared {
    stage: StagingEvidence,
    provisional: LaunchSpec,
    echo: [u8; ECHO],
}

/// The image identity policy, without any file access: a `LocalPin`
/// reference needs the record the parent read, an upstream reference needs
/// exactly one matching RepoDigest (`evidence::image`).
fn image_check(
    spec: &LaunchSpec,
    stage: &StagingEvidence,
    image: &LaunchImage,
    record: Option<&PinRecord>,
) -> Result<()> {
    match ImagePin::select(&spec.image_ref) {
        ImagePin::LocalPin => {
            image_pin::verify_record(spec, stage, image, record.ok_or(Error::ImageMismatch)?)
        }
        ImagePin::RepoDigest => evidence::image(spec, stage, image),
    }
}

/// The child's whole policy over what it read. Pure, so every refusal is
/// unit-tested without a daemon. A container that is not running is reported
/// as such (after its identity matched), so the owner can refuse with a typed
/// reason instead of an opaque child failure.
fn assess(
    request: &Request<'_>,
    prepared: &Prepared,
    daemon: &LaunchDaemon,
    image: &LaunchImage,
    container: Option<&LaunchContainer>,
) -> Result<Facts> {
    let (security, layout) = evidence::platform(daemon)?;
    let stage = &prepared.stage;
    image_check(&prepared.provisional, stage, image, request.record)?;
    let image_id = image.id.as_str().to_owned();
    let mut facts = Facts {
        container_id: None,
        running: false,
        pid: 0,
        layout,
        started_at: String::new(),
        image_id,
    };
    let Some(c) = container else {
        // The container query returns None only for an authenticated GET on
        // this selector with a matching, fully framed Docker 404.
        return Ok(facts);
    };
    let Target::Container { id, .. } = &request.target else {
        return Err(Error::ChildFailed);
    };
    let actual = ContainerId::parse(c.id.as_str()).map_err(|_| Error::ContainerMismatch)?;
    let label = |key: &str| c.config.labels.get(key).map(|v| v.as_str());
    let allocation = &prepared.provisional.allocation;
    if id.as_ref().is_some_and(|expected| expected != &actual)
        // A lookup without a recorded ID can only resolve an interrupted
        // Create. Start is issued only after the ID is durably recorded.
        || id.is_none() && (c.state.running || c.state.started_at != "0001-01-01T00:00:00Z")
        || c.image != stage.content_id
        || label(LABEL_DEPLOYMENT) != Some(allocation.deployment_id.as_str())
        || label(LABEL_ROLE) != Some(ROLE_GATEWAY)
        || label(LABEL_EXIT) != Some(prepared.provisional.exit.exit_id.as_str())
        || label(LABEL_GENERATION) != Some(allocation.generation.to_string().as_str())
        || c.host_config
            .additional
            .get("RestartPolicy")
            .is_none_or(|value| value != &serde_json::json!({"Name":"no","MaximumRetryCount":0}))
    {
        return Err(Error::ContainerMismatch);
    }
    security.bind_container(c)?;
    if c.state.running {
        let spec = request
            .producer
            .spec(actual.as_str(), &c.state.started_at, 1)?;
        evidence::container_quiet(&spec, stage, c)?;
        facts.running = true;
        facts.pid = c.state.pid;
        facts.started_at = c.state.started_at.as_str().to_owned();
    } else {
        let spec = request.producer.spec(actual.as_str(), UNSTARTED, 1)?;
        evidence::stopped_container_quiet(&spec, stage, c)?;
    }
    facts.container_id = Some(actual);
    Ok(facts)
}

fn encode(echo: &[u8; ECHO], kind: u8, facts: &Facts) -> Result<[u8; PACKET]> {
    let hex = facts
        .image_id
        .strip_prefix("sha256:")
        .filter(|h| super::super::spec::digest(h))
        .ok_or(Error::ImageMismatch)?;
    let started = facts.started_at.as_bytes();
    if started.len() > STARTED {
        return Err(Error::ContainerMismatch);
    }
    let mut p = [0u8; PACKET];
    let mut at = 0;
    p[at..at + ECHO].copy_from_slice(echo);
    at += ECHO;
    p[at] = kind;
    p[at + 1] = u8::from(facts.running);
    p[at + 2..at + 6].copy_from_slice(&facts.pid.to_le_bytes());
    p[at + 6] = match facts.layout {
        DockerCgroupLayout::Cgroupfs => 1,
        DockerCgroupLayout::SystemdScope => 2,
    };
    p[at + 7] = started.len() as u8;
    at += 8;
    p[at..at + started.len()].copy_from_slice(started);
    at += STARTED;
    p[at..at + HEX].copy_from_slice(hex.as_bytes());
    if let Some(id) = &facts.container_id {
        p[at + HEX..].copy_from_slice(id.as_str().as_bytes());
    }
    Ok(p)
}

/// Decode the child's packet. Exactly `PACKET` bytes, this request's echo and
/// kind, zero padding, and a shape consistent with the kind; anything else is
/// refused.
fn decode(bytes: &[u8], echo: &[u8; ECHO], kind: u8) -> Result<Facts> {
    if bytes.len() != PACKET || &bytes[..ECHO] != echo.as_slice() || bytes[ECHO] != kind {
        return Err(Error::ChildFailed);
    }
    let at = ECHO + 1;
    let running = match bytes[at] {
        0 => false,
        1 => true,
        _ => return Err(Error::ChildFailed),
    };
    let pid = u32::from_le_bytes(bytes[at + 1..at + 5].try_into().expect("four bytes"));
    let layout = match bytes[at + 5] {
        1 => DockerCgroupLayout::Cgroupfs,
        2 => DockerCgroupLayout::SystemdScope,
        _ => return Err(Error::ChildFailed),
    };
    let length = bytes[at + 6] as usize;
    let field = at + 7;
    if length > STARTED
        || bytes[field + length..field + STARTED]
            .iter()
            .any(|b| *b != 0)
    {
        return Err(Error::ChildFailed);
    }
    let started_at = std::str::from_utf8(&bytes[field..field + length])
        .map_err(|_| Error::ChildFailed)?
        .to_owned();
    let hex = std::str::from_utf8(&bytes[field + STARTED..field + STARTED + HEX])
        .map_err(|_| Error::ChildFailed)?;
    if !super::super::spec::digest(hex) {
        return Err(Error::ChildFailed);
    }
    let id_field = &bytes[field + STARTED + HEX..];
    let container_id = if id_field.iter().all(|b| *b == 0) {
        None
    } else {
        Some(
            ContainerId::parse(std::str::from_utf8(id_field).map_err(|_| Error::ChildFailed)?)
                .map_err(|_| Error::ChildFailed)?,
        )
    };
    if !matches!(kind, 1 | 2)
        || (kind == 1 && container_id.is_some())
        || (running && container_id.is_none())
    {
        return Err(Error::ChildFailed);
    }
    let consistent = if running {
        kind == 2 && pid > 1 && pid <= i32::MAX as u32 && valid_start(&started_at)
    } else {
        pid == 0 && started_at.is_empty()
    };
    if !consistent {
        return Err(Error::ChildFailed);
    }
    Ok(Facts {
        container_id,
        running,
        pid,
        layout,
        started_at,
        image_id: format!("sha256:{hex}"),
    })
}

/// Bind a reported pid to this container and read its kernel start time.
/// The pidfd is opened first and checked alive last, so the stat and cgroup
/// read in between describe the pidfd's own process, and the cgroup must be
/// exactly the one Docker's layout gives this container ID.
fn pin_process(pid: u32, container: &ContainerId, layout: DockerCgroupLayout) -> Result<u64> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let raw = i32::try_from(pid).map_err(|_| Error::ProcessUnavailable)?;
    let pidfd = pidfd_open(
        Pid::from_raw(raw).ok_or(Error::ProcessUnavailable)?,
        PidfdFlags::NONBLOCK,
    )
    .map_err(|_| Error::ProcessUnavailable)?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| Error::ProcessUnavailable)?;
    let start = process::stat_start(&stat, pid)?;
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| Error::ProcessUnavailable)?;
    if cgroup != format!("0::{}\n", layout.path(container.as_str())) {
        return Err(Error::CgroupMismatch);
    }
    if wait_ready(&pidfd, Duration::ZERO)? {
        return Err(Error::ProcessUnavailable);
    }
    Ok(start)
}

/// Run one inspect in a confined child and return its bounded report.
///
/// `end` is a boot-clock deadline that must already cover `BUDGET` and lie
/// within `HORIZON`; anything else is refused before the fork.
pub(crate) fn run(request: &Request<'_>, end: f64) -> Result<Report> {
    let prepared = request.prepare()?;
    check(end)?;
    if end - vprouter_core::health::boot_seconds() < BUDGET.as_secs_f64() {
        return Err(Error::Deadline);
    }
    process::single_threaded()?;
    secret::seal_parent()?;
    let mut sockets = Sockets::connect_n(end, request.sockets())?;
    let (parent_channel, child_channel) = net::socketpair(
        net::AddressFamily::UNIX,
        net::SocketType::SEQPACKET,
        net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Error::DescriptorPolicy)?;
    let parent_inventory = super::super::inventory::Registration::owned(&[parent_channel.as_fd()])?;
    let child_inventory = super::super::inventory::Registration::owned(&[child_channel.as_fd()])?;
    super::super::inventory::verify()?;
    owner_admission_permitted()?;
    let parent = std::process::id() as i32;
    let (pid, pidfd) = fork_with_pidfd()?;
    if pid == 0 {
        let result = (|| {
            parent_death(parent)?;
            // SAFETY: single-threaded child, before any allocation that could
            // observe the environment; the parent's environ is never read.
            cv(unsafe { libc::clearenv() }, Error::ChildFailed)?;
            let null = fs::open(c"/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
                .map_err(|_| Error::DescriptorNull)?;
            for fd in 0..3 {
                dup_fixed(&null, fd, false)?;
            }
            drop(null);
            let mut retained: Vec<_> = sockets.fds.iter().map(AsRawFd::as_raw_fd).collect();
            retained.push(child_channel.as_raw_fd());
            close_except(&retained)?;
            drop_identity(0)?;
            parent_death(parent)?;
            secret::non_dumpable()?;
            // SAFETY: one prctl with fixed arguments; failure fails closed.
            cv(
                unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
                Error::ConfinementPolicy,
            )?;
            apply_filter(&query_filter(
                &retained[..retained.len() - 1],
                child_channel.as_raw_fd(),
            ))?;
            gate(&child_channel, end)?;
            // SAFETY: read-only prctl; 2 is SECCOMP_MODE_FILTER.
            if unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2 {
                return Err(Error::ConfinementPolicy);
            }
            let containers = matches!(request.target, Target::Container { .. });
            let mut query = vprouter_linux::docker::fixed::Query::new(
                std::mem::take(&mut sockets.fds),
                end,
                containers,
            )
            .map_err(|_| Error::DockerUnavailable)?;
            let daemon = query.daemon().map_err(|_| Error::DockerUnavailable)?;
            let image = query
                .image(&prepared.stage.content_id)
                .map_err(|_| Error::DockerUnavailable)?;
            let container = match &request.target {
                Target::Container { name, id } => query
                    .gateway(name, id.as_ref())
                    .map_err(|_| Error::DockerUnavailable)?,
                Target::Image => None,
            };
            query.finish().map_err(|_| Error::DockerUnavailable)?;
            let facts = assess(request, &prepared, &daemon, &image, container.as_ref())?;
            let packet = encode(&prepared.echo, request.kind(), &facts)?;
            check(end)?;
            ready(&child_channel, rustix::event::PollFlags::OUT, end)?;
            if net::send(
                &child_channel,
                &packet,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            )
            .map_err(|_| Error::ChildFailed)?
                != PACKET
            {
                return Err(Error::ChildFailed);
            }
            check(end)
        })();
        die(if result.is_ok() { 0 } else { 122 });
    }
    drop(child_inventory);
    drop(child_channel);
    let reap = ParentReap::born(pid as u32).expect("atomic clone creates original child");
    let _capacity = ChildCapacity::created();
    let mut child = Child {
        creator: std::process::id(),
        pid: pid as u32,
        pidfd: pidfd.expect("atomic parent clone includes pidfd"),
        reap,
        channel: parent_channel,
        _channel_inventory: parent_inventory,
        _capacity,
        sockets,
    };
    let result = child.collect(&prepared.echo, request.kind(), end);
    child.finish(result.is_ok());
    let facts = result?;
    if facts.image_id != prepared.stage.content_id {
        return Err(Error::ImageMismatch);
    }
    if let (
        Target::Container {
            id: Some(expected), ..
        },
        Some(actual),
    ) = (&request.target, &facts.container_id)
        && expected != actual
    {
        return Err(Error::ContainerMismatch);
    }
    let process_start_time = if facts.running {
        Some(pin_process(
            facts.pid,
            facts.container_id.as_ref().ok_or(Error::ChildFailed)?,
            facts.layout,
        )?)
    } else {
        None
    };
    Ok(Report {
        facts,
        process_start_time,
    })
}

/// The parent's half: it owns the child's pidfd, the private channel and the
/// pre-connected sockets, and it never reads anything but the fixed packet.
struct Child {
    creator: u32,
    pid: u32,
    pidfd: OwnedFd,
    reap: std::rc::Rc<ParentReap>,
    channel: OwnedFd,
    _channel_inventory: super::super::inventory::Registration,
    _capacity: ChildCapacity,
    sockets: Sockets,
}
impl Child {
    fn collect(&mut self, echo: &[u8; ECHO], kind: u8, end: f64) -> Result<Facts> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        if wait_ready(&self.pidfd, Duration::ZERO)? {
            return Err(Error::ChildFailed);
        }
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.pid))
            .map_err(|_| Error::ChildFailed)?;
        let start = process::stat_start(&stat, self.pid)?;
        self.reap.start.set(Some(start));
        self.sockets.verify()?;
        ready(&self.channel, rustix::event::PollFlags::OUT, end)?;
        if net::send(
            &self.channel,
            &[1u8],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )
        .map_err(|_| Error::ChildFailed)?
            != 1
        {
            return Err(Error::ChildFailed);
        }
        let mut packet = None;
        loop {
            check(end)?;
            let exited = self.reap.poll(self.pid, self.pidfd.as_fd())?;
            // One bytes-exact packet; a larger datagram is caught by TRUNC.
            let mut bytes = [0u8; PACKET];
            match net::recv(
                &self.channel,
                &mut bytes,
                RecvFlags::DONTWAIT | RecvFlags::TRUNC,
            ) {
                Ok((0, _)) => break,
                Ok((n, full)) if n == full && n <= bytes.len() && packet.is_none() => {
                    packet = Some((bytes, n))
                }
                Ok(_) => return Err(Error::TooLarge),
                Err(rustix::io::Errno::AGAIN) if exited.is_some() => break,
                Err(rustix::io::Errno::AGAIN) => {
                    ready(&self.channel, rustix::event::PollFlags::IN, end)?;
                    continue;
                }
                Err(_) => return Err(Error::ChildFailed),
            }
            if packet.is_some() && exited.is_some() {
                break;
            }
        }
        let status = loop {
            check(end)?;
            match self.reap.poll(self.pid, self.pidfd.as_fd())? {
                Some(status) => break status,
                None => ready(&self.pidfd, rustix::event::PollFlags::IN, end)?,
            }
        };
        if status != 0 {
            return Err(Error::ChildFailed);
        }
        self.sockets.verify()?;
        let (bytes, length) = packet.ok_or(Error::ChildFailed)?;
        decode(&bytes[..length], echo, kind)
    }
    /// A child that did not report is killed and waited for: no GET can still
    /// be in flight after `run` returns.
    fn finish(&mut self, reported: bool) {
        if self.creator != std::process::id() {
            return;
        }
        let _ = net::shutdown(&self.channel, net::Shutdown::Both);
        if self.reap.status.get().is_some() {
            return;
        }
        if !reported {
            let _ = send_or_exited(self.pidfd.as_fd(), libc::SIGKILL);
        }
        for _ in 0..1024 {
            match self.reap.poll(self.pid, self.pidfd.as_fd()) {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {
                    let _ = wait_ready(&self.pidfd, Duration::from_millis(10));
                }
            }
        }
    }
}

fn check(end: f64) -> Result<()> {
    let now = vprouter_core::health::boot_seconds();
    if !end.is_finite() || !now.is_finite() || now <= 0. || now >= end || end - now > HORIZON {
        return Err(Error::Deadline);
    }
    Ok(())
}
fn ready(fd: impl AsFd, flags: rustix::event::PollFlags, end: f64) -> Result<()> {
    use rustix::event::{PollFd, Timespec, poll};
    loop {
        check(end)?;
        let remaining = end - vprouter_core::health::boot_seconds();
        if !remaining.is_finite() || remaining <= 0. {
            return Err(Error::Deadline);
        }
        let timeout =
            Timespec::try_from(Duration::from_secs_f64(remaining)).map_err(|_| Error::Deadline)?;
        let mut fds = [PollFd::new(&fd, flags)];
        let result = poll(&mut fds, Some(&timeout));
        check(end)?;
        match result {
            Ok(0) => return Err(Error::Deadline),
            Ok(_) if fds[0].revents().intersects(flags) => return Ok(()),
            Ok(_) => return Err(Error::ChildFailed),
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Err(Error::ChildFailed),
        }
    }
}
/// The child's release gate, with this module's own horizon.
fn gate(channel: impl AsFd, end: f64) -> Result<()> {
    ready(&channel, rustix::event::PollFlags::IN, end)?;
    let mut byte = [0u8; 1];
    if net::recv(&channel, &mut byte, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
        .map_err(|_| Error::DescriptorPolicy)?
        != (1, 1)
        || byte != [1]
    {
        return Err(Error::OwnershipMismatch);
    }
    check(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONTENT: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    fn name() -> ContainerName {
        ContainerName::parse("gateway-one").unwrap()
    }
    fn producer(reference: &str) -> StagingProducer {
        let allocation = super::super::super::tests::record();
        let exit = allocation.exits[0].clone();
        StagingProducer::new(&allocation, &exit, reference, CONTENT).unwrap()
    }
    fn upstream() -> StagingProducer {
        producer(&format!("vprouter-gateway-lab@{CONTENT}"))
    }
    fn id(c: char) -> ContainerId {
        ContainerId::parse(&c.to_string().repeat(64)).unwrap()
    }
    fn daemon(driver: &str) -> LaunchDaemon {
        serde_json::from_value(json!({
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
            "CgroupDriver": driver, "CgroupVersion": "2", "OSType": "linux",
        }))
        .unwrap()
    }
    fn image(repo: &[String]) -> LaunchImage {
        serde_json::from_value(json!({
            "Id": CONTENT, "RepoDigests": repo, "Os": "linux",
            "Architecture": if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" },
        }))
        .unwrap()
    }
    /// The container exactly as `GatewayCreate` makes it on the lab host.
    fn container(producer: &StagingProducer, id: &ContainerId, running: bool) -> LaunchContainer {
        let mut v = container_json(producer, id);
        v["State"]["Running"] = json!(running);
        if !running {
            v["State"]["Pid"] = json!(0);
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_packet_is_fixed_width_and_round_trips_both_kinds() {
        assert_eq!(PACKET, 203);
        let echo = [7u8; ECHO];
        let running = Facts {
            container_id: Some(id('a')),
            running: true,
            pid: 4242,
            layout: DockerCgroupLayout::SystemdScope,
            started_at: "2026-11-27T10:00:00.123456789Z".into(),
            image_id: CONTENT.into(),
        };
        let packet = encode(&echo, 2, &running).unwrap();
        assert_eq!(decode(&packet, &echo, 2).unwrap(), running);
        let image = Facts {
            container_id: None,
            running: false,
            pid: 0,
            layout: DockerCgroupLayout::Cgroupfs,
            started_at: String::new(),
            image_id: CONTENT.into(),
        };
        let packet = encode(&echo, 1, &image).unwrap();
        assert_eq!(decode(&packet, &echo, 1).unwrap(), image);
    }

    #[test]
    fn a_foreign_truncated_oversize_or_inconsistent_packet_is_refused() {
        let echo = [7u8; ECHO];
        let facts = Facts {
            container_id: Some(id('a')),
            running: true,
            pid: 4242,
            layout: DockerCgroupLayout::Cgroupfs,
            started_at: "2026-11-27T10:00:00Z".into(),
            image_id: CONTENT.into(),
        };
        let good = encode(&echo, 2, &facts).unwrap();
        // Echo mismatch and kind mismatch.
        assert!(decode(&good, &[8u8; ECHO], 2).is_err());
        assert!(decode(&good, &echo, 1).is_err());
        // Truncated and oversize.
        assert!(decode(&good[..PACKET - 1], &echo, 2).is_err());
        let mut long = good.to_vec();
        long.push(0);
        assert!(decode(&long, &echo, 2).is_err());
        // Every single-field corruption.
        let at = ECHO + 1;
        for (offset, byte) in [
            (at, 2u8),                   // running flag not 0/1
            (at + 5, 3),                 // unknown layout
            (at + 6, STARTED as u8 + 1), // started length beyond field
            (at + 7 + 30, b'x'),         // non-zero padding after started
            (PACKET - HEX - 1, b'G'),    // invalid image ID
            (PACKET - 1, b'G'),          // invalid container ID
        ] {
            let mut bad = good;
            bad[offset] = byte;
            assert!(decode(&bad, &echo, 2).is_err(), "offset {offset}");
        }
        // pid 0/1 while running, a pid while not running, an image kind that
        // claims to be running.
        for pid in [0u32, 1, u32::MAX] {
            let mut bad = good;
            bad[at + 1..at + 5].copy_from_slice(&pid.to_le_bytes());
            assert!(decode(&bad, &echo, 2).is_err(), "pid {pid}");
        }
        let stopped = Facts {
            running: false,
            pid: 9,
            started_at: String::new(),
            ..facts.clone()
        };
        assert!(decode(&encode(&echo, 2, &stopped).unwrap(), &echo, 2).is_err());
        assert!(decode(&encode(&echo, 1, &facts).unwrap(), &echo, 1).is_err());
        // A started_at that is not a Docker timestamp cannot be encoded wider
        // than the field nor decoded as running.
        let wide = Facts {
            started_at: "x".repeat(STARTED + 1),
            ..facts.clone()
        };
        assert!(encode(&echo, 2, &wide).is_err());
        let junk = Facts {
            started_at: "yesterday".into(),
            ..facts
        };
        assert!(decode(&encode(&echo, 2, &junk).unwrap(), &echo, 2).is_err());
    }

    #[test]
    fn every_request_has_its_own_echo() {
        let a = upstream();
        let b = producer(&format!("vprouter-gateway-lab-b@{CONTENT}"));
        let record = PinRecord::new(CONTENT, CONTENT, &[], &"e".repeat(64)).unwrap();
        let requests = [
            Request::image(&a, None),
            Request::image(&b, None),
            Request::image(&a, Some(&record)),
            Request::lookup(&a, None, name(), Some(id('a'))),
            Request::lookup(&a, None, name(), Some(id('b'))),
            Request::lookup(&a, None, name(), None),
            Request::lookup(&a, None, ContainerName::parse("gateway-two").unwrap(), None),
        ];
        let echoes: Vec<_> = requests.iter().map(|r| r.prepare().unwrap().echo).collect();
        for (i, left) in echoes.iter().enumerate() {
            assert_eq!(*left, requests[i].prepare().unwrap().echo);
            for right in &echoes[i + 1..] {
                assert_ne!(left, right);
            }
        }
    }

    #[test]
    fn stopped_restart_checks_static_policy_and_absence_of_a_process() {
        let p = upstream();
        let c = id('a');
        let r = Request::lookup(&p, None, name(), None);
        let prepared = r.prepare().unwrap();
        let daemon = daemon("cgroupfs");
        let image = image(&[format!("vprouter-gateway-lab@{CONTENT}")]);
        let mut good = container_json(&p, &c);
        good["State"]["Running"] = json!(false);
        good["State"]["Pid"] = json!(0);
        good["State"]["StartedAt"] = json!("0001-01-01T00:00:00Z");
        let verify = |v| {
            let container: LaunchContainer = serde_json::from_value(v).unwrap();
            assess(&r, &prepared, &daemon, &image, Some(&container))
        };
        assert_eq!(verify(good.clone()).unwrap().container_id, Some(c));
        for (section, key, value) in [
            ("State", "Pid", json!(42)),
            ("State", "StartedAt", json!("2026-11-27T10:00:00Z")),
            ("State", "Restarting", json!(true)),
            ("HostConfig", "NetworkMode", json!("host")),
            (
                "HostConfig",
                "RestartPolicy",
                json!({"Name":"always","MaximumRetryCount":0}),
            ),
        ] {
            let mut bad = good.clone();
            bad[section][key] = value;
            assert!(verify(bad).is_err(), "{section}.{key}");
        }
        assert!(
            assess(&r, &prepared, &daemon, &image, None)
                .unwrap()
                .container_id
                .is_none()
        );
    }

    #[test]
    fn the_child_policy_reports_only_a_verified_container() {
        let p = upstream();
        let repo = vec![format!("vprouter-gateway-lab@{CONTENT}")];
        let c = id('a');
        let request = Request::lookup(&p, None, name(), Some(c.clone()));
        let prepared = request.prepare().unwrap();
        let live = container(&p, &c, true);
        let facts = assess(
            &request,
            &prepared,
            &daemon("cgroupfs"),
            &image(&repo),
            Some(&live),
        )
        .unwrap();
        assert!(facts.running);
        assert_eq!(facts.pid, 42);
        assert_eq!(facts.layout, DockerCgroupLayout::Cgroupfs);
        assert_eq!(facts.started_at, "2026-11-27T10:00:00.123456789Z");
        assert_eq!(facts.image_id, CONTENT);

        // An exited container with the right identity is a typed report.
        let exited = container(&p, &c, false);
        let facts = assess(
            &request,
            &prepared,
            &daemon("systemd"),
            &image(&repo),
            Some(&exited),
        )
        .unwrap();
        assert!(!facts.running);
        assert_eq!(facts.pid, 0);

        // Wrong exit label, wrong generation, foreign image, missing repo
        // digest, unsupported daemon: refused inside the child.
        for (key, value) in [("io.vprouter.exit", "two"), ("io.vprouter.generation", "2")] {
            let mut v = container_json(&p, &c);
            v["Config"]["Labels"][key] = json!(value);
            let bad: LaunchContainer = serde_json::from_value(v).unwrap();
            assert_eq!(
                assess(
                    &request,
                    &prepared,
                    &daemon("cgroupfs"),
                    &image(&repo),
                    Some(&bad)
                ),
                Err(Error::ContainerMismatch)
            );
        }
        assert!(
            assess(
                &request,
                &prepared,
                &daemon("cgroupfs"),
                &image(&[]),
                Some(&live)
            )
            .is_err()
        );
        assert!(
            assess(
                &request,
                &prepared,
                &daemon("none"),
                &image(&repo),
                Some(&live)
            )
            .is_err()
        );
        // A container whose AppArmor profile the daemon would not give it.
        let mut v = container_json(&p, &c);
        v["AppArmorProfile"] = json!("docker-default");
        let bad: LaunchContainer = serde_json::from_value(v).unwrap();
        assert!(
            assess(
                &request,
                &prepared,
                &daemon("cgroupfs"),
                &image(&repo),
                Some(&bad)
            )
            .is_err()
        );
        // The kinds cannot be crossed.
        let pre = Request::image(&p, None);
        let pre_prepared = pre.prepare().unwrap();
        assert!(
            assess(
                &pre,
                &pre_prepared,
                &daemon("cgroupfs"),
                &image(&repo),
                Some(&live)
            )
            .is_err()
        );
        assert!(
            assess(
                &request,
                &prepared,
                &daemon("cgroupfs"),
                &image(&repo),
                None
            )
            .unwrap()
            .container_id
            .is_none()
        );
    }

    fn container_json(p: &StagingProducer, c: &ContainerId) -> serde_json::Value {
        let spec = p
            .spec(c.as_str(), "2026-11-27T10:00:00.123456789Z", 1)
            .unwrap();
        let stage = p.evidence().unwrap();
        let mut v = super::super::super::tests::container_value(&spec, &stage);
        v["Config"]["Labels"] = json!({
            "io.vprouter.deployment": "launchlab", "io.vprouter.role": "gateway",
            "io.vprouter.exit": "one", "io.vprouter.generation": "1",
        });
        v["Mounts"] = json!([]);
        v["HostConfig"]["Binds"] = json!(null);
        v["HostConfig"]["RestartPolicy"] = json!({"Name":"no","MaximumRetryCount":0});
        v["HostConfig"]["Sysctls"] = json!({"net.ipv4.ip_forward": "1"});
        v
    }

    #[test]
    fn a_local_pin_needs_the_record_the_parent_read() {
        let content_hex = CONTENT.strip_prefix("sha256:").unwrap();
        let reference = format!("{}@sha256:{content_hex}", evidence::LOCAL_PIN_NAME);
        let p = producer(&reference);
        let request = Request::image(&p, None);
        let prepared = request.prepare().unwrap();
        // No record: refused as an image mismatch, and no file was opened.
        assert_eq!(
            assess(&request, &prepared, &daemon("cgroupfs"), &image(&[]), None),
            Err(Error::ImageMismatch)
        );
        let bundle = super::super::super::programs::ReviewedBundle::current().unwrap();
        let record = PinRecord::new(CONTENT, CONTENT, &[], bundle.digest()).unwrap();
        let request = Request::image(&p, Some(&record));
        let prepared = request.prepare().unwrap();
        let facts = assess(&request, &prepared, &daemon("cgroupfs"), &image(&[]), None).unwrap();
        assert!(!facts.running);
        // A record from another bundle is refused.
        let foreign = PinRecord::new(CONTENT, CONTENT, &[], &"e".repeat(64)).unwrap();
        let request = Request::image(&p, Some(&foreign));
        let prepared = request.prepare().unwrap();
        assert!(assess(&request, &prepared, &daemon("cgroupfs"), &image(&[]), None).is_err());
    }

    #[test]
    fn a_deadline_outside_the_budget_never_forks_and_the_parent_stays_pristine() {
        let p = upstream();
        let now = vprouter_core::health::boot_seconds();
        let request = Request::image(&p, None);
        assert_eq!(run(&request, now + 1.).err(), Some(Error::Deadline));
        assert_eq!(
            run(&request, now + HORIZON + 1.).err(),
            Some(Error::Deadline)
        );
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
