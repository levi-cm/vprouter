//! The only place a Docker write verb runs. Reading a Docker reply taints the
//! secret boundary for the life of the process, so the four lifecycle verbs
//! execute in a confined fork-and-die child exactly as the policy query does:
//! the parent connects the sockets, builds the complete request bytes, forks,
//! and receives back a fixed-width packet that is either empty or one 64-hex
//! container ID. No Docker byte, header, status line or error body ever
//! reaches the parent, which stays `pristine()`.
//!
//! The child is confined before it touches the socket: parent-death signal,
//! `clearenv`, `/dev/null` on fds 0-2, every other descriptor closed, identity
//! dropped to root-with-no-privileges, non-dumpable, `PR_SET_NO_NEW_PRIVS`,
//! and the same cBPF filter the query child installs — the write path issues
//! the same `sendto`/`recvfrom`/`close` syscalls on the same descriptors
//! through the same `docker::fixed::exchange`, so `query_filter` is shared
//! rather than re-derived.
use super::docker_query::query_filter;
use super::*;
use rustix::net::{self, RecvFlags, SendFlags};
use std::path::Path;
use vprouter_linux::docker::lifecycle::{ContainerId, GatewayCreate, WriteRequest, fixed::SOCKETS};

/// Per-stage transport budget, the same value the async client uses. A verb's
/// full budget adds the engine's own stop grace (`WriteRequest::budget`), and
/// the request as a whole is allowed three such stages: the version probe, the
/// write, and the slack that keeps a reply from racing the deadline.
const STAGE: Duration = Duration::from_secs(3);
const STAGES: u32 = 3;
/// The widest deadline this module will accept. A stop may legitimately be
/// 30 s of engine grace inside three stages, so the horizon is wider than the
/// query child's two seconds and still bounded.
const HORIZON: f64 = 150.;
/// 32-byte request echo, plus a 64-byte hex container ID for create and
/// nothing at all for the other three verbs.
const ECHO: usize = 32;
const ID: usize = 64;

/// One write verb against one target. There is no free-form variant: a caller
/// supplies either the closed `GatewayCreate` or a parsed container ID.
pub(crate) enum Request {
    Create(GatewayCreate),
    Start(ContainerId),
    Stop(ContainerId, u8),
    Remove(ContainerId),
}
/// What the confined child reported. `container` is `Some` only for create,
/// and the echo proves the child executed this request and not another.
pub(crate) struct Outcome {
    pub(crate) container: Option<ContainerId>,
    pub(crate) echo: [u8; ECHO],
}
impl Request {
    fn write_request(&self) -> Result<WriteRequest> {
        match self {
            Self::Create(create) => WriteRequest::create(create),
            Self::Start(id) => Ok(WriteRequest::start(id)),
            Self::Stop(id, seconds) => WriteRequest::stop(id, *seconds),
            Self::Remove(id) => Ok(WriteRequest::remove(id)),
        }
        .map_err(|_| Error::DockerUnavailable)
    }
    /// The deadline a caller must give `run`. It is derived from the verb, so
    /// a stop's engine grace cannot be mistaken for transport slack.
    pub(crate) fn budget(&self) -> Result<Duration> {
        Ok(self.write_request()?.budget(STAGE).saturating_mul(STAGES))
    }
    /// Binds the reply to this exact request: the complete HTTP bytes the
    /// child is going to send, which already include the verb, the target ID
    /// and the create body.
    fn echo(&self) -> Result<[u8; ECHO]> {
        use sha2::Digest;
        let bytes = self
            .write_request()?
            .request()
            .map_err(|_| Error::DockerUnavailable)?;
        Ok(sha2::Sha256::digest(&bytes).into())
    }
    fn creates(&self) -> bool {
        matches!(self, Self::Create(_))
    }
}

/// Run one verb in a confined child and return its bounded report.
///
/// `end` is a boot-clock deadline that must already cover `Request::budget`;
/// anything shorter is refused here rather than abandoned mid-write.
pub(crate) fn run(request: &Request, end: f64) -> Result<Outcome> {
    let echo = request.echo()?;
    let write = request.write_request()?;
    // Deadline policy first: a caller that cannot hold this verb's own grace
    // period never reaches the fork, the sockets or the daemon.
    check(end)?;
    let now = vprouter_core::health::boot_seconds();
    if end - now < request.budget()?.as_secs_f64() {
        return Err(Error::Deadline);
    }
    process::single_threaded()?;
    secret::seal_parent()?;
    let mut sockets = Sockets::connect(end)?;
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
            // Stdio owns its duplicated OFD references; do not leave a stale
            // OwnedFd alive across close_except's raw descriptor revocation.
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
            let mut writer = vprouter_linux::docker::lifecycle::fixed::Writer::new(
                std::mem::take(&mut sockets.fds),
                end,
            )
            .map_err(|_| Error::DockerUnavailable)?;
            let container = writer.write(&write).map_err(|_| Error::DockerUnavailable)?;
            writer.finish().map_err(|_| Error::DockerUnavailable)?;
            let mut bytes = [0u8; ECHO + ID];
            bytes[..ECHO].copy_from_slice(&echo);
            let length = match container {
                Some(id) if request.creates() => {
                    // `ContainerId` is exactly 64 lowercase hex digits, so this
                    // is a type invariant; it is re-checked because a panic here
                    // would be a confined child dying without a reason code.
                    let id = id.as_str().as_bytes();
                    if id.len() != ID {
                        return Err(Error::ContainerMismatch);
                    }
                    bytes[ECHO..].copy_from_slice(id);
                    ECHO + ID
                }
                // A verb that must not report an ID cannot smuggle one back.
                Some(_) => return Err(Error::ContainerMismatch),
                None if request.creates() => return Err(Error::ContainerMismatch),
                None => ECHO,
            };
            check(end)?;
            ready(&child_channel, rustix::event::PollFlags::OUT, end)?;
            if net::send(
                &child_channel,
                &bytes[..length],
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            )
            .map_err(|_| Error::ChildFailed)?
                != length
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
    let result = child.collect(request, &echo, end);
    child.finish(result.is_ok());
    result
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
    fn creator(&self) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    fn collect(&mut self, request: &Request, echo: &[u8; ECHO], end: f64) -> Result<Outcome> {
        self.creator()?;
        // The child's identity is pinned before it is allowed to proceed.
        if wait_ready(&self.pidfd, Duration::ZERO)? {
            return Err(Error::ChildFailed);
        }
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.pid))
            .map_err(|_| Error::ChildFailed)?;
        let start = process::stat_start(&stat, self.pid)?;
        self.reap.start.set(Some(start));
        self.sockets.verify()?;
        // Releasing the gate is the parent's last word; nothing it sends after
        // this can change what the child does.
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
            // One bounded packet plus EOF, including a final drain after the
            // child is reaped: exit cannot discard a queued report.
            let mut bytes = [0u8; ECHO + ID];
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
        parse(&bytes[..length], request, echo)
    }
    /// Nothing here is left running: a child that did not report is killed and
    /// waited for, so no write can still be in flight after `run` returns.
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

/// Decode the child's fixed packet. Only a 32-byte echo of this request's own
/// bytes, optionally followed by exactly one 64-hex container ID, is accepted.
fn parse(bytes: &[u8], request: &Request, echo: &[u8; ECHO]) -> Result<Outcome> {
    let expected = if request.creates() { ECHO + ID } else { ECHO };
    if bytes.len() != expected || &bytes[..ECHO] != echo.as_slice() {
        return Err(Error::ChildFailed);
    }
    let container = if request.creates() {
        let text = std::str::from_utf8(&bytes[ECHO..]).map_err(|_| Error::ChildFailed)?;
        Some(ContainerId::parse(text).map_err(|_| Error::ContainerMismatch)?)
    } else {
        None
    };
    Ok(Outcome {
        container,
        echo: *echo,
    })
}

/// Pre-connected Docker sockets with a pinned listener origin, exactly as the
/// query child receives them. A write needs two: the compatibility probe and
/// the write itself (`fixed::SOCKETS`). The confined inspect child
/// (`docker_inspect`) reuses the same pinning for its four or six GETs.
pub(super) struct Sockets {
    pub(super) fds: Vec<OwnedFd>,
    _inventory: Vec<super::super::inventory::Registration>,
    metadata: vprouter_linux::storage::Metadata,
    listener_pins: Vec<OwnedFd>,
    _listener_inventory: Vec<super::super::inventory::Registration>,
    listener_credentials: Option<net::UCred>,
}
impl Sockets {
    fn connect(end: f64) -> Result<Self> {
        Self::connect_n(end, SOCKETS)
    }
    /// `count` pinned sockets for one request. Every socket is checked against
    /// the same listener credential and endpoint inode as the first.
    pub(super) fn connect_n(end: f64, count: usize) -> Result<Self> {
        if count == 0 || count > 8 {
            return Err(Error::DescriptorPolicy);
        }
        let metadata = vprouter_linux::storage::metadata(
            Path::new("/run/docker.sock"),
            vprouter_linux::storage::Kind::DockerSocket,
        )
        .map_err(|_| Error::UnsafeInput)?;
        let mut sockets = Self {
            fds: Vec::new(),
            _inventory: Vec::new(),
            metadata,
            listener_pins: Vec::new(),
            _listener_inventory: Vec::new(),
            listener_credentials: None,
        };
        for _ in 0..count {
            check(end)?;
            let fd = net::socket_with(
                net::AddressFamily::UNIX,
                net::SocketType::STREAM,
                net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
                None,
            )
            .map_err(|_| Error::DockerUnavailable)?;
            let inventory = super::super::inventory::Registration::owned(&[fd.as_fd()])?;
            let address =
                net::SocketAddrUnix::new("/run/docker.sock").map_err(|_| Error::UnsafeInput)?;
            match net::connect(&fd, &address) {
                Ok(()) => {}
                Err(rustix::io::Errno::INPROGRESS) => {
                    ready(&fd, rustix::event::PollFlags::OUT, end)?
                }
                Err(_) => return Err(Error::DockerUnavailable),
            }
            if net::sockopt::socket_error(&fd)
                .map_err(|_| Error::DockerUnavailable)?
                .is_err()
            {
                return Err(Error::DockerUnavailable);
            }
            let credentials =
                net::sockopt::socket_peercred(&fd).map_err(|_| Error::DockerUnavailable)?;
            // The listener origin is root and stable across every socket of
            // this request. It identifies the protected endpoint, never the
            // accepting HTTP handler, and the numeric PID is never used to
            // open, adopt or signal anything.
            if credentials.uid.as_raw() != 0
                || credentials.gid.as_raw() != 0
                || sockets
                    .listener_credentials
                    .is_some_and(|old| old != credentials)
            {
                return Err(Error::DockerUnavailable);
            }
            let peer = peer_pidfd(&fd)?;
            let peer_inventory = super::super::inventory::Registration::owned(&[peer.as_fd()])?;
            if wait_ready(&peer, Duration::ZERO)?
                || sockets
                    .listener_pins
                    .iter()
                    .any(|p| wait_ready(p, Duration::ZERO).unwrap_or(true))
            {
                return Err(Error::DockerUnavailable);
            }
            sockets.listener_credentials = Some(credentials);
            sockets.listener_pins.push(peer);
            sockets._listener_inventory.push(peer_inventory);
            sockets.fds.push(fd);
            sockets._inventory.push(inventory);
            sockets.verify()?;
            check(end)?;
        }
        Ok(sockets)
    }
    /// Re-read the endpoint and every pin. A socket that was swapped, a
    /// listener that exited, or a peer credential that changed invalidates the
    /// whole request.
    pub(super) fn verify(&self) -> Result<()> {
        if self.fds.is_empty() {
            // The child took ownership; the parent has nothing left to check.
            return Ok(());
        }
        let current = vprouter_linux::storage::metadata(
            Path::new("/run/docker.sock"),
            vprouter_linux::storage::Kind::DockerSocket,
        )
        .map_err(|_| Error::DockerUnavailable)?;
        if (current.device, current.inode, current.uid, current.mode)
            != (
                self.metadata.device,
                self.metadata.inode,
                self.metadata.uid,
                self.metadata.mode,
            )
            || self.listener_pins.len() != self.fds.len()
            || self._listener_inventory.len() != self.listener_pins.len()
            || self
                .listener_pins
                .iter()
                .zip(&self._listener_inventory)
                .any(|(fd, token)| !token.contains(fd.as_fd()))
            || self
                .listener_pins
                .iter()
                .any(|p| wait_ready(p, Duration::ZERO).unwrap_or(true))
        {
            return Err(Error::DockerUnavailable);
        }
        for (fd, inventory) in self.fds.iter().zip(&self._inventory) {
            if !inventory.contains(fd.as_fd())
                || Some(net::sockopt::socket_peercred(fd).map_err(|_| Error::DockerUnavailable)?)
                    != self.listener_credentials
            {
                return Err(Error::DockerUnavailable);
            }
        }
        Ok(())
    }
}
fn peer_pidfd(fd: impl AsFd) -> Result<OwnedFd> {
    let mut peer = -1i32;
    let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
    // SAFETY: the kernel writes one initialized int and its exact length. On
    // success SO_PEERPIDFD returns a new owned CLOEXEC descriptor; unsupported
    // kernels refuse, with no numeric-PID fallback.
    cv(
        unsafe {
            libc::getsockopt(
                fd.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&mut peer as *mut i32).cast(),
                &mut length,
            )
        },
        Error::DockerUnavailable,
    )?;
    if peer < 0 {
        return Err(Error::DescriptorPolicy);
    }
    // SAFETY: a fresh descriptor the kernel just created for this call and
    // that nothing else owns.
    let peer = unsafe { OwnedFd::from_raw_fd(peer) };
    if length as usize != std::mem::size_of::<i32>()
        || peer.as_raw_fd() < 3
        || !descriptor_cloexec(peer.as_raw_fd())?
    {
        return Err(Error::DescriptorPolicy);
    }
    Ok(peer)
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

/// The child's release gate: one byte from the parent, read through the only
/// channel the filter admits. `secret::gate` is the same handshake, but its
/// deadline check is pinned to the query child's two-second horizon, which a
/// 30-second engine stop grace cannot fit.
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
    use vprouter_linux::docker::lifecycle::{ContainerName, ImageId, LabelValue, TunDevice};

    fn id(byte: char) -> ContainerId {
        ContainerId::parse(&std::iter::repeat_n(byte, 64).collect::<String>()).unwrap()
    }
    fn create() -> Request {
        Request::Create(
            GatewayCreate::new(
                ContainerName::parse("vprouter-v2-gateway-one").unwrap(),
                ImageId::parse(&format!("sha256:{}", "a".repeat(64))).unwrap(),
                LabelValue::parse("launchlab").unwrap(),
                LabelValue::parse("one").unwrap(),
                1,
                TunDevice::Absent,
            )
            .unwrap(),
        )
    }
    #[test]
    fn every_verb_and_target_has_its_own_request_echo() {
        let requests = [
            create(),
            Request::Start(id('a')),
            Request::Start(id('b')),
            Request::Stop(id('a'), 5),
            Request::Stop(id('a'), 6),
            Request::Remove(id('a')),
        ];
        let echoes: Vec<_> = requests.iter().map(|r| r.echo().unwrap()).collect();
        for (i, left) in echoes.iter().enumerate() {
            assert_eq!(*left, requests[i].echo().unwrap(), "echo is deterministic");
            for right in &echoes[i + 1..] {
                assert_ne!(left, right, "distinct requests share an echo");
            }
        }
    }
    #[test]
    fn a_report_must_echo_this_request_and_carry_an_id_only_for_create() {
        let create = create();
        let echo = create.echo().unwrap();
        let mut packet = [0u8; ECHO + ID];
        packet[..ECHO].copy_from_slice(&echo);
        packet[ECHO..].copy_from_slice("e".repeat(64).as_bytes());
        let outcome = parse(&packet, &create, &echo).unwrap();
        assert_eq!(outcome.container.unwrap().as_str(), "e".repeat(64));
        assert_eq!(outcome.echo, echo);

        // A truncated packet, a foreign echo, a non-hex ID and a create reply
        // without an ID are all refused.
        assert!(parse(&packet[..ECHO], &create, &echo).is_err());
        let start = Request::Start(id('a'));
        assert!(parse(&packet, &start, &start.echo().unwrap()).is_err());
        let mut foreign = packet;
        foreign[0] ^= 0xff;
        assert!(parse(&foreign, &create, &echo).is_err());
        let mut text = packet;
        text[ECHO] = b'z';
        assert_eq!(
            parse(&text, &create, &echo).err().unwrap(),
            Error::ContainerMismatch
        );
        // A verb with no reply body accepts the echo alone and nothing more.
        let mut short = [0u8; ECHO];
        short.copy_from_slice(&start.echo().unwrap());
        assert!(
            parse(&short, &start, &start.echo().unwrap())
                .unwrap()
                .container
                .is_none()
        );
        assert!(parse(&packet, &start, &start.echo().unwrap()).is_err());
    }
    #[test]
    fn a_deadline_that_cannot_hold_the_engine_grace_never_reaches_the_daemon() {
        // A stop asks the engine to wait before SIGKILL, so its budget is far
        // wider than a create's; both are refused before any fork when the
        // caller's deadline is too short.
        let now = vprouter_core::health::boot_seconds();
        let stop = Request::Stop(id('a'), vprouter_linux::docker::lifecycle::MAX_STOP_SECONDS);
        assert!(stop.budget().unwrap() > create().budget().unwrap());
        assert_eq!(run(&stop, now + 1.).err().unwrap(), Error::Deadline);
        assert_eq!(run(&create(), now + 1.).err().unwrap(), Error::Deadline);
        // A deadline beyond the horizon is equally refused, and nothing in
        // either path has read a Docker byte.
        assert_eq!(
            run(&create(), now + HORIZON + 1.).err().unwrap(),
            Error::Deadline
        );
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
