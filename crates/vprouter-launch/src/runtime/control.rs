//! `control.sock`: root-only `SOCK_SEQPACKET`, one request per connection,
//! served from the owner's single-threaded poll loop (no threads, no tokio).
//!
//! Per connection, in order:
//! 1. `SO_PEERCRED` must be uid 0 ([`PeerPolicy`]) — checked before a byte is
//!    read;
//! 2. the pending datagram is peeked with `MSG_TRUNC`: longer than
//!    `MAX_REQUEST_BYTES` is `OversizeRequest`, undecodable is
//!    `MalformedRequest`, another protocol is `UnsupportedProtocol`;
//! 3. `Connection::request` consumes exactly that one datagram (and at most
//!    one `SCM_RIGHTS` descriptor); a request/descriptor mismatch is
//!    `MissingAuthKey` / `UnexpectedDescriptor`;
//! 4. one reply, then the connection is shut down. A second datagram on the
//!    same connection is never read.
//!
//! `Status` returns the held document; `Probe` is `ProbeUnavailable`;
//! `Enroll{exit}` checks the exit, `verify_auth_key`s the descriptor by
//! `fstat` only, and hands it to the WP-G seam [`enroll`]. The owner never
//! reads the key, so `secret_boundary::pristine()` stays true.
//!
//! Core (`vprouter_core::control_message`) has no listener `bind`/`accept`;
//! [`Listener`] implements them dirfd-relative here.
use super::super::{Error, Result};
use super::{Seam, Unavailable, dir::RuntimeDir};
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use vprouter_core::control_message::{
    self as wire, Connection, MAX_REQUEST_BYTES, Refusal, Reply, Request, TrustedUid,
};
use vprouter_core::status_document::StatusDocument;

/// Per-connection bound: the whole request/reply exchange.
pub(crate) const CONNECTION_SECONDS: f64 = 1.;
/// Connections served per loop tick; the rest wait in the backlog.
pub(crate) const PER_TICK: usize = 4;
const BACKLOG: i32 = 8;

/// WP-G seam: the confined enrollment role takes custody of the auth-key
/// descriptor. Today there is no product enrollment role, so the descriptor is
/// closed unread and the request is refused.
pub(crate) fn enroll(exit: &str, key: OwnedFd) -> std::result::Result<(), Unavailable> {
    let _ = exit;
    drop(key);
    Err(Unavailable(Seam::Enrollment))
}

/// Who may talk to the owner. Production is always [`PeerPolicy::Root`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerPolicy {
    Root,
    /// Test-only injected credential check (exact uid).
    #[cfg(test)]
    Uid(u32),
}
impl PeerPolicy {
    fn admit(self, socket: BorrowedFd<'_>) -> bool {
        match self {
            Self::Root => wire::require_root_peer(socket).is_ok(),
            #[cfg(test)]
            Self::Uid(uid) => wire::peer_credentials(socket).is_ok_and(|p| p.uid == uid),
        }
    }
    fn key_owner(self) -> TrustedUid {
        match self {
            Self::Root => TrustedUid::ROOT,
            #[cfg(test)]
            Self::Uid(_) => TrustedUid::current_process_for_tests(),
        }
    }
}

/// What the server needs from the owner.
pub(crate) trait Context {
    fn document(&self) -> Option<StatusDocument>;
    /// `Some(enabled)` for a configured exit.
    fn exit_enabled(&self, exit: &str) -> Option<bool>;
    fn stopping(&self) -> bool;
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> std::result::Result<(), Unavailable>;
}

/// What one connection resulted in (for tests and the stop report).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Served {
    Replied(Reply),
    /// The peer vanished or never sent a frame; nothing to answer.
    Dropped,
}

fn refused(r: Refusal) -> Reply {
    Reply::refused(r)
}

fn wait_readable(socket: BorrowedFd<'_>, end: f64) -> bool {
    use rustix::event::{PollFd, PollFlags, poll};
    loop {
        let remaining = end - vprouter_core::health::boot_seconds();
        if remaining.partial_cmp(&0.) != Some(std::cmp::Ordering::Greater) {
            return false;
        }
        let Ok(timeout) = rustix::time::Timespec::try_from(std::time::Duration::from_secs_f64(
            remaining.min(0.1),
        )) else {
            return false;
        };
        let mut fds = [PollFd::new(&socket, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return !fds[0].revents().is_empty(),
            Err(_) => return false,
        }
    }
}

/// Classify the peeked datagram before consuming it.
fn classify(bytes: &[u8]) -> std::result::Result<Request, Refusal> {
    match wire::decode_request(bytes) {
        Ok(request) => Ok(request),
        Err(_) => {
            let protocol = serde_json::from_slice::<serde_json::Value>(bytes)
                .ok()
                .and_then(|v| v.get("protocol").and_then(serde_json::Value::as_u64));
            match protocol {
                Some(p) if p != u64::from(wire::PROTOCOL) => Err(Refusal::UnsupportedProtocol),
                _ => Err(Refusal::MalformedRequest),
            }
        }
    }
}

/// Decide the reply for one accepted connection. Never panics; every path
/// ends in exactly one reply or a drop.
fn decide(
    socket: &OwnedFd,
    connection: &mut Connection,
    policy: PeerPolicy,
    context: &mut dyn Context,
    end: f64,
) -> Option<Reply> {
    if !policy.admit(socket.as_fd()) {
        return Some(refused(Refusal::PeerNotRoot));
    }
    if !wait_readable(socket.as_fd(), end) {
        return None;
    }
    let mut peek = [0u8; MAX_REQUEST_BYTES];
    let length = match rustix::net::recv(
        socket,
        &mut peek,
        RecvFlags::PEEK | RecvFlags::TRUNC | RecvFlags::DONTWAIT,
    ) {
        Ok((_, 0)) | Err(_) => return None,
        Ok((_, length)) => length,
    };
    if length > MAX_REQUEST_BYTES {
        return Some(refused(Refusal::OversizeRequest));
    }
    let expected = match classify(&peek[..length]) {
        Ok(request) => request,
        Err(refusal) => return Some(refused(refusal)),
    };
    let (request, key) = match connection.request(end) {
        Ok(pair) => pair,
        Err(_) if expected.carries_descriptor() => {
            return Some(refused(Refusal::MissingAuthKey));
        }
        Err(_) => return Some(refused(Refusal::UnexpectedDescriptor)),
    };
    Some(match (request, key) {
        (Request::Status, None) => match context.document() {
            Some(document) => Reply::Status { document },
            None => refused(Refusal::StatusUnavailable),
        },
        (Request::Probe, None) if context.stopping() => refused(Refusal::Stopping),
        (Request::Probe, None) => refused(Refusal::ProbeUnavailable),
        (Request::Enroll { exit }, Some(key)) => {
            if context.stopping() {
                return Some(refused(Refusal::Stopping));
            }
            match context.exit_enabled(&exit) {
                None => refused(Refusal::UnknownExit),
                Some(false) => refused(Refusal::ExitDisabled),
                Some(true) => {
                    if wire::verify_auth_key(key.as_fd(), policy.key_owner()).is_err() {
                        refused(Refusal::UnsafeAuthKey)
                    } else {
                        match context.enroll(&exit, key) {
                            Ok(()) => Reply::Accepted { exit },
                            // The guard cannot take an enrollment now (no
                            // activated custody, or the guard is gone).
                            Err(_) => refused(Refusal::EnrollmentUnavailable),
                        }
                    }
                }
            }
        }
        // `Connection::request` already enforces the pairing.
        (_, _) => refused(Refusal::MalformedRequest),
    })
}

/// Serve exactly one request on an accepted socket.
pub(crate) fn serve(socket: OwnedFd, policy: PeerPolicy, context: &mut dyn Context) -> Served {
    let end = wire::deadline(CONNECTION_SECONDS);
    // `Connection` owns a duplicate so `decide` can peek/peercred on the
    // original; both close when this function returns.
    let Ok(duplicate) = socket.try_clone() else {
        return Served::Dropped;
    };
    let mut connection = Connection::accepted(duplicate);
    match decide(&socket, &mut connection, policy, context, end) {
        Some(reply) => {
            let _ = connection.reply(&reply, end);
            discard_queued(&socket);
            let _ = rustix::net::shutdown(&socket, rustix::net::Shutdown::Both);
            Served::Replied(reply)
        }
        None => Served::Dropped,
    }
}

/// Datagrams discarded after the reply, at most.
const DISCARD: usize = 4;

/// Discard (without decoding) datagrams the peer queued but this connection
/// never consumed: a refused frame, or a second request. Closing a unix
/// socket with unread data resets the peer before it can read the reply.
/// Bounded; any passed descriptor is closed by the kernel (`MSG_CTRUNC`).
fn discard_queued(socket: &OwnedFd) {
    let mut sink = [0u8; 64];
    for _ in 0..DISCARD {
        match rustix::net::recv(socket, &mut sink, RecvFlags::TRUNC | RecvFlags::DONTWAIT) {
            Ok((_, 0)) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// The bound, listening `control.sock`.
pub(crate) struct Listener {
    socket: OwnedFd,
    /// Owner-private inventory custody of `socket` (see `RuntimeDir`).
    _inventory: super::super::inventory::Registration,
}
impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}
impl Listener {
    /// Bind `control.sock` inside the retained runtime directory, resolved
    /// through `/proc/self/fd/<dirfd>` so no path component is re-walked. A
    /// stale entry is unlinked only if it is a socket.
    pub(crate) fn bind(dir: &RuntimeDir) -> Result<Self> {
        use rustix::fs::{AtFlags, FileType, Mode};
        dir.verify()?;
        let name = super::dir::CONTROL;
        match rustix::fs::statat(dir.fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => {
                rustix::fs::unlinkat(dir.fd(), name, AtFlags::empty())
                    .map_err(|_| Error::OwnershipMismatch)?;
            }
            _ => return Err(Error::OwnershipMismatch),
        }
        let socket = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| Error::UnsupportedPlatform)?;
        let path = format!("/proc/self/fd/{}/{name}", dir.fd().as_raw_fd());
        let address =
            rustix::net::SocketAddrUnix::new(path.as_str()).map_err(|_| Error::UnsafeInput)?;
        rustix::net::bind(&socket, &address).map_err(|_| Error::OwnershipMismatch)?;
        rustix::fs::chmodat(dir.fd(), name, Mode::from_raw_mode(0o600), AtFlags::empty())
            .map_err(|_| Error::OwnershipMismatch)?;
        let st = rustix::fs::statat(dir.fd(), name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| Error::OwnershipMismatch)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Socket
            || st.st_mode & 0o7777 != 0o600
            || st.st_uid != dir.uid()
        {
            return Err(Error::OwnershipMismatch);
        }
        rustix::net::listen(&socket, BACKLOG).map_err(|_| Error::UnsupportedPlatform)?;
        let _inventory = super::super::inventory::Registration::owned(&[socket.as_fd()])?;
        Ok(Self { socket, _inventory })
    }
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
    /// Non-blocking accept; `None` when the backlog is empty.
    pub(crate) fn accept(&self) -> Result<Option<OwnedFd>> {
        match rustix::net::accept_with(&self.socket, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
            Ok(fd) => Ok(Some(fd)),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(None),
            Err(rustix::io::Errno::CONNABORTED) => Ok(None),
            Err(_) => Err(Error::UnsupportedPlatform),
        }
    }
    /// Serve at most [`PER_TICK`] pending connections.
    pub(crate) fn serve_pending(&self, policy: PeerPolicy, context: &mut dyn Context) -> usize {
        let mut served = 0;
        while served < PER_TICK {
            match self.accept() {
                Ok(Some(socket)) => {
                    serve(socket, policy, context);
                    served += 1;
                }
                Ok(None) | Err(_) => break,
            }
        }
        served
    }
}

#[cfg(test)]
mod tests {
    use super::super::status;
    use super::*;
    use std::io::{Seek, Write};

    struct Fake {
        document: Option<StatusDocument>,
        stopping: bool,
        enrolled: Vec<(String, u64, u64)>,
        accept: bool,
    }
    impl Fake {
        fn new() -> Self {
            let rows = status::exit_rows(&status::tests::config());
            Self {
                document: Some(
                    status::document(
                        &status::tests::identity(),
                        &rows,
                        status::Condition::Starting,
                        status::tests::CLOCK,
                    )
                    .unwrap(),
                ),
                stopping: false,
                enrolled: Vec::new(),
                accept: false,
            }
        }
    }
    impl Context for Fake {
        fn document(&self) -> Option<StatusDocument> {
            self.document.clone()
        }
        fn exit_enabled(&self, exit: &str) -> Option<bool> {
            match exit {
                "a" | "c" => Some(true),
                "b" => Some(false),
                _ => None,
            }
        }
        fn stopping(&self) -> bool {
            self.stopping
        }
        fn enroll(&mut self, exit: &str, key: OwnedFd) -> std::result::Result<(), Unavailable> {
            // Prove the owner forwarded the descriptor unread: offset 0.
            let offset = rustix::fs::seek(&key, rustix::fs::SeekFrom::Current(0)).unwrap();
            let size = rustix::fs::fstat(&key).unwrap().st_size as u64;
            self.enrolled.push((exit.into(), offset, size));
            if self.accept {
                Ok(())
            } else {
                enroll(exit, key)
            }
        }
    }

    fn me() -> PeerPolicy {
        PeerPolicy::Uid(rustix::process::geteuid().as_raw())
    }

    fn exchange(
        policy: PeerPolicy,
        fake: &mut Fake,
        request: &Request,
        key: Option<BorrowedFd<'_>>,
    ) -> (Reply, Served) {
        let (server, client) = wire::pair().unwrap();
        // Send first (SEQPACKET buffers it), serve, then read the reply.
        let bytes = wire::encode_request(request).unwrap();
        send_raw(&client, &bytes, key);
        let served = serve(server, policy, fake);
        let reply = read_reply(&client);
        (reply, served)
    }

    fn send_raw(socket: &OwnedFd, bytes: &[u8], key: Option<BorrowedFd<'_>>) {
        let rights: Vec<BorrowedFd<'_>> = key.into_iter().collect();
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = rustix::net::SendAncillaryBuffer::new(&mut space);
        if !rights.is_empty() {
            assert!(ancillary.push(rustix::net::SendAncillaryMessage::ScmRights(&rights)));
        }
        rustix::net::sendmsg(
            socket,
            &[std::io::IoSlice::new(bytes)],
            &mut ancillary,
            rustix::net::SendFlags::NOSIGNAL,
        )
        .unwrap();
    }

    fn read_reply(socket: &OwnedFd) -> Reply {
        let mut buf = vec![0u8; wire::MAX_REPLY_BYTES];
        let (n, _) = rustix::net::recv(socket, &mut buf, RecvFlags::DONTWAIT).unwrap();
        wire::decode_reply(&buf[..n]).unwrap()
    }

    fn key_file(mode: u32) -> std::fs::File {
        use std::os::unix::fs::PermissionsExt;
        let scratch = super::super::dir::tests::Scratch::new("key");
        let path = scratch.0.join("k");
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(b"tskey-synthetic-not-a-secret").unwrap();
        file.rewind().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        // nlink is now 0; re-link is impossible, so use a fresh hard-linked
        // file instead for the happy path (see `fresh_key`).
        drop(scratch);
        file
    }

    /// A 0600 key with exactly one link that outlives its scratch dir.
    fn fresh_key() -> (super::super::dir::tests::Scratch, std::fs::File) {
        use std::os::unix::fs::PermissionsExt;
        let scratch = super::super::dir::tests::Scratch::new("key");
        let path = scratch.0.join("k");
        std::fs::write(&path, b"tskey-synthetic-not-a-secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (scratch, file)
    }

    #[test]
    fn status_round_trip_and_probe_refusal() {
        let mut fake = Fake::new();
        let (reply, _) = exchange(me(), &mut fake, &Request::Status, None);
        assert_eq!(
            reply,
            Reply::Status {
                document: fake.document.clone().unwrap()
            }
        );
        let (reply, _) = exchange(me(), &mut fake, &Request::Probe, None);
        assert_eq!(reply, Reply::refused(Refusal::ProbeUnavailable));
        fake.document = None;
        let (reply, _) = exchange(me(), &mut fake, &Request::Status, None);
        assert_eq!(reply, Reply::refused(Refusal::StatusUnavailable));
        fake.stopping = true;
        let (reply, _) = exchange(me(), &mut fake, &Request::Probe, None);
        assert_eq!(reply, Reply::refused(Refusal::Stopping));
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn enroll_forwards_the_descriptor_unread() {
        let mut fake = Fake::new();
        let (_scratch, key) = fresh_key();
        let enroll = Request::Enroll { exit: "a".into() };
        let (reply, _) = exchange(me(), &mut fake, &enroll, Some(key.as_fd()));
        // Seam is Unavailable today -> typed refusal, never Accepted.
        assert_eq!(reply, Reply::refused(Refusal::EnrollmentUnavailable));
        assert_eq!(fake.enrolled, [("a".into(), 0, 28)]);
        fake.accept = true;
        let (reply, _) = exchange(me(), &mut fake, &enroll, Some(key.as_fd()));
        assert_eq!(reply, Reply::Accepted { exit: "a".into() });
        // Unknown and disabled exits never reach the seam.
        let before = fake.enrolled.len();
        for (exit, expect) in [("zz", Refusal::UnknownExit), ("b", Refusal::ExitDisabled)] {
            let (reply, _) = exchange(
                me(),
                &mut fake,
                &Request::Enroll { exit: exit.into() },
                Some(key.as_fd()),
            );
            assert_eq!(reply, Reply::refused(expect));
        }
        // A world-readable key is refused by fstat alone.
        let unsafe_key = key_file(0o644);
        let (reply, _) = exchange(me(), &mut fake, &enroll, Some(unsafe_key.as_fd()));
        assert_eq!(reply, Reply::refused(Refusal::UnsafeAuthKey));
        assert_eq!(fake.enrolled.len(), before);
        fake.stopping = true;
        let (reply, _) = exchange(me(), &mut fake, &enroll, Some(key.as_fd()));
        assert_eq!(reply, Reply::refused(Refusal::Stopping));
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn descriptor_pairing_is_enforced() {
        let mut fake = Fake::new();
        let (_scratch, key) = fresh_key();
        // Enroll without a descriptor.
        let (server, client) = wire::pair().unwrap();
        send_raw(
            &client,
            &wire::encode_request(&Request::Enroll { exit: "a".into() }).unwrap(),
            None,
        );
        serve(server, me(), &mut fake);
        assert_eq!(read_reply(&client), Reply::refused(Refusal::MissingAuthKey));
        // Status with a descriptor.
        let (server, client) = wire::pair().unwrap();
        send_raw(
            &client,
            &wire::encode_request(&Request::Status).unwrap(),
            Some(key.as_fd()),
        );
        serve(server, me(), &mut fake);
        assert_eq!(
            read_reply(&client),
            Reply::refused(Refusal::UnexpectedDescriptor)
        );
        assert!(fake.enrolled.is_empty());
    }

    #[test]
    fn oversize_garbage_protocol_and_second_request_are_refused() {
        let mut fake = Fake::new();
        let cases: Vec<(Vec<u8>, Refusal)> = vec![
            (vec![b'{'; MAX_REQUEST_BYTES + 1], Refusal::OversizeRequest),
            (b"not json".to_vec(), Refusal::MalformedRequest),
            (
                br#"{"protocol":1,"request":{"kind":"reboot"}}"#.to_vec(),
                Refusal::MalformedRequest,
            ),
            (
                br#"{"protocol":2,"request":{"kind":"status"}}"#.to_vec(),
                Refusal::UnsupportedProtocol,
            ),
        ];
        for (bytes, expect) in cases {
            let (server, client) = wire::pair().unwrap();
            send_raw(&client, &bytes, None);
            serve(server, me(), &mut fake);
            assert_eq!(read_reply(&client), Reply::refused(expect));
        }
        // Two requests on one connection: exactly one reply, then EOF.
        let (server, client) = wire::pair().unwrap();
        let status = wire::encode_request(&Request::Status).unwrap();
        send_raw(&client, &status, None);
        send_raw(&client, &status, None);
        serve(server, me(), &mut fake);
        assert!(matches!(read_reply(&client), Reply::Status { .. }));
        let mut buf = [0u8; 16];
        assert_eq!(
            rustix::net::recv(&client, &mut buf, RecvFlags::DONTWAIT).map(|r| r.0),
            Ok(0),
            "the connection is closed after one reply"
        );
        // A peer that connects and sends nothing is dropped within the bound.
        let (server, client) = wire::pair().unwrap();
        assert_eq!(serve(server, me(), &mut fake), Served::Dropped);
        drop(client);
    }

    #[test]
    fn non_root_peer_is_refused_before_reading() {
        let mut fake = Fake::new();
        let other = PeerPolicy::Uid(rustix::process::geteuid().as_raw().wrapping_add(1));
        let (reply, served) = exchange(other, &mut fake, &Request::Status, None);
        assert_eq!(reply, Reply::refused(Refusal::PeerNotRoot));
        assert!(matches!(served, Served::Replied(_)));
        if !rustix::process::geteuid().is_root() {
            // The production policy refuses this (non-root) test process.
            let (reply, _) = exchange(PeerPolicy::Root, &mut fake, &Request::Status, None);
            assert_eq!(reply, Reply::refused(Refusal::PeerNotRoot));
        }
    }

    #[test]
    fn listener_binds_0600_in_runtime_dir_and_round_trips() {
        let scratch = super::super::dir::tests::Scratch::new("ctl");
        let dir = RuntimeDir::at(&scratch.runtime(), super::super::dir::tests::D).unwrap();
        // A stale non-socket entry is never removed.
        dir.write_atomic(super::super::dir::CONTROL, b"x", 0o600)
            .unwrap();
        assert!(Listener::bind(&dir).is_err());
        rustix::fs::unlinkat(
            dir.fd(),
            super::super::dir::CONTROL,
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();
        let listener = Listener::bind(&dir).unwrap();
        drop(listener);
        // A stale socket is replaced.
        let listener = Listener::bind(&dir).unwrap();
        let path = dir.path().join(super::super::dir::CONTROL);
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let meta = std::fs::symlink_metadata(&path).unwrap();
            assert!(meta.file_type().is_socket());
            assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        }
        assert!(listener.accept().unwrap().is_none());
        let mut fake = Fake::new();
        assert_eq!(listener.serve_pending(me(), &mut fake), 0);
        // Connect, queue the request (SEQPACKET buffers it), serve, read.
        let client = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        // The scratch path can exceed `sun_path`; go through the dirfd.
        let short = format!(
            "/proc/self/fd/{}/{}",
            std::os::fd::AsRawFd::as_raw_fd(&dir.fd()),
            super::super::dir::CONTROL
        );
        let address = rustix::net::SocketAddrUnix::new(short.as_str()).unwrap();
        rustix::net::connect(&client, &address).unwrap();
        send_raw(
            &client,
            &wire::encode_request(&Request::Status).unwrap(),
            None,
        );
        assert_eq!(listener.serve_pending(me(), &mut fake), 1);
        assert!(matches!(read_reply(&client), Reply::Status { .. }));
        drop(listener);
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
