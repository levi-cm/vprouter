//! The frozen `control.sock` wire protocol (WP-I).
//!
//! The owner listens on a root-only `AF_UNIX`/`SOCK_SEQPACKET` socket at
//! `/run/vprouter-v2/<digest>/control.sock`, inside a 0700 root-owned
//! directory. Every accepted connection is checked with `SO_PEERCRED` and
//! refused unless the peer uid is 0 ([`Connection::require_root`]).
//!
//! The protocol is deliberately tiny: **exactly one request per connection**,
//! one reply, then shutdown. [`Connection`] is a typed one-shot handle that
//! makes a second read on the same connection impossible, and [`Client`]
//! consumes itself on the single round trip.
//!
//! For [`Request::Enroll`] the Tailscale auth key travels **only** as a file
//! descriptor passed with `SCM_RIGHTS`; there is no field anywhere in this
//! module that could carry key bytes. The CLI opens the file with
//! `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` and never reads it ([`open_auth_key`]); the
//! owner re-checks the descriptor it received ([`verify_auth_key`]) and
//! forwards it to the confined one-shot enrollment role, so neither process
//! leaves `secret_boundary::pristine()`.
use crate::{
    config::label,
    reason::{Reason, Result, err},
    status_document::StatusDocument,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec},
    fs::{FileType, Mode, OFlags, fstat, open, openat},
    net::{
        self, AddressFamily, RecvFlags, ReturnFlags, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Component, Path},
    time::Duration,
};

/// Wire protocol version. A peer refuses any other value.
pub const PROTOCOL: u32 = 1;
/// Upper bound on an encoded request datagram.
pub const MAX_REQUEST_BYTES: usize = 4096;
/// Upper bound on an encoded reply datagram. A reply may embed one
/// [`StatusDocument`], so this is the document bound plus envelope slack.
pub const MAX_REPLY_BYTES: usize = crate::status_document::MAX_BYTES + 4096;
/// Default bounded round-trip budget for the CLI, in seconds.
pub const DEFAULT_TIMEOUT_SECONDS: f64 = 5.;
/// Largest auth-key file the CLI will pass. The contents are never read here;
/// this only refuses an obviously wrong file.
pub const MAX_AUTH_KEY_BYTES: u64 = 1024;
/// Longest absolute path accepted for an auth-key file.
const MAX_PATH_BYTES: usize = 4096;
/// Most components an auth-key path may have.
const MAX_PATH_COMPONENTS: usize = 24;
/// Longest single `poll` slice, so a deadline is re-evaluated regularly.
const POLL_SLICE_SECONDS: f64 = 1.;
/// Pending-connection backlog for the owner's listening socket.
const LISTEN_BACKLOG: i32 = 8;

/// Which uid a descriptor-relative check must find.
///
/// `ROOT` is the only value any production path may use. The test constructor
/// exists so that the in-process CLI tests can build a fixture tree in a
/// temporary directory owned by the running user; it is `#[doc(hidden)]`, is
/// never reachable from argv, env or any wire message, and the production
/// entry points take `TrustedUid::ROOT` unconditionally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedUid(u32);
impl TrustedUid {
    pub const ROOT: Self = Self(0);
    pub const fn raw(self) -> u32 {
        self.0
    }
    /// Test-only: trust the effective uid of this process instead of root.
    #[doc(hidden)]
    pub fn current_process_for_tests() -> Self {
        Self(rustix::process::geteuid().as_raw())
    }
}

/// What the CLI asks the owner for. `Status` returns the published document as
/// the owner currently holds it; `Probe` asks for exactly one fresh sample.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Probe,
    /// Enroll one exit. The auth key is **not** in this message: it arrives as
    /// a single `SCM_RIGHTS` descriptor on the same datagram.
    Enroll {
        exit: String,
    },
}
impl Request {
    /// Whether this request must be accompanied by exactly one descriptor.
    pub const fn carries_descriptor(&self) -> bool {
        matches!(self, Self::Enroll { .. })
    }
    fn validate(&self) -> Result<()> {
        match self {
            Self::Status | Self::Probe => Ok(()),
            Self::Enroll { exit } => label(exit, 32),
        }
    }
}

/// Typed refusal codes. No untrusted text ever travels in a reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// `SO_PEERCRED` reported a uid other than 0.
    PeerNotRoot,
    UnsupportedProtocol,
    MalformedRequest,
    OversizeRequest,
    /// `Enroll` arrived without its `SCM_RIGHTS` descriptor.
    MissingAuthKey,
    /// A descriptor was passed with a request that must not carry one.
    UnexpectedDescriptor,
    /// The passed descriptor is not a root-owned 0600/0400 regular file.
    UnsafeAuthKey,
    UnknownExit,
    ExitDisabled,
    EnrollmentInProgress,
    /// The owner is not in a custody state where enrollment can be attempted,
    /// or the enrollment seam is not wired on this build. A typed refusal, not
    /// `Internal`: the request was well formed and the peer was authorized, so
    /// the operator needs to know the owner declined rather than faulted.
    EnrollmentUnavailable,
    ProbeUnavailable,
    StatusUnavailable,
    Busy,
    Stopping,
    Internal,
}

/// What the owner answers. Every variant is public-only: the only payload is a
/// [`StatusDocument`], which is itself public by construction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    /// The document as last published.
    Status {
        document: StatusDocument,
    },
    /// Exactly one fresh sample, taken for this request.
    Sample {
        document: StatusDocument,
    },
    /// The auth-key descriptor was handed to the confined enrollment role.
    /// No key bytes were read by the owner parent.
    Accepted {
        exit: String,
    },
    Refused {
        reason: Refusal,
    },
}
impl Reply {
    pub const fn refused(reason: Refusal) -> Self {
        Self::Refused { reason }
    }
    fn validate(&self) -> Result<()> {
        match self {
            Self::Status { document } | Self::Sample { document } => document.validate(),
            Self::Accepted { exit } => label(exit, 32),
            Self::Refused { .. } => Ok(()),
        }
    }
}

/// `{protocol, request}` — the versioned request datagram.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub protocol: u32,
    pub request: Request,
}
/// `{protocol, reply}` — the versioned reply datagram.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyEnvelope {
    pub protocol: u32,
    pub reply: Reply,
}

pub fn encode_request(request: &Request) -> Result<Vec<u8>> {
    request.validate()?;
    let bytes = serde_json::to_vec(&RequestEnvelope {
        protocol: PROTOCOL,
        request: request.clone(),
    })
    .map_err(|_| err(Reason::InvalidSchema))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(err(Reason::InvalidSchema));
    }
    Ok(bytes)
}
pub fn decode_request(bytes: &[u8]) -> Result<Request> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(err(Reason::InvalidSchema));
    }
    let envelope: RequestEnvelope =
        serde_json::from_slice(bytes).map_err(|_| err(Reason::InvalidSchema))?;
    if envelope.protocol != PROTOCOL {
        return Err(err(Reason::InvalidSchema));
    }
    envelope.request.validate()?;
    Ok(envelope.request)
}
pub fn encode_reply(reply: &Reply) -> Result<Vec<u8>> {
    reply.validate()?;
    let bytes = serde_json::to_vec(&ReplyEnvelope {
        protocol: PROTOCOL,
        reply: reply.clone(),
    })
    .map_err(|_| err(Reason::InvalidSchema))?;
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(err(Reason::InvalidSchema));
    }
    Ok(bytes)
}
pub fn decode_reply(bytes: &[u8]) -> Result<Reply> {
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(err(Reason::InvalidSchema));
    }
    let envelope: ReplyEnvelope =
        serde_json::from_slice(bytes).map_err(|_| err(Reason::InvalidSchema))?;
    if envelope.protocol != PROTOCOL {
        return Err(err(Reason::InvalidSchema));
    }
    envelope.reply.validate()?;
    Ok(envelope.reply)
}

/// The peer of a control connection, as the kernel reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
}

/// `SO_PEERCRED` on a connected unix socket. The kernel fills this in at
/// connect time, so it cannot be forged by the peer.
pub fn peer_credentials(socket: BorrowedFd<'_>) -> Result<Peer> {
    let credentials =
        net::sockopt::socket_peercred(socket).map_err(|_| err(Reason::StorageUnavailable))?;
    Ok(Peer {
        uid: credentials.uid.as_raw(),
        gid: credentials.gid.as_raw(),
    })
}
/// Refuse any peer that is not uid 0 (P55 §2.3).
pub fn require_root_peer(socket: BorrowedFd<'_>) -> Result<Peer> {
    let peer = peer_credentials(socket)?;
    if peer.uid != TrustedUid::ROOT.raw() {
        return Err(err(Reason::PolicyUnapproved));
    }
    Ok(peer)
}

/// A boot-clock deadline `seconds` from now. All waits in this module are
/// bounded against `CLOCK_BOOTTIME`, which no clock adjustment can move.
pub fn deadline(seconds: f64) -> f64 {
    crate::health::boot_seconds() + seconds
}

fn wait(socket: BorrowedFd<'_>, flags: PollFlags, end: f64) -> Result<()> {
    loop {
        let remaining = end - crate::health::boot_seconds();
        // A NaN deadline is not "in the future": it must stop the wait.
        if !matches!(
            remaining.partial_cmp(&0.),
            Some(std::cmp::Ordering::Greater)
        ) {
            return Err(err(Reason::StorageUnavailable));
        }
        let timeout =
            Timespec::try_from(Duration::from_secs_f64(remaining.min(POLL_SLICE_SECONDS)))
                .map_err(|_| err(Reason::StorageUnavailable))?;
        let mut fds = [PollFd::new(&socket, flags)];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            // A slice expired: re-check the deadline rather than giving up.
            Ok(0) => (),
            Ok(_) => {
                return if fds[0].revents().intersects(flags) {
                    Ok(())
                } else {
                    Err(err(Reason::StorageUnavailable))
                };
            }
            Err(rustix::io::Errno::INTR) => (),
            Err(_) => return Err(err(Reason::StorageUnavailable)),
        }
    }
}

/// Only `MSG_CMSG_CLOEXEC` may come back: a truncated datagram or truncated
/// ancillary data is a protocol violation, never a short read to patch up.
fn clean(flags: ReturnFlags) -> bool {
    flags.difference(ReturnFlags::CMSG_CLOEXEC).is_empty()
}

/// Send one datagram with at most one descriptor, atomically.
fn send_frame(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    descriptor: Option<BorrowedFd<'_>>,
    end: f64,
) -> Result<()> {
    let rights: Vec<BorrowedFd<'_>> = descriptor.into_iter().collect();
    loop {
        wait(socket, PollFlags::OUT, end)?;
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = net::SendAncillaryBuffer::new(&mut space);
        if !rights.is_empty() && !ancillary.push(net::SendAncillaryMessage::ScmRights(&rights)) {
            return Err(err(Reason::InvalidEvidence));
        }
        match net::sendmsg(
            socket,
            &[std::io::IoSlice::new(bytes)],
            &mut ancillary,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(sent) if sent == bytes.len() => return Ok(()),
            Ok(_) => return Err(err(Reason::InvalidEvidence)),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => (),
            Err(_) => return Err(err(Reason::StorageUnavailable)),
        }
    }
}

/// Receive one datagram and at most `descriptors` descriptors. Rejects
/// truncation, zero-length frames, a second ancillary message, an ancillary
/// message of any other type, and any descriptor beyond `descriptors`.
///
/// A datagram is consumed exactly once, so the pairing between a request and
/// its descriptor is checked by the caller on what this returned, never by
/// reading the socket again.
fn receive_frame(
    socket: BorrowedFd<'_>,
    limit: usize,
    descriptors: usize,
    end: f64,
) -> Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut bytes = vec![0u8; limit];
    loop {
        wait(socket, PollFlags::IN, end)?;
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = net::RecvAncillaryBuffer::new(&mut space);
        let message = match net::recvmsg(
            socket,
            &mut [std::io::IoSliceMut::new(&mut bytes)],
            &mut ancillary,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(message) => message,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(err(Reason::StorageUnavailable)),
        };
        // Custody of every returned descriptor is taken before any property of
        // the frame is examined, so a rejected frame cannot leak one.
        let mut received = Vec::new();
        let mut messages = 0usize;
        let mut other = false;
        for item in ancillary.drain() {
            messages += 1;
            match item {
                net::RecvAncillaryMessage::ScmRights(fds) => received.extend(fds),
                _ => other = true,
            }
        }
        if other
            || !clean(message.flags)
            || messages > 1
            || received.len() > descriptors
            || message.bytes == 0
            || message.bytes > limit
        {
            return Err(if message.bytes == 0 && messages == 0 {
                // Orderly shutdown before a frame arrived.
                err(Reason::StorageUnavailable)
            } else {
                err(Reason::InvalidEvidence)
            });
        }
        bytes.truncate(message.bytes);
        return Ok((bytes, received.pop()));
    }
}

/// A server-side control connection: one request in, one reply out, then gone.
///
/// The type makes the "exactly one request per connection" rule structural —
/// [`Self::request`] can only succeed once and [`Self::reply`] consumes the
/// connection — so WP-H cannot accidentally serve two requests on one socket.
pub struct Connection {
    socket: OwnedFd,
    served: bool,
}
impl Connection {
    pub const fn accepted(socket: OwnedFd) -> Self {
        Self {
            socket,
            served: false,
        }
    }
    pub fn peer(&self) -> Result<Peer> {
        peer_credentials(self.socket.as_fd())
    }
    /// Refuse a non-root peer before reading anything from the socket.
    pub fn require_root(&self) -> Result<Peer> {
        require_root_peer(self.socket.as_fd())
    }
    /// Read the single request. The returned descriptor, when present, is the
    /// auth-key file the caller opened; it is still unverified here, so the
    /// owner must pass it to [`verify_auth_key`] before using it.
    pub fn request(&mut self, end: f64) -> Result<(Request, Option<OwnedFd>)> {
        if self.served {
            return Err(err(Reason::InvalidTransition));
        }
        self.served = true;
        // One datagram, at most one descriptor. The request/descriptor pairing
        // is then decided on what arrived, so a frame is never re-read.
        let (bytes, descriptor) = receive_frame(self.socket.as_fd(), MAX_REQUEST_BYTES, 1, end)?;
        let request = decode_request(&bytes)?;
        if request.carries_descriptor() != descriptor.is_some() {
            return Err(err(Reason::InvalidEvidence));
        }
        Ok((request, descriptor))
    }
    /// Send the single reply and close the connection.
    pub fn reply(self, reply: &Reply, end: f64) -> Result<()> {
        let bytes = encode_reply(reply)?;
        let result = send_frame(self.socket.as_fd(), &bytes, None, end);
        let _ = net::shutdown(&self.socket, net::Shutdown::Both);
        result
    }
}

/// A client-side control connection. One round trip, then the socket is gone.
pub struct Client {
    socket: OwnedFd,
}
impl Client {
    /// Connect to `control.sock` with a bounded deadline. The socket itself is
    /// protected by its 0700 root-owned parent directory; this call makes no
    /// claim about the server's identity beyond that.
    pub fn connect(path: &Path, end: f64) -> Result<Self> {
        let text = path.to_str().ok_or_else(|| err(Reason::InvalidPath))?;
        if !path.is_absolute() || text.len() > MAX_PATH_BYTES || text.contains('\0') {
            return Err(err(Reason::InvalidPath));
        }
        let address = SocketAddrUnix::new(path).map_err(|_| err(Reason::InvalidPath))?;
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| err(Reason::StorageUnavailable))?;
        match net::connect(&socket, &address) {
            Ok(()) => (),
            Err(rustix::io::Errno::INPROGRESS | rustix::io::Errno::AGAIN) => {
                wait(socket.as_fd(), PollFlags::OUT, end)?;
                match net::sockopt::socket_error(&socket) {
                    Ok(Ok(())) => (),
                    _ => return Err(err(Reason::StorageUnavailable)),
                }
            }
            Err(_) => return Err(err(Reason::StorageUnavailable)),
        }
        Ok(Self { socket })
    }
    pub const fn adopt(socket: OwnedFd) -> Self {
        Self { socket }
    }
    /// Send the request (with its descriptor, for `Enroll`) and read the one
    /// reply. `key` is passed by descriptor only; its contents are never read.
    pub fn round_trip(
        self,
        request: &Request,
        key: Option<BorrowedFd<'_>>,
        end: f64,
    ) -> Result<Reply> {
        if request.carries_descriptor() != key.is_some() {
            return Err(err(Reason::InvalidEvidence));
        }
        let bytes = encode_request(request)?;
        send_frame(self.socket.as_fd(), &bytes, key, end)?;
        let (reply, _) = receive_frame(self.socket.as_fd(), MAX_REPLY_BYTES, 0, end)?;
        let reply = decode_reply(&reply);
        let _ = net::shutdown(&self.socket, net::Shutdown::Both);
        reply
    }
}

fn components(path: &Path, absolute: bool) -> Result<Vec<&OsStr>> {
    let text = path.to_str().ok_or_else(|| err(Reason::InvalidPath))?;
    if path.is_absolute() != absolute || text.len() > MAX_PATH_BYTES || text.contains('\0') {
        return Err(err(Reason::InvalidPath));
    }
    let parts: Vec<&OsStr> = path
        .components()
        .filter_map(|part| match part {
            Component::RootDir => None,
            Component::Normal(part) => Some(Ok(part)),
            // `.`, `..` and prefixes are refused outright rather than resolved.
            _ => Some(Err(err(Reason::InvalidPath))),
        })
        .collect::<Result<_>>()?;
    if parts.is_empty() || parts.len() > MAX_PATH_COMPONENTS {
        return Err(err(Reason::InvalidPath));
    }
    Ok(parts)
}

/// Check a pinned auth-key descriptor **without reading one byte of it**:
/// a regular file, owned by `uid`, mode exactly 0600 or 0400, no set-id bits,
/// exactly one link, and a non-empty size within [`MAX_AUTH_KEY_BYTES`].
pub fn verify_auth_key(key: BorrowedFd<'_>, uid: TrustedUid) -> Result<()> {
    let st = fstat(key).map_err(|_| err(Reason::StorageUnavailable))?;
    let mode = st.st_mode & 0o7777;
    let size: u64 = st
        .st_size
        .try_into()
        .map_err(|_| err(Reason::InvalidPath))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != uid.raw()
        || !matches!(mode, 0o600 | 0o400)
        || st.st_nlink != 1
        || size == 0
        || size > MAX_AUTH_KEY_BYTES
    {
        return Err(err(Reason::StorageUnsafe));
    }
    Ok(())
}

fn descend(dir: OwnedFd, parts: &[&OsStr], uid: TrustedUid) -> Result<OwnedFd> {
    let mut dir = dir;
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        if !last {
            flags |= OFlags::DIRECTORY;
        }
        let next =
            openat(&dir, *part, flags, Mode::empty()).map_err(|_| err(Reason::StorageUnsafe))?;
        if last {
            verify_auth_key(next.as_fd(), uid)?;
            return Ok(next);
        }
        let st = fstat(&next).map_err(|_| err(Reason::StorageUnavailable))?;
        // An intermediate directory owned by root is acceptable whatever `uid`
        // is: root is the only uid that could already replace the file anyway.
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || (st.st_uid != uid.raw() && st.st_uid != TrustedUid::ROOT.raw())
            || st.st_mode & 0o022 != 0
        {
            return Err(err(Reason::StorageUnsafe));
        }
        dir = next;
    }
    Err(err(Reason::InvalidPath))
}

/// Open an auth-key file for passing, with no read of its contents.
///
/// The descent is descriptor-relative from `/` with `O_NOFOLLOW` on every
/// component, so no symlink anywhere in the path can redirect it, and every
/// intermediate directory must be owned by `uid` (or by root) and must not be
/// group- or other-writable. The final component is opened
/// `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` and checked by [`verify_auth_key`]. Because
/// nothing is read, the calling process stays `secret_boundary::pristine()`.
pub fn open_auth_key(path: &Path, uid: TrustedUid) -> Result<OwnedFd> {
    let parts = components(path, true)?;
    let root = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| err(Reason::StorageUnavailable))?;
    descend(root, &parts, uid)
}

/// The same descent, relative to a directory the caller already trusts.
///
/// WP-G's confined enrollment role receives a state directory descriptor
/// rather than a path, and tests build their fixture tree under a directory of
/// their own. The trust of `dir` itself is the caller's to establish; every
/// component below it is checked exactly as [`open_auth_key`] checks it.
pub fn open_auth_key_at(dir: BorrowedFd<'_>, relative: &Path, uid: TrustedUid) -> Result<OwnedFd> {
    let parts = components(relative, false)?;
    let base = openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| err(Reason::StorageUnavailable))?;
    descend(base, &parts, uid)
}

/// A connected `SOCK_SEQPACKET` pair, for tests and for WP-H's own fixtures.
pub fn pair() -> Result<(OwnedFd, OwnedFd)> {
    net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| err(Reason::StorageUnavailable))
}

/// Bind and listen on the owner's `control.sock`.
///
/// `SOCK_SEQPACKET`, close-on-exec, non-blocking, with a small backlog: one
/// short request per connection means a queue must never be allowed to grow.
/// An existing path is **not** unlinked, so a stale socket is a visible
/// failure rather than a silent takeover of another owner's address. The
/// socket's own mode is not load-bearing: its parent directory is 0700 and
/// root-owned (P55 §2.3) and every accepted connection is still checked with
/// `SO_PEERCRED` ([`Connection::require_root`]).
pub fn bind(path: &Path) -> Result<OwnedFd> {
    let text = path.to_str().ok_or_else(|| err(Reason::InvalidPath))?;
    if !path.is_absolute() || text.len() > MAX_PATH_BYTES || text.contains('\0') {
        return Err(err(Reason::InvalidPath));
    }
    let address = SocketAddrUnix::new(path).map_err(|_| err(Reason::InvalidPath))?;
    let socket = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| err(Reason::StorageUnavailable))?;
    net::bind(&socket, &address).map_err(|_| err(Reason::StorageUnavailable))?;
    net::listen(&socket, LISTEN_BACKLOG).map_err(|_| err(Reason::StorageUnavailable))?;
    Ok(socket)
}

/// Accept one connection, waiting no longer than the boot-clock deadline
/// `end`. The returned [`Connection`] still has to be `require_root`-checked.
pub fn accept(listener: BorrowedFd<'_>, end: f64) -> Result<Connection> {
    loop {
        match net::accept_with(listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
            Ok(socket) => return Ok(Connection::accepted(socket)),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                wait(listener, PollFlags::IN, end)?;
            }
            Err(_) => return Err(err(Reason::StorageUnavailable)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `secret_boundary` is a process-wide one-way fence and `profile.rs`
    // crosses it inside this same test binary, so `pristine()` cannot be
    // asserted here. The CLI's own test binary runs nothing that reads a
    // secret, and asserts it after `status`, `probe` and `enroll`
    // (crates/vprouter/src/service.rs).
    use crate::status_document::{ManagerName, Phase, SCHEMA, deployment_digest};
    use std::io::Write;

    fn document() -> StatusDocument {
        let mut document = StatusDocument {
            schema: SCHEMA,
            deployment: deployment_digest("debdev"),
            invocation: "b".repeat(16),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            manager: ManagerName::Systemd,
            written_at: 1_700_000_000.,
            expires_at: 1_700_000_045.,
            boot_seconds: 500.,
            phase: Phase::Blocked,
            reason: Some(crate::status_document::StatusReason::EnrollmentRequired),
            supervised: true,
            exits: vec![crate::status_document::ExitStatus::unknown(
                "primary".into(),
                Some("mullvad-debdev-exit-de-fra-wg-404".into()),
                crate::config::ExitMode::Mullvad,
                true,
            )],
        };
        document.exits[0].phase = Phase::Blocked;
        document
    }
    /// A root-owned 0600 key file cannot exist in an unprivileged test, so the
    /// fixture tree is owned by the running user, checked against that uid,
    /// and descended from the fixture directory itself (`/tmp` is 1777 and is
    /// correctly refused as an ancestor, which is why the test uses
    /// `open_auth_key_at`; the "descend from `/`" entry point is NOT_TESTED).
    fn key_file(mode: u32, bytes: &[u8]) -> (tempdir::Dir, OwnedFd) {
        let dir = tempdir::Dir::new();
        let mut file = std::fs::File::create(dir.path().join("auth.key")).expect("fixture");
        file.write_all(bytes).expect("fixture");
        drop(file);
        std::fs::set_permissions(dir.path().join("auth.key"), perms(mode)).expect("fixture");
        let base = dir.open();
        (dir, base)
    }
    fn open_key(base: &OwnedFd) -> Result<OwnedFd> {
        open_auth_key_at(
            base.as_fd(),
            Path::new("auth.key"),
            TrustedUid::current_process_for_tests(),
        )
    }
    /// A valid pinned key descriptor for the socket tests.
    fn pinned_key() -> (tempdir::Dir, OwnedFd, OwnedFd) {
        let (dir, base) = key_file(0o600, b"tskey-auth-synthetic-test-value");
        let key = open_key(&base).expect("fixture key");
        (dir, base, key)
    }
    fn perms(mode: u32) -> std::fs::Permissions {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::Permissions::from_mode(mode)
    }
    mod tempdir {
        pub struct Dir(std::path::PathBuf);
        impl Dir {
            pub fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "vprouter-control-{}-{:?}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("clock")
                        .as_nanos()
                ));
                std::fs::create_dir(&path).expect("fixture");
                Self(path)
            }
            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Dir {
            pub fn open(&self) -> std::os::fd::OwnedFd {
                rustix::fs::open(
                    &self.0,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .expect("fixture")
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn request_and_reply_round_trip_exactly() {
        for request in [
            Request::Status,
            Request::Probe,
            Request::Enroll {
                exit: "primary".into(),
            },
        ] {
            let bytes = encode_request(&request).unwrap();
            assert!(bytes.len() <= MAX_REQUEST_BYTES);
            assert_eq!(decode_request(&bytes).unwrap(), request);
        }
        for reply in [
            Reply::Status {
                document: document(),
            },
            Reply::Sample {
                document: document(),
            },
            Reply::Accepted {
                exit: "primary".into(),
            },
            Reply::refused(Refusal::PeerNotRoot),
            Reply::refused(Refusal::EnrollmentUnavailable),
        ] {
            let bytes = encode_reply(&reply).unwrap();
            assert!(bytes.len() <= MAX_REPLY_BYTES);
            assert_eq!(decode_reply(&bytes).unwrap(), reply);
        }
    }

    /// The refusal codes are wire-frozen: a renamed or reordered variant would
    /// change what an already-deployed CLI reads off the socket, so every code
    /// is pinned here by its exact JSON spelling.
    #[test]
    fn every_refusal_code_has_a_frozen_wire_spelling() {
        let frozen = [
            (Refusal::PeerNotRoot, "peer_not_root"),
            (Refusal::UnsupportedProtocol, "unsupported_protocol"),
            (Refusal::MalformedRequest, "malformed_request"),
            (Refusal::OversizeRequest, "oversize_request"),
            (Refusal::MissingAuthKey, "missing_auth_key"),
            (Refusal::UnexpectedDescriptor, "unexpected_descriptor"),
            (Refusal::UnsafeAuthKey, "unsafe_auth_key"),
            (Refusal::UnknownExit, "unknown_exit"),
            (Refusal::ExitDisabled, "exit_disabled"),
            (Refusal::EnrollmentInProgress, "enrollment_in_progress"),
            (Refusal::EnrollmentUnavailable, "enrollment_unavailable"),
            (Refusal::ProbeUnavailable, "probe_unavailable"),
            (Refusal::StatusUnavailable, "status_unavailable"),
            (Refusal::Busy, "busy"),
            (Refusal::Stopping, "stopping"),
            (Refusal::Internal, "internal"),
        ];
        for (refusal, word) in frozen {
            let bytes = encode_reply(&Reply::refused(refusal)).unwrap();
            let text = String::from_utf8(bytes.clone()).unwrap();
            assert_eq!(
                text,
                format!(r#"{{"protocol":1,"reply":{{"kind":"refused","reason":"{word}"}}}}"#)
            );
            assert_eq!(decode_reply(&bytes).unwrap(), Reply::refused(refusal));
        }
        // A reason outside the frozen set is refused, not mapped to a default.
        assert!(
            decode_reply(
                br#"{"protocol":1,"reply":{"kind":"refused","reason":"enrollment_unwired"}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn no_wire_type_can_carry_key_bytes() {
        let encoded = serde_json::to_string(&RequestEnvelope {
            protocol: PROTOCOL,
            request: Request::Enroll {
                exit: "primary".into(),
            },
        })
        .unwrap();
        assert_eq!(
            encoded,
            r#"{"protocol":1,"request":{"kind":"enroll","exit":"primary"}}"#
        );
        // Any field that could hold key material would have to appear here.
        for forbidden in ["auth_key", "key", "secret", "token", "contents", "bytes"] {
            assert!(!encoded.contains(forbidden), "request mentions {forbidden}");
        }
    }

    #[test]
    fn malformed_oversize_and_wrong_protocol_are_refused() {
        for bad in [
            br#"{"protocol":2,"request":{"kind":"status"}}"#.as_slice(),
            br#"{"protocol":1,"request":{"kind":"status"},"extra":1}"#,
            br#"{"protocol":1,"request":{"kind":"shutdown"}}"#,
            br#"{"protocol":1,"request":{"kind":"enroll"}}"#,
            br#"{"protocol":1,"request":{"kind":"enroll","exit":"Primary"}}"#,
            br#"{"protocol":1,"request":{"kind":"enroll","exit":"primary","auth_key":"x"}}"#,
            br#"{"request":{"kind":"status"}}"#,
            br#"not json"#,
            b"",
        ] {
            assert!(
                decode_request(bad).is_err(),
                "accepted {}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(decode_request(&vec![b'{'; MAX_REQUEST_BYTES + 1]).is_err());
        assert!(decode_reply(&vec![b'{'; MAX_REPLY_BYTES + 1]).is_err());
        assert!(
            encode_request(&Request::Enroll {
                exit: "a".repeat(33)
            })
            .is_err()
        );
        for bad in [
            br#"{"protocol":1,"reply":{"kind":"refused","reason":"nope"}}"#.as_slice(),
            br#"{"protocol":1,"reply":{"kind":"accepted","exit":"-bad"}}"#,
            br#"{"protocol":9,"reply":{"kind":"refused","reason":"busy"}}"#,
        ] {
            assert!(decode_reply(bad).is_err());
        }
    }

    #[test]
    fn descriptor_passing_round_trips_over_a_socketpair() {
        let (client, server) = pair().unwrap();
        let (_dir, _base, key) = pinned_key();
        let uid = TrustedUid::current_process_for_tests();
        let end = deadline(5.);

        let request = Request::Enroll {
            exit: "primary".into(),
        };
        send_frame(
            client.as_fd(),
            &encode_request(&request).unwrap(),
            Some(key.as_fd()),
            end,
        )
        .unwrap();

        let mut connection = Connection::accepted(server);
        let peer = connection.peer().unwrap();
        assert_eq!(peer.uid, rustix::process::geteuid().as_raw());
        let (received, descriptor) = connection.request(end).unwrap();
        assert_eq!(received, request);
        let descriptor = descriptor.expect("descriptor passed");
        // The owner verifies the descriptor it received, and still never reads.
        verify_auth_key(descriptor.as_fd(), uid).unwrap();
        let original = fstat(&key).unwrap();
        let passed = fstat(&descriptor).unwrap();
        assert_eq!(
            (original.st_dev, original.st_ino),
            (passed.st_dev, passed.st_ino),
            "a different file arrived"
        );

        connection
            .reply(
                &Reply::Accepted {
                    exit: "primary".into(),
                },
                end,
            )
            .unwrap();
        let (bytes, none) = receive_frame(client.as_fd(), MAX_REPLY_BYTES, 0, end).unwrap();
        assert!(none.is_none());
        assert_eq!(
            decode_reply(&bytes).unwrap(),
            Reply::Accepted {
                exit: "primary".into()
            }
        );
    }

    /// The whole client API against a real one-shot server, in another thread.
    #[test]
    fn client_round_trip_against_a_one_shot_server() {
        let (client, server) = pair().unwrap();
        let expected = document();
        let served = expected.clone();
        let worker = std::thread::spawn(move || {
            let end = deadline(5.);
            let mut connection = Connection::accepted(server);
            let (request, descriptor) = connection.request(end).expect("request");
            assert_eq!(request, Request::Probe);
            assert!(descriptor.is_none());
            connection
                .reply(&Reply::Sample { document: served }, end)
                .expect("reply");
        });
        let reply = Client::adopt(client)
            .round_trip(&Request::Probe, None, deadline(5.))
            .unwrap();
        worker.join().expect("server thread");
        assert_eq!(reply, Reply::Sample { document: expected });
    }

    #[test]
    fn one_request_per_connection_is_structural() {
        let (client, server) = pair().unwrap();
        let end = deadline(5.);
        send_frame(
            client.as_fd(),
            &encode_request(&Request::Status).unwrap(),
            None,
            end,
        )
        .unwrap();
        send_frame(
            client.as_fd(),
            &encode_request(&Request::Probe).unwrap(),
            None,
            end,
        )
        .unwrap();
        let mut connection = Connection::accepted(server);
        assert_eq!(connection.request(end).unwrap().0, Request::Status);
        assert_eq!(
            connection.request(end).unwrap_err().reason(),
            Reason::InvalidTransition
        );
    }

    #[test]
    fn descriptor_and_request_must_agree() {
        let (_dir, _base, key) = pinned_key();
        let end = deadline(5.);

        // A descriptor on a request that must not carry one.
        let (client, server) = pair().unwrap();
        send_frame(
            client.as_fd(),
            &encode_request(&Request::Status).unwrap(),
            Some(key.as_fd()),
            end,
        )
        .unwrap();
        assert_eq!(
            Connection::accepted(server)
                .request(end)
                .unwrap_err()
                .reason(),
            Reason::InvalidEvidence
        );

        // Enroll without its descriptor.
        let (client, server) = pair().unwrap();
        send_frame(
            client.as_fd(),
            &encode_request(&Request::Enroll {
                exit: "primary".into(),
            })
            .unwrap(),
            None,
            end,
        )
        .unwrap();
        assert_eq!(
            Connection::accepted(server)
                .request(end)
                .unwrap_err()
                .reason(),
            Reason::InvalidEvidence
        );

        // The client refuses the mismatch before anything reaches the socket.
        let (client, _server) = pair().unwrap();
        assert!(
            Client::adopt(client)
                .round_trip(&Request::Status, Some(key.as_fd()), end)
                .is_err()
        );
        let (client, _server) = pair().unwrap();
        assert!(
            Client::adopt(client)
                .round_trip(
                    &Request::Enroll {
                        exit: "primary".into()
                    },
                    None,
                    end
                )
                .is_err()
        );
    }

    #[test]
    fn auth_key_is_validated_without_being_read() {
        let uid = TrustedUid::current_process_for_tests();
        for mode in [0o600, 0o400] {
            let (_dir, base) = key_file(mode, b"tskey-auth-synthetic-test-value");
            assert!(open_key(&base).is_ok(), "refused mode {mode:o}");
        }

        for mode in [0o644, 0o660, 0o666, 0o700, 0o604, 0o640, 0o200, 0o000] {
            let (_dir, base) = key_file(mode, b"tskey-auth-synthetic-test-value");
            assert!(open_key(&base).is_err(), "accepted mode {mode:o}");
        }
        let (_dir, base) = key_file(0o600, b"");
        assert!(open_key(&base).is_err(), "accepted empty key");
        let (_dir, base) = key_file(0o600, &vec![b'k'; MAX_AUTH_KEY_BYTES as usize + 1]);
        assert!(open_key(&base).is_err(), "accepted oversize key");

        // A uid other than the file's owner is refused.
        let (_dir, base) = key_file(0o600, b"tskey-auth-synthetic-test-value");
        assert!(
            open_auth_key_at(
                base.as_fd(),
                Path::new("auth.key"),
                TrustedUid(uid.raw() + 1)
            )
            .is_err()
        );

        let dir = tempdir::Dir::new();
        let base = dir.open();
        let target = dir.path().join("real.key");
        std::fs::write(&target, b"tskey-auth-synthetic-test-value").expect("fixture");
        std::fs::set_permissions(&target, perms(0o600)).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("real.key"), uid).is_ok(),
            "fixture is not valid"
        );

        // A symlink to a valid key is refused: O_NOFOLLOW covers the leaf.
        std::os::unix::fs::symlink(&target, dir.path().join("link.key")).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("link.key"), uid).is_err(),
            "followed a symlink"
        );
        // A symlinked intermediate directory is refused too.
        std::os::unix::fs::symlink(dir.path(), dir.path().join("self")).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("self/real.key"), uid).is_err(),
            "followed a directory symlink"
        );
        // A group- or other-writable intermediate directory is refused.
        let loose = dir.path().join("loose");
        std::fs::create_dir(&loose).expect("fixture");
        std::fs::write(loose.join("auth.key"), b"tskey-auth-synthetic-test-value")
            .expect("fixture");
        std::fs::set_permissions(loose.join("auth.key"), perms(0o600)).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("loose/auth.key"), uid).is_ok(),
            "0755 ancestor refused"
        );
        std::fs::set_permissions(&loose, perms(0o777)).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("loose/auth.key"), uid).is_err(),
            "accepted a world-writable ancestor"
        );
        // A hard link is refused: st_nlink must be 1.
        std::fs::hard_link(&target, dir.path().join("hard.key")).expect("fixture");
        assert!(
            open_auth_key_at(base.as_fd(), Path::new("real.key"), uid).is_err(),
            "accepted a hard-linked key"
        );
        // A directory, and `.`/`..`/empty/relative shapes, are all refused.
        for bad in ["loose", ".", "..", "./auth.key", "../auth.key", ""] {
            assert!(
                open_auth_key_at(base.as_fd(), Path::new(bad), uid).is_err(),
                "accepted {bad}"
            );
        }
        for bad in ["relative/auth.key", "/", "/proc/self/../self/environ"] {
            assert!(
                open_auth_key(Path::new(bad), uid).is_err(),
                "accepted {bad}"
            );
        }
        // An absolute path is refused by the relative entry point and vice versa.
        assert!(open_auth_key_at(base.as_fd(), Path::new("/etc/hostname"), uid).is_err());
    }

    #[test]
    fn a_bound_listener_serves_exactly_one_connection() {
        let dir = tempdir::Dir::new();
        let path = dir.path().join("control.sock");
        let listener = bind(&path).expect("bind");
        // The address is held: a second owner cannot silently replace it.
        assert!(bind(&path).is_err());
        let expected = document();
        let served = expected.clone();
        let worker = std::thread::spawn(move || {
            let end = deadline(5.);
            let mut connection = accept(listener.as_fd(), end).expect("accept");
            // Both peers here are the same unprivileged uid, so the root check
            // is exercised by `a_non_root_peer_is_refused` instead.
            let (request, descriptor) = connection.request(end).expect("request");
            assert_eq!(request, Request::Status);
            assert!(descriptor.is_none());
            connection
                .reply(&Reply::Status { document: served }, end)
                .expect("reply");
        });
        let reply = Client::connect(&path, deadline(5.))
            .expect("connect")
            .round_trip(&Request::Status, None, deadline(5.))
            .unwrap();
        worker.join().expect("server thread");
        assert_eq!(reply, Reply::Status { document: expected });
    }

    #[test]
    fn a_non_root_peer_is_refused() {
        let (client, server) = pair().unwrap();
        let effective = rustix::process::geteuid().as_raw();
        let peer = peer_credentials(server.as_fd()).unwrap();
        assert_eq!(peer.uid, effective);
        let outcome = require_root_peer(server.as_fd());
        if effective == 0 {
            assert!(outcome.is_ok());
        } else {
            assert_eq!(outcome.unwrap_err().reason(), Reason::PolicyUnapproved);
        }
        drop(client);
    }

    #[test]
    fn a_silent_peer_times_out_instead_of_blocking() {
        let (_client, server) = pair().unwrap();
        let start = crate::health::boot_seconds();
        let outcome = Connection::accepted(server).request(deadline(0.25));
        let elapsed = crate::health::boot_seconds() - start;
        assert_eq!(outcome.unwrap_err().reason(), Reason::StorageUnavailable);
        assert!(elapsed < 5., "wait was not bounded: {elapsed}");
    }

    #[test]
    fn a_truncated_or_double_descriptor_frame_is_refused() {
        let end = deadline(5.);
        let (_dir, _base, key) = pinned_key();
        let (client, server) = pair().unwrap();
        let rights = [key.as_fd(), key.as_fd()];
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ancillary = net::SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(net::SendAncillaryMessage::ScmRights(&rights)));
        let bytes = encode_request(&Request::Enroll {
            exit: "primary".into(),
        })
        .unwrap();
        net::sendmsg(
            &client,
            &[std::io::IoSlice::new(&bytes)],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert!(Connection::accepted(server).request(end).is_err());

        // An oversize datagram is truncated by SEQPACKET and must be refused.
        let (client, server) = pair().unwrap();
        let huge = vec![b'x'; MAX_REQUEST_BYTES + 64];
        let _ = net::send(&client, &huge, SendFlags::NOSIGNAL);
        assert!(Connection::accepted(server).request(end).is_err());
    }
}
