//! Trusted launch-kernel mechanics. Canonical durable Birth permission remains
//! in launch, whose private wrapper alone owns the parent release endpoint.
//! Network's pending operation receives only the opposite child endpoint.
use crate::{
    Error, Result, linux,
    wireguard::{ReapState, ReapWitness},
};
use rustix::net::{self, SendFlags};
use std::{
    cell::{Cell, RefCell},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    rc::Rc,
};

/// Gate message tags. The child reads this endpoint and nothing else, so these
/// two are its entire inbound vocabulary.
pub(crate) const RELEASE: u8 = 1;
pub(crate) const RENEWAL: u8 = 2;
/// `RENEWAL || request || end.to_le_bytes()`. The request digest is what makes
/// a renewal unforgeable by anything but this origin: a child only adopts an
/// end that arrives with its own pre-birth request identity.
pub(crate) const RENEWAL_PACKET: usize = 1 + 32 + 8;
/// A renewed child's life is bounded by `linux::LIFE` from its gate's creation;
/// this bounds the number of renewals independently of the interval each one
/// may name, so a pathological renewer cannot spin the gate.
pub(crate) const MAX_RENEWALS: u32 = 256;

pub(crate) struct Origin {
    pub(crate) creator: u32,
    pub(crate) request: [u8; 32],
    /// The current deadline, moved forward only by an accepted renewal that was
    /// actually sent. It is never moved back, and never past `created_at + LIFE`.
    pub(crate) end: Cell<f64>,
    pub(crate) created_at: f64,
    pub(crate) renewals: Cell<u32>,
    pub(crate) reap: RefCell<Option<Rc<ReapState>>>,
    pub(crate) released: Cell<bool>,
}
/// Non-Clone original endpoint. This type is not a durable-write receipt: the
/// launch-private adapter checks its canonical receipt before invoking release.
pub struct WireguardReleaseGate {
    origin: Rc<Origin>,
    channel: Option<OwnedFd>,
    identity: (u64, u64, u32),
}
/// Opposite endpoint only. Writing here cannot release the child: messages go
/// to the retained launch endpoint, which never interprets inbound commands.
pub struct WireguardChildGate {
    origin: Rc<Origin>,
    channel: Option<OwnedFd>,
}
pub fn prepare_wireguard_gate(
    request: [u8; 32],
    end: f64,
) -> Result<(WireguardReleaseGate, WireguardChildGate)> {
    linux::preflight()?;
    linux::deadline(end)?;
    if request == [0; 32] {
        return Err(Error::Protocol);
    }
    let (parent, child) = net::socketpair(
        net::AddressFamily::UNIX,
        net::SocketType::SEQPACKET,
        net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| Error::Descriptor)?;
    let stat = rustix::fs::fstat(&parent).map_err(|_| Error::Descriptor)?;
    let created_at = vprouter_core::health::boot_seconds();
    if !created_at.is_finite() || created_at >= end {
        return Err(Error::Deadline);
    }
    let origin = Rc::new(Origin {
        creator: std::process::id(),
        request,
        end: Cell::new(end),
        created_at,
        renewals: Cell::new(0),
        reap: RefCell::new(None),
        released: Cell::new(false),
    });
    Ok((
        WireguardReleaseGate {
            origin: origin.clone(),
            channel: Some(parent),
            identity: (stat.st_dev, stat.st_ino, stat.st_mode),
        },
        WireguardChildGate {
            origin,
            channel: Some(child),
        },
    ))
}
impl WireguardChildGate {
    pub fn descriptor(&self) -> Result<BorrowedFd<'_>> {
        if self.origin.creator != std::process::id() {
            return Err(Error::Creator);
        }
        Ok(self.channel.as_ref().ok_or(Error::Interrupted)?.as_fd())
    }
    pub(crate) fn take(mut self, request: [u8; 32], end: f64) -> Result<(OwnedFd, Rc<Origin>)> {
        if self.origin.creator != std::process::id()
            || request != self.origin.request
            || end != self.origin.end.get()
            || self.origin.renewals.get() != 0
            || self.origin.reap.borrow().is_some()
            || self.origin.released.get()
        {
            return Err(Error::Creator);
        }
        Ok((
            self.channel.take().ok_or(Error::Interrupted)?,
            self.origin.clone(),
        ))
    }
}
impl WireguardReleaseGate {
    pub fn descriptor(&self) -> Result<BorrowedFd<'_>> {
        if self.origin.creator != std::process::id() {
            return Err(Error::Creator);
        }
        Ok(self.channel.as_ref().ok_or(Error::Interrupted)?.as_fd())
    }
    /// Same original Rc, not equality of caller-controlled PID/digest scalars.
    pub fn matches(&self, child: &ReapWitness) -> Result<bool> {
        if self.origin.creator != std::process::id() {
            return Err(Error::Creator);
        }
        Ok(self
            .origin
            .reap
            .borrow()
            .as_ref()
            .is_some_and(|own| Rc::ptr_eq(own, &child.inner)))
    }
    pub fn release(&mut self, child: &ReapWitness) -> Result<()> {
        if !self.matches(child)?
            || self.origin.released.get()
            || child.original()?.1.is_none()
            || child.actual_status()?.is_some()
        {
            return Err(Error::Creator);
        }
        linux::deadline(self.origin.end.get())?;
        let fd = self.verified_channel()?;
        #[cfg(feature = "lab")]
        {
            let count = crate::wireguard::live_count();
            if child.require_completed_capacity() != Err(Error::Native)
                || child.retire_completed_capacity() != Err(Error::Native)
                || crate::wireguard::live_count() != count
            {
                return Err(Error::Capacity);
            }
            child.inner.gated_capacity_refused.set(true);
        }
        // One attempt, including ambiguous/error sends. Never remint authority.
        self.origin.released.set(true);
        if net::send(fd, &[RELEASE], SendFlags::DONTWAIT | SendFlags::NOSIGNAL)
            .map_err(|_| Error::Native)?
            != 1
        {
            return Err(Error::Protocol);
        }
        linux::deadline(self.origin.end.get())
    }
    fn verified_channel(&self) -> Result<BorrowedFd<'_>> {
        let fd = self.descriptor()?;
        let stat = rustix::fs::fstat(fd).map_err(|_| Error::Descriptor)?;
        if (stat.st_dev, stat.st_ino, stat.st_mode) != self.identity
            || !rustix::io::fcntl_getfd(fd)
                .map_err(|_| Error::Descriptor)?
                .contains(rustix::io::FdFlags::CLOEXEC)
        {
            return Err(Error::Descriptor);
        }
        Ok(fd)
    }
    /// Move this child's deadline forward to `end`, over the gate the child
    /// already reads. The caller is the child's own parent-side handle, which
    /// re-arms the role's timer before asking: this endpoint only authenticates
    /// and sends. A renewal is refused unless it belongs to the same origin,
    /// moves the end strictly forward, names an end within one
    /// `linux::INTERVAL`, and keeps the child inside `linux::LIFE` from the
    /// gate's creation. Nothing here extends `released`: a renewal before
    /// release is legitimate and the child keeps waiting for its one release.
    pub(crate) fn renew(&mut self, origin: &Rc<Origin>, request: [u8; 32], end: f64) -> Result<()> {
        if self.origin.creator != std::process::id()
            || !Rc::ptr_eq(&self.origin, origin)
            || request != self.origin.request
            || !end.is_finite()
            || end <= self.origin.end.get()
            || end > self.origin.created_at + linux::LIFE
            || self.origin.renewals.get() >= MAX_RENEWALS
        {
            return Err(Error::Creator);
        }
        linux::deadline(end)?;
        let fd = self.verified_channel()?;
        let mut packet = [0u8; RENEWAL_PACKET];
        packet[0] = RENEWAL;
        packet[1..33].copy_from_slice(&self.origin.request);
        packet[33..].copy_from_slice(&end.to_le_bytes());
        // A renewal charges the count before the send, so an ambiguous send can
        // never be retried into a second extension of the same interval.
        self.origin.renewals.set(self.origin.renewals.get() + 1);
        let sent = net::send(fd, &packet, SendFlags::DONTWAIT | SendFlags::NOSIGNAL);
        if sent != Ok(RENEWAL_PACKET) {
            // The child may or may not have adopted `end`; it is never told
            // anything again. Its own deadline check and its parent's kill the
            // child, whichever comes first.
            self.cancel();
            return Err(Error::Native);
        }
        self.origin.end.set(end);
        linux::deadline(self.origin.end.get())
    }
    /// The deadline the child has been told to use, for a parent-side handle
    /// that must agree with it exactly.
    pub(crate) fn current_end(&self) -> f64 {
        self.origin.end.get()
    }
    pub fn cancel(&mut self) {
        if self.origin.creator == std::process::id()
            && let Some(fd) = &self.channel
        {
            let _ = net::shutdown(fd, net::Shutdown::Both);
        }
    }
}
impl Drop for WireguardReleaseGate {
    fn drop(&mut self) {
        if self.origin.creator != std::process::id() {
            if let Some(fd) = self.channel.take() {
                std::mem::forget(fd);
            }
        } else {
            self.cancel();
        }
    }
}
impl Drop for WireguardChildGate {
    fn drop(&mut self) {
        if self.origin.creator != std::process::id()
            && let Some(fd) = self.channel.take()
        {
            std::mem::forget(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::RecvFlags;

    /// A gate pair with no role behind it. `prepare_wireguard_gate` itself
    /// cannot run here (`linux::preflight` refuses a multi-threaded process,
    /// and libtest always is one), but renewal is pure protocol over this
    /// socketpair, so the whole authentication and bounding grammar is
    /// testable without forking anything.
    fn pair(end: f64) -> (WireguardReleaseGate, WireguardChildGate) {
        let (parent, child) = net::socketpair(
            net::AddressFamily::UNIX,
            net::SocketType::SEQPACKET,
            net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let stat = rustix::fs::fstat(&parent).unwrap();
        let origin = Rc::new(Origin {
            creator: std::process::id(),
            request: [7; 32],
            end: Cell::new(end),
            created_at: vprouter_core::health::boot_seconds(),
            renewals: Cell::new(0),
            reap: RefCell::new(None),
            released: Cell::new(false),
        });
        (
            WireguardReleaseGate {
                origin: origin.clone(),
                channel: Some(parent),
                identity: (stat.st_dev, stat.st_ino, stat.st_mode),
            },
            WireguardChildGate {
                origin,
                channel: Some(child),
            },
        )
    }
    fn queued(gate: &WireguardChildGate) -> Result<(usize, usize, [u8; RENEWAL_PACKET])> {
        let mut bytes = [0u8; RENEWAL_PACKET];
        let (n, total) = net::recv(
            gate.channel.as_ref().unwrap(),
            &mut bytes,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        )
        .map_err(|_| Error::Protocol)?;
        Ok((n, total, bytes))
    }

    #[test]
    fn a_renewal_is_authenticated_bounded_and_sent_exactly_once() {
        let now = vprouter_core::health::boot_seconds();
        let (mut parent, child) = pair(now + 1.);
        let (_foreign_parent, foreign_child) = pair(now + 1.);
        let forward = now + 1.5;
        for (named, refusal) in [
            // Another gate's origin, even with this request and a sound end.
            (forward, Error::Creator),
            // Not strictly forward, not finite, past one interval, past LIFE.
            (now + 1., Error::Creator),
            (now + 0.5, Error::Creator),
            (f64::NAN, Error::Creator),
            (f64::INFINITY, Error::Creator),
            (now + 3., Error::Deadline),
            (now + linux::LIFE + 1., Error::Creator),
        ] {
            let origin = if named == forward {
                &foreign_child.origin
            } else {
                &child.origin
            };
            assert_eq!(
                parent.renew(origin, [7; 32], named),
                Err(refusal),
                "{named}"
            );
        }
        // This origin, but not this request identity.
        assert_eq!(
            parent.renew(&child.origin, [8; 32], forward),
            Err(Error::Creator)
        );
        // Nothing refused ever reached the child, or moved the end.
        assert_eq!(queued(&child), Err(Error::Protocol));
        assert_eq!(parent.current_end(), now + 1.);
        assert_eq!(child.origin.renewals.get(), 0);

        let end = vprouter_core::health::boot_seconds() + 1.5;
        parent.renew(&child.origin, [7; 32], end).unwrap();
        assert_eq!(parent.current_end(), end);
        assert_eq!(child.origin.renewals.get(), 1);
        let (n, total, bytes) = queued(&child).unwrap();
        assert_eq!((n, total), (RENEWAL_PACKET, RENEWAL_PACKET));
        assert_eq!(bytes[0], RENEWAL);
        assert_eq!(bytes[1..33], [7; 32]);
        assert_eq!(f64::from_le_bytes(bytes[33..].try_into().unwrap()), end);
        // One renewal is one packet.
        assert_eq!(queued(&child), Err(Error::Protocol));
    }

    #[test]
    fn a_renewed_gate_can_never_birth_a_child() {
        let now = vprouter_core::health::boot_seconds();
        let (mut parent, child) = pair(now + 1.);
        let end = now + 1.5;
        parent.renew(&child.origin, [7; 32], end).unwrap();
        // The pre-birth window is the one the role's timer was armed for, so a
        // gate that has already moved its end is not the gate that was planned.
        assert!(child.take([7; 32], end).is_err());
    }

    #[test]
    fn renewals_are_counted_before_the_send_and_bounded_in_number() {
        let now = vprouter_core::health::boot_seconds();
        let (mut parent, child) = pair(now + 1.);
        // A send that cannot complete still charges the count and never moves
        // this side's end: an ambiguous renewal is never retried.
        parent.cancel();
        assert_eq!(
            parent.renew(&child.origin, [7; 32], now + 1.5),
            Err(Error::Native)
        );
        assert_eq!(child.origin.renewals.get(), 1);
        assert_eq!(parent.current_end(), now + 1.);

        let (mut parent, child) = pair(now + 1.);
        child.origin.renewals.set(MAX_RENEWALS);
        assert_eq!(
            parent.renew(&child.origin, [7; 32], now + 1.5),
            Err(Error::Creator)
        );
        assert_eq!(queued(&child), Err(Error::Protocol));
    }

    #[test]
    fn a_gate_whose_creation_time_is_not_before_its_end_is_refused() {
        // Equivalent to `prepare_wireguard_gate`'s own check, which cannot run
        // in this process: an end already in the past leaves no window at all.
        let now = vprouter_core::health::boot_seconds();
        assert_eq!(linux::deadline(now - 1.), Err(Error::Deadline));
        assert_eq!(
            linux::deadline(now + linux::INTERVAL + 1.),
            Err(Error::Deadline)
        );
        assert!(linux::deadline(now + linux::INTERVAL / 2.).is_ok());
    }
}
