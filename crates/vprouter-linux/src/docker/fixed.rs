//! Fixed GET transport for the isolated no-fork metadata role. This module does
//! not grant admission: callers still need the original native constructor,
//! authenticated private result, actual reap, and complete policy validation.
//!
//! Like the async client, all HTTP bytes live in two bounded,
//! non-growing Zeroizing buffers. No Hyper/Bytes receive allocation is used.
use super::{API, LaunchContainer, LaunchDaemon, LaunchImage, Version, id, version};
use crate::{Error, Result};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{self, RecvFlags, SendFlags},
};
use serde::de::DeserializeOwned;
use std::{collections::VecDeque, os::fd::OwnedFd, time::Duration};
use zeroize::Zeroizing;

use super::http::{READ_OK, WIRE_LIMIT};

/// Consumes exactly the already-connected private sockets for one fixed query.
/// It cannot connect, discover a target, execute a callback, or return raw HTTP.
/// Constructing this value alone is NOT proof of a no-fork kernel role.
pub struct Query {
    sockets: VecDeque<OwnedFd>,
    end: f64,
}
impl Query {
    pub fn new(sockets: Vec<OwnedFd>, end: f64, include_image: bool) -> Result<Self> {
        check(end)?;
        if sockets.len() != if include_image { 6 } else { 4 } {
            return Err(Error::DockerProtocol);
        }
        Ok(Self {
            sockets: sockets.into(),
            end,
        })
    }
    fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T> {
        if path.len() > 256 || !path.starts_with('/') || path.bytes().any(|b| b <= 32 || b >= 127) {
            return Err(Error::DockerProtocol);
        }
        check(self.end)?;
        let fd = self.sockets.pop_front().ok_or(Error::DockerProtocol)?;
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (_, body) = exchange(&fd, request.as_bytes(), self.end, READ_OK)?;
        let value = super::managed_json::decode(&body)?;
        check(self.end)?;
        Ok(value)
    }
    fn version(&mut self) -> Result<()> {
        let v: Version = self.get("/version")?;
        if !version(&v.version).is_some_and(|v| v >= (26, 0))
            || !version(&v.api_version).is_some_and(|v| v >= (1, 45))
            || !version(&v.min_api_version).is_some_and(|v| v <= (1, 45))
        {
            return Err(Error::DockerIncompatible);
        }
        Ok(())
    }
    pub fn daemon(&mut self) -> Result<LaunchDaemon> {
        self.version()?;
        self.get(&format!("{API}/info"))
    }
    pub fn image(&mut self, content_id: &str) -> Result<LaunchImage> {
        if !content_id.strip_prefix("sha256:").is_some_and(id) {
            return Err(Error::InvalidInventory);
        }
        self.version()?;
        self.get(&format!("{API}/images/{content_id}/json"))
    }
    pub fn container(&mut self, expected: &str) -> Result<LaunchContainer> {
        if !id(expected) {
            return Err(Error::InvalidInventory);
        }
        self.version()?;
        let c: LaunchContainer = self.get(&format!("{API}/containers/{expected}/json"))?;
        if c.id != expected {
            return Err(Error::InvalidInventory);
        }
        Ok(c)
    }
    /// Recovery GET on the exact staged ID or the deterministic gateway name.
    /// Only Docker's matching not-found reply certifies absence. Resolve a
    /// name to a full ID inside the confined reader before it can be used.
    pub fn gateway(
        &mut self,
        name: &super::lifecycle::ContainerName,
        id: Option<&super::lifecycle::ContainerId>,
    ) -> Result<Option<LaunchContainer>> {
        let selector = id.map_or(name.as_str(), super::lifecycle::ContainerId::as_str);
        self.version()?;
        let fd = self.sockets.pop_front().ok_or(Error::DockerProtocol)?;
        let request = format!(
            "GET {API}/containers/{selector}/json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let (status, bytes) = exchange(&fd, request.as_bytes(), self.end, &[200, 404])?;
        let result = gateway_reply(status, &bytes, name, id)?;
        check(self.end)?;
        Ok(result)
    }
    pub fn finish(self) -> Result<()> {
        check(self.end)?;
        if !self.sockets.is_empty() {
            return Err(Error::DockerProtocol);
        }
        Ok(())
    }
}
fn gateway_reply(
    status: u16,
    bytes: &[u8],
    name: &super::lifecycle::ContainerName,
    id: Option<&super::lifecycle::ContainerId>,
) -> Result<Option<LaunchContainer>> {
    #[derive(serde::Deserialize)]
    struct Missing {
        message: super::InputString,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Named {
        name: super::InputString,
        id: super::InputString,
    }
    match status {
        404 => {
            let missing: Missing = super::managed_json::decode(bytes)?;
            let selector = id.map_or(name.as_str(), super::lifecycle::ContainerId::as_str);
            if missing.message.as_str() != format!("No such container: {selector}") {
                return Err(Error::DockerHttpFailure);
            }
            Ok(None)
        }
        200 => {
            let named: Named = super::managed_json::decode(bytes)?;
            if named.name.as_str().strip_prefix('/') != Some(name.as_str())
                || !super::id(named.id.as_str())
                || id.is_some_and(|expected| named.id != expected.as_str())
            {
                return Err(Error::InvalidInventory);
            }
            super::managed_json::decode(bytes).map(Some)
        }
        _ => Err(Error::DockerHttpFailure),
    }
}
pub(super) fn check(end: f64) -> Result<()> {
    let now = vprouter_core::health::boot_seconds();
    if !now.is_finite() || !end.is_finite() || now <= 0. || now >= end {
        return Err(Error::DockerTimeout);
    }
    Ok(())
}
pub(super) fn wait(fd: &OwnedFd, flags: PollFlags, end: f64) -> Result<()> {
    loop {
        check(end)?;
        let remaining = end - vprouter_core::health::boot_seconds();
        if !remaining.is_finite() || remaining <= 0. {
            return Err(Error::DockerTimeout);
        }
        let timeout = Timespec::try_from(Duration::from_secs_f64(remaining))
            .map_err(|_| Error::DockerTimeout)?;
        let mut fds = [PollFd::new(fd, flags)];
        let result = poll(&mut fds, Some(&timeout));
        check(end)?;
        match result {
            Ok(0) => return Err(Error::DockerTimeout),
            Ok(_) if fds[0].revents().intersects(flags | PollFlags::HUP) => return Ok(()),
            Ok(_) => return Err(Error::DockerUnavailable),
            Err(Errno::INTR) => {}
            Err(_) => return Err(Error::DockerUnavailable),
        }
    }
}
/// The one no-tokio HTTP exchange. It is shared by the fixed GET role and by
/// the confined lifecycle writer, so both speak byte-identical framing and
/// both taint the secret boundary before a single reply byte is examined.
/// It cannot connect: the socket is already open and was selected by the
/// caller's fixed role.
pub(super) fn exchange(
    fd: &OwnedFd,
    request: &[u8],
    end: f64,
    accept: &[u16],
) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    check(end)?;
    // This also marks malformed and failed replies; no parser or Drop can
    // restore the parent's eligibility to fork after a legacy misuse.
    vprouter_core::secret_boundary::mark_ingress();
    let mut sent = 0;
    while sent < request.len() {
        check(end)?;
        match net::send(
            fd,
            &request[sent..],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(0) => return Err(Error::DockerProtocol),
            Ok(n) => sent += n,
            Err(Errno::AGAIN) => wait(fd, PollFlags::OUT, end)?,
            Err(Errno::INTR) => {}
            Err(_) => return Err(Error::DockerUnavailable),
        }
        check(end)?;
    }
    // Allocate at the final capacity once. No secret-bearing reallocation
    // or intermediate stack/Bytes payload copy occurs in this transport.
    let mut wire = Zeroizing::new(vec![0u8; WIRE_LIMIT]);
    let mut used = 0;
    loop {
        check(end)?;
        if used == wire.len() {
            return Err(Error::TooLarge);
        }
        match net::recv(fd, &mut wire[used..], RecvFlags::DONTWAIT) {
            Ok((0, _)) => break,
            Ok((n, full)) if n == full => used += n,
            Ok(_) => return Err(Error::TooLarge),
            Err(Errno::AGAIN) => wait(fd, PollFlags::IN, end)?,
            Err(Errno::INTR) => {}
            Err(_) => return Err(Error::DockerProtocol),
        }
        check(end)?;
    }
    check(end)?;
    let framed = super::http::body(&wire[..used], accept)?;
    check(end)?;
    Ok(framed)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absence_requires_the_exact_gateway_selector_and_a_framed_not_found() {
        use super::super::lifecycle::{ContainerId, ContainerName};
        let name = ContainerName::parse("gateway-one").unwrap();
        let id = ContainerId::parse(&"d".repeat(64)).unwrap();
        let response = |selector: &str| format!(r#"{{"message":"No such container: {selector}"}}"#);
        for selected in [None, Some(&id)] {
            let matching = selected.map_or(name.as_str(), ContainerId::as_str);
            assert!(matches!(
                gateway_reply(404, response(matching).as_bytes(), &name, selected),
                Ok(None)
            ));
            for (status, body) in [
                (404, response("other")),
                (404, "{".into()),
                (500, response(matching)),
                (200, response(matching)),
            ] {
                assert!(gateway_reply(status, body.as_bytes(), &name, selected).is_err());
            }
        }
        for (returned_name, returned_id) in [
            ("/gateway-one-extra", id.as_str()),
            ("gateway-one", id.as_str()),
            ("/gateway-one", "d"),
            ("/gateway-one", &"c".repeat(64)),
        ] {
            let bytes =
                serde_json::to_vec(&serde_json::json!({"Name": returned_name, "Id": returned_id}))
                    .unwrap();
            assert_eq!(
                gateway_reply(200, &bytes, &name, Some(&id)).err(),
                Some(Error::InvalidInventory)
            );
        }
    }
    /// The read path's status policy, so each case below reads as it did
    /// before the write verbs needed a parameterised accept set.
    fn body(wire: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        super::super::http::body(wire, READ_OK).map(|(_, body)| body)
    }
    #[test]
    fn framing_is_exact_and_rejects_trailing_or_ambiguous_data() {
        assert_eq!(
            &*body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap(),
            b"{}"
        );
        assert_eq!(&*body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n").unwrap(), b"{}");
        for bad in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}x".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            assert!(body(bad).is_err());
        }
    }
    #[test]
    fn original_deadline_survives_partial_native_reply() {
        use std::io::{Read, Write};
        let (client, mut server) = std::os::unix::net::UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut request = [0; 512];
            assert!(server.read(&mut request).unwrap() > 0);
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{")
                .unwrap();
            std::thread::sleep(Duration::from_millis(80));
            let _ = server.write_all(b"}");
        });
        let mut query = Query {
            sockets: vec![client.into()].into(),
            end: vprouter_core::health::boot_seconds() + 0.025,
        };
        assert_eq!(
            query.get::<serde_json::Value>("/version"),
            Err(Error::DockerTimeout)
        );
        peer.join().unwrap();
    }
}
