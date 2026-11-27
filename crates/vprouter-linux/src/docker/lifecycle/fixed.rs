//! Fixed write transport for the isolated no-fork lifecycle role: no tokio, no
//! connect, no discovery, no callback and no raw HTTP out.
//!
//! Constructing this value is not authority to change the world. The caller
//! must already have supplied listener-origin-pinned sockets, dropped
//! identity, closed every other descriptor and installed the lifecycle
//! seccomp filter. Exactly one write verb runs per instance, and `finish`
//! refuses if a socket was left unused.
use super::{ContainerId, GatewayCreate, Verb, WriteRequest};
use crate::{
    Error, Result,
    docker::{Version, fixed, http::READ_OK, managed_json, version as parse_version},
};
use std::{collections::VecDeque, os::fd::OwnedFd};

/// One verb, two sockets: the compatibility probe and the write itself.
pub const SOCKETS: usize = 2;

pub struct Writer {
    sockets: VecDeque<OwnedFd>,
    end: f64,
    done: bool,
}
impl Writer {
    pub fn new(sockets: Vec<OwnedFd>, end: f64) -> Result<Self> {
        fixed::check(end)?;
        if sockets.len() != SOCKETS {
            return Err(Error::DockerProtocol);
        }
        Ok(Self {
            sockets: sockets.into(),
            end,
            done: false,
        })
    }
    fn next(&mut self) -> Result<OwnedFd> {
        fixed::check(self.end)?;
        self.sockets.pop_front().ok_or(Error::DockerProtocol)
    }
    /// The same engine floor the read client enforces. A daemon that would
    /// reinterpret the create body never receives it.
    fn version(&mut self) -> Result<()> {
        let fd = self.next()?;
        let request = "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let (_, body) = fixed::exchange(&fd, request.as_bytes(), self.end, READ_OK)?;
        let v: Version = managed_json::decode(&body)?;
        if !parse_version(&v.version).is_some_and(|v| v >= (26, 0))
            || !parse_version(&v.api_version).is_some_and(|v| v >= (1, 45))
            || !parse_version(&v.min_api_version).is_some_and(|v| v <= (1, 45))
        {
            return Err(Error::DockerIncompatible);
        }
        Ok(())
    }
    /// Perform the single permitted write. `Create` yields the new container
    /// ID; the other three verbs yield nothing at all.
    pub fn write(&mut self, request: &WriteRequest) -> Result<Option<ContainerId>> {
        if self.done {
            return Err(Error::DockerProtocol);
        }
        self.done = true;
        // Fail closed before the write rather than abandoning one in flight:
        // the caller's deadline must already cover the engine's stop grace.
        if !covers(self.end, request) {
            return Err(Error::DockerTimeout);
        }
        self.version()?;
        let fd = self.next()?;
        let (status, body) = fixed::exchange(&fd, &request.request()?, self.end, request.accept())?;
        request.require_transition(status)?;
        fixed::check(self.end)?;
        match request.verb() {
            Verb::Create => WriteRequest::created(&body).map(Some),
            // A no-body status carries no bytes, so no parser runs here.
            _ => {
                if !body.is_empty() {
                    return Err(Error::DockerProtocol);
                }
                Ok(None)
            }
        }
    }
    pub fn create(&mut self, request: &GatewayCreate) -> Result<ContainerId> {
        self.write(&WriteRequest::create(request)?)?
            .ok_or(Error::DockerProtocol)
    }
    pub fn start(&mut self, container: &ContainerId) -> Result<()> {
        self.write(&WriteRequest::start(container)).map(drop)
    }
    pub fn stop(&mut self, container: &ContainerId, seconds: u8) -> Result<()> {
        self.write(&WriteRequest::stop(container, seconds)?)
            .map(drop)
    }
    pub fn remove(&mut self, container: &ContainerId) -> Result<()> {
        self.write(&WriteRequest::remove(container)).map(drop)
    }
    pub fn finish(self) -> Result<()> {
        fixed::check(self.end)?;
        if !self.done || !self.sockets.is_empty() {
            return Err(Error::DockerProtocol);
        }
        Ok(())
    }
}

/// A deadline that cannot hold this verb's own grace period is refused up
/// front; `WriteRequest::budget` is the single definition of that grace.
fn covers(end: f64, request: &WriteRequest) -> bool {
    let now = vprouter_core::health::boot_seconds();
    let budget = request.budget(std::time::Duration::ZERO).as_secs_f64();
    now.is_finite() && end.is_finite() && now > 0. && end - now > budget
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::lifecycle::{
        ContainerName, ImageId, LabelValue, MAX_STOP_SECONDS, TunDevice,
    };
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };

    const VERSION: &[u8] = br#"{"Version":"29.8.0","ApiVersion":"1.45","MinAPIVersion":"1.40"}"#;
    fn reply(status: &str, body: &[u8]) -> Vec<u8> {
        if body.is_empty() {
            return format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").into_bytes();
        }
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }
    /// Serves one request per socket and hands back the exact request bytes.
    fn peer(replies: Vec<Vec<u8>>) -> (Vec<OwnedFd>, std::thread::JoinHandle<Vec<String>>) {
        let mut ours = Vec::new();
        let mut theirs = Vec::new();
        for _ in 0..replies.len() {
            let (a, b) = UnixStream::pair().unwrap();
            ours.push(OwnedFd::from(a));
            theirs.push(b);
        }
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for (mut stream, body) in theirs.into_iter().zip(replies) {
                let mut request = vec![0u8; 16 * 1024];
                // The writer may hang up without using a socket; that is a
                // result under test, not a peer failure.
                let Ok(n) = stream.read(&mut request) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                seen.push(String::from_utf8_lossy(&request[..n]).to_string());
                let _ = stream.write_all(&body);
                drop(stream);
            }
            seen
        });
        (ours, handle)
    }
    fn request() -> GatewayCreate {
        GatewayCreate::new(
            ContainerName::parse("gw").unwrap(),
            ImageId::parse(&format!("sha256:{}", "b".repeat(64))).unwrap(),
            LabelValue::parse("deployment-1").unwrap(),
            LabelValue::parse("primary").unwrap(),
            3,
            TunDevice::TunOnly,
        )
        .unwrap()
    }
    fn end() -> f64 {
        vprouter_core::health::boot_seconds() + 5.
    }
    #[test]
    fn one_verb_per_instance_consumes_every_socket_and_nothing_more() {
        let id = "e".repeat(64);
        let (sockets, handle) = peer(vec![
            reply("200 OK", VERSION),
            reply(
                "201 Created",
                format!(r#"{{"Id":"{id}","Warnings":[]}}"#).as_bytes(),
            ),
        ]);
        let mut writer = Writer::new(sockets, end()).unwrap();
        assert_eq!(writer.create(&request()).unwrap().as_str(), id);
        // A second verb on the same instance is refused before any I/O.
        assert_eq!(
            writer.start(&ContainerId::parse(&id).unwrap()),
            Err(Error::DockerProtocol)
        );
        let seen = handle.join().unwrap();
        assert!(
            seen[0].starts_with("GET /version HTTP/1.1\r\n"),
            "{:?}",
            seen[0]
        );
        assert!(
            seen[1].starts_with("POST /v1.45/containers/create?name=gw HTTP/1.1\r\n"),
            "{:?}",
            seen[1]
        );
        assert!(
            seen[1].contains("\r\n\r\n{\"Image\":\"sha256:"),
            "{:?}",
            seen[1]
        );
    }
    #[test]
    fn incompatible_daemon_never_receives_the_write() {
        let (sockets, handle) = peer(vec![
            reply(
                "200 OK",
                br#"{"Version":"25.0.0","ApiVersion":"1.44","MinAPIVersion":"1.40"}"#,
            ),
            reply("201 Created", b"{}"),
        ]);
        let mut writer = Writer::new(sockets, end()).unwrap();
        assert_eq!(writer.create(&request()), Err(Error::DockerIncompatible));
        // The write socket was never used, so finish stays closed as well.
        assert_eq!(writer.finish(), Err(Error::DockerProtocol));
        drop(handle);
    }
    #[test]
    fn refused_and_unexpected_statuses_are_typed_failures() {
        let id = ContainerId::parse(&"f".repeat(64)).unwrap();
        for status in ["409 Conflict", "500 Server Error", "200 OK", "202 Accepted"] {
            let (sockets, handle) = peer(vec![reply("200 OK", VERSION), reply(status, b"")]);
            let mut writer = Writer::new(sockets, end()).unwrap();
            assert_eq!(
                writer.remove(&id),
                Err(Error::DockerHttpFailure),
                "{status}"
            );
            drop(handle);
        }
    }
    #[test]
    fn start_requires_a_transition_and_stop_accepts_an_already_stopped_engine() {
        let id = ContainerId::parse(&"a".repeat(64)).unwrap();
        for status in ["204 No Content", "304 Not Modified"] {
            let (sockets, handle) = peer(vec![reply("200 OK", VERSION), reply(status, b"")]);
            let mut writer = Writer::new(sockets, end()).unwrap();
            let expected = if status.starts_with("204") {
                Ok(())
            } else {
                Err(Error::DockerHttpFailure)
            };
            assert_eq!(writer.start(&id), expected, "{status}");
            assert_eq!(writer.finish(), Ok(()));
            handle.join().unwrap();
        }
        let (sockets, handle) = peer(vec![
            reply("200 OK", VERSION),
            reply("304 Not Modified", b""),
        ]);
        let mut writer = Writer::new(sockets, end()).unwrap();
        assert_eq!(writer.stop(&id, 0), Ok(()));
        writer.finish().unwrap();
        handle.join().unwrap();
    }
    #[test]
    fn a_no_body_status_may_not_smuggle_a_payload() {
        let id = ContainerId::parse(&"a".repeat(64)).unwrap();
        let (sockets, handle) = peer(vec![
            reply("200 OK", VERSION),
            reply("204 No Content", br#"{"Id":"x"}"#),
        ]);
        let mut writer = Writer::new(sockets, end() + 5.).unwrap();
        assert_eq!(writer.stop(&id, 5), Err(Error::DockerProtocol));
        drop(handle);
    }
    /// The engine withholds a stop reply until its own grace has elapsed, so a
    /// deadline too short for that grace must refuse before the first byte.
    #[test]
    fn a_deadline_shorter_than_the_stop_grace_refuses_before_any_request() {
        let id = ContainerId::parse(&"a".repeat(64)).unwrap();
        let (sockets, handle) = peer(vec![reply("200 OK", VERSION), reply("204 No Content", b"")]);
        let mut writer = Writer::new(sockets, end()).unwrap();
        assert_eq!(
            writer.stop(&id, MAX_STOP_SECONDS),
            Err(Error::DockerTimeout)
        );
        // No socket was consumed, so `finish` still refuses the instance.
        assert!(writer.finish().is_err());
        drop(handle);
    }
    #[test]
    fn a_wrong_socket_count_is_refused_before_any_request() {
        assert!(Writer::new(Vec::new(), end()).is_err());
        let (sockets, handle) = peer(vec![reply("200 OK", VERSION)]);
        assert!(Writer::new(sockets, end()).is_err());
        drop(handle);
        let (sockets, handle) = peer(vec![reply("200 OK", VERSION); 3]);
        assert!(Writer::new(sockets, end()).is_err());
        drop(handle);
    }
    #[test]
    fn an_expired_deadline_refuses_before_any_request() {
        let (sockets, handle) = peer(vec![reply("200 OK", VERSION); SOCKETS]);
        assert_eq!(
            Writer::new(sockets, vprouter_core::health::boot_seconds() - 1.).err(),
            Some(Error::DockerTimeout)
        );
        drop(handle);
    }
}
