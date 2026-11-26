use crate::{Error, Result};
use bytes::Buf;
use http_body_util::BodyExt;
use hyper::{
    Request,
    body::{Body, Frame, SizeHint},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    task::JoinHandle,
    time::timeout,
};
use zeroize::{Zeroize as _, Zeroizing};

pub(crate) const ATTEMPT: Duration = Duration::from_secs(12);
pub(crate) const LOCAL: Duration = Duration::from_secs(2);
const HEADERS: usize = 32;
const HEADER_BUFFER: usize = 8192;
pub(crate) struct Reply {
    pub body: Vec<u8>,
}
/// Dropping/cancelling any request kills its connection task; no detached socket
/// continues a slow request after withdrawal or shutdown.
struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// Request bytes that are wiped as they are written, and again on drop.
///
/// The `/localapi/v0/start` body carries the Tailscale auth key, so the
/// previous `Full<Bytes>` left a copy of it on the heap that nothing could
/// wipe (WP-G request 3). `advance` zeroizes what it consumes, so the key is
/// gone from this buffer as soon as the bytes reach the socket, and `Drop`
/// covers an abandoned or partially written request.
pub(crate) struct Wiped {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
}
impl Buf for Wiped {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
    fn chunk(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }
    fn advance(&mut self, count: usize) {
        // `Buf` requires a panic on overrun; clamping instead would silently
        // leave written key bytes in this buffer.
        assert!(count <= self.remaining(), "advance past the request body");
        self.bytes[self.offset..self.offset + count].zeroize();
        self.offset += count;
    }
}
/// A one-frame request body over [`Wiped`]. One frame, no trailers, and an
/// exact `size_hint`, so hyper sends a `Content-Length` request and never a
/// chunked one.
pub(crate) struct WipedBody(Option<Wiped>);
impl WipedBody {
    fn new(body: &[u8]) -> Self {
        Self(Some(Wiped {
            bytes: Zeroizing::new(body.to_vec()),
            offset: 0,
        }))
    }
    fn len(&self) -> u64 {
        self.0.as_ref().map_or(0, Buf::remaining) as u64
    }
}
impl Body for WipedBody {
    type Data = Wiped;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(
            self.0
                .take()
                .filter(Buf::has_remaining)
                .map(|wiped| Ok(Frame::data(wiped))),
        )
    }
    fn is_end_stream(&self) -> bool {
        self.len() == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len())
    }
}
pub(crate) struct Http {
    tx: http1::SendRequest<WipedBody>,
    _driver: Driver,
}
impl Http {
    pub async fn connect<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, conn) = http1::Builder::new()
            .max_headers(HEADERS)
            .max_buf_size(HEADER_BUFFER)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(http_error)?;
        let driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        Ok(Self {
            tx,
            _driver: driver,
        })
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        host: &str,
        body: &[u8],
        limit: usize,
    ) -> Result<Reply> {
        self.tx.ready().await.map_err(http_error)?;
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", host)
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("Content-Type", "application/json")
            // The caller's buffer stays the caller's; this copy is wiped as
            // it is written. For an AF_UNIX stream hyper queues this buffer
            // and writes it vectored (`WriteStrategy::Queue`, chosen in
            // `proto/h1/io.rs` because `UnixStream::is_write_vectored()` is
            // true), so it does not take a copy of its own.
            .body(WipedBody::new(body))
            .map_err(|_| Error::InvalidConfiguration)?;
        let mut response = self.tx.send_request(request).await.map_err(http_error)?;
        let status = response.status().as_u16();
        // Never follow redirects. Error bodies are neither read nor logged.
        if status != 200 {
            return Err(
                if status == 408 || status == 429 || (500..600).contains(&status) {
                    Error::HttpTransient
                } else {
                    Error::HttpPermanent
                },
            );
        }
        if response
            .headers()
            .get_all("content-encoding")
            .iter()
            .any(|v| v.as_bytes() != b"identity")
        {
            return Err(Error::Malformed);
        }
        if let Some(length) = response.headers().get("content-length") {
            let length = length
                .to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(Error::Malformed)?;
            if length > limit {
                return Err(Error::Oversized);
            }
        }
        let mut body = Vec::new();
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.map_err(http_error)?;
            if frame.is_trailers() {
                return Err(Error::Malformed);
            }
            if let Ok(data) = frame.into_data() {
                if data.len() > limit.saturating_sub(body.len()) {
                    return Err(Error::Oversized);
                }
                body.extend_from_slice(&data);
            }
        }
        Ok(Reply { body })
    }
}
fn http_error(e: hyper::Error) -> Error {
    if e.is_parse() || e.is_user() {
        Error::Malformed
    } else {
        match transient_io(&e) {
            Some(true) => Error::Transport,
            Some(false) => Error::Malformed,
            None if e.is_incomplete_message() || e.is_closed() || e.is_canceled() => {
                Error::Transport
            }
            None => Error::Malformed,
        }
    }
}
/// Inspect at most eight typed causes, never error strings. A rustls protocol/
/// certificate error or non-allowlisted I/O kind overrides transient wrappers.
/// Unknown/overlong chains do not authorize a retry.
pub(crate) fn transient_io(error: &(dyn std::error::Error + 'static)) -> Option<bool> {
    use std::io::ErrorKind;
    let mut cause = Some(error);
    let mut io = None;
    for _ in 0..8 {
        let Some(error) = cause else {
            return io;
        };
        if error.is::<rustls::Error>() {
            return Some(false);
        }
        cause = if let Some(error) = error.downcast_ref::<std::io::Error>() {
            let eligible = matches!(
                error.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::NotConnected
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::WouldBlock
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::NetworkDown
            );
            io = Some(io.unwrap_or(true) && eligible);
            error
                .get_ref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        } else {
            error.source()
        };
    }
    if cause.is_some() { Some(false) } else { io }
}
pub(crate) async fn unix_request(
    socket: &Path,
    method: &str,
    path: &str,
    body: &[u8],
    limit: usize,
) -> Result<Reply> {
    timeout(LOCAL, async {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|_| Error::Transport)?;
        let mut http = Http::connect(stream).await?;
        http.request(method, path, "local-tailscaled.sock", body, limit)
            .await
    })
    .await
    .map_err(|_| Error::Deadline)?
}

#[cfg(test)]
mod tests {
    /// Synthetic, generated here. No real key material exists in this tree.
    const KEY: &str = "tskey-auth-synthetic-in-test-only";

    // Every import stays function-scoped. The `localapi_lab` target compiles
    // this module with `cfg(test)` but without libtest (`harness = false`), so
    // `#[test]`/`#[tokio::test]` functions are stripped there and a
    // module-level `use` would be an unused import under `-D warnings`.

    #[test]
    fn the_request_body_is_wiped_as_it_is_written_and_declares_its_exact_length() {
        use super::*;
        let body = format!(r#"{{"AuthKey":"{KEY}"}}"#);
        let mut wiped = WipedBody::new(body.as_bytes());
        // An exact hint is what makes hyper send Content-Length, not chunks.
        assert_eq!(wiped.size_hint().exact(), Some(body.len() as u64));
        assert!(!wiped.is_end_stream());

        let mut frame = wiped.0.take().expect("one frame");
        // A partial write wipes exactly the bytes that left the buffer.
        frame.advance(8);
        assert_eq!(&frame.bytes[..8], &[0u8; 8]);
        assert_eq!(frame.chunk(), &body.as_bytes()[8..]);
        assert!(!frame.chunk().contains(&b'A'));
        frame.advance(frame.remaining());
        assert!(!frame.has_remaining());
        assert!(frame.bytes.iter().all(|byte| *byte == 0));

        // An empty body is end-of-stream and yields no frame at all.
        let mut empty = WipedBody::new(b"");
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));
        assert!(empty.0.take().filter(Buf::has_remaining).is_none());
    }

    #[tokio::test]
    async fn a_request_sends_the_exact_body_once_with_a_content_length() {
        use super::*;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (client, server) = UnixStream::pair().expect("socketpair");
        let body = format!(r#"{{"AuthKey":"{KEY}"}}"#);
        let expected = body.clone();
        let served = tokio::spawn(async move {
            let mut server = server;
            let mut seen = Vec::new();
            // Read exactly the headers plus the declared body, so a chunked
            // or duplicated body would show up as missing or extra bytes.
            let head = loop {
                let mut byte = [0u8; 1];
                if server.read_exact(&mut byte).await.is_err() {
                    panic!("client closed before the request was complete");
                }
                seen.push(byte[0]);
                if seen.ends_with(b"\r\n\r\n") {
                    break String::from_utf8(seen.clone()).expect("ascii request");
                }
            };
            let length: usize = head
                .to_ascii_lowercase()
                .split("\r\n")
                .find_map(|line| line.strip_prefix("content-length: ").map(str::to_owned))
                .expect("content-length")
                .trim()
                .parse()
                .expect("numeric length");
            let mut sent = vec![0u8; length];
            server.read_exact(&mut sent).await.expect("body");
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .expect("reply");
            server.flush().await.expect("flush");
            (head, String::from_utf8(sent).expect("ascii body"))
        });

        let mut http = Http::connect(client).await.expect("handshake");
        let reply = http
            .request(
                "POST",
                "/localapi/v0/start",
                "local-tailscaled.sock",
                body.as_bytes(),
                256,
            )
            .await
            .expect("exchange");
        assert_eq!(reply.body, b"{}");
        let (head, sent) = served.await.expect("server task");
        assert_eq!(sent, expected);
        assert!(head.contains("POST /localapi/v0/start HTTP/1.1\r\n"));
        assert!(!head.to_ascii_lowercase().contains("transfer-encoding"));
        // The key travelled in the body only; no header echoes it.
        assert!(!head.contains(KEY));
    }
}
