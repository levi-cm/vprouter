//! Direct async exchange: the future owns all raw response bytes in a fixed
//! initialized wiping allocation, including cancellation and partial errors.
//!
//! One function serves reads and the four write verbs. The caller supplies
//! complete request bytes and the closed set of accepted statuses; nothing
//! here chooses a method, a path, a header or a body.
use super::http::{self, READ_OK, WIRE_LIMIT};
use crate::{Error, Result};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};
use zeroize::Zeroizing;

pub(super) async fn receive(
    socket: &Path,
    path: &str,
    stage: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    // Public fixed endpoint/validated IDs only; never interpolate response data.
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    Ok(exchange(socket, request.as_bytes(), stage, READ_OK)
        .await?
        .1)
}
pub(super) async fn exchange(
    socket: &Path,
    request: &[u8],
    stage: Duration,
    accept: &[u16],
) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let mut stream = timeout(stage, UnixStream::connect(socket))
        .await
        .map_err(|_| Error::DockerTimeout)?
        .map_err(|_| Error::DockerUnavailable)?;
    let mut wire = Zeroizing::new(vec![0u8; WIRE_LIMIT]);
    let mut used = 0;
    vprouter_core::secret_boundary::mark_ingress();
    // This single request-stage timer includes sending and receiving headers;
    // partial reads do not restart it. Body has its own single anchored stage.
    timeout(stage, async {
        stream
            .write_all(request)
            .await
            .map_err(|_| Error::DockerProtocol)?;
        loop {
            read(&mut stream, &mut wire, &mut used).await?;
            if http::headers_complete(&wire[..used], accept)? {
                return Ok(());
            }
        }
    })
    .await
    .map_err(|_| Error::DockerTimeout)??;
    timeout(stage, async {
        while !http::complete(&wire[..used], accept)? {
            read(&mut stream, &mut wire, &mut used).await?;
        }
        http::body(&wire[..used], accept)
    })
    .await
    .map_err(|_| Error::DockerTimeout)?
}
async fn read(stream: &mut UnixStream, wire: &mut [u8], used: &mut usize) -> Result<()> {
    if *used == wire.len() {
        return Err(Error::TooLarge);
    }
    let n = stream
        .read(&mut wire[*used..])
        .await
        .map_err(|_| Error::DockerProtocol)?;
    if n == 0 {
        return Err(Error::DockerProtocol);
    }
    *used += n;
    Ok(())
}
