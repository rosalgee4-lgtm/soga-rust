use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tracing::error;

use crate::{BoxStream, InboundOutcome};

/// Stack discard buffer size matching `soga v3.1.0` (, 1024 bytes).
pub const DRAIN_STACK_BUF_LEN: usize = 1024;

/// Anti-probing unbounded discard loop (, dispatch table).
///
/// Silently reads and discards all incoming bytes using a 1024-byte stack buffer
/// without ever sending response packets or initiating active TCP `FIN`/`RST` closure,
/// returning only when the remote client itself closes its write side (`Ok(0)` EOF)
/// or an underlying transport error / outer 60s handshake timeout occurs.
pub async fn drain_until_eof<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> io::Result<u64> {
    let mut discard = [0u8; DRAIN_STACK_BUF_LEN];
    let mut total_drained: u64 = 0;

    loop {
        match stream.read(&mut discard).await {
            Ok(0) => return Ok(total_drained),
            Ok(n) => {
                total_drained = total_drained.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Logs an authentication failure (`drain.rs:42`) and absorbs client probing traffic until EOF,
/// returning [`InboundOutcome::Drained`].
pub async fn drain_auth_failed<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    protocol: &str,
    peer: std::net::SocketAddr,
    reason: &str,
) -> InboundOutcome {
    error!(
        protocol = protocol,
        peer = %peer,
        reason = reason,
        "authentication failed, draining stream until client EOF"
    );
    let mut drain = DrainStream::new(stream);
    let _ = drain.run_to_eof().await;
    InboundOutcome::Drained
}

/// Stream wrapper (, dispatch table, 32B) that silently absorbs writes and
/// drains incoming reads until client EOF.
#[derive(Debug)]
pub struct DrainStream<S = BoxStream> {
    inner: S,
    drained_bytes: u64,
    eof_reached: bool,
}

impl<S> DrainStream<S> {
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            drained_bytes: 0,
            eof_reached: false,
        }
    }

    #[inline]
    pub const fn drained_bytes(&self) -> u64 {
        self.drained_bytes
    }

    #[inline]
    pub const fn is_eof(&self) -> bool {
        self.eof_reached
    }

    #[inline]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> DrainStream<S> {
    /// Drives the wrapped stream until client `FIN` EOF.
    pub async fn run_to_eof(&mut self) -> io::Result<u64> {
        let n = drain_until_eof(&mut self.inner).await?;
        self.drained_bytes = self.drained_bytes.saturating_add(n);
        self.eof_reached = true;
        Ok(self.drained_bytes)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DrainStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof_reached {
            return Poll::Ready(Ok(()));
        }

        let mut discard = [0u8; DRAIN_STACK_BUF_LEN];
        loop {
            let mut rb = ReadBuf::new(&mut discard);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof_reached = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.drained_bytes = this.drained_bytes.saturating_add(n as u64);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DrainStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Never emit probing response bytes onto the wire during drain mode.
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn test_drain_until_eof_absorbs_arbitrary_large_probe_silently() {
        let (mut attacker, mut server) = tokio::io::duplex(4096);

        let drain_handle = tokio::spawn(async move { drain_until_eof(&mut server).await });

        // Attacker sends > 64 KiB (exceeding Go v2.17.4's 32 KiB limit) across multiple chunks.
        let payload = vec![0xA5u8; 70_000];
        attacker.write_all(&payload).await.unwrap();
        assert!(!drain_handle.is_finished(), "server must never close before client FIN");

        attacker.shutdown().await.unwrap();
        let total = drain_handle.await.unwrap().unwrap();
        assert_eq!(total, 70_000);
    }
}
