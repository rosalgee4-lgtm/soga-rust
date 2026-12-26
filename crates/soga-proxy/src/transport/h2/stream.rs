use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http::HeaderMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_H2_WRITE_CHUNK: usize = 16 * 1024;

/// Bidirectional [`AsyncRead`] + [`AsyncWrite`] adapter over an HTTP/2 `h2` stream.
///
/// Automatically replenishes stream and connection receive flow-control windows as bytes are read,
/// respects peer HTTP/2 send flow-control capacity, and optionally emits HTTP/2 trailers (e.g. `grpc-status: 0`)
/// on graceful shutdown.
pub struct H2Stream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    read_chunk: Bytes,
    close_trailers: Option<HeaderMap>,
    eof: bool,
    eos_sent: bool,
}

impl H2Stream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_chunk: Bytes::new(),
            close_trailers: None,
            eof: false,
            eos_sent: false,
        }
    }

    /// Configures HTTP/2 trailers (such as `grpc-status: 0`) to send upon `poll_shutdown`.
    pub fn with_close_trailers(mut self, trailers: HeaderMap) -> Self {
        self.close_trailers = Some(trailers);
        self
    }

    #[inline]
    pub fn send_stream_mut(&mut self) -> &mut SendStream<Bytes> {
        &mut self.send
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if !self.eos_sent {
            self.eos_sent = true;
            if let Some(trailers) = self.close_trailers.take() {
                let _ = self.send.send_trailers(trailers);
            } else {
                let _ = self.send.send_data(Bytes::new(), true);
            }
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.read_chunk.is_empty() {
                let take = this.read_chunk.len().min(buf.remaining());
                buf.put_slice(&this.read_chunk[..take]);
                this.read_chunk.advance(take);
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    if e.reason() == Some(h2::Reason::NO_ERROR) {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::other(format!("HTTP/2 stream read error: {e}"))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = this.recv.flow_control().release_capacity(len);
                        this.read_chunk = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 stream already closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let desired = buf.len().min(MAX_H2_WRITE_CHUNK);
        this.send.reserve_capacity(desired);

        match this.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 stream reset while waiting for send capacity",
            ))),
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(format!("HTTP/2 send capacity error: {e}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                let to_send = cap.min(desired);
                if to_send == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..to_send]), false)
                    .map_err(|e| io::Error::other(format!("HTTP/2 send_data failed: {e}")))?;
                Poll::Ready(Ok(to_send))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.eos_sent {
            this.eos_sent = true;
            if let Some(trailers) = this.close_trailers.take() {
                let _ = this.send.send_trailers(trailers);
            } else {
                let _ = this.send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}
