use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, StatusCode};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_H2_WRITE_CHUNK: usize = 16 * 1024;

/// Bidirectional [`AsyncRead`] + [`AsyncWrite`] adapter over an HTTP/2 `h2` stream.
///
/// Automatically replenishes stream and connection receive flow-control windows as bytes are read,
/// supports lazy client `ResponseFuture` resolution on first `poll_read` so upper protocols can
/// emit initial handshake frames before server `200 OK` headers arrive, respects peer HTTP/2 send
/// flow-control capacity, and optionally emits HTTP/2 trailers (e.g. `grpc-status: 0`) on shutdown.
pub struct H2Stream {
    recv: Option<RecvStream>,
    pending_resp: Option<Mutex<Pin<Box<ResponseFuture>>>>,
    send: SendStream<Bytes>,
    read_chunk: Bytes,
    close_trailers: Option<HeaderMap>,
    write_waker: Option<Waker>,
    eof: bool,
    eos_sent: bool,
}

impl H2Stream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv: Some(recv),
            pending_resp: None,
            send,
            read_chunk: Bytes::new(),
            close_trailers: None,
            write_waker: None,
            eof: false,
            eos_sent: false,
        }
    }

    /// Creates an outbound client `H2Stream` immediately after `send_request(..., false)`,
    /// deferring `ResponseFuture` polling until `poll_read` is invoked.
    pub fn new_client_pending(resp_fut: ResponseFuture, send: SendStream<Bytes>) -> Self {
        Self {
            recv: None,
            pending_resp: Some(Mutex::new(Box::pin(resp_fut))),
            send,
            read_chunk: Bytes::new(),
            close_trailers: None,
            write_waker: None,
            eof: false,
            eos_sent: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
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

            if this.recv.is_none() {
                if let Some(ref mut fut_mutex) = this.pending_resp {
                    match fut_mutex.get_mut().as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            this.pending_resp = None;
                            return Poll::Ready(Err(io::Error::other(format!(
                                "HTTP/2 response error: {e}"
                            ))));
                        }
                        Poll::Ready(Ok(resp)) => {
                            this.pending_resp = None;
                            if resp.status() != StatusCode::OK {
                                return Poll::Ready(Err(io::Error::other(format!(
                                    "HTTP/2 server returned non-200 status {}",
                                    resp.status()
                                ))));
                            }
                            this.recv = Some(resp.into_body());
                        }
                    }
                } else {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
            }

            let recv = this.recv.as_mut().expect("recv initialized above");
            match recv.poll_data(cx) {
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
                        let _ = recv.flow_control().release_capacity(len);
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
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(None) => {
                this.write_waker = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 stream reset while waiting for send capacity",
                )))
            }
            Poll::Ready(Some(Err(e))) => {
                this.write_waker = None;
                Poll::Ready(Err(io::Error::other(format!("HTTP/2 send capacity error: {e}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                let to_send = cap.min(desired);
                if to_send == 0 {
                    this.set_write_waker(cx.waker());
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                this.write_waker = None;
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
