use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{AsyncStream, BoxStream};

///
/// Replays pre-read handshake or 0-RTT Early-Data bytes before seamlessly delegating
/// subsequent reads to `inner`. Once the prefix is completely drained, its backing
/// [`Bytes`] buffer is immediately released so long-lived connections hold zero extra memory.
#[derive(Debug)]
pub struct PrefixedStream<S = BoxStream> {
    prefix: Bytes,
    read_offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Wraps `inner` with `prefix` bytes to be replayed on initial reads.
    pub fn new(prefix: impl Into<Bytes>, inner: S) -> Self {
        let mut prefix = prefix.into();
        if prefix.is_empty() {
            prefix = Bytes::new();
        }
        Self {
            prefix,
            read_offset: 0,
            inner,
        }
    }

    /// Wraps `inner` with a `Vec<u8>` prefix without reallocating.
    #[inline]
    pub fn from_vec(prefix: Vec<u8>, inner: S) -> Self {
        Self::new(Bytes::from(prefix), inner)
    }

    /// Boxes `inner`, avoiding the `PrefixedStream` wrapper entirely if `prefix` is empty.
    pub fn boxed(prefix: impl Into<Bytes>, inner: S) -> BoxStream
    where
        S: AsyncStream + 'static,
    {
        let prefix = prefix.into();
        if prefix.is_empty() {
            Box::new(inner)
        } else {
            Box::new(Self::new(prefix, inner))
        }
    }

    /// Returns the unread slice of the prefix buffer.
    #[inline]
    pub fn prefix_remaining(&self) -> &[u8] {
        if self.read_offset >= self.prefix.len() {
            &[]
        } else {
            &self.prefix[self.read_offset..]
        }
    }

    /// Returns `true` if all prefix bytes have been consumed and freed.
    #[inline]
    pub fn is_prefix_drained(&self) -> bool {
        self.read_offset >= self.prefix.len()
    }

    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Unwraps into `(remaining_prefix, inner_stream)`.
    pub fn into_parts(mut self) -> (Bytes, S) {
        let rem = if self.read_offset >= self.prefix.len() {
            Bytes::new()
        } else {
            self.prefix.split_off(self.read_offset)
        };
        (rem, self.inner)
    }

    #[inline]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.read_offset < this.prefix.len() {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let available = &this.prefix[this.read_offset..];
            let to_copy = available.len().min(buf.remaining());
            buf.put_slice(&available[..to_copy]);
            this.read_offset += to_copy;

            // Release the backing allocation immediately once drained.
            if this.read_offset >= this.prefix.len() {
                this.prefix = Bytes::new();
                this.read_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_prefixed_stream_replays_and_frees_prefix() {
        let (mut peer, server_io) = tokio::io::duplex(128);
        peer.write_all(b"-live-tail-payload").await.unwrap();

        let mut stream = PrefixedStream::from_vec(b"pre-read-header".to_vec(), server_io);
        assert_eq!(stream.prefix_remaining(), b"pre-read-header");
        assert!(!stream.is_prefix_drained());

        // Partial read from prefix
        let mut chunk1 = [0u8; 8];
        stream.read_exact(&mut chunk1).await.unwrap();
        assert_eq!(&chunk1, b"pre-read");
        assert_eq!(stream.prefix_remaining(), b"-header");

        // Drain rest of prefix + seamlessly read inner stream
        let mut rest = [0u8; 25];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"-header-live-tail-payload");
        assert!(stream.is_prefix_drained());
        assert_eq!(stream.prefix.len(), 0);

        // Writes delegate directly to inner stream
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0u8; 4];
        peer.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");
    }
}
