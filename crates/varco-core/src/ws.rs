//! A binary WebSocket is a byte stream for Varco's inner pinned TLS connection.
//! No Varco frame or TLS record needs to fit in a single WebSocket message.
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Apply this limit to both individual frames and reassembled messages in
/// the WebSocket implementation, before it allocates a complete message.
pub const MAX_MESSAGE: usize = 64 * 1024;

pub enum Incoming {
    Binary(Bytes),
    /// Ping and pong are handled by the underlying WebSocket.
    Control,
    Close,
    Invalid,
}

/// Adapt a binary-message socket (e.g. Axum or Tungstenite) without a
/// background pump. Reads retain at most one message, and writes respect
/// the socket's backpressure. `M::from(Bytes)` must make a binary message.
pub struct BinaryStream<S, M> {
    socket: S,
    decode: fn(M) -> Incoming,
    pending: Bytes,
}

impl<S, M> BinaryStream<S, M> {
    pub fn new(socket: S, decode: fn(M) -> Incoming) -> Self {
        Self {
            socket,
            decode,
            pending: Bytes::new(),
        }
    }
}

impl<S, M, E> AsyncRead for BinaryStream<S, M>
where
    S: Stream<Item = Result<M, E>> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        while this.pending.is_empty() {
            let Some(message) = ready!(Pin::new(&mut this.socket).poll_next(cx)) else {
                return Poll::Ready(Ok(()));
            };
            match (this.decode)(message.map_err(io::Error::other)?) {
                Incoming::Binary(data) if data.len() <= MAX_MESSAGE => this.pending = data,
                Incoming::Control => continue,
                Incoming::Close => return Poll::Ready(Ok(())),
                _ => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            }
        }
        let len = buf.remaining().min(this.pending.len());
        buf.put_slice(&this.pending[..len]);
        this.pending.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl<S, M, E> AsyncWrite for BinaryStream<S, M>
where
    S: Sink<M, Error = E> + Unpin,
    M: From<Bytes>,
    E: std::error::Error + Send + Sync + 'static,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut socket = Pin::new(&mut self.get_mut().socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let len = buf.len().min(MAX_MESSAGE);
        socket
            .start_send(Bytes::copy_from_slice(&buf[..len]).into())
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
