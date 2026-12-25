//! DERP frames carried in binary WebSocket messages, for networks whose proxies
//! block the `Upgrade: DERP` protocol switch.
use anyhow::{Context as _, Result, bail};
use futures_util::{Sink, Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Bytes, Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig,
    },
};

const MAX_BUFFER: usize = 64 << 10;

/// Adapts WebSocket messages to a byte stream. Writes become one message per
/// flush.
pub(super) struct WebSocketIo<S> {
    socket: WebSocketStream<S>,
    unread: Bytes,
    unsent: Vec<u8>,
}

pub(super) fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(4 << 20))
        .max_frame_size(Some(4 << 20))
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocketIo<S> {
    pub(super) fn new(socket: WebSocketStream<S>) -> Self {
        Self {
            socket,
            unread: Bytes::new(),
            unsent: Vec::new(),
        }
    }

    pub(super) async fn connect(stream: S, host: &str) -> Result<Self> {
        let mut request = format!("wss://{host}/derp").into_client_request()?;
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("derp"));
        let (socket, response) =
            tokio_tungstenite::client_async_with_config(request, stream, Some(config()))
                .await
                .context("DERP WebSocket handshake")?;
        if response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .is_none_or(|value| value != "derp")
        {
            bail!("DERP server did not accept the WebSocket subprotocol");
        }
        Ok(Self::new(socket))
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.unsent.is_empty() {
            ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(io::Error::other)?;
            let message = Message::Binary(std::mem::take(&mut self.unsent).into());
            Pin::new(&mut self.socket)
                .start_send(message)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.unread.is_empty() {
            match ready!(Pin::new(&mut self.socket).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.unread = data,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::other("unexpected WebSocket message")));
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            }
        }
        let len = self.unread.len().min(buf.remaining());
        buf.put_slice(&self.unread.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocketIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.unsent.len() >= MAX_BUFFER {
            ready!(self.poll_send(cx))?;
        }
        let len = data.len().min(MAX_BUFFER);
        self.unsent.extend_from_slice(&data[..len]);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
