use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use tokio::sync::mpsc;

use crate::networking::protocols::quic::{QuicConnection, QuicStream};
use crate::networking::transport::BoxFuture;
use crate::{AnywhereError, Error, QuicError, Result};

type Pending<T> = Option<BoxFuture<'static, Result<T>>>;

fn poll<T>(
    slot: &mut Pending<T>,
    cx: &mut Context<'_>,
    start: impl FnOnce() -> BoxFuture<'static, Result<T>>,
) -> Poll<Result<T>> {
    let result = ready!(slot.get_or_insert_with(start).as_mut().poll(cx));
    *slot = None;
    Poll::Ready(result)
}

fn connection_error(error: Error) -> ConnectionErrorIncoming {
    match error.root() {
        AnywhereError::Quic(QuicError::TimedOut) => ConnectionErrorIncoming::Timeout,
        AnywhereError::Quic(QuicError::Closed { graceful: true }) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: Code::H3_NO_ERROR.value(),
            }
        }
        _ => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}

fn stream_error(error: Error) -> StreamErrorIncoming {
    match error.root() {
        AnywhereError::Quic(
            QuicError::StreamReset { application_code }
            | QuicError::StreamClosedWithError { application_code },
        ) => StreamErrorIncoming::StreamTerminated {
            error_code: *application_code,
        },
        AnywhereError::Quic(QuicError::StreamFailed { .. }) => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
        _ => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(error),
        },
    }
}

pub(super) struct Transport {
    connection: QuicConnection,
    open_uni: Pending<QuicStream>,
    open_bi: Pending<QuicStream>,
    accept_uni: Pending<QuicStream>,
    accept_bi: Pending<QuicStream>,
    /// A server chooses the streams that carry HTTP.
    requests: Option<Requests>,
}

/// Streams with the data that was already read from them.
pub(super) type Requests = mpsc::Receiver<(QuicStream, Bytes)>;

impl Transport {
    pub fn new(connection: QuicConnection) -> Self {
        Self {
            connection,
            open_uni: None,
            open_bi: None,
            accept_uni: None,
            accept_bi: None,
            requests: None,
        }
    }

    pub fn with_requests(connection: QuicConnection, requests: Requests) -> Self {
        Self {
            requests: Some(requests),
            ..Self::new(connection)
        }
    }
}

impl Clone for Transport {
    fn clone(&self) -> Self {
        Self::new(self.connection.clone())
    }
}

impl quic::Connection<Bytes> for Transport {
    type RecvStream = Io;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Io, ConnectionErrorIncoming>> {
        poll(&mut self.accept_uni, cx, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.accept_uni().await })
        })
        .map_ok(Io::new)
        .map_err(connection_error)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Io, ConnectionErrorIncoming>> {
        if let Some(requests) = &mut self.requests {
            return match ready!(requests.poll_recv(cx)) {
                Some((stream, data)) => Poll::Ready(Ok(Io::resume(stream, data))),
                None => Poll::Pending,
            };
        }
        poll(&mut self.accept_bi, cx, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.accept_bi().await })
        })
        .map_ok(Io::new)
        .map_err(connection_error)
    }

    fn opener(&self) -> Self {
        self.clone()
    }
}

impl quic::OpenStreams<Bytes> for Transport {
    type BidiStream = Io;
    type SendStream = Io;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Io, StreamErrorIncoming>> {
        poll(&mut self.open_bi, cx, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.open_bi().await })
        })
        .map_ok(Io::new)
        .map_err(stream_error)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Io, StreamErrorIncoming>> {
        poll(&mut self.open_uni, cx, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.open_uni().await })
        })
        .map_ok(Io::new)
        .map_err(stream_error)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection
            .close_with_error(code.value(), &String::from_utf8_lossy(reason));
    }
}

pub(super) struct Io {
    stream: Arc<QuicStream>,
    read: Pending<Option<Bytes>>,
    write: Pending<()>,
    finish: Pending<()>,
}

impl Io {
    fn new(stream: QuicStream) -> Self {
        Self {
            stream: Arc::new(stream),
            read: None,
            write: None,
            finish: None,
        }
    }

    fn resume(stream: QuicStream, data: Bytes) -> Self {
        let mut io = Self::new(stream);
        if !data.is_empty() {
            io.read = Some(Box::pin(async move { Ok(Some(data)) }));
        }
        io
    }

    fn id(&self) -> StreamId {
        StreamId::try_from(self.stream.id()).expect("QUIC stream ID is a 62-bit integer")
    }
}

impl quic::BidiStream<Bytes> for Io {
    type SendStream = Self;
    type RecvStream = Self;

    fn split(mut self) -> (Self, Self) {
        let recv = Self {
            stream: self.stream.clone(),
            read: self.read.take(),
            write: None,
            finish: None,
        };
        (self, recv)
    }
}

impl quic::RecvStream for Io {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        poll(&mut self.read, cx, || {
            let stream = self.stream.clone();
            Box::pin(async move { stream.receive().await })
        })
        .map_err(stream_error)
    }

    fn stop_sending(&mut self, code: u64) {
        self.stream.reset(code);
    }

    fn recv_id(&self) -> StreamId {
        self.id()
    }
}

impl quic::SendStream<Bytes> for Io {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(write) = &mut self.write {
            let result = ready!(write.as_mut().poll(cx));
            self.write = None;
            result.map_err(stream_error)?;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.write.is_some() || self.finish.is_some() {
            return Err(StreamErrorIncoming::Unknown(
                "HTTP/3 write already pending".into(),
            ));
        }
        let mut data = data.into();
        let bytes = data.copy_to_bytes(data.remaining());
        let stream = self.stream.clone();
        self.write = Some(Box::pin(async move { stream.send(bytes).await }));
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        poll(&mut self.finish, cx, || {
            let stream = self.stream.clone();
            Box::pin(async move { stream.finish().await })
        })
        .map_err(stream_error)
    }

    fn reset(&mut self, code: u64) {
        self.stream.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.id()
    }
}
