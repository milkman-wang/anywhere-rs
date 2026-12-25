mod server;
mod stream;
mod transport;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use h3::client::SendRequest;
use h3::error::{Code, StreamError};
use http::Request;
use tokio::task::AbortHandle;

pub(crate) use self::server::Server;
pub use self::stream::Stream;
use self::transport::Transport;
use crate::networking::protocols::quic::QuicConnection;
use crate::{AnywhereError, Error, ProxyError, Result, Wire};

struct Session {
    connection: QuicConnection,
    sender: Mutex<SendRequest<Transport, Bytes>>,
    driver: AbortHandle,
}

impl Session {
    fn close(&self) {
        self.connection
            .close_with_error(Code::H3_NO_ERROR.value(), "");
        self.driver.abort();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone)]
pub struct Client(Arc<Session>);

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3Client")
            .field("is_ready", &self.is_ready())
            .finish()
    }
}

impl Client {
    pub async fn connect(connection: QuicConnection) -> Result<Self> {
        if connection.negotiated_alpn() != Some("h3") {
            return Err(error(ProxyError::HandshakeFailed {
                detail: "HTTP/3 requires h3 ALPN".into(),
            }));
        }
        let (mut driver, sender) = h3::client::builder()
            .max_field_section_size(64 * 1024)
            .send_grease(false)
            .enable_datagram(false)
            .build(Transport::new(connection.clone()))
            .await
            .map_err(|e| {
                error(ProxyError::HandshakeFailed {
                    detail: e.to_string(),
                })
            })?;
        let task = tokio::spawn(async move { driver.wait_idle().await });
        Ok(Self(Arc::new(Session {
            connection,
            sender: Mutex::new(sender),
            driver: task.abort_handle(),
        })))
    }

    pub async fn request(&self, request: Request<()>, end_stream: bool) -> Result<Stream> {
        if !self.is_ready() {
            return Err(error(ProxyError::ConnectionClosed {
                detail: Some("session closed".into()),
            }));
        }
        let mut sender = self
            .0
            .sender
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut stream = sender.send_request(request).await.map_err(failure)?;
        if end_stream {
            stream.finish().await.map_err(failure)?;
        }
        Ok(Stream::new(self.clone(), stream))
    }

    pub fn is_ready(&self) -> bool {
        !self.0.driver.is_finished() && self.0.connection.is_ready()
    }

    pub fn cancel(&self) {
        self.0.close();
    }
}

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Http3, reason).into()
}

fn closed() -> Error {
    error(ProxyError::StreamClosed)
}

fn failure(err: StreamError) -> Error {
    let reason = match err {
        StreamError::RemoteTerminate { code, .. } => ProxyError::StreamReset {
            code: code.value().try_into().unwrap_or(u32::MAX),
        },
        _ if err.is_h3_no_error() => ProxyError::StreamClosed,
        _ => ProxyError::ProtocolViolation {
            detail: err.to_string(),
        },
    };
    error(reason)
}
