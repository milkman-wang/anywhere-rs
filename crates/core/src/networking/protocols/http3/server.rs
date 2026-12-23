use bytes::Bytes;
use h3::server::{Connection, RequestResolver};
use http::{Request, Response};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::error;
use super::transport::{Requests, Transport};
use crate::networking::protocols::quic::{QuicConnection, QuicStream};
use crate::{ProxyError, Result};

/// Answers requests that need no body.
pub(crate) struct Server(Connection<Transport, Bytes>);

impl Server {
    /// Requests arrive on the streams that the caller sends to the channel.
    pub async fn new(
        connection: QuicConnection,
        requests: mpsc::Receiver<(QuicStream, Bytes)>,
    ) -> Result<Self> {
        let requests: Requests = requests;
        h3::server::builder()
            .max_field_section_size(64 * 1024)
            .send_grease(false)
            .build(Transport::with_requests(connection, requests))
            .await
            .map(Self)
            .map_err(|e| {
                error(ProxyError::HandshakeFailed {
                    detail: e.to_string(),
                })
            })
    }

    /// Ends with the connection.
    pub async fn serve<R>(mut self, respond: R)
    where
        R: Fn(&Request<()>) -> Response<()> + Clone + Send + 'static,
    {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.0.accept() => match accepted {
                    Ok(Some(request)) => {
                        tasks.spawn(answer(request, respond.clone()));
                    }
                    _ => return,
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

async fn answer(
    request: RequestResolver<Transport, Bytes>,
    respond: impl Fn(&Request<()>) -> Response<()>,
) {
    if let Ok((request, mut stream)) = request.resolve_request().await
        && stream.send_response(respond(&request)).await.is_ok()
    {
        let _ = stream.finish().await;
    }
}
