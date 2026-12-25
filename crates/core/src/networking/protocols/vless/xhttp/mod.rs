mod http1;
mod pool;
mod request;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::StatusCode;
use tokio::sync::{Mutex, OnceCell, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use super::{XraySecurityLayer, XrayTransportLayer};
use crate::models::{ProxyConfiguration, XHttpMode, XHttpPlacement};
use crate::networking::protocols::core::{AnyProxyConnection, handshake_timeout};
use crate::networking::protocols::{http2, http3};
use crate::networking::transport::{AnyByteTransport, BoxFuture, ByteTransport, Dialer};
use crate::{AnywhereError, Error, ProxyError, Result, Traced, TransportError, Wire};
pub(in crate::networking::protocols) use pool::Pool;
use pool::{Carrier, Client, Endpoint, Lease};
use request::{Kind, Template, session_id};

pub(in crate::networking::protocols) type Redial =
    Arc<dyn Fn(String, u16, bool) -> BoxFuture<'static, Result<AnyProxyConnection>> + Send + Sync>;

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::XHttp, reason).into()
}

fn invalid(detail: &str) -> Error {
    error(ProxyError::InvalidConfiguration {
        detail: detail.into(),
    })
}

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

async fn download_first<D, U>(
    download: impl Future<Output = Result<D>>,
    upload: impl Future<Output = Result<U>>,
) -> Result<(D, U)> {
    let (mut download, mut upload) = (pin!(download), pin!(upload));
    tokio::select! {
        result = &mut download => Ok((result?, upload.await?)),
        result = &mut upload => match result {
            Ok(upload) => Ok((download.await?, upload)),
            Err(error) => {
                download.await?;
                Err(error)
            }
        },
    }
}

fn upload_rejected(status: StatusCode) -> Error {
    error(ProxyError::TunnelRejected {
        detail: format!("upload status {}", status.as_u16()),
    })
}

impl Endpoint<'_> {
    fn template(&self, session: &str) -> Template {
        Template {
            config: self.settings.clone(),
            host: self.host().into(),
            secure: !matches!(self.security, XraySecurityLayer::None),
            session: session.into(),
        }
    }
}

impl Pool {
    pub(super) async fn connect(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        redial: Option<Redial>,
        initial_data: Bytes,
    ) -> Result<AnyByteTransport> {
        let XrayTransportLayer::XHttp(settings) = config.xray_transport_layer() else {
            return Err(invalid(
                "XHTTP transport specified but no XHTTP configuration",
            ));
        };
        let security = config.xray_security_layer();
        let download = settings.download_settings.as_deref();
        let mut mode = match settings.mode {
            XHttpMode::Auto if matches!(security, XraySecurityLayer::Reality(_)) => {
                XHttpMode::StreamOne
            }
            XHttpMode::Auto => XHttpMode::PacketUp,
            mode => mode,
        };
        if download.is_some() && mode == XHttpMode::StreamOne {
            mode = XHttpMode::StreamUp;
        }
        if mode != XHttpMode::PacketUp && settings.uplink_data_placement != XHttpPlacement::Body {
            return Err(invalid("non-body uploads require packet-up mode"));
        }
        let session = if mode == XHttpMode::StreamOne {
            String::new()
        } else {
            session_id(settings)?
        };
        let main = Endpoint {
            address: config.connect_address(),
            server: &config.server_address,
            port: config.server_port,
            security,
            settings,
        };
        let split = download.is_some()
            || mode != XHttpMode::StreamOne && main.version() == http::Version::HTTP_11;
        if split && tunnel.is_some() && redial.is_none() {
            return Err(invalid(
                "XHTTP needs a second tunnel for the upload or download",
            ));
        }
        let setup = async {
            let upload_template = main.template(&session);
            let primary = self.open(&main, dialer, tunnel, redial.as_ref());
            let (up, down, down_template) = if let Some(download) = download {
                let security = download.xray_security_layer();
                if security.tag() != download.security && !download.security.is_empty() {
                    return Err(invalid("invalid XHTTP download security settings"));
                }
                let endpoint = Endpoint {
                    address: &download.server_address,
                    server: &download.server_address,
                    port: download.server_port,
                    security: &security,
                    settings: &download.xhttp,
                };
                let (up, down) =
                    tokio::try_join!(primary, self.open(&endpoint, dialer, None, redial.as_ref()))?;
                (up, down, endpoint.template(&session))
            } else if split {
                let upload = async {
                    self.open(&main, dialer, None, redial.as_ref())
                        .await
                        .traced(Wire::XHttp, "upload connection", None)
                };
                let (down, up) = download_first(primary, upload).await?;
                (up, down, main.template(&session))
            } else {
                let carrier = primary.await?;
                (carrier.clone(), carrier, main.template(&session))
            };
            let stream = Session::start(
                mode,
                download.is_some(),
                down,
                down_template,
                up,
                upload_template,
            )
            .await?;
            if !initial_data.is_empty() {
                stream
                    .send(initial_data)
                    .await
                    .traced(Wire::Vless, "handshake", None)?;
                stream.run(stream.response()).await?;
            }
            Ok(AnyByteTransport::new(stream))
        };
        handshake_timeout(dialer, Wire::XHttp, setup).await
    }
}

enum Exchange {
    Http1(http1::Exchange),
    Http2(Box<http2::Stream>, Arc<Lease>),
    Http3(Box<http3::Stream>, Arc<Lease>),
}

impl Carrier {
    async fn request(&self, template: &Template, kind: Kind) -> Result<Exchange> {
        let streaming = matches!(kind, Kind::Stream);
        let request = template.request(kind)?;
        self.start(request, streaming).await
    }

    async fn setup(
        &self,
        template: &Template,
        kind: Kind,
        http1: &str,
        http3: &str,
    ) -> Result<Exchange> {
        let streaming = matches!(kind, Kind::Stream);
        let request = template.request(kind)?;
        let operation = match self {
            Self::Http1(_) => Some(http1),
            Self::Shared(lease) => match lease.client() {
                Client::Http2(_) => None,
                Client::Http3(_) => Some(http3),
            },
        };
        let result = self.start(request, streaming).await;
        match operation {
            Some(operation) => result.traced(Wire::XHttp, operation, None),
            None => result,
        }
    }

    async fn start(&self, request: http::Request<Bytes>, streaming: bool) -> Result<Exchange> {
        match self {
            Self::Http1(transport) => http1::Exchange::start(transport, request, streaming)
                .await
                .map(Exchange::Http1),
            Self::Shared(lease) => {
                lease.note_request();
                let (parts, data) = request.into_parts();
                let request = http::Request::from_parts(parts, ());
                let end = !streaming && data.is_empty();
                match lease.client() {
                    Client::Http2(client) => {
                        let stream = client.request(request, end).await?;
                        if !data.is_empty() {
                            stream.send_data(data, true).await?;
                        }
                        Ok(Exchange::Http2(Box::new(stream), lease.clone()))
                    }
                    Client::Http3(client) => {
                        let stream = client.request(request, end).await?;
                        if !data.is_empty() {
                            stream.send_data(data, true).await?;
                        }
                        Ok(Exchange::Http3(Box::new(stream), lease.clone()))
                    }
                }
            }
        }
    }
}

impl Exchange {
    async fn response(&self, upload: bool) -> Result<()> {
        let status = match self {
            Self::Http1(exchange) => return exchange.response().await,
            Self::Http2(stream, _) => stream.response().await?.status(),
            Self::Http3(stream, _) => stream.response().await?.status(),
        };
        if status == StatusCode::OK {
            return Ok(());
        }
        let code = status.as_u16();
        Err(match self {
            _ if upload => upload_rejected(status),
            Self::Http3(..) => error(ProxyError::HandshakeFailed {
                detail: format!("H3 request rejected with status {code}"),
            }),
            _ => error(ProxyError::HandshakeFailed {
                detail: format!("H2 response rejected (status {code})"),
            }),
        })
    }

    async fn accept(&self) -> Result<()> {
        match self {
            Self::Http1(exchange) => exchange.accept().await,
            _ => self.response(false).await,
        }
    }

    async fn drain(&self) -> Result<()> {
        self.response(true).await?;
        while self.receive().await?.is_some() {}
        Ok(())
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        match self {
            Self::Http1(exchange) => exchange.send(data).await,
            Self::Http2(stream, _) => stream.send(data).await,
            Self::Http3(stream, _) => stream.send(data).await,
        }
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        match self {
            Self::Http1(exchange) => exchange.receive().await,
            Self::Http2(stream, _) => stream.receive().await,
            Self::Http3(stream, _) => stream.receive().await,
        }
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::Http1(exchange) => exchange.is_ready(),
            Self::Http2(stream, _) => stream.is_ready(),
            Self::Http3(stream, _) => stream.is_ready(),
        }
    }

    fn cancel(&self) {
        match self {
            Self::Http1(exchange) => exchange.cancel(),
            Self::Http2(stream, lease) => {
                stream.cancel();
                lease.release();
            }
            Self::Http3(stream, lease) => {
                stream.cancel();
                lease.release();
            }
        }
    }
}

struct PostState {
    sequence: u64,
    next_send: Instant,
}

struct Packets {
    carrier: Carrier,
    template: Template,
    state: Mutex<PostState>,
    pending: mpsc::Sender<Exchange>,
    drain: JoinHandle<()>,
}

impl Packets {
    fn new(carrier: Carrier, template: Template, failure: watch::Sender<Option<Error>>) -> Self {
        let (pending, mut responses) = mpsc::channel::<Exchange>(8);
        let drain = tokio::spawn(async move {
            let mut buffered = BytesMut::new();
            while let Some(exchange) = responses.recv().await {
                let result = match exchange {
                    Exchange::Http1(post) => post.finish_post(&mut buffered).await,
                    other => other.drain().await,
                };
                if let Err(reason) = result {
                    failure.send_replace(Some(reason));
                    break;
                }
            }
        });
        Self {
            carrier,
            template,
            state: Mutex::new(PostState {
                sequence: 0,
                next_send: Instant::now(),
            }),
            pending,
            drain,
        }
    }

    fn cancel(&self) {
        self.drain.abort();
        match &self.carrier {
            Carrier::Http1(transport) => transport.cancel(),
            Carrier::Shared(lease) => lease.release(),
        }
    }

    async fn send(&self, mut data: Bytes) -> Result<()> {
        let config = &self.template.config;
        let mut size = config.sc_max_each_post_bytes.max(1) as usize;
        if config.uplink_data_placement != XHttpPlacement::Body {
            size = size.min(16 * 1024);
        }
        let interval = Duration::from_millis(config.sc_min_posts_interval_ms.max(0) as u64);
        let mut state = self.state.lock().await;
        while !data.is_empty() {
            if state.next_send > Instant::now() {
                sleep_until(state.next_send).await;
            }
            let permit = self
                .pending
                .reserve()
                .await
                .map_err(|_| error(ProxyError::ConnectionClosed { detail: None }))?;
            let chunk = data.split_to(size.min(data.len()));
            let sequence = state.sequence;
            state.sequence += 1;
            state.next_send = Instant::now() + interval;
            let exchange = self
                .carrier
                .request(&self.template, Kind::Packet(sequence, chunk))
                .await?;
            if sequence == 0 {
                exchange.drain().await?;
            } else {
                permit.send(exchange);
            }
        }
        Ok(())
    }
}

enum Upload {
    Same,
    Stream(Arc<Exchange>, JoinHandle<()>),
    Packets(Box<Packets>),
}

struct Session {
    download: Exchange,
    upload: Upload,
    failure: watch::Sender<Option<Error>>,
    accepted: OnceCell<()>,
}

impl Session {
    async fn start(
        mode: XHttpMode,
        detached: bool,
        down: Carrier,
        down_template: Template,
        up: Carrier,
        up_template: Template,
    ) -> Result<Self> {
        let failure = watch::Sender::new(None);
        let download = if mode == XHttpMode::StreamOne {
            down.setup(
                &down_template,
                Kind::Stream,
                "stream-one request send",
                "H3 stream-one request",
            )
            .await?
        } else {
            let http1 = if detached {
                "GET request send"
            } else {
                "download request send"
            };
            down.setup(&down_template, Kind::Download, http1, "H3 download request")
                .await?
        };
        let upload = match mode {
            XHttpMode::StreamOne => Upload::Same,
            XHttpMode::StreamUp => {
                let exchange = Arc::new(
                    up.setup(
                        &up_template,
                        Kind::Stream,
                        "stream-up POST send",
                        "H3 upload stream open",
                    )
                    .await?,
                );
                let stream = exchange.clone();
                let failed = failure.clone();
                let drain = tokio::spawn(async move {
                    if let Err(error) = stream.drain().await {
                        failed.send_replace(Some(error));
                    }
                });
                Upload::Stream(exchange, drain)
            }
            XHttpMode::PacketUp => {
                Upload::Packets(Box::new(Packets::new(up, up_template, failure.clone())))
            }
            XHttpMode::Auto => unreachable!(),
        };
        Ok(Self {
            download,
            upload,
            failure,
            accepted: OnceCell::new(),
        })
    }

    async fn response(&self) -> Result<()> {
        self.accepted
            .get_or_try_init(|| self.download.accept())
            .await?;
        Ok(())
    }

    async fn run<T>(&self, operation: impl Future<Output = Result<T>>) -> Result<T> {
        let mut failure = self.failure.subscribe();
        let result = tokio::select! {
            biased;
            reason = failure.wait_for(Option::is_some) => Err(reason.ok().and_then(|error| error.clone()).unwrap_or_else(|| error(ProxyError::ConnectionClosed { detail: None }))),
            result = operation => result,
        };
        if let Err(reason) = &result {
            self.close(reason.clone());
        }
        result
    }

    fn close(&self, reason: Error) {
        self.failure.send_if_modified(|status| {
            if status.is_some() {
                return false;
            }
            *status = Some(reason);
            true
        });
        self.download.cancel();
        match &self.upload {
            Upload::Same => (),
            Upload::Stream(stream, task) => {
                task.abort();
                stream.cancel();
            }
            Upload::Packets(packets) => packets.cancel(),
        }
    }
}

impl ByteTransport for Session {
    fn is_ready(&self) -> bool {
        self.failure.borrow().is_none() && self.download.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.run(async {
            match &self.upload {
                Upload::Same => self.download.send(data).await,
                Upload::Stream(exchange, _) => exchange.send(data).await,
                Upload::Packets(packets) => packets.send(data).await,
            }
        })
        .await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.run(async {
            self.response().await?;
            self.download.receive().await
        })
        .await
    }

    fn cancel(&self) {
        self.close(AnywhereError::Transport(TransportError::Terminated).into());
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel();
    }
}
