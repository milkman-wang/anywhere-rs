use std::fmt::Write;
use std::net::Ipv6Addr;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;

use crate::crypto::digest::{HashAlgorithm, digest};
use crate::crypto::random;
use crate::models::{HttpUpgradeConfiguration, WebSocketConfiguration};
use crate::networking::protocols::core::{Handshake, TunneledTransport, chrome_user_agent};
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::utilities::base64;
use crate::{AnywhereError, Error, ProxyError, Result, Traced, Wire};

const HEADER_LIMIT: usize = 64 * 1024;
const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(in super::super) enum Upgrade<'a> {
    Http(&'a HttpUpgradeConfiguration),
    WebSocket(&'a WebSocketConfiguration, &'a [u8]),
}

struct Request {
    wire: Wire,
    head: Bytes,
    accept: Option<String>,
    protocols: Option<String>,
}

impl Request {
    const fn operations(&self) -> (&'static str, &'static str) {
        match self.wire {
            Wire::WebSocket => ("upgrade request", "upgrade response"),
            _ => ("request", "response"),
        }
    }
}

impl Upgrade<'_> {
    pub(in super::super) async fn perform(
        self,
        transport: AnyByteTransport,
        fallback_host: &str,
    ) -> Result<AnyByteTransport> {
        let handshake = async {
            let request = self.request(fallback_host)?;
            timeout(Duration::from_secs(30), request.exchange(&transport))
                .await
                .map_err(|_| request.failed("handshake timed out"))?
        };
        handshake.await.inspect_err(|_| transport.cancel())
    }

    fn request(&self, fallback_host: &str) -> Result<Request> {
        let (wire, host, path, headers) = match self {
            Self::Http(s) => (Wire::HttpUpgrade, &s.host, &s.path, &s.headers),
            Self::WebSocket(s, _) => (Wire::WebSocket, &s.host, &s.path, &s.headers),
        };
        let invalid = |detail: &str| {
            AnywhereError::Proxy(
                wire,
                ProxyError::InvalidConfiguration {
                    detail: detail.into(),
                },
            )
        };
        let host = if host.is_empty() {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Host"))
                .map_or(fallback_host, |(_, value)| value)
        } else {
            host.as_str()
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|b| !b.is_ascii_graphic() || b"/?#@".contains(&b))
        {
            return Err(invalid("invalid HTTP Upgrade host").into());
        }
        if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(invalid("invalid HTTP Upgrade path").into());
        }
        let slash = if path.starts_with('/') { "" } else { "/" };
        let mut head = format!("GET {slash}{path} HTTP/1.1\r\n");
        if host.parse::<Ipv6Addr>().is_ok() {
            write!(head, "Host: [{host}]\r\n").unwrap();
        } else {
            write!(head, "Host: {host}\r\n").unwrap();
        }
        let mut accept = None;
        let mut early_header = None;
        if let Self::WebSocket(settings, early) = self {
            let key = base64::encode(&random::array::<16>());
            accept = Some(base64::encode(&digest(
                HashAlgorithm::Sha1,
                &[key.as_bytes(), WEBSOCKET_GUID],
            )));
            head.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\n");
            write!(
                head,
                "Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            )
            .unwrap();
            if !early.is_empty() {
                let name = settings.early_data_header_name.as_str();
                if !token(name) || reserved(name) || name.eq_ignore_ascii_case("Host") {
                    return Err(invalid("invalid WebSocket early data header").into());
                }
                early_header = Some((name, base64::encode_url(early)));
            }
        } else {
            head.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
        }
        let mut user_agent = false;
        let mut protocols = None;
        for (name, value) in headers.iter() {
            if !token(name) || !field_value(value) || reserved(name) {
                return Err(invalid("invalid or reserved HTTP Upgrade header").into());
            }
            if name.eq_ignore_ascii_case("Host")
                || early_header
                    .as_ref()
                    .is_some_and(|(k, _)| name.eq_ignore_ascii_case(k))
            {
                continue;
            }
            user_agent |= name.eq_ignore_ascii_case("User-Agent");
            if name.eq_ignore_ascii_case("Sec-WebSocket-Protocol") {
                protocols = Some(value.to_owned());
            }
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        if !user_agent
            && !early_header
                .as_ref()
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("User-Agent"))
        {
            write!(head, "User-Agent: {}\r\n", chrome_user_agent()).unwrap();
        }
        if let Some((name, value)) = early_header {
            write!(head, "{name}: {value}\r\n").unwrap();
            if name.eq_ignore_ascii_case("Sec-WebSocket-Protocol") {
                protocols = Some(value);
            }
        }
        head.push_str("\r\n");
        Ok(Request {
            wire,
            head: head.into(),
            accept,
            protocols,
        })
    }
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn field_value(value: &str) -> bool {
    value.bytes().all(|b| b == b'\t' || !b.is_ascii_control())
}

fn reserved(name: &str) -> bool {
    [
        "Connection",
        "Upgrade",
        "Content-Length",
        "Transfer-Encoding",
        "Sec-WebSocket-Key",
        "Sec-WebSocket-Version",
        "Sec-WebSocket-Extensions",
        "Sec-WebSocket-Accept",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

impl Request {
    fn failed(&self, detail: &str) -> Error {
        AnywhereError::Proxy(
            self.wire,
            ProxyError::UpgradeFailed {
                detail: detail.into(),
            },
        )
        .into()
    }

    async fn exchange(&self, transport: &AnyByteTransport) -> Result<AnyByteTransport> {
        let (request, response) = self.operations();
        let mut stream = Handshake::new(self.wire, transport.clone());
        stream
            .send(self.head.clone())
            .await
            .traced(self.wire, request, None)?;
        let mut scan = 0;
        let mut remaining = HEADER_LIMIT;
        loop {
            let buffer = stream.buffered();
            if let Some(index) = buffer[scan..buffer.len().min(remaining)]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                let size = scan + index + 4;
                let head = stream.read_exact(size).await?;
                if !self.validate(&head[..size - 4])? {
                    remaining -= size;
                    scan = 0;
                    continue;
                }
                return if stream.buffered().is_empty() {
                    Ok(transport.clone())
                } else {
                    Ok(AnyByteTransport::new(TunneledTransport::new(
                        stream.finish(),
                    )))
                };
            }
            if buffer.len() >= remaining {
                return Err(self.failed("response headers too large"));
            }
            scan = buffer.len().saturating_sub(3);
            stream
                .read_more_traced_or(response, || self.failed("empty response from server"))
                .await?;
        }
    }

    fn validate(&self, head: &[u8]) -> Result<bool> {
        let malformed = || self.failed("malformed HTTP Upgrade response");
        let mut lines = std::str::from_utf8(head)
            .map_err(|_| self.failed("response headers could not be decoded"))?
            .split("\r\n");
        let status = lines
            .next()
            .and_then(|s| s.strip_prefix("HTTP/1.1 "))
            .ok_or_else(malformed)?;
        let (code, reason) = status.split_once(' ').unwrap_or((status, ""));
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) || !field_value(reason) {
            return Err(malformed());
        }
        match code.parse::<i32>().map_err(|_| malformed())? {
            101 => (),
            100..=199 => return Ok(false),
            _ => {
                return Err(self.failed(&format!("expected HTTP 101, got HTTP/1.1 {status}")));
            }
        }
        let mut upgrade = false;
        let mut connection = false;
        let mut accept = None;
        let mut protocol = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or_else(malformed)?;
            if !token(name) || !field_value(value) {
                return Err(malformed());
            }
            let value = value.trim_ascii();
            let contains = |token: &str| {
                value
                    .split(',')
                    .any(|v| v.trim_ascii().eq_ignore_ascii_case(token))
            };
            if name.eq_ignore_ascii_case("Connection") {
                connection |= contains("upgrade");
            } else if name.eq_ignore_ascii_case("Upgrade") {
                upgrade |= contains("websocket");
            } else if self.accept.is_some() {
                if name.eq_ignore_ascii_case("Sec-WebSocket-Accept")
                    && accept.replace(value).is_some()
                {
                    return Err(malformed());
                }
                if name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
                    && protocol.replace(value).is_some()
                {
                    return Err(malformed());
                }
                if name.eq_ignore_ascii_case("Sec-WebSocket-Extensions") {
                    return Err(self.failed("unexpected WebSocket extensions"));
                }
            }
        }
        if !upgrade || !connection {
            return Err(self.failed("missing Upgrade/Connection headers in 101 response"));
        }
        if accept != self.accept.as_deref() {
            return Err(self.failed("wrong or missing Sec-WebSocket-Accept"));
        }
        if let Some(selected) = protocol
            && !self
                .protocols
                .as_ref()
                .is_some_and(|list| list.split(',').any(|v| v.trim_ascii() == selected))
        {
            return Err(self.failed("unexpected WebSocket subprotocol"));
        }
        Ok(true)
    }
}
