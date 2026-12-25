use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, StatusCode, Uri, header};
use tokio::time::timeout;

use super::{
    DnsAnswer, DnsQuestion, SyntheticAddressPool, bare, build_query, failed, malformed,
    normalized_host, parse_response,
};
use crate::crypto::random;
use crate::models::TlsConfiguration;
use crate::networking::protocols::http2;
use crate::networking::protocols::tls::{TlsClient, TlsRecordConnection};
use crate::networking::transport::{
    AnyByteTransport, ByteTransport, DatagramTransport, DialResolution, Dialer, TcpTransport,
    UdpTransport, socket_host,
};
use crate::{AnywhereError, DnsError, Error, Result};

pub(super) const QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_MEDIA_TYPE: &str = "application/dns-message";

#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub enum DnsUpstream {
    #[default]
    System,
    Udp(SocketAddr),
    Dot {
        host: String,
        port: u16,
    },
    Doh(String),
}

impl FromStr for DnsUpstream {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let input = input.trim();
        let parsed = match input.split_once("://") {
            Some(("tls" | "dot", server)) => Self::parse_dot(server),
            Some(("udp", server)) => Self::parse_udp(server),
            Some((scheme, _)) if scheme.eq_ignore_ascii_case("https") => Self::parse_doh(input),
            None if matches!(input, "system" | "default") => Some(Self::System),
            None => Self::parse_udp(input),
            _ => None,
        };
        parsed.ok_or_else(|| failed(input, "invalid DNS upstream"))
    }
}

impl DnsUpstream {
    pub fn parse_udp(server: &str) -> Option<Self> {
        let server = server.trim();
        let endpoint = match server.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => SocketAddr::new(bare(server).parse().ok()?, 53),
        };
        (endpoint.port() != 0).then_some(Self::Udp(endpoint))
    }

    pub fn parse_dot(server: &str) -> Option<Self> {
        let server = server.trim();
        if let Some(Self::Udp(addr)) = Self::parse_udp(server) {
            let port = if server.parse::<SocketAddr>().is_ok() {
                addr.port()
            } else {
                853
            };
            return Some(Self::Dot {
                host: addr.ip().to_string(),
                port,
            });
        }
        let (host, port) = match server.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok()?),
            None => (server, 853),
        };
        let host = normalized_host(host)?;
        (port != 0).then_some(Self::Dot { host, port })
    }

    pub fn parse_doh(url: &str) -> Option<Self> {
        Some(Self::Doh(doh_uri(url.trim())?.to_string()))
    }

    pub(super) fn description(&self) -> String {
        match self {
            Self::System => "system".into(),
            Self::Udp(addr) => addr.to_string(),
            Self::Dot { host, .. } => format!("DoT {host}"),
            Self::Doh(url) => format!(
                "DoH {}",
                doh_uri(url)
                    .and_then(|uri| uri.host().map(str::to_owned))
                    .unwrap_or_else(|| "?".into())
            ),
        }
    }

    pub(super) fn endpoint_name(&self) -> Option<String> {
        match self {
            Self::Doh(url) => normalized_host(bare(doh_uri(url)?.host()?)),
            Self::Dot { host, .. } => normalized_host(bare(host)),
            _ => None,
        }
    }

    pub async fn query(&self, dialer: &Dialer, host: &str, qtype: u16) -> Result<DnsAnswer> {
        self.query_at(dialer, host, qtype, None).await
    }

    pub(super) async fn query_at(
        &self,
        dialer: &Dialer,
        host: &str,
        qtype: u16,
        endpoints: Option<&[IpAddr]>,
    ) -> Result<DnsAnswer> {
        let id = u16::from_be_bytes(random::array());
        let packet = Bytes::from(build_query(host, qtype, id)?);
        let question = DnsQuestion::parse(&packet)?;
        let exchange = async {
            match self {
                Self::System => Err(failed(host, "no upstream configured")),
                Self::Udp(addr) => udp(dialer, *addr, packet.clone()).await,
                Self::Dot { host, port } => {
                    let stream = tls(dialer, host, *port, "dot", endpoints).await?;
                    framed(&stream, &packet).await
                }
                Self::Doh(url) => {
                    let uri = doh_uri(url).ok_or_else(|| failed(host, "invalid DoH endpoint"))?;
                    doh(dialer, host, uri, packet.clone(), endpoints).await
                }
            }
        };
        let response = timeout(QUERY_TIMEOUT.min(dialer.connect_timeout()), exchange)
            .await
            .map_err(|_| AnywhereError::Dns(DnsError::TimedOut { host: host.into() }))??;
        parse_response(&response, &question)
    }
}

fn doh_uri(url: &str) -> Option<Uri> {
    if url.contains('#') {
        return None;
    }
    let uri: Uri = url.parse().ok()?;
    let authority = uri.authority()?;
    let host = bare(authority.host());
    let port = authority.as_str().strip_prefix(authority.host())?;
    if uri.scheme_str()? != "https"
        || (!port.is_empty() && !matches!(authority.port_u16(), Some(1..)))
        || (host.parse::<IpAddr>().is_err() && normalized_host(host).is_none())
    {
        return None;
    }
    let after_authority = url.split_once("://")?.1.strip_prefix(authority.as_str())?;
    if !after_authority.starts_with('/') {
        return format!("https://{authority}/dns-query{after_authority}")
            .parse()
            .ok();
    }
    Some(uri)
}

async fn udp(dialer: &Dialer, addr: SocketAddr, packet: Bytes) -> Result<Bytes> {
    let host = socket_host(addr);
    let socket = UdpTransport::connect(dialer, &host, addr.port(), DialResolution::System).await?;
    socket.send(packet.clone()).await?;
    loop {
        let response = socket.receive().await?;
        if response.len() < 12 || response[..2] != packet[..2] || response[2] & 0x80 == 0 {
            continue;
        }
        if response[2] & 2 == 0 {
            return Ok(response);
        }
        let tcp = TcpTransport::connect(dialer, &host, addr.port(), DialResolution::System).await?;
        return framed(&tcp, &packet).await;
    }
}

async fn framed(stream: &impl ByteTransport, packet: &[u8]) -> Result<Bytes> {
    let mut data = BytesMut::with_capacity(packet.len() + 2);
    data.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    data.extend_from_slice(packet);
    stream.send(data.freeze()).await?;
    let mut response = BytesMut::new();
    loop {
        let chunk = stream
            .receive()
            .await?
            .filter(|chunk| !chunk.is_empty())
            .ok_or_else(malformed)?;
        response.extend_from_slice(&chunk);
        if response.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([response[0], response[1]]));
            if response.len() >= 2 + len {
                return Ok(response.freeze().slice(2..2 + len));
            }
        }
    }
}

async fn tls(
    dialer: &Dialer,
    host: &str,
    port: u16,
    alpn: &str,
    endpoints: Option<&[IpAddr]>,
) -> Result<TlsRecordConnection<TcpTransport>> {
    let host = bare(host);
    if port == 0 || (host.parse::<IpAddr>().is_err() && normalized_host(host).is_none()) {
        return Err(failed(host, "invalid TLS resolver"));
    }
    let mut settings = TlsConfiguration::new(host);
    settings.alpn = Some(vec![alpn.into()]);
    let client = TlsClient::new(settings, dialer.clone());
    let resolved;
    let endpoints = if let Some(endpoints) = endpoints {
        endpoints
    } else {
        resolved = dialer.addresses(host, DialResolution::System).await?;
        &resolved
    };
    let usable: Vec<IpAddr> = endpoints
        .iter()
        .copied()
        .filter(|&ip| !SyntheticAddressPool::is_synthetic(ip))
        .collect();
    if usable.is_empty() {
        return Err(failed(host, "no usable resolver address"));
    }
    let tcp = TcpTransport::connect_addresses(dialer, host, &usable, port).await?;
    client.handshake(tcp).await
}

async fn doh(
    dialer: &Dialer,
    name: &str,
    uri: Uri,
    packet: Bytes,
    endpoints: Option<&[IpAddr]>,
) -> Result<Bytes> {
    let host = uri.host().ok_or_else(malformed)?;
    let tls = tls(dialer, host, uri.port_u16().unwrap_or(443), "h2", endpoints).await?;
    if tls.negotiated_alpn() != Some("h2") {
        return Err(failed(host, "DoH requires HTTP/2"));
    }
    let client = http2::Client::connect(AnyByteTransport::new(tls)).await?;
    let request = Request::post(&uri)
        .header(header::ACCEPT, DNS_MEDIA_TYPE)
        .header(header::CONTENT_TYPE, DNS_MEDIA_TYPE)
        .header(header::CONTENT_LENGTH, packet.len())
        .body(())
        .map_err(|e| failed(host, e.to_string()))?;
    let stream = client.request(request, false).await?;
    stream.send_data(packet, true).await?;
    let response = stream.response().await?;
    if response.status() != StatusCode::OK {
        return Err(failed(
            name,
            format!("DoH HTTP {}", response.status().as_u16()),
        ));
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next());
    if !content_type.is_some_and(|s| s.trim().eq_ignore_ascii_case(DNS_MEDIA_TYPE)) {
        return Err(failed(host, "invalid DoH media type"));
    }
    let mut data = BytesMut::new();
    while let Some(chunk) = stream.receive().await? {
        if data.len() + chunk.len() > usize::from(u16::MAX) {
            return Err(malformed());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data.freeze())
}
