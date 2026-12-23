//! Accepts Trojan, VLESS and AnyTLS clients over TLS 1.3 or REALITY, and Hysteria2 clients over QUIC.
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use serde::Deserialize;

use super::core::socks_address::{self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use super::hysteria::HysteriaObfuscation;
use super::quic::QuicServerTls;
use super::shadowsocks::{ShadowsocksServerReader, ShadowsocksServerWriter};
use super::tls::{
    RealityServer, RealityServerConfiguration, TlsServer, TlsServerReader, TlsServerWriter,
};
use super::trojan::{COMMAND_TCP, COMMAND_UDP, password_key};
use super::vless::VISION_FLOW;
use super::vless::vision::{self, VisionReader, VisionWriter};
use crate::crypto::digest::{HashAlgorithm, digest};
use crate::utilities::uuid::Uuid;
use crate::{AnywhereError, Error, ProxyError, Result, Wire};

const VLESS_TCP: u8 = 1;
const VLESS_UDP: u8 = 2;
const VLESS_MUX: u8 = 3;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServerProtocol {
    Trojan,
    Vless,
    AnyTls,
    Hysteria2,
}

impl ServerProtocol {
    const fn wire(self) -> Wire {
        match self {
            Self::Trojan => Wire::Trojan,
            Self::Vless => Wire::Vless,
            Self::AnyTls => Wire::AnyTls,
            Self::Hysteria2 => Wire::Hysteria,
        }
    }

    fn invalid(self, detail: impl Into<String>) -> Error {
        let detail = detail.into();
        AnywhereError::Proxy(self.wire(), ProxyError::InvalidConfiguration { detail }).into()
    }

    fn violation(self, detail: &str) -> Error {
        let detail = detail.into();
        AnywhereError::Proxy(self.wire(), ProxyError::ProtocolViolation { detail }).into()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfiguration {
    pub protocol: ServerProtocol,
    pub listen: SocketAddr,
    pub users: Vec<ServerUser>,
    /// PEM files. The chain starts with the server's own certificate.
    pub certificate: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Replaces the certificate.
    pub reality: Option<RealityServerConfiguration>,
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Limits for Hysteria2 connections, from the server's side. A client may ask for less.
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    /// Hysteria2 clients then use BBR in both directions.
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    pub obfuscation: Option<HysteriaObfuscation>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerUser {
    #[serde(default)]
    pub name: String,
    /// Trojan, AnyTLS and Hysteria2.
    pub password: Option<String>,
    /// VLESS.
    pub uuid: Option<String>,
    pub flow: Option<String>,
}

/// How a server secures its TCP connections.
#[derive(Debug)]
pub enum ServerSecurity {
    Tls(TlsServer),
    Reality(Arc<RealityServer>),
}

impl ServerConfiguration {
    pub fn load_security(&self) -> std::io::Result<ServerSecurity> {
        if let Some(reality) = &self.reality {
            return RealityServer::new(reality)
                .map(|server| ServerSecurity::Reality(Arc::new(server)))
                .map_err(std::io::Error::other);
        }
        let [certificate, key] = self.read_certificate()?;
        TlsServer::new(&certificate, &key, &self.alpn)
            .map(ServerSecurity::Tls)
            .map_err(std::io::Error::other)
    }

    /// The same certificate for Hysteria2.
    pub fn load_quic(&self) -> std::io::Result<QuicServerTls> {
        let [certificate, key] = self.read_certificate()?;
        QuicServerTls::new(&certificate, &key, &["h3".into()]).map_err(std::io::Error::other)
    }

    fn read_certificate(&self) -> std::io::Result<[Vec<u8>; 2]> {
        let read = |path: &Option<PathBuf>| {
            let path = path.as_ref().ok_or(std::io::ErrorKind::InvalidInput)?;
            std::fs::read(path)
                .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))
        };
        Ok([read(&self.certificate)?, read(&self.key)?])
    }
}

#[derive(Debug)]
enum Users {
    Trojan(HashSet<Vec<u8>>),
    AnyTls(HashSet<Vec<u8>>),
    Hysteria2(HashSet<Vec<u8>>),
    /// Whether the user has Vision.
    Vless(HashMap<Uuid, bool>),
}

/// Authenticates the first bytes inside TLS.
#[derive(Debug)]
pub struct ServerUsers(Users);

#[derive(Debug, PartialEq, Eq)]
pub enum ServerRequest<A> {
    Tcp(A),
    /// Trojan packets, each with an address.
    TrojanUdp,
    /// Length-prefixed packets for one destination.
    VlessUdp(A),
    /// Mux.Cool, which also carries XUDP.
    VlessMux,
    AnyTls,
}

impl ServerUsers {
    pub fn new(configuration: &ServerConfiguration) -> Result<Self> {
        let protocol = configuration.protocol;
        if configuration.listen.port() == 0 {
            return Err(protocol.invalid("the listener needs a port"));
        }
        if configuration.users.is_empty() {
            return Err(protocol.invalid("the server needs a user"));
        }
        let hysteria = protocol == ServerProtocol::Hysteria2;
        if hysteria && !configuration.alpn.is_empty()
            || !hysteria
                && (configuration.up_mbps.is_some()
                    || configuration.down_mbps.is_some()
                    || configuration.ignore_client_bandwidth
                    || configuration.obfuscation.is_some())
        {
            return Err(protocol.invalid("an option belongs to another protocol"));
        }
        // The target chooses the protocol for REALITY.
        let secured = if configuration.reality.is_some() {
            !hysteria
                && configuration.certificate.is_none()
                && configuration.key.is_none()
                && configuration.alpn.is_empty()
        } else {
            configuration.certificate.is_some() && configuration.key.is_some()
        };
        if !secured {
            return Err(protocol
                .invalid("the server needs a certificate with its key, or reality without ALPN"));
        }
        if configuration
            .obfuscation
            .as_ref()
            .is_some_and(|obfuscation| obfuscation.password().is_empty())
        {
            return Err(protocol.invalid("the obfuscation needs a password"));
        }
        let mut passwords = HashSet::new();
        let mut ids = HashMap::new();
        for user in &configuration.users {
            let owner = format!("user {:?}", user.name);
            let added = if protocol == ServerProtocol::Vless {
                let id = user
                    .uuid
                    .as_deref()
                    .and_then(Uuid::from_vless_string)
                    .ok_or_else(|| protocol.invalid(format!("{owner} needs a UUID")))?;
                let vision = match user.flow.as_deref() {
                    None | Some("") => false,
                    Some(VISION_FLOW) => true,
                    Some(flow) => {
                        return Err(protocol.invalid(format!("{owner} has unknown flow {flow:?}")));
                    }
                };
                user.password.is_none() && ids.insert(id, vision).is_none()
            } else {
                let password = user
                    .password
                    .as_deref()
                    .filter(|password| !password.is_empty())
                    .ok_or_else(|| protocol.invalid(format!("{owner} needs a password")))?;
                let key = if protocol == ServerProtocol::Trojan {
                    password_key(password).to_vec()
                } else {
                    digest(HashAlgorithm::Sha256, &[password.as_bytes()])
                };
                user.uuid.is_none() && user.flow.is_none() && passwords.insert(key)
            };
            if !added {
                return Err(protocol.invalid(format!(
                    "{owner} repeats another user or has a field for another protocol"
                )));
            }
        }
        Ok(Self(match protocol {
            ServerProtocol::Trojan => Users::Trojan(passwords),
            ServerProtocol::AnyTls => Users::AnyTls(passwords),
            ServerProtocol::Hysteria2 => Users::Hysteria2(passwords),
            ServerProtocol::Vless => Users::Vless(ids),
        }))
    }

    pub(super) fn has_hysteria_user(&self, password: &[u8]) -> bool {
        let key = digest(HashAlgorithm::Sha256, &[password]);
        matches!(&self.0, Users::Hysteria2(users) if users.contains(&key))
    }

    /// Consumes a complete request. `None` asks for more data.
    pub fn open<A>(
        &self,
        data: &mut BytesMut,
        address: impl FnOnce(u8, &[u8], u16) -> Option<A>,
    ) -> Result<Option<ServerSession<A>>> {
        let parsed = match &self.0 {
            Users::Trojan(users) => trojan(data, users, address)?,
            Users::AnyTls(users) => anytls(data, users)?,
            Users::Vless(users) => vless(data, users, address)?,
            Users::Hysteria2(_) => return Err(ServerProtocol::Hysteria2.violation("not a stream")),
        };
        let Some((length, request, vision)) = parsed else {
            return Ok(None);
        };
        data.advance(length);
        let head: &'static [u8] = if matches!(self.0, Users::Vless(_)) {
            &[0, 0]
        } else {
            &[]
        };
        Ok(Some(ServerSession {
            request,
            vision,
            head,
        }))
    }
}

#[derive(Debug)]
pub struct ServerSession<A> {
    pub request: ServerRequest<A>,
    vision: Option<Uuid>,
    head: &'static [u8],
}

impl<A> ServerSession<A> {
    /// Leaves only payload in the streams. `rest` is the data that followed the request.
    pub fn begin(&self, rest: Bytes, reader: &mut TlsStreamReader, writer: &mut TlsStreamWriter) {
        (reader.vision, writer.vision) = self.vision.map(vision::server).unzip();
        reader.first = rest;
        writer.head = self.head;
    }
}

type Parsed<A> = Option<(usize, ServerRequest<A>, Option<Uuid>)>;

/// The length of a SOCKS address with its port, if its length is known yet.
fn address_len(data: &[u8]) -> Option<Option<usize>> {
    Some(match *data.first()? {
        ATYP_IPV4 => Some(1 + 4 + 2),
        ATYP_IPV6 => Some(1 + 16 + 2),
        ATYP_DOMAIN => Some(2 + usize::from(*data.get(1)?) + 2),
        _ => None,
    })
}

fn trojan<A>(
    data: &[u8],
    users: &HashSet<Vec<u8>>,
    address: impl FnOnce(u8, &[u8], u16) -> Option<A>,
) -> Result<Parsed<A>> {
    let invalid = || ServerProtocol::Trojan.violation("invalid request");
    let Some((key, rest)) = data.split_at_checked(56) else {
        return Ok(None);
    };
    if !users.contains(key) {
        return Err(invalid());
    }
    let Some((&[cr, lf, command], rest)) = rest.split_first_chunk() else {
        return Ok(None);
    };
    let Some(length) = address_len(rest) else {
        return Ok(None);
    };
    let length = length.ok_or_else(invalid)?;
    let Some(end) = rest.get(length..length + 2) else {
        return Ok(None);
    };
    if [cr, lf] != *b"\r\n" || end != b"\r\n" {
        return Err(invalid());
    }
    let (kind, host, port, _) = socks_address::split(rest).ok_or_else(invalid)?;
    let request = match command {
        COMMAND_TCP => ServerRequest::Tcp(address(kind, host, port).ok_or_else(invalid)?),
        COMMAND_UDP => ServerRequest::TrojanUdp,
        _ => return Err(ServerProtocol::Trojan.violation("unknown command")),
    };
    Ok(Some((56 + 3 + length + 2, request, None)))
}

fn anytls<A>(data: &[u8], users: &HashSet<Vec<u8>>) -> Result<Parsed<A>> {
    let Some((key, rest)) = data.split_at_checked(32) else {
        return Ok(None);
    };
    if !users.contains(key) {
        return Err(ServerProtocol::AnyTls.violation("invalid password"));
    }
    let Some((padding, rest)) = rest.split_first_chunk() else {
        return Ok(None);
    };
    let padding = usize::from(u16::from_be_bytes(*padding));
    Ok((rest.len() >= padding).then_some((34 + padding, ServerRequest::AnyTls, None)))
}

fn vless<A>(
    data: &[u8],
    users: &HashMap<Uuid, bool>,
    address: impl FnOnce(u8, &[u8], u16) -> Option<A>,
) -> Result<Parsed<A>> {
    let violation = |detail| ServerProtocol::Vless.violation(detail);
    let Some((&[version, ref head @ ..], rest)) = data.split_first_chunk::<18>() else {
        return Ok(None);
    };
    let (id, &[length]) = head.split_first_chunk::<16>().expect("18 bytes") else {
        unreachable!()
    };
    let id = Uuid::from_bytes(*id);
    let allows_vision = *users
        .get(&id)
        .filter(|_| version == 0)
        .ok_or_else(|| violation("invalid version or user"))?;
    let Some((addons, rest)) = rest.split_at_checked(usize::from(length)) else {
        return Ok(None);
    };
    let vision = match flow(addons).ok_or_else(|| violation("invalid addons"))? {
        b"" => false,
        flow if flow == VISION_FLOW.as_bytes() && allows_vision => true,
        _ => return Err(violation("the user does not have this flow")),
    };
    let Some((&command, rest)) = rest.split_first() else {
        return Ok(None);
    };
    let consumed = data.len() - rest.len();
    let vision_id = vision.then_some(id);
    if command == VLESS_MUX {
        return Ok(Some((consumed, ServerRequest::VlessMux, vision_id)));
    }
    // The port precedes the address, and the types differ from SOCKS.
    let Some((port, rest)) = rest.split_first_chunk() else {
        return Ok(None);
    };
    let Some((&kind, rest)) = rest.split_first() else {
        return Ok(None);
    };
    let (kind, length, rest) = match kind {
        1 => (ATYP_IPV4, 4, rest),
        3 => (ATYP_IPV6, 16, rest),
        2 => match rest.split_first() {
            Some((&length, rest)) => (ATYP_DOMAIN, usize::from(length), rest),
            None => return Ok(None),
        },
        _ => return Err(violation("unknown address type")),
    };
    let Some((host, rest)) = rest.split_at_checked(length) else {
        return Ok(None);
    };
    let consumed = data.len() - rest.len();
    let address = address(kind, host, u16::from_be_bytes(*port))
        .ok_or_else(|| violation("invalid destination"))?;
    let request = match command {
        // A client without Vision would expose TLS inside TLS.
        VLESS_TCP if allows_vision && !vision => {
            return Err(violation("the user needs the Vision flow"));
        }
        VLESS_TCP => ServerRequest::Tcp(address),
        VLESS_UDP if !vision => ServerRequest::VlessUdp(address),
        _ => return Err(violation("unsupported command")),
    };
    Ok(Some((consumed, request, vision_id)))
}

/// Field 1 of the protobuf message. Other fields have no meaning for us.
fn flow(mut addons: &[u8]) -> Option<&[u8]> {
    let mut flow: &[u8] = b"";
    while let Some((&tag, rest)) = addons.split_first() {
        // All known fields are strings with a length below 128.
        let (&length, rest) = rest.split_first()?;
        if tag & 7 != 2 || length > 127 {
            return None;
        }
        let value;
        (value, addons) = rest.split_at_checked(usize::from(length))?;
        if tag == 0x0A {
            flow = value;
        }
    }
    Some(flow)
}

/// The receiving half of an accepted stream. It decrypts in place.
#[derive(Debug)]
pub enum StreamReader {
    Shadowsocks(ShadowsocksServerReader),
    Tls(Box<TlsStreamReader>),
}

pub struct TlsStreamReader {
    tls: TlsServerReader,
    first: Bytes,
    vision: Option<VisionReader>,
}

impl std::fmt::Debug for TlsStreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.tls.fmt(f)
    }
}

impl TlsStreamReader {
    pub fn new(tls: TlsServerReader) -> Self {
        Self {
            tls,
            first: Bytes::new(),
            vision: None,
        }
    }

    fn direct(&self) -> bool {
        self.vision.as_ref().is_some_and(VisionReader::direct)
    }

    fn reserve(&mut self) -> (&mut BytesMut, usize) {
        if self.direct() {
            let buffer = self.tls.raw();
            buffer.reserve(64 * 1024);
            return (buffer, 64 * 1024);
        }
        self.tls.reserve()
    }

    fn next_payload(&mut self) -> Result<Option<Bytes>> {
        loop {
            if self.direct() {
                let raw = self.tls.raw().split().freeze();
                return Ok((!raw.is_empty()).then_some(raw));
            }
            let chunk = if self.first.is_empty() {
                match self.tls.next_payload()? {
                    Some(chunk) => chunk,
                    None => return Ok(None),
                }
            } else {
                std::mem::take(&mut self.first)
            };
            let Some(vision) = &mut self.vision else {
                return Ok(Some(chunk));
            };
            let data = vision.decode(chunk)?;
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }
}

impl StreamReader {
    /// The next payload in the received data.
    pub fn next_payload(&mut self) -> Result<Option<Bytes>> {
        match self {
            Self::Shadowsocks(reader) => reader.next_payload(),
            Self::Tls(reader) => reader.next_payload(),
        }
    }

    /// The buffer for the next read and the most it should take.
    pub fn reserve(&mut self) -> (&mut BytesMut, usize) {
        match self {
            Self::Shadowsocks(reader) => reader.reserve(),
            Self::Tls(reader) => reader.reserve(),
        }
    }

    /// Idle connections should not hold a large buffer.
    pub fn release(&mut self) {
        match self {
            Self::Shadowsocks(reader) => reader.release(),
            Self::Tls(reader) => {
                let buffer = reader.tls.raw();
                if buffer.is_empty() {
                    *buffer = BytesMut::new();
                }
            }
        }
    }

    pub fn at_boundary(&self) -> bool {
        match self {
            Self::Shadowsocks(reader) => reader.at_boundary(),
            Self::Tls(reader) => {
                reader.tls.at_boundary()
                    && reader.vision.as_ref().is_none_or(VisionReader::at_boundary)
            }
        }
    }

    /// The client ended its direction inside the encryption layer.
    pub fn closed(&self) -> bool {
        matches!(self, Self::Tls(reader) if !reader.direct() && reader.tls.closed())
    }

    /// Everything after the received data is plain payload.
    pub fn direct(&self) -> bool {
        matches!(self, Self::Tls(reader) if reader.direct())
    }
}

/// The sending half of an accepted stream.
#[derive(Debug)]
pub enum StreamWriter {
    Shadowsocks(ShadowsocksServerWriter),
    Tls(Box<TlsStreamWriter>),
}

pub struct TlsStreamWriter {
    tls: TlsServerWriter,
    head: &'static [u8],
    vision: Option<VisionWriter>,
    padded: BytesMut,
}

impl std::fmt::Debug for TlsStreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.tls.fmt(f)
    }
}

impl TlsStreamWriter {
    pub fn new(tls: TlsServerWriter) -> Self {
        Self {
            tls,
            head: &[],
            vision: None,
            padded: BytesMut::new(),
        }
    }

    /// Payload goes to the socket as it is.
    pub fn direct(&self) -> bool {
        self.vision.as_ref().is_some_and(VisionWriter::direct)
    }

    /// Payload can go straight into TLS records.
    pub fn records(&mut self) -> Option<&mut TlsServerWriter> {
        let framed = !self.head.is_empty()
            || self
                .vision
                .as_ref()
                .is_some_and(|v| v.padded() || v.direct());
        (!framed).then_some(&mut self.tls)
    }

    /// Appends payload to the output. `flush` must follow before it is sent.
    pub fn append(&mut self, data: &[u8], output: &mut Vec<u8>) -> Result<()> {
        match &self.vision {
            Some(vision) if vision.direct() => output.extend_from_slice(data),
            // Vision pads what one write contains.
            Some(vision) if vision.padded() => self.padded.extend_from_slice(data),
            _ => {
                self.tls.append(std::mem::take(&mut self.head), output)?;
                self.tls.append(data, output)?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self, output: &mut Vec<u8>) -> Result<()> {
        if let Some(vision) = &mut self.vision
            && !self.padded.is_empty()
        {
            let data = vision.encode(self.padded.split().freeze());
            self.tls.append(std::mem::take(&mut self.head), output)?;
            self.tls.append(&data, output)?;
        }
        self.tls.flush(output)
    }

    /// Ends this direction. The caller then shuts down the socket.
    pub fn close(&mut self, output: &mut Vec<u8>) -> Result<()> {
        self.flush(output)?;
        if self.direct() {
            return Ok(());
        }
        self.tls.append(std::mem::take(&mut self.head), output)?;
        self.tls.close(output)
    }
}
