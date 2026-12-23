//! Server side of REALITY. A client proves itself in its ClientHello, and the server then answers
//! in place of the target with records of the same sizes. Everyone else talks to the target.
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use boring::mlkem::{Algorithm, MlKemPublicKey};
use boring::pkey::{Id, PKey, Private};
use boring::sign::Signer;
use bytes::{Buf, BytesMut};
use serde::Deserialize;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use super::client::{
    Cursor, EXTENSION_ALPN, EXTENSION_KEY_SHARE, EXTENSION_SUPPORTED_VERSIONS, GROUP_X25519,
    GROUP_X25519_MLKEM768, HANDSHAKE_CERTIFICATE, HANDSHAKE_CERTIFICATE_VERIFY,
    HANDSHAKE_ENCRYPTED_EXTENSIONS, HANDSHAKE_FINISHED, HANDSHAKE_SERVER_HELLO, TlsClient, alert,
    handshake_failed, take_message,
};
use super::key_derivation::{
    HELLO_RETRY_REQUEST_RANDOM, HandshakeSecrets, Tls13CipherSuite, derive_application_secrets,
    derive_handshake_secrets, finished_verify_data,
};
use super::reality::{SESSION_ID_OFFSET, authentication_key};
use super::record_connection::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    Direction, MAX_RECORD_PLAINTEXT, RECORD_HEADER_LEN,
};
use super::server::{TlsServerReader, TlsServerWriter, split};
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::crypto::digest::{HashAlgorithm, constant_time_eq, hmac};
use crate::crypto::signature::ED25519;
use crate::crypto::x25519;
use crate::models::TlsConfiguration;
use crate::networking::dns::normalized_host;
use crate::networking::transport::{DialResolution, Dialer, TcpTransport};
use crate::utilities::{base64, hex};
use crate::{Error, Result};

const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXTENSION_SERVER_NAME: u16 = 0;
const MAX_CLIENT_HELLO: usize = 64 * 1024;
const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + 1 + TAG_LEN;
/// A longer first encrypted record holds the whole flight. Ours needs this much with SHA-384.
const SEPARATE_RECORD: usize = 343;
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long the target may take to send records after a handshake.
const AFTER_HANDSHAKE: Duration = Duration::from_secs(5);
const RELEARN: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityServerConfiguration {
    /// `host:port` of a TLS 1.3 server.
    pub target: String,
    /// Names that the target has a certificate for.
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
}

/// What a client offers first. It decides which records the target sends after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Offer {
    Nothing,
    H2,
    Other,
}

/// The server name and the offer, on which the answer of the target depends.
type HelloKind = (String, Offer);

pub struct RealityServer {
    host: String,
    port: u16,
    names: HashSet<String>,
    short_ids: HashSet<[u8; 8]>,
    private_key: [u8; 32],
    identity: Identity,
    /// When a connection to the target ended up at this server.
    looped: Mutex<Option<Instant>>,
    /// Sizes of the records that the target sends after a handshake.
    trailing: Mutex<HashMap<HelloKind, Arc<[usize]>>>,
}

impl std::fmt::Debug for RealityServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityServer").finish_non_exhaustive()
    }
}

struct Identity {
    key: PKey<Private>,
    public: [u8; 32],
}

/// The answer to the first data of a connection.
#[derive(Debug)]
pub enum RealityHello {
    Incomplete,
    /// Not a REALITY client. The target must get the connection.
    Stranger,
    Client(Box<RealityClientHello>),
}

impl RealityServer {
    pub fn new(configuration: &RealityServerConfiguration) -> Result<Self> {
        let invalid = |detail: &str| handshake_failed(format!("REALITY: {detail}"));
        let (host, port) = configuration
            .target
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host, port.parse().ok().filter(|port| *port != 0)?)))
            .ok_or_else(|| invalid("the target needs a host and a port"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let names: HashSet<_> = (configuration.server_names.iter())
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let is_name = |name: &str| normalized_host(name).as_deref() == Some(name);
        let valid = host.parse::<IpAddr>().is_ok() || is_name(&host.to_ascii_lowercase());
        if !valid || names.is_empty() || !names.iter().all(|name| is_name(name)) {
            return Err(invalid("the target or a server name is missing or invalid"));
        }
        let private_key = base64::decode_url(&configuration.private_key)
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| invalid("invalid private key"))?;
        let short_ids: Option<HashSet<_>> = (configuration.short_ids.iter())
            .map(|text| {
                let bytes = hex::decode(text)?;
                let mut id = [0; 8];
                id.get_mut(..bytes.len())?.copy_from_slice(&bytes);
                Some(id)
            })
            .collect();
        let short_ids = short_ids
            .filter(|ids| !ids.is_empty())
            .ok_or_else(|| invalid("a short ID has up to 16 hexadecimal digits"))?;
        let key = PKey::generate(Id::ED25519).map_err(handshake_error)?;
        let mut public = [0; 32];
        key.raw_public_key(&mut public).map_err(handshake_error)?;
        Ok(Self {
            host: host.into(),
            port,
            names,
            short_ids,
            private_key,
            identity: Identity { key, public },
            looped: Mutex::default(),
            trailing: Mutex::default(),
        })
    }

    /// Fails without a connection for a while after the target was found to be this server,
    /// which `is_own` tells from the address.
    pub async fn connect(
        &self,
        dialer: &Dialer,
        is_own: impl Fn(SocketAddr) -> bool,
    ) -> Result<TcpTransport> {
        let own = || handshake_failed("the REALITY target is this server");
        if self.is_looped() {
            return Err(own());
        }
        let target =
            TcpTransport::connect(dialer, &self.host, self.port, DialResolution::Proxies).await?;
        if is_own(target.stream()?.peer_addr().map_err(handshake_error)?) {
            *self.looped.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            return Err(own());
        }
        Ok(target)
    }

    /// Whether connections to the target have recently ended up here.
    pub fn is_looped(&self) -> bool {
        self.looped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|time| time.elapsed() < RETRY)
    }

    /// Looks at everything the client has sent so far.
    pub fn open(&self, data: &[u8]) -> RealityHello {
        let Some(message) = client_hello(data) else {
            return RealityHello::Stranger;
        };
        let Some((message, consumed)) = message else {
            return RealityHello::Incomplete;
        };
        match self.authenticate(message, consumed) {
            Some(client) => RealityHello::Client(Box::new(client)),
            None => RealityHello::Stranger,
        }
    }

    fn authenticate(&self, message: Vec<u8>, consumed: usize) -> Option<RealityClientHello> {
        let hello = ClientHello::parse(&message)?;
        let name = hello.server_name.to_ascii_lowercase();
        if !self.names.contains(&name) {
            return None;
        }
        let hybrid = hello.hybrid.and_then(|share| {
            let (key, x25519) = share.split_last_chunk::<32>()?;
            (key.len() == Algorithm::MlKem768.public_key_bytes()).then_some((key, x25519))
        });
        let x25519 = hello.x25519.and_then(|share| share.try_into().ok());
        let shares = Shares {
            hybrid: hybrid.map(|(key, x25519)| (key.to_vec(), *x25519)),
            x25519,
        };
        let peer = x25519.or(shares.hybrid.as_ref().map(|(_, key)| *key))?;
        let auth_key = authentication_key(&self.private_key, &peer, hello.random)?;
        let mut session_id = *hello.session_id;
        let (payload, tag) = session_id.split_at_mut(16);
        let mut associated = message.clone();
        associated[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32].fill(0);
        Aead::new(AeadAlgorithm::Aes256Gcm, &auth_key)
            .and_then(|mut aead| aead.open_in_place(&hello.random[20..], &associated, payload, tag))
            .ok()?;
        // The version and the time of the client come first.
        if !self.short_ids.contains(&payload[8..]) {
            return None;
        }
        let offer = hello.offer;
        Some(RealityClientHello {
            session_id: *hello.session_id,
            message,
            consumed,
            shares,
            kind: (name, offer),
            certificate: self.identity.certificate(&auth_key),
            signer: self.identity.key.clone(),
        })
    }

    /// Asks the target which records follow a handshake, and keeps that up to date.
    pub async fn learn(
        self: Arc<Self>,
        dialer: impl Fn() -> Dialer,
        is_own: impl Fn(SocketAddr) -> bool + Copy + Send + Sync + 'static,
    ) {
        loop {
            let refresh = Instant::now() + RELEARN;
            let mut retry = RETRY;
            let mut pending: Vec<HelloKind> = (self.names.iter())
                .flat_map(|name| {
                    [Offer::Nothing, Offer::H2, Offer::Other].map(|offer| (name.clone(), offer))
                })
                .collect();
            loop {
                let mut probes = JoinSet::new();
                for kind in pending.drain(..) {
                    let (server, dialer) = (self.clone(), dialer());
                    probes.spawn(async move {
                        let learned = server.probe(&dialer, is_own, &kind).await.is_ok();
                        (!learned).then_some(kind)
                    });
                }
                while let Some(result) = probes.join_next().await {
                    pending.extend(result.ok().flatten());
                }
                let next = Instant::now() + retry;
                if pending.is_empty() || next >= refresh {
                    break;
                }
                sleep_until(next).await;
                retry *= 2;
            }
            sleep_until(refresh).await;
        }
    }

    async fn probe(
        &self,
        dialer: &Dialer,
        is_own: impl Fn(SocketAddr) -> bool,
        kind: &HelloKind,
    ) -> Result<()> {
        let mut tls = TlsConfiguration::new(&kind.0);
        tls.allow_insecure = true;
        tls.alpn = Some(match kind.1 {
            Offer::Nothing => Vec::new(),
            Offer::H2 => vec!["h2".into(), "http/1.1".into()],
            Offer::Other => vec!["http/1.1".into()],
        });
        let connect = async {
            let transport = self.connect(dialer, is_own).await?;
            TlsClient::new(tls, dialer.clone())
                .handshake(transport)
                .await
        };
        let connection = timeout(HANDSHAKE, connect)
            .await
            .map_err(|_| handshake_failed("the target does not answer"))??;
        let mut data = BytesMut::new();
        timeout(AFTER_HANDSHAKE, async {
            while data.len() < MAX_CLIENT_HELLO
                && let Some(part) = connection.receive_raw().await?
            {
                data.extend_from_slice(&part);
            }
            Result::<()>::Ok(())
        })
        .await
        .unwrap_or(Ok(()))?;
        let lengths = Records(&data)
            .map_while(|(header, length, body)| {
                (header[0] == CONTENT_APPLICATION_DATA && body.is_some()).then_some(length)
            })
            .collect();
        self.trailing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(kind.clone(), lengths);
        Ok(())
    }

    /// Completes the handshake once the client's Finished has arrived in `input`.
    /// The caller sends `output`.
    pub fn finish(
        &self,
        flight: &mut RealityFlight,
        input: &mut BytesMut,
        output: &mut Vec<u8>,
    ) -> Result<Option<(TlsServerReader, TlsServerWriter)>> {
        let Some((reader, mut server)) = flight.finish(input)? else {
            return Ok(None);
        };
        let trailing = self
            .trailing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&flight.kind)
            .cloned();
        // The flight has those that came with the handshake.
        let lengths = trailing.iter().flat_map(|lengths| lengths.iter());
        for &length in lengths.skip(flight.trailing) {
            server.seal_padded(&[], CONTENT_APPLICATION_DATA, length, output)?;
        }
        Ok(Some(split(reader, server, std::mem::take(input))))
    }
}

impl Identity {
    /// A certificate that only the client with this key accepts. The signature is its proof.
    fn certificate(&self, auth_key: &[u8; 32]) -> Vec<u8> {
        const ED25519_ID: [u8; 7] = [0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
        let mut der = vec![0x30, 0x81, 0xab, 0x30, 0x5f];
        // Version 3 and serial number 0.
        der.extend_from_slice(&[0xa0, 3, 2, 1, 2, 2, 1, 0]);
        der.extend_from_slice(&ED25519_ID);
        // The issuer and the subject around the validity.
        der.extend_from_slice(b"\x30\0\x30\x1e\x17\x0d700101000000Z\x17\x0d491231235959Z\x30\0");
        der.extend_from_slice(&[0x30, 0x2a]);
        der.extend_from_slice(&ED25519_ID);
        der.extend_from_slice(&[3, 0x21, 0]);
        der.extend_from_slice(&self.public);
        der.extend_from_slice(&ED25519_ID);
        der.extend_from_slice(&[3, 0x41, 0]);
        der.extend(hmac(HashAlgorithm::Sha512, auth_key, &[&self.public]));
        der
    }
}

fn handshake_error(error: impl ToString) -> Error {
    handshake_failed(error.to_string())
}

/// Splits data into records: the header, the length with the header, and the body if all of it
/// has arrived.
struct Records<'a>(&'a [u8]);

impl<'a> Iterator for Records<'a> {
    type Item = ([u8; RECORD_HEADER_LEN], usize, Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        let (&header, rest) = self.0.split_first_chunk::<RECORD_HEADER_LEN>()?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let body = rest.split_at_checked(length);
        self.0 = body.map_or(&[], |(_, rest)| rest);
        Some((
            header,
            RECORD_HEADER_LEN + length,
            body.map(|(body, _)| body),
        ))
    }
}

/// The first message and the bytes it took. The outer `None` means that it is no ClientHello.
#[allow(clippy::option_option)]
fn client_hello(data: &[u8]) -> Option<Option<(Vec<u8>, usize)>> {
    if data.first().is_some_and(|kind| *kind != CONTENT_HANDSHAKE) {
        return None;
    }
    let mut message = Vec::new();
    let mut consumed = 0;
    for (header, length, body) in Records(data) {
        if header[0] != CONTENT_HANDSHAKE
            || header[1] != 3
            || length == RECORD_HEADER_LEN
            || length > RECORD_HEADER_LEN + MAX_RECORD_PLAINTEXT
        {
            return None;
        }
        let Some(body) = body else { break };
        consumed += length;
        message.extend_from_slice(body);
        if message[0] != HANDSHAKE_CLIENT_HELLO {
            return None;
        }
        let Some(&[_, a, b, c]) = message.first_chunk() else {
            continue;
        };
        let total = 4 + (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c));
        if total > MAX_CLIENT_HELLO || message.len() > total {
            return None;
        }
        if message.len() == total {
            return Some(Some((message, consumed)));
        }
    }
    Some(None)
}

struct ClientHello<'a> {
    random: &'a [u8; 32],
    session_id: &'a [u8; 32],
    server_name: &'a str,
    offer: Offer,
    x25519: Option<&'a [u8]>,
    hybrid: Option<&'a [u8]>,
}

fn vector<'a>(cursor: &mut Cursor<'a>) -> Option<Cursor<'a>> {
    let length = cursor.u16()?;
    cursor.take(length.into()).map(Cursor)
}

impl<'a> ClientHello<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor(message.get(4 + 2..)?);
        let random = cursor.take(32)?.try_into().ok()?;
        let length = cursor.u8()?;
        let session_id = cursor.take(length)?.try_into().ok()?;
        vector(&mut cursor)?;
        let length = cursor.u8()?;
        cursor.take(length)?;
        let mut hello = Self {
            random,
            session_id,
            server_name: "",
            offer: Offer::Nothing,
            x25519: None,
            hybrid: None,
        };
        let mut extensions = vector(&mut cursor)?;
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let mut body = vector(&mut extensions)?;
            match kind {
                EXTENSION_SERVER_NAME => {
                    let mut names = vector(&mut body)?;
                    if names.u8()? == 0 {
                        hello.server_name = std::str::from_utf8(vector(&mut names)?.0).ok()?;
                    }
                }
                EXTENSION_ALPN => {
                    let mut protocols = vector(&mut body)?;
                    let length = protocols.u8()?;
                    hello.offer = match protocols.take(length)? {
                        b"h2" => Offer::H2,
                        _ => Offer::Other,
                    };
                }
                EXTENSION_KEY_SHARE => {
                    let mut shares = vector(&mut body)?;
                    while !shares.is_empty() {
                        let group = shares.u16()?;
                        let share = vector(&mut shares)?.0;
                        match group {
                            GROUP_X25519 => hello.x25519 = Some(share),
                            GROUP_X25519_MLKEM768 => hello.hybrid = Some(share),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        Some(hello)
    }
}

struct Shares {
    x25519: Option<[u8; 32]>,
    hybrid: Option<(Vec<u8>, [u8; 32])>,
}

impl Shares {
    /// Returns our key share and the shared secret.
    fn agree(&self, group: u16) -> Option<(Vec<u8>, Vec<u8>)> {
        let (mut share, mut secret) = (Vec::new(), Vec::new());
        let peer = match group {
            GROUP_X25519 => self.x25519.as_ref()?,
            GROUP_X25519_MLKEM768 => {
                let (key, peer) = self.hybrid.as_ref()?;
                let key = MlKemPublicKey::from_slice(Algorithm::MlKem768, key).ok()?;
                let (ciphertext, shared) = key.encapsulate().ok()?;
                share = ciphertext;
                secret.extend_from_slice(&shared);
                peer
            }
            _ => return None,
        };
        let key = x25519::generate_key_pair();
        share.extend_from_slice(&key.public_key);
        secret.extend_from_slice(&x25519::key_agreement(&key.private_key, peer).ok()?);
        Some((share, secret))
    }
}

/// An authenticated client that waits for the target's answer.
pub struct RealityClientHello {
    message: Vec<u8>,
    /// What the ClientHello took from the received data.
    pub consumed: usize,
    session_id: [u8; 32],
    shares: Shares,
    kind: HelloKind,
    certificate: Vec<u8>,
    signer: PKey<Private>,
}

impl std::fmt::Debug for RealityClientHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClientHello").finish_non_exhaustive()
    }
}

/// The sizes of the target's records after its ServerHello.
struct Sizes {
    changes: bool,
    /// One record with the whole flight, or one for each of its messages.
    flight: Vec<usize>,
    /// What follows the Finished at once.
    trailing: Vec<usize>,
}

impl RealityClientHello {
    /// Answers in place of the target after `data` from it. `None` asks for more data.
    /// After an error the target must get the connection.
    pub fn answer(&self, data: &[u8]) -> Result<Option<RealityFlight>> {
        type Record<'a> = (u8, usize, Option<&'a [u8]>);
        type Body<'a> = (usize, Option<&'a [u8]>);
        fn unusable() -> Error {
            handshake_failed("the target's handshake is not usable for REALITY")
        }
        let records = Records(data).map(|(header, length, body)| {
            let valid = header[1..3] == [3, 3]
                && length <= MAX_RECORD_PLAINTEXT + RECORD_OVERHEAD
                && length > RECORD_HEADER_LEN;
            valid.then_some((header[0], length, body))
        });
        let mut records = records.peekable();
        fn next<'a>(
            records: &mut impl Iterator<Item = Option<Record<'a>>>,
            kind: u8,
        ) -> Result<Option<Body<'a>>> {
            match records.next() {
                None => Ok(None),
                Some(Some((actual, length, body))) if actual == kind => Ok(Some((length, body))),
                Some(_) => Err(unusable()),
            }
        }
        let Some((_, Some(server_hello))) = next(&mut records, CONTENT_HANDSHAKE)? else {
            return Ok(None);
        };
        let mut server_hello = server_hello.to_vec();
        let (suite, group, share) =
            parse_server_hello(&server_hello, &self.session_id).ok_or_else(unusable)?;
        // A target without support for middleboxes sends no ChangeCipherSpec.
        let changes = match records.peek() {
            None => return Ok(None),
            Some(record) => matches!(record, Some((CONTENT_CHANGE_CIPHER_SPEC, ..))),
        };
        if changes {
            let Some((_, Some(change))) = next(&mut records, CONTENT_CHANGE_CIPHER_SPEC)? else {
                return Ok(None);
            };
            if change != [1] {
                return Err(unusable());
            }
        }
        let mut sizes = Sizes {
            changes,
            flight: Vec::new(),
            trailing: Vec::new(),
        };
        while sizes.flight.len() < 4 {
            let Some((length, body)) = next(&mut records, CONTENT_APPLICATION_DATA)? else {
                return Ok(None);
            };
            sizes.flight.push(length);
            if sizes.flight == [length] && length > SEPARATE_RECORD {
                break;
            }
            if body.is_none() {
                return Ok(None);
            }
        }
        while let Some((length, _)) = next(&mut records, CONTENT_APPLICATION_DATA)? {
            sizes.trailing.push(length);
        }
        let (ours, secret) = self.shares.agree(group).ok_or_else(unusable)?;
        server_hello
            .get_mut(share)
            .filter(|share| share.len() == ours.len())
            .ok_or_else(unusable)?
            .copy_from_slice(&ours);
        self.flight(suite, server_hello, &secret, &sizes).map(Some)
    }

    fn flight(
        &self,
        suite: Tls13CipherSuite,
        server_hello: Vec<u8>,
        secret: &[u8],
        sizes: &Sizes,
    ) -> Result<RealityFlight> {
        let mut output = vec![CONTENT_HANDSHAKE, 3, 3];
        output.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
        output.extend_from_slice(&server_hello);
        if sizes.changes {
            output.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
        }
        let mut transcript = [&self.message[..], &server_hello].concat();
        let secrets = derive_handshake_secrets(suite, secret, &suite.transcript_hash(&transcript));
        let mut direction = Direction::new(suite, secrets.server_traffic_secret.clone())?;

        // The client's name is acknowledged, unless the target sends a record without room for it.
        let acknowledges = sizes.flight[0] >= RECORD_OVERHEAD + 10;
        let mut messages = Vec::with_capacity(4);
        messages.push(if acknowledges {
            vec![HANDSHAKE_ENCRYPTED_EXTENSIONS, 0, 0, 6, 0, 4, 0, 0, 0, 0]
        } else {
            vec![HANDSHAKE_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0]
        });
        let length = self.certificate.len();
        let mut certificate = vec![HANDSHAKE_CERTIFICATE];
        certificate.extend_from_slice(&(length as u32 + 9).to_be_bytes()[1..]);
        certificate.push(0);
        certificate.extend_from_slice(&(length as u32 + 5).to_be_bytes()[1..]);
        certificate.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
        certificate.extend_from_slice(&self.certificate);
        certificate.extend_from_slice(&[0, 0]);
        messages.push(certificate);
        messages
            .iter()
            .for_each(|m| transcript.extend_from_slice(m));

        let mut signed = vec![b' '; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend(suite.transcript_hash(&transcript));
        let signature = Signer::new_without_digest(&self.signer)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(&signed))
            .map_err(handshake_error)?;
        let mut verify = vec![HANDSHAKE_CERTIFICATE_VERIFY, 0, 0, 4 + 64];
        verify.extend_from_slice(&ED25519.to_be_bytes());
        verify.extend_from_slice(&[0, 64]);
        verify.extend(signature);
        transcript.extend_from_slice(&verify);
        messages.push(verify);

        let finished = finished_message(suite, &secrets.server_traffic_secret, &transcript);
        transcript.extend_from_slice(&finished);
        messages.push(finished);

        let separate;
        let contents: &[Vec<u8>] = if sizes.flight.len() == 1 {
            separate = [messages.concat()];
            &separate
        } else {
            &messages
        };
        for (content, &length) in contents.iter().zip(&sizes.flight) {
            direction.seal_padded(content, CONTENT_HANDSHAKE, length, &mut output)?;
        }

        let hash = suite.transcript_hash(&transcript);
        let application = derive_application_secrets(suite, &secrets.handshake_secret, &hash);
        let mut server = Direction::new(suite, application.server_traffic_secret)?;
        for &length in &sizes.trailing {
            server.seal_padded(&[], CONTENT_APPLICATION_DATA, length, &mut output)?;
        }
        Ok(RealityFlight {
            output,
            kind: self.kind.clone(),
            trailing: sizes.trailing.len(),
            finished: finished_message(suite, &secrets.client_traffic_secret, &transcript),
            handshake: client_direction(suite, secrets)?,
            received: Vec::new(),
            application: Some((
                Direction::new(suite, application.client_traffic_secret)?,
                server,
            )),
        })
    }
}

fn client_direction(suite: Tls13CipherSuite, secrets: HandshakeSecrets) -> Result<Direction> {
    Direction::new(suite, secrets.client_traffic_secret)
}

fn finished_message(suite: Tls13CipherSuite, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let data = finished_verify_data(suite, secret, &suite.transcript_hash(transcript));
    let mut message = vec![HANDSHAKE_FINISHED, 0, 0, data.len() as u8];
    message.extend(data);
    message
}

/// The cipher suite, and the group and position of the key share.
fn parse_server_hello(
    message: &[u8],
    session_id: &[u8; 32],
) -> Option<(Tls13CipherSuite, u16, std::ops::Range<usize>)> {
    let mut cursor = Cursor(message);
    if cursor.u8()? != usize::from(HANDSHAKE_SERVER_HELLO) || cursor.u24()? != cursor.0.len() {
        return None;
    }
    if cursor.u16()? != 0x0303 || cursor.take(32)? == HELLO_RETRY_REQUEST_RANDOM {
        return None;
    }
    let length = cursor.u8()?;
    if cursor.take(length)? != session_id {
        return None;
    }
    let suite = Tls13CipherSuite::from_code(cursor.u16()?)?;
    cursor.take(1)?;
    let mut extensions = vector(&mut cursor)?;
    let (mut version, mut key_share) = (None, None);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut body = vector(&mut extensions)?;
        match kind {
            EXTENSION_SUPPORTED_VERSIONS => version = body.u16(),
            EXTENSION_KEY_SHARE => {
                let group = body.u16()?;
                let share = vector(&mut body)?.0;
                let end = message.len() - cursor.0.len() - extensions.0.len();
                key_share = Some((group, end - share.len()..end));
            }
            _ => {}
        }
    }
    let (group, range) = key_share?;
    (version == Some(0x0304)).then_some((suite, group, range))
}

/// The server's part of the handshake. The caller sends `output` and then waits for the client.
pub struct RealityFlight {
    pub output: Vec<u8>,
    kind: HelloKind,
    /// How many records in `output` follow the Finished.
    trailing: usize,
    handshake: Direction,
    /// The Finished message that the client must send.
    finished: Vec<u8>,
    received: Vec<u8>,
    application: Option<(Direction, Direction)>,
}

impl std::fmt::Debug for RealityFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityFlight").finish_non_exhaustive()
    }
}

impl RealityFlight {
    fn finish(&mut self, input: &mut BytesMut) -> Result<Option<(Direction, Direction)>> {
        loop {
            let Some((header, length, Some(_))) = Records(input).next() else {
                let oversized = input.len() > MAX_RECORD_PLAINTEXT + RECORD_OVERHEAD;
                return if oversized {
                    Err(handshake_failed("oversized record"))
                } else {
                    Ok(None)
                };
            };
            let mut body = input.split_to(length);
            body.advance(RECORD_HEADER_LEN);
            match header[0] {
                CONTENT_CHANGE_CIPHER_SPEC => continue,
                CONTENT_APPLICATION_DATA => {}
                CONTENT_ALERT => return Err(alert(&body)),
                _ => return Err(handshake_failed("unexpected record from the client")),
            }
            match self.handshake.open(&header, &mut body)? {
                CONTENT_HANDSHAKE => self.received.extend_from_slice(&body),
                CONTENT_ALERT => return Err(alert(&body)),
                _ => return Err(handshake_failed("unexpected data before the Finished")),
            }
            if self.received.len() > self.finished.len() {
                return Err(handshake_failed("unexpected message from the client"));
            }
            if let Some(message) = take_message(&mut self.received) {
                if !constant_time_eq(&message, &self.finished) {
                    return Err(handshake_failed("client Finished does not verify"));
                }
                return self
                    .application
                    .take()
                    .map(Some)
                    .ok_or_else(|| handshake_failed("the handshake has ended"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RealityConfiguration, TlsFingerprint};
    use crate::networking::protocols::tls::RealityClient;
    use crate::networking::protocols::tls::client_hello_builder::{
        build_raw_client_hello, wrap_in_tls_record,
    };

    const PRIVATE: [u8; 32] = [7; 32];

    fn server() -> RealityServer {
        RealityServer::new(&RealityServerConfiguration {
            target: "[::1]:443".into(),
            server_names: vec!["example.com".into()],
            private_key: base64::encode_url(&PRIVATE),
            short_ids: vec!["ab".into()],
        })
        .unwrap()
    }

    /// The ClientHello record and its session ID.
    fn client(short_id: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let key = x25519::generate_key_pair();
        let random = [3; 32];
        let mut hello = build_raw_client_hello(
            TlsFingerprint::DEFAULT,
            &random,
            &[0; 32],
            "example.com",
            &key.public_key,
            Some(&["h2".into()]),
            true,
            None,
        );
        let id = RealityClient::new(&RealityConfiguration {
            server_name: "example.com".into(),
            public_key: x25519::public_key_for(&PRIVATE).unwrap().to_vec(),
            short_id: short_id.into(),
            fingerprint: TlsFingerprint::DEFAULT,
        })
        .unwrap()
        .authenticate(&mut hello, &random, &key)
        .unwrap()
        .session_id;
        (wrap_in_tls_record(&hello), id)
    }

    fn server_hello(session_id: &[u8; 32], version: u8) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([5; 32]);
        body.push(32);
        body.extend(session_id);
        body.extend([0x13, 1, 0, 0, 46, 0, 51, 0, 36, 0, 29, 0, 32]);
        body.extend([9; 32]);
        body.extend([0, 43, 0, 2, 3, version]);
        let mut record = vec![22, 3, 3, 0, body.len() as u8 + 4, 2, 0, 0, body.len() as u8];
        record.extend(body);
        record.extend([20, 3, 3, 0, 1, 1]);
        record
    }

    fn sizes(data: &[u8]) -> Vec<usize> {
        Records(data).map(|(_, length, _)| length).collect()
    }

    #[test]
    fn flights_take_the_shape_of_the_target() {
        let (hello, id) = client(&[0xab]);
        let RealityHello::Client(client) = server().open(&hello) else {
            panic!()
        };
        assert_eq!(client.consumed, hello.len());
        for flight in [
            &[32, 2000, 286, 58][..],
            &[28, 2000, 286, 58, 200, 200],
            &[3000],
            &[420],
            &[3000, 99],
        ] {
            let mut data = server_hello(&id, 4);
            for &length in flight {
                data.extend([23, 3, 3]);
                data.extend((length as u16 - 5).to_be_bytes());
                data.resize(data.len() + length - 5, 1);
            }
            let answer = client.answer(&data).unwrap().unwrap();
            assert_eq!(sizes(&answer.output), sizes(&data));
            assert!(answer.output[..data.len()] != data[..]);
            // The header of a long record tells enough.
            let known = data.len() - flight.iter().sum::<usize>() + 5;
            for end in 0..known {
                assert!(client.answer(&data[..end]).unwrap().is_none());
            }
            assert_eq!(
                client.answer(&data[..known]).unwrap().is_some(),
                flight.len() < 4
            );
        }
        let mut plain = server_hello(&id, 4);
        plain.truncate(plain.len() - 6);
        for length in [32, 200, 100, 58] {
            plain.extend([23, 3, 3, 0, length - 5]);
            plain.resize(plain.len() + usize::from(length) - 5, 1);
        }
        assert!(client.answer(&plain).is_err());
        let mut plain = server_hello(&id, 4);
        plain.truncate(plain.len() - 6);
        plain.extend([23, 3, 3, 9, 0]);
        let answer = client.answer(&plain).unwrap().unwrap();
        assert_eq!(sizes(&answer.output), sizes(&plain));
        let mut small = server_hello(&id, 4);
        for length in [32, 100, 200, 58] {
            small.extend([23, 3, 3, 0, length - 5]);
            small.resize(small.len() + usize::from(length) - 5, 1);
        }
        for data in [
            small,
            server_hello(&id, 3),
            server_hello(&[1; 32], 4),
            vec![21, 3, 3, 0, 2, 2, 40],
        ] {
            assert!(client.answer(&data).is_err());
        }
    }

    #[test]
    fn only_clients_with_the_key_are_recognized() {
        let server = server();
        let (hello, _) = client(&[0xab]);
        for end in 0..hello.len() {
            assert!(matches!(
                server.open(&hello[..end]),
                RealityHello::Incomplete
            ));
        }
        // One message may span records.
        let mut parts = Vec::new();
        for part in hello[5..].chunks(100) {
            parts.extend([22, 3, 1, 0, part.len() as u8]);
            parts.extend(part);
        }
        assert!(matches!(server.open(&parts), RealityHello::Client(_)));
        let mut changed = hello.clone();
        *changed.last_mut().unwrap() ^= 1;
        let extra = [&hello[..], b"\x17\x03\x03"].concat();
        assert!(
            matches!(server.open(&extra), RealityHello::Client(client) if client.consumed == hello.len())
        );
        for data in [
            &changed[..],
            &client(&[0xac]).0,
            b"GET /",
            b"\x16\x03\x01\0\0",
        ] {
            assert!(matches!(server.open(data), RealityHello::Stranger));
        }
    }
}
