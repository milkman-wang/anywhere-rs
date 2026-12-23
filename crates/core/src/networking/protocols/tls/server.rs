//! Server side of TLS 1.3. BoringSSL runs the handshake. The record layer then moves to our
//! code, which works in place, keeps the directions apart and can stop at a record boundary.
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::pkey::PKey;
use boring::ssl::{
    AlpnError, HandshakeError, MidHandshakeSslStream, Ssl, SslContext, SslContextBuilder,
    SslMethod, SslOptions, SslSessionCacheMode, SslStream, SslVersion, select_next_proto,
};
use boring::x509::X509;
use bytes::{Buf, Bytes, BytesMut};

use super::key_derivation::Tls13CipherSuite;
use super::record_connection::{
    ALERT_CLOSE_NOTIFY, CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE, Direction,
    HANDSHAKE_KEY_UPDATE, Ingress, MAX_RECORD_PLAINTEXT, Progress, RECORD_HEADER_LEN,
};
use crate::crypto::aead::TAG_LEN;
use crate::networking::transport::{MAX_RECEIVE_LEN, record_read_limit};
use crate::utilities::hex;
use crate::{AnywhereError, Error, Result, TlsError};

/// A full record: header, payload, content type and tag.
pub const TLS_RECORD_LEN: usize = RECORD_HEADER_LEN + MAX_RECORD_PLAINTEXT + 1 + TAG_LEN;
pub const TLS_PAYLOAD_LEN: usize = MAX_RECORD_PLAINTEXT;
const CLIENT_SECRET: &str = "CLIENT_TRAFFIC_SECRET_0";
const SERVER_SECRET: &str = "SERVER_TRAFFIC_SECRET_0";

type Secrets = Arc<Mutex<[Vec<u8>; 2]>>;

fn failed(detail: impl ToString) -> Error {
    AnywhereError::Tls(TlsError::HandshakeFailed {
        detail: detail.to_string(),
    })
    .into()
}

pub struct TlsServer {
    context: SslContext,
    secrets: Index<Ssl, Secrets>,
}

impl std::fmt::Debug for TlsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServer").finish_non_exhaustive()
    }
}

/// Takes a PEM chain with the leaf first and its PEM key.
pub(crate) fn server_context(
    certificates: &[u8],
    key: &[u8],
    alpn: &[String],
) -> Result<SslContextBuilder> {
    let mut protocols = Vec::new();
    for protocol in alpn {
        let length = u8::try_from(protocol.len())
            .ok()
            .filter(|length| *length != 0)
            .ok_or_else(|| failed("invalid ALPN protocol"))?;
        protocols.push(length);
        protocols.extend_from_slice(protocol.as_bytes());
    }
    let mut chain = X509::stack_from_pem(certificates)
        .map_err(|error| failed(format!("certificate: {error}")))?
        .into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| failed("the certificate file has no certificate"))?;
    let key = PKey::private_key_from_pem(key).map_err(|error| failed(format!("key: {error}")))?;
    let build = || -> std::result::Result<_, ErrorStack> {
        let mut builder = SslContext::builder(SslMethod::tls())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        // A ticket would use the first sequence number of the application keys.
        builder.set_options(SslOptions::NO_TICKET);
        builder.set_certificate(&leaf)?;
        for certificate in chain {
            builder.add_extra_chain_cert(certificate)?;
        }
        builder.set_private_key(&key)?;
        builder.check_private_key()?;
        if !protocols.is_empty() {
            builder.set_alpn_select_callback(move |_, offered| {
                // Continue without ALPN when nothing matches.
                select_server_protocol(&protocols, offered).ok_or(AlpnError::NOACK)
            });
        }
        Ok(builder)
    };
    build().map_err(failed)
}

impl TlsServer {
    /// Takes a PEM chain with the leaf first and its PEM key.
    pub fn new(certificates: &[u8], key: &[u8], alpn: &[String]) -> Result<Self> {
        let mut builder = server_context(certificates, key, alpn)?;
        let secrets = Ssl::new_ex_index::<Secrets>().map_err(failed)?;
        builder.set_keylog_callback(move |ssl, line| {
            let mut fields = line.split(' ');
            let side = match fields.next() {
                Some(CLIENT_SECRET) => 0,
                Some(SERVER_SECRET) => 1,
                _ => return,
            };
            if let Some(store) = ssl.ex_data(secrets)
                && let Some(secret) = fields.nth(1).and_then(hex::decode)
            {
                store.lock().unwrap_or_else(PoisonError::into_inner)[side] = secret;
            }
        });
        Ok(Self {
            context: builder.build(),
            secrets,
        })
    }

    pub fn handshake(&self) -> Result<TlsServerHandshake> {
        let mut ssl = Ssl::new(&self.context).map_err(failed)?;
        let secrets = Secrets::default();
        ssl.set_ex_data(self.secrets, secrets.clone());
        Ok(TlsServerHandshake {
            stream: Some(ssl.setup_accept(Pipe::default())),
            input: BytesMut::new(),
            output: Vec::new(),
            secrets,
        })
    }
}

fn select_server_protocol<'a>(preferred: &[u8], offered: &'a [u8]) -> Option<&'a [u8]> {
    let chosen = select_next_proto(preferred, offered)?;
    // The result must borrow from the client's list.
    let mut rest = offered;
    while let Some((&length, tail)) = rest.split_first() {
        let (name, tail) = tail.split_at_checked(usize::from(length))?;
        if name == chosen {
            return Some(name);
        }
        rest = tail;
    }
    None
}

#[derive(Default)]
struct Pipe {
    input: BytesMut,
    output: Vec<u8>,
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let count = buffer.len().min(self.input.len());
        self.input.copy_to_slice(&mut buffer[..count]);
        Ok(count)
    }
}

impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A handshake without I/O. The caller appends to `input`, calls `advance` and sends `output`,
/// also after an error.
pub struct TlsServerHandshake {
    stream: Option<MidHandshakeSslStream<Pipe>>,
    pub input: BytesMut,
    pub output: Vec<u8>,
    secrets: Secrets,
}

impl std::fmt::Debug for TlsServerHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerHandshake").finish_non_exhaustive()
    }
}

impl TlsServerHandshake {
    pub fn advance(&mut self) -> Result<Option<(TlsServerReader, TlsServerWriter)>> {
        let mut stream = self
            .stream
            .take()
            .ok_or_else(|| failed("the handshake has ended"))?;
        let pipe = stream.get_mut();
        if pipe.input.is_empty() {
            pipe.input = std::mem::take(&mut self.input);
        } else {
            pipe.input.unsplit(std::mem::take(&mut self.input));
        }
        match stream.handshake() {
            Ok(mut stream) => {
                self.output.append(&mut stream.get_mut().output);
                self.finish(stream).map(Some)
            }
            Err(HandshakeError::WouldBlock(mut stream)) => {
                self.output.append(&mut stream.get_mut().output);
                self.stream = Some(stream);
                Ok(None)
            }
            Err(HandshakeError::Failure(mut stream)) => {
                self.output.append(&mut stream.get_mut().output);
                Err(failed(stream.error()))
            }
            Err(HandshakeError::SetupFailure(error)) => Err(failed(error)),
        }
    }

    fn finish(
        &mut self,
        mut stream: SslStream<Pipe>,
    ) -> Result<(TlsServerReader, TlsServerWriter)> {
        let suite = stream
            .ssl()
            .current_cipher()
            .and_then(|cipher| Tls13CipherSuite::from_code(cipher.protocol_id()))
            .ok_or_else(|| failed("unexpected cipher suite"))?;
        let [client, server] =
            std::mem::take(&mut *self.secrets.lock().unwrap_or_else(PoisonError::into_inner));
        if client.is_empty() || server.is_empty() {
            return Err(failed("missing traffic secrets"));
        }
        // BoringSSL reads one record at a time, so the rest belongs to the application.
        let received = std::mem::take(&mut stream.get_mut().input);
        Ok(split(
            Direction::new(suite, client)?,
            Direction::new(suite, server)?,
            received,
        ))
    }
}

/// The two halves of a connection after its handshake.
pub(super) fn split(
    client: Direction,
    server: Direction,
    received: BytesMut,
) -> (TlsServerReader, TlsServerWriter) {
    let update = Arc::new(AtomicBool::new(false));
    let reader = TlsServerReader {
        ingress: Ingress::tls13(client, received),
        update: update.clone(),
        needed: RECORD_HEADER_LEN,
    };
    let writer = TlsServerWriter {
        direction: server,
        update,
        open: None,
    };
    (reader, writer)
}

pub struct TlsServerReader {
    ingress: Ingress,
    update: Arc<AtomicBool>,
    needed: usize,
}

impl std::fmt::Debug for TlsServerReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerReader").finish_non_exhaustive()
    }
}

impl TlsServerReader {
    /// The next payload in the received data, decrypted in place.
    pub fn next_payload(&mut self) -> Result<Option<Bytes>> {
        Ok(match self.ingress.process(&self.update)? {
            Progress::Data(data) => Some(data),
            Progress::NeedMore(needed) => {
                self.needed = needed;
                None
            }
            Progress::Closed => None,
        })
    }

    /// The client has ended its direction.
    pub fn closed(&self) -> bool {
        self.ingress.closed
    }

    pub fn at_boundary(&self) -> bool {
        self.ingress.buffer.is_empty()
    }

    /// The buffer for the next read and the most it should take.
    pub fn reserve(&mut self) -> (&mut BytesMut, usize) {
        let reserve = MAX_RECEIVE_LEN - 6 * TLS_RECORD_LEN;
        let limit = record_read_limit(&mut self.ingress.buffer, self.needed, reserve);
        (&mut self.ingress.buffer, limit)
    }

    /// Received bytes after the last decrypted record, for protocols that leave TLS.
    pub fn raw(&mut self) -> &mut BytesMut {
        &mut self.ingress.buffer
    }
}

pub struct TlsServerWriter {
    direction: Direction,
    update: Arc<AtomicBool>,
    /// Where the record under construction starts in the output.
    open: Option<usize>,
}

impl std::fmt::Debug for TlsServerWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerWriter").finish_non_exhaustive()
    }
}

impl TlsServerWriter {
    /// Appends data to the current record and seals each record that fills up.
    /// `flush` must follow before the output is sent.
    pub fn append(&mut self, mut data: &[u8], output: &mut Vec<u8>) -> Result<()> {
        while !data.is_empty() {
            let start = match self.open {
                Some(start) => start,
                None => {
                    self.answer_key_update(output)?;
                    let start = output.len();
                    output.extend_from_slice(&[0; RECORD_HEADER_LEN]);
                    *self.open.insert(start)
                }
            };
            let room = MAX_RECORD_PLAINTEXT - (output.len() - start - RECORD_HEADER_LEN);
            let (content, rest) = data.split_at(room.min(data.len()));
            output.extend_from_slice(content);
            data = rest;
            if content.len() == room {
                self.flush(output)?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self, output: &mut Vec<u8>) -> Result<()> {
        if let Some(start) = self.open.take() {
            output.extend_from_slice(&[0; 1 + TAG_LEN]);
            self.seal_record(&mut output[start..])?;
        }
        Ok(())
    }

    /// Completes a record around its payload. The slice includes the header, content type
    /// and tag.
    pub fn seal_record(&mut self, record: &mut [u8]) -> Result<()> {
        self.direction.seal_record(record, CONTENT_APPLICATION_DATA)
    }

    /// Must run between records.
    pub fn answer_key_update(&mut self, output: &mut Vec<u8>) -> Result<()> {
        if self.update.swap(false, Ordering::Relaxed) {
            self.direction.seal(
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                CONTENT_HANDSHAKE,
                output,
            )?;
            self.direction.rekey()?;
        }
        Ok(())
    }

    pub fn close(&mut self, output: &mut Vec<u8>) -> Result<()> {
        self.flush(output)?;
        self.direction
            .seal(&[1, ALERT_CLOSE_NOTIFY], CONTENT_ALERT, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_any_fragmentation_and_key_updates() {
        let suite = Tls13CipherSuite::Aes128GcmSha256;
        let direction = |byte| Direction::new(suite, vec![byte; 32]).unwrap();
        let update = Arc::new(AtomicBool::new(false));
        let mut reader = TlsServerReader {
            ingress: Ingress::tls13(direction(1), BytesMut::new()),
            update: update.clone(),
            needed: RECORD_HEADER_LEN,
        };
        let mut writer = TlsServerWriter {
            direction: direction(2),
            update,
            open: None,
        };
        let mut client = direction(1);
        let mut wire = Vec::new();
        client
            .seal(b"before", CONTENT_APPLICATION_DATA, &mut wire)
            .unwrap();
        client
            .seal(
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1],
                CONTENT_HANDSHAKE,
                &mut wire,
            )
            .unwrap();
        client.rekey().unwrap();
        client
            .seal(b"after", CONTENT_APPLICATION_DATA, &mut wire)
            .unwrap();
        client
            .seal(&[1, ALERT_CLOSE_NOTIFY], CONTENT_ALERT, &mut wire)
            .unwrap();
        let mut received = Vec::new();
        for byte in wire {
            assert!(!reader.closed());
            let (buffer, limit) = reader.reserve();
            assert!(limit != 0);
            buffer.extend_from_slice(&[byte]);
            while let Some(data) = reader.next_payload().unwrap() {
                received.extend_from_slice(&data);
            }
        }
        assert_eq!(received, b"beforeafter");
        assert!(reader.closed() && reader.at_boundary());

        let data: Vec<_> = (0..40_000).map(|i| i as u8).collect();
        let mut output = Vec::new();
        for part in data.chunks(7001) {
            writer.append(part, &mut output).unwrap();
        }
        writer.close(&mut output).unwrap();
        let mut peer = Ingress::tls13(direction(2), BytesMut::from(&output[..]));
        let requested = AtomicBool::new(false);
        let mut received = Vec::new();
        let mut records = 0;
        while let Progress::Data(data) = peer.process(&requested).unwrap() {
            received.extend_from_slice(&data);
            records += 1;
        }
        assert!(received == data && records == 3 && peer.closed);
        assert!(!requested.load(Ordering::Relaxed));
    }
}
