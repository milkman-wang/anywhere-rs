use bytes::{Bytes, BytesMut};

use super::client::{
    Cursor, RecordReader, alert, certificate_failed, handshake_failed, take_message,
};
use super::record_connection::{
    CONTENT_ALERT, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, RECORD_HEADER_LEN,
};
use super::tls12_key_derivation::{
    CLIENT_FINISHED_LABEL, MASTER_SECRET_LEN, SERVER_FINISHED_LABEL, Tls12CipherSuite,
    Tls12KeyExchange, extended_master_secret, finished_verify_data, key_block, master_secret,
};
use super::tls12_record::{RECORD_VERSION, Tls12Direction};
use crate::Result;
use crate::crypto::digest::constant_time_eq;
use crate::crypto::ecdh::{self, Curve};
use crate::crypto::signature::{
    ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384, ECDSA_SECP521R1_SHA512, ECDSA_SHA1,
    RSA_PKCS1_SHA1, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_RSAE_SHA256,
    RSA_PSS_RSAE_SHA384, RSA_PSS_RSAE_SHA512, verify_with_certificate,
};
use crate::crypto::{random, rsa, x25519};
use crate::networking::transport::{ByteTransport, Dialer};

const HANDSHAKE_CERTIFICATE: u8 = 0x0B;
const HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 0x0C;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 0x0E;
const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 0x10;
const HANDSHAKE_FINISHED: u8 = 0x14;
const EXTENSION_ENCRYPT_THEN_MAC: u16 = 0x0016;
const EXTENSION_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXTENSION_NEXT_PROTOCOL_NEGOTIATION: u16 = 0x3374;
const EXTENSION_CHANNEL_ID_OLD: u16 = 0x754F;
const EXTENSION_CHANNEL_ID: u16 = 0x7550;
const EXTENSION_RENEGOTIATION_INFO: u16 = 0xFF01;
const VERSION_TLS12: u16 = 0x0303;
const VERSION_TLS13: u16 = 0x0304;
const CURVE_TYPE_NAMED: usize = 0x03;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_X25519: u16 = 0x001D;
const DOWNGRADE_MARKER: &[u8; 7] = b"DOWNGRD";
const RANDOM_LEN: usize = 32;
const PRE_MASTER_SECRET_LEN: usize = 48;
const SERVER_KEY_EXCHANGE_SCHEMES: [u16; 11] = [
    RSA_PKCS1_SHA1,
    ECDSA_SHA1,
    RSA_PKCS1_SHA256,
    ECDSA_SECP256R1_SHA256,
    RSA_PKCS1_SHA384,
    ECDSA_SECP384R1_SHA384,
    RSA_PKCS1_SHA512,
    ECDSA_SECP521R1_SHA512,
    RSA_PSS_RSAE_SHA256,
    RSA_PSS_RSAE_SHA384,
    RSA_PSS_RSAE_SHA512,
];

pub(super) struct Tls12Established {
    pub(super) suite: Tls12CipherSuite,
    pub(super) egress: Tls12Direction,
    pub(super) ingress: Tls12Direction,
    pub(super) received: BytesMut,
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(kind);
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(body);
    message
}

struct ClientOffer {
    random: [u8; RANDOM_LEN],
    cipher_suites: Vec<u16>,
    extensions: Vec<u16>,
    offers_tls13: bool,
}

impl ClientOffer {
    fn parse(client_hello: &[u8]) -> Option<Self> {
        let mut cursor = Cursor(client_hello.get(4..)?);
        cursor.take(2)?;
        let random = cursor.take(RANDOM_LEN)?.try_into().ok()?;
        let session_id_len = cursor.u8()?;
        cursor.take(session_id_len)?;
        let cipher_suites_len = usize::from(cursor.u16()?);
        let mut suites = Cursor(cursor.take(cipher_suites_len)?);
        let mut cipher_suites = Vec::new();
        while let Some(code) = suites.u16() {
            cipher_suites.push(code);
        }
        let compression_len = cursor.u8()?;
        cursor.take(compression_len)?;
        let mut offer = Self {
            random,
            cipher_suites,
            extensions: Vec::new(),
            offers_tls13: false,
        };
        if cursor.is_empty() {
            return Some(offer);
        }
        let extensions_len = usize::from(cursor.u16()?);
        let mut extensions = Cursor(cursor.take(extensions_len)?);
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let length = usize::from(extensions.u16()?);
            let mut data = Cursor(extensions.take(length)?);
            offer.extensions.push(kind);
            if kind == EXTENSION_SUPPORTED_VERSIONS {
                let list_len = data.u8()?;
                let mut versions = Cursor(data.take(list_len)?);
                while let Some(version) = versions.u16() {
                    offer.offers_tls13 |= version == VERSION_TLS13;
                }
            }
        }
        Some(offer)
    }
}

struct ServerChoice {
    random: [u8; RANDOM_LEN],
    suite: Tls12CipherSuite,
    extended_master_secret: bool,
}

impl ServerChoice {
    fn parse(server_hello: &[u8], offer: &ClientOffer) -> Result<Self> {
        Self::read(server_hello, offer)
            .ok_or_else(|| handshake_failed("failed to parse ServerHello"))?
    }

    fn read(server_hello: &[u8], offer: &ClientOffer) -> Option<Result<Self>> {
        let mut cursor = Cursor(server_hello.get(4..)?);
        let version = cursor.u16()?;
        let random: [u8; RANDOM_LEN] = cursor.take(RANDOM_LEN)?.try_into().ok()?;
        let session_id_len = cursor.u8()?;
        cursor.take(session_id_len)?;
        let code = cursor.u16()?;
        let compression = cursor.u8()?;
        if version != VERSION_TLS12 {
            return Some(Err(handshake_failed(format!(
                "server selected unsupported TLS version 0x{version:x}"
            ))));
        }
        let (marker, downgraded_to) = random[RANDOM_LEN - 8..].split_at(7);
        if offer.offers_tls13 && marker == DOWNGRADE_MARKER && downgraded_to[0] <= 1 {
            return Some(Err(handshake_failed("TLS 1.3 downgrade detected")));
        }
        if compression != 0 {
            return Some(Err(handshake_failed(format!(
                "server chose compression method {compression}"
            ))));
        }
        let Some(suite) =
            Tls12CipherSuite::from_code(code).filter(|_| offer.cipher_suites.contains(&code))
        else {
            return Some(Err(handshake_failed(format!(
                "server chose cipher suite 0x{code:04x}"
            ))));
        };
        let mut choice = Self {
            random,
            suite,
            extended_master_secret: false,
        };
        if cursor.is_empty() {
            return Some(Ok(choice));
        }
        let extensions_len = usize::from(cursor.u16()?);
        let mut extensions = Cursor(cursor.take(extensions_len)?);
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let length = usize::from(extensions.u16()?);
            let data = extensions.take(length)?;
            match kind {
                EXTENSION_EXTENDED_MASTER_SECRET if offer.extensions.contains(&kind) => {
                    choice.extended_master_secret = true;
                }
                EXTENSION_RENEGOTIATION_INFO if data == [0] => {}
                EXTENSION_EXTENDED_MASTER_SECRET
                | EXTENSION_RENEGOTIATION_INFO
                | EXTENSION_SUPPORTED_VERSIONS
                | EXTENSION_ENCRYPT_THEN_MAC
                | EXTENSION_NEXT_PROTOCOL_NEGOTIATION
                | EXTENSION_CHANNEL_ID_OLD
                | EXTENSION_CHANNEL_ID => {
                    return Some(Err(handshake_failed(format!(
                        "ServerHello extension 0x{kind:04x} cannot be accepted"
                    ))));
                }
                _ => {}
            }
        }
        Some(Ok(choice))
    }
}

fn parse_certificate_list(body: &[u8]) -> Vec<Vec<u8>> {
    fn read(body: &[u8], certificates: &mut Vec<Vec<u8>>) -> Option<()> {
        let mut cursor = Cursor(body);
        let list_len = cursor.u24()?;
        let mut list = Cursor(cursor.take(list_len.min(cursor.0.len()))?);
        while !list.is_empty() {
            let certificate_len = list.u24()?;
            let certificate = list.take(certificate_len)?;
            if boring::x509::X509::from_der(certificate).is_ok() {
                certificates.push(certificate.to_vec());
            }
        }
        Some(())
    }

    let mut certificates = Vec::new();
    read(body, &mut certificates);
    certificates
}

struct ServerFlight {
    certificates: Vec<Vec<u8>>,
    key_exchange: Option<Vec<u8>>,
}

async fn read_server_flight<T: ByteTransport>(
    reader: &mut RecordReader<'_, T>,
    mut messages: Vec<u8>,
    transcript: &mut Vec<u8>,
) -> Result<ServerFlight> {
    let mut flight = ServerFlight {
        certificates: Vec::new(),
        key_exchange: None,
    };
    loop {
        while let Some(message) = take_message(&mut messages) {
            transcript.extend_from_slice(&message);
            let body = &message[4..];
            match message[0] {
                HANDSHAKE_CERTIFICATE => flight.certificates = parse_certificate_list(body),
                HANDSHAKE_SERVER_KEY_EXCHANGE => flight.key_exchange = Some(body.to_vec()),
                HANDSHAKE_SERVER_HELLO_DONE => return Ok(flight),
                _ => {}
            }
        }

        let record = reader.next().await?;
        let body = &record[RECORD_HEADER_LEN..];
        match record[0] {
            CONTENT_HANDSHAKE => messages.extend_from_slice(body),
            CONTENT_ALERT => return Err(alert(body)),
            _ => {}
        }
    }
}

struct ServerKeyExchange<'a> {
    group: u16,
    public_key: &'a [u8],
    parameters: &'a [u8],
    signature: &'a [u8],
}

impl<'a> ServerKeyExchange<'a> {
    fn parse(body: &'a [u8]) -> Result<Self> {
        let mut cursor = Cursor(body);
        let mut read = || Some((cursor.u8()?, cursor.u16()?, cursor.u8()?));
        let Some((curve_type, group, public_key_len)) = read() else {
            return Err(handshake_failed("ServerKeyExchange too short"));
        };
        if curve_type != CURVE_TYPE_NAMED {
            return Err(handshake_failed(format!(
                "unsupported curve type {curve_type}"
            )));
        }
        let public_key = cursor
            .take(public_key_len)
            .ok_or_else(|| handshake_failed("ServerKeyExchange public key truncated"))?;
        Ok(Self {
            group,
            public_key,
            parameters: &body[..body.len() - cursor.0.len()],
            signature: cursor.0,
        })
    }

    fn verify(&self, client_random: &[u8], server_random: &[u8], certificate: &[u8]) -> Result<()> {
        let mut cursor = Cursor(self.signature);
        let Some((algorithm, signature_len)) = cursor.u16().zip(cursor.u16()) else {
            return Err(handshake_failed("ServerKeyExchange missing signature"));
        };
        let signature = cursor
            .take(usize::from(signature_len))
            .ok_or_else(|| handshake_failed("ServerKeyExchange signature truncated"))?;
        if !SERVER_KEY_EXCHANGE_SCHEMES.contains(&algorithm) {
            return Err(certificate_failed(format!(
                "ServerKeyExchange uses signature scheme 0x{algorithm:04x}"
            )));
        }
        let content = [client_random, server_random, self.parameters].concat();
        if !verify_with_certificate(certificate, algorithm, &content, signature) {
            return Err(certificate_failed(
                "ServerKeyExchange signature verification failed (Signature verification failed)",
            ));
        }
        Ok(())
    }

    fn agree(&self, key_pair: &x25519::KeyPair) -> Result<KeyExchange> {
        let failed = |_| handshake_failed("key agreement failed");
        let (pre_master_secret, public_key) = match self.group {
            GROUP_X25519 => {
                let server_key: [u8; x25519::KEY_LEN] = self
                    .public_key
                    .try_into()
                    .map_err(|_| handshake_failed("server key share has the wrong length"))?;
                let shared =
                    x25519::key_agreement(&key_pair.private_key, &server_key).map_err(failed)?;
                (shared.to_vec(), key_pair.public_key.to_vec())
            }
            GROUP_SECP256R1 | GROUP_SECP384R1 => {
                let curve = if self.group == GROUP_SECP256R1 {
                    Curve::P256
                } else {
                    Curve::P384
                };
                if self.public_key.len() != curve.public_key_len() || self.public_key[0] != 0x04 {
                    return Err(handshake_failed(format!(
                        "ServerKeyExchange point is not an uncompressed {}-bit point",
                        8 * curve.field_len()
                    )));
                }
                let pair = ecdh::KeyPair::generate(curve).map_err(failed)?;
                let shared = pair.key_agreement(self.public_key).map_err(failed)?;
                (shared, pair.public_key().to_vec())
            }
            other => {
                return Err(handshake_failed(format!(
                    "unsupported ECDHE curve 0x{other:04x}"
                )));
            }
        };
        let mut body = Vec::with_capacity(1 + public_key.len());
        body.push(public_key.len() as u8);
        body.extend_from_slice(&public_key);
        Ok(KeyExchange {
            pre_master_secret,
            body,
        })
    }
}

struct KeyExchange {
    pre_master_secret: Vec<u8>,
    body: Vec<u8>,
}

fn rsa_key_exchange(certificates: &[Vec<u8>]) -> Result<KeyExchange> {
    let certificate = certificates
        .first()
        .ok_or_else(|| handshake_failed("no server certificate for RSA key exchange"))?;
    let mut pre_master_secret = random::bytes(PRE_MASTER_SECRET_LEN);
    pre_master_secret[..2].copy_from_slice(&RECORD_VERSION);
    let encrypted = rsa::encrypt_to_certificate(certificate, &pre_master_secret)
        .map_err(|_| handshake_failed("RSA key exchange failed (RSA encryption failed)"))?;
    let mut body = Vec::with_capacity(2 + encrypted.len());
    body.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
    body.extend_from_slice(&encrypted);
    Ok(KeyExchange {
        pre_master_secret,
        body,
    })
}

fn exchange_keys(
    offer: &ClientOffer,
    choice: &ServerChoice,
    flight: &ServerFlight,
    key_pair: &x25519::KeyPair,
    verify: bool,
) -> Result<KeyExchange> {
    match (flight.key_exchange.as_deref(), choice.suite.key_exchange()) {
        (Some(body), _) => {
            let exchange = ServerKeyExchange::parse(body)?;
            if verify {
                let certificate = flight.certificates.first().ok_or_else(|| {
                    handshake_failed("no server certificate for ServerKeyExchange verification")
                })?;
                exchange.verify(&offer.random, &choice.random, certificate)?;
            }
            exchange.agree(key_pair)
        }
        (None, Tls12KeyExchange::Rsa) => rsa_key_exchange(&flight.certificates),
        (None, Tls12KeyExchange::Ecdhe) => Err(handshake_failed(
            "ECDHE cipher suite without ServerKeyExchange",
        )),
    }
}

async fn read_server_finished<T: ByteTransport>(
    reader: &mut RecordReader<'_, T>,
    ingress: &mut Tls12Direction,
    transcript: &mut Vec<u8>,
    suite: Tls12CipherSuite,
    master: &[u8; MASTER_SECRET_LEN],
) -> Result<()> {
    let mut messages = Vec::new();
    let mut protected = false;
    loop {
        while let Some(message) = take_message(&mut messages) {
            if !protected {
                transcript.extend_from_slice(&message);
                continue;
            }
            if message[0] != HANDSHAKE_FINISHED {
                return Err(handshake_failed(format!(
                    "expected the server Finished, got handshake message {}",
                    message[0]
                )));
            }
            let expected = finished_verify_data(
                suite.prf_hash(),
                master,
                SERVER_FINISHED_LABEL,
                &suite.transcript_hash(transcript),
            );
            if !constant_time_eq(&message[4..], &expected) {
                return Err(handshake_failed("server Finished verification failed"));
            }
            if !messages.is_empty() {
                return Err(handshake_failed("data follows the server Finished"));
            }
            return Ok(());
        }

        let mut record = reader.next().await?;
        let (header, body) = record.split_at(RECORD_HEADER_LEN);
        match (header[0], protected) {
            (CONTENT_HANDSHAKE, false) => messages.extend_from_slice(body),
            (CONTENT_ALERT, false) => return Err(alert(body)),
            (CONTENT_CHANGE_CIPHER_SPEC, false) => {
                if !messages.is_empty() {
                    return Err(handshake_failed(
                        "ChangeCipherSpec splits a handshake message",
                    ));
                }
                protected = true;
            }
            (CONTENT_HANDSHAKE | CONTENT_ALERT, true) => {
                let header = record.split_to(RECORD_HEADER_LEN);
                let mut opened = record;
                ingress
                    .open(&header, &mut opened)
                    .map_err(|_| handshake_failed("record decryption failed"))?;
                if header[0] == CONTENT_ALERT {
                    return Err(alert(&opened));
                }
                messages.extend_from_slice(&opened);
            }
            (other, _) => {
                return Err(handshake_failed(format!(
                    "unexpected content type {other} before the server Finished"
                )));
            }
        }
    }
}

pub(super) async fn perform<T: ByteTransport>(
    mut reader: RecordReader<'_, T>,
    client_hello: Vec<u8>,
    server_hello: &[u8],
    messages: Vec<u8>,
    key_pair: &x25519::KeyPair,
    verification: Option<(&Dialer, &str)>,
) -> Result<Tls12Established> {
    let offer = ClientOffer::parse(&client_hello)
        .ok_or_else(|| handshake_failed("malformed ClientHello"))?;
    let choice = ServerChoice::parse(server_hello, &offer)?;
    let suite = choice.suite;
    let hash = suite.prf_hash();
    let mut transcript = client_hello;
    transcript.extend_from_slice(server_hello);
    reader.closed = "connection closed before the TLS 1.2 handshake completed";
    let flight = read_server_flight(&mut reader, messages, &mut transcript).await?;

    if let Some((dialer, server_name)) = verification {
        if flight.certificates.is_empty() {
            return Err(certificate_failed("no server certificates received"));
        }
        dialer
            .verify_certificate_chain(&flight.certificates, server_name)
            .map_err(certificate_failed)?;
    }
    let exchange = exchange_keys(&offer, &choice, &flight, key_pair, verification.is_some())?;
    let client_key_exchange = handshake_message(HANDSHAKE_CLIENT_KEY_EXCHANGE, &exchange.body);
    transcript.extend_from_slice(&client_key_exchange);

    let master = if choice.extended_master_secret {
        extended_master_secret(
            hash,
            &exchange.pre_master_secret,
            &suite.transcript_hash(&transcript),
        )
    } else {
        master_secret(
            hash,
            &exchange.pre_master_secret,
            &offer.random,
            &choice.random,
        )
    };
    let keys = key_block(suite, &master, &offer.random, &choice.random);
    let mut egress = Tls12Direction::new(
        suite,
        &keys.client_key,
        &keys.client_iv,
        &keys.client_mac_key,
    )?;
    let mut ingress = Tls12Direction::new(
        suite,
        &keys.server_key,
        &keys.server_iv,
        &keys.server_mac_key,
    )?;

    let verify_data = finished_verify_data(
        hash,
        &master,
        CLIENT_FINISHED_LABEL,
        &suite.transcript_hash(&transcript),
    );
    let finished = handshake_message(HANDSHAKE_FINISHED, &verify_data);
    transcript.extend_from_slice(&finished);

    let [version_major, version_minor] = RECORD_VERSION;
    let mut flight = vec![CONTENT_HANDSHAKE, version_major, version_minor];
    flight.extend_from_slice(&(client_key_exchange.len() as u16).to_be_bytes());
    flight.extend_from_slice(&client_key_exchange);
    flight.extend_from_slice(&[
        CONTENT_CHANGE_CIPHER_SPEC,
        version_major,
        version_minor,
        0x00,
        0x01,
        0x01,
    ]);
    egress.seal(&finished, CONTENT_HANDSHAKE, &mut flight)?;
    reader.transport.send(Bytes::from(flight)).await?;

    reader.closed = "connection closed before server Finished";
    read_server_finished(&mut reader, &mut ingress, &mut transcript, suite, &master).await?;

    Ok(Tls12Established {
        suite,
        egress,
        ingress,
        received: reader.buffer,
    })
}
