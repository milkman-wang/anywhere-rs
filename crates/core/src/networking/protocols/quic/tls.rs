use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anywhere_quic::{
    CipherSuite, EncryptionLevel, HandshakeAction, TlsAlert, TlsError, TlsProvider,
};
use boring::mlkem::{Algorithm, MlKemPrivateKey, MlKemPublicKey};
use boring::pkey::{PKey, Public};
use boring::x509::X509;

use super::QuicConfig;
use crate::LogScope;
use crate::crypto::digest::constant_time_eq;
use crate::crypto::ecdh::{self, Curve};
use crate::crypto::signature::{self, ED25519};
use crate::crypto::{CryptoError, random, x25519};
use crate::networking::protocols::tls::client_hello_builder::{
    QUIC_SIGNATURE_ALGORITHMS, build_quic_client_hello,
};
use crate::networking::protocols::tls::key_derivation::{
    HELLO_RETRY_REQUEST_RANDOM, Tls13CipherSuite, binder_key, derive_application_secrets,
    derive_resumed_handshake_secrets, export_keying_material, finished_verify_data,
    resumption_master_secret, resumption_psk,
};
use crate::utilities::log_buffer;

const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;

const EXTENSION_ALPN: u16 = 0x0010;
const EXTENSION_PRE_SHARED_KEY: u16 = 0x0029;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXTENSION_KEY_SHARE: u16 = 0x0033;
const EXTENSION_TRANSPORT_PARAMETERS: u16 = 0x0039;

const GROUP_X25519: u16 = 0x001D;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_X25519_MLKEM768: u16 = 0x11EC;

const MAX_MESSAGE_LEN: usize = 0xFFFF;
const MAX_TICKET_LIFETIME: u32 = 604_800;
const MAX_TICKETS: usize = 64;
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Default)]
pub(super) struct HandshakeInfo {
    pub alpn: OnceLock<String>,
    pub resumed: AtomicBool,
    pub tickets_received: AtomicU32,
}

#[derive(Clone)]
struct SessionTicket {
    ticket: Vec<u8>,
    psk: Vec<u8>,
    suite: Tls13CipherSuite,
    issued: Instant,
    lifetime: u32,
    age_add: u32,
    issued_insecure: bool,
    revision: u64,
}

impl SessionTicket {
    fn is_fresh(&self, now: Instant) -> bool {
        now.duration_since(self.issued) < Duration::from_secs(self.lifetime.into())
    }

    fn extension(&self, now: Instant) -> Vec<u8> {
        let age = u32::try_from(now.duration_since(self.issued).as_millis()).unwrap_or(u32::MAX);
        let binder_len = self.suite.hash().output_len();
        let mut identities = Vec::with_capacity(self.ticket.len() + 6);
        put_u16(&mut identities, self.ticket.len());
        identities.extend_from_slice(&self.ticket);
        identities.extend_from_slice(&age.wrapping_add(self.age_add).to_be_bytes());
        let mut payload = Vec::with_capacity(identities.len() + binder_len + 5);
        put_u16(&mut payload, identities.len());
        payload.extend_from_slice(&identities);
        put_u16(&mut payload, binder_len + 1);
        payload.push(binder_len as u8);
        payload.resize(payload.len() + binder_len, 0);
        let mut extension = Vec::with_capacity(payload.len() + 4);
        extension.extend_from_slice(&EXTENSION_PRE_SHARED_KEY.to_be_bytes());
        put_u16(&mut extension, payload.len());
        extension.extend_from_slice(&payload);
        extension
    }
}

#[derive(Default)]
pub(crate) struct SessionCache(Mutex<HashMap<String, SessionTicket>>);

impl SessionCache {
    fn tickets(&self) -> MutexGuard<'_, HashMap<String, SessionTicket>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lookup(&self, key: &str) -> Option<SessionTicket> {
        self.tickets().get(key).cloned()
    }

    fn store(&self, key: String, ticket: SessionTicket) {
        let mut tickets = self.tickets();
        tickets.insert(key, ticket);
        if tickets.len() <= MAX_TICKETS {
            return;
        }
        let now = Instant::now();
        tickets.retain(|_, ticket| ticket.is_fresh(now));
        while tickets.len() > MAX_TICKETS {
            let Some(oldest) = tickets
                .iter()
                .min_by_key(|(_, ticket)| ticket.issued)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            tickets.remove(&oldest);
        }
    }

    fn invalidate(&self, key: &str) {
        self.tickets().remove(key);
    }

    pub(crate) fn clear(&self) {
        self.tickets().clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Initial,
    ClientHelloSent,
    ServerHelloReceived,
    Completed,
}

struct HandshakeKeys {
    suite: Tls13CipherSuite,
    handshake_secret: Vec<u8>,
    client_secret: Vec<u8>,
    server_secret: Vec<u8>,
}

struct CertificateVerify {
    transcript_len: usize,
    algorithm: u16,
    signature: Vec<u8>,
}

pub(super) struct QuicTls {
    server_name: String,
    alpn: Vec<String>,
    pin: Option<[u8; 32]>,
    allow_insecure: bool,
    resumption: bool,
    revision: u64,
    sessions: Arc<SessionCache>,
    session_key: String,
    info: Arc<HandshakeInfo>,
    phase: Phase,
    random: [u8; 32],
    x25519: x25519::KeyPair,
    p256: ecdh::KeyPair,
    mlkem_public: MlKemPublicKey,
    mlkem_private: MlKemPrivateKey,
    transcript: Vec<u8>,
    buffer: Vec<u8>,
    buffer_level: Option<EncryptionLevel>,
    offered: Option<SessionTicket>,
    psk_accepted: bool,
    keys: Option<HandshakeKeys>,
    remote_parameters: bool,
    negotiated_alpn: Option<String>,
    certificates: Vec<Vec<u8>>,
    certificate_verify: Option<CertificateVerify>,
    finished_transcript_len: usize,
    awaiting_verification: bool,
    exporter_secret: Option<Vec<u8>>,
    resumption_secret: Option<Vec<u8>>,
}

impl QuicTls {
    pub fn new(
        options: &QuicConfig,
        info: Arc<HandshakeInfo>,
        sessions: Arc<SessionCache>,
        allow_insecure: bool,
        revision: u64,
    ) -> Result<Self, TlsError> {
        if options.alpn.is_empty()
            || options
                .alpn
                .iter()
                .any(|name| !(1..=255).contains(&name.len()))
            || options
                .alpn
                .iter()
                .map(|name| name.len() + 1)
                .sum::<usize>()
                > 65533
        {
            return Err(TlsError::new(
                TlsAlert::NO_APPLICATION_PROTOCOL,
                "invalid ALPN list",
            ));
        }
        if options.server_name.is_empty() || options.server_name.len() > 255 {
            return Err(TlsError::new(
                TlsAlert::ILLEGAL_PARAMETER,
                "invalid QUIC server name",
            ));
        }
        let p256 = ecdh::KeyPair::generate(Curve::P256)
            .map_err(|error| TlsError::new(TlsAlert::INTERNAL_ERROR, error))?;
        let (mlkem_public, mlkem_private) = MlKemPrivateKey::generate(Algorithm::MlKem768)
            .map_err(|error| TlsError::new(TlsAlert::INTERNAL_ERROR, error))?;
        Ok(Self {
            session_key: format!("{}\0{}", options.server_name, options.alpn.join(",")),
            server_name: options.server_name.clone(),
            alpn: options.alpn.clone(),
            pin: options.ed25519_pin,
            allow_insecure: allow_insecure || options.allow_insecure,
            resumption: options.session_resumption,
            revision,
            sessions,
            info,
            phase: Phase::Initial,
            random: random::array(),
            x25519: x25519::generate_key_pair(),
            p256,
            mlkem_public,
            mlkem_private,
            transcript: Vec::new(),
            buffer: Vec::new(),
            buffer_level: None,
            offered: None,
            psk_accepted: false,
            keys: None,
            remote_parameters: false,
            negotiated_alpn: None,
            certificates: Vec::new(),
            certificate_verify: None,
            finished_transcript_len: 0,
            awaiting_verification: false,
            exporter_secret: None,
            resumption_secret: None,
        })
    }

    fn signature_algorithms(&self) -> &'static [u16] {
        if self.pin.is_some() {
            &[ED25519]
        } else {
            &QUIC_SIGNATURE_ALGORITHMS
        }
    }

    fn cached_ticket(&self, now: Instant) -> Option<SessionTicket> {
        if self.pin.is_some() || !self.resumption {
            return None;
        }
        self.sessions.lookup(&self.session_key).filter(|ticket| {
            ticket.is_fresh(now)
                && ticket.revision == self.revision
                && (!ticket.issued_insecure || self.allow_insecure)
        })
    }

    fn keys(&self) -> Result<&HandshakeKeys, TlsError> {
        self.keys.as_ref().ok_or_else(|| {
            failure(
                TlsAlert::INTERNAL_ERROR,
                "handshake secrets unavailable at server Finished",
            )
        })
    }

    fn handle(
        &mut self,
        kind: u8,
        body: &[u8],
        actions: &mut Vec<HandshakeAction>,
    ) -> Result<(), TlsError> {
        match kind {
            SERVER_HELLO => self.server_hello(body, actions),
            ENCRYPTED_EXTENSIONS => self.encrypted_extensions(body, actions),
            CERTIFICATE => {
                self.certificates = parse_certificates(body);
                Ok(())
            }
            CERTIFICATE_VERIFY => self.certificate_verify(body),
            FINISHED => self.server_finished(body, actions),
            NEW_SESSION_TICKET => {
                self.new_session_ticket(body);
                Ok(())
            }
            _ => {
                log_buffer::warning(
                    LogScope::QUIC_TLS,
                    format!("Unknown handshake message {kind}"),
                    None,
                );
                Ok(())
            }
        }
    }

    fn server_hello(
        &mut self,
        body: &[u8],
        actions: &mut Vec<HandshakeAction>,
    ) -> Result<(), TlsError> {
        if self.phase != Phase::ClientHelloSent {
            return Err(unexpected(format!(
                "ServerHello in phase {}",
                phase_name(self.phase)
            )));
        }
        if body.len() < 35 {
            return Err(handshake_failure(format!(
                "ServerHello truncated ({} bytes)",
                body.len()
            )));
        }
        let legacy_version = u16::from_be_bytes([body[0], body[1]]);
        if legacy_version != 0x0303 {
            return Err(handshake_failure(format!(
                "ServerHello legacy version 0x{legacy_version:04x} (expected 0x0303)"
            )));
        }
        if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
            return Err(handshake_failure(
                "server sent HelloRetryRequest (unsupported)",
            ));
        }
        if body[34] != 0 {
            return Err(handshake_failure(format!(
                "ServerHello echoed non-empty legacy session ID ({} bytes)",
                body[34]
            )));
        }
        let mut offset = 35;
        let code = read_u16(body, offset)
            .ok_or_else(|| handshake_failure("ServerHello truncated at cipher suite"))?;
        offset += 2;
        let suite = Tls13CipherSuite::from_code(code).ok_or_else(|| {
            handshake_failure(format!(
                "server selected unsupported cipher suite 0x{code:04x}"
            ))
        })?;
        if body.get(offset) != Some(&0) {
            return Err(handshake_failure("ServerHello non-zero compression method"));
        }
        offset += 1;
        let extensions_len = read_u16(body, offset)
            .ok_or_else(|| handshake_failure("ServerHello truncated at extensions length"))?;
        offset += 2;

        let mut key_share = None;
        let mut version = None;
        for (kind, data) in extensions(body, offset, extensions_len.into(), "ServerHello")? {
            match kind {
                EXTENSION_KEY_SHARE if data.len() >= 4 => {
                    let group = u16::from_be_bytes([data[0], data[1]]);
                    let key_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
                    key_share = data.get(4..4 + key_len).map(|key| (group, key));
                }
                EXTENSION_SUPPORTED_VERSIONS if data.len() >= 2 => {
                    version = Some(u16::from_be_bytes([data[0], data[1]]));
                }
                EXTENSION_PRE_SHARED_KEY => {
                    if self.offered.is_none() || data.len() < 2 || data[..2] != [0, 0] {
                        return Err(handshake_failure(
                            "invalid pre_shared_key extension in ServerHello",
                        ));
                    }
                    self.psk_accepted = true;
                }
                _ => {}
            }
        }
        match version {
            Some(0x0304) => {}
            Some(other) => {
                return Err(handshake_failure(format!(
                    "server negotiated 0x{other:04x}, not TLS 1.3"
                )));
            }
            None => {
                return Err(handshake_failure(
                    "ServerHello missing supported_versions extension",
                ));
            }
        }
        if self.psk_accepted && self.offered.as_ref().map(|ticket| ticket.suite) != Some(suite) {
            return Err(handshake_failure(format!(
                "PSK accepted but cipher suite 0x{code:04x} differs from ticket suite 0x{:04x}",
                self.offered
                    .as_ref()
                    .map_or(0, |ticket| ticket.suite.code())
            )));
        }
        let (group, key) = key_share
            .ok_or_else(|| handshake_failure("ServerHello missing key_share extension"))?;
        let shared = match group {
            GROUP_X25519 => <&[u8; x25519::KEY_LEN]>::try_from(key)
                .map_err(|_| CryptoError)
                .and_then(|public| x25519::key_agreement(&self.x25519.private_key, public))
                .map(|shared| shared.to_vec()),
            GROUP_SECP256R1 => self.p256.key_agreement(key),
            GROUP_X25519_MLKEM768 => {
                let wrong_length = || {
                    handshake_failure(format!("X25519MLKEM768 key share has {} bytes", key.len()))
                };
                let (ciphertext, public) = key
                    .split_at_checked(Algorithm::MlKem768.ciphertext_bytes())
                    .ok_or_else(wrong_length)?;
                let public = public.try_into().map_err(|_| wrong_length())?;
                self.mlkem_private
                    .decapsulate(ciphertext)
                    .map_err(|_| CryptoError)
                    .and_then(|mlkem| {
                        x25519::key_agreement(&self.x25519.private_key, public)
                            .map(|shared| [&mlkem[..], &shared[..]].concat())
                    })
            }
            _ => {
                return Err(handshake_failure(format!(
                    "server chose unsupported key-share group 0x{group:04x}"
                )));
            }
        }
        .map_err(|error| {
            handshake_failure(format!(
                "key agreement failed (group 0x{group:04x}): {error}"
            ))
        })?;

        let psk = self
            .offered
            .as_ref()
            .filter(|_| self.psk_accepted)
            .map(|ticket| ticket.psk.as_slice());
        let secrets = derive_resumed_handshake_secrets(
            suite,
            psk,
            &shared,
            &suite.transcript_hash(&self.transcript),
        );
        actions.push(HandshakeAction::InstallHandshakeKeys {
            cipher_suite: quic_suite(suite)?,
            read_secret: secrets.server_traffic_secret.clone(),
            write_secret: secrets.client_traffic_secret.clone(),
        });
        self.keys = Some(HandshakeKeys {
            suite,
            handshake_secret: secrets.handshake_secret,
            client_secret: secrets.client_traffic_secret,
            server_secret: secrets.server_traffic_secret,
        });
        self.phase = Phase::ServerHelloReceived;
        Ok(())
    }

    fn encrypted_extensions(
        &mut self,
        body: &[u8],
        actions: &mut Vec<HandshakeAction>,
    ) -> Result<(), TlsError> {
        if body.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([body[0], body[1]]));
            for (kind, data) in extensions(body, 2, length, "EncryptedExtensions")? {
                match kind {
                    EXTENSION_TRANSPORT_PARAMETERS => {
                        self.remote_parameters = true;
                        actions.push(HandshakeAction::SetRemoteTransportParameters(data.to_vec()));
                    }
                    EXTENSION_ALPN if data.len() >= 3 => {
                        let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                        let name_len = usize::from(data[2]);
                        if list_len >= 1 && 2 + list_len <= data.len() && name_len >= 1 {
                            self.negotiated_alpn = data
                                .get(3..3 + name_len)
                                .and_then(|name| std::str::from_utf8(name).ok())
                                .map(str::to_owned);
                        }
                    }
                    _ => {}
                }
            }
        }
        match &self.negotiated_alpn {
            Some(picked) if self.alpn.contains(picked) => Ok(()),
            picked => Err(failure(
                TlsAlert::NO_APPLICATION_PROTOCOL,
                format!(
                    "server selected ALPN {}, offered {:?}",
                    picked.as_deref().unwrap_or("nothing"),
                    self.alpn
                ),
            )),
        }
    }

    fn certificate_verify(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let truncated = || {
            handshake_failure(format!(
                "CertificateVerify truncated ({} bytes)",
                body.len()
            ))
        };
        let algorithm = read_u16(body, 0).ok_or_else(truncated)?;
        if !self.signature_algorithms().contains(&algorithm) {
            return Err(handshake_failure(format!(
                "CertificateVerify uses signature algorithm 0x{algorithm:04x}"
            )));
        }
        let length = usize::from(read_u16(body, 2).ok_or_else(truncated)?);
        let signature = body.get(4..4 + length).ok_or_else(|| {
            handshake_failure(format!(
                "CertificateVerify signature truncated ({length} bytes declared, {} bytes present)",
                body.len() - 4
            ))
        })?;
        let transcript_len = self.transcript.len() - (body.len() + 4);
        self.certificate_verify = Some(CertificateVerify {
            transcript_len,
            algorithm,
            signature: signature.to_vec(),
        });
        Ok(())
    }

    fn verify_signature(&self, key: Option<PKey<Public>>) -> Result<(), TlsError> {
        let keys = self.keys()?;
        let proof = self.certificate_verify.as_ref().ok_or_else(|| {
            certificate_failure("CertificateVerify missing from a full handshake")
        })?;
        let key = key.ok_or_else(|| {
            certificate_failure(if self.pin.is_some() {
                "pinned server key is not an Ed25519 key"
            } else if self.certificates.is_empty() {
                "CertificateVerify missing from a full handshake"
            } else {
                "failed to extract the public key from the certificate"
            })
        })?;
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        content.extend_from_slice(
            &keys
                .suite
                .transcript_hash(&self.transcript[..proof.transcript_len]),
        );
        if signature::verify(&key, proof.algorithm, &content, &proof.signature) {
            Ok(())
        } else {
            Err(certificate_failure(if self.pin.is_some() {
                "CertificateVerify does not match the pinned server key"
            } else {
                "CertificateVerify failed (Signature verification failed)"
            }))
        }
    }

    fn server_finished(
        &mut self,
        body: &[u8],
        actions: &mut Vec<HandshakeAction>,
    ) -> Result<(), TlsError> {
        if self.phase != Phase::ServerHelloReceived {
            return Err(unexpected(format!(
                "Finished in phase {}",
                phase_name(self.phase)
            )));
        }
        if let Some(pin) = self.pin {
            let mut spki = ED25519_SPKI_PREFIX.to_vec();
            spki.extend_from_slice(&pin);
            self.verify_signature(PKey::public_key_from_der(&spki).ok())?;
        } else if !self.psk_accepted && !self.allow_insecure {
            let leaf = self
                .certificates
                .first()
                .and_then(|der| signature::certificate_public_key(der));
            self.verify_signature(leaf)?;
        }
        let keys = self.keys()?;
        let expected = finished_verify_data(
            keys.suite,
            &keys.server_secret,
            &keys
                .suite
                .transcript_hash(&self.transcript[..self.finished_transcript_len]),
        );
        if !constant_time_eq(body, &expected) {
            return Err(handshake_failure(
                "server Finished verification failed (transcript mismatch)",
            ));
        }
        if self.psk_accepted || self.allow_insecure || self.pin.is_some() {
            return self.complete(actions);
        }
        if self.certificates.is_empty() {
            return Err(certificate_failure("no server certificates received"));
        }
        self.awaiting_verification = true;
        actions.push(HandshakeAction::VerifyPeer {
            certificates: self.certificates.clone(),
        });
        Ok(())
    }

    fn complete(&mut self, actions: &mut Vec<HandshakeAction>) -> Result<(), TlsError> {
        if !self.remote_parameters {
            return Err(failure(
                TlsAlert::MISSING_EXTENSION,
                "server sent no QUIC transport parameters",
            ));
        }
        let keys = self.keys()?;
        let suite = keys.suite;
        let transcript_hash = suite.transcript_hash(&self.transcript);
        let application =
            derive_application_secrets(suite, &keys.handshake_secret, &transcript_hash);
        let verify_data = finished_verify_data(suite, &keys.client_secret, &transcript_hash);
        let mut finished = Vec::with_capacity(verify_data.len() + 4);
        finished.push(FINISHED);
        finished.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
        finished.extend_from_slice(&verify_data);
        let handshake_secret = keys.handshake_secret.clone();

        actions.push(HandshakeAction::InstallApplicationKeys {
            cipher_suite: quic_suite(suite)?,
            read_secret: application.server_traffic_secret,
            write_secret: application.client_traffic_secret,
        });
        actions.push(HandshakeAction::SendCryptoData {
            data: finished.clone(),
            level: EncryptionLevel::Handshake,
        });
        actions.push(HandshakeAction::HandshakeComplete);
        if let Some(alpn) = self.negotiated_alpn.clone() {
            let _ = self.info.alpn.set(alpn);
        }
        self.info
            .resumed
            .store(self.psk_accepted, Ordering::Relaxed);
        self.exporter_secret = Some(application.exporter_master_secret);
        self.transcript.extend_from_slice(&finished);
        self.resumption_secret = Some(resumption_master_secret(
            suite,
            &handshake_secret,
            &suite.transcript_hash(&self.transcript),
        ));
        self.phase = Phase::Completed;
        Ok(())
    }

    fn new_session_ticket(&mut self, body: &[u8]) {
        self.info.tickets_received.fetch_add(1, Ordering::Relaxed);
        if self.pin.is_some() || !self.resumption || body.len() < 11 {
            return;
        }
        let lifetime = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let age_add = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
        let nonce_len = usize::from(body[8]);
        let Some(nonce) = body.get(9..9 + nonce_len) else {
            return;
        };
        let offset = 9 + nonce_len;
        let Some(ticket_len) = read_u16(body, offset) else {
            return;
        };
        let Some(ticket) = body.get(offset + 2..offset + 2 + usize::from(ticket_len)) else {
            return;
        };
        let (Some(keys), Some(secret)) = (&self.keys, &self.resumption_secret) else {
            return;
        };
        let issued_insecure = match &self.offered {
            Some(ticket) if self.psk_accepted => ticket.issued_insecure,
            _ => self.allow_insecure,
        };
        self.sessions.store(
            self.session_key.clone(),
            SessionTicket {
                ticket: ticket.to_vec(),
                psk: resumption_psk(keys.suite, secret, nonce),
                suite: keys.suite,
                issued: Instant::now(),
                lifetime: lifetime.min(MAX_TICKET_LIFETIME),
                age_add,
                issued_insecure,
                revision: self.revision,
            },
        );
    }
}

impl TlsProvider for QuicTls {
    fn start_handshake(&mut self, parameters: &[u8]) -> Result<Vec<HandshakeAction>, TlsError> {
        if self.phase != Phase::Initial {
            return Err(unexpected("failed to build ClientHello"));
        }
        let now = Instant::now();
        let offered = self.cached_ticket(now);
        let psk_extension = offered.as_ref().map(|ticket| ticket.extension(now));
        let hybrid = [self.mlkem_public.as_bytes(), &self.x25519.public_key[..]].concat();
        let mut hello = build_quic_client_hello(
            &self.random,
            &self.server_name,
            &self.alpn,
            &[
                (GROUP_X25519_MLKEM768, &hybrid[..]),
                (GROUP_X25519, &self.x25519.public_key[..]),
                (GROUP_SECP256R1, self.p256.public_key()),
            ],
            parameters,
            psk_extension.as_deref(),
            self.signature_algorithms(),
        );
        if let Some(ticket) = &offered {
            let binder_len = ticket.suite.hash().output_len();
            let end = hello.len();
            let binder = finished_verify_data(
                ticket.suite,
                &binder_key(ticket.suite, &ticket.psk),
                &ticket.suite.transcript_hash(&hello[..end - binder_len - 3]),
            );
            hello[end - binder_len..].copy_from_slice(&binder);
        }
        self.transcript.extend_from_slice(&hello);
        self.offered = offered;
        self.phase = Phase::ClientHelloSent;
        Ok(vec![HandshakeAction::SendCryptoData {
            data: hello,
            level: EncryptionLevel::Initial,
        }])
    }

    fn receive_crypto_data(
        &mut self,
        data: &[u8],
        level: EncryptionLevel,
    ) -> Result<Vec<HandshakeAction>, TlsError> {
        if let Some(buffered) = self.buffer_level
            && !self.buffer.is_empty()
            && buffered != level
        {
            return Err(unexpected(format!(
                "handshake message split across encryption levels ({} → {})",
                level_name(buffered),
                level_name(level)
            )));
        }
        self.buffer_level = Some(level);
        self.buffer.extend_from_slice(data);
        let mut actions = Vec::new();
        while self.buffer.len() >= 4 {
            if self.awaiting_verification {
                return Err(unexpected(format!(
                    "handshake data after server Finished at level {}",
                    level_name(level)
                )));
            }
            let kind = self.buffer[0];
            let length = usize::from(self.buffer[1]) << 16
                | usize::from(self.buffer[2]) << 8
                | usize::from(self.buffer[3]);
            if length > MAX_MESSAGE_LEN {
                return Err(failure(
                    TlsAlert::DECODE_ERROR,
                    format!(
                        "handshake message too long (type {kind}, {length} bytes, level {})",
                        level_name(level)
                    ),
                ));
            }
            if let Some(expected) = expected_level(kind)
                && expected != level
            {
                return Err(unexpected(format!(
                    "handshake message type {kind} at level {}, expected {}",
                    level_name(level),
                    level_name(expected)
                )));
            }
            if self.buffer.len() < 4 + length {
                break;
            }
            let message: Vec<u8> = self.buffer.drain(..4 + length).collect();
            if kind == FINISHED {
                self.finished_transcript_len = self.transcript.len();
            }
            self.transcript.extend_from_slice(&message);
            self.handle(kind, &message[4..], &mut actions)?;
        }
        Ok(actions)
    }

    fn complete_peer_verification(
        &mut self,
        result: Result<(), TlsError>,
    ) -> Result<Vec<HandshakeAction>, TlsError> {
        if !self.awaiting_verification {
            return Err(unexpected("unexpected peer verification result"));
        }
        self.awaiting_verification = false;
        result?;
        let mut actions = Vec::new();
        self.complete(&mut actions)?;
        Ok(actions)
    }

    fn export_keying_material(
        &mut self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Option<Vec<u8>> {
        if self.phase != Phase::Completed || length == 0 {
            return None;
        }
        let suite = self.keys.as_ref()?.suite;
        let mut output = vec![0; length];
        export_keying_material(
            suite,
            self.exporter_secret.as_ref()?,
            label,
            context,
            &mut output,
        );
        Some(output)
    }
}

impl Drop for QuicTls {
    fn drop(&mut self) {
        if !matches!(self.phase, Phase::Initial | Phase::Completed) {
            self.sessions.invalidate(&self.session_key);
        }
    }
}

fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Initial => "initial",
        Phase::ClientHelloSent => "clientHelloSent",
        Phase::ServerHelloReceived => "serverHelloReceived",
        Phase::Completed => "completed",
    }
}

fn level_name(level: EncryptionLevel) -> &'static str {
    match level {
        EncryptionLevel::Initial => "initial",
        EncryptionLevel::Handshake => "handshake",
        EncryptionLevel::Application => "application",
    }
}

fn expected_level(kind: u8) -> Option<EncryptionLevel> {
    match kind {
        SERVER_HELLO => Some(EncryptionLevel::Initial),
        ENCRYPTED_EXTENSIONS | CERTIFICATE | CERTIFICATE_REQUEST | CERTIFICATE_VERIFY
        | FINISHED => Some(EncryptionLevel::Handshake),
        NEW_SESSION_TICKET => Some(EncryptionLevel::Application),
        _ => None,
    }
}

fn extensions<'a>(
    body: &'a [u8],
    start: usize,
    length: usize,
    message: &str,
) -> Result<Vec<(u16, &'a [u8])>, TlsError> {
    let end = (start + length).min(body.len());
    let mut offset = start;
    let mut found: Vec<(u16, &[u8])> = Vec::new();
    while offset + 4 <= end {
        let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let data_len = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
        offset += 4;
        let data = body
            .get(offset..offset + data_len)
            .filter(|_| offset + data_len <= end)
            .ok_or_else(|| {
                handshake_failure(format!("{message} extension 0x{kind:04x} overruns message"))
            })?;
        if found.iter().any(|(seen, _)| *seen == kind) {
            return Err(handshake_failure(format!(
                "duplicate {message} extension 0x{kind:04x}"
            )));
        }
        found.push((kind, data));
        offset += data_len;
    }
    Ok(found)
}

fn parse_certificates(body: &[u8]) -> Vec<Vec<u8>> {
    let mut certificates = Vec::new();
    if body.len() < 4 {
        return certificates;
    }
    let mut offset = 1 + usize::from(body[0]);
    let Some(list_len) = read_u24(body, offset) else {
        return certificates;
    };
    offset += 3;
    let end = offset + list_len;
    if end > body.len() {
        return certificates;
    }
    while offset + 3 <= end {
        let Some(length) = read_u24(body, offset) else {
            break;
        };
        offset += 3;
        let Some(certificate) = body
            .get(offset..offset + length)
            .filter(|_| offset + length <= end)
        else {
            break;
        };
        offset += length;
        if X509::from_der(certificate).is_ok() {
            certificates.push(certificate.to_vec());
        }
        let Some(extensions_len) = read_u16(body, offset).filter(|_| offset + 2 <= end) else {
            break;
        };
        offset += 2 + usize::from(extensions_len);
    }
    certificates
}

fn quic_suite(suite: Tls13CipherSuite) -> Result<CipherSuite, TlsError> {
    CipherSuite::from_u16(suite.code())
        .ok_or_else(|| failure(TlsAlert::INTERNAL_ERROR, "unsupported QUIC cipher suite"))
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u24(data: &[u8], offset: usize) -> Option<usize> {
    data.get(offset..offset + 3).map(|bytes| {
        usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
    })
}

fn put_u16(output: &mut Vec<u8>, value: usize) {
    output.extend_from_slice(&(value as u16).to_be_bytes());
}

fn failure(alert: TlsAlert, detail: impl Into<String>) -> TlsError {
    TlsError::new(alert, detail.into())
}

fn handshake_failure(detail: impl Into<String>) -> TlsError {
    failure(TlsAlert::HANDSHAKE_FAILURE, detail)
}

fn certificate_failure(detail: impl Into<String>) -> TlsError {
    failure(TlsAlert::BAD_CERTIFICATE, detail)
}

fn unexpected(detail: impl Into<String>) -> TlsError {
    failure(TlsAlert::UNEXPECTED_MESSAGE, detail)
}
