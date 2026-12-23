use std::sync::Arc;

use anywhere_crypto::quic::{Failure, Level, Output, ServerHandshake, enable};
use anywhere_quic::{
    CipherSuite, EncryptionLevel, HandshakeAction, StatelessResetKey, TlsAlert, TlsError,
    TlsProvider,
};
use boring::ssl::SslContext;

use super::super::handshake_error;
use super::super::tls::HandshakeInfo;
use crate::Result;
use crate::crypto::digest::{HashAlgorithm, digest};
use crate::networking::protocols::tls::server_context;

/// A certificate for QUIC connections.
pub struct QuicServerTls {
    context: SslContext,
    pub(super) reset_key: StatelessResetKey,
}

impl std::fmt::Debug for QuicServerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicServerTls").finish_non_exhaustive()
    }
}

impl QuicServerTls {
    /// Takes a PEM chain with the leaf first and its PEM key.
    pub fn new(certificates: &[u8], key: &[u8], alpn: &[String]) -> Result<Self> {
        let mut builder = server_context(certificates, key, alpn)?;
        enable(&mut builder).map_err(handshake_error)?;
        // A restarted server derives the same tokens.
        let secret = digest(
            HashAlgorithm::Sha256,
            &[b"anywhere quic stateless reset", key],
        );
        Ok(Self {
            context: builder.build(),
            reset_key: StatelessResetKey::new(secret.try_into().expect("32 bytes")),
        })
    }

    pub(super) fn provider(&self, info: Arc<HandshakeInfo>) -> Result<impl TlsProvider + use<>> {
        Ok(Provider {
            handshake: ServerHandshake::new(&self.context).map_err(handshake_error)?,
            info,
            has_parameters: false,
            is_complete: false,
            handshake_keys: Keys::default(),
            application_keys: Keys::default(),
        })
    }
}

#[derive(Default)]
struct Keys {
    suite: u16,
    read: Option<Vec<u8>>,
    write: Option<Vec<u8>>,
}

impl Keys {
    fn take(&mut self) -> Option<(CipherSuite, Vec<u8>, Vec<u8>)> {
        let suite = CipherSuite::from_u16(self.suite)?;
        if self.read.is_none() || self.write.is_none() {
            return None;
        }
        Some((suite, self.read.take()?, self.write.take()?))
    }
}

struct Provider {
    handshake: ServerHandshake,
    info: Arc<HandshakeInfo>,
    has_parameters: bool,
    is_complete: bool,
    handshake_keys: Keys,
    application_keys: Keys,
}

fn failure(failure: Failure) -> TlsError {
    TlsError::new(TlsAlert(failure.alert), failure.detail)
}

impl TlsProvider for Provider {
    fn start_handshake(
        &mut self,
        parameters: &[u8],
    ) -> std::result::Result<Vec<HandshakeAction>, TlsError> {
        self.handshake
            .set_transport_parameters(parameters)
            .map_err(|error| failure(error.into()))?;
        Ok(Vec::new())
    }

    fn receive_crypto_data(
        &mut self,
        data: &[u8],
        level: EncryptionLevel,
    ) -> std::result::Result<Vec<HandshakeAction>, TlsError> {
        let level = match level {
            EncryptionLevel::Initial => Level::Initial,
            EncryptionLevel::Handshake => Level::Handshake,
            EncryptionLevel::Application => Level::Application,
        };
        let outputs = self.handshake.receive(level, data).map_err(failure)?;
        let mut actions = Vec::new();
        if !self.has_parameters
            && let Some(parameters) = self.handshake.peer_transport_parameters()
        {
            self.has_parameters = true;
            actions.push(HandshakeAction::SetRemoteTransportParameters(parameters));
        }
        // Data must follow its keys, whatever the order of the callbacks.
        let mut encrypted = Vec::new();
        for output in outputs {
            match output {
                Output::Data(Level::Initial, data) => {
                    actions.push(HandshakeAction::SendCryptoData {
                        data,
                        level: EncryptionLevel::Initial,
                    })
                }
                Output::Data(level, data) => encrypted.push(HandshakeAction::SendCryptoData {
                    data,
                    level: match level {
                        Level::Handshake => EncryptionLevel::Handshake,
                        _ => EncryptionLevel::Application,
                    },
                }),
                Output::ReadSecret(level, suite, secret) => {
                    if let Some(keys) = self.keys(level) {
                        keys.suite = suite;
                        keys.read = Some(secret);
                    }
                }
                Output::WriteSecret(level, suite, secret) => {
                    if let Some(keys) = self.keys(level) {
                        keys.suite = suite;
                        keys.write = Some(secret);
                    }
                }
            }
        }
        if let Some((cipher_suite, read_secret, write_secret)) = self.handshake_keys.take() {
            actions.push(HandshakeAction::InstallHandshakeKeys {
                cipher_suite,
                read_secret,
                write_secret,
            });
        }
        actions.append(&mut encrypted);
        if self.handshake.is_complete() && !self.is_complete {
            self.is_complete = true;
            let (cipher_suite, read_secret, write_secret) = self
                .application_keys
                .take()
                .ok_or(TlsAlert::INTERNAL_ERROR)?;
            if let Some(alpn) = self.handshake.alpn() {
                let _ = self
                    .info
                    .alpn
                    .set(String::from_utf8_lossy(alpn).into_owned());
            }
            actions.push(HandshakeAction::InstallApplicationKeys {
                cipher_suite,
                read_secret,
                write_secret,
            });
            actions.push(HandshakeAction::HandshakeComplete);
        }
        Ok(actions)
    }
}

impl Provider {
    fn keys(&mut self, level: Level) -> Option<&mut Keys> {
        match level {
            Level::Handshake => Some(&mut self.handshake_keys),
            Level::Application => Some(&mut self.application_keys),
            _ => None,
        }
    }
}
