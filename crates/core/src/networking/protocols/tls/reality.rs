use boring::pkey::Id;
use boring::x509::X509;

use super::client::{TlsClient, certificate_failed, handshake_failed};
use super::record_connection::TlsRecordConnection;
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::crypto::digest::{HashAlgorithm, constant_time_eq, hkdf_expand, hkdf_extract, hmac};
use crate::crypto::x25519;
use crate::models::{RealityConfiguration, TlsConfiguration, TlsVersion};
use crate::networking::transport::{ByteTransport, DialResolution, Dialer, TcpTransport};
use crate::utilities::unix_time;
use crate::{AnywhereError, Error, LogScope, ProxyError, Result, Traced, Wire};

const VERSION: [u8; 3] = [26, 9, 9];
pub(super) const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;

#[derive(Clone, Debug)]
pub struct RealityClient {
    tls: TlsConfiguration,
    public_key: [u8; 32],
    short_id: [u8; 8],
}

fn invalid(detail: &str) -> Error {
    AnywhereError::Proxy(
        Wire::Vless,
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}

impl RealityClient {
    pub fn new(configuration: &RealityConfiguration) -> Result<Self> {
        let name = &configuration.server_name;
        if name.is_empty()
            || name.len() > 253
            || name
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(invalid("invalid Reality server name"));
        }
        if !configuration.fingerprint.is_offered() {
            return Err(invalid("Reality requires a TLS 1.3 fingerprint"));
        }
        let public_key: [u8; 32] = configuration
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| invalid("Reality public key must be 32 bytes"))?;
        if public_key == [0; 32] {
            return Err(invalid("invalid Reality public key"));
        }
        let mut short_id = [0; 8];
        short_id
            .get_mut(..configuration.short_id.len())
            .ok_or_else(|| invalid("Reality short ID exceeds 8 bytes"))?
            .copy_from_slice(&configuration.short_id);
        let mut tls = TlsConfiguration::new(name);
        tls.fingerprint = configuration.fingerprint;
        tls.min_version = Some(TlsVersion::Tls13);
        Ok(Self {
            tls,
            public_key,
            short_id,
        })
    }

    pub(in crate::networking::protocols) fn with_alpn(mut self, protocol: Option<&str>) -> Self {
        self.tls.alpn = protocol.map(|value| vec![value.to_owned()]);
        self
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        host: &str,
        port: u16,
    ) -> Result<TlsRecordConnection<TcpTransport>> {
        let endpoint = Some(format!("{host}:{port}"));
        let transport = TcpTransport::connect(dialer, host, port, DialResolution::Proxies)
            .await
            .traced(LogScope::REALITY, "handshake", endpoint.clone())?;
        self.handshake(dialer, transport, endpoint).await
    }

    pub async fn handshake<T: ByteTransport>(
        &self,
        dialer: &Dialer,
        transport: T,
        endpoint: Option<String>,
    ) -> Result<TlsRecordConnection<T>> {
        TlsClient::new(self.tls.clone(), dialer.clone())
            .establish(transport, Some(self))
            .await
            .traced(LogScope::REALITY, "handshake", endpoint)
    }

    pub(super) fn authenticate(
        &self,
        hello: &mut [u8],
        random: &[u8; 32],
        key: &x25519::KeyPair,
    ) -> Result<Authentication> {
        let auth_key = authentication_key(&key.private_key, &self.public_key, random)
            .ok_or_else(|| handshake_failed("invalid Reality peer key"))?;
        let mut payload = [0; 16];
        payload[..3].copy_from_slice(&VERSION);
        payload[4..8].copy_from_slice(&(unix_time() as u32).to_be_bytes());
        payload[8..].copy_from_slice(&self.short_id);
        let mut tag = [0; TAG_LEN];
        Aead::new(AeadAlgorithm::Aes256Gcm, &auth_key)
            .and_then(|mut cipher| {
                cipher.seal_in_place(&random[20..], hello, &mut payload, &mut tag)
            })
            .map_err(|_| handshake_failed("failed to authenticate Reality ClientHello"))?;
        let mut session_id = [0; 32];
        session_id[..16].copy_from_slice(&payload);
        session_id[16..].copy_from_slice(&tag);
        hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + session_id.len()].copy_from_slice(&session_id);
        Ok(Authentication {
            auth_key,
            session_id,
        })
    }
}

/// Both sides derive the same key.
pub(super) fn authentication_key(
    private: &[u8; 32],
    public: &[u8; 32],
    random: &[u8; 32],
) -> Option<[u8; 32]> {
    let secret = x25519::key_agreement(private, public).ok()?;
    let prk = hkdf_extract(HashAlgorithm::Sha256, &random[..20], &secret);
    let mut key = [0; 32];
    hkdf_expand(HashAlgorithm::Sha256, &prk, b"REALITY", &mut key);
    Some(key)
}

pub(super) struct Authentication {
    auth_key: [u8; 32],
    pub session_id: [u8; 32],
}

impl Authentication {
    pub fn verify(&self, der: &[u8]) -> Result<()> {
        let certificate =
            X509::from_der(der).map_err(|_| certificate_failed("invalid Reality certificate"))?;
        let key = certificate
            .public_key()
            .map_err(|_| certificate_failed("invalid Reality certificate key"))?;
        if key.id() != Id::ED25519 {
            return Err(certificate_failed("expected a Reality Ed25519 certificate"));
        }
        let mut raw = [0; 32];
        let public = key
            .raw_public_key(&mut raw)
            .map_err(|_| certificate_failed("invalid Ed25519 key"))?;
        let expected = hmac(HashAlgorithm::Sha512, &self.auth_key, &[public]);
        if !constant_time_eq(certificate.signature().as_slice(), &expected) {
            return Err(certificate_failed("Reality server authentication failed"));
        }
        Ok(())
    }
}
