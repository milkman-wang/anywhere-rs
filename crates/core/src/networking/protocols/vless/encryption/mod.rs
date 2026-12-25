mod cache;
mod cipher;
mod config;
mod stream;

pub use cache::clear_session_cache;
pub use config::Encryption;

use std::time::Duration;

use boring::mlkem::{Algorithm, MlKemPrivateKey};
use bytes::Bytes;

use cache::CacheKey;
use cipher::{Ctr, RecordCipher};
use config::{Relay, XorMode};
use stream::{Direction, Reader, Stream, Writer};

use crate::crypto::aead::TAG_LEN;
use crate::crypto::{random, x25519};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::Handshake;
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{AnywhereError, Error, ProxyError, Result, Wire};

const MLKEM: Algorithm = Algorithm::MlKem768;
const SERVER_KEY_LENGTH: usize = MLKEM.ciphertext_bytes() + x25519::KEY_LEN;
const LENGTH_FRAME: usize = 2 + TAG_LEN;

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::VlessEncryption, reason).into()
}

fn handshake_failed(detail: &str) -> Error {
    error(ProxyError::HandshakeFailed {
        detail: detail.into(),
    })
}

fn united_key(pfs: &[u8; 64], nfs: &[u8; 32]) -> [u8; 96] {
    let mut key = [0; 96];
    key[..64].copy_from_slice(pfs);
    key[64..].copy_from_slice(nfs);
    key
}

impl Relay {
    fn exchange(&self) -> Result<(Vec<u8>, [u8; 32])> {
        match self {
            Self::X25519(peer) => {
                let pair = x25519::generate_key_pair();
                let secret = x25519::key_agreement(&pair.private_key, peer)
                    .map_err(|_| handshake_failed("invalid X25519 relay public key"))?;
                Ok((pair.public_key.to_vec(), secret))
            }
            Self::MlKem(key) => key
                .encapsulate()
                .map_err(|_| handshake_failed("ML-KEM-768 encapsulation failed")),
        }
    }
}

impl Encryption {
    pub async fn handshake(
        self,
        transport: AnyByteTransport,
        proxy: &ProxyConfiguration,
    ) -> Result<AnyByteTransport> {
        let cache = self
            .zero_rtt
            .then(|| CacheKey::new(proxy, self.fingerprint));
        self.establish(transport.clone(), cache)
            .await
            .inspect_err(|_| transport.cancel())
    }

    fn relays(&self, iv: &[u8; 16], hello: &mut Vec<u8>) -> Result<[u8; 32]> {
        let mut previous: Option<Ctr> = None;
        for (index, relay) in self.relays.iter().enumerate() {
            let (mut data, secret) = relay.exchange()?;
            if self.mode != XorMode::Native {
                Ctr::new(relay.bytes(), iv)?.apply(&mut data)?;
            }
            if let Some(mut ctr) = previous {
                ctr.apply(&mut data[..32])?;
            }
            hello.extend_from_slice(&data);
            let Some(next) = self.relays.get(index + 1) else {
                return Ok(secret);
            };
            let mut ctr = Ctr::new(&secret, iv)?;
            let mut hash = *blake3::hash(next.bytes()).as_bytes();
            ctr.apply(&mut hash)?;
            hello.extend_from_slice(&hash);
            previous = Some(ctr);
        }
        Err(handshake_failed("missing VLESS relay key"))
    }

    async fn padded_hello(
        &self,
        transport: &AnyByteTransport,
        mut hello: Vec<u8>,
        cipher: &mut RecordCipher,
    ) -> Result<()> {
        let mut parts: Vec<_> = self.padding.iter().map(|spec| spec.sample()).collect();
        let padding: usize = parts.iter().step_by(2).sum();
        parts[0] += hello.len();
        let sealed_length = (padding - LENGTH_FRAME) as u16;
        cipher.seal_field(&sealed_length.to_be_bytes(), &mut hello)?;
        cipher.seal_field(&vec![0; usize::from(sealed_length) - TAG_LEN], &mut hello)?;
        let mut bytes = Bytes::from(hello);
        for part in parts.chunks(2) {
            if part[0] != 0 {
                transport.send(bytes.split_to(part[0])).await?;
            }
            if let Some(&gap) = part.get(1).filter(|&&gap| gap > 0) {
                tokio::time::sleep(Duration::from_millis(gap as u64)).await;
            }
        }
        Ok(())
    }

    async fn establish(
        &self,
        transport: AnyByteTransport,
        cache: Option<CacheKey>,
    ) -> Result<AnyByteTransport> {
        let iv = random::array::<16>();
        let mut hello = iv.to_vec();
        let nfs = self.relays(&iv, &mut hello)?;
        let mut cipher = RecordCipher::new(&iv, &nfs)?;
        if let Some(cache) = cache
            && let Some(ticket) = cache.lookup()
        {
            let key = united_key(&ticket.pfs, &nfs);
            cipher.seal_field(&32u16.to_be_bytes(), &mut hello)?;
            let offset = hello.len();
            cipher.seal_field(&ticket.data, &mut hello)?;
            let tx = RecordCipher::new(&hello[offset..], &key)?;
            let writer = Writer {
                direction: Direction::new(tx, &key, &iv, self.mode)?,
                prelude: hello,
            };
            let reader = Reader::resumed(cache, ticket, self.mode);
            return Ok(Stream::wrap(transport, key, reader, writer));
        }

        let (public, private) = MlKemPrivateKey::generate(MLKEM)
            .map_err(|_| handshake_failed("ML-KEM-768 key generation failed"))?;
        let pair = x25519::generate_key_pair();
        let client_keys = [public.as_bytes(), &pair.public_key].concat();
        let length = (client_keys.len() + TAG_LEN) as u16;
        cipher.seal_field(&length.to_be_bytes(), &mut hello)?;
        cipher.seal_field(&client_keys, &mut hello)?;
        self.padded_hello(&transport, hello, &mut cipher).await?;

        let mut input = Handshake::new(Wire::VlessEncryption, transport.clone());
        let sealed = input
            .read_exact_or(SERVER_KEY_LENGTH + TAG_LEN, closed)
            .await?;
        let server_keys = cipher.open_server_key(&sealed)?;
        let (ciphertext, peer) = server_keys.split_at(MLKEM.ciphertext_bytes());
        let kem_secret = private
            .decapsulate(ciphertext)
            .map_err(|_| handshake_failed("ML-KEM-768 decapsulation failed"))?;
        let peer = peer
            .try_into()
            .map_err(|_| handshake_failed("PFS server hello has wrong length"))?;
        let dh_secret = x25519::key_agreement(&pair.private_key, peer)
            .map_err(|_| handshake_failed("invalid X25519 server key"))?;
        let mut pfs = [0; 64];
        pfs[..32].copy_from_slice(&kem_secret);
        pfs[32..].copy_from_slice(&dh_secret);
        let key = united_key(&pfs, &nfs);
        let tx = RecordCipher::new(&client_keys, &key)?;
        let mut rx = RecordCipher::new(&server_keys, &key)?;
        let ticket: [u8; 16] = rx
            .open_field(&input.read_exact_or(16 + TAG_LEN, closed).await?)?
            .try_into()
            .map_err(|_| handshake_failed("invalid VLESS session ticket"))?;
        let size = rx.open_field(&input.read_exact_or(LENGTH_FRAME, closed).await?)?;
        let padding = usize::from(u16::from_be_bytes([size[0], size[1]]));
        if padding < TAG_LEN + 1 {
            return Err(handshake_failed("invalid VLESS server padding length"));
        }
        let reader = Reader::full(
            Direction::new(rx, &key, &ticket, self.mode)?,
            padding,
            input.buffered(),
        );
        let writer = Writer {
            direction: Direction::new(tx, &key, &iv, self.mode)?,
            prelude: Vec::new(),
        };
        if let Some(cache) = cache {
            cache.store(pfs, ticket);
        }
        Ok(Stream::wrap(transport, key, reader, writer))
    }
}

fn closed() -> Error {
    AnywhereError::Proxy(
        Wire::VlessEncryption,
        ProxyError::ConnectionClosed { detail: None },
    )
    .into()
}
