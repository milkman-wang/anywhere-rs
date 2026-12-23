//! Server side of SIP022 TCP streams and SIP023 identities. The UDP side is in `server_udp`.
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use serde::Deserialize;
use tokio::time::Instant;

use super::aead::ChunkCipher;
use super::cipher::ShadowsocksCipher;
use super::key_derivation::{
    blake3_hash16, decode_psk_list, derive_identity_subkey, derive_session_key,
};
use super::shadowsocks2022::{HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, is_fresh};
use super::{cipher_error, invalid_address, invalid_configuration};
use crate::crypto::aead::TAG_LEN;
use crate::crypto::{aes, random};
use crate::networking::protocols::core::socks_address;
use crate::networking::transport::record_read_limit;
use crate::utilities::unix_time;
use crate::{CipherError, Result};

const REQUEST_HEADER_LEN: usize = 1 + 8 + 2 + TAG_LEN;
const LENGTH_LEN: usize = 2 + TAG_LEN;
const SALT_LIFETIME: Duration = Duration::from_secs(60);
// About 1000 new connections per second. Only holders of a key can fill the pool.
const MAX_SALTS: usize = 64 * 1024;

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksServerConfiguration {
    pub listen: SocketAddr,
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub users: Vec<ShadowsocksServerUser>,
    #[serde(default = "enabled")]
    pub tcp: bool,
    #[serde(default = "enabled")]
    pub udp: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksServerUser {
    #[serde(default)]
    pub name: String,
    pub password: String,
}

#[derive(Default)]
struct SaltPool {
    known: HashSet<[u8; 32]>,
    expiry: VecDeque<(Instant, [u8; 32])>,
}

impl SaltPool {
    // A full pool refuses new streams. Forgetting a live salt would allow its replay.
    fn insert(&mut self, salt: &[u8], now: Instant) -> bool {
        while let Some((added, salt)) = self.expiry.front()
            && now.duration_since(*added) > SALT_LIFETIME
        {
            self.known.remove(salt);
            self.expiry.pop_front();
        }
        let mut key = [0; 32];
        key[..salt.len()].copy_from_slice(salt);
        if self.known.len() >= MAX_SALTS || !self.known.insert(key) {
            return false;
        }
        self.expiry.push_back((now, key));
        true
    }
}

pub struct ShadowsocksServer {
    pub(super) cipher: ShadowsocksCipher,
    pub(super) psk: Vec<u8>,
    /// Session keys. Without configured users this is the server key alone.
    pub(super) users: Vec<Vec<u8>>,
    identities: HashMap<[u8; aes::BLOCK_LEN], usize>,
    salts: Mutex<SaltPool>,
}

impl std::fmt::Debug for ShadowsocksServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksServer")
            .field("cipher", &self.cipher)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl ShadowsocksServer {
    pub fn new(configuration: &ShadowsocksServerConfiguration) -> Result<Self> {
        let cipher = ShadowsocksCipher::from_method(&configuration.method)
            .filter(|cipher| cipher.is_ss2022())
            .ok_or_else(|| invalid_configuration("the server needs a 2022-blake3 method"))?;
        if !configuration.tcp && !configuration.udp {
            return Err(invalid_configuration("both TCP and UDP are disabled"));
        }
        if configuration.listen.port() == 0 {
            return Err(invalid_configuration("the listener needs a port"));
        }
        let key = |password: &str, owner: &str| {
            decode_psk_list(password, cipher.key_len())
                .filter(|keys| keys.len() == 1)
                .and_then(|mut keys| keys.pop())
                .ok_or_else(|| {
                    invalid_configuration(format!(
                        "the password of {owner} must be {} bytes in base64",
                        cipher.key_len()
                    ))
                })
        };
        let psk = key(&configuration.password, "the server")?;
        let mut users = Vec::new();
        let mut identities = HashMap::new();
        for user in &configuration.users {
            if cipher.is_chacha() {
                return Err(invalid_configuration("multiple users need an AES method"));
            }
            let owner = format!("user {:?}", user.name);
            let key = key(&user.password, &owner)?;
            if identities
                .insert(blake3_hash16(&key), users.len())
                .is_some()
            {
                return Err(invalid_configuration(format!(
                    "{owner} repeats another user's password"
                )));
            }
            users.push(key);
        }
        if users.is_empty() {
            users.push(psk.clone());
        }
        Ok(Self {
            cipher,
            psk,
            users,
            identities,
            salts: Mutex::default(),
        })
    }

    pub(super) fn identity_len(&self) -> usize {
        if self.identities.is_empty() {
            0
        } else {
            aes::BLOCK_LEN
        }
    }

    pub(super) fn user(&self, identity: &[u8; aes::BLOCK_LEN]) -> Option<usize> {
        self.identities.get(identity).copied()
    }

    /// Authenticates the data from the first read of a connection. Any error, including
    /// a short read, must end the connection without a reply.
    pub fn open_request(&self, mut data: BytesMut) -> Result<ShadowsocksRequest> {
        let failed = || cipher_error(CipherError::DecryptionFailed);
        let key_len = self.cipher.key_len();
        let identity_len = self.identity_len();
        if data.len() < key_len + identity_len + REQUEST_HEADER_LEN {
            return Err(failed());
        }
        let mut head = data.split_to(key_len + identity_len + REQUEST_HEADER_LEN);
        let (salt, rest) = head.split_at_mut(key_len);
        let (identity, header) = rest.split_at_mut(identity_len);
        let user = match identity.first_chunk() {
            None => 0,
            Some(identity) => {
                let subkey = derive_identity_subkey(&self.psk, salt, key_len);
                let identity = aes::decrypt_block(&subkey, identity).map_err(|_| failed())?;
                self.user(&identity).ok_or_else(failed)?
            }
        };
        let key = &self.users[user];
        let mut opener = ChunkCipher::new(self.cipher, &derive_session_key(key, salt, key_len))?;
        opener.open_in_place(header)?;
        if header[0] != HEADER_TYPE_CLIENT {
            return Err(cipher_error(CipherError::MalformedHeader));
        }
        if !is_fresh(u64::from_be_bytes(
            header[1..9].try_into().unwrap_or_default(),
        )) {
            return Err(cipher_error(CipherError::StaleTimestamp));
        }
        if !self
            .salts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(salt, Instant::now())
        {
            return Err(cipher_error(CipherError::ReplayedSalt));
        }
        let length = usize::from(u16::from_be_bytes([header[9], header[10]]));

        let mut salts = random::bytes(key_len);
        let sealer = ChunkCipher::new(self.cipher, &derive_session_key(key, &salts, key_len))?;
        salts.extend_from_slice(salt);
        Ok(ShadowsocksRequest {
            length: length + TAG_LEN,
            reader: ShadowsocksServerReader {
                opener,
                buffer: data,
                pending: None,
                first: None,
            },
            writer: ShadowsocksServerWriter {
                sealer,
                salts: Some(salts),
            },
        })
    }
}

/// An authenticated stream whose destination may still be in flight.
#[derive(Debug)]
pub struct ShadowsocksRequest {
    length: usize,
    reader: ShadowsocksServerReader,
    writer: ShadowsocksServerWriter,
}

impl ShadowsocksRequest {
    /// Where to append received data, until the header is complete.
    pub fn incomplete(&mut self) -> Option<&mut BytesMut> {
        let buffer = &mut self.reader.buffer;
        let missing = self.length.saturating_sub(buffer.len());
        if missing == 0 {
            return None;
        }
        buffer.reserve(missing);
        Some(buffer)
    }

    pub fn finish<A>(
        mut self,
        address: impl FnOnce(u8, &[u8], u16) -> Option<A>,
    ) -> Result<(A, ShadowsocksServerReader, ShadowsocksServerWriter)> {
        if self.incomplete().is_some() {
            return Err(cipher_error(CipherError::DecryptionFailed));
        }
        let mut header = self.reader.buffer.split_to(self.length);
        self.reader.opener.open_in_place(&mut header)?;
        header.truncate(self.length - TAG_LEN);
        let (destination, payload) = (|| {
            let (kind, host, port, rest) = socks_address::split(&header)?;
            let (padding, rest) = rest.split_first_chunk()?;
            let padding = usize::from(u16::from_be_bytes(*padding));
            let payload = rest.get(padding..)?;
            // The client must send padding or data to vary the length of the request.
            if padding == 0 && payload.is_empty() {
                return None;
            }
            Some((address(kind, host, port)?, payload.len()))
        })()
        .ok_or_else(invalid_address)?;
        if payload != 0 {
            header.advance(header.len() - payload);
            self.reader.first = Some(header.freeze());
        }
        Ok((destination, self.reader, self.writer))
    }
}

#[derive(Debug)]
pub struct ShadowsocksServerReader {
    opener: ChunkCipher,
    buffer: BytesMut,
    pending: Option<usize>,
    first: Option<Bytes>,
}

impl ShadowsocksServerReader {
    fn needed(&self) -> usize {
        self.pending.map_or(LENGTH_LEN, |length| length + TAG_LEN)
    }

    /// The next payload in the received data, decrypted in place.
    pub fn next_payload(&mut self) -> Result<Option<Bytes>> {
        if let Some(first) = self.first.take() {
            return Ok(Some(first));
        }
        while self.buffer.len() >= self.needed() {
            let needed = self.needed();
            if let Some(length) = self.pending.take() {
                let mut record = self.buffer.split_to(needed);
                self.opener.open_in_place(&mut record)?;
                if length != 0 {
                    record.truncate(length);
                    return Ok(Some(record.freeze()));
                }
            } else {
                self.pending = Some(self.opener.open_length(&self.buffer[..needed])?);
                self.buffer.advance(needed);
            }
        }
        Ok(None)
    }

    /// The buffer for the next read and the most it should take.
    pub fn reserve(&mut self) -> (&mut BytesMut, usize) {
        let needed = self.needed();
        let reserve = usize::from(u16::MAX) + TAG_LEN + LENGTH_LEN;
        let limit = record_read_limit(&mut self.buffer, needed, reserve);
        (&mut self.buffer, limit)
    }

    /// Idle connections should not hold a large buffer.
    pub fn release(&mut self) {
        if self.buffer.is_empty() {
            self.buffer = BytesMut::new();
        }
    }

    pub fn at_boundary(&self) -> bool {
        self.buffer.is_empty() && self.pending.is_none()
    }
}

#[derive(Debug)]
pub struct ShadowsocksServerWriter {
    sealer: ChunkCipher,
    /// The response and request salts, until the response header is sent.
    salts: Option<Vec<u8>>,
}

impl ShadowsocksServerWriter {
    /// Space to leave before the payload of the next record.
    pub fn prefix_len(&self) -> usize {
        self.salts.as_ref().map_or(0, |salts| salts.len() + 1 + 8) + LENGTH_LEN
    }

    /// Encrypts the payload after the prefix in place and completes the record around it.
    /// The first record includes the response header, so both leave in one write.
    pub fn seal(&mut self, record: &mut BytesMut) -> Result<()> {
        let (mut head, payload) = record.split_at_mut(self.prefix_len());
        let length = u16::try_from(payload.len())
            .map_err(|_| cipher_error(CipherError::EncryptionFailed))?;
        if let Some(salts) = self.salts.take() {
            let (response, request) = salts.split_at(salts.len() / 2);
            let (salt, header) = head.split_at_mut(response.len());
            salt.copy_from_slice(response);
            header[0] = HEADER_TYPE_SERVER;
            header[1..9].copy_from_slice(&unix_time().to_be_bytes());
            header[9..9 + request.len()].copy_from_slice(request);
            head = header;
        }
        let (header, tag) = head.split_at_mut(head.len() - TAG_LEN);
        let end = header.len() - 2;
        header[end..].copy_from_slice(&length.to_be_bytes());
        tag.copy_from_slice(&self.sealer.seal_in_place(header)?);
        let tag = self.sealer.seal_in_place(payload)?;
        record.extend_from_slice(&tag);
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in super::super) fn server(method: &str, users: u8) -> ShadowsocksServer {
        let cipher = ShadowsocksCipher::from_method(method).unwrap();
        let key = |byte| crate::utilities::base64::encode(&vec![byte; cipher.key_len()]);
        ShadowsocksServer::new(&ShadowsocksServerConfiguration {
            listen: "[::]:1".parse().unwrap(),
            method: method.into(),
            password: key(1),
            users: (0..users)
                .map(|n| ShadowsocksServerUser {
                    name: n.to_string(),
                    password: key(n + 2),
                })
                .collect(),
            tcp: true,
            udp: true,
        })
        .unwrap()
    }

    #[test]
    fn salts_expire_after_a_minute_and_a_full_pool_refuses() {
        let mut pool = SaltPool::default();
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        assert!(pool.insert(&[1; 16], start));
        assert!(!pool.insert(&[1; 16], after(60)));
        assert!(pool.insert(&[1; 16], after(61)));
        for n in 1..MAX_SALTS as u32 {
            assert!(pool.insert(&n.to_be_bytes(), after(62)));
        }
        assert!(!pool.insert(&[2; 32], after(63)));
        assert!(!pool.insert(&[1; 16], after(121)));
        assert!(pool.insert(&[2; 32], after(122)));
        assert!(pool.insert(&[3; 32], after(123)));
        assert_eq!((pool.known.len(), pool.expiry.len()), (2, 2));
    }

    #[test]
    fn records_survive_any_fragmentation_and_decrypt_in_place() {
        let cipher = ShadowsocksCipher::Blake3Aes128Gcm;
        let mut client = ChunkCipher::new(cipher, &[7; 16]).unwrap();
        let payload: Vec<_> = (0..70_000).map(|i| i as u8).collect();
        let mut wire = Vec::new();
        // An empty record is valid and carries nothing.
        client.seal_append(&[0, 0], &mut wire).unwrap();
        client.seal_append(&[], &mut wire).unwrap();
        client
            .seal_chunks(&[&payload[..65535]], 65535, &mut wire)
            .unwrap();
        client
            .seal_chunks(&[&payload[65535..]], 1000, &mut wire)
            .unwrap();
        let reader = || ShadowsocksServerReader {
            opener: ChunkCipher::new(cipher, &[7; 16]).unwrap(),
            buffer: BytesMut::new(),
            pending: None,
            first: Some(Bytes::from_static(b"first")),
        };
        for size in [1, 17, 1460, 65536, wire.len()] {
            let mut reader = reader();
            assert_eq!(reader.next_payload().unwrap().unwrap(), &b"first"[..]);
            let mut received = Vec::new();
            for data in wire.chunks(size) {
                reader.buffer.extend_from_slice(data);
                while let Some(data) = reader.next_payload().unwrap() {
                    received.extend_from_slice(&data);
                }
            }
            assert!(received == payload && reader.at_boundary());
        }
        let mut reader = reader();
        reader.first = None;
        reader.buffer.extend_from_slice(&wire);
        let base = reader.buffer.as_ptr();
        let first = reader.next_payload().unwrap().unwrap();
        assert_eq!(first.as_ptr(), base.wrapping_add(2 * LENGTH_LEN + TAG_LEN));
        *reader.buffer.last_mut().unwrap() ^= 1;
        assert!((0..5).any(|_| reader.next_payload().is_err()));
    }
}
