//! Server side of SIP022 UDP sessions.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::cipher_error;
use super::key_derivation::derive_session_key;
use super::server::ShadowsocksServer;
use super::shadowsocks2022::{HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN, is_fresh};
use crate::crypto::CryptoError;
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::crypto::aes::BlockCipher;
use crate::crypto::random;
use crate::networking::protocols::core::socks_address;
use crate::utilities::unix_time;
use crate::{CipherError, Result};

const SESSION_HEADER_LEN: usize = 16;
const XCHACHA_NONCE_LEN: usize = 24;
const MAX_SESSIONS: usize = 1024;
const SESSION_IDLE: Duration = Duration::from_secs(300);
// A forgotten session accepts its old packets again until their timestamps expire.
const SESSION_MINIMUM: Duration = Duration::from_secs(60);

const WINDOW_WORDS: usize = 32;
const WINDOW: u64 = (WINDOW_WORDS as u64 - 1) * 64;

/// Packet IDs in a ring of words, as in RFC 6479.
#[derive(Debug, Default)]
struct ReplayWindow {
    /// One more than the highest accepted ID.
    next: u64,
    seen: [u64; WINDOW_WORDS],
}

impl ReplayWindow {
    fn slot(id: u64) -> (usize, u64) {
        ((id / 64) as usize % WINDOW_WORDS, 1 << (id % 64))
    }

    fn admits(&self, id: u64) -> bool {
        if id >= self.next {
            return id != u64::MAX;
        }
        let (word, bit) = Self::slot(id);
        self.next - id <= WINDOW && self.seen[word] & bit == 0
    }

    fn insert(&mut self, id: u64) {
        if id >= self.next {
            // Clear the words that the ring reuses for new IDs.
            let old = self.next.div_ceil(64);
            let new = id / 64 + 1;
            for word in old.max(new.saturating_sub(WINDOW_WORDS as u64))..new {
                self.seen[word as usize % WINDOW_WORDS] = 0;
            }
            self.next = id + 1;
        }
        let (word, bit) = Self::slot(id);
        self.seen[word] |= bit;
    }
}

#[derive(Debug)]
enum Opener {
    /// Decrypts the separate header and identity. Each session has its own body key.
    Aes(BlockCipher),
    ChaCha(Aead),
}

#[derive(Debug)]
struct Session<T> {
    /// Absent with ChaCha, which uses the server key for every session.
    opener: Option<Aead>,
    window: ReplayWindow,
    last: Instant,
    state: T,
}

/// Decrypts client packets and tracks a caller-defined state for each client session.
#[derive(Debug)]
pub struct ShadowsocksUdpServer<T> {
    server: Arc<ShadowsocksServer>,
    opener: Opener,
    sessions: HashMap<[u8; 8], Session<T>>,
}

impl<T> ShadowsocksUdpServer<T> {
    pub fn new(server: Arc<ShadowsocksServer>) -> Result<Self> {
        let opener = if server.cipher.is_chacha() {
            Aead::new(AeadAlgorithm::XChaCha20Poly1305, &server.psk).map(Opener::ChaCha)
        } else {
            BlockCipher::decryptor(&server.psk).map(Opener::Aes)
        }
        .map_err(|_| cipher_error(CipherError::InvalidKey))?;
        Ok(Self {
            server,
            opener,
            sessions: HashMap::new(),
        })
    }

    /// Decrypts a packet in place. Invalid and repeated packets return nothing and leave
    /// all sessions unchanged. `create` builds the state for a new client session.
    pub fn open<'a, A>(
        &'a mut self,
        packet: &'a mut [u8],
        address: impl FnOnce(u8, &[u8], u16) -> Option<A>,
        create: impl FnOnce(ShadowsocksUdpSealer) -> T,
    ) -> Option<(&'a mut T, A, &'a [u8])> {
        let server = &self.server;
        let mut created = None;
        let (user, header, body) = match &mut self.opener {
            Opener::Aes(block) => {
                let (header, rest) = packet.split_first_chunk_mut::<SESSION_HEADER_LEN>()?;
                block.apply(header).ok()?;
                let (identity, sealed) = rest.split_at_mut_checked(server.identity_len())?;
                let mut user = 0;
                let opener = match self.sessions.get_mut(&header[..8]) {
                    Some(session) => {
                        if !session.window.admits(packet_id(header)) {
                            return None;
                        }
                        session.opener.as_mut()?
                    }
                    None => {
                        if let Some(identity) = identity.first_chunk_mut() {
                            block.apply(identity).ok()?;
                            for (byte, mask) in identity.iter_mut().zip(*header) {
                                *byte ^= mask;
                            }
                            user = server.user(identity)?;
                        }
                        let key = derive_session_key(
                            &server.users[user],
                            &header[..8],
                            server.cipher.key_len(),
                        );
                        created.insert(Aead::new(server.cipher.aead_algorithm()?, &key).ok()?)
                    }
                };
                let body = open(opener, &header[4..], sealed)?;
                (user, *header, body)
            }
            Opener::ChaCha(opener) => {
                let (nonce, sealed) = packet.split_first_chunk_mut::<XCHACHA_NONCE_LEN>()?;
                let (header, body) = open(opener, nonce, sealed)?.split_first_chunk()?;
                (0, *header, body)
            }
        };

        let (kind, rest) = body.split_first()?;
        let (epoch, rest) = rest.split_first_chunk()?;
        let (padding, rest) = rest.split_first_chunk()?;
        if *kind != HEADER_TYPE_CLIENT || !is_fresh(u64::from_be_bytes(*epoch)) {
            return None;
        }
        let rest = rest.get(usize::from(u16::from_be_bytes(*padding))..)?;
        let (kind, host, port, payload) = socks_address::split(rest)?;
        let destination = address(kind, host, port)?;

        let id = *header.first_chunk()?;
        let packet_id = packet_id(&header);
        let now = Instant::now();
        if !self.sessions.contains_key(&id) {
            if packet_id == u64::MAX || !self.make_room(now) {
                return None;
            }
            let sealer = ShadowsocksUdpSealer::new(&self.server, user, id).ok()?;
            self.sessions.insert(
                id,
                Session {
                    opener: created,
                    window: ReplayWindow::default(),
                    last: now,
                    state: create(sealer),
                },
            );
        }
        let session = self.sessions.get_mut(&id)?;
        if !session.window.admits(packet_id) {
            return None;
        }
        session.window.insert(packet_id);
        session.last = now;
        Some((&mut session.state, destination, payload))
    }

    fn make_room(&mut self, now: Instant) -> bool {
        self.sessions
            .retain(|_, session| now.duration_since(session.last) < SESSION_IDLE);
        if self.sessions.len() < MAX_SESSIONS {
            return true;
        }
        let oldest = self
            .sessions
            .iter()
            .min_by_key(|(_, session)| session.last)
            .filter(|(_, session)| now.duration_since(session.last) > SESSION_MINIMUM)
            .map(|(id, _)| *id);
        oldest.is_some_and(|id| self.sessions.remove(&id).is_some())
    }
}

fn packet_id(header: &[u8; SESSION_HEADER_LEN]) -> u64 {
    u64::from_be_bytes(header[8..].try_into().unwrap_or_default())
}

fn open<'a>(opener: &mut Aead, nonce: &[u8], sealed: &'a mut [u8]) -> Option<&'a [u8]> {
    let (body, tag) = sealed.split_at_mut_checked(sealed.len().checked_sub(TAG_LEN)?)?;
    opener.open_in_place(nonce, &[], body, tag).ok()?;
    Some(body)
}

#[derive(Debug)]
struct SealState {
    packet: u64,
    aead: Aead,
    /// Encrypts the separate header. ChaCha packets have none.
    block: Option<BlockCipher>,
}

/// Encrypts the replies of one session. Its flows share the packet counter.
#[derive(Debug)]
pub struct ShadowsocksUdpSealer {
    client: [u8; 8],
    session: [u8; 8],
    state: Mutex<SealState>,
}

impl ShadowsocksUdpSealer {
    fn new(
        server: &ShadowsocksServer,
        user: usize,
        client: [u8; 8],
    ) -> std::result::Result<Self, CryptoError> {
        let session = loop {
            let id = random::array();
            if id != client {
                break id;
            }
        };
        let psk = &server.users[user];
        let (aead, block) = if server.cipher.is_chacha() {
            (Aead::new(AeadAlgorithm::XChaCha20Poly1305, psk)?, None)
        } else {
            let key = derive_session_key(psk, &session, server.cipher.key_len());
            let algorithm = server.cipher.aead_algorithm().ok_or(CryptoError)?;
            (
                Aead::new(algorithm, &key)?,
                Some(BlockCipher::encryptor(psk)?),
            )
        };
        Ok(Self {
            client,
            session,
            state: Mutex::new(SealState {
                packet: 0,
                aead,
                block,
            }),
        })
    }

    /// Replaces `packet` with the encrypted reply from an encoded SOCKS address.
    pub fn seal(&self, address: &[u8], payload: &[u8], packet: &mut Vec<u8>) -> Result<()> {
        // Like the client, hide the lengths of DNS messages only.
        let padding = if address.ends_with(&53u16.to_be_bytes()) && payload.len() < MAX_PADDING_LEN
        {
            random::below((MAX_PADDING_LEN - payload.len()) as u32) as usize + 1
        } else {
            0
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut header = [0; SESSION_HEADER_LEN];
        header[..8].copy_from_slice(&self.session);
        header[8..].copy_from_slice(&state.packet.to_be_bytes());
        state.packet += 1;

        packet.clear();
        let mut random_nonce = [0; XCHACHA_NONCE_LEN];
        let (nonce, start) = if state.block.is_some() {
            (&header[4..], SESSION_HEADER_LEN)
        } else {
            random::fill(&mut random_nonce);
            packet.extend_from_slice(&random_nonce);
            (&random_nonce[..], XCHACHA_NONCE_LEN)
        };
        packet.extend_from_slice(&header);
        packet.push(HEADER_TYPE_SERVER);
        packet.extend_from_slice(&unix_time().to_be_bytes());
        packet.extend_from_slice(&self.client);
        packet.extend_from_slice(&(padding as u16).to_be_bytes());
        packet.resize(packet.len() + padding, 0);
        packet.extend_from_slice(address);
        packet.extend_from_slice(payload);
        let mut tag = [0; TAG_LEN];
        let mut sealed = state
            .aead
            .seal_in_place(nonce, &[], &mut packet[start..], &mut tag);
        if let Some(block) = &mut state.block
            && let Some(header) = packet.first_chunk_mut()
        {
            sealed = sealed.and_then(|()| block.apply(header));
        }
        sealed.map_err(|_| cipher_error(CipherError::EncryptionFailed))?;
        packet.extend_from_slice(&tag);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::configuration::ShadowsocksConfiguration;
    use super::super::server::tests::server;
    use super::super::udp::{ShadowsocksUdpCodec, ShadowsocksUdpMode};
    use super::*;
    use crate::utilities::base64;

    #[test]
    fn replay_window_accepts_each_id_once() {
        let mut window = ReplayWindow::default();
        let mut accept = |id| {
            let admitted = window.admits(id);
            if admitted {
                window.insert(id);
            }
            admitted
        };
        for id in [0, 1, 63, 64, 65, 62, 2000, 100, 1999] {
            assert!(accept(id), "{id}");
            assert!(!accept(id), "{id}");
        }
        // 2001 - 1984 is the oldest ID in the window.
        assert!(accept(17) && !accept(16));
        assert!(accept(1_000_000));
        for id in 1_000_001 - WINDOW..1_000_000 {
            assert!(accept(id) && !accept(id), "{id}");
        }
        assert!(!accept(1_000_000 - WINDOW) && !accept(2000));
        assert!(accept(u64::MAX - 1));
        assert!(!accept(u64::MAX) && !accept(u64::MAX - 1));
    }

    fn client(method: &str, keys: &[u8]) -> ShadowsocksUdpCodec {
        let len = super::super::ShadowsocksCipher::from_method(method)
            .unwrap()
            .key_len();
        let keys: Vec<_> = keys
            .iter()
            .map(|&k| base64::encode(&vec![k; len]))
            .collect();
        let configuration = ShadowsocksConfiguration {
            password: keys.join(":"),
            method: method.into(),
        };
        ShadowsocksUdpCodec::new(ShadowsocksUdpMode::for_configuration(&configuration).unwrap())
    }

    fn receive(
        server: &mut ShadowsocksUdpServer<ShadowsocksUdpSealer>,
        packet: &[u8],
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut packet = packet.to_vec();
        let mut reply = Vec::new();
        let (sealer, address, payload) = server.open(
            &mut packet,
            |kind, host, port| Some((kind, host.to_vec(), port)),
            |sealer| sealer,
        )?;
        assert_eq!(address, (3, b"a.test".to_vec(), 53));
        let address = socks_address::encode("a.test", 53).unwrap();
        sealer.seal(&address, b"reply", &mut reply).unwrap();
        Some((payload.to_vec(), reply))
    }

    #[test]
    fn sessions_use_the_key_of_their_user() {
        for (method, users) in [
            ("2022-blake3-aes-128-gcm", 0),
            ("2022-blake3-aes-256-gcm", 0),
            ("2022-blake3-chacha20-poly1305", 0),
            ("2022-blake3-aes-128-gcm", 2),
            ("2022-blake3-aes-256-gcm", 2),
        ] {
            let mut server = ShadowsocksUdpServer::new(Arc::new(server(method, users))).unwrap();
            let (valid, invalid): (&[&[u8]], &[&[u8]]) = match users {
                0 => (&[&[1]], &[&[2]]),
                _ => (&[&[1, 2], &[1, 3]], &[&[1], &[2], &[1, 4], &[4, 2]]),
            };
            let mut plain = Vec::new();
            for keys in valid {
                let mut client = client(method, keys);
                for payload in [&b"one"[..], b"two"] {
                    let packet = client.encrypt(payload, "a.test", 53).unwrap();
                    let mut corrupt = packet.clone();
                    *corrupt.last_mut().unwrap() ^= 1;
                    assert!(receive(&mut server, &corrupt).is_none());
                    let (data, reply) = receive(&mut server, &packet).unwrap();
                    assert_eq!(data, payload);
                    assert!(receive(&mut server, &packet).is_none());
                    let reply = client.decrypt(&reply, &mut plain).unwrap();
                    assert_eq!(
                        (&*reply.host, reply.port, reply.payload),
                        ("a.test", 53, &b"reply"[..])
                    );
                    for len in 0..packet.len() {
                        assert!(receive(&mut server, &packet[..len]).is_none());
                    }
                }
            }
            for keys in invalid {
                let packet = client(method, keys).encrypt(b"x", "a.test", 53).unwrap();
                assert!(receive(&mut server, &packet).is_none(), "{method} {keys:?}");
            }
            assert_eq!(server.sessions.len(), valid.len());
        }
    }

    #[test]
    fn stale_timestamps_are_ignored() {
        let configuration = server("2022-blake3-chacha20-poly1305", 0);
        let mut server = ShadowsocksUdpServer::new(Arc::new(configuration)).unwrap();
        for (age, accepted) in [(-32, false), (-29, true), (29, true), (32, false)] {
            let mut body = random::bytes(8);
            body.extend(0u64.to_be_bytes());
            body.push(HEADER_TYPE_CLIENT);
            body.extend((unix_time() as i64 - age).to_be_bytes());
            body.extend(0u16.to_be_bytes());
            body.extend(socks_address::encode("a.test", 53).unwrap());
            let mut packet = vec![3; XCHACHA_NONCE_LEN];
            Aead::new(AeadAlgorithm::XChaCha20Poly1305, &[1; 32])
                .unwrap()
                .seal_append(&[3; XCHACHA_NONCE_LEN], &[], &body, &mut packet)
                .unwrap();
            assert_eq!(receive(&mut server, &packet).is_some(), accepted, "{age}");
        }
    }

    #[test]
    fn full_table_keeps_recent_sessions() {
        let method = "2022-blake3-aes-128-gcm";
        let mut server = ShadowsocksUdpServer::new(Arc::new(server(method, 0))).unwrap();
        let mut first = client(method, &[1]);
        for n in 0..MAX_SESSIONS {
            let packet = if n == 0 {
                first.encrypt(b"x", "a.test", 53)
            } else {
                client(method, &[1]).encrypt(b"x", "a.test", 53)
            };
            assert!(receive(&mut server, &packet.unwrap()).is_some());
        }
        let packet = client(method, &[1]).encrypt(b"x", "a.test", 53).unwrap();
        assert!(receive(&mut server, &packet).is_none());
        assert!(receive(&mut server, &first.encrypt(b"x", "a.test", 53).unwrap()).is_some());
        let session = server.sessions.values_mut().next().unwrap();
        session.last -= SESSION_MINIMUM + Duration::from_secs(1);
        assert!(receive(&mut server, &packet).is_some());
        assert_eq!(server.sessions.len(), MAX_SESSIONS);
        for session in server.sessions.values_mut() {
            session.last -= SESSION_IDLE;
        }
        let packet = client(method, &[1]).encrypt(b"x", "a.test", 53).unwrap();
        assert!(receive(&mut server, &packet).is_some());
        assert_eq!(server.sessions.len(), 1);
    }
}
