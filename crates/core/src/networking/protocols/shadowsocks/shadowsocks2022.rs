use std::sync::{Mutex, OnceLock, PoisonError};

use bytes::{Buf, Bytes, BytesMut};

use super::aead::{ChunkCipher, MAX_PAYLOAD_LEN};
use super::cipher::ShadowsocksCipher;
use super::cipher_error;
use super::key_derivation::{blake3_hash16, derive_identity_subkey, derive_session_key};
use crate::crypto::aead::TAG_LEN;
use crate::crypto::digest::constant_time_eq;
use crate::crypto::{aes, random};
use crate::networking::protocols::core::ProxyConnection;
use crate::networking::transport::ByteTransport;
use crate::utilities::unix_time;
use crate::{CipherError, Result};

pub(super) const HEADER_TYPE_CLIENT: u8 = 0;
pub(super) const HEADER_TYPE_SERVER: u8 = 1;
pub(super) const MAX_PADDING_LEN: usize = 900;
pub(super) const MAX_TIMESTAMP_DIFF: u64 = 30;

pub(super) fn is_fresh(epoch: u64) -> bool {
    unix_time().abs_diff(epoch) <= MAX_TIMESTAMP_DIFF
}

#[derive(Debug)]
struct Keys {
    cipher: ShadowsocksCipher,
    psk_list: Vec<Vec<u8>>,
    psk_hashes: Vec<[u8; 16]>,
    request_salt: OnceLock<Vec<u8>>,
}

impl Keys {
    fn psk(&self) -> &[u8] {
        self.psk_list.last().map_or(&[], Vec::as_slice)
    }
}

#[derive(Debug)]
struct SendState {
    address_header: Option<Vec<u8>>,
    cipher: Option<ChunkCipher>,
}

impl SendState {
    fn seal(&mut self, keys: &Keys, payload: &[u8]) -> Result<Bytes> {
        if let Some(address_header) = self.address_header.take() {
            return self.build_request(keys, payload, &address_header);
        }
        let sealer = self
            .cipher
            .as_mut()
            .ok_or_else(|| cipher_error(CipherError::EncryptionFailed))?;
        let mut output =
            Vec::with_capacity(ChunkCipher::sealed_len(payload.len(), MAX_PAYLOAD_LEN));
        sealer.seal_chunks(&[payload], MAX_PAYLOAD_LEN, &mut output)?;
        Ok(Bytes::from(output))
    }

    fn build_request(
        &mut self,
        keys: &Keys,
        payload: &[u8],
        address_header: &[u8],
    ) -> Result<Bytes> {
        let key_len = keys.cipher.key_len();
        let salt = random::bytes(key_len);
        let session_key = derive_session_key(keys.psk(), &salt, key_len);
        let mut sealer = ChunkCipher::new(keys.cipher, &session_key)?;

        let first_payload_len = payload.len().min(0xFFFF - address_header.len() - 2);
        let padding_len = if first_payload_len < MAX_PADDING_LEN {
            random::below(MAX_PADDING_LEN as u32) as usize + 1
        } else {
            0
        };
        let variable_header_len = address_header.len() + 2 + padding_len + first_payload_len;
        let (first_payload, rest) = payload.split_at(first_payload_len);

        let mut output = Vec::with_capacity(
            salt.len()
                + (keys.psk_list.len() - 1) * aes::BLOCK_LEN
                + 11
                + TAG_LEN
                + variable_header_len
                + TAG_LEN
                + ChunkCipher::sealed_len(rest.len(), MAX_PAYLOAD_LEN),
        );
        output.extend_from_slice(&salt);

        for (index, psk_hash) in keys.psk_hashes.iter().enumerate() {
            let identity_subkey = derive_identity_subkey(&keys.psk_list[index], &salt, key_len);
            let header = aes::encrypt_block(&identity_subkey, psk_hash)
                .map_err(|_| cipher_error(CipherError::EncryptionFailed))?;
            output.extend_from_slice(&header);
        }

        let start = output.len();
        output.push(HEADER_TYPE_CLIENT);
        output.extend_from_slice(&unix_time().to_be_bytes());
        output.extend_from_slice(&(variable_header_len as u16).to_be_bytes());
        sealer.seal_tail(&mut output, start)?;

        let start = output.len();
        output.extend_from_slice(address_header);
        output.extend_from_slice(&(padding_len as u16).to_be_bytes());
        output.resize(output.len() + padding_len, 0);
        output.extend_from_slice(first_payload);
        sealer.seal_tail(&mut output, start)?;

        sealer.seal_chunks(&[rest], MAX_PAYLOAD_LEN, &mut output)?;

        let _ = keys.request_salt.set(salt);
        self.cipher = Some(sealer);
        Ok(Bytes::from(output))
    }
}

#[derive(Debug, Default)]
struct ReceiveState {
    cipher: Option<ChunkCipher>,
    buffer: BytesMut,
    pending_payload_len: Option<usize>,
}

impl ReceiveState {
    fn needed(&self, keys: &Keys) -> usize {
        if self.cipher.is_none() {
            2 * keys.cipher.key_len() + 11 + TAG_LEN
        } else {
            self.pending_payload_len.unwrap_or(2) + TAG_LEN
        }
    }

    // Response headers and data share the payload format. Return one plaintext slice
    // without its length and tag to avoid copying adjacent records.
    fn next(&mut self, keys: &Keys) -> Result<Option<Bytes>> {
        while self.buffer.len() >= self.needed(keys) {
            let needed = self.needed(keys);
            let Some(opener) = self.cipher.as_mut() else {
                let mut record = self.buffer.split_to(needed);
                self.parse_response_header(keys, &mut record)?;
                continue;
            };
            if let Some(length) = self.pending_payload_len.take() {
                let mut record = self.buffer.split_to(needed);
                opener.open_in_place(&mut record)?;
                if length != 0 {
                    record.truncate(length);
                    return Ok(Some(record.freeze()));
                }
            } else {
                self.pending_payload_len = Some(opener.open_length(&self.buffer[..needed])?);
                self.buffer.advance(needed);
            }
        }
        Ok(None)
    }

    fn parse_response_header(&mut self, keys: &Keys, record: &mut [u8]) -> Result<()> {
        let key_len = keys.cipher.key_len();
        let (salt, header) = record.split_at_mut(key_len);
        let session_key = derive_session_key(keys.psk(), salt, key_len);
        let mut opener = ChunkCipher::new(keys.cipher, &session_key)?;
        opener.open_in_place(header)?;
        if header[0] != HEADER_TYPE_SERVER {
            return Err(cipher_error(CipherError::MalformedHeader));
        }
        let epoch = u64::from_be_bytes(header[1..9].try_into().unwrap_or_default());
        if !is_fresh(epoch) {
            return Err(cipher_error(CipherError::StaleTimestamp));
        }
        if let Some(request_salt) = keys.request_salt.get()
            && !constant_time_eq(&header[9..9 + key_len], request_salt)
        {
            return Err(cipher_error(CipherError::ReplayedSalt));
        }
        let variable_header_len = usize::from(u16::from_be_bytes([
            header[9 + key_len],
            header[10 + key_len],
        ]));
        self.cipher = Some(opener);
        self.pending_payload_len = Some(variable_header_len);
        Ok(())
    }
}

#[derive(Debug)]
pub struct Shadowsocks2022Connection<T> {
    transport: T,
    keys: Keys,
    send_turn: tokio::sync::Mutex<()>,
    send_state: Mutex<SendState>,
    receive_state: tokio::sync::Mutex<ReceiveState>,
}

impl<T: ByteTransport> Shadowsocks2022Connection<T> {
    pub fn new(
        transport: T,
        cipher: ShadowsocksCipher,
        psk_list: Vec<Vec<u8>>,
        address_header: Vec<u8>,
    ) -> Self {
        let psk_hashes = psk_list
            .iter()
            .skip(1)
            .map(|psk| blake3_hash16(psk))
            .collect();
        Self {
            transport,
            keys: Keys {
                cipher,
                psk_list,
                psk_hashes,
                request_salt: OnceLock::new(),
            },
            send_turn: tokio::sync::Mutex::new(()),
            send_state: Mutex::new(SendState {
                address_header: Some(address_header),
                cipher: None,
            }),
            receive_state: tokio::sync::Mutex::default(),
        }
    }
}

impl<T: ByteTransport> ProxyConnection for Shadowsocks2022Connection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let sealed = self
            .send_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seal(&self.keys, &data)?;
        self.transport.send(sealed).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut state = self.receive_state.lock().await;
        loop {
            if let Some(plaintext) = state.next(&self.keys)? {
                return Ok(Some(plaintext));
            }
            let needed = state.needed(&self.keys);
            if !self
                .transport
                .receive_buffered(
                    &mut state.buffer,
                    needed,
                    u16::MAX as usize + TAG_LEN + 2 + TAG_LEN,
                )
                .await?
            {
                return Ok(None);
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_response_and_multiple_authenticated_chunks() {
        let keys = Keys {
            cipher: ShadowsocksCipher::Blake3Aes128Gcm,
            psk_list: vec![vec![3; 16]],
            psk_hashes: vec![],
            request_salt: OnceLock::from(vec![4; 16]),
        };
        let salt = [5; 16];
        let key = derive_session_key(keys.psk(), &salt, 16);
        let mut cipher = ChunkCipher::new(keys.cipher, &key).unwrap();
        let mut wire = salt.to_vec();
        let mut header = vec![HEADER_TYPE_SERVER];
        header.extend_from_slice(&unix_time().to_be_bytes());
        header.extend_from_slice(&[4; 16]);
        header.extend_from_slice(&3u16.to_be_bytes());
        cipher.seal_append(&header, &mut wire).unwrap();
        cipher.seal_append(b"abc", &mut wire).unwrap();
        cipher
            .seal_chunks(&[b"defghijklmnop"], 5, &mut wire)
            .unwrap();
        for chunk_size in [1, 7, 18, 31, 64, wire.len()] {
            let mut reader = ReceiveState::default();
            let mut result = Vec::new();
            for data in wire.chunks(chunk_size) {
                reader.buffer.extend_from_slice(data);
                while let Some(chunk) = reader.next(&keys).unwrap() {
                    result.extend_from_slice(&chunk);
                }
            }
            assert_eq!(result, b"abcdefghijklmnop");
        }
        let mut reader = ReceiveState {
            buffer: BytesMut::from(&wire[..]),
            ..Default::default()
        };
        let base = reader.buffer.as_ptr();
        let first = reader.next(&keys).unwrap().unwrap();
        let second = reader.next(&keys).unwrap().unwrap();
        assert_eq!(first.as_ptr(), base.wrapping_add(59));
        assert_eq!(
            second.as_ptr(),
            base.wrapping_add(59 + 3 + TAG_LEN + 2 + TAG_LEN)
        );
        *reader.buffer.last_mut().unwrap() ^= 1;
        assert_eq!(reader.next(&keys).unwrap().unwrap(), &b"ijklm"[..]);
        assert!(reader.next(&keys).is_err());
        assert_eq!(first, &b"abc"[..]);
    }
}
