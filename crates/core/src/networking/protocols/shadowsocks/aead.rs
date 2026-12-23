use bytes::Bytes;

use super::cipher::ShadowsocksCipher;
use super::cipher_error;
use super::key_derivation::derive_subkey;
use crate::crypto::aead::{Aead, TAG_LEN};
use crate::crypto::random;
use crate::{CipherError, Result};

pub(super) const MAX_PAYLOAD_LEN: usize = 0x3FFF;
const NONCE_LEN: usize = 12;

#[derive(Debug)]
pub(super) struct ChunkCipher {
    aead: Aead,
    nonce: [u8; NONCE_LEN],
}

impl ChunkCipher {
    pub(super) fn new(cipher: ShadowsocksCipher, key: &[u8]) -> Result<Self> {
        let algorithm = cipher
            .aead_algorithm()
            .ok_or_else(|| cipher_error(CipherError::InvalidKey))?;
        let aead = Aead::new(algorithm, key).map_err(|_| cipher_error(CipherError::InvalidKey))?;
        Ok(Self {
            aead,
            nonce: [0; NONCE_LEN],
        })
    }

    pub(super) const fn sealed_len(length: usize, max_payload: usize) -> usize {
        length + length.div_ceil(max_payload) * (2 + 2 * TAG_LEN)
    }

    pub(super) fn seal_append(&mut self, plaintext: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let start = output.len();
        output.extend_from_slice(plaintext);
        self.seal_tail(output, start)
    }

    pub(super) fn seal_tail(&mut self, output: &mut Vec<u8>, start: usize) -> Result<()> {
        let tag = self.seal_in_place(&mut output[start..])?;
        output.extend_from_slice(&tag);
        Ok(())
    }

    pub(super) fn seal_in_place(&mut self, data: &mut [u8]) -> Result<[u8; TAG_LEN]> {
        let mut tag = [0u8; TAG_LEN];
        self.aead
            .seal_in_place(&self.nonce, &[], data, &mut tag)
            .map_err(|_| cipher_error(CipherError::EncryptionFailed))?;
        self.advance();
        Ok(tag)
    }

    pub(super) fn open_append(&mut self, sealed: &[u8], output: &mut Vec<u8>) -> Result<usize> {
        let opened = self
            .aead
            .open_append(&self.nonce, &[], sealed, output)
            .map_err(|_| cipher_error(CipherError::DecryptionFailed))?;
        self.advance();
        Ok(opened)
    }

    pub(super) fn open_in_place(&mut self, sealed: &mut [u8]) -> Result<()> {
        let length = sealed
            .len()
            .checked_sub(TAG_LEN)
            .ok_or_else(|| cipher_error(CipherError::DecryptionFailed))?;
        let (ciphertext, tag) = sealed.split_at_mut(length);
        self.aead
            .open_in_place(&self.nonce, &[], ciphertext, tag)
            .map_err(|_| cipher_error(CipherError::DecryptionFailed))?;
        self.advance();
        Ok(())
    }

    pub(super) fn open_length(&mut self, sealed: &[u8]) -> Result<usize> {
        let mut length: [u8; 2 + TAG_LEN] = sealed
            .try_into()
            .map_err(|_| cipher_error(CipherError::DecryptionFailed))?;
        self.open_in_place(&mut length)?;
        Ok(usize::from(u16::from_be_bytes([length[0], length[1]])))
    }

    pub(super) fn seal_chunks(
        &mut self,
        parts: &[&[u8]],
        max_payload: usize,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let mut remaining: usize = parts.iter().map(|part| part.len()).sum();
        let mut parts = parts.iter().copied();
        let mut current: &[u8] = &[];
        while remaining > 0 {
            let chunk_len = remaining.min(max_payload);
            self.seal_append(&(chunk_len as u16).to_be_bytes(), output)?;
            let start = output.len();
            let mut needed = chunk_len;
            while needed > 0 {
                if current.is_empty() {
                    current = parts.next().unwrap_or_default();
                    continue;
                }
                let (taken, rest) = current.split_at(current.len().min(needed));
                output.extend_from_slice(taken);
                needed -= taken.len();
                current = rest;
            }
            self.seal_tail(output, start)?;
            remaining -= chunk_len;
        }
        Ok(())
    }

    fn advance(&mut self) {
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
}

#[derive(Debug)]
pub struct ShadowsocksAeadWriter {
    salt: Vec<u8>,
    chunks: Option<ChunkCipher>,
    salt_written: bool,
}

impl ShadowsocksAeadWriter {
    pub fn new(cipher: ShadowsocksCipher, master_key: &[u8]) -> Result<Self> {
        if cipher == ShadowsocksCipher::None {
            return Ok(Self {
                salt: Vec::new(),
                chunks: None,
                salt_written: true,
            });
        }
        let salt = random::bytes(cipher.salt_len());
        let subkey = derive_subkey(master_key, &salt, cipher.key_len());
        Ok(Self {
            chunks: Some(ChunkCipher::new(cipher, &subkey)?),
            salt,
            salt_written: false,
        })
    }

    pub fn seal(&mut self, parts: &[&[u8]]) -> Result<Bytes> {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let Some(chunks) = &mut self.chunks else {
            return Ok(Bytes::from(parts.concat()));
        };
        let prefix = if self.salt_written {
            0
        } else {
            self.salt.len()
        };
        let mut output =
            Vec::with_capacity(prefix + ChunkCipher::sealed_len(length, MAX_PAYLOAD_LEN));
        if !self.salt_written {
            output.extend_from_slice(&self.salt);
            self.salt_written = true;
        }
        chunks.seal_chunks(parts, MAX_PAYLOAD_LEN, &mut output)?;
        Ok(Bytes::from(output))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReaderState {
    WaitingSalt,
    ReadingLength,
    ReadingPayload(usize),
}

#[derive(Debug)]
pub struct ShadowsocksAeadReader {
    cipher: ShadowsocksCipher,
    master_key: Vec<u8>,
    chunks: Option<ChunkCipher>,
    state: ReaderState,
    buffer: Vec<u8>,
}

impl ShadowsocksAeadReader {
    pub fn new(cipher: ShadowsocksCipher, master_key: &[u8]) -> Self {
        Self {
            cipher,
            master_key: master_key.to_vec(),
            chunks: None,
            state: ReaderState::WaitingSalt,
            buffer: Vec::new(),
        }
    }

    pub fn open(&mut self, ciphertext: Bytes) -> Result<Bytes> {
        if self.cipher == ShadowsocksCipher::None {
            return Ok(ciphertext);
        }

        let mut buffered = std::mem::take(&mut self.buffer);
        let data: &[u8] = if buffered.is_empty() {
            &ciphertext
        } else {
            buffered.extend_from_slice(&ciphertext);
            &buffered
        };

        let mut output = Vec::new();
        let mut head = 0;
        loop {
            let remaining = &data[head..];
            match self.state {
                ReaderState::WaitingSalt => {
                    let Some(salt) = remaining.get(..self.cipher.salt_len()) else {
                        break;
                    };
                    let subkey = derive_subkey(&self.master_key, salt, self.cipher.key_len());
                    self.chunks = Some(ChunkCipher::new(self.cipher, &subkey)?);
                    head += salt.len();
                    self.state = ReaderState::ReadingLength;
                }
                ReaderState::ReadingLength => {
                    let Some(sealed) = remaining.get(..2 + TAG_LEN) else {
                        break;
                    };
                    let length = self.chunk_cipher()?.open_length(sealed)?;
                    head += sealed.len();
                    self.state = ReaderState::ReadingPayload(length);
                }
                ReaderState::ReadingPayload(length) => {
                    let Some(sealed) = remaining.get(..length + TAG_LEN) else {
                        break;
                    };
                    if output.capacity() == 0 {
                        output.reserve_exact(remaining.len());
                    }
                    self.chunk_cipher()?.open_append(sealed, &mut output)?;
                    head += sealed.len();
                    self.state = ReaderState::ReadingLength;
                }
            }
        }

        if buffered.is_empty() {
            self.buffer = ciphertext[head..].to_vec();
        } else {
            buffered.drain(..head);
            self.buffer = buffered;
        }
        Ok(Bytes::from(output))
    }

    fn chunk_cipher(&mut self) -> Result<&mut ChunkCipher> {
        self.chunks
            .as_mut()
            .ok_or_else(|| cipher_error(CipherError::DecryptionFailed))
    }
}

pub(super) fn seal_datagram(
    cipher: ShadowsocksCipher,
    master_key: &[u8],
    parts: &[&[u8]],
) -> Result<Vec<u8>> {
    if cipher == ShadowsocksCipher::None {
        return Ok(parts.concat());
    }
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let salt = random::bytes(cipher.salt_len());
    let subkey = derive_subkey(master_key, &salt, cipher.key_len());
    let mut output = Vec::with_capacity(salt.len() + length + TAG_LEN);
    output.extend_from_slice(&salt);
    let start = output.len();
    for part in parts {
        output.extend_from_slice(part);
    }
    ChunkCipher::new(cipher, &subkey)?.seal_tail(&mut output, start)?;
    Ok(output)
}

pub(super) fn open_datagram(
    cipher: ShadowsocksCipher,
    master_key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    if cipher == ShadowsocksCipher::None {
        return Ok(data.to_vec());
    }
    if data.len() <= cipher.salt_len() + cipher.tag_len() {
        return Err(cipher_error(CipherError::DecryptionFailed));
    }
    let (salt, sealed) = data.split_at(cipher.salt_len());
    let subkey = derive_subkey(master_key, salt, cipher.key_len());
    let mut output = Vec::with_capacity(sealed.len() - TAG_LEN);
    ChunkCipher::new(cipher, &subkey)?.open_append(sealed, &mut output)?;
    Ok(output)
}
