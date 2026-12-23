use boring::symm::{Cipher, Crypter, Mode};

use super::CryptoError;

pub const BLOCK_LEN: usize = 16;

fn ecb(key: &[u8]) -> Result<Cipher, CryptoError> {
    match key.len() {
        16 => Ok(Cipher::aes_128_ecb()),
        24 => Ok(Cipher::aes_192_ecb()),
        32 => Ok(Cipher::aes_256_ecb()),
        _ => Err(CryptoError),
    }
}

fn transform_block(
    key: &[u8],
    mode: Mode,
    block: &[u8; BLOCK_LEN],
) -> Result<[u8; BLOCK_LEN], CryptoError> {
    let mut block = *block;
    BlockCipher::new(key, mode)?.apply(&mut block)?;
    Ok(block)
}

pub fn encrypt_block(key: &[u8], block: &[u8; BLOCK_LEN]) -> Result<[u8; BLOCK_LEN], CryptoError> {
    transform_block(key, Mode::Encrypt, block)
}

pub fn decrypt_block(key: &[u8], block: &[u8; BLOCK_LEN]) -> Result<[u8; BLOCK_LEN], CryptoError> {
    transform_block(key, Mode::Decrypt, block)
}

/// Keeps the expanded key when a protocol transforms one block per packet.
pub struct BlockCipher(Crypter);

impl BlockCipher {
    fn new(key: &[u8], mode: Mode) -> Result<Self, CryptoError> {
        let mut crypter = Crypter::new(ecb(key)?, mode, key, None).map_err(|_| CryptoError)?;
        crypter.pad(false);
        Ok(Self(crypter))
    }

    pub fn encryptor(key: &[u8]) -> Result<Self, CryptoError> {
        Self::new(key, Mode::Encrypt)
    }

    pub fn decryptor(key: &[u8]) -> Result<Self, CryptoError> {
        Self::new(key, Mode::Decrypt)
    }

    pub fn apply(&mut self, block: &mut [u8; BLOCK_LEN]) -> Result<(), CryptoError> {
        let mut output = [0u8; BLOCK_LEN * 2];
        match self.0.update(block, &mut output) {
            Ok(BLOCK_LEN) => {
                block.copy_from_slice(&output[..BLOCK_LEN]);
                Ok(())
            }
            _ => Err(CryptoError),
        }
    }
}

impl std::fmt::Debug for BlockCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCipher").finish_non_exhaustive()
    }
}
