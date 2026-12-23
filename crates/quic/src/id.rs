use std::fmt;

use boring::hash::hmac_sha256;

use crate::random;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; Self::MAX_LEN],
}

impl ConnectionId {
    pub const MAX_LEN: usize = 20;
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; Self::MAX_LEN],
    };

    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > Self::MAX_LEN {
            return None;
        }
        let mut id = Self::EMPTY;
        id.len = bytes.len() as u8;
        id.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(id)
    }

    pub fn random(len: usize) -> Self {
        let mut id = Self::EMPTY;
        let len = len.min(Self::MAX_LEN);
        id.len = len as u8;
        random::fill(&mut id.bytes[..len]);
        id
    }

    /// Keeps the first half of another ID, which identifies the connection to its endpoint.
    pub(crate) fn copy_prefix(&mut self, other: &Self) {
        let len = self.len().min(other.len()) / 2;
        self.bytes[..len].copy_from_slice(&other.bytes[..len]);
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len()]
    }
}

impl AsRef<[u8]> for ConnectionId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_bytes()
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ConnectionId({self})")
    }
}

#[derive(Clone, Copy, Eq)]
pub struct StatelessResetToken([u8; Self::LEN]);

impl StatelessResetToken {
    pub const LEN: usize = 16;

    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn random() -> Self {
        let mut bytes = [0; Self::LEN];
        random::fill(&mut bytes);
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// Derives reset tokens from connection IDs, so that an endpoint can end connections of
/// an earlier process.
#[derive(Clone)]
pub struct StatelessResetKey([u8; 32]);

impl StatelessResetKey {
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    pub fn token(&self, id: &ConnectionId) -> StatelessResetToken {
        let hash = hmac_sha256(&self.0, id.as_bytes())
            .expect("HMAC accepts keys and messages of any length");
        let mut token = [0; StatelessResetToken::LEN];
        token.copy_from_slice(&hash[..StatelessResetToken::LEN]);
        StatelessResetToken(token)
    }
}

impl fmt::Debug for StatelessResetKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StatelessResetKey(..)")
    }
}

impl PartialEq for StatelessResetToken {
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(&other.0)
            .fold(0, |difference, (left, right)| difference | (left ^ right))
            == 0
    }
}

impl std::hash::Hash for StatelessResetToken {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for StatelessResetToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StatelessResetToken(..)")
    }
}
