use std::fmt;

use boring::mlkem::{Algorithm, MlKemPublicKey};

use super::error;
use crate::crypto::random;
use crate::utilities::base64;
use crate::{Error, ProxyError, Result};

fn invalid(detail: &str) -> Error {
    error(ProxyError::InvalidConfiguration {
        detail: detail.into(),
    })
}

fn malformed(detail: &str) -> Error {
    super::super::error(ProxyError::InvalidConfiguration {
        detail: format!("VLESS encryption (Parse: {detail})"),
    })
}

fn unsupported(feature: String) -> Error {
    error(ProxyError::Unsupported { feature })
}

fn invalid_segment(segment: &str) -> Error {
    unsupported(format!("invalid padding segment \"{segment}\""))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum XorMode {
    Native,
    XorPub,
    Random,
}

pub(super) enum Relay {
    X25519([u8; 32]),
    MlKem(MlKemPublicKey),
}

impl Relay {
    fn parse(text: &str) -> Result<Self> {
        let invalid_key = || malformed(&format!("invalid publicKey {text}"));
        if !matches!(text.len(), 43 | 44 | 1579 | 1580) {
            return Err(invalid_key());
        }
        let bytes = base64::decode_url(text)
            .filter(|bytes| base64::encode_url(bytes) == text.trim_end_matches('='))
            .ok_or_else(invalid_key)?;
        if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(Self::X25519(key));
        }
        MlKemPublicKey::from_slice(Algorithm::MlKem768, &bytes)
            .map(Self::MlKem)
            .map_err(|_| invalid("invalid ML-KEM-768 public key"))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(key) => key,
            Self::MlKem(key) => key.as_bytes(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Range {
    probability: u32,
    low: u32,
    high: u32,
}

impl Range {
    fn parse(segment: &str) -> Result<Self> {
        let mut values = segment.split('-');
        let mut next = || {
            values
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or_else(|| invalid_segment(segment))
        };
        let probability = next()?;
        let low = next()?;
        let high = next()?;
        if values.next().is_some() || high < low || probability > 100 || high > 65_553 {
            return Err(invalid_segment(segment));
        }
        Ok(Self {
            probability,
            low,
            high,
        })
    }

    pub(super) fn sample(self) -> usize {
        if random::below(100) > self.probability {
            return 0;
        }
        (self.low + random::below(self.high - self.low + 1)) as usize
    }
}

pub struct Encryption {
    pub(super) mode: XorMode,
    pub(super) zero_rtt: bool,
    pub(super) padding: Vec<Range>,
    pub(super) relays: Vec<Relay>,
    pub(super) fingerprint: blake3::Hash,
}

impl fmt::Debug for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encryption")
            .field("mode", &self.mode)
            .field("zero_rtt", &self.zero_rtt)
            .field("relays", &self.relays.len())
            .finish_non_exhaustive()
    }
}

impl Encryption {
    pub fn new(text: &str) -> Result<Self> {
        let mut fields = text.split('.');
        if fields.next() != Some("mlkem768x25519plus") {
            return Err(malformed("unsupported scheme"));
        }
        let mode = match fields.next() {
            Some("native") => XorMode::Native,
            Some("xorpub") => XorMode::XorPub,
            Some("random") => XorMode::Random,
            Some(value) => return Err(malformed(&format!("invalid xorMode {value}"))),
            None => return Err(malformed("required fields missing")),
        };
        let zero_rtt = match fields.next() {
            Some("0rtt") => true,
            Some("1rtt") => false,
            Some(value) => return Err(malformed(&format!("invalid rttMode {value}"))),
            None => return Err(malformed("required fields missing")),
        };
        let mut relays = Vec::new();
        let mut padding = Vec::new();
        let mut total = 0;
        for segment in fields {
            if segment.len() >= 20 {
                if relays.len() >= 64 {
                    return Err(invalid("too many VLESS relay keys"));
                }
                relays.push(Relay::parse(segment)?);
            } else {
                if !relays.is_empty() || padding.len() >= 128 {
                    return Err(invalid("invalid VLESS padding sequence"));
                }
                let spec = Range::parse(segment)?;
                if padding.is_empty() && (spec.probability != 100 || spec.low < 35) {
                    return Err(unsupported(
                        "first padding length must be at least 35".into(),
                    ));
                }
                if padding.len().is_multiple_of(2) {
                    total += spec.high;
                    if total > 65_553 {
                        return Err(unsupported(
                            "total padding length must not exceed 65553".into(),
                        ));
                    }
                }
                padding.push(spec);
            }
        }
        if relays.is_empty() {
            return Err(malformed(if padding.is_empty() {
                "required fields missing"
            } else {
                "no public keys"
            }));
        }
        if padding.is_empty() {
            padding.extend([
                Range {
                    probability: 100,
                    low: 111,
                    high: 1111,
                },
                Range {
                    probability: 75,
                    low: 0,
                    high: 111,
                },
                Range {
                    probability: 50,
                    low: 0,
                    high: 3333,
                },
            ]);
        }
        Ok(Self {
            mode,
            zero_rtt,
            padding,
            relays,
            fingerprint: blake3::hash(text.as_bytes()),
        })
    }
}
