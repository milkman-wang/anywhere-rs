use std::collections::HashMap;

use bytes::{BufMut, Bytes, BytesMut};

use super::protocol::{HEADER, WASTE};
use crate::crypto::digest::{HashAlgorithm, digest};
use crate::crypto::random;
use crate::utilities::hex;

pub(super) const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

enum Step {
    Check,
    Size(u16, u16),
}

impl Step {
    fn size(&self) -> Option<u16> {
        match *self {
            Self::Check => None,
            Self::Size(lo, hi) if lo == hi => Some(lo),
            Self::Size(lo, hi) => Some(lo + random::below(u32::from(hi - lo)) as u16),
        }
    }
}

pub(super) struct Scheme {
    pub md5: String,
    stop: u32,
    steps: HashMap<u32, Vec<Step>>,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).expect("default AnyTLS padding")
    }
}

impl Scheme {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut steps = HashMap::new();
        for line in std::str::from_utf8(raw)
            .ok()?
            .lines()
            .filter(|s| !s.is_empty())
        {
            let (index, values) = line.split_once('=')?;
            if index == "stop" {
                stop = Some(values.parse().ok()?);
                continue;
            }
            let mut schedule = Vec::new();
            let mut budget = 256 * 1024usize;
            for token in values.split(',').map(str::trim) {
                if token == "c" {
                    schedule.push(Step::Check);
                } else {
                    let (a, b) = token.split_once('-')?;
                    let a: u16 = a.parse().ok()?;
                    let b: u16 = b.parse().ok()?;
                    if a == 0 || b == 0 {
                        return None;
                    }
                    budget = budget.checked_sub(usize::from(a.max(b)) + HEADER)?;
                    schedule.push(Step::Size(a.min(b), a.max(b)));
                }
            }
            steps.insert(index.parse().ok()?, schedule);
        }
        Some(Self {
            md5: hex::encode(&digest(HashAlgorithm::Md5, &[raw])),
            stop: stop?,
            steps,
        })
    }

    pub fn prologue(&self, password: &str) -> Bytes {
        let len = self
            .steps
            .get(&0)
            .and_then(|s| s.first())
            .and_then(Step::size)
            .unwrap_or(0);
        let mut data = BytesMut::with_capacity(34 + usize::from(len));
        data.extend_from_slice(&digest(HashAlgorithm::Sha256, &[password.as_bytes()]));
        data.put_u16(len);
        data.put_bytes(0, usize::from(len));
        data.freeze()
    }

    pub fn apply(&self, packet: u32, data: &mut BytesMut) -> bool {
        if packet >= self.stop {
            return false;
        }
        let Some(steps) = self.steps.get(&packet) else {
            return true;
        };
        let mut remaining = data.len();
        for step in steps {
            let Some(size) = step.size().map(usize::from) else {
                if remaining == 0 {
                    break;
                }
                continue;
            };
            let waste = if remaining == 0 {
                size
            } else {
                size.saturating_sub(remaining + HEADER)
            };
            remaining = remaining.saturating_sub(size);
            if waste > 0 {
                data.put_u8(WASTE);
                data.put_u32(0);
                data.put_u16(waste as u16);
                data.put_bytes(0, waste);
            }
        }
        true
    }
}
