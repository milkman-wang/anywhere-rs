use std::ops::BitOr;

use super::{read_u16, read_u32, write_u16, write_u32};

pub(crate) const HEADER_LEN: usize = 20;
pub(crate) const MAX_SELECTIVE_BLOCKS: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags(u8);

impl Flags {
    pub(crate) const NONE: Self = Self(0);
    pub(crate) const FIN: Self = Self(0x01);
    pub(crate) const SYN: Self = Self(0x02);
    pub(crate) const RST: Self = Self(0x04);
    pub(crate) const PSH: Self = Self(0x08);
    pub(crate) const ACK: Self = Self(0x10);

    pub(crate) const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x3F)
    }

    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(crate) const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub(crate) fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for Flags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectiveBlock {
    pub(crate) left: u32,
    pub(crate) right: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Options<'a> {
    pub(crate) max_segment_size: Option<u16>,
    pub(crate) window_scale: Option<u8>,
    pub(crate) sack_permitted: bool,
    pub(crate) selective_blocks: &'a [SelectiveBlock],
}

impl Options<'static> {
    pub(crate) fn parse(bytes: &[u8]) -> Self {
        let mut options = Self::default();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                0 => break,
                1 => index += 1,
                2 => {
                    if index + 4 > bytes.len() || bytes[index + 1] != 4 {
                        break;
                    }
                    options.max_segment_size = Some(read_u16(bytes, index + 2));
                    index += 4;
                }
                3 => {
                    if index + 3 > bytes.len() || bytes[index + 1] != 3 {
                        break;
                    }
                    options.window_scale = Some(bytes[index + 2]);
                    index += 3;
                }
                4 => {
                    if index + 2 > bytes.len() || bytes[index + 1] != 2 {
                        break;
                    }
                    options.sack_permitted = true;
                    index += 2;
                }
                _ => {
                    if index + 1 >= bytes.len() {
                        break;
                    }
                    let length = usize::from(bytes[index + 1]);
                    if length < 2 {
                        break;
                    }
                    index += length;
                }
            }
        }
        options
    }
}

pub(crate) fn selective_blocks(mut options: &[u8]) -> impl Iterator<Item = (u32, u32)> + Clone {
    let mut blocks: &[u8] = &[];
    while let Some(&kind) = options.first() {
        if kind == 1 {
            options = &options[1..];
            continue;
        }
        let Some(length) = options.get(1).map(|length| usize::from(*length)) else {
            break;
        };
        if kind == 0 || length < 2 || length > options.len() {
            break;
        }
        if kind == 5 {
            blocks = &options[2..length];
            break;
        }
        options = &options[length..];
    }
    blocks
        .as_chunks::<8>()
        .0
        .iter()
        .map(|block| (read_u32(block, 0), read_u32(block, 4)))
}

impl Options<'_> {
    pub(crate) fn encoded_len(&self) -> usize {
        let mut length = 0;
        if self.max_segment_size.is_some() {
            length += 4;
        }
        if self.window_scale.is_some() {
            length += 4;
        }
        if self.sack_permitted {
            length += 4;
        }
        if !self.selective_blocks.is_empty() {
            length += 4 + self.selective_blocks.len() * 8;
        }
        length
    }

    pub(crate) fn write(&self, bytes: &mut [u8]) {
        let mut offset = 0;
        if let Some(max_segment_size) = self.max_segment_size {
            bytes[offset..offset + 2].copy_from_slice(&[2, 4]);
            write_u16(bytes, offset + 2, max_segment_size);
            offset += 4;
        }
        if let Some(window_scale) = self.window_scale {
            bytes[offset..offset + 4].copy_from_slice(&[1, 3, 3, window_scale]);
            offset += 4;
        }
        if self.sack_permitted {
            bytes[offset..offset + 4].copy_from_slice(&[1, 1, 4, 2]);
            offset += 4;
        }
        if !self.selective_blocks.is_empty() {
            let length = (2 + self.selective_blocks.len() * 8) as u8;
            bytes[offset..offset + 4].copy_from_slice(&[1, 1, 5, length]);
            offset += 4;
            for block in self.selective_blocks {
                write_u32(bytes, offset, block.left);
                write_u32(bytes, offset + 4, block.right);
                offset += 8;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TcpHeader {
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
    pub(crate) sequence: u32,
    pub(crate) acknowledgment: u32,
    pub(crate) data_offset: usize,
    pub(crate) flags: Flags,
    pub(crate) window: u16,
}

impl TcpHeader {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        let data_offset = usize::from(bytes[12] >> 4) * 4;
        if data_offset < HEADER_LEN || data_offset > bytes.len() {
            return None;
        }
        Some(Self {
            source_port: read_u16(bytes, 0),
            destination_port: read_u16(bytes, 2),
            sequence: read_u32(bytes, 4),
            acknowledgment: read_u32(bytes, 8),
            data_offset,
            flags: Flags::from_bits(bytes[13]),
            window: read_u16(bytes, 14),
        })
    }
}
