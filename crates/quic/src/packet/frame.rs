use std::ops::RangeInclusive;

use crate::{
    coding::{DecodeError, Reader},
    error::{TransportError, TransportErrorCode},
    id::{ConnectionId, StatelessResetToken},
    stream::MAX_STREAM_COUNT,
    varint,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameType(pub(crate) u64);

impl FrameType {
    pub(crate) const PADDING: Self = Self(0x00);
    pub(crate) const PING: Self = Self(0x01);
    pub(crate) const ACK: Self = Self(0x02);
    pub(crate) const ACK_ECN: Self = Self(0x03);
    pub(crate) const RESET_STREAM: Self = Self(0x04);
    pub(crate) const STOP_SENDING: Self = Self(0x05);
    pub(crate) const CRYPTO: Self = Self(0x06);
    pub(crate) const NEW_TOKEN: Self = Self(0x07);
    pub(crate) const STREAM: Self = Self(0x08);
    pub(crate) const MAX_DATA: Self = Self(0x10);
    pub(crate) const MAX_STREAM_DATA: Self = Self(0x11);
    pub(crate) const MAX_STREAMS_BIDI: Self = Self(0x12);
    pub(crate) const MAX_STREAMS_UNI: Self = Self(0x13);
    pub(crate) const DATA_BLOCKED: Self = Self(0x14);
    pub(crate) const STREAM_DATA_BLOCKED: Self = Self(0x15);
    pub(crate) const STREAMS_BLOCKED_BIDI: Self = Self(0x16);
    pub(crate) const STREAMS_BLOCKED_UNI: Self = Self(0x17);
    pub(crate) const NEW_CONNECTION_ID: Self = Self(0x18);
    pub(crate) const RETIRE_CONNECTION_ID: Self = Self(0x19);
    pub(crate) const PATH_CHALLENGE: Self = Self(0x1A);
    pub(crate) const PATH_RESPONSE: Self = Self(0x1B);
    pub(crate) const CONNECTION_CLOSE: Self = Self(0x1C);
    pub(crate) const APPLICATION_CLOSE: Self = Self(0x1D);
    pub(crate) const HANDSHAKE_DONE: Self = Self(0x1E);
    pub(crate) const DATAGRAM: Self = Self(0x30);
    pub(crate) const DATAGRAM_WITH_LENGTH: Self = Self(0x31);

    pub(crate) const STREAM_FIN_BIT: u64 = 0x01;
    pub(crate) const STREAM_LENGTH_BIT: u64 = 0x02;
    pub(crate) const STREAM_OFFSET_BIT: u64 = 0x04;

    pub(crate) const fn is_stream(self) -> bool {
        self.0 & !0x07 == Self::STREAM.0
    }

    pub(crate) const fn max_streams(bidirectional: bool) -> Self {
        if bidirectional {
            Self::MAX_STREAMS_BIDI
        } else {
            Self::MAX_STREAMS_UNI
        }
    }

    pub(crate) const fn streams_blocked(bidirectional: bool) -> Self {
        if bidirectional {
            Self::STREAMS_BLOCKED_BIDI
        } else {
            Self::STREAMS_BLOCKED_UNI
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AckFrame {
    pub(crate) largest_acknowledged: u64,
    pub(crate) ack_delay: u64,
    pub(crate) first_range: u64,
    pub(crate) additional_ranges: Vec<(u64, u64)>,
}

impl AckFrame {
    // Even with alternating losses in two 32-packet batches, 64 ranges fit in 1200 bytes.
    pub(crate) const MAX_RANGES: usize = 64;

    pub(crate) fn ranges(&self) -> impl Iterator<Item = RangeInclusive<u64>> + '_ {
        let mut smallest = self.largest_acknowledged - self.first_range;
        std::iter::once(smallest..=self.largest_acknowledged).chain(
            self.additional_ranges.iter().map(move |(gap, length)| {
                let largest = smallest - gap - 2;
                smallest = largest - length;
                smallest..=largest
            }),
        )
    }

    fn is_valid(&self) -> bool {
        let Some(mut smallest) = self.largest_acknowledged.checked_sub(self.first_range) else {
            return false;
        };
        self.additional_ranges.iter().all(|(gap, length)| {
            let range_smallest = gap
                .checked_add(2)
                .and_then(|skipped| smallest.checked_sub(skipped))
                .and_then(|largest| largest.checked_sub(*length));
            match range_smallest {
                Some(value) => {
                    smallest = value;
                    true
                }
                None => false,
            }
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionCloseFrame<'a> {
    pub(crate) is_application: bool,
    pub(crate) error_code: u64,
    pub(crate) frame_type: FrameType,
    pub(crate) reason: &'a [u8],
}

#[derive(Clone, Debug)]
pub(crate) enum Frame<'a> {
    Padding,
    Ping,
    Ack(AckFrame),
    ResetStream {
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        stream_id: u64,
        error_code: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken,
    Stream {
        stream_id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        stream_id: u64,
        maximum: u64,
    },
    MaxStreams {
        bidirectional: bool,
        maximum: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        stream_id: u64,
        limit: u64,
    },
    StreamsBlocked {
        bidirectional: bool,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        token: StatelessResetToken,
    },
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge(u64),
    PathResponse(u64),
    ConnectionClose(ConnectionCloseFrame<'a>),
    HandshakeDone,
    Datagram {
        data: &'a [u8],
        frame_length: usize,
        has_length: bool,
    },
}

impl Frame<'_> {
    pub(crate) fn frame_type(&self) -> FrameType {
        match self {
            Self::Padding => FrameType::PADDING,
            Self::Ping => FrameType::PING,
            Self::Ack(_) => FrameType::ACK,
            Self::ResetStream { .. } => FrameType::RESET_STREAM,
            Self::StopSending { .. } => FrameType::STOP_SENDING,
            Self::Crypto { .. } => FrameType::CRYPTO,
            Self::NewToken => FrameType::NEW_TOKEN,
            Self::Stream { .. } => FrameType::STREAM,
            Self::MaxData(_) => FrameType::MAX_DATA,
            Self::MaxStreamData { .. } => FrameType::MAX_STREAM_DATA,
            Self::MaxStreams { bidirectional, .. } => FrameType::max_streams(*bidirectional),
            Self::DataBlocked(_) => FrameType::DATA_BLOCKED,
            Self::StreamDataBlocked { .. } => FrameType::STREAM_DATA_BLOCKED,
            Self::StreamsBlocked { bidirectional, .. } => {
                FrameType::streams_blocked(*bidirectional)
            }
            Self::NewConnectionId { .. } => FrameType::NEW_CONNECTION_ID,
            Self::RetireConnectionId { .. } => FrameType::RETIRE_CONNECTION_ID,
            Self::PathChallenge(_) => FrameType::PATH_CHALLENGE,
            Self::PathResponse(_) => FrameType::PATH_RESPONSE,
            Self::ConnectionClose(close) if close.is_application => FrameType::APPLICATION_CLOSE,
            Self::ConnectionClose(_) => FrameType::CONNECTION_CLOSE,
            Self::HandshakeDone => FrameType::HANDSHAKE_DONE,
            Self::Datagram {
                has_length: true, ..
            } => FrameType::DATAGRAM_WITH_LENGTH,
            Self::Datagram { .. } => FrameType::DATAGRAM,
        }
    }

    pub(crate) fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding | Self::Ack(_) | Self::ConnectionClose(_)
        )
    }

    pub(crate) fn is_allowed_in_handshake_levels(&self) -> bool {
        match self {
            Self::Padding | Self::Ping | Self::Ack(_) | Self::Crypto { .. } => true,
            Self::ConnectionClose(close) => !close.is_application,
            _ => false,
        }
    }
}

enum Failure {
    Truncated,
    Invalid(&'static str),
}

impl From<DecodeError> for Failure {
    fn from(_: DecodeError) -> Self {
        Self::Truncated
    }
}

fn read_length(reader: &mut Reader<'_>, reason: &'static str) -> Result<usize, Failure> {
    let length = reader.read_varint()?;
    match usize::try_from(length) {
        Ok(length) if length <= reader.remaining() => Ok(length),
        _ => Err(Failure::Invalid(reason)),
    }
}

fn read_stream_count(reader: &mut Reader<'_>, reason: &'static str) -> Result<u64, Failure> {
    let count = reader.read_varint()?;
    if count > MAX_STREAM_COUNT {
        return Err(Failure::Invalid(reason));
    }
    Ok(count)
}

fn read_body<'a>(
    reader: &mut Reader<'a>,
    frame_type: FrameType,
    start: usize,
) -> Result<Frame<'a>, Failure> {
    Ok(match frame_type {
        FrameType::PADDING => {
            let padding = reader.rest().iter().take_while(|byte| **byte == 0).count();
            reader.set_position(reader.position() + padding);
            Frame::Padding
        }
        FrameType::PING => Frame::Ping,
        FrameType::ACK | FrameType::ACK_ECN => {
            let largest_acknowledged = reader.read_varint()?;
            let ack_delay = reader.read_varint()?;
            let range_count = reader.read_varint()?;
            let first_range = reader.read_varint()?;
            if range_count > reader.remaining() as u64 {
                return Err(Failure::Truncated);
            }
            let mut additional_ranges = Vec::with_capacity(range_count as usize);
            for _ in 0..range_count {
                additional_ranges.push((reader.read_varint()?, reader.read_varint()?));
            }
            if frame_type == FrameType::ACK_ECN {
                for _ in 0..3 {
                    reader.read_varint()?;
                }
            }
            let ack = AckFrame {
                largest_acknowledged,
                ack_delay,
                first_range,
                additional_ranges,
            };
            if !ack.is_valid() {
                return Err(Failure::Invalid("invalid ACK ranges"));
            }
            Frame::Ack(ack)
        }
        FrameType::RESET_STREAM => Frame::ResetStream {
            stream_id: reader.read_varint()?,
            error_code: reader.read_varint()?,
            final_size: reader.read_varint()?,
        },
        FrameType::STOP_SENDING => Frame::StopSending {
            stream_id: reader.read_varint()?,
            error_code: reader.read_varint()?,
        },
        FrameType::CRYPTO => {
            let offset = reader.read_varint()?;
            let length = read_length(reader, "invalid CRYPTO length")?;
            if offset + length as u64 > varint::MAX {
                return Err(Failure::Invalid("invalid CRYPTO length"));
            }
            Frame::Crypto {
                offset,
                data: reader.read_bytes(length)?,
            }
        }
        FrameType::NEW_TOKEN => {
            let length = read_length(reader, "invalid NEW_TOKEN length")?;
            if length == 0 {
                return Err(Failure::Invalid("invalid NEW_TOKEN length"));
            }
            reader.read_bytes(length)?;
            Frame::NewToken
        }
        _ if frame_type.is_stream() => {
            let stream_id = reader.read_varint()?;
            let offset = if frame_type.0 & FrameType::STREAM_OFFSET_BIT != 0 {
                reader.read_varint()?
            } else {
                0
            };
            let length = if frame_type.0 & FrameType::STREAM_LENGTH_BIT != 0 {
                read_length(reader, "invalid STREAM length")?
            } else {
                reader.remaining()
            };
            if offset + length as u64 > varint::MAX {
                return Err(Failure::Invalid("STREAM offset overflow"));
            }
            Frame::Stream {
                stream_id,
                offset,
                data: reader.read_bytes(length)?,
                fin: frame_type.0 & FrameType::STREAM_FIN_BIT != 0,
            }
        }
        FrameType::MAX_DATA => Frame::MaxData(reader.read_varint()?),
        FrameType::MAX_STREAM_DATA => Frame::MaxStreamData {
            stream_id: reader.read_varint()?,
            maximum: reader.read_varint()?,
        },
        FrameType::MAX_STREAMS_BIDI | FrameType::MAX_STREAMS_UNI => Frame::MaxStreams {
            bidirectional: frame_type == FrameType::MAX_STREAMS_BIDI,
            maximum: read_stream_count(reader, "MAX_STREAMS exceeds 2^60")?,
        },
        FrameType::DATA_BLOCKED => Frame::DataBlocked(reader.read_varint()?),
        FrameType::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
            stream_id: reader.read_varint()?,
            limit: reader.read_varint()?,
        },
        FrameType::STREAMS_BLOCKED_BIDI | FrameType::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
            bidirectional: frame_type == FrameType::STREAMS_BLOCKED_BIDI,
            limit: read_stream_count(reader, "STREAMS_BLOCKED exceeds 2^60")?,
        },
        FrameType::NEW_CONNECTION_ID => {
            let sequence = reader.read_varint()?;
            let retire_prior_to = reader.read_varint()?;
            let length = usize::from(reader.read_u8()?);
            if length == 0 || length > ConnectionId::MAX_LEN || retire_prior_to > sequence {
                return Err(Failure::Invalid("invalid NEW_CONNECTION_ID"));
            }
            let id = ConnectionId::new(reader.read_bytes(length)?).ok_or(DecodeError)?;
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id,
                token: StatelessResetToken::new(reader.read_array()?),
            }
        }
        FrameType::RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
            sequence: reader.read_varint()?,
        },
        FrameType::PATH_CHALLENGE => Frame::PathChallenge(reader.read_u64()?),
        FrameType::PATH_RESPONSE => Frame::PathResponse(reader.read_u64()?),
        FrameType::CONNECTION_CLOSE | FrameType::APPLICATION_CLOSE => {
            let is_application = frame_type == FrameType::APPLICATION_CLOSE;
            let error_code = reader.read_varint()?;
            let offending = if is_application {
                FrameType::PADDING
            } else {
                FrameType(reader.read_varint()?)
            };
            let length = read_length(reader, "invalid CONNECTION_CLOSE reason length")?;
            Frame::ConnectionClose(ConnectionCloseFrame {
                is_application,
                error_code,
                frame_type: offending,
                reason: reader.read_bytes(length)?,
            })
        }
        FrameType::HANDSHAKE_DONE => Frame::HandshakeDone,
        FrameType::DATAGRAM | FrameType::DATAGRAM_WITH_LENGTH => {
            let has_length = frame_type == FrameType::DATAGRAM_WITH_LENGTH;
            let length = if has_length {
                read_length(reader, "invalid DATAGRAM length")?
            } else {
                reader.remaining()
            };
            let data = reader.read_bytes(length)?;
            Frame::Datagram {
                data,
                frame_length: reader.position() - start,
                has_length,
            }
        }
        _ => return Err(Failure::Invalid("unknown frame type")),
    })
}

pub(crate) fn read_frame<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, TransportError> {
    let start = reader.position();
    let Ok(raw_type) = reader.read_varint() else {
        return Err(TransportError::new(
            TransportErrorCode::FRAME_ENCODING_ERROR,
            "truncated frame type",
        ));
    };
    let frame_type = FrameType(raw_type);
    read_body(reader, frame_type, start).map_err(|failure| {
        reader.set_position(start);
        let reason = match failure {
            Failure::Truncated => "truncated frame",
            Failure::Invalid(reason) => reason,
        };
        TransportError::in_frame(TransportErrorCode::FRAME_ENCODING_ERROR, frame_type, reason)
    })
}
