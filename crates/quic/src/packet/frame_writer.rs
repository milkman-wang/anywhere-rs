use super::frame::{AckFrame, FrameType};
use crate::{
    coding::Writer,
    id::{ConnectionId, StatelessResetToken},
    varint,
};

pub(crate) fn crypto_frame_overhead(offset: u64, length: usize) -> usize {
    1 + varint::encoded_len(offset) + varint::encoded_len(length as u64)
}

pub(crate) fn crypto_data_capacity(offset: u64, available: usize, wanted: usize) -> Option<usize> {
    let fixed = 1 + varint::encoded_len(offset);
    if available <= fixed {
        return None;
    }
    let mut length = wanted.min(available - fixed);
    while length > 0 {
        if fixed + varint::encoded_len(length as u64) + length <= available {
            return Some(length);
        }
        length -= 1;
    }
    None
}

pub(crate) fn stream_data_capacity(
    stream_id: u64,
    offset: u64,
    available: usize,
    wanted: usize,
) -> Option<usize> {
    let mut fixed = 1 + varint::encoded_len(stream_id);
    if offset > 0 {
        fixed += varint::encoded_len(offset);
    }
    if available <= fixed {
        return None;
    }
    let mut length = wanted.min(available - fixed);
    loop {
        if fixed + varint::encoded_len(length as u64) + length <= available {
            return Some(length);
        }
        if length == 0 {
            return None;
        }
        length -= 1;
    }
}

impl Writer<'_> {
    fn put_frame_type(&mut self, frame_type: FrameType) -> Option<()> {
        self.put_varint(frame_type.0)
    }

    pub(crate) fn write_padding(&mut self, count: usize) -> bool {
        self.put_repeated(0, count).is_some()
    }

    pub(crate) fn write_ping(&mut self) -> bool {
        self.put_frame_type(FrameType::PING).is_some()
    }

    pub(crate) fn write_handshake_done(&mut self) -> bool {
        self.put_frame_type(FrameType::HANDSHAKE_DONE).is_some()
    }

    pub(crate) fn write_ack(&mut self, ack: &AckFrame) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::ACK)?;
            writer.put_varint(ack.largest_acknowledged)?;
            writer.put_varint(ack.ack_delay)?;
            writer.put_varint(ack.additional_ranges.len() as u64)?;
            writer.put_varint(ack.first_range)?;
            for (gap, length) in &ack.additional_ranges {
                writer.put_varint(*gap)?;
                writer.put_varint(*length)?;
            }
            Some(())
        })
    }

    pub(crate) fn write_reset_stream(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    ) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::RESET_STREAM)?;
            writer.put_varint(stream_id)?;
            writer.put_varint(error_code)?;
            writer.put_varint(final_size)
        })
    }

    pub(crate) fn write_stop_sending(&mut self, stream_id: u64, error_code: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::STOP_SENDING)?;
            writer.put_varint(stream_id)?;
            writer.put_varint(error_code)
        })
    }

    pub(crate) fn write_crypto(&mut self, offset: u64, data: &[u8]) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::CRYPTO)?;
            writer.put_varint(offset)?;
            writer.put_varint(data.len() as u64)?;
            writer.put_bytes(data)
        })
    }

    pub(crate) fn write_stream(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> bool {
        let mut frame_type = FrameType::STREAM.0 | FrameType::STREAM_LENGTH_BIT;
        if offset > 0 {
            frame_type |= FrameType::STREAM_OFFSET_BIT;
        }
        if fin {
            frame_type |= FrameType::STREAM_FIN_BIT;
        }
        self.atomically(|writer| {
            writer.put_varint(frame_type)?;
            writer.put_varint(stream_id)?;
            if offset > 0 {
                writer.put_varint(offset)?;
            }
            writer.put_varint(data.len() as u64)?;
            writer.put_bytes(data)
        })
    }

    pub(crate) fn write_datagram(&mut self, data: &[u8]) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::DATAGRAM_WITH_LENGTH)?;
            writer.put_varint(data.len() as u64)?;
            writer.put_bytes(data)
        })
    }

    pub(crate) fn write_max_data(&mut self, maximum: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::MAX_DATA)?;
            writer.put_varint(maximum)
        })
    }

    pub(crate) fn write_max_stream_data(&mut self, stream_id: u64, maximum: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::MAX_STREAM_DATA)?;
            writer.put_varint(stream_id)?;
            writer.put_varint(maximum)
        })
    }

    pub(crate) fn write_max_streams(&mut self, bidirectional: bool, maximum: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::max_streams(bidirectional))?;
            writer.put_varint(maximum)
        })
    }

    pub(crate) fn write_data_blocked(&mut self, limit: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::DATA_BLOCKED)?;
            writer.put_varint(limit)
        })
    }

    pub(crate) fn write_stream_data_blocked(&mut self, stream_id: u64, limit: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::STREAM_DATA_BLOCKED)?;
            writer.put_varint(stream_id)?;
            writer.put_varint(limit)
        })
    }

    pub(crate) fn write_new_connection_id(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        id: &ConnectionId,
        token: &StatelessResetToken,
    ) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::NEW_CONNECTION_ID)?;
            writer.put_varint(sequence)?;
            writer.put_varint(retire_prior_to)?;
            writer.put_u8(id.len() as u8)?;
            writer.put_bytes(id.as_bytes())?;
            writer.put_bytes(token.as_bytes())
        })
    }

    pub(crate) fn write_retire_connection_id(&mut self, sequence: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::RETIRE_CONNECTION_ID)?;
            writer.put_varint(sequence)
        })
    }

    pub(crate) fn write_path_challenge(&mut self, data: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::PATH_CHALLENGE)?;
            writer.put_u64(data)
        })
    }

    pub(crate) fn write_path_response(&mut self, data: u64) -> bool {
        self.atomically(|writer| {
            writer.put_frame_type(FrameType::PATH_RESPONSE)?;
            writer.put_u64(data)
        })
    }

    pub(crate) fn write_connection_close(
        &mut self,
        is_application: bool,
        error_code: u64,
        frame_type: FrameType,
        reason: &[u8],
    ) -> bool {
        self.atomically(|writer| {
            if is_application {
                writer.put_frame_type(FrameType::APPLICATION_CLOSE)?;
                writer.put_varint(error_code)?;
            } else {
                writer.put_frame_type(FrameType::CONNECTION_CLOSE)?;
                writer.put_varint(error_code)?;
                writer.put_varint(frame_type.0)?;
            }
            writer.put_varint(reason.len() as u64)?;
            writer.put_bytes(reason)
        })
    }
}
