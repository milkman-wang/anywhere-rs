use crate::{
    coding::Writer,
    id::{ConnectionId, StatelessResetToken},
    recovery::SentFrame,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ControlFrame {
    MaxData(u64),
    MaxStreamData {
        id: u64,
        maximum: u64,
    },
    MaxStreams {
        bidirectional: bool,
        maximum: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
        id: ConnectionId,
        token: StatelessResetToken,
    },
    RetireConnectionId {
        sequence: u64,
    },
    HandshakeDone,
}

impl ControlFrame {
    pub(super) fn sent_frame(&self) -> SentFrame {
        match *self {
            Self::MaxData(maximum) => SentFrame::MaxData(maximum),
            Self::MaxStreamData { id, maximum } => SentFrame::MaxStreamData { id, maximum },
            Self::MaxStreams {
                bidirectional,
                maximum,
            } => SentFrame::MaxStreams {
                bidirectional,
                maximum,
            },
            Self::DataBlocked(limit) => SentFrame::DataBlocked(limit),
            Self::StreamDataBlocked { id, limit } => SentFrame::StreamDataBlocked { id, limit },
            Self::NewConnectionId { sequence, .. } => SentFrame::NewConnectionId { sequence },
            Self::RetireConnectionId { sequence } => SentFrame::RetireConnectionId { sequence },
            Self::HandshakeDone => SentFrame::HandshakeDone,
        }
    }

    pub(super) fn write(&self, writer: &mut Writer<'_>) -> bool {
        match self {
            Self::MaxData(maximum) => writer.write_max_data(*maximum),
            Self::MaxStreamData { id, maximum } => writer.write_max_stream_data(*id, *maximum),
            Self::MaxStreams {
                bidirectional,
                maximum,
            } => writer.write_max_streams(*bidirectional, *maximum),
            Self::DataBlocked(limit) => writer.write_data_blocked(*limit),
            Self::StreamDataBlocked { id, limit } => writer.write_stream_data_blocked(*id, *limit),
            Self::NewConnectionId {
                sequence,
                id,
                token,
            } => writer.write_new_connection_id(*sequence, 0, id, token),
            Self::RetireConnectionId { sequence } => writer.write_retire_connection_id(*sequence),
            Self::HandshakeDone => writer.write_handshake_done(),
        }
    }
}
