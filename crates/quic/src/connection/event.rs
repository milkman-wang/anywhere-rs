use bytes::Bytes;

use crate::{error::CloseReason, path::Path, stream::StreamId};

#[derive(Clone, Debug)]
pub enum Event {
    DatagramReceived(Bytes),
    PeerVerificationRequested {
        certificates: Vec<Vec<u8>>,
    },
    HandshakeCompleted,
    HandshakeConfirmed,
    StreamOpened(StreamId),
    StreamData {
        id: StreamId,
        data: Bytes,
        fin: bool,
    },
    StreamWritable(StreamId),
    StreamReset {
        id: StreamId,
        error_code: u64,
        final_size: u64,
    },
    StreamSendingStopped {
        id: StreamId,
        error_code: u64,
    },
    StreamClosed {
        id: StreamId,
        application_error_code: Option<u64>,
    },
    StreamLimitUpdated {
        bidirectional: bool,
        maximum_streams: u64,
    },
    PathValidated(Path),
    /// A client sent from a new address.
    PeerMoved(Path),
    PathValidationFailed(Path),
    PathValidationAborted(Path),
    ConnectionClosed(CloseReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    Handshaking,
    Established,
    Closing,
    Draining,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutKind {
    Pacing,
    AckDelay,
    LossDetection,
    PathValidation,
    PathMtuDiscovery,
    ConnectionIds,
    KeepAlive,
    Handshake,
    Idle,
    Closing,
}

impl TimeoutKind {
    pub const ALL: [Self; 10] = [
        Self::Pacing,
        Self::AckDelay,
        Self::LossDetection,
        Self::PathValidation,
        Self::PathMtuDiscovery,
        Self::ConnectionIds,
        Self::KeepAlive,
        Self::Handshake,
        Self::Idle,
        Self::Closing,
    ];

    pub const fn is_coarse(self) -> bool {
        matches!(
            self,
            Self::ConnectionIds | Self::KeepAlive | Self::Handshake | Self::Idle | Self::Closing
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_lost: u64,
    pub packets_discarded: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transmit {
    pub len: usize,
    pub path: Path,
}

/// Receive diagnostics. packets_acked counts tracked outgoing packets on first acknowledgment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveStatistics {
    pub packets_acked: u64,
    pub ack_frames_sent: u64,
    pub ack_ranges_sent: u64,
    pub ack_ranges_evicted: u64,
    pub reordered_packets: u64,
    pub out_of_order_stream_frames: u64,
    pub data_blocked: u64,
    pub stream_data_blocked: u64,
}
