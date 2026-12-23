use std::time::Duration;

use crate::id::ConnectionId;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub initial_rtt: Duration,
    pub max_send_udp_payload_size: usize,
    pub handshake_timeout: Option<Duration>,
    pub max_stream_window: u64,
    pub max_connection_window: u64,
    pub ack_threshold: usize,
    pub pmtud_probes: Vec<u16>,
    pub pmtud_enabled: bool,
    pub keep_alive_timeout: Option<Duration>,
    pub max_stream_send_buffer_size: usize,
    /// Shared by the streams that have data to send, each of which can always buffer 16 KiB.
    pub max_connection_send_buffer_size: usize,
    pub max_pending_datagrams: usize,
    /// The limit for a peer that sends no `max_datagram_frame_size`.
    pub assumed_max_datagram_frame_size: u64,
    pub local_connection_id_length: usize,
}

impl Settings {
    pub const DEFAULT_INITIAL_RTT: Duration = Duration::from_millis(333);
    pub const DEFAULT_MAX_SEND_UDP_PAYLOAD_SIZE: usize = 1452;
    pub const MIN_UDP_PAYLOAD_SIZE: usize = 1200;
    pub const MAX_UDP_PAYLOAD_SIZE: usize = 65527;
    pub const DEFAULT_PMTUD_PROBES: [u16; 4] = [1454 - 48, 1390 - 48, 1280 - 48, 1492 - 48];
    pub const DEFAULT_ACK_THRESHOLD: usize = 2;
    pub const DEFAULT_MAX_PENDING_DATAGRAMS: usize = 256;

    pub(crate) fn normalized(mut self) -> Self {
        self.max_send_udp_payload_size = self
            .max_send_udp_payload_size
            .clamp(Self::MIN_UDP_PAYLOAD_SIZE, Self::MAX_UDP_PAYLOAD_SIZE);
        self.local_connection_id_length =
            self.local_connection_id_length.min(ConnectionId::MAX_LEN);
        self.ack_threshold = self.ack_threshold.max(1);
        self
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            initial_rtt: Self::DEFAULT_INITIAL_RTT,
            max_send_udp_payload_size: Self::DEFAULT_MAX_SEND_UDP_PAYLOAD_SIZE,
            handshake_timeout: None,
            max_stream_window: 0,
            max_connection_window: 0,
            ack_threshold: Self::DEFAULT_ACK_THRESHOLD,
            pmtud_probes: Self::DEFAULT_PMTUD_PROBES.to_vec(),
            pmtud_enabled: true,
            keep_alive_timeout: None,
            max_stream_send_buffer_size: 4 * 1024 * 1024,
            max_connection_send_buffer_size: usize::MAX,
            max_pending_datagrams: Self::DEFAULT_MAX_PENDING_DATAGRAMS,
            assumed_max_datagram_frame_size: 0,
            local_connection_id_length: 8,
        }
    }
}
