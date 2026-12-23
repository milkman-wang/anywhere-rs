mod close;
mod connection_ids;
mod control;
mod crumbling;
mod datagrams;
mod event;
mod handshake;
mod ids;
mod path_validation;
mod receive;
mod recovery;
mod send;
#[cfg(test)]
mod server_tests;
mod space;
mod streams;
mod tls;

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::Arc,
    time::Duration,
};

use bytes::{Bytes, BytesMut};

pub use event::{ConnectionState, Event, ReceiveStatistics, Statistics, TimeoutKind, Transmit};
pub use tls::{HandshakeAction, TlsProvider};

use self::{
    close::PendingClose,
    control::ControlFrame,
    ids::{ActivePath, DestinationIdTracker, LocalConnectionId, RemoteConnectionId},
    path_validation::{PathValidation, PmtuDiscovery},
    space::{PacketNumberSpace, Spaces},
};
use crate::{
    congestion::{self, Brutal, Controller, NewReno},
    crypto::{EncryptionLevel, PacketKeys},
    error::{CloseReason, Error},
    id::{ConnectionId, StatelessResetKey, StatelessResetToken},
    packet::{MIN_INITIAL_DESTINATION_ID_LEN, Version},
    path::Path,
    random::Pcg32,
    range_set::RangeSet,
    recovery::{DeliveryRateSampler, Pacer, SentPacket},
    settings::Settings,
    stream::{Stream, StreamId},
    time::{self, Instant, Nanos, duration_nanos},
    transport_parameters::TransportParameters,
};

const MIN_PACKET_EXPANSION: usize = 22;
const MIN_ARENA_PACKET_CAPACITY: usize = 1500;
const ARENA_PACKETS_PER_CHUNK: usize = 4;
const VERSION: Version = Version::V1;
const AMPLIFICATION_FACTOR: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakePhase {
    Initial,
    WaitingForHandshake,
}

#[derive(Debug)]
struct KeyUpdateState {
    current_phase: bool,
    next_read: Option<Arc<PacketKeys>>,
    next_write: Option<Arc<PacketKeys>>,
    old_read: Option<Arc<PacketKeys>>,
    is_pending: bool,
    is_initiator: bool,
    confirmed_at: Nanos,
    read_first_packet_number: u64,
    write_first_packet_number: u64,
    encryption_count: u64,
}

impl KeyUpdateState {
    fn new(write_first_packet_number: u64) -> Self {
        Self {
            current_phase: false,
            next_read: None,
            next_write: None,
            old_read: None,
            is_pending: false,
            is_initiator: false,
            confirmed_at: time::NEVER,
            read_first_packet_number: 0,
            write_first_packet_number,
            encryption_count: 0,
        }
    }
}

pub struct Connection {
    is_server: bool,
    settings: Settings,
    local_transport_parameters: TransportParameters,
    remote_transport_parameters: Option<TransportParameters>,
    peer_max_udp_payload_size: usize,
    peer_max_ack_delay: Nanos,
    peer_ack_delay_exponent: u64,
    peer_max_idle_timeout: Nanos,
    peer_max_datagram_frame_size: u64,
    peer_active_connection_id_limit: u64,
    state: ConnectionState,
    is_handshake_complete: bool,
    is_handshake_confirmed: bool,
    keep_alive_timeout: Option<Duration>,

    tls: Box<dyn TlsProvider>,
    controller: Box<dyn Controller>,

    handshake_phase: HandshakePhase,
    /// Whether the peer needs no more proof of this endpoint's address.
    is_server_address_verified: bool,
    /// A server sends at most three times what it received until this is set.
    is_peer_address_verified: bool,
    has_processed_initial_packet: bool,
    has_received_transport_parameters: bool,
    has_received_retry: bool,
    should_restart_idle_timer_on_write: bool,
    has_started_handshake: bool,
    is_awaiting_peer_verification: bool,
    random: Pcg32,

    spaces: Spaces,
    pending_control_frames: VecDeque<ControlFrame>,

    original_destination_id: ConnectionId,
    original_source_id: ConnectionId,
    retry_source_id: Option<ConnectionId>,
    retry_token: Vec<u8>,
    local_ids: Vec<LocalConnectionId>,
    local_last_sequence: u64,
    local_in_flight_count: usize,
    active: ActivePath,
    destination_ids: DestinationIdTracker,
    reset_key: Option<StatelessResetKey>,

    path_validation: Option<PathValidation>,
    pending_path_responses: VecDeque<(u64, Path)>,
    path_mtu_discovery: Option<PmtuDiscovery>,

    key_update: KeyUpdateState,
    decryption_failures: u64,
    should_process_buffered_handshake_packets: bool,
    should_process_buffered_application_packets: bool,

    streams: HashMap<StreamId, Stream>,
    stream_send_queue: VecDeque<StreamId>,
    pending_datagrams: VecDeque<Bytes>,
    local_bidi_next_index: u64,
    local_uni_next_index: u64,
    local_bidi_max_streams: u64,
    local_uni_max_streams: u64,
    remote_bidi_max_streams: u64,
    remote_bidi_unsent_max_streams: u64,
    remote_uni_max_streams: u64,
    remote_uni_unsent_max_streams: u64,
    remote_bidi_opened: RangeSet,
    remote_uni_opened: RangeSet,

    receive_offset: u64,
    receive_max_offset: u64,
    receive_unsent_max_offset: u64,
    receive_window: u64,
    last_max_data_sent_at: Nanos,
    send_offset: u64,
    /// Held in the send buffers of all streams.
    stream_bytes_buffered: usize,
    send_max_offset: u64,
    send_last_blocked_offset: u64,

    congestion: congestion::State,
    pto_count: u32,
    loss_detection_timer: Nanos,
    handshake_confirmed_at: Nanos,
    pacer: Pacer,
    delivery_rate_sampler: DeliveryRateSampler,
    idle_timestamp: Nanos,
    keep_alive_last_sent_at: Nanos,
    is_keep_alive_cancelled: bool,
    start_time: Nanos,
    latest_time: Nanos,

    close_reason: Option<CloseReason>,
    pending_close: Option<PendingClose>,
    close_packet: Option<Vec<u8>>,
    close_packet_count: u64,
    close_packet_path: Option<Path>,
    is_close_resend_pending: bool,
    packets_since_close_resend: u32,
    close_resend_threshold: u32,
    closing_ends_at: Nanos,

    events: VecDeque<Event>,

    header_scratch: Vec<u8>,
    plaintext_arena: BytesMut,
    acknowledged_scratch: Vec<SentPacket>,

    statistics: Statistics,
    receive_statistics: ReceiveStatistics,
}

pub struct ConnectionBuilder {
    settings: Settings,
    transport_parameters: TransportParameters,
    destination_id: Option<ConnectionId>,
    source_id: Option<ConnectionId>,
    path: Path,
    tls: Box<dyn TlsProvider>,
    controller: Box<dyn Controller>,
    client_id: Option<ConnectionId>,
    reset_key: Option<StatelessResetKey>,
}

impl ConnectionBuilder {
    /// Accepts a connection. The IDs are those of the client's first Initial packet.
    pub fn accept(mut self, destination_id: ConnectionId, client_id: ConnectionId) -> Self {
        self.destination_id = Some(destination_id);
        self.client_id = Some(client_id);
        self
    }

    /// Lets the endpoint reset the connection after it has lost its state.
    pub fn stateless_reset_key(mut self, key: StatelessResetKey) -> Self {
        self.reset_key = Some(key);
        self
    }

    pub fn settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    pub fn destination_id(mut self, destination_id: ConnectionId) -> Self {
        self.destination_id = Some(destination_id);
        self
    }

    pub fn source_id(mut self, source_id: ConnectionId) -> Self {
        self.source_id = Some(source_id);
        self
    }

    pub fn congestion_controller(mut self, controller: Box<dyn Controller>) -> Self {
        self.controller = controller;
        self
    }

    pub fn build(self, now: Instant) -> Result<Connection, Error> {
        let settings = self.settings.normalized();
        let destination_id = self
            .destination_id
            .unwrap_or_else(|| ConnectionId::random(MIN_INITIAL_DESTINATION_ID_LEN));
        if destination_id.len() < MIN_INITIAL_DESTINATION_ID_LEN {
            return Err(Error::InvalidArgument);
        }
        let source_id = self
            .source_id
            .unwrap_or_else(|| ConnectionId::random(settings.local_connection_id_length));

        let is_server = self.client_id.is_some();
        let reset_token = match &self.reset_key {
            Some(key) => key.token(&source_id),
            None => StatelessResetToken::random(),
        };
        let mut parameters = self.transport_parameters;
        parameters.initial_source_connection_id = Some(source_id);
        parameters.original_destination_connection_id = is_server.then_some(destination_id);
        parameters.retry_source_connection_id = None;
        parameters.stateless_reset_token = is_server.then_some(reset_token);
        parameters.preferred_address = None;
        parameters.max_udp_payload_size = parameters
            .max_udp_payload_size
            .max(TransportParameters::MIN_MAX_UDP_PAYLOAD_SIZE);
        parameters.active_connection_id_limit = parameters
            .active_connection_id_limit
            .max(TransportParameters::DEFAULT_ACTIVE_CONNECTION_ID_LIMIT);

        let now = now.as_nanos();
        let initial_rtt = duration_nanos(settings.initial_rtt).max(time::MILLISECOND);
        let mut congestion = congestion::State::new(initial_rtt, Settings::MIN_UDP_PAYLOAD_SIZE);
        let mut controller = self.controller;
        controller.reset(&mut congestion, Instant::from_nanos(now));

        let mut spaces = Spaces::new();
        if let Some(initial) = spaces.initial.as_deref_mut() {
            let (read, write) = PacketKeys::initial(&destination_id, VERSION, !is_server);
            initial.read_keys = Some(Arc::new(read));
            initial.write_keys = Some(Arc::new(write));
        }
        let arena_capacity = settings
            .max_send_udp_payload_size
            .max(MIN_ARENA_PACKET_CAPACITY)
            * ARENA_PACKETS_PER_CHUNK;

        Ok(Connection {
            is_server,
            reset_key: self.reset_key,
            peer_max_udp_payload_size: usize::MAX,
            peer_max_ack_delay: 0,
            peer_ack_delay_exponent: TransportParameters::DEFAULT_ACK_DELAY_EXPONENT,
            peer_max_idle_timeout: 0,
            peer_max_datagram_frame_size: 0,
            peer_active_connection_id_limit: 0,
            remote_transport_parameters: None,
            state: ConnectionState::Handshaking,
            is_handshake_complete: false,
            is_handshake_confirmed: false,
            keep_alive_timeout: settings.keep_alive_timeout,
            tls: self.tls,
            controller,
            handshake_phase: HandshakePhase::Initial,
            is_server_address_verified: is_server,
            is_peer_address_verified: !is_server,
            has_processed_initial_packet: false,
            has_received_transport_parameters: false,
            has_received_retry: false,
            should_restart_idle_timer_on_write: false,
            has_started_handshake: false,
            is_awaiting_peer_verification: false,
            random: Pcg32::from_entropy(),
            spaces,
            pending_control_frames: VecDeque::new(),
            original_destination_id: destination_id,
            original_source_id: source_id,
            retry_source_id: None,
            retry_token: Vec::new(),
            local_ids: vec![LocalConnectionId {
                id: source_id,
                sequence: 0,
                token: reset_token,
                retired_at: None,
            }],
            local_last_sequence: 0,
            local_in_flight_count: 0,
            active: ActivePath {
                connection_id: RemoteConnectionId {
                    id: self.client_id.unwrap_or(destination_id),
                    sequence: 0,
                    token: None,
                },
                path: self.path,
                is_validated: true,
                max_udp_payload_size: Settings::MIN_UDP_PAYLOAD_SIZE,
            },
            destination_ids: DestinationIdTracker::default(),
            path_validation: None,
            pending_path_responses: VecDeque::new(),
            path_mtu_discovery: None,
            key_update: KeyUpdateState::new(0),
            decryption_failures: 0,
            should_process_buffered_handshake_packets: false,
            should_process_buffered_application_packets: false,
            streams: HashMap::new(),
            stream_send_queue: VecDeque::new(),
            pending_datagrams: VecDeque::new(),
            local_bidi_next_index: 0,
            local_uni_next_index: 0,
            local_bidi_max_streams: 0,
            local_uni_max_streams: 0,
            remote_bidi_max_streams: parameters.initial_max_streams_bidi,
            remote_bidi_unsent_max_streams: parameters.initial_max_streams_bidi,
            remote_uni_max_streams: parameters.initial_max_streams_uni,
            remote_uni_unsent_max_streams: parameters.initial_max_streams_uni,
            remote_bidi_opened: RangeSet::default(),
            remote_uni_opened: RangeSet::default(),
            receive_offset: 0,
            receive_max_offset: parameters.initial_max_data,
            receive_unsent_max_offset: parameters.initial_max_data,
            receive_window: parameters.initial_max_data,
            last_max_data_sent_at: time::NEVER,
            send_offset: 0,
            stream_bytes_buffered: 0,
            send_max_offset: 0,
            send_last_blocked_offset: u64::MAX,
            congestion,
            pto_count: 0,
            loss_detection_timer: time::NEVER,
            handshake_confirmed_at: time::NEVER,
            pacer: Pacer::default(),
            delivery_rate_sampler: DeliveryRateSampler::default(),
            idle_timestamp: now,
            keep_alive_last_sent_at: time::NEVER,
            is_keep_alive_cancelled: false,
            start_time: now,
            latest_time: now,
            close_reason: None,
            pending_close: None,
            close_packet: None,
            close_packet_count: 0,
            close_packet_path: None,
            is_close_resend_pending: false,
            packets_since_close_resend: 0,
            close_resend_threshold: 1,
            closing_ends_at: time::NEVER,
            events: VecDeque::new(),
            header_scratch: Vec::with_capacity(64),
            plaintext_arena: BytesMut::with_capacity(arena_capacity),
            acknowledged_scratch: Vec::new(),
            statistics: Statistics::default(),
            receive_statistics: ReceiveStatistics::default(),
            local_transport_parameters: parameters,
            settings,
        })
    }
}

impl fmt::Debug for ConnectionBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionBuilder")
            .field("settings", &self.settings)
            .field("transport_parameters", &self.transport_parameters)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("state", &self.state)
            .field("path", &self.active.path)
            .field("destination_connection_id", &self.active.connection_id.id)
            .field("statistics", &self.statistics)
            .finish_non_exhaustive()
    }
}

impl Connection {
    pub fn builder(
        transport_parameters: TransportParameters,
        path: Path,
        tls: Box<dyn TlsProvider>,
    ) -> ConnectionBuilder {
        ConnectionBuilder {
            settings: Settings::default(),
            transport_parameters,
            destination_id: None,
            source_id: None,
            path,
            tls,
            controller: Box::new(NewReno::new()),
            client_id: None,
            reset_key: None,
        }
    }

    pub fn new(
        transport_parameters: TransportParameters,
        path: Path,
        tls: Box<dyn TlsProvider>,
        now: Instant,
    ) -> Self {
        Self::builder(transport_parameters, path, tls)
            .build(now)
            .expect("generated connection IDs are always valid")
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn local_transport_parameters(&self) -> &TransportParameters {
        &self.local_transport_parameters
    }

    pub fn remote_transport_parameters(&self) -> Option<&TransportParameters> {
        self.remote_transport_parameters.as_ref()
    }

    pub fn is_server(&self) -> bool {
        self.is_server
    }

    pub fn state(&self) -> ConnectionState {
        self.state
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.is_handshake_complete
    }

    pub fn is_handshake_confirmed(&self) -> bool {
        self.is_handshake_confirmed
    }

    pub fn keep_alive_timeout(&self) -> Option<Duration> {
        self.keep_alive_timeout
    }

    pub fn set_keep_alive_timeout(&mut self, timeout: Option<Duration>) {
        self.keep_alive_timeout = timeout;
    }

    pub fn congestion_state(&self) -> &congestion::State {
        &self.congestion
    }

    pub fn statistics(&self) -> Statistics {
        self.statistics
    }

    pub fn receive_statistics(&self) -> ReceiveStatistics {
        self.receive_statistics
    }

    /// Walk streams only when sampling. Report connection and maximum stream windows,
    /// queued send bytes and outstanding receive credit (including gaps).
    pub fn buffer_usage(&self) -> (u64, u64, usize, u64) {
        let mut largest = 0;
        let mut buffered = 0;
        for stream in self.streams.values() {
            largest = largest.max(stream.receive_window);
            if let Some(send) = &stream.send {
                buffered += send.buffered_bytes();
            }
        }
        let returned = self
            .receive_unsent_max_offset
            .saturating_sub(self.receive_window);
        (
            self.receive_window,
            largest,
            buffered,
            self.receive_offset.saturating_sub(returned),
        )
    }

    pub fn path(&self) -> Path {
        self.active.path
    }

    pub fn destination_connection_id(&self) -> ConnectionId {
        self.active.connection_id.id
    }

    pub fn source_connection_ids(&self) -> Vec<ConnectionId> {
        self.local_ids
            .iter()
            .filter(|local| local.retired_at.is_none())
            .map(|local| local.id)
            .collect()
    }

    pub fn negotiated_version(&self) -> u32 {
        VERSION.0
    }

    pub fn send_quantum(&self) -> usize {
        self.congestion.send_quantum
    }

    pub fn path_max_send_udp_payload_size(&self) -> usize {
        self.active
            .max_udp_payload_size
            .min(self.peer_max_udp_payload_size)
            .min(self.settings.max_send_udp_payload_size)
    }

    pub fn close_reason(&self) -> Option<&CloseReason> {
        self.close_reason.as_ref()
    }

    pub fn has_pending_events(&self) -> bool {
        !self.events.is_empty()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn drain_events(&mut self) -> impl Iterator<Item = Event> + '_ {
        self.events.drain(..)
    }

    pub fn export_keying_material(
        &mut self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, Error> {
        if self.state != ConnectionState::Established {
            return Err(Error::InvalidState);
        }
        if length == 0 {
            return Err(Error::InvalidArgument);
        }
        self.tls
            .export_keying_material(label, context, length)
            .ok_or(Error::ExporterUnavailable)
    }

    pub fn set_congestion_controller(&mut self, controller: Box<dyn Controller>, now: Instant) {
        let now = self.update_timestamp(now);
        self.controller = controller;
        self.congestion.congestion_window =
            congestion::State::initial_congestion_window(self.congestion.max_send_udp_payload_size);
        self.congestion.slow_start_threshold = u64::MAX;
        self.congestion.congestion_recovery_start_time = None;
        self.controller
            .reset(&mut self.congestion, Instant::from_nanos(now));
        self.pacer.reset();
    }

    pub fn set_brutal_bandwidth(&mut self, bytes_per_second: u64) -> bool {
        let controller: &mut dyn std::any::Any = self.controller.as_mut();
        match controller.downcast_mut::<Brutal>() {
            Some(brutal) => {
                brutal.set_bytes_per_second(bytes_per_second);
                true
            }
            None => false,
        }
    }

    fn is_active(&self) -> bool {
        matches!(
            self.state,
            ConnectionState::Handshaking | ConnectionState::Established
        )
    }

    fn update_timestamp(&mut self, now: Instant) -> Nanos {
        self.latest_time = self.latest_time.max(now.as_nanos());
        self.latest_time
    }

    fn emit(&mut self, event: Event) {
        self.events.push_back(event);
    }

    fn pto_for(&self, level: EncryptionLevel) -> Nanos {
        let max_ack_delay = match level {
            EncryptionLevel::Application => self.peer_max_ack_delay,
            EncryptionLevel::Initial | EncryptionLevel::Handshake => 0,
        };
        self.congestion.pto(max_ack_delay)
    }

    fn application_pto(&self) -> Nanos {
        self.pto_for(EncryptionLevel::Application)
    }

    fn initial_pto(&self) -> Nanos {
        let initial_rtt = self.congestion.initial_rtt;
        initial_rtt
            .saturating_add((4 * (initial_rtt / 2)).max(congestion::GRANULARITY))
            .saturating_add(self.peer_max_ack_delay)
    }

    fn compute_ack_delay(&self) -> Nanos {
        duration_nanos(self.local_transport_parameters.max_ack_delay)
            .min((self.congestion.smoothed_rtt / 8).max(1))
    }

    fn min_packet_length(&self) -> usize {
        self.original_source_id.len() + MIN_PACKET_EXPANSION
    }

    fn is_congestion_window_exhausted(&self) -> bool {
        self.congestion.bytes_in_flight >= self.congestion.congestion_window
    }

    fn restart_idle_timer_on_read(&mut self, now: Nanos) {
        self.idle_timestamp = now;
        self.should_restart_idle_timer_on_write = true;
    }

    fn restart_idle_timer_on_write_if_needed(&mut self, now: Nanos) {
        if self.should_restart_idle_timer_on_write {
            self.idle_timestamp = now;
            self.should_restart_idle_timer_on_write = false;
        }
    }

    fn keep_alive_timeout_nanos(&self) -> Nanos {
        match self.keep_alive_timeout.map(duration_nanos) {
            Some(timeout) if timeout > 0 => timeout,
            _ => time::NEVER,
        }
    }

    fn update_keep_alive(&mut self, now: Nanos) {
        self.keep_alive_last_sent_at = now;
        self.is_keep_alive_cancelled = false;
    }

    fn is_keep_alive_enabled(&self) -> bool {
        self.keep_alive_last_sent_at != time::NEVER
            && self.keep_alive_timeout_nanos() != time::NEVER
    }

    fn is_keep_alive_expired(&self, now: Nanos) -> bool {
        self.is_keep_alive_enabled()
            && time::elapsed(
                self.keep_alive_last_sent_at,
                self.keep_alive_timeout_nanos(),
                now,
            )
    }

    fn keep_alive_expiry(&self) -> Nanos {
        if self.is_keep_alive_cancelled
            || !self.is_handshake_complete
            || !self.is_keep_alive_enabled()
        {
            return time::NEVER;
        }
        self.keep_alive_last_sent_at
            .saturating_add(self.keep_alive_timeout_nanos())
    }

    fn is_known_path(&self, path: &Path) -> bool {
        self.active.path == *path
            || self
                .path_validation
                .as_ref()
                .is_some_and(|validation| validation.path == *path)
            || self.destination_ids.is_retired_path(path)
            || self.is_server && self.is_handshake_complete
    }

    /// How much a server may send before the client has proved its address.
    fn unverified_send_allowance(&self) -> usize {
        if self.is_peer_address_verified {
            return usize::MAX;
        }
        let allowance = (AMPLIFICATION_FACTOR * self.statistics.bytes_received)
            .saturating_sub(self.statistics.bytes_sent);
        usize::try_from(allowance).unwrap_or(usize::MAX)
    }

    /// Initial packets fill a datagram, so less than one is of no use.
    fn is_amplification_blocked(&self) -> bool {
        self.unverified_send_allowance() < Settings::MIN_UDP_PAYLOAD_SIZE
    }

    fn is_local_id(&self, id: &ConnectionId) -> bool {
        self.local_ids.iter().any(|local| local.id == *id)
    }

    fn space(&self, level: EncryptionLevel) -> Option<&PacketNumberSpace> {
        self.spaces.get(level)
    }
}
