use std::time::Duration;

use super::{
    Connection, ConnectionState, TimeoutKind,
    control::ControlFrame,
    streams::{enqueue, notify_writable_if_needed},
};
use crate::{
    congestion::AcknowledgementSummary,
    crypto::EncryptionLevel,
    error::{CloseReason, TransportError, TransportErrorCode},
    packet::{AckFrame, FrameType},
    recovery::{LossDetectionResult, MAX_PTO_COUNT, SentFrame, SentPacket},
    stream::StreamId,
    time::{self, Instant, Nanos, duration_nanos},
};

const MAX_PTO_COUNT_AFTER_PROGRESS: u32 = 2;
const MAX_PTO_BACKOFF_EXPONENT: u32 = 60;
const HANDSHAKE_PROBE_PACKETS: u32 = 1;
const PROBE_PACKETS: u32 = 2;
const IDLE_TIMEOUT_PTO_MULTIPLIER: u64 = 3;

impl Connection {
    pub(super) fn handle_ack(
        &mut self,
        ack: &AckFrame,
        level: EncryptionLevel,
        ack_delay: Nanos,
        received_at: Nanos,
        now: Nanos,
    ) -> Result<(), TransportError> {
        let Some(space) = self.spaces.get_mut(level) else {
            return Ok(());
        };
        if ack.largest_acknowledged >= space.next_packet_number {
            return Err(TransportError::in_frame(
                TransportErrorCode::PROTOCOL_VIOLATION,
                FrameType::ACK,
                "acknowledged unsent packet",
            ));
        }
        space.ack_tracker.on_ack_frame_acknowledged(ack);
        let mut acknowledged = std::mem::take(&mut self.acknowledged_scratch);
        let result = space
            .sent
            .process_ack(ack, &mut self.congestion, &mut acknowledged);
        if level == EncryptionLevel::Application {
            self.confirm_local_key_update(ack.largest_acknowledged, now);
        }
        let mut summary = AcknowledgementSummary {
            delivery_rate: self.delivery_rate_sampler.on_ack(&acknowledged, now),
            ..AcknowledgementSummary::default()
        };
        if result.has_acknowledged_ack_eliciting_packet
            && result.largest_acknowledged_sent_at != time::NEVER
        {
            let sample = received_at
                .saturating_sub(result.largest_acknowledged_sent_at)
                .max(1);
            self.congestion.update_rtt(
                sample,
                ack_delay,
                now,
                self.is_handshake_confirmed,
                self.peer_max_ack_delay,
            );
            summary.rtt = Some(Duration::from_nanos(sample));
            summary.largest_acknowledged_sent_at =
                Some(Instant::from_nanos(result.largest_acknowledged_sent_at));
        }
        let instant = Instant::from_nanos(now);
        for packet in &acknowledged {
            self.process_acknowledged_frames(packet, level);
            if packet.counts_toward_congestion {
                summary.bytes_delivered += packet.size as u64;
                self.controller.on_packet_acknowledged(
                    &packet.info(),
                    &mut self.congestion,
                    instant,
                );
            }
            if !packet.is_probe && packet.is_ack_eliciting {
                self.pto_count = 0;
            }
        }
        if !acknowledged.is_empty() {
            self.receive_statistics.packets_acked += acknowledged.len() as u64;
            let loss = self.detect_lost(level, now);
            summary.bytes_lost = loss.bytes_lost;
            self.handle_loss(loss, level, now);
            if let Some(space) = self.spaces.get_mut(level) {
                space.sent.probe_packets_left = 0;
            }
            if self.is_server_address_verified {
                self.pto_count = self.pto_count.min(MAX_PTO_COUNT_AFTER_PROGRESS);
            }
            self.set_loss_detection_timer(now);
        }
        self.controller
            .on_acknowledgement_received(&summary, &mut self.congestion, instant);
        acknowledged.clear();
        self.acknowledged_scratch = acknowledged;
        Ok(())
    }

    fn detect_lost(&mut self, level: EncryptionLevel, now: Nanos) -> LossDetectionResult {
        let confirmed_at = match self.handshake_confirmed_at {
            time::NEVER => 0,
            confirmed_at => confirmed_at,
        };
        let first_sample_at = match self.congestion.first_rtt_sample_time {
            time::NEVER => 0,
            first_sample_at => first_sample_at,
        };
        match self.spaces.get_mut(level) {
            Some(space) => space.sent.detect_lost(
                now,
                &mut self.congestion,
                self.peer_max_ack_delay,
                confirmed_at.max(first_sample_at),
                level == EncryptionLevel::Application,
            ),
            None => LossDetectionResult {
                lost: Vec::new(),
                bytes_lost: 0,
                latest_lost_sent_at: time::NEVER,
                has_persistent_congestion: false,
            },
        }
    }

    fn process_acknowledged_frames(&mut self, packet: &SentPacket, level: EncryptionLevel) {
        if packet.is_pmtud_probe
            && let Some(discovery) = self.path_mtu_discovery.as_mut()
            && discovery.first_packet_number() <= packet.packet_number
        {
            discovery.probe_succeeded(packet.size);
            if discovery.is_finished() {
                self.path_mtu_discovery = None;
            }
            if self.active.max_udp_payload_size < packet.size {
                self.active.max_udp_payload_size = packet.size;
                self.congestion.max_send_udp_payload_size = self.path_max_send_udp_payload_size();
            }
        }
        for frame in packet.frames.iter() {
            match *frame {
                SentFrame::Stream {
                    id,
                    offset,
                    length,
                    fin,
                } => {
                    let id = StreamId(id);
                    let Some(stream) = self.streams.get_mut(&id) else {
                        continue;
                    };
                    let Some(send) = stream.send.as_mut() else {
                        continue;
                    };
                    let buffered = send.buffered_bytes();
                    send.mark_acknowledged(offset, length, fin);
                    self.stream_bytes_buffered -= buffered - send.buffered_bytes();
                    notify_writable_if_needed(
                        stream,
                        &self.settings,
                        self.stream_bytes_buffered,
                        &mut self.events,
                    );
                    self.close_stream_if_done(id);
                }
                SentFrame::Crypto { offset, length } => {
                    if let Some(space) = self.spaces.get_mut(level) {
                        space.crypto_send.mark_acknowledged(offset, length, false);
                    }
                }
                SentFrame::ResetStream { id } => {
                    let id = StreamId(id);
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.is_reset_stream_acknowledged = true;
                        self.close_stream_if_done(id);
                    }
                }
                SentFrame::RetireConnectionId { sequence } => {
                    self.destination_ids.untrack_retire_sequence(sequence);
                }
                SentFrame::NewConnectionId { .. } => {
                    self.local_in_flight_count = self.local_in_flight_count.saturating_sub(1);
                }
                _ => {}
            }
        }
    }

    fn handle_loss(&mut self, loss: LossDetectionResult, level: EncryptionLevel, now: Nanos) {
        let instant = Instant::from_nanos(now);
        for packet in &loss.lost {
            self.statistics.packets_lost += 1;
            if packet.counts_toward_congestion && !packet.is_pmtud_probe {
                self.controller
                    .on_packet_lost(&packet.info(), &mut self.congestion, instant);
            }
            if !packet.is_pto_reclaimed {
                self.reclaim_frames(packet.frames.iter().copied(), level);
            }
        }
        if loss.bytes_lost > 0 {
            let summary = AcknowledgementSummary {
                bytes_lost: loss.bytes_lost,
                ..AcknowledgementSummary::default()
            };
            self.controller.on_congestion_event(
                Instant::from_nanos(loss.latest_lost_sent_at),
                &summary,
                &mut self.congestion,
                instant,
            );
        }
        if loss.has_persistent_congestion {
            self.congestion.reset_recovery();
            self.controller
                .on_persistent_congestion(&mut self.congestion, instant);
        }
    }

    pub(super) fn reclaim_frames(
        &mut self,
        frames: impl IntoIterator<Item = SentFrame>,
        level: EncryptionLevel,
    ) {
        for frame in frames {
            match frame {
                SentFrame::Crypto { offset, length } => {
                    if let Some(space) = self.spaces.get_mut(level) {
                        space.crypto_send.mark_lost(offset, length, false);
                    }
                }
                SentFrame::Stream {
                    id,
                    offset,
                    length,
                    fin,
                } => {
                    let Some(stream) = self.streams.get_mut(&StreamId(id)) else {
                        continue;
                    };
                    if stream.has_sent_reset_stream {
                        continue;
                    }
                    let Some(send) = stream.send.as_mut() else {
                        continue;
                    };
                    send.mark_lost(offset, length, fin);
                    if stream.has_pending_send_data() {
                        enqueue(&mut self.stream_send_queue, stream);
                    }
                }
                SentFrame::ResetStream { id } => {
                    if let Some(stream) = self.streams.get_mut(&StreamId(id))
                        && stream.has_sent_reset_stream
                        && !stream.is_reset_stream_acknowledged
                        && !stream.is_all_send_data_acknowledged()
                    {
                        stream.is_reset_stream_pending = true;
                        enqueue(&mut self.stream_send_queue, stream);
                    }
                }
                SentFrame::StopSending { id } => {
                    if let Some(stream) = self.streams.get_mut(&StreamId(id))
                        && stream.has_sent_stop_sending
                        && !stream.has_read_everything()
                    {
                        stream.is_stop_sending_pending = true;
                        enqueue(&mut self.stream_send_queue, stream);
                    }
                }
                SentFrame::MaxData(maximum) => {
                    self.requeue_control_frame(ControlFrame::MaxData(maximum));
                }
                SentFrame::MaxStreamData { id, maximum } => {
                    self.requeue_control_frame(ControlFrame::MaxStreamData { id, maximum });
                }
                SentFrame::MaxStreams {
                    bidirectional,
                    maximum,
                } => self.requeue_control_frame(ControlFrame::MaxStreams {
                    bidirectional,
                    maximum,
                }),
                SentFrame::DataBlocked(limit) => {
                    self.requeue_control_frame(ControlFrame::DataBlocked(limit));
                }
                SentFrame::StreamDataBlocked { id, limit } => {
                    self.requeue_control_frame(ControlFrame::StreamDataBlocked { id, limit });
                }
                SentFrame::NewConnectionId { sequence } => {
                    let local = self
                        .local_ids
                        .iter()
                        .find(|local| local.sequence == sequence && local.retired_at.is_none());
                    if let Some(local) = local {
                        self.pending_control_frames
                            .push_back(ControlFrame::NewConnectionId {
                                sequence,
                                id: local.id,
                                token: local.token,
                            });
                    }
                }
                SentFrame::RetireConnectionId { sequence } => {
                    self.requeue_control_frame(ControlFrame::RetireConnectionId { sequence });
                }
                SentFrame::HandshakeDone => {
                    self.requeue_control_frame(ControlFrame::HandshakeDone);
                }
                SentFrame::Ack
                | SentFrame::Ping
                | SentFrame::PathChallenge
                | SentFrame::PathResponse => {}
            }
        }
    }

    fn requeue_control_frame(&mut self, frame: ControlFrame) {
        if self.is_control_frame_relevant(&frame) {
            self.pending_control_frames.push_back(frame);
        }
    }

    pub(super) fn is_control_frame_relevant(&self, frame: &ControlFrame) -> bool {
        match *frame {
            ControlFrame::MaxData(maximum) => maximum >= self.receive_max_offset,
            ControlFrame::MaxStreamData { id, maximum } => {
                self.streams.get(&StreamId(id)).is_some_and(|stream| {
                    !stream.is_read_closed
                        && !stream.has_sent_stop_sending
                        && maximum >= stream.receive_max_offset
                })
            }
            ControlFrame::MaxStreams {
                bidirectional,
                maximum,
            } => {
                maximum
                    >= if bidirectional {
                        self.remote_bidi_max_streams
                    } else {
                        self.remote_uni_max_streams
                    }
            }
            ControlFrame::DataBlocked(limit) => limit == self.send_max_offset,
            ControlFrame::StreamDataBlocked { id, limit } => self
                .streams
                .get(&StreamId(id))
                .is_some_and(|stream| !stream.is_write_closed && limit == stream.send_max_offset),
            ControlFrame::NewConnectionId { sequence, .. } => self
                .local_ids
                .iter()
                .any(|local| local.sequence == sequence && local.retired_at.is_none()),
            ControlFrame::RetireConnectionId { .. } | ControlFrame::HandshakeDone => true,
        }
    }

    fn earliest_loss_time(&self) -> Option<(Nanos, EncryptionLevel)> {
        self.spaces
            .iter()
            .filter(|space| space.sent.loss_time != time::NEVER)
            .min_by_key(|space| space.sent.loss_time)
            .map(|space| (space.sent.loss_time, space.level))
    }

    fn pto_eliciting_count(&self, level: EncryptionLevel) -> usize {
        self.space(level)
            .map_or(0, |space| space.sent.pto_eliciting_count())
    }

    pub(super) fn set_loss_detection_timer(&mut self, now: Nanos) {
        if let Some((loss_time, _)) = self.earliest_loss_time() {
            self.loss_detection_timer = loss_time;
            return;
        }
        let has_nothing_to_probe = self.pto_eliciting_count(EncryptionLevel::Initial) == 0
            && self.pto_eliciting_count(EncryptionLevel::Handshake) == 0
            && (self.pto_eliciting_count(EncryptionLevel::Application) == 0
                || !self.is_handshake_confirmed);
        if self.is_amplification_blocked() {
            // The next datagram from the client starts the timer again.
            self.loss_detection_timer = time::NEVER;
            return;
        }
        if has_nothing_to_probe && (self.is_server_address_verified || self.is_handshake_confirmed)
        {
            self.loss_detection_timer = time::NEVER;
            self.pto_count = 0;
            return;
        }
        self.loss_detection_timer = self.earliest_pto_expiry(now);
    }

    fn earliest_pto_expiry(&self, now: Nanos) -> Nanos {
        let duration = if self.pto_count >= MAX_PTO_BACKOFF_EXPONENT {
            u64::MAX
        } else {
            self.congestion.pto(0).saturating_mul(1 << self.pto_count)
        };
        let ack_delay = self
            .peer_max_ack_delay
            .saturating_mul(1 << self.pto_count.min(MAX_PTO_COUNT));
        self.spaces
            .iter()
            .filter(|space| {
                space.sent.pto_eliciting_count() > 0 && space.last_sent_at != time::NEVER
            })
            .filter(|space| !space.is_application() || self.is_handshake_confirmed)
            .map(|space| {
                let expiry = space.last_sent_at.saturating_add(duration);
                if space.is_application() {
                    expiry.saturating_add(ack_delay)
                } else {
                    expiry
                }
            })
            .min()
            .unwrap_or_else(|| now.saturating_add(duration))
    }

    fn on_loss_detection_timer(&mut self, now: Nanos) {
        if self.loss_detection_timer == time::NEVER {
            return;
        }
        if let Some((_, level)) = self.earliest_loss_time() {
            let loss = self.detect_lost(level, now);
            self.handle_loss(loss, level, now);
            self.set_loss_detection_timer(now);
            return;
        }
        // The client cannot read the Handshake packets of a server without its Initial ones.
        if self.is_server
            && self.pto_eliciting_count(EncryptionLevel::Initial) > 0
            && self.pto_eliciting_count(EncryptionLevel::Handshake) > 0
            && let Some(space) = self.spaces.get_mut(EncryptionLevel::Initial)
        {
            space.sent.probe_packets_left = HANDSHAKE_PROBE_PACKETS;
        }
        let has_write_keys = |level| {
            self.space(level)
                .is_some_and(|space| space.write_keys.is_some())
        };
        let (level, probes) = if !self.is_handshake_complete {
            if has_write_keys(EncryptionLevel::Handshake) {
                (EncryptionLevel::Handshake, HANDSHAKE_PROBE_PACKETS)
            } else {
                (EncryptionLevel::Initial, HANDSHAKE_PROBE_PACKETS)
            }
        } else if self.pto_eliciting_count(EncryptionLevel::Initial) > 0 {
            (EncryptionLevel::Initial, HANDSHAKE_PROBE_PACKETS)
        } else if self.pto_eliciting_count(EncryptionLevel::Handshake) > 0 {
            (EncryptionLevel::Handshake, PROBE_PACKETS)
        } else {
            (EncryptionLevel::Application, PROBE_PACKETS)
        };
        if let Some(space) = self.spaces.get_mut(level) {
            space.sent.probe_packets_left = probes;
        }
        self.pto_count = (self.pto_count + 1).min(MAX_PTO_COUNT);
        self.set_loss_detection_timer(now);
    }

    pub(super) fn reset_congestion_state(&mut self, now: Nanos) {
        self.delivery_rate_sampler = Default::default();
        self.congestion.reset_congestion();
        self.controller
            .reset(&mut self.congestion, Instant::from_nanos(now));
        for space in self.spaces.iter_mut() {
            space.sent.reset_congestion_state(space.next_packet_number);
        }
        self.pacer.reset();
    }

    pub(super) fn has_handshake_probes_left(&self) -> bool {
        [EncryptionLevel::Initial, EncryptionLevel::Handshake]
            .into_iter()
            .filter_map(|level| self.space(level))
            .any(|space| space.sent.probe_packets_left > 0)
    }

    pub(super) fn has_handshake_remnants(&self) -> bool {
        if !self.is_handshake_complete {
            return true;
        }
        let initial = self.spaces.initial.as_deref().is_some_and(|space| {
            space.sent.pto_eliciting_count() > 0 || space.has_pending_crypto_data()
        });
        let handshake = self.spaces.handshake.as_deref().is_some_and(|space| {
            space.sent.pto_eliciting_count() > 0
                || space.has_pending_crypto_data()
                || space.ack_tracker.has_pending_ack()
        });
        initial || handshake
    }

    fn idle_expiry(&self) -> Nanos {
        let local = duration_nanos(self.local_transport_parameters.max_idle_timeout);
        let remote = self.peer_max_idle_timeout;
        let timeout =
            if !self.is_handshake_complete || remote == 0 || (local != 0 && local < remote) {
                local
            } else {
                remote
            };
        if timeout == 0 {
            return time::NEVER;
        }
        let level = if self.is_handshake_complete || self.spaces.handshake.is_none() {
            EncryptionLevel::Application
        } else {
            EncryptionLevel::Handshake
        };
        let floor = IDLE_TIMEOUT_PTO_MULTIPLIER.saturating_mul(self.pto_for(level));
        self.idle_timestamp.saturating_add(timeout.max(floor))
    }

    fn handshake_expiry(&self) -> Nanos {
        match self.settings.handshake_timeout {
            Some(timeout) if !self.is_handshake_complete => {
                self.start_time.saturating_add(duration_nanos(timeout))
            }
            _ => time::NEVER,
        }
    }

    fn ack_delay_expiry(&self) -> Nanos {
        self.spaces
            .iter()
            .map(|space| {
                let max_ack_delay = if space.is_application() {
                    self.compute_ack_delay()
                } else {
                    0
                };
                space.ack_tracker.ack_delay_expiry(max_ack_delay)
            })
            .min()
            .unwrap_or(time::NEVER)
    }

    fn connection_id_expiry(&self) -> Nanos {
        let pto = self.application_pto();
        let retired_local = self.local_ids.iter().filter_map(|local| local.retired_at);
        std::iter::once(self.destination_ids.next_retirement_expiry())
            .filter(|retired_at| *retired_at != time::NEVER)
            .chain(retired_local)
            .map(|retired_at| retired_at.saturating_add(pto))
            .min()
            .unwrap_or(time::NEVER)
    }

    fn expiry_of(&self, kind: TimeoutKind) -> Nanos {
        match self.state {
            ConnectionState::Closed => return time::NEVER,
            ConnectionState::Closing | ConnectionState::Draining => {
                return if kind == TimeoutKind::Closing {
                    self.closing_ends_at
                } else {
                    time::NEVER
                };
            }
            ConnectionState::Handshaking | ConnectionState::Established => {}
        }
        match kind {
            TimeoutKind::Pacing => self.pacer.expiry(),
            TimeoutKind::AckDelay => self.ack_delay_expiry(),
            TimeoutKind::LossDetection => self.loss_detection_timer,
            TimeoutKind::PathValidation => self
                .path_validation
                .as_ref()
                .map_or(time::NEVER, |validation| validation.next_expiry()),
            TimeoutKind::PathMtuDiscovery => self
                .path_mtu_discovery
                .as_ref()
                .map_or(time::NEVER, |discovery| discovery.expiry()),
            TimeoutKind::ConnectionIds => self.connection_id_expiry(),
            TimeoutKind::KeepAlive => self.keep_alive_expiry(),
            TimeoutKind::Handshake => self.handshake_expiry(),
            TimeoutKind::Idle => self.idle_expiry(),
            TimeoutKind::Closing => time::NEVER,
        }
    }

    fn earliest_expiry(&self, mut includes: impl FnMut(TimeoutKind) -> bool) -> Option<Instant> {
        TimeoutKind::ALL
            .into_iter()
            .filter(|kind| includes(*kind))
            .map(|kind| self.expiry_of(kind))
            .min()
            .and_then(time::deadline)
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        self.earliest_expiry(|_| true)
    }

    pub fn next_timeout_of(&self, kind: TimeoutKind) -> Option<Instant> {
        time::deadline(self.expiry_of(kind))
    }

    pub fn next_precise_timeout(&self) -> Option<Instant> {
        self.earliest_expiry(|kind| !kind.is_coarse())
    }

    pub fn next_coarse_timeout(&self) -> Option<Instant> {
        self.earliest_expiry(TimeoutKind::is_coarse)
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        let now = self.update_timestamp(now);
        match self.state {
            ConnectionState::Closed => return,
            ConnectionState::Closing | ConnectionState::Draining => {
                if self.closing_ends_at <= now {
                    self.enter_closed(CloseReason::IdleTimeout, false);
                }
                return;
            }
            ConnectionState::Handshaking | ConnectionState::Established => {}
        }
        if self.idle_expiry() <= now {
            self.enter_closed(CloseReason::IdleTimeout, true);
            return;
        }
        let application_ack_delay = self.compute_ack_delay();
        for space in self.spaces.iter_mut() {
            let max_ack_delay = if space.is_application() {
                application_ack_delay
            } else {
                0
            };
            space.ack_tracker.cancel_expired_timer(max_ack_delay, now);
        }
        if self.is_keep_alive_expired(now) {
            self.is_keep_alive_cancelled = true;
        }
        self.pacer.cancel_expired(now);
        if let Some(validation) = self.path_validation.as_mut() {
            validation.cancel_expired_timer(now);
        }
        if let Some(discovery) = self.path_mtu_discovery.as_mut() {
            discovery.handle_expiry(now);
            if discovery.is_finished() {
                self.path_mtu_discovery = None;
            }
        }
        if self.loss_detection_timer <= now {
            self.on_loss_detection_timer(now);
        }
        let pto = self.application_pto();
        self.destination_ids.remove_stale_retired(pto, now);
        self.remove_expired_local_ids(pto, now);
        if self.handshake_expiry() <= now {
            self.enter_closed(CloseReason::HandshakeTimeout, true);
        }
    }

    pub fn finish_writing(&mut self, now: Instant) {
        let now = self.update_timestamp(now);
        self.pacer.finish_batch(
            now,
            self.congestion.pacing_rate,
            self.congestion.send_quantum,
        );
    }
}
