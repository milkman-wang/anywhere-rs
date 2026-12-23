use super::{
    Connection, ConnectionState, HandshakePhase, Transmit, VERSION, control::ControlFrame,
    crumbling::crumble_initial_crypto,
};
use crate::{
    coding::Writer,
    crypto::{EncryptionLevel, TAG_LEN},
    error::{CloseReason, TransportError},
    id::ConnectionId,
    packet::{
        PacketBuilder, PacketSpec, PacketType, crumbling::CrumbledFrame, crypto_data_capacity,
        stream_data_capacity,
    },
    random,
    recovery::{SentFrame, SentFrames, SentPacket},
    settings::Settings,
    stream::{Segment, SendBuffer, Stream},
    time::{self, Instant, Nanos},
    transport_parameters::TransportParameters,
    varint,
};

const MIN_COALESCED_PAYLOAD: usize = 128;
const MIN_PARTIAL_STREAM_FRAME: usize = 256;
const FLOW_WINDOW_RTT_FACTOR: u64 = 2;
const FLOW_WINDOW_SCALING_FACTOR: u64 = 2;
const LONG_HEADER_FIXED_OVERHEAD: usize = 11;
const INITIAL_RECLAIMED_PACKETS: usize = 2;

#[derive(Debug, Default)]
pub(super) struct PacketFlags {
    pub(super) is_ack_eliciting: bool,
    pub(super) is_pto_eliciting: bool,
    is_retransmittable: bool,
    is_probe: bool,
    is_pmtud_probe: bool,
    frames: SentFrames,
}

impl PacketFlags {
    fn probing(frame: SentFrame) -> Self {
        Self {
            is_ack_eliciting: true,
            is_pto_eliciting: true,
            frames: SentFrames::one(frame),
            ..Self::default()
        }
    }

    fn add_retransmittable(&mut self, frame: SentFrame) {
        self.frames.push(frame);
        self.is_ack_eliciting = true;
        self.is_pto_eliciting = true;
        self.is_retransmittable = true;
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Padding {
    Minimum,
    Datagram,
    Length(usize),
}

#[derive(Debug)]
pub(super) struct SingleFrame {
    pub(super) level: EncryptionLevel,
    pub(super) packet_type: PacketType,
    pub(super) destination_id: ConnectionId,
    pub(super) offset: usize,
    pub(super) padding: Padding,
    pub(super) tracking: Option<PacketFlags>,
}

fn grown_window(
    window: u64,
    max_window: u64,
    unsent_max_offset: u64,
    last_update_at: Nanos,
    rtt: Nanos,
    now: Nanos,
) -> Option<(u64, u64)> {
    let is_consumed_quickly = last_update_at != time::NEVER
        && now.saturating_sub(last_update_at) < FLOW_WINDOW_RTT_FACTOR.saturating_mul(rtt);
    if max_window == 0 || !is_consumed_quickly || max_window <= window {
        return None;
    }
    let target = window
        .saturating_mul(FLOW_WINDOW_SCALING_FACTOR)
        .min(max_window);
    let increase = (target - window).min(varint::MAX - unsent_max_offset);
    Some((target, increase))
}

fn starts_with_initial_packet(datagram: &[u8]) -> bool {
    PacketType::from_long_first_byte(datagram[0]) == PacketType::Initial
}

impl Connection {
    pub fn write(&mut self, buffer: &mut [u8], now: Instant) -> Option<Transmit> {
        let now = self.update_timestamp(now);
        if self.is_amplification_blocked() {
            return None;
        }
        match self.state {
            ConnectionState::Closed | ConnectionState::Draining => return None,
            ConnectionState::Closing => return self.write_close_packet_if_needed(buffer, now),
            ConnectionState::Handshaking | ConnectionState::Established => {}
        }
        if self.spaces.is_packet_number_exhausted() {
            self.enter_closed(CloseReason::PacketNumberExhausted, true);
            return None;
        }
        match self.write_datagram(buffer, now) {
            Ok(transmit) => transmit,
            Err(error) => {
                self.close_locally(error, now);
                self.write_close_packet_if_needed(buffer, now)
            }
        }
    }

    fn transmit(&self, len: usize) -> Option<Transmit> {
        (len > 0).then_some(Transmit {
            len,
            path: self.active.path,
        })
    }

    fn has_application_probes_left(&self) -> bool {
        self.spaces.application.sent.probe_packets_left > 0
    }

    fn is_congestion_blocked(&self) -> bool {
        self.is_congestion_window_exhausted() && !self.has_application_probes_left()
    }

    fn write_datagram(
        &mut self,
        buffer: &mut [u8],
        now: Nanos,
    ) -> Result<Option<Transmit>, TransportError> {
        let max_length = buffer
            .len()
            .min(self.path_max_send_udp_payload_size())
            .min(self.unverified_send_allowance());
        if max_length == 0 {
            return Ok(None);
        }
        let is_admitted = self.pacer.admits_sending(now, self.congestion.send_quantum);
        let mut written = 0;
        let mut requires_padding = false;
        if self.state == ConnectionState::Handshaking {
            if !is_admitted {
                let count = self.write_handshake_ack_packet(&mut buffer[..max_length], now);
                return Ok(self.transmit(count));
            }
            let count = self.write_handshake(&mut buffer[..max_length], now)?;
            if self.state != ConnectionState::Established {
                return Ok(self.transmit(count));
            }
            if count > 0 {
                requires_padding = starts_with_initial_packet(buffer);
                written = count;
            }
        } else if !is_admitted {
            let count = self.write_ack_only_packet(
                EncryptionLevel::Application,
                &mut buffer[..max_length],
                now,
            );
            return Ok(self.transmit(count));
        }
        if self.spaces.application.write_keys.is_none() {
            return Ok(self.transmit(written));
        }
        self.prepare_key_update(now)?;
        let mut remaining = max_length - written;
        if self.is_congestion_blocked() {
            remaining = 0;
        } else if written == 0 {
            if let Some(response) = self.write_path_response_packet(&mut buffer[..max_length], now)
            {
                return Ok(Some(response));
            }
            if let Some(challenge) =
                self.write_path_challenge_packet(&mut buffer[..max_length], now)
            {
                return Ok(Some(challenge));
            }
            let count = self.write_pmtud_probe(buffer, now);
            if count > 0 {
                return Ok(self.transmit(count));
            }
        }
        if written == 0 && self.has_handshake_remnants() {
            let has_unsent_handshake_data = self.spaces.handshake.as_deref().is_some_and(|space| {
                space.sent.pto_eliciting_count() == 0 && space.has_pending_crypto_data()
            });
            let handshake_length = if self.has_handshake_probes_left() || has_unsent_handshake_data
            {
                max_length
            } else {
                remaining
            };
            let count =
                self.write_handshake_packets(&mut buffer[..max_length], handshake_length, now);
            if count > 0 {
                requires_padding = starts_with_initial_packet(buffer);
                written = count;
                remaining = handshake_length.saturating_sub(count);
                if self.is_congestion_blocked() {
                    return Ok(self.transmit(written));
                }
            } else if handshake_length == 0 {
                let count = self.write_handshake_ack_packet(&mut buffer[..max_length], now);
                if count > 0 {
                    return Ok(self.transmit(count));
                }
            }
        }
        let count = self.write_application_packet(
            &mut buffer[..max_length],
            written,
            remaining,
            requires_padding,
            now,
        );
        if count == 0 && written == 0 {
            let count = self.write_ack_only_packet(
                EncryptionLevel::Application,
                &mut buffer[..max_length],
                now,
            );
            return Ok(self.transmit(count));
        }
        Ok(self.transmit(written + count))
    }

    fn write_handshake(
        &mut self,
        destination: &mut [u8],
        now: Nanos,
    ) -> Result<usize, TransportError> {
        let max_length = destination.len();
        if self.handshake_phase == HandshakePhase::Initial && !self.is_server {
            self.start_handshake_if_needed()?;
            let count = self.write_handshake_packet(
                PacketType::Initial,
                destination,
                0,
                max_length,
                false,
                now,
            );
            if count > 0 {
                self.handshake_phase = HandshakePhase::WaitingForHandshake;
            }
            return Ok(count);
        }
        let mut written = 0;
        if self.has_handshake_probes_left() || !self.is_congestion_window_exhausted() {
            written = self.write_handshake_packets(destination, max_length, now);
        }
        if !self.is_handshake_complete {
            if written == 0 {
                written = self.write_handshake_ack_packet(destination, now);
            }
        } else if self.has_received_transport_parameters {
            self.state = ConnectionState::Established;
            self.start_pmtud();
        }
        Ok(written)
    }

    fn write_handshake_packets(
        &mut self,
        destination: &mut [u8],
        max_length: usize,
        now: Nanos,
    ) -> usize {
        let mut written = 0;
        let mut requires_padding = false;
        let supersedes_initial = match (&self.spaces.handshake, &self.spaces.initial) {
            (Some(handshake), Some(initial)) if !self.is_server => {
                handshake.write_keys.is_some()
                    && !initial.ack_tracker.requires_ack(0, now)
                    && (handshake.ack_tracker.requires_ack(0, now)
                        || handshake.sent.probe_packets_left > 0)
            }
            _ => false,
        };
        if supersedes_initial {
            self.discard_space(EncryptionLevel::Initial, now);
        } else if self.spaces.initial.is_some() {
            written = self.write_handshake_packet(
                PacketType::Initial,
                destination,
                0,
                max_length,
                false,
                now,
            );
            requires_padding = written > 0;
        }
        let count = self.write_handshake_packet(
            PacketType::Handshake,
            destination,
            written,
            max_length - written,
            requires_padding,
            now,
        );
        if count > 0 && !self.is_server {
            self.discard_space(EncryptionLevel::Initial, now);
        }
        written + count
    }

    fn write_handshake_ack_packet(&mut self, destination: &mut [u8], now: Nanos) -> usize {
        self.write_ack_only_packet(EncryptionLevel::Handshake, destination, now)
    }

    fn can_send_next_packet(&self, left: usize) -> bool {
        left >= LONG_HEADER_FIXED_OVERHEAD
            + self.active.connection_id.id.len()
            + self.original_source_id.len()
            + MIN_COALESCED_PAYLOAD
            + TAG_LEN
    }

    fn should_pad_handshake_packet(
        &self,
        packet_type: PacketType,
        left: usize,
        requires_padding: bool,
    ) -> bool {
        let has_application_keys = self.spaces.application.write_keys.is_some();
        if packet_type == PacketType::Initial {
            let follows_with_handshake = self.spaces.handshake.as_deref().is_some_and(|space| {
                space.write_keys.is_some()
                    && (space.sent.probe_packets_left > 0
                        || space.has_pending_crypto_data()
                        || space.ack_tracker.has_pending_ack())
            });
            return !follows_with_handshake || !self.can_send_next_packet(left);
        }
        if !requires_padding {
            return has_application_keys && !self.can_send_next_packet(left);
        }
        !has_application_keys || self.is_congestion_blocked() || !self.can_send_next_packet(left)
    }

    fn write_ack_frame(
        &mut self,
        level: EncryptionLevel,
        builder: &mut PacketBuilder<'_>,
        ack_delay: Nanos,
        now: Nanos,
    ) -> bool {
        let is_application = level == EncryptionLevel::Application;
        let exponent = if is_application {
            self.local_transport_parameters.ack_delay_exponent
        } else {
            TransportParameters::DEFAULT_ACK_DELAY_EXPONENT
        };
        let Some(space) = self.spaces.get_mut(level) else {
            return false;
        };
        let Some(ack) = space
            .ack_tracker
            .make_ack_frame(now, ack_delay, exponent, is_application)
        else {
            return false;
        };
        if !builder.writer().write_ack(&ack) {
            return false;
        }
        self.receive_statistics.ack_frames_sent += 1;
        self.receive_statistics.ack_ranges_sent += 1 + ack.additional_ranges.len() as u64;
        space.ack_tracker.commit_ack();
        space
            .ack_tracker
            .on_ack_sent(space.next_packet_number, ack.largest_acknowledged);
        if is_application {
            self.confirm_remote_key_update(ack.largest_acknowledged, now);
        }
        true
    }

    fn write_handshake_packet(
        &mut self,
        packet_type: PacketType,
        destination: &mut [u8],
        offset: usize,
        max_length: usize,
        requires_padding: bool,
        now: Nanos,
    ) -> usize {
        let is_initial = packet_type == PacketType::Initial;
        let level = if is_initial {
            EncryptionLevel::Initial
        } else {
            EncryptionLevel::Handshake
        };
        let Some(space) = self.spaces.get(level) else {
            return 0;
        };
        let Some(keys) = space.write_keys.clone() else {
            return 0;
        };
        if max_length == 0 || offset + max_length > destination.len() {
            return 0;
        }
        let spec = PacketSpec {
            packet_type,
            version: VERSION,
            destination_id: &self.active.connection_id.id,
            source_id: &self.original_source_id,
            token: if is_initial { &self.retry_token } else { &[] },
            packet_number: space.next_packet_number,
            packet_number_length: space.packet_number_length(),
            key_phase: false,
        };
        let Some(mut builder) = PacketBuilder::new(&mut destination[offset..][..max_length], spec)
        else {
            return 0;
        };
        let mut flags = PacketFlags::default();
        if self.write_ack_frame(level, &mut builder, 0, now) {
            flags.frames.push(SentFrame::Ack);
        }
        loop {
            self.write_crypto_frames(level, &mut builder, &mut flags);
            let Some(space) = self.spaces.get_mut(level) else {
                return 0;
            };
            if flags.is_ack_eliciting
                || space.sent.retransmittable_count() == 0
                || space.sent.probe_packets_left == 0
            {
                break;
            }
            let reclaimed = space.sent.reclaim_on_pto(if is_initial {
                INITIAL_RECLAIMED_PACKETS
            } else {
                1
            });
            if !reclaimed.is_empty() {
                self.reclaim_frames(reclaimed, level);
                continue;
            }
            if space.sent.pto_eliciting_count() == 0 && self.is_server_address_verified {
                space.sent.probe_packets_left = 0;
                self.set_loss_detection_timer(now);
            }
            break;
        }
        let smoothed_rtt = self.congestion.smoothed_rtt;
        let Some(space) = self.spaces.get_mut(level) else {
            return 0;
        };
        if !flags.is_ack_eliciting
            && space.sent.probe_packets_left > 0
            && builder.writer().write_ping()
        {
            flags.is_ack_eliciting = true;
            flags.is_probe = true;
            flags.frames.push(SentFrame::Ping);
        }
        if !builder.is_empty() {
            if flags.is_ack_eliciting {
                space.non_ack_eliciting_start = time::NEVER;
            } else if time::elapsed(space.non_ack_eliciting_start, smoothed_rtt, now)
                && builder.writer().write_ping()
            {
                flags.is_ack_eliciting = true;
                flags.frames.push(SentFrame::Ping);
                space.non_ack_eliciting_start = time::NEVER;
            } else if space.non_ack_eliciting_start == time::NEVER {
                space.non_ack_eliciting_start = now;
            }
        }
        if builder.is_empty() && !requires_padding {
            return 0;
        }
        let is_padded =
            if self.should_pad_handshake_packet(packet_type, builder.remaining(), requires_padding)
            {
                let padding = builder.pad_to(Settings::MIN_UDP_PAYLOAD_SIZE.saturating_sub(offset));
                padding > 0 || flags.is_ack_eliciting
            } else if builder.is_empty() {
                return 0;
            } else {
                builder.pad_to(self.min_packet_length()) > 0 && flags.is_ack_eliciting
            };
        let length = builder.finish(&keys);
        let is_ack_eliciting = flags.is_ack_eliciting;
        if is_ack_eliciting || is_padded {
            self.record_sent_packet(level, length, flags, now);
        }
        self.finish_packet(level, length, is_ack_eliciting, now);
        length
    }

    fn write_crypto_frames(
        &mut self,
        level: EncryptionLevel,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
    ) {
        if level == EncryptionLevel::Initial && !self.is_server {
            return self.write_crumbled_crypto_frames(builder, flags);
        }
        let Some(space) = self.spaces.get_mut(level) else {
            return;
        };
        let crypto = &mut space.crypto_send;
        while crypto.has_pending_data() {
            let Some(segment) = crypto.next_segment().filter(|segment| segment.length > 0) else {
                break;
            };
            let capacity =
                crypto_data_capacity(segment.offset, builder.remaining(), segment.length);
            let Some(length) = capacity.filter(|length| *length > 0) else {
                break;
            };
            let data = crypto.bytes(segment.offset, length);
            if !builder.writer().write_crypto(segment.offset, &data) {
                break;
            }
            crypto.mark_sent(Segment {
                offset: segment.offset,
                length,
                fin: false,
            });
            flags.add_retransmittable(SentFrame::Crypto {
                offset: segment.offset,
                length,
            });
        }
    }

    fn write_crumbled_crypto_frames(
        &mut self,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
    ) {
        let Some(space) = self.spaces.initial.as_deref_mut() else {
            return;
        };
        let mut frames = Vec::new();
        while space.crypto_send.has_pending_data() {
            let crumbled =
                crumble_initial_crypto(space, builder.remaining(), &mut frames, &mut self.random);
            let Some(crumbled) = crumbled else {
                break;
            };
            let is_written = frames.iter().all(|frame| match *frame {
                CrumbledFrame::Ping => builder.writer().write_ping(),
                CrumbledFrame::Padding(count) => builder.writer().write_padding(count),
                CrumbledFrame::Crypto { offset, length } => builder
                    .writer()
                    .write_crypto(offset, &space.crypto_send.bytes(offset, length)),
            });
            debug_assert!(
                is_written,
                "crumbled frames fit the budget they were cut for"
            );
            if !is_written {
                break;
            }
            let popped = crumbled.popped;
            space.crypto_send.mark_sent(Segment {
                offset: popped.start,
                length: (popped.end - popped.start) as usize,
                fin: false,
            });
            let sent = match crumbled.deferred {
                Some(deferred) => {
                    space.crypto_send.mark_lost(
                        deferred.start,
                        (deferred.end - deferred.start) as usize,
                        false,
                    );
                    [popped.start..deferred.start, deferred.end..popped.end]
                }
                None => [popped.clone(), popped.end..popped.end],
            };
            for range in sent.into_iter().filter(|range| !range.is_empty()) {
                flags.add_retransmittable(SentFrame::Crypto {
                    offset: range.start,
                    length: (range.end - range.start) as usize,
                });
            }
        }
    }

    fn write_ack_only_packet(
        &mut self,
        level: EncryptionLevel,
        destination: &mut [u8],
        now: Nanos,
    ) -> usize {
        let Some(space) = self.spaces.get(level) else {
            return 0;
        };
        let Some(keys) = space.write_keys.clone() else {
            return 0;
        };
        let is_application = space.is_application();
        let packet_type = match level {
            EncryptionLevel::Initial => PacketType::Initial,
            EncryptionLevel::Handshake => PacketType::Handshake,
            EncryptionLevel::Application => PacketType::OneRtt,
        };
        let spec = PacketSpec {
            packet_type,
            version: VERSION,
            destination_id: &self.active.connection_id.id,
            source_id: &self.original_source_id,
            token: if level == EncryptionLevel::Initial {
                &self.retry_token
            } else {
                &[]
            },
            packet_number: space.next_packet_number,
            packet_number_length: space.packet_number_length(),
            key_phase: is_application && self.key_update.current_phase,
        };
        let Some(mut builder) = PacketBuilder::new(destination, spec) else {
            return 0;
        };
        let ack_delay = if is_application {
            self.compute_ack_delay()
        } else {
            0
        };
        if !self.write_ack_frame(level, &mut builder, ack_delay, now) {
            return 0;
        }
        builder.pad_to(self.min_packet_length());
        let length = builder.finish(&keys);
        if is_application {
            self.key_update.encryption_count += 1;
        }
        self.finish_packet(level, length, false, now);
        length
    }

    fn enqueue_max_data_if_needed(&mut self, now: Nanos) {
        if !self.should_send_max_data() {
            return;
        }
        let grown = grown_window(
            self.receive_window,
            self.settings.max_connection_window,
            self.receive_unsent_max_offset,
            self.last_max_data_sent_at,
            self.congestion.smoothed_rtt,
            now,
        );
        let mut maximum = self.receive_unsent_max_offset;
        if let Some((window, increase)) = grown {
            self.receive_window = window;
            maximum += increase;
        }
        self.last_max_data_sent_at = now;
        self.pending_control_frames
            .push_front(ControlFrame::MaxData(maximum));
        self.receive_max_offset = maximum;
        self.receive_unsent_max_offset = maximum;
    }

    fn write_control_frames(&mut self, builder: &mut PacketBuilder<'_>, flags: &mut PacketFlags) {
        while let Some(frame) = self.pending_control_frames.front().copied() {
            if self.is_control_frame_relevant(&frame) {
                if !frame.write(builder.writer()) {
                    break;
                }
                flags.add_retransmittable(frame.sent_frame());
            }
            self.pending_control_frames.pop_front();
        }
    }

    fn write_max_streams_frames(
        &mut self,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
    ) {
        for bidirectional in [true, false] {
            let (sent, unsent) = if bidirectional {
                (
                    &mut self.remote_bidi_max_streams,
                    self.remote_bidi_unsent_max_streams,
                )
            } else {
                (
                    &mut self.remote_uni_max_streams,
                    self.remote_uni_unsent_max_streams,
                )
            };
            if unsent > *sent && builder.writer().write_max_streams(bidirectional, unsent) {
                *sent = unsent;
                flags.add_retransmittable(SentFrame::MaxStreams {
                    bidirectional,
                    maximum: unsent,
                });
            }
        }
    }

    fn write_application_packet(
        &mut self,
        destination: &mut [u8],
        offset: usize,
        max_length: usize,
        mut requires_padding: bool,
        now: Nanos,
    ) -> usize {
        let level = EncryptionLevel::Application;
        if max_length < self.min_packet_length() || offset + max_length > destination.len() {
            return 0;
        }
        let Some(keys) = self.spaces.application.write_keys.clone() else {
            return 0;
        };
        if self.is_handshake_complete {
            self.enqueue_new_connection_ids_if_needed();
        }
        let space = &self.spaces.application;
        let spec = PacketSpec {
            packet_type: PacketType::OneRtt,
            version: VERSION,
            destination_id: &self.active.connection_id.id,
            source_id: &ConnectionId::EMPTY,
            token: &[],
            packet_number: space.next_packet_number,
            packet_number_length: space.packet_number_length(),
            key_phase: self.key_update.current_phase,
        };
        let Some(mut builder) = PacketBuilder::new(&mut destination[offset..][..max_length], spec)
        else {
            return 0;
        };
        let mut flags = PacketFlags::default();
        if let Some((data, path)) = self.pending_path_responses.front().copied()
            && path == self.active.path
            && builder.writer().write_path_response(data)
        {
            self.pending_path_responses.pop_front();
            flags.is_ack_eliciting = true;
            flags.frames.push(SentFrame::PathResponse);
            requires_padding = true;
            if builder.writer().write_ping() {
                flags.frames.push(SentFrame::Ping);
            }
        }
        let ack_delay = self.compute_ack_delay();
        let mut includes_ack = self.write_ack_frame(level, &mut builder, ack_delay, now);
        if includes_ack {
            flags.frames.push(SentFrame::Ack);
        }
        let mut is_blocked_by_connection = false;
        loop {
            self.enqueue_max_data_if_needed(now);
            self.write_control_frames(&mut builder, &mut flags);
            if self.pending_control_frames.is_empty() {
                self.write_crypto_frames(level, &mut builder, &mut flags);
                self.write_datagram_frames(&mut builder, &mut flags);
                is_blocked_by_connection = self.write_stream_frames(&mut builder, &mut flags, now);
                self.write_max_streams_frames(&mut builder, &mut flags);
            }
            let sent = &mut self.spaces.application.sent;
            if !self.pending_control_frames.is_empty()
                || flags.is_ack_eliciting
                || sent.retransmittable_count() == 0
                || sent.probe_packets_left == 0
            {
                break;
            }
            let reclaimed = sent.reclaim_on_pto(1);
            if !reclaimed.is_empty() {
                self.reclaim_frames(reclaimed, level);
                continue;
            }
            if sent.pto_eliciting_count() == 0 {
                sent.probe_packets_left = 0;
                self.set_loss_detection_timer(now);
                if builder.is_empty() && self.is_congestion_window_exhausted() && !requires_padding
                {
                    return 0;
                }
            }
            break;
        }
        if is_blocked_by_connection
            && self.should_send_data_blocked()
            && builder.writer().write_data_blocked(self.send_offset)
        {
            self.send_last_blocked_offset = self.send_max_offset;
            flags.add_retransmittable(SentFrame::DataBlocked(self.send_offset));
        }
        if !includes_ack
            && flags.is_ack_eliciting
            && self.spaces.application.ack_tracker.has_pending_ack()
            && self.write_ack_frame(level, &mut builder, 0, now)
        {
            includes_ack = true;
            flags.frames.push(SentFrame::Ack);
        }
        let is_keep_alive_due = self.is_keep_alive_expired(now);
        let smoothed_rtt = self.congestion.smoothed_rtt;
        let space = &mut self.spaces.application;
        let is_probing = space.sent.probe_packets_left > 0;
        if builder.is_empty() && !is_probing && !is_keep_alive_due && !requires_padding {
            return 0;
        }
        if flags.is_ack_eliciting {
            space.non_ack_eliciting_start = time::NEVER;
        } else if is_probing
            || is_keep_alive_due
            || time::elapsed(space.non_ack_eliciting_start, smoothed_rtt, now)
        {
            if builder.writer().write_ping() {
                flags.is_ack_eliciting = true;
                flags.is_probe = is_probing;
                flags.is_pto_eliciting = !is_probing;
                flags.frames.push(SentFrame::Ping);
                space.non_ack_eliciting_start = time::NEVER;
            }
        } else if space.non_ack_eliciting_start == time::NEVER {
            space.non_ack_eliciting_start = now;
        }
        let is_padded = if requires_padding {
            builder.pad_to(Settings::MIN_UDP_PAYLOAD_SIZE.saturating_sub(offset)) > 0
        } else {
            builder.pad_to(self.min_packet_length()) > 0 && flags.is_ack_eliciting
        };
        if builder.is_empty() && !is_padded {
            debug_assert!(!includes_ack);
            return 0;
        }
        let length = builder.finish(&keys);
        self.key_update.encryption_count += 1;
        let is_ack_eliciting = flags.is_ack_eliciting;
        if is_ack_eliciting || is_padded {
            self.record_sent_packet(level, length, flags, now);
            if is_ack_eliciting {
                self.restart_idle_timer_on_write_if_needed(now);
            }
        }
        self.finish_packet(level, length, is_ack_eliciting, now);
        length
    }

    fn write_stream_control_frames(
        stream: &mut Stream,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
        max_window: u64,
        rtt: Nanos,
        now: Nanos,
    ) -> bool {
        let id = stream.id.0;
        if stream.is_reset_stream_pending {
            if !stream.is_all_send_data_acknowledged() {
                let final_size = stream.send.as_ref().map_or(0, SendBuffer::sent_offset);
                let error_code = stream.reset_stream_error_code;
                if !builder
                    .writer()
                    .write_reset_stream(id, error_code, final_size)
                {
                    return false;
                }
                flags.add_retransmittable(SentFrame::ResetStream { id });
            }
            stream.is_reset_stream_pending = false;
        }
        if stream.is_stop_sending_pending {
            if !stream.has_read_everything() {
                if !builder
                    .writer()
                    .write_stop_sending(id, stream.stop_sending_error_code)
                {
                    return false;
                }
                flags.add_retransmittable(SentFrame::StopSending { id });
            }
            stream.is_stop_sending_pending = false;
        }
        if stream.should_send_stream_data_blocked() {
            let limit = stream.send_max_offset;
            if !builder.writer().write_stream_data_blocked(id, limit) {
                return false;
            }
            stream.send_last_blocked_offset = limit;
            flags.add_retransmittable(SentFrame::StreamDataBlocked { id, limit });
        }
        if stream.should_send_max_stream_data() {
            let grown = grown_window(
                stream.receive_window,
                max_window,
                stream.receive_unsent_max_offset,
                stream.last_max_stream_data_sent_at,
                rtt,
                now,
            );
            let (window, increase) = grown.unwrap_or((stream.receive_window, 0));
            let maximum = stream.receive_unsent_max_offset + increase;
            if !builder.writer().write_max_stream_data(id, maximum) {
                return false;
            }
            stream.receive_window = window;
            stream.last_max_stream_data_sent_at = now;
            stream.receive_max_offset = maximum;
            stream.receive_unsent_max_offset = maximum;
            flags.add_retransmittable(SentFrame::MaxStreamData { id, maximum });
        }
        true
    }

    fn write_stream_frames(
        &mut self,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
        now: Nanos,
    ) -> bool {
        let mut is_blocked_by_connection = false;
        let max_window = self.settings.max_stream_window;
        let rtt = self.congestion.smoothed_rtt;
        for _ in 0..self.stream_send_queue.len() {
            let Some(&id) = self.stream_send_queue.front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                self.stream_send_queue.pop_front();
                continue;
            };
            if !Self::write_stream_control_frames(stream, builder, flags, max_window, rtt, now) {
                break;
            }
            let connection_credit = self.send_max_offset.saturating_sub(self.send_offset);
            let segment = match stream.send.as_ref() {
                Some(send) if !stream.has_sent_reset_stream => send.next_segment(),
                _ => None,
            };
            if let (Some(segment), Some(send)) = (segment, stream.send.as_mut()) {
                let is_new_data = segment.offset >= send.sent_offset();
                let allowed = if is_new_data {
                    let stream_credit = stream.send_max_offset.saturating_sub(segment.offset);
                    let credit = stream_credit.min(connection_credit);
                    if credit == 0 && segment.length > 0 {
                        is_blocked_by_connection |= connection_credit == 0;
                        None
                    } else {
                        Some(
                            usize::try_from(credit)
                                .map_or(segment.length, |credit| credit.min(segment.length)),
                        )
                    }
                } else {
                    Some(segment.length)
                };
                if let Some(allowed) = allowed {
                    let capacity =
                        stream_data_capacity(id.0, segment.offset, builder.remaining(), allowed)
                            .filter(|length| {
                                *length == allowed || *length >= MIN_PARTIAL_STREAM_FRAME
                            });
                    let Some(length) = capacity else {
                        break;
                    };
                    let piece = Segment {
                        offset: segment.offset,
                        length,
                        fin: segment.fin && length == segment.length,
                    };
                    let data = send.bytes(piece.offset, piece.length);
                    if !builder
                        .writer()
                        .write_stream(id.0, piece.offset, &data, piece.fin)
                    {
                        break;
                    }
                    let previously_sent = send.sent_offset();
                    send.mark_sent(piece);
                    if is_new_data {
                        self.send_offset += send.sent_offset() - previously_sent;
                    }
                    let has_unsent_data = send.sent_offset() < send.end_offset();
                    if piece.fin {
                        stream.is_write_closed = true;
                    }
                    flags.add_retransmittable(SentFrame::Stream {
                        id: id.0,
                        offset: piece.offset,
                        length: piece.length,
                        fin: piece.fin,
                    });
                    if has_unsent_data {
                        is_blocked_by_connection |= self.send_offset == self.send_max_offset;
                        let limit = stream.send_max_offset;
                        if stream.should_send_stream_data_blocked()
                            && builder.writer().write_stream_data_blocked(id.0, limit)
                        {
                            stream.send_last_blocked_offset = limit;
                            flags.add_retransmittable(SentFrame::StreamDataBlocked {
                                id: id.0,
                                limit,
                            });
                        }
                    }
                }
            }
            self.stream_send_queue.pop_front();
            if stream.has_pending_frames() {
                self.stream_send_queue.push_back(id);
            } else {
                stream.is_queued = false;
            }
        }
        is_blocked_by_connection
    }

    fn write_path_challenge_packet(
        &mut self,
        destination: &mut [u8],
        now: Nanos,
    ) -> Option<Transmit> {
        if self.path_validation.as_ref()?.has_timed_out(now) {
            self.fail_path_validation(now);
            return None;
        }
        let timeout = self.application_pto().max(self.initial_pto());
        let validation = self.path_validation.as_mut()?;
        validation.handle_entry_expiry(now);
        if !validation.should_send_probe() {
            return None;
        }
        let data = random::next_u64();
        let backoff = timeout.saturating_mul(1 << validation.round());
        validation.add_entry(data, now.saturating_add(backoff), now);
        let (path, destination_id) = (validation.path, validation.connection_id.id);
        let max_length = destination.len().min(Settings::MIN_UDP_PAYLOAD_SIZE);
        let frame = SingleFrame {
            level: EncryptionLevel::Application,
            packet_type: PacketType::OneRtt,
            destination_id,
            offset: 0,
            padding: Padding::Datagram,
            tracking: (path == self.active.path)
                .then(|| PacketFlags::probing(SentFrame::PathChallenge)),
        };
        let len =
            self.write_single_frame_packet(&mut destination[..max_length], frame, now, |writer| {
                writer.write_path_challenge(data)
            });
        (len > 0).then_some(Transmit { len, path })
    }

    fn write_path_response_packet(
        &mut self,
        destination: &mut [u8],
        now: Nanos,
    ) -> Option<Transmit> {
        while let Some((data, path)) = self.pending_path_responses.front().copied() {
            if path == self.active.path {
                return None;
            }
            let destination_id = self
                .path_validation
                .as_ref()
                .filter(|validation| validation.path == path)
                .map(|validation| validation.connection_id.id)
                .or_else(|| self.is_server.then_some(self.active.connection_id.id));
            let Some(destination_id) = destination_id else {
                self.pending_path_responses.pop_front();
                continue;
            };
            let max_length = destination.len().min(Settings::MIN_UDP_PAYLOAD_SIZE);
            let frame = SingleFrame {
                level: EncryptionLevel::Application,
                packet_type: PacketType::OneRtt,
                destination_id,
                offset: 0,
                padding: Padding::Datagram,
                tracking: None,
            };
            let len = self.write_single_frame_packet(
                &mut destination[..max_length],
                frame,
                now,
                |writer| writer.write_path_response(data),
            );
            if len == 0 {
                return None;
            }
            self.pending_path_responses.pop_front();
            return Some(Transmit { len, path });
        }
        None
    }

    fn write_pmtud_probe(&mut self, destination: &mut [u8], now: Nanos) -> usize {
        let has_pending_handshake_data = self
            .spaces
            .handshake
            .as_deref()
            .is_some_and(|space| space.has_pending_crypto_data());
        if !self.active.is_validated || has_pending_handshake_data {
            return 0;
        }
        let probe_length = self
            .path_mtu_discovery
            .as_ref()
            .filter(|discovery| discovery.requires_probe())
            .and_then(|discovery| discovery.probe_length())
            .filter(|length| *length <= destination.len());
        let Some(probe_length) = probe_length else {
            return 0;
        };
        let frame = SingleFrame {
            level: EncryptionLevel::Application,
            packet_type: PacketType::OneRtt,
            destination_id: self.active.connection_id.id,
            offset: 0,
            padding: Padding::Length(probe_length),
            tracking: Some(PacketFlags {
                is_pmtud_probe: true,
                ..PacketFlags::probing(SentFrame::Ping)
            }),
        };
        let length = self.write_single_frame_packet(
            &mut destination[..probe_length],
            frame,
            now,
            |writer| writer.write_ping(),
        );
        if length > 0 {
            let pto = self.application_pto();
            if let Some(discovery) = self.path_mtu_discovery.as_mut() {
                discovery.probe_sent(pto, now);
            }
        }
        length
    }

    pub(super) fn write_single_frame_packet(
        &mut self,
        destination: &mut [u8],
        frame: SingleFrame,
        now: Nanos,
        write_frame: impl FnOnce(&mut Writer<'_>) -> bool,
    ) -> usize {
        let Some(space) = self.spaces.get(frame.level) else {
            return 0;
        };
        let Some(keys) = space.write_keys.clone() else {
            return 0;
        };
        if frame.offset >= destination.len() {
            return 0;
        }
        let is_application = space.is_application();
        let is_short = frame.packet_type == PacketType::OneRtt;
        let spec = PacketSpec {
            packet_type: frame.packet_type,
            version: VERSION,
            destination_id: &frame.destination_id,
            source_id: if is_short {
                &ConnectionId::EMPTY
            } else {
                &self.original_source_id
            },
            token: if frame.packet_type == PacketType::Initial {
                &self.retry_token
            } else {
                &[]
            },
            packet_number: space.next_packet_number,
            packet_number_length: space.packet_number_length(),
            key_phase: is_application && self.key_update.current_phase,
        };
        let Some(mut builder) = PacketBuilder::new(&mut destination[frame.offset..], spec) else {
            return 0;
        };
        if !write_frame(builder.writer()) {
            return 0;
        }
        builder.pad_to(match frame.padding {
            Padding::Length(length) => length,
            Padding::Datagram => Settings::MIN_UDP_PAYLOAD_SIZE.saturating_sub(frame.offset),
            Padding::Minimum => self.min_packet_length(),
        });
        let length = builder.finish(&keys);
        if is_application {
            self.key_update.encryption_count += 1;
        }
        let is_ack_eliciting = frame
            .tracking
            .as_ref()
            .is_some_and(|flags| flags.is_ack_eliciting);
        if let Some(flags) = frame.tracking {
            self.record_sent_packet(frame.level, length, flags, now);
        }
        self.finish_packet(frame.level, length, is_ack_eliciting, now);
        length
    }

    fn has_pending_stream_data(&self) -> bool {
        self.stream_send_queue.iter().any(|id| {
            self.streams
                .get(id)
                .is_some_and(Stream::has_pending_send_data)
        })
    }

    fn record_sent_packet(
        &mut self,
        level: EncryptionLevel,
        length: usize,
        flags: PacketFlags,
        now: Nanos,
    ) {
        let is_application_limited = self.is_handshake_complete
            && self.pending_datagrams.is_empty()
            && !self.has_pending_stream_data();
        let snapshot = self.delivery_rate_sampler.on_send(
            now,
            self.congestion.bytes_in_flight,
            length,
            is_application_limited,
        );
        let Some(space) = self.spaces.get_mut(level) else {
            return;
        };
        let packet = SentPacket {
            packet_number: space.next_packet_number,
            sent_at: now,
            size: length,
            frames: flags.frames,
            is_ack_eliciting: flags.is_ack_eliciting,
            is_pto_eliciting: flags.is_pto_eliciting,
            is_retransmittable: flags.is_retransmittable,
            is_probe: flags.is_probe,
            is_pmtud_probe: flags.is_pmtud_probe,
            is_pto_reclaimed: false,
            counts_toward_congestion: true,
            delivery_snapshot: Some(snapshot),
        };
        let info = packet.info();
        space.sent.add(packet, &mut self.congestion);
        if flags.is_ack_eliciting {
            space.last_sent_at = now;
        }
        self.controller
            .on_packet_sent(&info, &mut self.congestion, Instant::from_nanos(now));
        self.set_loss_detection_timer(now);
    }

    fn finish_packet(
        &mut self,
        level: EncryptionLevel,
        length: usize,
        is_ack_eliciting: bool,
        now: Nanos,
    ) {
        if let Some(space) = self.spaces.get_mut(level) {
            if is_ack_eliciting {
                space.sent.probe_packets_left = space.sent.probe_packets_left.saturating_sub(1);
            }
            space.next_packet_number += 1;
        }
        self.update_keep_alive(now);
        self.pacer.record_sent(length);
        self.statistics.packets_sent += 1;
        self.statistics.bytes_sent += length as u64;
    }
}
