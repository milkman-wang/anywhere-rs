use std::sync::Arc;

use bytes::Bytes;

use super::{Connection, ConnectionState, Event, VERSION, space::MAX_REORDERED_CRYPTO_DATA};
use crate::{
    coding::Reader,
    crypto::{
        EncryptionLevel, HEADER_SAMPLE_LEN, PacketKeys, Unprotected, retry_integrity_tag_matches,
    },
    error::{CloseReason, TransportError, TransportErrorCode},
    id::StatelessResetToken,
    packet::{
        FORM_BIT, Frame, FrameType, KEY_PHASE_BIT, LONG_RESERVED_BITS, MIN_STATELESS_RESET_LEN,
        PacketHeader, PacketType, SHORT_RESERVED_BITS, negotiated_versions, packet_number,
        read_frame, retry_token, stateless_reset_token,
    },
    path::Path,
    recovery::{AckTracker, SentFrame},
    settings::Settings,
    time::{self, Instant, Nanos},
};

const MAX_PENDING_PATH_RESPONSES: usize = 4;
const HANDSHAKE_ACK_THRESHOLD: usize = 1;
const MAX_ACK_DELAY: Nanos = ((1 << 14) - 1) * time::MILLISECOND;

enum PacketOutcome {
    Consumed(usize),
    Discarded,
    Handoff,
    Stop,
}

struct Arrival {
    datagram_length: usize,
    path: Path,
    received_at: Nanos,
}

fn protocol_violation(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::PROTOCOL_VIOLATION, reason)
}

fn is_worth_buffering(packet: &[u8]) -> bool {
    packet.len() >= MIN_STATELESS_RESET_LEN
        && packet[..MIN_STATELESS_RESET_LEN]
            .iter()
            .any(|byte| *byte != 0)
}

impl Connection {
    pub fn receive(&mut self, datagram: &[u8], path: Path, now: Instant) {
        let now = self.update_timestamp(now);
        if datagram.is_empty() {
            return;
        }
        match self.state {
            ConnectionState::Closed | ConnectionState::Draining => return,
            ConnectionState::Closing => return self.handle_receive_while_closing(),
            ConnectionState::Handshaking | ConnectionState::Established => {}
        }
        if !self.is_known_path(&path) {
            self.statistics.packets_discarded += 1;
            return;
        }
        let was_blocked = self.is_amplification_blocked();
        self.statistics.bytes_received += datagram.len() as u64;
        let arrival = Arrival {
            datagram_length: datagram.len(),
            path,
            received_at: now,
        };
        let result = if self.state == ConnectionState::Handshaking {
            self.receive_handshake_datagram(datagram, &arrival, now)
        } else {
            self.prepare_key_update(now)
                .and_then(|()| self.receive_protected_packets(datagram, 0, &arrival, now))
        };
        if let Err(error) = result {
            self.close_locally(error, now);
        } else if was_blocked && self.is_active() {
            self.set_loss_detection_timer(now);
        }
    }

    fn receive_handshake_datagram(
        &mut self,
        datagram: &[u8],
        arrival: &Arrival,
        now: Nanos,
    ) -> Result<(), TransportError> {
        let mut offset = 0;
        while offset < datagram.len() && self.state == ConnectionState::Handshaking {
            match self.process_handshake_packet(&datagram[offset..], arrival, now)? {
                PacketOutcome::Consumed(length) => {
                    offset += length;
                    self.statistics.packets_received += 1;
                }
                PacketOutcome::Discarded => {
                    self.statistics.packets_discarded += 1;
                    return Ok(());
                }
                PacketOutcome::Handoff => {
                    return self.receive_protected_packets(datagram, offset, arrival, now);
                }
                PacketOutcome::Stop => return Ok(()),
            }
            self.drain_buffered_packets(now)?;
        }
        Ok(())
    }

    pub(super) fn drain_buffered_packets(&mut self, now: Nanos) -> Result<(), TransportError> {
        if std::mem::take(&mut self.should_process_buffered_handshake_packets)
            && let Some(space) = self.spaces.handshake.as_deref_mut()
            && space.read_keys.is_some()
        {
            for packet in std::mem::take(&mut space.buffered_packets) {
                if self.state != ConnectionState::Handshaking {
                    break;
                }
                let arrival = Arrival {
                    datagram_length: packet.datagram_length,
                    path: packet.path,
                    received_at: packet.received_at,
                };
                let outcome = self.process_handshake_packet(&packet.bytes, &arrival, now)?;
                if matches!(outcome, PacketOutcome::Discarded) {
                    self.statistics.packets_discarded += 1;
                }
            }
        }
        if std::mem::take(&mut self.should_process_buffered_application_packets)
            && self.spaces.application.read_keys.is_some()
        {
            for packet in std::mem::take(&mut self.spaces.application.buffered_packets) {
                if !self.is_active() {
                    break;
                }
                let arrival = Arrival {
                    datagram_length: packet.datagram_length,
                    path: packet.path,
                    received_at: packet.received_at,
                };
                let outcome = self.process_protected_packet(&packet.bytes, &arrival, now)?;
                if matches!(outcome, PacketOutcome::Discarded) {
                    self.statistics.packets_discarded += 1;
                }
            }
        }
        Ok(())
    }

    fn buffer_application_packet(&mut self, packet: &[u8], arrival: &Arrival) {
        if is_worth_buffering(packet) {
            self.spaces.application.buffer(
                packet,
                arrival.path,
                arrival.datagram_length,
                arrival.received_at,
            );
        }
    }

    fn process_handshake_packet(
        &mut self,
        bytes: &[u8],
        arrival: &Arrival,
        now: Nanos,
    ) -> Result<PacketOutcome, TransportError> {
        let Some(&first_byte) = bytes.first() else {
            return Ok(PacketOutcome::Discarded);
        };
        if first_byte & FORM_BIT == 0 {
            if self.spaces.application.read_keys.is_some() {
                return Ok(PacketOutcome::Handoff);
            }
            self.buffer_application_packet(bytes, arrival);
            return Ok(PacketOutcome::Consumed(bytes.len()));
        }
        let Some(header) = PacketHeader::parse(bytes, 0) else {
            return Ok(PacketOutcome::Discarded);
        };
        match header.packet_type {
            PacketType::VersionNegotiation | PacketType::Retry if self.is_server => {
                return Ok(PacketOutcome::Discarded);
            }
            PacketType::VersionNegotiation => {
                let is_expected = !self.has_processed_initial_packet
                    && header.destination_id == self.original_source_id
                    && header.source_id == self.active.connection_id.id;
                let offered_versions = negotiated_versions(bytes, &header)
                    .filter(|versions| is_expected && !versions.contains(&VERSION.0));
                let Some(offered_versions) = offered_versions else {
                    return Ok(PacketOutcome::Discarded);
                };
                self.enter_closed(CloseReason::VersionNegotiation { offered_versions }, true);
                return Ok(PacketOutcome::Stop);
            }
            PacketType::Retry => {
                let is_accepted = !self.has_processed_initial_packet
                    && header.version == VERSION
                    && header.has_fixed_bit()
                    && self.handle_retry(bytes, &header, now);
                return Ok(if is_accepted {
                    PacketOutcome::Consumed(bytes.len())
                } else {
                    PacketOutcome::Discarded
                });
            }
            _ => {}
        }
        if header.version != VERSION || !header.has_fixed_bit() {
            return Ok(PacketOutcome::Discarded);
        }
        let packet_length = header.packet_end();
        if self.has_processed_initial_packet && header.source_id != self.active.connection_id.id {
            return Ok(PacketOutcome::Discarded);
        }
        let level = match header.packet_type {
            PacketType::Initial => {
                if self.spaces.initial.is_none() {
                    return Ok(PacketOutcome::Consumed(packet_length));
                }
                let is_unexpected = if self.is_server {
                    arrival.datagram_length < Settings::MIN_UDP_PAYLOAD_SIZE
                } else {
                    !header.token_range.is_empty()
                };
                if is_unexpected {
                    return Ok(PacketOutcome::Discarded);
                }
                EncryptionLevel::Initial
            }
            PacketType::Handshake => {
                let Some(space) = self.spaces.handshake.as_deref_mut() else {
                    return Ok(PacketOutcome::Consumed(packet_length));
                };
                if space.read_keys.is_none() {
                    space.buffer(
                        &bytes[..packet_length],
                        arrival.path,
                        arrival.datagram_length,
                        arrival.received_at,
                    );
                    return Ok(PacketOutcome::Consumed(packet_length));
                }
                EncryptionLevel::Handshake
            }
            _ => return Ok(PacketOutcome::Discarded),
        };
        let Some((keys, largest_received)) = self.read_context(level) else {
            return Ok(PacketOutcome::Discarded);
        };
        let Some(unprotected) = self.remove_header_protection(bytes, packet_length, &header, &keys)
        else {
            return Ok(PacketOutcome::Discarded);
        };
        let number = packet_number::decode(
            unprotected.truncated_packet_number,
            unprotected.packet_number_length,
            largest_received,
        );
        if number > packet_number::MAX || self.is_duplicate(level, number) {
            return Ok(PacketOutcome::Discarded);
        }
        let payload_start = header.packet_number_offset + unprotected.packet_number_length;
        let Some(plaintext) =
            self.decrypt_payload(bytes, payload_start, packet_length, number, &keys)
        else {
            return Ok(PacketOutcome::Discarded);
        };
        if unprotected.first_byte & LONG_RESERVED_BITS != 0 {
            return Err(protocol_violation("reserved bits set"));
        }
        let is_local_id = self.is_local_id(&header.destination_id);
        let is_first_id = self.is_server
            && level == EncryptionLevel::Initial
            && header.destination_id == self.original_destination_id;
        if !is_local_id && !is_first_id {
            return Ok(PacketOutcome::Discarded);
        }
        if self.is_server {
            // Only the holder of this address could have learned a random ID of ours.
            self.is_peer_address_verified |= is_local_id;
            if level == EncryptionLevel::Handshake {
                self.discard_space(EncryptionLevel::Initial, now);
            }
        }
        if plaintext.is_empty() {
            if header.packet_type == PacketType::Initial {
                return Ok(PacketOutcome::Discarded);
            }
            return Err(protocol_violation("packet without frames"));
        }
        if header.packet_type == PacketType::Initial && !self.has_processed_initial_packet {
            self.has_processed_initial_packet = true;
            self.active.connection_id.id = header.source_id;
        }
        let disallowed = if header.packet_type == PacketType::Initial {
            "frame not allowed in initial packet"
        } else {
            "frame not allowed in handshake packet"
        };
        let is_ack_eliciting =
            self.process_handshake_frames(&plaintext, level, disallowed, arrival.received_at, now)?;
        self.record_received(
            level,
            number,
            is_ack_eliciting,
            arrival.received_at,
            HANDSHAKE_ACK_THRESHOLD,
        );
        if self.state == ConnectionState::Draining {
            return Ok(PacketOutcome::Stop);
        }
        self.restart_idle_timer_on_read(now);
        Ok(PacketOutcome::Consumed(packet_length))
    }

    fn read_context(&self, level: EncryptionLevel) -> Option<(Arc<PacketKeys>, Option<u64>)> {
        let space = self.space(level)?;
        Some((
            Arc::clone(space.read_keys.as_ref()?),
            space.ack_tracker.largest_received(),
        ))
    }

    fn is_duplicate(&self, level: EncryptionLevel, number: u64) -> bool {
        self.space(level)
            .is_some_and(|space| space.ack_tracker.is_duplicate(number))
    }

    fn record_received(
        &mut self,
        level: EncryptionLevel,
        number: u64,
        is_ack_eliciting: bool,
        received_at: Nanos,
        ack_threshold: usize,
    ) {
        if let Some(space) = self.spaces.get_mut(level) {
            let tracker = &mut space.ack_tracker;
            if tracker
                .largest_received()
                .is_some_and(|largest| number < largest)
            {
                self.receive_statistics.reordered_packets += 1;
            }
            if tracker.record_received(number, is_ack_eliciting, received_at, ack_threshold) {
                self.receive_statistics.ack_ranges_evicted += 1;
            }
        }
    }

    fn process_handshake_frames(
        &mut self,
        plaintext: &Bytes,
        level: EncryptionLevel,
        disallowed: &'static str,
        received_at: Nanos,
        now: Nanos,
    ) -> Result<bool, TransportError> {
        let mut is_ack_eliciting = false;
        let mut reader = Reader::new(plaintext);
        while !reader.is_empty() {
            let frame = read_frame(&mut reader)?;
            if !frame.is_allowed_in_handshake_levels() {
                return Err(TransportError::in_frame(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    frame.frame_type(),
                    disallowed,
                ));
            }
            is_ack_eliciting |= frame.is_ack_eliciting();
            match frame {
                Frame::Ack(ack) => {
                    if level == EncryptionLevel::Handshake {
                        self.is_server_address_verified = true;
                    }
                    self.handle_ack(&ack, level, 0, received_at, now)?;
                }
                Frame::Crypto { offset, data } => {
                    self.handle_crypto(level, offset, data, plaintext)?;
                }
                Frame::ConnectionClose(close) => self.handle_peer_close(&close, now),
                _ => {}
            }
        }
        Ok(is_ack_eliciting)
    }

    fn remove_header_protection(
        &mut self,
        bytes: &[u8],
        packet_length: usize,
        header: &PacketHeader,
        keys: &PacketKeys,
    ) -> Option<Unprotected> {
        let sample_offset = header.packet_number_offset + 4;
        if packet_length < sample_offset + HEADER_SAMPLE_LEN {
            return None;
        }
        let packet = bytes.get(..packet_length)?;
        self.header_scratch.clear();
        self.header_scratch
            .extend_from_slice(&packet[..sample_offset]);
        Some(keys.remove_header_protection(
            &mut self.header_scratch,
            header.packet_number_offset,
            &packet[sample_offset..],
        ))
    }

    fn decrypt_payload(
        &mut self,
        bytes: &[u8],
        payload_start: usize,
        packet_length: usize,
        number: u64,
        keys: &PacketKeys,
    ) -> Option<Bytes> {
        let ciphertext = bytes.get(payload_start..packet_length)?;
        let chunk_capacity = self.arena_chunk_capacity().max(ciphertext.len());
        let arena = &mut self.plaintext_arena;
        if arena.capacity() < ciphertext.len() {
            arena.reserve(chunk_capacity);
        }
        arena.extend_from_slice(ciphertext);
        let opened = keys.open(number, &self.header_scratch[..payload_start], arena);
        arena.truncate(opened.unwrap_or(0));
        opened.map(|_| arena.split().freeze())
    }

    fn handle_retry(&mut self, bytes: &[u8], header: &PacketHeader, now: Nanos) -> bool {
        if self.has_received_retry || self.spaces.initial.is_none() {
            return false;
        }
        let Some(token) = retry_token(bytes, header) else {
            return false;
        };
        if !retry_integrity_tag_matches(bytes, &self.active.connection_id.id) {
            return false;
        }
        if header.source_id == self.active.connection_id.id {
            return true;
        }
        self.active.connection_id.id = header.source_id;
        self.retry_source_id = Some(header.source_id);
        self.has_received_retry = true;
        self.retry_token = token.to_vec();
        self.handshake_phase = super::HandshakePhase::Initial;
        if let Some(space) = self.spaces.initial.as_deref_mut() {
            let (read, write) = PacketKeys::initial(&header.source_id, VERSION, true);
            space.read_keys = Some(Arc::new(read));
            space.write_keys = Some(Arc::new(write));
            for packet in space.sent.remove_all(&mut self.congestion) {
                for frame in packet.frames.iter() {
                    if let SentFrame::Crypto { offset, length } = *frame {
                        space.crypto_send.mark_lost(offset, length, false);
                    }
                }
            }
            space.sent.probe_packets_left = 0;
            space.ack_tracker = AckTracker::default();
        }
        self.congestion.reset_recovery();
        self.reset_congestion_state(now);
        self.set_loss_detection_timer(now);
        true
    }

    fn handle_crypto(
        &mut self,
        level: EncryptionLevel,
        offset: u64,
        data: &[u8],
        source: &Bytes,
    ) -> Result<(), TransportError> {
        let Some(space) = self.spaces.get_mut(level) else {
            return Ok(());
        };
        if data.is_empty() {
            return Ok(());
        }
        let exceeded =
            |reason| TransportError::new(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED, reason);
        let end = offset + data.len() as u64;
        if end > space.max_crypto_offset() {
            return Err(exceeded("CRYPTO offset too large"));
        }
        let read_offset = space.crypto_receive.read_offset();
        if end <= read_offset {
            return Ok(());
        }
        if offset > read_offset && end - read_offset > MAX_REORDERED_CRYPTO_DATA {
            return Err(exceeded("too much reordered CRYPTO data"));
        }
        match space.crypto_receive.receive(offset, data, source) {
            Some(delivered) => self.deliver_crypto_data(&delivered, level),
            None => Ok(()),
        }
    }

    fn receive_protected_packets(
        &mut self,
        datagram: &[u8],
        offset: usize,
        arrival: &Arrival,
        now: Nanos,
    ) -> Result<(), TransportError> {
        let mut position = offset;
        while position < datagram.len() && self.is_active() {
            match self.process_protected_packet(&datagram[position..], arrival, now)? {
                PacketOutcome::Consumed(length) => {
                    position += length;
                    self.statistics.packets_received += 1;
                }
                PacketOutcome::Discarded => {
                    self.statistics.packets_discarded += 1;
                    if position == 0
                        && let Some(token) = stateless_reset_token(datagram)
                        && self.matches_stateless_reset_token(&token, &arrival.path)
                    {
                        self.enter_draining(CloseReason::StatelessReset, now);
                    }
                    return Ok(());
                }
                PacketOutcome::Handoff | PacketOutcome::Stop => return Ok(()),
            }
            self.drain_buffered_packets(now)?;
        }
        Ok(())
    }

    fn matches_stateless_reset_token(&self, token: &StatelessResetToken, path: &Path) -> bool {
        let matches = |candidate: &Option<StatelessResetToken>, candidate_path: &Path| {
            candidate_path == path && candidate.as_ref() == Some(token)
        };
        matches(&self.active.connection_id.token, &self.active.path)
            || self.path_validation.as_ref().is_some_and(|validation| {
                matches(&validation.connection_id.token, &validation.path)
            })
    }

    fn process_protected_packet(
        &mut self,
        bytes: &[u8],
        arrival: &Arrival,
        now: Nanos,
    ) -> Result<PacketOutcome, TransportError> {
        let Some(&first_byte) = bytes.first() else {
            return Ok(PacketOutcome::Discarded);
        };
        let is_long = first_byte & FORM_BIT != 0;
        let destination_id_length = if is_long {
            0
        } else {
            self.original_source_id.len()
        };
        let Some(header) = PacketHeader::parse(bytes, destination_id_length) else {
            return Ok(PacketOutcome::Discarded);
        };
        if !header.has_fixed_bit() {
            return Ok(PacketOutcome::Discarded);
        }
        let (level, packet_length) = if is_long {
            if header.version != VERSION || header.source_id != self.active.connection_id.id {
                return Ok(PacketOutcome::Discarded);
            }
            let has_handshake_keys = self
                .spaces
                .handshake
                .as_deref()
                .is_some_and(|space| space.read_keys.is_some());
            if header.packet_type != PacketType::Handshake || !has_handshake_keys {
                return Ok(PacketOutcome::Consumed(header.packet_end()));
            }
            (EncryptionLevel::Handshake, header.packet_end())
        } else {
            if self.spaces.application.read_keys.is_none() {
                self.buffer_application_packet(bytes, arrival);
                return Ok(PacketOutcome::Consumed(bytes.len()));
            }
            (EncryptionLevel::Application, bytes.len())
        };
        let Some((mut keys, largest_received)) = self.read_context(level) else {
            return Ok(PacketOutcome::Discarded);
        };
        let Some(unprotected) = self.remove_header_protection(bytes, packet_length, &header, &keys)
        else {
            return Ok(PacketOutcome::Discarded);
        };
        let number = packet_number::decode(
            unprotected.truncated_packet_number,
            unprotected.packet_number_length,
            largest_received,
        );
        if number > packet_number::MAX {
            return Ok(PacketOutcome::Discarded);
        }
        let mut uses_next_keys = false;
        let mut has_usable_keys = true;
        if !is_long
            && (unprotected.first_byte & KEY_PHASE_BIT != 0) != self.key_update.current_phase
        {
            let update = &self.key_update;
            let replacement = if update.read_first_packet_number > number {
                update.old_read.clone()
            } else if largest_received.is_none_or(|largest| largest < number) {
                uses_next_keys = true;
                update.next_read.clone()
            } else {
                None
            };
            match replacement {
                Some(replacement) => keys = replacement,
                None => has_usable_keys = false,
            }
        }
        let payload_start = header.packet_number_offset + unprotected.packet_number_length;
        let plaintext = if has_usable_keys {
            self.decrypt_payload(bytes, payload_start, packet_length, number, &keys)
        } else {
            None
        };
        let Some(plaintext) = plaintext else {
            if !is_long {
                self.decryption_failures += 1;
                if self.decryption_failures >= keys.suite().integrity_limit() {
                    return Err(TransportError::new(
                        TransportErrorCode::AEAD_LIMIT_REACHED,
                        "integrity limit reached",
                    ));
                }
            }
            return Ok(PacketOutcome::Discarded);
        };
        let reserved_bits = if is_long {
            LONG_RESERVED_BITS
        } else {
            SHORT_RESERVED_BITS
        };
        if unprotected.first_byte & reserved_bits != 0 {
            return Err(protocol_violation("reserved bits set"));
        }
        if self.is_duplicate(level, number) {
            return Ok(PacketOutcome::Discarded);
        }
        if plaintext.is_empty() {
            return Err(protocol_violation("packet without frames"));
        }
        if !self.is_local_id(&header.destination_id) {
            return Ok(PacketOutcome::Discarded);
        }
        let stopped_or_consumed = |state| {
            if state == ConnectionState::Draining {
                PacketOutcome::Stop
            } else {
                PacketOutcome::Consumed(packet_length)
            }
        };
        if is_long {
            let is_ack_eliciting = self.process_handshake_frames(
                &plaintext,
                level,
                "frame not allowed in Handshake packet",
                arrival.received_at,
                now,
            )?;
            self.record_received(
                level,
                number,
                is_ack_eliciting,
                arrival.received_at,
                HANDSHAKE_ACK_THRESHOLD,
            );
            self.restart_idle_timer_on_read(now);
            return Ok(stopped_or_consumed(self.state));
        }
        let (is_ack_eliciting, is_probing) =
            self.process_frames(&plaintext, &header, arrival, now)?;
        if self.is_server
            && !is_probing
            && arrival.path != self.active.path
            && largest_received.is_none_or(|largest| largest < number)
        {
            self.follow_peer(arrival.path);
        }
        if uses_next_keys {
            self.rotate_keys(number, false);
        } else if self.key_update.read_first_packet_number > number {
            self.key_update.read_first_packet_number = number;
        }
        if self.active.path == arrival.path {
            self.update_keep_alive(now);
        }
        self.record_received(
            level,
            number,
            is_ack_eliciting,
            arrival.received_at,
            self.settings.ack_threshold,
        );
        self.restart_idle_timer_on_read(now);
        Ok(stopped_or_consumed(self.state))
    }

    fn process_frames(
        &mut self,
        plaintext: &Bytes,
        header: &PacketHeader,
        arrival: &Arrival,
        now: Nanos,
    ) -> Result<(bool, bool), TransportError> {
        let level = EncryptionLevel::Application;
        let mut is_ack_eliciting = false;
        let mut is_probing = true;
        let mut has_new_connection_id = false;
        let mut reader = Reader::new(plaintext);
        while !reader.is_empty() {
            let frame = read_frame(&mut reader)?;
            is_ack_eliciting |= frame.is_ack_eliciting();
            is_probing &= matches!(
                frame,
                Frame::Padding
                    | Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::NewConnectionId { .. }
            );
            match frame {
                Frame::NewToken | Frame::HandshakeDone if self.is_server => {
                    return Err(TransportError::in_frame(
                        TransportErrorCode::PROTOCOL_VIOLATION,
                        frame.frame_type(),
                        "server frame from a client",
                    ));
                }
                Frame::Padding | Frame::Ping | Frame::NewToken => {}
                Frame::Ack(ack) => {
                    self.is_server_address_verified = true;
                    let ack_delay = self.scaled_ack_delay(ack.ack_delay);
                    self.handle_ack(&ack, level, ack_delay, arrival.received_at, now)?;
                }
                Frame::Stream {
                    stream_id,
                    offset,
                    data,
                    fin,
                } => self.handle_stream_frame(stream_id, offset, data, fin, plaintext)?,
                Frame::Crypto { offset, data } => {
                    self.handle_crypto(level, offset, data, plaintext)?;
                }
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => self.handle_reset_stream(stream_id, error_code, final_size)?,
                Frame::StopSending {
                    stream_id,
                    error_code,
                } => self.handle_stop_sending(stream_id, error_code)?,
                Frame::MaxData(maximum) => self.handle_max_data(maximum),
                Frame::MaxStreamData { stream_id, maximum } => {
                    self.handle_max_stream_data(stream_id, maximum)?;
                }
                Frame::MaxStreams {
                    bidirectional,
                    maximum,
                } => self.handle_max_streams(bidirectional, maximum),
                Frame::DataBlocked(limit) => {
                    self.receive_statistics.data_blocked += 1;
                    self.handle_data_blocked(limit)?;
                }
                Frame::StreamDataBlocked { stream_id, limit } => {
                    self.receive_statistics.stream_data_blocked += 1;
                    self.handle_stream_data_blocked(stream_id, limit)?;
                }
                Frame::StreamsBlocked {
                    bidirectional,
                    limit,
                } => self.handle_streams_blocked(bidirectional, limit)?,
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    id,
                    token,
                } => {
                    self.handle_new_connection_id(sequence, retire_prior_to, id, token)?;
                    has_new_connection_id = true;
                }
                Frame::RetireConnectionId { sequence } => {
                    self.handle_retire_connection_id(sequence, &header.destination_id, now)?;
                }
                Frame::PathChallenge(data) => self.handle_path_challenge(data, arrival.path),
                Frame::PathResponse(data) => self.handle_path_response(data, now),
                Frame::ConnectionClose(close) => self.handle_peer_close(&close, now),
                Frame::Datagram {
                    data,
                    frame_length,
                    has_length,
                } => {
                    let limit = self.local_transport_parameters.max_datagram_frame_size;
                    if limit == 0 || frame_length as u64 > limit {
                        let frame_type = if has_length {
                            FrameType::DATAGRAM_WITH_LENGTH
                        } else {
                            FrameType::DATAGRAM
                        };
                        return Err(TransportError::in_frame(
                            TransportErrorCode::PROTOCOL_VIOLATION,
                            frame_type,
                            "DATAGRAM exceeds advertised limit",
                        ));
                    }
                    self.emit(Event::DatagramReceived(plaintext.slice_ref(data)));
                }
                Frame::HandshakeDone => self.confirm_handshake(now),
            }
        }
        if has_new_connection_id {
            self.post_process_new_connection_ids(now)?;
        }
        Ok((is_ack_eliciting, is_probing))
    }

    fn scaled_ack_delay(&self, raw: u64) -> Nanos {
        let unit = time::MICROSECOND << self.peer_ack_delay_exponent;
        if raw > MAX_ACK_DELAY / unit {
            MAX_ACK_DELAY
        } else {
            raw * unit
        }
    }

    fn handle_path_challenge(&mut self, data: u64, path: Path) {
        let is_probed_path = self.is_server
            || self.active.path == path
            || self
                .path_validation
                .as_ref()
                .is_some_and(|validation| validation.path == path);
        if is_probed_path {
            self.pending_path_responses.push_front((data, path));
            self.pending_path_responses
                .truncate(MAX_PENDING_PATH_RESPONSES);
        }
    }

    /// Hysteria clients change ports often and with the same connection ID. Like the
    /// official server, answer the new address at once and keep the congestion state.
    fn follow_peer(&mut self, path: Path) {
        let has_moved = self.active.path.remote.ip() != path.remote.ip();
        self.active.path = path;
        if has_moved {
            // The new network may carry only smaller packets.
            self.active.max_udp_payload_size = Settings::MIN_UDP_PAYLOAD_SIZE;
            self.congestion.max_send_udp_payload_size = self.path_max_send_udp_payload_size();
            self.path_mtu_discovery = None;
            self.start_pmtud();
        }
        self.emit(Event::PeerMoved(path));
    }

    fn arena_chunk_capacity(&self) -> usize {
        self.settings
            .max_send_udp_payload_size
            .max(super::MIN_ARENA_PACKET_CAPACITY)
            * super::ARENA_PACKETS_PER_CHUNK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CipherSuite, ConnectionId, HandshakeAction, StreamId, TlsError, TlsProvider,
        TransportParameters,
        packet::{PacketBuilder, PacketSpec},
    };

    struct Established;
    impl TlsProvider for Established {
        fn start_handshake(&mut self, _: &[u8]) -> Result<Vec<HandshakeAction>, TlsError> {
            unreachable!()
        }
        fn receive_crypto_data(
            &mut self,
            _: &[u8],
            _: EncryptionLevel,
        ) -> Result<Vec<HandshakeAction>, TlsError> {
            unreachable!()
        }
    }

    #[test]
    fn hy2_receive_credit_keeps_up_with_long_rtt_startup() {
        const MIB: u64 = 1 << 20;
        for rtt_ms in [150, 200] {
            let addr = "127.0.0.1:443".parse().unwrap();
            let params = TransportParameters {
                initial_max_data: 3 * MIB / 2,
                initial_max_stream_data_bidi_local: MIB,
                ..Default::default()
            };
            let mut c = Connection::new(
                params,
                Path::new(addr, addr),
                Box::new(Established),
                Instant::from_nanos(0),
            );
            c.state = ConnectionState::Established;
            c.remote_transport_parameters = Some(TransportParameters::default());
            c.local_bidi_max_streams = 1;
            c.settings.max_stream_window = 12 * MIB;
            c.settings.max_connection_window = 24 * MIB;
            c.congestion.smoothed_rtt = rtt_ms * time::MILLISECOND;
            c.spaces.application.write_keys = Some(Arc::new(
                PacketKeys::new(CipherSuite::Aes128GcmSha256, &[2; 32], VERSION).unwrap(),
            ));
            let id = c.open_stream(true).unwrap();

            // Model startup from ten 1200-byte packets, doubling each RTT up to 300 Mbps.
            // Split each round into 60 batches. New credit takes a full RTT to arrive.
            let mut limits = [MIB; 60];
            let mut offset = 0;
            let mut now = 0;
            let data = Bytes::from(vec![0; 125_000]);
            for round in 1..=12 {
                let batch = (12_000_u64 << (round - 1)).min(37_500 * rtt_ms) / 60;
                for limit in &mut limits {
                    now += c.congestion.smoothed_rtt / 60;
                    assert!(offset + batch <= *limit, "RTT {rtt_ms} ms, round {round}");
                    c.handle_stream_frame(id.0, offset, &data[..batch as usize], false, &data)
                        .unwrap();
                    offset += batch;
                    c.drain_events().for_each(drop);
                    if c.extend_receive_window(id, batch as usize) {
                        assert!(c.write(&mut [0; 1452], Instant::from_nanos(now)).is_some());
                    }
                    *limit = c.receive_max_offset.min(c.streams[&id].receive_max_offset);
                }
                if round == 9 {
                    assert_eq!(c.streams[&id].receive_window, 12 * MIB);
                }
                if round >= 10 {
                    assert_eq!(c.buffer_usage(), (24 * MIB, 12 * MIB, 0, 0));
                }
            }
        }
    }

    #[test]
    fn protected_gap_duplicate_and_credit_after_consumption() {
        let addr = "127.0.0.1:443".parse().unwrap();
        let path = Path::new(addr, addr);
        let now = Instant::from_nanos(1_000_000);
        let params = TransportParameters {
            initial_max_data: 16,
            initial_max_stream_data_bidi_remote: 16,
            initial_max_streams_bidi: 1,
            ..Default::default()
        };
        let mut c = Connection::new(params, path, Box::new(Established), now);
        c.state = ConnectionState::Established;
        let keys =
            Arc::new(PacketKeys::new(CipherSuite::Aes128GcmSha256, &[1; 32], VERSION).unwrap());
        c.spaces.application.read_keys = Some(keys.clone());
        c.spaces.application.write_keys = Some(Arc::new(
            PacketKeys::new(CipherSuite::Aes128GcmSha256, &[2; 32], VERSION).unwrap(),
        ));
        let id = StreamId(1);
        let dest = c.original_source_id;
        let packet = |number, offset, data: &[u8]| {
            let mut buf = [0; 1200];
            let mut builder = PacketBuilder::new(
                &mut buf,
                PacketSpec {
                    packet_type: PacketType::OneRtt,
                    version: VERSION,
                    destination_id: &dest,
                    source_id: &ConnectionId::EMPTY,
                    token: &[],
                    packet_number: number,
                    packet_number_length: 2,
                    key_phase: false,
                },
            )
            .unwrap();
            assert!(builder.writer().write_stream(id.0, offset, data, false));
            let len = builder.finish(&keys);
            buf[..len].to_vec()
        };
        let later = packet(2, 4, b"efgh");
        c.receive(&packet(0, 0, b"ab"), path, now);
        c.receive(&later, path, now);
        c.receive(&later, path, now);
        let mut out = [0; 1452];
        assert!(c.write(&mut out, now).is_some());
        assert_eq!(c.receive_statistics().ack_ranges_sent, 2);
        assert_eq!(c.receive_max_offset, 16);
        c.receive(&packet(1, 2, b"cd"), path, now);
        assert_eq!(c.statistics().packets_received, 3);
        assert_eq!(c.statistics().packets_discarded, 1);
        assert_eq!(c.receive_statistics().reordered_packets, 1);
        assert_eq!(c.receive_statistics().out_of_order_stream_frames, 1);
        let delivered = c
            .drain_events()
            .filter_map(|event| match event {
                Event::StreamData { data, .. } => Some(data),
                _ => None,
            })
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(delivered, b"abcdefgh");
        assert_eq!(c.buffer_usage(), (16, 16, 0, 8));
        assert!(!c.extend_receive_window(id, 4));
        assert!(c.extend_receive_window(id, 4));
        assert!(c.write(&mut out, now).is_some());
        assert_eq!(c.receive_statistics().ack_frames_sent, 2);
        assert_eq!(c.receive_max_offset, 24);
        assert_eq!(c.streams[&id].receive_max_offset, 24);
        assert_eq!(c.buffer_usage(), (16, 16, 0, 0));
    }
}
