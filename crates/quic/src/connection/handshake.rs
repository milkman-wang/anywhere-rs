use std::sync::Arc;

use super::{
    Connection, ConnectionState, Event, HandshakeAction, KeyUpdateState, VERSION,
    control::ControlFrame,
};
use crate::{
    crypto::{CipherSuite, EncryptionLevel, PacketKeys},
    error::{Error, TlsAlert, TlsError, TransportError, TransportErrorCode},
    packet::packet_number,
    time::{self, Instant, Nanos, duration_nanos},
    transport_parameters::TransportParameters,
};

fn packet_keys(
    cipher_suite: CipherSuite,
    secret: &[u8],
) -> Result<Option<Arc<PacketKeys>>, TransportError> {
    PacketKeys::new(cipher_suite, secret, VERSION)
        .map(|keys| Some(Arc::new(keys)))
        .ok_or_else(|| {
            TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "unusable traffic secret",
            )
        })
}

impl Connection {
    pub(super) fn start_handshake_if_needed(&mut self) -> Result<(), TransportError> {
        if self.has_started_handshake {
            return Ok(());
        }
        self.has_started_handshake = true;
        let parameters = self.local_transport_parameters.encode();
        let actions = self
            .tls
            .start_handshake(&parameters)
            .map_err(TransportError::tls)?;
        self.apply_handshake_actions(actions)
    }

    pub(super) fn deliver_crypto_data(
        &mut self,
        data: &[u8],
        level: EncryptionLevel,
    ) -> Result<(), TransportError> {
        if self.is_server {
            self.start_handshake_if_needed()?;
        }
        let actions = self
            .tls
            .receive_crypto_data(data, level)
            .map_err(TransportError::tls)?;
        self.apply_handshake_actions(actions)
    }

    fn apply_handshake_actions(
        &mut self,
        actions: Vec<HandshakeAction>,
    ) -> Result<(), TransportError> {
        for action in actions {
            match action {
                HandshakeAction::SendCryptoData { data, level } => {
                    if let Some(space) = self.spaces.get_mut(level) {
                        space.append_crypto_data(&data);
                    }
                }
                HandshakeAction::InstallHandshakeKeys {
                    cipher_suite,
                    read_secret,
                    write_secret,
                } => {
                    let Some(space) = self.spaces.handshake.as_deref_mut() else {
                        continue;
                    };
                    space.read_keys = packet_keys(cipher_suite, &read_secret)?;
                    space.write_keys = packet_keys(cipher_suite, &write_secret)?;
                    self.should_process_buffered_handshake_packets = true;
                }
                HandshakeAction::InstallApplicationKeys {
                    cipher_suite,
                    read_secret,
                    write_secret,
                } => {
                    let space = &mut self.spaces.application;
                    space.read_keys = packet_keys(cipher_suite, &read_secret)?;
                    space.write_keys = packet_keys(cipher_suite, &write_secret)?;
                    self.key_update = KeyUpdateState::new(space.next_packet_number);
                    self.should_process_buffered_application_packets = true;
                }
                HandshakeAction::SetRemoteTransportParameters(encoded) => {
                    self.set_remote_transport_parameters(&encoded)?;
                }
                HandshakeAction::VerifyPeer { certificates } => {
                    self.is_awaiting_peer_verification = true;
                    self.emit(Event::PeerVerificationRequested { certificates });
                }
                HandshakeAction::HandshakeComplete => {
                    self.complete_tls_handshake()?;
                    if self.is_server && !self.is_handshake_confirmed {
                        self.pending_control_frames
                            .push_back(ControlFrame::HandshakeDone);
                        self.confirm_handshake(self.latest_time);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn complete_peer_verification(
        &mut self,
        result: Result<(), TlsError>,
        now: Instant,
    ) -> Result<(), Error> {
        let now = self.update_timestamp(now);
        if self.state != ConnectionState::Handshaking || !self.is_awaiting_peer_verification {
            return Err(Error::InvalidState);
        }
        self.is_awaiting_peer_verification = false;
        let resumed = self
            .tls
            .complete_peer_verification(result)
            .map_err(TransportError::tls)
            .and_then(|actions| self.apply_handshake_actions(actions))
            .and_then(|()| self.drain_buffered_packets(now));
        if let Err(error) = resumed {
            self.close_locally(error, now);
        }
        Ok(())
    }

    fn set_remote_transport_parameters(&mut self, encoded: &[u8]) -> Result<(), TransportError> {
        let mismatch =
            |reason| TransportError::new(TransportErrorCode::TRANSPORT_PARAMETER_ERROR, reason);
        if self.has_received_transport_parameters {
            return Err(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "duplicate transport parameters",
            ));
        }
        let parameters = TransportParameters::decode(encoded).map_err(mismatch)?;
        if parameters.initial_source_connection_id != Some(self.active.connection_id.id) {
            return Err(mismatch("initial_source_connection_id mismatch"));
        }
        if self.is_server {
            if parameters.original_destination_connection_id.is_some()
                || parameters.stateless_reset_token.is_some()
                || parameters.preferred_address.is_some()
                || parameters.retry_source_connection_id.is_some()
            {
                return Err(mismatch("server parameter from a client"));
            }
        } else if parameters.original_destination_connection_id
            != Some(self.original_destination_id)
        {
            return Err(mismatch("original_destination_connection_id mismatch"));
        }
        if self.has_received_retry {
            if parameters.retry_source_connection_id != self.retry_source_id {
                return Err(mismatch("retry_source_connection_id mismatch"));
            }
        } else if parameters.retry_source_connection_id.is_some() {
            return Err(mismatch("unexpected retry_source_connection_id"));
        }

        self.peer_max_udp_payload_size =
            usize::try_from(parameters.max_udp_payload_size).unwrap_or(usize::MAX);
        self.peer_max_ack_delay = duration_nanos(parameters.max_ack_delay);
        self.peer_ack_delay_exponent = parameters.ack_delay_exponent;
        self.peer_max_idle_timeout = duration_nanos(parameters.max_idle_timeout);
        self.peer_max_datagram_frame_size = match parameters.max_datagram_frame_size {
            0 => self.settings.assumed_max_datagram_frame_size,
            size => size,
        };
        self.peer_active_connection_id_limit = parameters.active_connection_id_limit;
        self.has_received_transport_parameters = true;
        self.local_bidi_max_streams = parameters.initial_max_streams_bidi;
        self.local_uni_max_streams = parameters.initial_max_streams_uni;
        self.send_max_offset = self.send_max_offset.max(parameters.initial_max_data);
        for stream in self.streams.values_mut().filter(|stream| stream.is_local) {
            let limit = if stream.id.is_bidirectional() {
                parameters.initial_max_stream_data_bidi_remote
            } else {
                parameters.initial_max_stream_data_uni
            };
            stream.send_max_offset = stream.send_max_offset.max(limit);
        }
        if self.active.connection_id.sequence == 0
            && let Some(token) = parameters.stateless_reset_token
        {
            self.active.connection_id.token = Some(token);
        }
        self.remote_transport_parameters = Some(parameters);
        Ok(())
    }

    fn complete_tls_handshake(&mut self) -> Result<(), TransportError> {
        if self.is_handshake_complete {
            return Ok(());
        }
        if !self.has_received_transport_parameters {
            return Err(TransportError::new(
                TransportErrorCode::crypto(TlsAlert::MISSING_EXTENSION),
                "missing quic_transport_parameters",
            ));
        }
        self.is_handshake_complete = true;
        self.emit(Event::HandshakeCompleted);
        for (bidirectional, maximum_streams) in [
            (true, self.local_bidi_max_streams),
            (false, self.local_uni_max_streams),
        ] {
            if maximum_streams > 0 {
                self.emit(Event::StreamLimitUpdated {
                    bidirectional,
                    maximum_streams,
                });
            }
        }
        Ok(())
    }

    pub(super) fn confirm_handshake(&mut self, now: Nanos) {
        if self.is_handshake_confirmed {
            return;
        }
        self.is_handshake_confirmed = true;
        self.is_server_address_verified = true;
        self.handshake_confirmed_at = now;
        self.discard_space(EncryptionLevel::Handshake, now);
        self.emit(Event::HandshakeConfirmed);
        self.set_loss_detection_timer(now);
    }

    pub(super) fn discard_space(&mut self, level: EncryptionLevel, now: Nanos) {
        if self.spaces.discard(level, &mut self.congestion) {
            self.set_loss_detection_timer(now);
        }
    }

    pub(super) fn prepare_key_update(&mut self, now: Nanos) -> Result<(), TransportError> {
        let space = &self.spaces.application;
        let (Some(write), Some(_)) = (&space.write_keys, &space.read_keys) else {
            return Ok(());
        };
        if self.key_update.encryption_count >= write.suite().confidentiality_limit()
            && !self.initiate_key_update(now)
        {
            return Err(TransportError::new(
                TransportErrorCode::AEAD_LIMIT_REACHED,
                "confidentiality limit reached",
            ));
        }
        let update = &self.key_update;
        if update.is_pending
            || time::not_elapsed(update.confirmed_at, self.application_pto(), now)
            || update.next_read.is_some()
            || update.next_write.is_some()
        {
            return Ok(());
        }
        let space = &self.spaces.application;
        if let (Some(write), Some(read)) = (&space.write_keys, &space.read_keys) {
            self.key_update.next_read = Some(Arc::new(read.updated()));
            self.key_update.next_write = Some(Arc::new(write.updated()));
            self.key_update.old_read = None;
        }
        Ok(())
    }

    pub(super) fn initiate_key_update(&mut self, now: Nanos) -> bool {
        let update = &self.key_update;
        if !self.is_handshake_confirmed
            || update.is_pending
            || update.next_read.is_none()
            || update.next_write.is_none()
            || time::not_elapsed(update.confirmed_at, 3 * self.application_pto(), now)
        {
            return false;
        }
        self.rotate_keys(packet_number::MAX, true);
        true
    }

    pub(super) fn rotate_keys(&mut self, first_read_packet_number: u64, is_initiator: bool) {
        let space = &mut self.spaces.application;
        let update = &mut self.key_update;
        update.old_read = std::mem::replace(&mut space.read_keys, update.next_read.take());
        update.read_first_packet_number = first_read_packet_number;
        space.write_keys = update.next_write.take();
        update.write_first_packet_number = space.next_packet_number;
        update.encryption_count = 0;
        update.current_phase = !update.current_phase;
        update.is_pending = true;
        update.is_initiator = is_initiator;
    }

    pub(super) fn confirm_remote_key_update(&mut self, acknowledged_largest: u64, now: Nanos) {
        let update = &mut self.key_update;
        if update.is_pending
            && !update.is_initiator
            && acknowledged_largest >= update.read_first_packet_number
        {
            update.is_pending = false;
            update.confirmed_at = now;
        }
    }

    pub(super) fn confirm_local_key_update(&mut self, acknowledged_largest: u64, now: Nanos) {
        let update = &mut self.key_update;
        if update.is_pending
            && update.is_initiator
            && acknowledged_largest >= update.write_first_packet_number
        {
            update.is_pending = false;
            update.is_initiator = false;
            update.confirmed_at = now;
        }
    }
}
