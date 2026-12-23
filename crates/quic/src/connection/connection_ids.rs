use super::{
    Connection, ConnectionState, Event,
    control::ControlFrame,
    ids::{ActivePath, DestinationIdTracker, LocalConnectionId, RemoteConnectionId, Uniqueness},
    path_validation::{PathValidation, PmtuDiscovery},
};
use crate::{
    error::{Error, TransportError, TransportErrorCode},
    id::{ConnectionId, StatelessResetToken},
    packet::FrameType,
    path::{Path, same_endpoint},
    settings::Settings,
    time::{self, Instant, Nanos},
};

const MAX_LOCAL_CONNECTION_IDS: usize = 8;
const PATH_VALIDATION_PTO_MULTIPLIER: u64 = 3;

impl Connection {
    pub(super) fn handle_new_connection_id(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        token: StatelessResetToken,
    ) -> Result<(), TransportError> {
        let violation = |reason| {
            TransportError::in_frame(
                TransportErrorCode::PROTOCOL_VIOLATION,
                FrameType::NEW_CONNECTION_ID,
                reason,
            )
        };
        if self.active.connection_id.id.is_empty() {
            return Err(violation(
                "NEW_CONNECTION_ID with zero-length destination connection ID",
            ));
        }
        let in_use = std::iter::once(&self.active.connection_id).chain(
            self.path_validation
                .as_ref()
                .map(|validation| &validation.connection_id),
        );
        let uniqueness = self
            .destination_ids
            .check_uniqueness(in_use, sequence, &id, &token);
        if uniqueness == Uniqueness::Conflict {
            return Err(violation("conflicting NEW_CONNECTION_ID"));
        }
        if self.destination_ids.retire_prior_to < retire_prior_to {
            self.destination_ids.retire_prior_to = retire_prior_to;
            for retired in self.destination_ids.retire_unused_prior_to(retire_prior_to) {
                self.enqueue_retire_connection_id(retired);
            }
        } else if sequence < self.destination_ids.retire_prior_to {
            if self.destination_ids.track_retire_sequence(sequence) {
                self.pending_control_frames
                    .push_back(ControlFrame::RetireConnectionId { sequence });
            }
            return Ok(());
        }
        if uniqueness == Uniqueness::Known || !self.destination_ids.mark_seen(sequence) {
            return Ok(());
        }
        let threshold = self.destination_ids.retire_prior_to;
        let active_sequence = self.active.connection_id.sequence;
        let mut in_use_count = usize::from(active_sequence >= threshold);
        if let Some(validation) = &self.path_validation
            && validation.connection_id.sequence != active_sequence
            && validation.connection_id.sequence >= threshold
        {
            in_use_count += 1;
        }
        let held = (self.destination_ids.unused_count() + in_use_count) as u64;
        if self.local_transport_parameters.active_connection_id_limit <= held {
            return Err(TransportError::in_frame(
                TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
                FrameType::NEW_CONNECTION_ID,
                "active_connection_id_limit exceeded",
            ));
        }
        if self.destination_ids.unused_count() < DestinationIdTracker::MAX_UNUSED {
            self.destination_ids.push_unused(RemoteConnectionId {
                id,
                sequence,
                token: Some(token),
            });
        }
        Ok(())
    }

    fn enqueue_retire_connection_id(&mut self, sequence: u64) {
        self.destination_ids.track_retire_sequence(sequence);
        self.pending_control_frames
            .push_back(ControlFrame::RetireConnectionId { sequence });
    }

    fn retire_remote_connection_id(
        &mut self,
        connection_id: RemoteConnectionId,
        path: Path,
        now: Nanos,
    ) {
        self.destination_ids.add_retired(connection_id, path, now);
        self.enqueue_retire_connection_id(connection_id.sequence);
    }

    pub(super) fn post_process_new_connection_ids(
        &mut self,
        now: Nanos,
    ) -> Result<(), TransportError> {
        self.replace_retired_destination_ids(now);
        if self.destination_ids.is_retire_sequence_limit_exceeded() {
            return Err(TransportError::in_frame(
                TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
                FrameType::NEW_CONNECTION_ID,
                "too many unacknowledged RETIRE_CONNECTION_ID frames",
            ));
        }
        Ok(())
    }

    fn replace_retired_destination_ids(&mut self, now: Nanos) {
        let threshold = self.destination_ids.retire_prior_to;
        if self.active.connection_id.sequence < threshold {
            let Some(replacement) = self.destination_ids.pop_unused() else {
                return;
            };
            let retired = self.active.connection_id;
            self.retire_remote_connection_id(retired, self.active.path, now);
            if let Some(validation) = self.path_validation.as_mut()
                && validation.connection_id.sequence == retired.sequence
            {
                validation.connection_id = replacement;
            }
            self.active.connection_id = replacement;
        }
        let stale = self
            .path_validation
            .as_ref()
            .filter(|validation| validation.connection_id.sequence < threshold)
            .map(|validation| (validation.connection_id, validation.path));
        if let Some((retired, path)) = stale {
            let Some(replacement) = self.destination_ids.pop_unused() else {
                self.abort_path_validation(now);
                return;
            };
            self.retire_remote_connection_id(retired, path, now);
            if let Some(validation) = self.path_validation.as_mut() {
                validation.connection_id = replacement;
            }
        }
    }

    pub(super) fn handle_retire_connection_id(
        &mut self,
        sequence: u64,
        packet_destination_id: &ConnectionId,
        now: Nanos,
    ) -> Result<(), TransportError> {
        let violation = |reason| {
            TransportError::in_frame(
                TransportErrorCode::PROTOCOL_VIOLATION,
                FrameType::RETIRE_CONNECTION_ID,
                reason,
            )
        };
        if self.original_source_id.is_empty() || sequence > self.local_last_sequence {
            return Err(violation("RETIRE_CONNECTION_ID for unknown sequence"));
        }
        let Some(local) = self
            .local_ids
            .iter_mut()
            .find(|local| local.sequence == sequence)
        else {
            return Ok(());
        };
        if local.id == *packet_destination_id {
            return Err(violation(
                "RETIRE_CONNECTION_ID refers to the packet's destination connection ID",
            ));
        }
        local.retired_at.get_or_insert(now);
        Ok(())
    }

    pub(super) fn remove_expired_local_ids(&mut self, timeout: Nanos, now: Nanos) {
        self.local_ids.retain(|local| {
            !local
                .retired_at
                .is_some_and(|retired_at| time::elapsed(retired_at, timeout, now))
        });
    }

    pub(super) fn enqueue_new_connection_ids_if_needed(&mut self) {
        if self.original_source_id.is_empty() || self.remote_transport_parameters.is_none() {
            return;
        }
        let count = self.local_ids.len();
        let retired_count = self
            .local_ids
            .iter()
            .filter(|local| local.retired_at.is_some())
            .count();
        let target = usize::try_from(self.peer_active_connection_id_limit)
            .unwrap_or(usize::MAX)
            .saturating_add(retired_count)
            .min(MAX_LOCAL_CONNECTION_IDS);
        let in_flight_room = MAX_LOCAL_CONNECTION_IDS.saturating_sub(self.local_in_flight_count);
        for _ in 0..target.saturating_sub(count).min(in_flight_room) {
            self.local_last_sequence += 1;
            let id = loop {
                let mut candidate = ConnectionId::random(self.original_source_id.len());
                if self.is_server {
                    candidate.copy_prefix(&self.original_source_id);
                }
                if !self.is_local_id(&candidate) {
                    break candidate;
                }
            };
            let token = match &self.reset_key {
                Some(key) => key.token(&id),
                None => StatelessResetToken::random(),
            };
            let sequence = self.local_last_sequence;
            self.local_ids.push(LocalConnectionId {
                id,
                sequence,
                token,
                retired_at: None,
            });
            self.pending_control_frames
                .push_back(ControlFrame::NewConnectionId {
                    sequence,
                    id,
                    token,
                });
            self.local_in_flight_count += 1;
        }
    }

    fn path_validation_timeout(&self) -> Nanos {
        PATH_VALIDATION_PTO_MULTIPLIER
            .saturating_mul(self.application_pto().max(self.initial_pto()))
    }

    fn switch_active_path(
        &mut self,
        connection_id: RemoteConnectionId,
        path: Path,
        is_validated: bool,
        now: Nanos,
    ) {
        self.active = ActivePath {
            connection_id,
            path,
            is_validated,
            max_udp_payload_size: Settings::MIN_UDP_PAYLOAD_SIZE,
        };
        self.congestion.max_send_udp_payload_size = self.path_max_send_udp_payload_size();
        self.reset_congestion_state(now);
    }

    pub(super) fn handle_path_response(&mut self, data: u64, now: Nanos) {
        let Some(validation) = self
            .path_validation
            .as_ref()
            .filter(|validation| validation.validates(data))
        else {
            return;
        };
        let (connection_id, path) = (validation.connection_id, validation.path);
        let active = self.active.connection_id;
        if connection_id.sequence != active.sequence || path != self.active.path {
            if !active.id.is_empty() && connection_id.sequence != active.sequence {
                self.retire_remote_connection_id(active, self.active.path, now);
            }
            self.switch_active_path(connection_id, path, true, now);
        }
        self.active.is_validated = true;
        if self.settings.pmtud_enabled {
            self.path_mtu_discovery = None;
            self.start_pmtud();
        }
        self.emit(Event::PathValidated(path));
        self.stop_path_validation(now);
    }

    fn stop_path_validation(&mut self, now: Nanos) {
        let Some(validation) = self.path_validation.take() else {
            return;
        };
        if validation.connection_id.sequence != self.active.connection_id.sequence {
            self.retire_remote_connection_id(validation.connection_id, validation.path, now);
        }
    }

    fn validated_path(&self) -> Option<Path> {
        self.path_validation
            .as_ref()
            .map(|validation| validation.path)
    }

    pub(super) fn abort_path_validation(&mut self, now: Nanos) {
        if let Some(path) = self.validated_path() {
            self.emit(Event::PathValidationAborted(path));
            self.stop_path_validation(now);
        }
    }

    pub(super) fn fail_path_validation(&mut self, now: Nanos) {
        if let Some(path) = self.validated_path() {
            self.emit(Event::PathValidationFailed(path));
            self.stop_path_validation(now);
        }
    }

    pub(super) fn start_pmtud(&mut self) {
        if !self.settings.pmtud_enabled
            || self.path_mtu_discovery.is_some()
            || !self.is_handshake_complete
        {
            return;
        }
        let Some(remote) = &self.remote_transport_parameters else {
            return;
        };
        let hard_max = usize::try_from(remote.max_udp_payload_size)
            .unwrap_or(usize::MAX)
            .min(Settings::MAX_UDP_PAYLOAD_SIZE)
            .min(self.settings.max_send_udp_payload_size);
        let discovery = PmtuDiscovery::new(
            &self.settings.pmtud_probes,
            self.active.max_udp_payload_size,
            hard_max,
            self.spaces.application.next_packet_number,
        );
        if !discovery.is_finished() {
            self.path_mtu_discovery = Some(discovery);
        }
    }

    pub fn migrate(&mut self, path: Path, immediately: bool, now: Instant) -> Result<(), Error> {
        let now = self.update_timestamp(now);
        let Some(remote) = &self.remote_transport_parameters else {
            return Err(Error::InvalidState);
        };
        if self.state != ConnectionState::Established
            || !self.is_handshake_confirmed
            || self.active.connection_id.id.is_empty()
        {
            return Err(Error::InvalidState);
        }
        if remote.disable_active_migration {
            return Err(Error::MigrationDisabled);
        }
        if self.destination_ids.unused_count() == 0 {
            return Err(Error::ConnectionIdBlocked);
        }
        if same_endpoint(&self.active.path.local, &path.local) {
            return Err(Error::PathUnchanged);
        }
        self.abort_path_validation(now);
        let Some(connection_id) = self.destination_ids.pop_unused() else {
            return Err(Error::ConnectionIdBlocked);
        };
        if immediately {
            self.path_mtu_discovery = None;
            self.retire_remote_connection_id(self.active.connection_id, self.active.path, now);
            self.switch_active_path(connection_id, path, false, now);
        }
        self.path_validation = Some(PathValidation::new(
            connection_id,
            path,
            self.path_validation_timeout(),
        ));
        Ok(())
    }

    pub fn cancel_pending_migration(&mut self, now: Instant) -> bool {
        let is_pending = self
            .path_validation
            .as_ref()
            .is_some_and(|validation| validation.path != self.active.path);
        if is_pending {
            let now = self.update_timestamp(now);
            self.abort_path_validation(now);
        }
        is_pending
    }
}
