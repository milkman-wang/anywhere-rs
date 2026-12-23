use std::collections::VecDeque;

use bytes::Bytes;

use super::{Connection, Event};
use crate::{
    error::{Error, TransportError, TransportErrorCode},
    packet::FrameType,
    settings::Settings,
    stream::{self, MAX_STREAM_COUNT, Stream, StreamId},
    varint,
};

/// Every stream can hold this much, however busy the others are.
const MIN_SEND_BUFFER_SIZE: usize = 16 * 1024;

pub(super) fn enqueue(queue: &mut VecDeque<StreamId>, stream: &mut Stream) {
    if !stream.is_queued {
        stream.is_queued = true;
        queue.push_back(stream.id);
    }
}

/// Room for `stream` when the streams of its connection hold `total` bytes together.
///
/// A stream may hold as much as the others leave free, so that a single one gets half of the
/// connection's buffer and idle ones take nothing. One that is full holds data of its own, whose
/// acknowledgement will tell the writer about the room that others left.
fn send_capacity(stream: &Stream, settings: &Settings, total: usize) -> usize {
    stream.send.as_ref().map_or(0, |send| {
        let buffered = send.buffered_bytes();
        let others = total.saturating_sub(buffered);
        let share = settings
            .max_connection_send_buffer_size
            .saturating_sub(others)
            / 2;
        settings
            .max_stream_send_buffer_size
            .min(share.max(MIN_SEND_BUFFER_SIZE))
            .saturating_sub(buffered)
    })
}

pub(super) fn notify_writable_if_needed(
    stream: &mut Stream,
    settings: &Settings,
    total: usize,
    events: &mut VecDeque<Event>,
) {
    if stream.wants_writable_event
        && !stream.is_write_closed
        && send_capacity(stream, settings, total) > 0
    {
        stream.wants_writable_event = false;
        events.push_back(Event::StreamWritable(stream.id));
    }
}

fn shutdown_write(
    stream: &mut Stream,
    error_code: u64,
    queue: &mut VecDeque<StreamId>,
    total: &mut usize,
) {
    stream.set_application_error_code(error_code);
    if stream.has_sent_reset_stream || stream.is_all_send_data_acknowledged() {
        return;
    }
    stream.is_write_closed = true;
    stream.has_sent_reset_stream = true;
    stream.is_reset_stream_pending = true;
    stream.reset_stream_error_code = error_code;
    if let Some(send) = stream.send.as_mut() {
        *total -= send.buffered_bytes();
        send.discard_all();
    }
    enqueue(queue, stream);
}

fn shutdown_read(stream: &mut Stream, error_code: u64, queue: &mut VecDeque<StreamId>) {
    stream.set_application_error_code(error_code);
    if stream.has_sent_stop_sending
        || stream.has_received_reset_stream
        || stream.has_read_everything()
    {
        return;
    }
    stream.has_sent_stop_sending = true;
    stream.is_stop_sending_pending = true;
    stream.stop_sending_error_code = error_code;
    if let Some(receive) = stream.receive.as_mut() {
        receive.stop_buffering();
    }
    enqueue(queue, stream);
}

fn flow_control_error(frame_type: FrameType, reason: &'static str) -> TransportError {
    TransportError::in_frame(TransportErrorCode::FLOW_CONTROL_ERROR, frame_type, reason)
}

fn final_size_error(frame_type: FrameType, reason: &'static str) -> TransportError {
    TransportError::in_frame(TransportErrorCode::FINAL_SIZE_ERROR, frame_type, reason)
}

impl Connection {
    pub fn open_stream(&mut self, bidirectional: bool) -> Result<StreamId, Error> {
        if !self.is_active() {
            return Err(Error::InvalidState);
        }
        let Some(remote) = &self.remote_transport_parameters else {
            return Err(Error::InvalidState);
        };
        let local = &self.local_transport_parameters;
        let (next_index, max_streams, send_max_offset, receive_max_offset) = if bidirectional {
            (
                &mut self.local_bidi_next_index,
                self.local_bidi_max_streams,
                remote.initial_max_stream_data_bidi_remote,
                local.initial_max_stream_data_bidi_local,
            )
        } else {
            (
                &mut self.local_uni_next_index,
                self.local_uni_max_streams,
                remote.initial_max_stream_data_uni,
                0,
            )
        };
        if *next_index >= max_streams {
            return Err(Error::StreamIdBlocked);
        }
        let id = StreamId::new(*next_index, bidirectional, !self.is_server);
        *next_index += 1;
        self.streams.insert(
            id,
            Stream::new(id, true, send_max_offset, receive_max_offset),
        );
        Ok(id)
    }

    pub fn available_bidirectional_streams(&self) -> u64 {
        self.local_bidi_max_streams
            .saturating_sub(self.local_bidi_next_index)
    }

    pub fn available_unidirectional_streams(&self) -> u64 {
        self.local_uni_max_streams
            .saturating_sub(self.local_uni_next_index)
    }

    pub fn send_capacity(&self, id: StreamId) -> usize {
        match self.streams.get(&id) {
            Some(stream)
                if !stream.is_write_closed
                    && stream.send.as_ref().is_some_and(|send| !send.has_fin()) =>
            {
                send_capacity(stream, &self.settings, self.stream_bytes_buffered)
            }
            _ => 0,
        }
    }

    pub fn send(&mut self, id: StreamId, data: &[u8], fin: bool) -> Result<usize, Error> {
        if !self.is_active() {
            return Err(Error::InvalidState);
        }
        let stream = self.streams.get_mut(&id).ok_or(Error::StreamNotFound)?;
        if stream.is_write_closed || stream.has_sent_reset_stream {
            return Err(Error::StreamSendClosed);
        }
        let capacity = send_capacity(stream, &self.settings, self.stream_bytes_buffered);
        let Some(send) = stream.send.as_mut().filter(|send| !send.has_fin()) else {
            return Err(Error::StreamSendClosed);
        };
        let accepted = capacity.min(data.len());
        send.append(&data[..accepted]);
        self.stream_bytes_buffered += accepted;
        if accepted < data.len() {
            stream.wants_writable_event = true;
        } else if fin {
            send.mark_fin();
        }
        if stream.has_pending_send_data() {
            enqueue(&mut self.stream_send_queue, stream);
        }
        Ok(accepted)
    }

    pub fn finish_sending(&mut self, id: StreamId) -> Result<(), Error> {
        self.send(id, &[], true).map(drop)
    }

    pub fn reset_stream(&mut self, id: StreamId, error_code: u64) -> Result<(), Error> {
        let stream = self.streams.get_mut(&id).ok_or(Error::StreamNotFound)?;
        if stream.send.is_none() {
            return Err(Error::InvalidArgument);
        }
        shutdown_write(
            stream,
            error_code,
            &mut self.stream_send_queue,
            &mut self.stream_bytes_buffered,
        );
        Ok(())
    }

    pub fn stop_sending(&mut self, id: StreamId, error_code: u64) -> Result<(), Error> {
        let stream = self.streams.get_mut(&id).ok_or(Error::StreamNotFound)?;
        if stream.receive.is_none() {
            return Err(Error::InvalidArgument);
        }
        shutdown_read(stream, error_code, &mut self.stream_send_queue);
        Ok(())
    }

    pub fn shutdown_stream(&mut self, id: StreamId, error_code: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.receive.is_some() {
            shutdown_read(stream, error_code, &mut self.stream_send_queue);
        }
        if stream.send.is_some() {
            shutdown_write(
                stream,
                error_code,
                &mut self.stream_send_queue,
                &mut self.stream_bytes_buffered,
            );
        }
    }

    pub fn extend_receive_window(&mut self, id: StreamId, count: usize) -> bool {
        if count == 0 {
            return false;
        }
        let count = count as u64;
        let mut is_stream_update_due = false;
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.receive.is_some()
        {
            stream.receive_unsent_max_offset = stream
                .receive_unsent_max_offset
                .saturating_add(count)
                .min(varint::MAX);
            if stream.should_send_max_stream_data() {
                enqueue(&mut self.stream_send_queue, stream);
                is_stream_update_due = true;
            }
        }
        self.extend_connection_receive_window(count);
        is_stream_update_due || self.should_send_max_data()
    }

    fn extend_connection_receive_window(&mut self, count: u64) {
        self.receive_unsent_max_offset = self
            .receive_unsent_max_offset
            .saturating_add(count)
            .min(varint::MAX);
    }

    pub(super) fn should_send_max_data(&self) -> bool {
        stream::is_window_update_due(
            self.receive_window,
            self.receive_unsent_max_offset,
            self.receive_max_offset,
        )
    }

    pub(super) fn should_send_data_blocked(&self) -> bool {
        self.send_offset == self.send_max_offset
            && self.send_last_blocked_offset != self.send_max_offset
    }

    pub(super) fn close_stream_if_done(&mut self, id: StreamId) {
        if !self.streams.get(&id).is_some_and(Stream::is_closed) {
            return;
        }
        let Some(stream) = self.streams.remove(&id) else {
            return;
        };
        self.emit(Event::StreamClosed {
            id,
            application_error_code: stream.application_error_code,
        });
        if stream.is_local {
            return;
        }
        let unsent_max_streams = if id.is_bidirectional() {
            &mut self.remote_bidi_unsent_max_streams
        } else {
            &mut self.remote_uni_unsent_max_streams
        };
        *unsent_max_streams = (*unsent_max_streams + 1).min(MAX_STREAM_COUNT);
    }

    fn resolve_stream(
        &mut self,
        raw_id: u64,
        peer_sends_to_us: bool,
        frame_type: FrameType,
    ) -> Result<Option<&mut Stream>, TransportError> {
        let id = StreamId(raw_id);
        let is_local = id.is_client_initiated() != self.is_server;
        let state_error = |reason| {
            TransportError::in_frame(TransportErrorCode::STREAM_STATE_ERROR, frame_type, reason)
        };
        let limit_error = |reason| {
            TransportError::in_frame(TransportErrorCode::STREAM_LIMIT_ERROR, frame_type, reason)
        };
        if id.is_bidirectional() {
            if is_local {
                if id.index() >= self.local_bidi_next_index {
                    return Err(state_error("frame for unopened local stream"));
                }
            } else if id.ordinal() > self.remote_bidi_max_streams {
                return Err(limit_error("peer exceeded bidirectional stream limit"));
            }
        } else if peer_sends_to_us {
            if is_local {
                return Err(state_error("frame received on send-only stream"));
            }
            if id.ordinal() > self.remote_uni_max_streams {
                return Err(limit_error("peer exceeded unidirectional stream limit"));
            }
        } else if !is_local || id.index() >= self.local_uni_next_index {
            return Err(state_error("frame received on receive-only stream"));
        }
        if is_local || self.streams.contains_key(&id) {
            return Ok(self.streams.get_mut(&id));
        }
        let opened = if id.is_bidirectional() {
            &mut self.remote_bidi_opened
        } else {
            &mut self.remote_uni_opened
        };
        if opened.contains(id.index()) {
            return Ok(None);
        }
        opened.insert_value(id.index());
        let local = &self.local_transport_parameters;
        let (send_max_offset, receive_max_offset) = if id.is_bidirectional() {
            (
                self.remote_transport_parameters
                    .as_ref()
                    .map_or(0, |remote| remote.initial_max_stream_data_bidi_local),
                local.initial_max_stream_data_bidi_remote,
            )
        } else {
            (0, local.initial_max_stream_data_uni)
        };
        self.events.push_back(Event::StreamOpened(id));
        Ok(Some(self.streams.entry(id).or_insert_with(|| {
            Stream::new(id, false, send_max_offset, receive_max_offset)
        })))
    }

    pub(super) fn handle_stream_frame(
        &mut self,
        raw_id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
        source: &Bytes,
    ) -> Result<(), TransportError> {
        let frame_type = FrameType::STREAM;
        let length = data.len() as u64;
        if varint::MAX - length < offset {
            return Err(flow_control_error(frame_type, "stream offset overflow"));
        }
        let end = offset + length;
        let (connection_credit, mut connection_received) = (
            self.receive_max_offset - self.receive_offset,
            self.receive_offset,
        );
        let mut returned_credit = 0;
        let mut delivery = None;
        let Some(stream) = self.resolve_stream(raw_id, true, frame_type)? else {
            return Ok(());
        };
        let id = stream.id;
        if stream.receive_max_offset < end {
            return Err(flow_control_error(
                frame_type,
                "stream flow control violated",
            ));
        }
        if fin {
            if stream.is_read_closed {
                if stream.receive_last_offset != end {
                    return Err(final_size_error(frame_type, "final size changed"));
                }
            } else if stream.receive_last_offset > end {
                return Err(final_size_error(
                    frame_type,
                    "final size below received data",
                ));
            }
        } else if stream.is_read_closed && stream.receive_last_offset < end {
            return Err(final_size_error(frame_type, "data beyond final size"));
        }
        if stream.receive_last_offset < end {
            let increase = end - stream.receive_last_offset;
            if connection_credit < increase {
                return Err(flow_control_error(
                    frame_type,
                    "connection flow control violated",
                ));
            }
            connection_received += increase;
        }
        let read_offset = stream.receive_offset();
        let is_redundant = if fin {
            let is_repeated =
                stream.is_read_closed && (stream.has_received_reset_stream || read_offset == end);
            stream.receive_last_offset = end;
            stream.is_read_closed = true;
            is_repeated
        } else {
            stream.receive_last_offset = stream.receive_last_offset.max(end);
            end <= read_offset || stream.has_received_reset_stream
        };
        if !is_redundant && let Some(receive) = stream.receive.as_mut() {
            if offset > read_offset {
                receive.receive(offset, data, source);
            } else if stream.has_sent_stop_sending {
                returned_credit = receive.discard_ordered_data(end);
            } else {
                let delivered = receive.receive(offset, data, source).unwrap_or_default();
                let is_finished = stream.has_read_everything();
                if !delivered.is_empty() || is_finished {
                    delivery = Some(Event::StreamData {
                        id,
                        data: delivered,
                        fin: is_finished,
                    });
                }
            }
        }
        if !is_redundant && offset > read_offset {
            self.receive_statistics.out_of_order_stream_frames += 1;
        }
        self.receive_offset = connection_received;
        self.extend_connection_receive_window(returned_credit);
        self.events.extend(delivery);
        if !is_redundant {
            self.close_stream_if_done(id);
        }
        Ok(())
    }

    pub(super) fn handle_reset_stream(
        &mut self,
        raw_id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let frame_type = FrameType::RESET_STREAM;
        if final_size > varint::MAX {
            return Err(flow_control_error(frame_type, "final size overflow"));
        }
        let connection_credit = self.receive_max_offset - self.receive_offset;
        let Some(stream) = self.resolve_stream(raw_id, true, frame_type)? else {
            return Ok(());
        };
        if stream.is_read_closed {
            if stream.receive_last_offset != final_size {
                return Err(final_size_error(
                    frame_type,
                    "RESET_STREAM final size mismatch",
                ));
            }
        } else if stream.receive_last_offset > final_size {
            return Err(final_size_error(
                frame_type,
                "RESET_STREAM final size below received data",
            ));
        }
        if stream.has_received_reset_stream {
            return Ok(());
        }
        if stream.receive_max_offset < final_size {
            return Err(flow_control_error(
                frame_type,
                "RESET_STREAM exceeds stream flow control",
            ));
        }
        let increase = final_size - stream.receive_last_offset;
        if connection_credit < increase {
            return Err(flow_control_error(
                frame_type,
                "RESET_STREAM exceeds connection flow control",
            ));
        }
        let id = stream.id;
        let unread = final_size - stream.receive_offset();
        stream.receive_last_offset = final_size;
        stream.is_read_closed = true;
        stream.has_received_reset_stream = true;
        stream.set_application_error_code(error_code);
        if let Some(receive) = stream.receive.as_mut() {
            receive.stop_buffering();
        }
        self.emit(Event::StreamReset {
            id,
            error_code,
            final_size,
        });
        self.receive_offset += increase;
        self.extend_connection_receive_window(unread);
        self.close_stream_if_done(id);
        Ok(())
    }

    pub(super) fn handle_stop_sending(
        &mut self,
        raw_id: u64,
        error_code: u64,
    ) -> Result<(), TransportError> {
        let Some(stream) = self.resolve_stream(raw_id, false, FrameType::STOP_SENDING)? else {
            return Ok(());
        };
        if stream.has_received_stop_sending {
            return Ok(());
        }
        let id = stream.id;
        stream.set_application_error_code(error_code);
        let needs_reset = !stream.is_all_send_data_acknowledged() && !stream.has_sent_reset_stream;
        if needs_reset {
            stream.has_sent_reset_stream = true;
            stream.is_reset_stream_pending = true;
            stream.reset_stream_error_code = error_code;
        }
        stream.is_write_closed = true;
        stream.has_received_stop_sending = true;
        if let Some(send) = stream.send.as_mut() {
            let buffered = send.buffered_bytes();
            send.discard_all();
            self.stream_bytes_buffered -= buffered;
        }
        if needs_reset && let Some(stream) = self.streams.get_mut(&id) {
            enqueue(&mut self.stream_send_queue, stream);
        }
        self.emit(Event::StreamSendingStopped { id, error_code });
        self.close_stream_if_done(id);
        Ok(())
    }

    pub(super) fn handle_stream_data_blocked(
        &mut self,
        raw_id: u64,
        limit: u64,
    ) -> Result<(), TransportError> {
        let frame_type = FrameType::STREAM_DATA_BLOCKED;
        let connection_credit = self.receive_max_offset - self.receive_offset;
        let Some(stream) = self.resolve_stream(raw_id, true, frame_type)? else {
            return Ok(());
        };
        if stream.receive_max_offset < limit {
            return Err(flow_control_error(
                frame_type,
                "STREAM_DATA_BLOCKED exceeds stream flow control",
            ));
        }
        if limit <= stream.receive_last_offset {
            return Ok(());
        }
        if stream.is_read_closed {
            return Err(final_size_error(
                frame_type,
                "STREAM_DATA_BLOCKED beyond final size",
            ));
        }
        let increase = limit - stream.receive_last_offset;
        if connection_credit < increase {
            return Err(flow_control_error(
                frame_type,
                "STREAM_DATA_BLOCKED exceeds connection flow control",
            ));
        }
        stream.receive_last_offset = limit;
        self.receive_offset += increase;
        Ok(())
    }

    pub(super) fn handle_data_blocked(&self, limit: u64) -> Result<(), TransportError> {
        if limit > self.receive_max_offset {
            return Err(flow_control_error(
                FrameType::DATA_BLOCKED,
                "DATA_BLOCKED exceeds flow control limit",
            ));
        }
        Ok(())
    }

    pub(super) fn handle_streams_blocked(
        &self,
        bidirectional: bool,
        limit: u64,
    ) -> Result<(), TransportError> {
        let maximum = if bidirectional {
            self.remote_bidi_max_streams
        } else {
            self.remote_uni_max_streams
        };
        if limit > maximum {
            return Err(TransportError::in_frame(
                TransportErrorCode::FRAME_ENCODING_ERROR,
                FrameType::streams_blocked(bidirectional),
                "STREAMS_BLOCKED exceeds advertised limit",
            ));
        }
        Ok(())
    }

    pub(super) fn handle_max_stream_data(
        &mut self,
        raw_id: u64,
        maximum: u64,
    ) -> Result<(), TransportError> {
        let Some(stream) = self.resolve_stream(raw_id, false, FrameType::MAX_STREAM_DATA)? else {
            return Ok(());
        };
        if stream.send_max_offset >= maximum {
            return Ok(());
        }
        stream.send_max_offset = maximum;
        let id = stream.id;
        if stream.has_pending_send_data()
            && let Some(stream) = self.streams.get_mut(&id)
        {
            enqueue(&mut self.stream_send_queue, stream);
        }
        Ok(())
    }

    pub(super) fn handle_max_data(&mut self, maximum: u64) {
        if self.send_max_offset >= maximum {
            return;
        }
        self.send_max_offset = maximum;
        for stream in self.streams.values_mut() {
            if stream.has_pending_send_data() {
                enqueue(&mut self.stream_send_queue, stream);
            }
        }
    }

    pub(super) fn handle_max_streams(&mut self, bidirectional: bool, maximum: u64) {
        let max_streams = if bidirectional {
            &mut self.local_bidi_max_streams
        } else {
            &mut self.local_uni_max_streams
        };
        if *max_streams >= maximum {
            return;
        }
        *max_streams = maximum;
        self.emit(Event::StreamLimitUpdated {
            bidirectional,
            maximum_streams: maximum,
        });
    }
}
