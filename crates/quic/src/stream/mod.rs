mod id;
mod receive_buffer;
mod send_buffer;

pub use id::StreamId;
pub(crate) use receive_buffer::ReceiveBuffer;
pub(crate) use send_buffer::{Segment, SendBuffer};

use crate::time::{self, Nanos};

pub(crate) const MAX_STREAM_COUNT: u64 = 1 << 60;

const WINDOW_UPDATE_FRACTION: u64 = 4;

pub(crate) fn is_window_update_due(window: u64, unsent_maximum: u64, sent_maximum: u64) -> bool {
    window < WINDOW_UPDATE_FRACTION.saturating_mul(unsent_maximum - sent_maximum)
}

#[derive(Debug)]
pub(crate) struct Stream {
    pub(crate) id: StreamId,
    pub(crate) is_local: bool,
    pub(crate) send: Option<SendBuffer>,
    pub(crate) receive: Option<ReceiveBuffer>,

    pub(crate) send_max_offset: u64,
    pub(crate) send_last_blocked_offset: u64,

    pub(crate) receive_max_offset: u64,
    pub(crate) receive_unsent_max_offset: u64,
    pub(crate) receive_window: u64,
    pub(crate) receive_last_offset: u64,
    pub(crate) last_max_stream_data_sent_at: Nanos,

    pub(crate) is_read_closed: bool,
    pub(crate) is_write_closed: bool,
    pub(crate) has_sent_reset_stream: bool,
    pub(crate) is_reset_stream_acknowledged: bool,
    pub(crate) has_received_reset_stream: bool,
    pub(crate) has_sent_stop_sending: bool,
    pub(crate) has_received_stop_sending: bool,
    pub(crate) is_reset_stream_pending: bool,
    pub(crate) is_stop_sending_pending: bool,
    pub(crate) reset_stream_error_code: u64,
    pub(crate) stop_sending_error_code: u64,
    pub(crate) application_error_code: Option<u64>,
    pub(crate) is_queued: bool,
    pub(crate) wants_writable_event: bool,
}

impl Stream {
    pub(crate) fn new(
        id: StreamId,
        is_local: bool,
        send_max_offset: u64,
        receive_max_offset: u64,
    ) -> Self {
        let can_send = id.is_bidirectional() || is_local;
        let can_receive = id.is_bidirectional() || !is_local;
        Self {
            id,
            is_local,
            send: can_send.then(SendBuffer::default),
            receive: can_receive.then(ReceiveBuffer::default),
            send_max_offset,
            send_last_blocked_offset: u64::MAX,
            receive_max_offset,
            receive_unsent_max_offset: receive_max_offset,
            receive_window: receive_max_offset,
            receive_last_offset: 0,
            last_max_stream_data_sent_at: time::NEVER,
            is_read_closed: !can_receive,
            is_write_closed: !can_send,
            has_sent_reset_stream: false,
            is_reset_stream_acknowledged: false,
            has_received_reset_stream: false,
            has_sent_stop_sending: false,
            has_received_stop_sending: false,
            is_reset_stream_pending: false,
            is_stop_sending_pending: false,
            reset_stream_error_code: 0,
            stop_sending_error_code: 0,
            application_error_code: None,
            is_queued: false,
            wants_writable_event: false,
        }
    }

    pub(crate) fn receive_offset(&self) -> u64 {
        self.receive.as_ref().map_or(0, ReceiveBuffer::read_offset)
    }

    /// A reset discards the data. From then on, only its own acknowledgement counts.
    pub(crate) fn is_all_send_data_acknowledged(&self) -> bool {
        !self.has_sent_reset_stream
            && self
                .send
                .as_ref()
                .is_none_or(SendBuffer::is_all_acknowledged)
    }

    pub(crate) fn has_read_everything(&self) -> bool {
        self.is_read_closed && self.receive_offset() == self.receive_last_offset
    }

    fn is_receive_complete(&self) -> bool {
        self.is_read_closed
            && (self.has_received_reset_stream || self.receive_offset() == self.receive_last_offset)
    }

    fn is_send_complete(&self) -> bool {
        (self.has_sent_reset_stream && self.is_reset_stream_acknowledged)
            || self.is_all_send_data_acknowledged()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.is_read_closed
            && self.is_write_closed
            && self.is_receive_complete()
            && self.is_send_complete()
    }

    pub(crate) fn has_pending_send_data(&self) -> bool {
        !self.has_sent_reset_stream && self.send.as_ref().is_some_and(SendBuffer::has_pending_data)
    }

    pub(crate) fn has_pending_frames(&self) -> bool {
        self.is_reset_stream_pending
            || self.is_stop_sending_pending
            || self.has_pending_send_data()
            || self.should_send_stream_data_blocked()
            || self.should_send_max_stream_data()
    }

    pub(crate) fn should_send_stream_data_blocked(&self) -> bool {
        match &self.send {
            Some(send) if !self.is_write_closed && !self.has_sent_reset_stream => {
                send.sent_offset() == self.send_max_offset
                    && send.end_offset() > send.sent_offset()
                    && self.send_last_blocked_offset != self.send_max_offset
            }
            _ => false,
        }
    }

    pub(crate) fn should_send_max_stream_data(&self) -> bool {
        self.receive.is_some()
            && !self.is_read_closed
            && !self.has_sent_stop_sending
            && is_window_update_due(
                self.receive_window,
                self.receive_unsent_max_offset,
                self.receive_max_offset,
            )
    }

    pub(crate) fn set_application_error_code(&mut self, code: u64) {
        self.application_error_code.get_or_insert(code);
    }
}
