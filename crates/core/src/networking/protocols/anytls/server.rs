//! Server side of an AnyTLS session after authentication.
use bytes::{BufMut, Bytes, BytesMut};

use super::error;
use super::padding::{DEFAULT, Scheme};
use super::protocol::{
    ALERT, FIN, Frames, HEART_REQUEST, HEART_RESPONSE, PSH, SERVER_SETTINGS, SETTINGS, SYN,
    SYN_ACK, UPDATE_PADDING, append, frame,
};
use crate::{ProxyError, Result};

#[derive(Debug, PartialEq, Eq)]
pub enum AnyTlsEvent {
    Open(u32),
    Data(u32, Bytes),
    Close(u32),
    /// A frame for the client.
    Reply(Bytes),
}

#[derive(Default)]
pub struct AnyTlsServerSession {
    frames: Frames,
    configured: bool,
    /// Clients before version 2 do not know SYNACK.
    acknowledges: bool,
}

impl std::fmt::Debug for AnyTlsServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsServerSession")
            .finish_non_exhaustive()
    }
}

impl AnyTlsServerSession {
    pub fn push(&mut self, data: Bytes) {
        if !data.is_empty() {
            self.frames.push(data);
        }
    }

    pub fn next_event(&mut self) -> Result<Option<AnyTlsEvent>> {
        let violation = |detail: &str| {
            Err(error(ProxyError::ProtocolViolation {
                detail: detail.into(),
            }))
        };
        while let Some((command, id, data)) = self.frames.next() {
            return Ok(Some(match command {
                SYN if !self.configured => return violation("a stream came before the settings"),
                SYN => AnyTlsEvent::Open(id),
                PSH if data.is_empty() => continue,
                PSH => AnyTlsEvent::Data(id, data),
                FIN => AnyTlsEvent::Close(id),
                SETTINGS => {
                    self.configured = true;
                    match self.settings(&data) {
                        Some(reply) => AnyTlsEvent::Reply(reply),
                        None => continue,
                    }
                }
                HEART_REQUEST => AnyTlsEvent::Reply(frame(HEART_RESPONSE, id, &[]).freeze()),
                ALERT => return violation("the client sent an alert"),
                _ => continue,
            }));
        }
        Ok(None)
    }

    fn settings(&mut self, data: &[u8]) -> Option<Bytes> {
        let text = std::str::from_utf8(data).ok()?;
        let value = |name| {
            text.lines()
                .find_map(|line| line.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| value)
        };
        let mut reply = BytesMut::new();
        if value("padding-md5") != Some(&Scheme::default().md5) {
            append(&mut reply, UPDATE_PADDING, 0, DEFAULT.as_bytes());
        }
        if value("v").and_then(|v| v.parse().ok()).unwrap_or(1) >= 2 {
            self.acknowledges = true;
            append(&mut reply, SERVER_SETTINGS, 0, b"v=2");
        }
        (!reply.is_empty()).then(|| reply.freeze())
    }

    /// Reports the result of a connection attempt, if the client understands it.
    pub fn acknowledgement(id: u32, failure: Option<&str>) -> Bytes {
        frame(SYN_ACK, id, failure.unwrap_or_default().as_bytes()).freeze()
    }

    pub fn acknowledges(&self) -> bool {
        self.acknowledges
    }

    /// The header of a frame with stream data. The data must not exceed 65535 bytes.
    pub fn data_header(id: u32, length: u16) -> [u8; 7] {
        let mut header = [PSH, 0, 0, 0, 0, 0, 0];
        (&mut header[1..]).put_u32(id);
        (&mut header[5..]).put_u16(length);
        header
    }

    pub fn finish(id: u32) -> Bytes {
        frame(FIN, id, &[]).freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::super::protocol::{WASTE, frame};
    use super::*;

    #[test]
    fn settings_come_first_and_select_the_replies() {
        let mut session = AnyTlsServerSession::default();
        session.push(frame(SYN, 1, &[]).freeze());
        assert!(session.next_event().is_err());

        let md5 = Scheme::default().md5;
        for (settings, reply) in [
            (format!("v=2\nclient=x\npadding-md5={md5}"), 1),
            ("v=2\npadding-md5=0".into(), 2),
            (format!("v=1\npadding-md5={md5}"), 0),
        ] {
            let mut session = AnyTlsServerSession::default();
            let mut wire = frame(WASTE, 0, &[0; 30]);
            append(&mut wire, SETTINGS, 0, settings.as_bytes());
            append(&mut wire, SYN, 1, &[]);
            append(&mut wire, PSH, 1, b"data");
            append(&mut wire, HEART_REQUEST, 0, &[]);
            append(&mut wire, FIN, 1, &[]);
            for chunk in wire.freeze().chunks(5) {
                session.push(Bytes::copy_from_slice(chunk));
            }
            let mut events = Vec::new();
            while let Some(event) = session.next_event().unwrap() {
                events.push(event);
            }
            if reply != 0 {
                let AnyTlsEvent::Reply(data) = events.remove(0) else {
                    panic!()
                };
                let mut frames = Frames::default();
                frames.push(data);
                let mut kinds = Vec::new();
                while let Some((kind, ..)) = frames.next() {
                    kinds.push(kind);
                }
                assert_eq!(
                    kinds,
                    if reply == 1 {
                        vec![SERVER_SETTINGS]
                    } else {
                        vec![UPDATE_PADDING, SERVER_SETTINGS]
                    }
                );
            }
            assert_eq!(session.acknowledges(), reply != 0);
            assert_eq!(events.remove(0), AnyTlsEvent::Open(1));
            let mut data = Vec::new();
            while let AnyTlsEvent::Data(1, bytes) = &events[0] {
                data.extend_from_slice(bytes);
                events.remove(0);
            }
            assert_eq!(data, b"data");
            assert!(matches!(
                events[..],
                [AnyTlsEvent::Reply(_), AnyTlsEvent::Close(1)]
            ));
        }
    }
}
