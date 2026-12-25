use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bytes::{Buf, Bytes, BytesMut};

use super::key_derivation::{
    IV_LEN, Tls13CipherSuite, export_keying_material, next_traffic_secret, record_nonce,
    traffic_keys,
};
use super::tls12_key_derivation::Tls12CipherSuite;
use super::tls12_record::Tls12Direction;
use crate::crypto::aead::{Aead, TAG_LEN};
use crate::models::TlsVersion;
use crate::networking::transport::{ByteTransport, MAX_RECEIVE_LEN, TcpDirection, TcpTransport};
use crate::{AnywhereError, Error, RealityError, Result, TlsError, TlsRecordError};

pub(super) const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(super) const CONTENT_ALERT: u8 = 0x15;
pub(super) const CONTENT_HANDSHAKE: u8 = 0x16;
pub(super) const CONTENT_APPLICATION_DATA: u8 = 0x17;
pub(super) const RECORD_HEADER_LEN: usize = 5;
pub(super) const MAX_RECORD_PLAINTEXT: usize = 16384;
const MAX_POST_HANDSHAKE: usize = 128 * 1024;
const MAX_RECORD_CIPHERTEXT: usize = MAX_RECORD_PLAINTEXT + 256;
pub(super) const HANDSHAKE_KEY_UPDATE: u8 = 0x18;
pub(super) const ALERT_CLOSE_NOTIFY: u8 = 0;

pub(super) fn record_error(failure: TlsRecordError) -> Error {
    AnywhereError::Tls(TlsError::Record(failure)).into()
}

pub(super) struct Direction {
    suite: Tls13CipherSuite,
    aead: Aead,
    iv: [u8; IV_LEN],
    secret: Vec<u8>,
    sequence: u64,
}

impl Direction {
    pub(super) fn new(suite: Tls13CipherSuite, traffic_secret: Vec<u8>) -> Result<Self> {
        let keys = traffic_keys(suite, &traffic_secret);
        let aead = Aead::new(suite.aead(), &keys.key)
            .map_err(|_| record_error(TlsRecordError::EncryptionFailed))?;
        Ok(Self {
            suite,
            aead,
            iv: keys.iv,
            secret: traffic_secret,
            sequence: 0,
        })
    }

    pub(super) fn rekey(&mut self) -> Result<()> {
        *self = Self::new(self.suite, next_traffic_secret(self.suite, &self.secret))?;
        Ok(())
    }

    pub(super) fn seal(
        &mut self,
        content: &[u8],
        content_type: u8,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let start = output.len();
        output.extend_from_slice(&[0; RECORD_HEADER_LEN]);
        output.extend_from_slice(content);
        output.extend_from_slice(&[0; 1 + TAG_LEN]);
        self.seal_record(&mut output[start..], content_type)
    }

    /// Seals content into a record of a certain length, header and tag included.
    pub(super) fn seal_padded(
        &mut self,
        content: &[u8],
        content_type: u8,
        length: usize,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        if length < RECORD_HEADER_LEN + content.len() + 1 + TAG_LEN {
            return Err(record_error(TlsRecordError::EncryptionFailed));
        }
        let start = output.len();
        output.extend_from_slice(&[0; RECORD_HEADER_LEN]);
        output.extend_from_slice(content);
        output.push(content_type);
        output.resize(start + length, 0);
        self.protect(&mut output[start..])
    }

    /// Completes a record around the content between its header and trailer.
    pub(super) fn seal_record(&mut self, record: &mut [u8], content_type: u8) -> Result<()> {
        if let Some(kind) = record.iter_mut().rev().nth(TAG_LEN) {
            *kind = content_type;
        }
        self.protect(record)
    }

    fn protect(&mut self, record: &mut [u8]) -> Result<()> {
        let (header, sealed) = record.split_at_mut(RECORD_HEADER_LEN);
        let sealed_len = sealed.len() as u16;
        header[..3].copy_from_slice(&[CONTENT_APPLICATION_DATA, 0x03, 0x03]);
        header[3..].copy_from_slice(&sealed_len.to_be_bytes());
        let (plaintext, tag) = sealed
            .split_last_chunk_mut::<TAG_LEN>()
            .ok_or_else(|| record_error(TlsRecordError::EncryptionFailed))?;
        self.aead
            .seal_in_place(
                &record_nonce(&self.iv, self.sequence),
                header,
                plaintext,
                tag,
            )
            .map_err(|_| record_error(TlsRecordError::EncryptionFailed))?;
        self.sequence += 1;
        Ok(())
    }

    pub(super) fn open(&mut self, header: &[u8], sealed: &mut BytesMut) -> Result<u8> {
        if sealed.len() < TAG_LEN + 1 {
            return Err(record_error(TlsRecordError::CiphertextTooShort));
        }
        let length = sealed.len() - TAG_LEN;
        let (plaintext, tag) = sealed.split_at_mut(length);
        self.aead
            .open_in_place(
                &record_nonce(&self.iv, self.sequence),
                header,
                plaintext,
                tag,
            )
            .map_err(|_| record_error(TlsRecordError::AuthenticationFailed))?;
        self.sequence += 1;
        let end = plaintext
            .iter()
            .rposition(|&byte| byte != 0)
            .ok_or_else(|| record_error(TlsRecordError::MissingContentType))?;
        let content_type = plaintext[end];
        sealed.truncate(end);
        Ok(content_type)
    }
}

enum Protection {
    Tls13(Direction),
    Tls12(Tls12Direction),
}

impl Protection {
    fn seal(&mut self, content: &[u8], content_type: u8, output: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Tls13(direction) => direction.seal(content, content_type, output),
            Self::Tls12(direction) => direction.seal(content, content_type, output),
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Tls13(_) => RECORD_HEADER_LEN + 1 + TAG_LEN,
            Self::Tls12(direction) => direction.overhead(),
        }
    }

    fn open(&mut self, header: &[u8], body: &mut BytesMut) -> Result<Option<u8>> {
        let content_type = header[0];
        match (self, content_type) {
            (Self::Tls13(_), CONTENT_CHANGE_CIPHER_SPEC) => Ok(None),
            (Self::Tls13(direction), CONTENT_APPLICATION_DATA) => {
                direction.open(header, body).map(Some)
            }
            (Self::Tls13(_), CONTENT_ALERT) => Ok(Some(CONTENT_ALERT)),
            (
                Self::Tls12(direction),
                CONTENT_APPLICATION_DATA | CONTENT_ALERT | CONTENT_HANDSHAKE,
            ) => {
                direction.open(header, body)?;
                Ok(Some(content_type))
            }
            (_, other) => Err(record_error(TlsRecordError::Malformed {
                detail: format!("unexpected content type {other}"),
            })),
        }
    }
}

#[derive(Clone, Copy)]
enum Suite {
    Tls13(Tls13CipherSuite),
    Tls12(Tls12CipherSuite),
}

pub(super) struct Ingress {
    protection: Protection,
    pub(super) buffer: BytesMut,
    post_handshake: Vec<u8>,
    pub(super) closed: bool,
    failure: Option<Error>,
}

pub(super) enum Progress {
    Data(Bytes),
    NeedMore(usize),
    Closed,
}

impl Ingress {
    pub(super) fn tls13(direction: Direction, received: BytesMut) -> Self {
        Self::new(Protection::Tls13(direction), received)
    }

    fn new(protection: Protection, buffer: BytesMut) -> Self {
        Self {
            protection,
            buffer,
            post_handshake: Vec::new(),
            closed: false,
            failure: None,
        }
    }

    pub(super) fn process(&mut self, key_update_requested: &AtomicBool) -> Result<Progress> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        let progress = self.advance(key_update_requested);
        if let Err(failure) = &progress {
            self.failure = Some(failure.clone());
        }
        progress
    }

    fn advance(&mut self, key_update_requested: &AtomicBool) -> Result<Progress> {
        while !self.closed {
            let Some(&header) = self.buffer.first_chunk::<RECORD_HEADER_LEN>() else {
                return Ok(Progress::NeedMore(RECORD_HEADER_LEN));
            };
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if length > MAX_RECORD_CIPHERTEXT {
                return Err(record_error(TlsRecordError::Malformed {
                    detail: format!("record overflow ({length} bytes)"),
                }));
            }
            let total = RECORD_HEADER_LEN + length;
            if self.buffer.len() < total {
                return Ok(Progress::NeedMore(total));
            }
            let mut body = self.buffer.split_to(total);
            body.advance(RECORD_HEADER_LEN);
            match self.protection.open(&header, &mut body)? {
                None => {}
                Some(CONTENT_APPLICATION_DATA) => {
                    // Vision can switch to direct copy here. Do not decrypt the next bytes speculatively.
                    if !body.is_empty() {
                        return Ok(Progress::Data(body.freeze()));
                    }
                }
                Some(CONTENT_HANDSHAKE) => {
                    self.post_handshake.extend_from_slice(&body);
                    self.handle_post_handshake(key_update_requested)?;
                    if self.post_handshake.len() > MAX_POST_HANDSHAKE {
                        return Err(record_error(TlsRecordError::Malformed {
                            detail: "oversize handshake message".into(),
                        }));
                    }
                }
                Some(CONTENT_ALERT) => self.handle_alert(&body)?,
                Some(other) => {
                    return Err(record_error(TlsRecordError::Malformed {
                        detail: format!("unexpected inner content type {other}"),
                    }));
                }
            }
        }
        Ok(Progress::Closed)
    }

    fn handle_alert(&mut self, alert: &[u8]) -> Result<()> {
        let &[level, code] = alert else {
            return Err(AnywhereError::Tls(TlsError::UnexpectedAlert).into());
        };
        if code == ALERT_CLOSE_NOTIFY {
            self.closed = true;
            return Ok(());
        }
        Err(AnywhereError::Tls(TlsError::Alert { level, code }).into())
    }

    fn handle_post_handshake(&mut self, key_update_requested: &AtomicBool) -> Result<()> {
        let Protection::Tls13(direction) = &mut self.protection else {
            self.post_handshake.clear();
            return Ok(());
        };
        let mut offset = 0;
        while let Some(header) = self.post_handshake.get(offset..offset + 4) {
            let length =
                usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
            let Some(body) = self.post_handshake.get(offset + 4..offset + 4 + length) else {
                break;
            };
            if header[0] == HANDSHAKE_KEY_UPDATE {
                let requested = body.first() == Some(&1);
                direction.rekey()?;
                if requested {
                    key_update_requested.store(true, Ordering::SeqCst);
                }
            }
            offset += 4 + length;
        }
        self.post_handshake.drain(..offset);
        Ok(())
    }
}

pub struct TlsRecordConnection<T> {
    transport: T,
    suite: Suite,
    negotiated_alpn: Option<String>,
    exporter_master_secret: Vec<u8>,
    send_turn: tokio::sync::Mutex<()>,
    egress: Mutex<Protection>,
    ingress: tokio::sync::Mutex<Ingress>,
    key_update_requested: AtomicBool,
    reality: bool,
}

impl<T> std::fmt::Debug for TlsRecordConnection<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("TlsRecordConnection");
        match &self.suite {
            Suite::Tls13(suite) => debug.field("suite", suite),
            Suite::Tls12(suite) => debug.field("suite", suite),
        };
        debug
            .field("negotiated_alpn", &self.negotiated_alpn)
            .finish_non_exhaustive()
    }
}

impl<T: ByteTransport> TlsRecordConnection<T> {
    pub(super) fn new(
        transport: T,
        suite: Tls13CipherSuite,
        egress: Direction,
        ingress: Direction,
        exporter_master_secret: Vec<u8>,
        negotiated_alpn: Option<String>,
        received: &[u8],
    ) -> Self {
        Self::assemble(
            transport,
            Suite::Tls13(suite),
            Protection::Tls13(egress),
            Protection::Tls13(ingress),
            exporter_master_secret,
            negotiated_alpn,
            received,
        )
    }

    pub(super) fn new_tls12(
        transport: T,
        suite: Tls12CipherSuite,
        egress: Tls12Direction,
        ingress: Tls12Direction,
        received: &[u8],
    ) -> Self {
        Self::assemble(
            transport,
            Suite::Tls12(suite),
            Protection::Tls12(egress),
            Protection::Tls12(ingress),
            Vec::new(),
            None,
            received,
        )
    }

    fn assemble(
        transport: T,
        suite: Suite,
        egress: Protection,
        ingress: Protection,
        exporter_master_secret: Vec<u8>,
        negotiated_alpn: Option<String>,
        received: &[u8],
    ) -> Self {
        Self {
            transport,
            suite,
            negotiated_alpn,
            exporter_master_secret,
            send_turn: tokio::sync::Mutex::new(()),
            egress: Mutex::new(egress),
            ingress: tokio::sync::Mutex::new(Ingress::new(ingress, BytesMut::from(received))),
            key_update_requested: AtomicBool::new(false),
            reality: false,
        }
    }

    pub(super) fn into_reality(mut self) -> Self {
        self.reality = true;
        self
    }

    fn decryption_error(&self, error: Error) -> Error {
        if self.reality
            && matches!(
                error.root(),
                AnywhereError::Tls(TlsError::Record(TlsRecordError::AuthenticationFailed))
            )
        {
            return AnywhereError::Tls(TlsError::Reality(RealityError::DecryptionFailed)).into();
        }
        error
    }

    pub fn version(&self) -> TlsVersion {
        match self.suite {
            Suite::Tls13(_) => TlsVersion::Tls13,
            Suite::Tls12(_) => TlsVersion::Tls12,
        }
    }

    pub fn is_tls13(&self) -> bool {
        matches!(self.suite, Suite::Tls13(_))
    }

    pub fn negotiated_alpn(&self) -> Option<&str> {
        self.negotiated_alpn.as_deref()
    }

    pub fn export_keying_material(&self, label: &str, context: &[u8], length: usize) -> Vec<u8> {
        let Suite::Tls13(suite) = self.suite else {
            return Vec::new();
        };
        let mut output = vec![0u8; length];
        export_keying_material(
            suite,
            &self.exporter_master_secret,
            label,
            context,
            &mut output,
        );
        output
    }

    pub async fn send_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send(data).await
    }

    pub async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut ingress = self.ingress.lock().await;
        if ingress.buffer.is_empty() {
            if !cfg!(target_os = "linux") {
                return self.transport.receive().await;
            }
            // In direct mode any byte is a valid boundary. Keep the unused tail after short reads.
            if !self
                .transport
                .receive_buffered(&mut ingress.buffer, 1, 0)
                .await?
            {
                return Ok(None);
            }
        }
        Ok(Some(ingress.buffer.split().freeze()))
    }

    fn seal_records(&self, data: &[u8]) -> Result<Bytes> {
        let records = data.len().div_ceil(MAX_RECORD_PLAINTEXT);
        let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
        let mut output = Vec::with_capacity(data.len() + records * egress.overhead());
        for chunk in data.chunks(MAX_RECORD_PLAINTEXT) {
            egress.seal(chunk, CONTENT_APPLICATION_DATA, &mut output)?;
        }
        Ok(Bytes::from(output))
    }

    pub async fn update_keys(&self, request_peer_update: bool) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let record = {
            let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
            let Protection::Tls13(egress) = &mut *egress else {
                return Err(AnywhereError::Tls(TlsError::UnsupportedVersion).into());
            };
            let mut record = Vec::with_capacity(RECORD_HEADER_LEN + 6 + TAG_LEN);
            egress.seal(
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, u8::from(request_peer_update)],
                CONTENT_HANDSHAKE,
                &mut record,
            )?;
            egress.rekey()?;
            record
        };
        self.transport.send(Bytes::from(record)).await
    }

    fn close_notify(&self) -> Option<Vec<u8>> {
        let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
        let mut record = Vec::with_capacity(2 + egress.overhead());
        egress
            .seal(&[1, ALERT_CLOSE_NOTIFY], CONTENT_ALERT, &mut record)
            .ok()
            .map(|()| record)
    }
}

impl<T: ByteTransport> ByteTransport for TlsRecordConnection<T> {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        // A read of the last TLS record can also contain the first direct bytes.
        if direction == TcpDirection::Download && !self.ingress.try_lock().ok()?.buffer.is_empty() {
            return None;
        }
        self.transport.direct_tcp(direction)
    }

    async fn send_direct(&self, data: Bytes) -> Result<()> {
        self.send_raw(data).await
    }

    async fn receive_direct(&self) -> Result<Option<Bytes>> {
        self.receive_raw().await
    }

    fn is_ready(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let _turn = self.send_turn.lock().await;
        let records = self.seal_records(&data)?;
        self.transport.send(records).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        let mut ingress = self.ingress.lock().await;
        loop {
            let progress = ingress
                .process(&self.key_update_requested)
                .map_err(|error| self.decryption_error(error))?;
            if self.key_update_requested.swap(false, Ordering::SeqCst) {
                self.update_keys(false).await?;
            }
            let needed = match progress {
                Progress::Data(data) => return Ok(Some(data)),
                Progress::Closed => return Ok(None),
                Progress::NeedMore(needed) => needed,
            };
            // 128 KiB fits six full records with room to finish a split record.
            // Align full reads with AEAD boundaries to avoid a short read for the seventh.
            let reserve =
                MAX_RECEIVE_LEN - 6 * (MAX_RECORD_PLAINTEXT + ingress.protection.overhead());
            if !self
                .transport
                .receive_buffered(&mut ingress.buffer, needed, reserve)
                .await?
            {
                return Ok(None);
            }
        }
    }

    fn cancel(&self) {
        if let Some(record) = self.close_notify() {
            self.transport.send_now(&record);
        }
        if let Ok(mut ingress) = self.ingress.try_lock() {
            ingress.buffer.clear();
        }
        self.transport.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direction() -> Direction {
        Direction::new(Tls13CipherSuite::Aes128GcmSha256, vec![7; 32]).unwrap()
    }

    fn ingress(wire: &[u8]) -> Ingress {
        Ingress::tls13(direction(), BytesMut::from(wire))
    }

    #[tokio::test]
    async fn direct_copy_waits_for_the_last_record_and_raw_tail() {
        use crate::networking::transport::AnyByteTransport;
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.set_nonblocking(true).unwrap();
        let tcp = TcpTransport::new(
            tokio::net::TcpStream::from_std(socket.into()).unwrap(),
            String::new(),
        );
        let mut wire = Vec::new();
        direction()
            .seal(b"last", CONTENT_APPLICATION_DATA, &mut wire)
            .unwrap();
        wire.extend_from_slice(b"tail");
        let record = AnyByteTransport::new(TlsRecordConnection::new(
            AnyByteTransport::new(tcp),
            Tls13CipherSuite::Aes128GcmSha256,
            direction(),
            direction(),
            Vec::new(),
            None,
            &wire,
        ));
        assert_eq!(record.receive().await.unwrap().unwrap(), &b"last"[..]);
        assert!(record.direct_tcp(TcpDirection::Upload).is_some());
        assert!(record.direct_tcp(TcpDirection::Download).is_none());
        assert_eq!(
            record.receive_direct().await.unwrap().unwrap(),
            &b"tail"[..]
        );
        assert!(record.direct_tcp(TcpDirection::Download).is_some());
    }

    #[test]
    fn tls13_rekey_fragmentation_shared_data_and_close() {
        let mut tx = direction();
        let mut wire = Vec::new();
        tx.seal(&[HANDSHAKE_KEY_UPDATE, 0], CONTENT_HANDSHAKE, &mut wire)
            .unwrap();
        tx.seal(&[0, 1, 1], CONTENT_HANDSHAKE, &mut wire).unwrap();
        tx.rekey().unwrap();
        let start = wire.len() + RECORD_HEADER_LEN;
        tx.seal(
            &[42; MAX_RECORD_PLAINTEXT],
            CONTENT_APPLICATION_DATA,
            &mut wire,
        )
        .unwrap();
        tx.seal(b"next", CONTENT_APPLICATION_DATA, &mut wire)
            .unwrap();
        tx.seal(&[1, ALERT_CLOSE_NOTIFY], CONTENT_ALERT, &mut wire)
            .unwrap();
        let update = AtomicBool::new(false);
        let mut rx = ingress(&wire);
        let base = rx.buffer.as_ptr();
        let Progress::Data(first) = rx.process(&update).unwrap() else {
            panic!()
        };
        assert_eq!(first.as_ptr(), base.wrapping_add(start));
        assert!(update.load(Ordering::Relaxed));
        let Progress::Data(second) = rx.process(&update).unwrap() else {
            panic!()
        };
        assert_eq!(&second[..], b"next");
        assert!(matches!(rx.process(&update).unwrap(), Progress::Closed));
        assert_eq!(&first[..], &[42; MAX_RECORD_PLAINTEXT]);

        let mut rx = ingress(&[]);
        let mut chunks = Vec::new();
        for part in wire.chunks(113) {
            rx.buffer.extend_from_slice(part);
            while let Progress::Data(bytes) = rx.process(&update).unwrap() {
                chunks.push(bytes);
            }
        }
        assert_eq!(chunks, [first, second]);
        assert!(rx.closed);
    }

    #[test]
    fn tls13_leaves_direct_tail_intact_and_latches_authentication_error() {
        let mut wire = Vec::new();
        direction()
            .seal(b"end", CONTENT_APPLICATION_DATA, &mut wire)
            .unwrap();
        let last = wire.len() - 1;
        wire.extend_from_slice(b"raw bytes");
        let update = AtomicBool::new(false);
        let mut rx = ingress(&wire);
        assert!(matches!(rx.process(&update), Ok(Progress::Data(_))));
        assert_eq!(&rx.buffer[..], b"raw bytes");
        wire[last] ^= 1;
        let mut rx = ingress(&wire);
        assert!(rx.process(&update).is_err());
        rx.buffer.clear();
        assert!(rx.process(&update).is_err());
    }

    #[test]
    fn tls12_aead_views_and_cbc_round_trip() {
        for (code, iv_len, offset) in [
            (0xc02f, 4, Some(8)),
            (0xcca8, 12, Some(0)),
            (0xc027, 0, None),
        ] {
            let suite = Tls12CipherSuite::from_code(code).unwrap();
            let new = || {
                Tls12Direction::new(
                    suite,
                    &vec![3; suite.key_len()],
                    &vec![4; iv_len],
                    &vec![5; suite.mac_len()],
                )
                .unwrap()
            };
            let mut tx = new();
            let mut rx = new();
            for data in [&b"one"[..], &b"two"[..]] {
                let mut wire = Vec::new();
                tx.seal(data, CONTENT_APPLICATION_DATA, &mut wire).unwrap();
                let (header, sealed) = wire.split_at(RECORD_HEADER_LEN);
                let mut body = BytesMut::from(sealed);
                let ptr = body.as_ptr();
                rx.open(header, &mut body).unwrap();
                assert_eq!(&body[..], data);
                if let Some(skip) = offset {
                    assert_eq!(body.as_ptr(), ptr.wrapping_add(skip));
                }
            }
        }
    }
}
