//! Accepted sockets that carry an encrypted stream.
use std::io::{self, IoSlice, IoSliceMut};
use std::time::Duration;

use anywhere_core::networking::protocols::server::{StreamReader, StreamWriter, TlsStreamWriter};
use anywhere_core::networking::protocols::shadowsocks::ShadowsocksServerWriter;
use anywhere_core::networking::protocols::tls::{TLS_PAYLOAD_LEN, TLS_RECORD_LEN};
use anywhere_core::networking::transport::TcpDirection;
use bytes::{BufMut, Bytes, BytesMut};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

// Records may hold 64 KiB. This size still fits in one GSO frame with its header.
const RECORD: usize = 60 * 1024;
const OVERHEAD: usize = 128;
const MAX_SLICES: usize = 16;
const TLS_RECORDS: usize = 4;
const TLS_HEADER: usize = 5;
/// A buffer survives short gaps, because a new one costs more than the read it serves.
const IDLE: Duration = Duration::from_secs(1);

fn invalid<E>(_: E) -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Each direction has its own lock and one user, so neither waits for the other.
pub(crate) struct Sealed {
    reader: Mutex<StreamReader>,
    writer: Mutex<StreamWriter>,
}

impl Sealed {
    pub fn new(reader: StreamReader, writer: StreamWriter) -> Self {
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }
    }

    /// Cancellation keeps received data in the reader.
    pub async fn receive(&self, stream: &TcpStream) -> io::Result<Option<Bytes>> {
        receive(stream, &mut *self.reader.lock().await).await
    }

    pub async fn write(&self, stream: &TcpStream, data: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        let writer = match &mut *writer {
            StreamWriter::Shadowsocks(writer) => writer,
            StreamWriter::Tls(writer) => {
                let mut output = Vec::with_capacity(data.len() + 1024);
                writer.append(data, &mut output).map_err(invalid)?;
                writer.flush(&mut output).map_err(invalid)?;
                return crate::copy::write(stream, &output).await;
            }
        };
        let mut record = BytesMut::with_capacity(data.len().min(RECORD) + OVERHEAD);
        for chunk in data.chunks(RECORD) {
            record.clear();
            record.resize(writer.prefix_len(), 0);
            record.extend_from_slice(chunk);
            writer.seal(&mut record).map_err(invalid)?;
            crate::copy::write(stream, &record).await?;
        }
        Ok(())
    }

    /// Ends the encrypted stream. The caller then shuts down the socket.
    pub async fn finish(&self, stream: &TcpStream) -> io::Result<()> {
        if let StreamWriter::Tls(writer) = &mut *self.writer.lock().await {
            let mut output = Vec::new();
            writer.close(&mut output).map_err(invalid)?;
            crate::copy::write(stream, &output).await?;
        }
        Ok(())
    }

    pub async fn copy(
        &self,
        direction: TcpDirection,
        source: &TcpStream,
        destination: &TcpStream,
        progress: impl FnMut(usize, bool),
    ) -> io::Result<()> {
        match direction {
            TcpDirection::Upload => self.decrypt(source, destination, progress).await,
            TcpDirection::Download => match &mut *self.writer.lock().await {
                StreamWriter::Shadowsocks(writer) => {
                    encrypt(writer, source, destination, progress).await
                }
                StreamWriter::Tls(writer) => {
                    encrypt_tls(writer, source, destination, progress).await
                }
            },
        }
    }

    async fn decrypt(
        &self,
        source: &TcpStream,
        destination: &TcpStream,
        mut progress: impl FnMut(usize, bool),
    ) -> io::Result<()> {
        let mut reader = self.reader.lock().await;
        let mut payloads = Vec::with_capacity(MAX_SLICES);
        loop {
            while payloads.len() < MAX_SLICES
                && let Some(data) = reader.next_payload().map_err(invalid)?
            {
                payloads.push(data);
            }
            if payloads.is_empty() {
                if reader.direct() {
                    return crate::copy::copy(source, destination, progress).await;
                }
                if !fill(source, &mut reader).await? {
                    return Ok(());
                }
                continue;
            }
            write_all(destination, &payloads).await?;
            progress(payloads.iter().map(Bytes::len).sum(), false);
            // Release the slices so the reader can reuse its buffer.
            payloads.clear();
        }
    }
}

async fn encrypt(
    writer: &mut ShadowsocksServerWriter,
    source: &TcpStream,
    destination: &TcpStream,
    mut progress: impl FnMut(usize, bool),
) -> io::Result<()> {
    let mut record = BytesMut::new();
    loop {
        source.readable().await?;
        let prefix = writer.prefix_len();
        record.clear();
        record.reserve(RECORD + OVERHEAD);
        record.resize(prefix, 0);
        match source.try_read_buf(&mut (&mut record).limit(RECORD)) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                writer.seal(&mut record).map_err(invalid)?;
                crate::copy::write(destination, &record).await?;
                progress(n, false);
            }
            // Idle connections should not hold a buffer.
            Err(e) if retry(&e) => record = BytesMut::new(),
            Err(e) => return Err(e),
        }
    }
}

async fn encrypt_tls(
    writer: &mut TlsStreamWriter,
    source: &TcpStream,
    destination: &TcpStream,
    mut progress: impl FnMut(usize, bool),
) -> io::Result<()> {
    // Payload is read to its final place, so a batch needs one read and one write.
    let mut records = Vec::new();
    let mut output = Vec::new();
    loop {
        if writer.direct() {
            return crate::copy::copy(source, destination, progress).await;
        }
        if !records.is_empty() && timeout(IDLE, source.readable()).await.is_err() {
            records = Vec::new();
        }
        source.readable().await?;
        if records.is_empty() {
            records = vec![0; TLS_RECORDS * TLS_RECORD_LEN];
        }
        output.clear();
        let Some(sealer) = writer.records() else {
            let limit = records.len().min(RECORD);
            match source.try_read(&mut records[..limit]) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    writer.append(&records[..n], &mut output).map_err(invalid)?;
                    writer.flush(&mut output).map_err(invalid)?;
                    crate::copy::write(destination, &output).await?;
                    progress(n, false);
                }
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
            continue;
        };
        let result = {
            let mut chunks = records.as_chunks_mut::<TLS_RECORD_LEN>().0.iter_mut();
            let mut slices: [_; TLS_RECORDS] = std::array::from_fn(|_| {
                let record = chunks.next().expect("one chunk per record");
                IoSliceMut::new(&mut record[TLS_HEADER..TLS_HEADER + TLS_PAYLOAD_LEN])
            });
            source.try_read_vectored(&mut slices)
        };
        match result {
            Ok(0) => return Ok(()),
            Ok(n) => {
                sealer.answer_key_update(&mut output).map_err(invalid)?;
                if !output.is_empty() {
                    crate::copy::write(destination, &output).await?;
                }
                let mut remaining = n;
                let mut end = 0;
                while remaining != 0 {
                    let length = remaining.min(TLS_PAYLOAD_LEN);
                    let start = end;
                    end += TLS_RECORD_LEN - TLS_PAYLOAD_LEN + length;
                    sealer
                        .seal_record(&mut records[start..end])
                        .map_err(invalid)?;
                    remaining -= length;
                }
                crate::copy::write(destination, &records[..end]).await?;
                progress(n, false);
            }
            Err(e) if retry(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Reads one payload. Cancellation keeps received data in the reader.
pub async fn receive(stream: &TcpStream, reader: &mut StreamReader) -> io::Result<Option<Bytes>> {
    loop {
        if let Some(data) = reader.next_payload().map_err(invalid)? {
            return Ok(Some(data));
        }
        if !fill(stream, reader).await? {
            return Ok(None);
        }
    }
}

async fn fill(stream: &TcpStream, reader: &mut StreamReader) -> io::Result<bool> {
    if reader.closed() {
        reader.release();
        return Ok(false);
    }
    loop {
        stream.readable().await?;
        let (buffer, limit) = reader.reserve();
        match stream.try_read_buf(&mut buffer.limit(limit)) {
            Ok(0) if reader.at_boundary() => {
                // The other direction may stay open for long.
                reader.release();
                return Ok(false);
            }
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => return Ok(true),
            Err(e) if retry(&e) => reader.release(),
            Err(e) => return Err(e),
        }
    }
}

async fn write_all(stream: &TcpStream, payloads: &[Bytes]) -> io::Result<()> {
    let mut slices = [IoSlice::new(&[]); MAX_SLICES];
    for (slice, data) in slices.iter_mut().zip(payloads) {
        *slice = IoSlice::new(data);
    }
    let mut slices = &mut slices[..payloads.len()];
    while !slices.is_empty() {
        stream.writable().await?;
        match stream.try_write_vectored(slices) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => IoSlice::advance_slices(&mut slices, n),
            Err(e) if retry(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
