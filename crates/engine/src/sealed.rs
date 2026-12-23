//! Accepted sockets that carry an encrypted Shadowsocks stream.
use std::io::{self, IoSlice};

use anywhere_core::networking::protocols::shadowsocks::{
    ShadowsocksServerReader, ShadowsocksServerWriter,
};
use anywhere_core::networking::transport::TcpDirection;
use bytes::{BufMut, Bytes, BytesMut};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

// Records may hold 64 KiB. This size still fits in one GSO frame with its header.
const RECORD: usize = 60 * 1024;
const OVERHEAD: usize = 128;
const MAX_SLICES: usize = 16;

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
    reader: Mutex<ShadowsocksServerReader>,
    writer: Mutex<ShadowsocksServerWriter>,
}

impl Sealed {
    pub fn new(reader: ShadowsocksServerReader, writer: ShadowsocksServerWriter) -> Self {
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }
    }

    /// Cancellation keeps received data in the reader.
    pub async fn receive(&self, stream: &TcpStream) -> io::Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        loop {
            if let Some(data) = reader.next_payload().map_err(invalid)? {
                return Ok(Some(data));
            }
            if !fill(stream, &mut reader).await? {
                return Ok(None);
            }
        }
    }

    pub async fn write(&self, stream: &TcpStream, data: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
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

    pub async fn copy(
        &self,
        direction: TcpDirection,
        source: &TcpStream,
        destination: &TcpStream,
        progress: impl FnMut(usize, bool),
    ) -> io::Result<()> {
        match direction {
            TcpDirection::Upload => self.decrypt(source, destination, progress).await,
            TcpDirection::Download => self.encrypt(source, destination, progress).await,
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

    async fn encrypt(
        &self,
        source: &TcpStream,
        destination: &TcpStream,
        mut progress: impl FnMut(usize, bool),
    ) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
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
}

async fn fill(stream: &TcpStream, reader: &mut ShadowsocksServerReader) -> io::Result<bool> {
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
