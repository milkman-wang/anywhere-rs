use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;

use anywhere_core::networking::transport::note_backlog;
use anywhere_engine::{OutboundPacket, Tunnel};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{read, write};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

use super::{BATCH, Format, WriteStats};

const MAX_PACKET: usize = u16::MAX as usize + 40;

impl Format {
    fn prefix(self) -> usize {
        match self {
            Self::Raw => 0,
            #[cfg(any(target_os = "linux", test))]
            Self::Vnet => super::vnet::LEN,
        }
    }
}

#[allow(
    deprecated,
    reason = "The driver owns a single stable OwnedFd for the entire registration"
)]
pub(super) fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    let flags = fcntl_getfl(&fd)?;
    if !flags.contains(OFlags::RDWR) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN descriptor must be read/write",
        ));
    }
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)?;
    }
    AsyncFd::new(fd)
}

pub(super) struct Ingress {
    buffer: Vec<u8>,
    prefix: usize,
}

impl Ingress {
    pub(super) fn new(format: Format) -> Self {
        let prefix = format.prefix();
        Self {
            buffer: Vec::with_capacity(MAX_PACKET + prefix + (BATCH - 1) * 2048),
            prefix,
        }
    }

    pub(super) fn read_batch(
        &mut self,
        mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
        tunnel: &Tunnel,
    ) -> io::Result<()> {
        self.buffer.clear();
        let mut shared = false;
        let mut ends = [0; BATCH + 1];
        let mut count = 0;
        let max_read = MAX_PACKET + self.prefix;
        while count < BATCH && ends[count] + max_read <= self.buffer.capacity() {
            let offset = ends[count];
            let result = guard.try_io(|fd| {
                read(
                    fd.get_ref(),
                    rustix::buffer::spare_capacity(&mut self.buffer),
                )
                .map_err(Into::into)
            });
            match result {
                Err(_) => break,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN descriptor closed",
                    ));
                }
                Ok(Ok(len)) if len <= self.prefix => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short TUN frame",
                    ));
                }
                Ok(Ok(len)) => {
                    // Accept plain packets and TCP GSO only. A UDP superpacket is not a single datagram.
                    if self.prefix != 0
                        && (self.buffer[offset] & !3 != 0
                            || !matches!(self.buffer[offset + 1], 0 | 1 | 4))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unsupported virtio header, check TUN format and offload settings",
                        ));
                    }
                    shared |= self.prefix != 0 && len >= 32 * 1024;
                    count += 1;
                    ends[count] = offset + len;
                }
            }
        }
        if count == BATCH {
            note_backlog();
        }
        if count != 0 {
            let ranges = ends[..=count]
                .windows(2)
                .map(|pair| pair[0] + self.prefix..pair[1]);
            if shared {
                let next = Vec::with_capacity(self.buffer.capacity());
                tunnel.input_owned_batch(std::mem::replace(&mut self.buffer, next), ranges);
            } else {
                tunnel.input_batch(ranges.map(|range| &self.buffer[range]));
            }
        }
        Ok(())
    }
}

/// Writes what the device accepts now. The lane's writer retries the rest and reports errors.
#[cfg(target_os = "linux")]
pub(super) fn write_now(
    fd: &AsyncFd<OwnedFd>,
    pending: &mut VecDeque<OutboundPacket>,
    stats: &WriteStats,
) {
    let (mut frames, mut chunks, mut bytes) = (0, 0, 0);
    while !pending.is_empty() {
        match fd.try_io(Interest::WRITABLE, |fd| super::vnet::write(fd, pending)) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
            Ok((count, payload)) => {
                if payload != 0 {
                    frames += 1;
                    chunks += count as u64;
                    bytes += payload as u64;
                }
                pending.drain(..count);
            }
        }
    }
    stats.add(frames, chunks, bytes);
}

pub(super) fn write_batch(
    mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
    pending: &mut VecDeque<OutboundPacket>,
    format: Format,
    stats: &WriteStats,
) -> io::Result<()> {
    let (mut frames, mut chunks, mut bytes) = (0, 0, 0);
    while let Some(packet) = pending.front() {
        match guard.try_io(|fd| match format {
            Format::Raw => {
                if write(fd.get_ref(), packet.as_bytes())? != packet.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short TUN packet write",
                    ));
                }
                Ok((1, 0))
            }
            #[cfg(any(target_os = "linux", test))]
            Format::Vnet => super::vnet::write(fd.get_ref(), pending),
        }) {
            Err(_) => break,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e),
            Ok(Ok((count, payload))) => {
                if payload != 0 {
                    frames += 1;
                    chunks += count as u64;
                    bytes += payload as u64;
                }
                pending.drain(..count);
            }
        }
    }
    stats.add(frames, chunks, bytes);
    Ok(())
}
