use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use anywhere_core::networking::transport::note_backlog;
use anywhere_engine::{OutboundPacket, Tunnel};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{read, write};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

pub(super) const BATCH: usize = 32;
const MAX_PACKET: usize = u16::MAX as usize + 40;

#[derive(Clone, Copy, Default)]
pub(super) enum Format {
    #[default]
    Raw,
    #[cfg(any(target_os = "linux", test))]
    Vnet,
}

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
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "TUN 帧过短"));
                }
                Ok(Ok(len)) => {
                    // 只接受普通包和 TCP GSO。UDP 分段帧不能作为一个数据报投递。
                    if self.prefix != 0
                        && (self.buffer[offset] & !3 != 0
                            || !matches!(self.buffer[offset + 1], 0 | 1 | 4))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "不支持的 virtio 头，请检查 TUN 格式和卸载选项",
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

// 每个槽恰有一个写任务。批末发布，采样无需锁住输出队列。
#[derive(Debug, Default)]
#[repr(align(64))]
pub(super) struct WriteStats {
    pub frames: AtomicU64,
    pub chunks: AtomicU64,
    pub bytes: AtomicU64,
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
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "TUN 包写入不完整"));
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
    if frames != 0 {
        for (counter, delta) in [
            (&stats.frames, frames),
            (&stats.chunks, chunks),
            (&stats.bytes, bytes),
        ] {
            counter.store(counter.load(Relaxed) + delta, Relaxed);
        }
    }
    Ok(())
}
