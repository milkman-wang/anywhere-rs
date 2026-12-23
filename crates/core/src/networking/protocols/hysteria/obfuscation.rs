use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use blake2::{Blake2b, Digest, digest::consts::U32};
use bytes::{BufMut, Bytes, BytesMut};

use super::protocol::Reassembly;
use super::{HysteriaObfuscation, invalid};
use crate::Result;
use crate::crypto::random;
use crate::networking::protocols::quic::PacketCodec;
use crate::networking::transport::DatagramTransport;

const SALT_LEN: usize = 8;
const GECKO_HEADER: usize = 5;

pub(super) struct Obfuscated<T> {
    transport: T,
    codec: Codec,
}

impl<T: DatagramTransport> Obfuscated<T> {
    pub fn new(transport: T, config: &HysteriaObfuscation) -> Result<Self> {
        let codec = Codec::new(config).inspect_err(|_| transport.cancel())?;
        Ok(Self { transport, codec })
    }
}

pub(super) fn codec(config: &HysteriaObfuscation) -> Result<Arc<dyn PacketCodec>> {
    Ok(Arc::new(Codec::new(config)?))
}

impl PacketCodec for Codec {
    fn seal(&self, packet: Bytes, sealed: &mut Vec<Bytes>) -> Result<()> {
        if let Some(gecko) = &self.gecko
            && packet.first().is_some_and(|byte| byte & 0x80 != 0)
        {
            sealed.extend(
                gecko
                    .fragment(&packet)
                    .iter()
                    .map(|fragment| Codec::seal(self, fragment)),
            );
        } else {
            sealed.push(Codec::seal(self, &packet));
        }
        Ok(())
    }

    fn open(&self, packet: Bytes) -> Result<Option<Bytes>> {
        Ok(Codec::open(self, packet, None))
    }

    fn open_from(&self, source: SocketAddr, packet: Bytes) -> Result<Option<Bytes>> {
        Ok(Codec::open(self, packet, Some(source)))
    }
}

impl<T: DatagramTransport> DatagramTransport for Obfuscated<T> {
    fn is_ready(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        if let Some(gecko) = &self.codec.gecko
            && data.first().is_some_and(|byte| byte & 0x80 != 0)
        {
            for packet in gecko.fragment(&data) {
                self.transport.send(self.codec.seal(&packet)).await?;
            }
            Ok(())
        } else {
            self.transport.send(self.codec.seal(&data)).await
        }
    }

    async fn receive(&self) -> Result<Bytes> {
        loop {
            tokio::task::consume_budget().await;
            if let Some(packet) = self.codec.open(self.transport.receive().await?, None) {
                return Ok(packet);
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}

struct Codec {
    hash: Blake2b<U32>,
    gecko: Option<Gecko>,
}

impl Codec {
    fn new(config: &HysteriaObfuscation) -> Result<Self> {
        if config.password().is_empty() {
            return Err(invalid("empty obfuscation password"));
        }
        let gecko = match config {
            HysteriaObfuscation::Salamander { .. } => None,
            HysteriaObfuscation::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => {
                let (min, max) = HysteriaObfuscation::normalized_gecko_sizes(
                    Some(*min_packet_size),
                    Some(*max_packet_size),
                );
                Some(Gecko {
                    min: min as usize,
                    max: max as usize,
                    id: AtomicU8::new(1),
                    fragments: Mutex::new(Reassembly::new(64, Duration::from_secs(8))),
                })
            }
        };
        Ok(Self {
            hash: Blake2b::new().chain_update(config.password().as_bytes()),
            gecko,
        })
    }

    fn mask(&self, packet: &mut [u8]) {
        let (salt, payload) = packet.split_at_mut(SALT_LEN);
        let key = self.hash.clone().chain_update(salt).finalize();
        for chunk in payload.chunks_mut(key.len()) {
            for (byte, mask) in chunk.iter_mut().zip(&key) {
                *byte ^= mask;
            }
        }
    }

    fn seal(&self, data: &[u8]) -> Bytes {
        let mut packet = BytesMut::with_capacity(SALT_LEN + data.len());
        packet.extend_from_slice(&random::array::<SALT_LEN>());
        packet.extend_from_slice(data);
        self.mask(&mut packet);
        packet.freeze()
    }

    fn open(&self, data: Bytes, source: Option<SocketAddr>) -> Option<Bytes> {
        if data.len() <= SALT_LEN {
            return None;
        }
        let mut packet = BytesMut::from(data);
        self.mask(&mut packet);
        let data = packet.freeze().slice(SALT_LEN..);
        if let Some(gecko) = &self.gecko
            && data[0] & 0x80 != 0
        {
            gecko.accept(data, source)
        } else {
            Some(data)
        }
    }
}

struct Gecko {
    min: usize,
    max: usize,
    id: AtomicU8,
    fragments: Mutex<Reassembly<(Option<SocketAddr>, u8)>>,
}

impl Gecko {
    fn fragment(&self, data: &[u8]) -> Vec<Bytes> {
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let count = 2 + random::below(7) as usize;
        let width = data.len() / count;
        (0..count)
            .map(|index| {
                let end = if index + 1 == count {
                    data.len()
                } else {
                    (index + 1) * width
                };
                let part = &data[index * width..end];
                let base = SALT_LEN + GECKO_HEADER + part.len();
                let low = self.min.max(base);
                let padding =
                    low - base + random::below(self.max.saturating_sub(low) as u32 + 1) as usize;
                let mut packet = BytesMut::with_capacity(GECKO_HEADER + padding + part.len());
                packet.put_u8(0x80);
                packet.put_u8(id);
                packet.put_u8((index << 4 | count) as u8);
                packet.put_u16(padding as u16);
                packet.resize(GECKO_HEADER + padding, 0);
                random::fill(&mut packet[GECKO_HEADER..]);
                packet.extend_from_slice(part);
                packet.freeze()
            })
            .collect()
    }

    fn accept(&self, data: Bytes, source: Option<SocketAddr>) -> Option<Bytes> {
        let &[_, id, info, hi, lo, ..] = data.as_ref() else {
            return None;
        };
        let count = info & 0xf;
        let start = GECKO_HEADER + usize::from(u16::from_be_bytes([hi, lo]));
        if !(2..=8).contains(&count) || start > data.len() || data.len() > 2048 {
            return None;
        }
        self.fragments
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((source, id), info >> 4, count, data.slice(start..))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn gro_delivers_individual_salts_and_gecko_fragments() {
    use crate::networking::transport::{Dialer, SystemPlatform, UdpTransport};
    use nix::sys::socket::{setsockopt, sockopt};
    use tokio::net::UdpSocket;

    for config in [
        HysteriaObfuscation::Salamander {
            password: "test".into(),
        },
        HysteriaObfuscation::Gecko {
            password: "test".into(),
            min_packet_size: 1024,
            max_packet_size: 1024,
        },
    ] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpTransport::connect_quic(
            &Dialer::new(SystemPlatform),
            "127.0.0.1",
            peer.local_addr().unwrap().port(),
        )
        .await
        .unwrap();
        peer.connect(udp.diagnostics().local_addr).await.unwrap();
        let codec = codec(&config).unwrap();
        let original = [Bytes::from(vec![0xc1; 1200]), Bytes::from(vec![0xc2; 1200])];
        let mut sealed = Vec::new();
        for packet in &original {
            codec.seal(packet.clone(), &mut sealed).unwrap();
        }
        let size = sealed[0].len();
        assert!(sealed.iter().all(|d| d.len() == size));
        if setsockopt(&peer, sockopt::UdpGsoSegment, &(size as i32)).is_ok() {
            peer.send(&sealed.concat()).await.unwrap();
        } else {
            for packet in &sealed {
                peer.send(packet).await.unwrap();
            }
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut decoded = Vec::new();
            let mut received = 0;
            while received < sealed.len() {
                let mut packets = Vec::new();
                udp.receive_batch(32, &mut packets).await.unwrap();
                received += packets.len();
                for packet in packets {
                    if let Some(data) = codec.open(packet).unwrap() {
                        decoded.push(data);
                    }
                }
            }
            assert_eq!(decoded, original);
        })
        .await
        .unwrap();
    }
}
