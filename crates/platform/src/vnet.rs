//! Linux IFF_VNET_HDR with a native-endian 10-byte virtio_net_hdr.
//! Prefer shared TCP payloads and coalesce ordinary packets by header when possible.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::os::fd::OwnedFd;

use anywhere_engine::OutboundPacket;
use rustix::io::writev;

use super::BATCH;

pub(super) const LEN: usize = 10;
const TCP: usize = 20;
/// Leaves the same room as Linux TCP. Some drivers lose GSO frames whose length, including the
/// link header, does not fit 16 bits.
const MAX_FRAME: usize = u16::MAX as usize - 320;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;

pub(super) fn write(
    fd: &OwnedFd,
    pending: &VecDeque<OutboundPacket>,
) -> io::Result<(usize, usize)> {
    if let Some(first) = pending.front().and_then(OutboundPacket::tcp_offload) {
        return write_offloaded(
            first,
            pending
                .iter()
                .skip(1)
                .map_while(OutboundPacket::tcp_offload),
            |slices| writev(fd, slices).map_err(Into::into),
        );
    }
    write_frame(
        pending
            .iter()
            .take_while(|packet| packet.tcp_offload().is_none())
            .map(OutboundPacket::as_bytes),
        |slices| writev(fd, slices).map_err(Into::into),
    )
    .map(|count| (count, 0))
}

fn offload_header(offset: usize, payload: usize, mss: u16) -> [u8; LEN] {
    let ip = offset - TCP;
    let mut header = [0; LEN];
    header[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM applies even to one segment.
    if payload > usize::from(mss) {
        header[1] = if ip == 20 { 1 } else { 4 };
        header[4..6].copy_from_slice(&mss.to_ne_bytes());
    }
    header[2..4].copy_from_slice(&(offset as u16).to_ne_bytes());
    header[6..8].copy_from_slice(&(ip as u16).to_ne_bytes());
    header[8..10].copy_from_slice(&16u16.to_ne_bytes());
    header
}

// PSH marks a delivery boundary. Combine only adjacent data ready in this batch,
// preserving the final PSH. Stop at FIN, retransmission gaps or window changes.
fn write_offloaded<'a>(
    (first, data, mss): (&'a [u8], &'a [u8], u16),
    rest: impl Iterator<Item = (&'a [u8], &'a [u8], u16)>,
    write: impl FnOnce(&[IoSlice<'_>]) -> io::Result<usize>,
) -> io::Result<(usize, usize)> {
    let offset = first.len();
    let ip = offset - TCP;
    // Keep the header and up to seven payloads within Linux’s eight inline iovecs.
    let mut slices = [IoSlice::new(&[]); 8];
    let mut count = 1;
    slices[1] = IoSlice::new(data);
    let mut payload = data.len();
    let mut flags = first[ip + 13];
    if flags & !PSH == ACK {
        let seq = u32::from_be_bytes(first[ip + 4..ip + 8].try_into().unwrap());
        let limit = (MAX_FRAME - offset).min(64 * usize::from(mss));
        for (next, chunk, size) in rest.take(slices.len() - 2) {
            if size != mss
                || next.len() != offset
                || payload + chunk.len() > limit
                || next[ip + 4..ip + 8] != seq.wrapping_add(payload as u32).to_be_bytes()
                || !same_headers(first, next, ip)
            {
                break;
            }
            count += 1;
            slices[count] = IoSlice::new(chunk);
            payload += chunk.len();
            flags |= next[ip + 13];
        }
    }
    let mut header = [0; LEN + 40 + TCP];
    header[..LEN].copy_from_slice(&offload_header(offset, payload, mss));
    let packet = &mut header[LEN..LEN + offset];
    packet.copy_from_slice(first);
    if count > 1 {
        packet[ip + 13] = flags;
        update_lengths(packet, ip, offset + payload);
    }
    slices[0] = IoSlice::new(&header[..LEN + offset]);
    if write(&slices[..=count])? != LEN + offset + payload {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short TUN frame write",
        ));
    }
    Ok((count, payload))
}

fn update_lengths(packet: &mut [u8], ip: usize, length: usize) {
    let tcp_len = (length - ip) as u16;
    let addresses = if ip == 20 {
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[10..12].fill(0);
        let sum = !fold(&packet[..ip], 0);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        &packet[12..20]
    } else {
        packet[4..6].copy_from_slice(&tcp_len.to_be_bytes());
        &packet[8..40]
    };
    // CHECKSUM_PARTIAL expects the non-complemented TCP pseudo-header sum.
    let seed = fold(addresses, u32::from(tcp_len) + 6);
    packet[ip + 16..ip + 18].copy_from_slice(&seed.to_be_bytes());
}

fn write_frame<'a>(
    mut packets: impl Iterator<Item = &'a [u8]>,
    write: impl FnOnce(&[IoSlice<'_>]) -> io::Result<usize>,
) -> io::Result<usize> {
    let first = packets.next().unwrap();
    let mut header = [0u8; LEN + 40 + TCP];
    let mut slices = [IoSlice::new(&[]); BATCH + 1];
    let mut count = 1;
    let mut length = first.len();
    let ip = match first.first() {
        Some(0x45) if first.len() > 20 + TCP && first[9] == 6 => 20,
        Some(0x60) if first.len() > 40 + TCP && first[6] == 6 => 40,
        _ => 0,
    };
    let offset = ip + TCP;
    let mut push = false;
    if ip != 0 && first[ip + 12..ip + 14] == [0x50, ACK] {
        let mss = length - offset;
        let seq = u32::from_be_bytes(first[ip + 4..ip + 8].try_into().unwrap());
        for next in packets.take(BATCH - 1) {
            if next.len() <= offset
                || next.len() > first.len()
                || length + next.len() - offset > MAX_FRAME
                || !same_headers(first, next, ip)
                || next[ip + 4..ip + 8] != seq.wrapping_add((length - offset) as u32).to_be_bytes()
            {
                break;
            }
            count += 1;
            slices[count] = IoSlice::new(&next[offset..]);
            length += next.len() - offset;
            push = next[ip + 13] & PSH != 0;
            if push || next.len() != first.len() {
                break;
            }
        }
        if count > 1 {
            header[..LEN].copy_from_slice(&offload_header(offset, length - offset, mss as u16));
            let packet = &mut header[LEN..LEN + offset];
            packet.copy_from_slice(&first[..offset]);
            if push {
                packet[ip + 13] |= PSH;
            }
            update_lengths(packet, ip, length);
        }
    }
    if count == 1 {
        slices[0] = IoSlice::new(&header[..LEN]);
        slices[1] = IoSlice::new(first);
    } else {
        slices[0] = IoSlice::new(&header[..LEN + offset]);
        slices[1] = IoSlice::new(&first[offset..]);
    }
    if write(&slices[..=count])? != LEN + length {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short TUN frame write",
        ));
    }
    Ok(count)
}

fn same_headers(first: &[u8], next: &[u8], ip: usize) -> bool {
    let network = if ip == 20 {
        first[..2] == next[..2] && first[4..10] == next[4..10] && first[12..20] == next[12..20]
    } else {
        first[..4] == next[..4] && first[6..40] == next[6..40]
    };
    network
        && first[ip..ip + 4] == next[ip..ip + 4]
        && first[ip + 8..ip + 13] == next[ip + 8..ip + 13]
        && next[ip + 13] & !PSH == ACK
        && first[ip + 14..ip + 16] == next[ip + 14..ip + 16]
        && first[ip + 18..ip + 20] == next[ip + 18..ip + 20]
}

fn fold(bytes: &[u8], mut sum: u32) -> u16 {
    for pair in bytes.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(ip: usize, sequence: u32, len: usize, flags: u8) -> Vec<u8> {
        let mut bytes = vec![0; ip + TCP + len];
        if ip == 20 {
            bytes[0] = 0x45;
            bytes[9] = 6;
        } else {
            bytes[0] = 0x60;
            bytes[6] = 6;
        }
        bytes[ip - 1] = 7;
        bytes[ip + 4..ip + 8].copy_from_slice(&sequence.to_be_bytes());
        bytes[ip + 12] = 0x50;
        bytes[ip + 13] = flags;
        bytes[ip + TCP..].fill(sequence as u8);
        bytes
    }

    fn frame(packets: &[Vec<u8>]) -> (usize, Vec<u8>) {
        let mut frame = Vec::new();
        let count = write_frame(packets.iter().map(Vec::as_slice), |slices| {
            for slice in slices {
                frame.extend_from_slice(slice);
            }
            Ok(frame.len())
        })
        .unwrap();
        (count, frame)
    }

    #[test]
    fn shared_records_use_one_write_and_stop_before_a_gap_or_fin() {
        for ip in [20, 40] {
            let offset = ip + TCP;
            let mss = (1500 - offset) as u16;
            let seq = u32::MAX - 32;
            let chunks = [16384, 8191, 16384, 3000, 7];
            let mut next = seq;
            let mut parts: Vec<_> = chunks
                .into_iter()
                .map(|n| {
                    let packet = segment(ip, next, n, ACK | PSH);
                    next = next.wrapping_add(n as u32);
                    packet
                })
                .collect();
            parts[4][ip + 13] |= 1;
            let mut records = parts.iter().map(|p| (&p[..offset], &p[offset..], mss));
            let count = write_offloaded(records.next().unwrap(), records, |slices| {
                assert_eq!(slices.len(), 5);
                let header = &slices[0][LEN..];
                assert_eq!(header[ip + 13], ACK | PSH);
                let total = chunks[..4].iter().sum::<usize>() + offset;
                if ip == 20 {
                    assert_eq!(fold(&header[..ip], 0), 0xffff);
                    assert_eq!(&header[2..4], &(total as u16).to_be_bytes());
                } else {
                    assert_eq!(&header[4..6], &((total - ip) as u16).to_be_bytes());
                }
                assert_eq!(
                    &header[ip + 16..ip + 18],
                    &((total - ip + 13) as u16).to_be_bytes()
                );
                for (slice, part) in slices[1..].iter().zip(&parts) {
                    assert_eq!(slice.as_ptr(), part[offset..].as_ptr());
                }
                Ok(slices.iter().map(|s| s.len()).sum())
            })
            .unwrap();
            assert_eq!(count, (4, chunks[..4].iter().sum()));
            parts[1][ip + 7] ^= 1;
            let mut records = parts.iter().map(|p| (&p[..offset], &p[offset..], mss));
            assert_eq!(
                write_offloaded(records.next().unwrap(), records, |s| Ok(s
                    .iter()
                    .map(|v| v.len())
                    .sum()))
                .unwrap(),
                (1, chunks[0])
            );
        }
    }

    #[test]
    fn single_segment_uses_checksum_only() {
        for (len, mss) in [(40, 1460), (60, 1440)] {
            let header = offload_header(len, mss as usize, mss);
            assert_eq!(&header[..2], &[1, 0]);
            assert_eq!(&header[4..6], &[0, 0]);
            assert_eq!(&header[6..8], &((len - 20) as u16).to_ne_bytes());
            assert_eq!(&header[8..], &16u16.to_ne_bytes());
        }
    }

    #[test]
    fn gso_headers_and_short_tail() {
        for ip in [20, 40] {
            let mss = 1500 - ip - TCP;
            let start = u32::MAX - 100;
            let packets: Vec<_> = (0..BATCH)
                .map(|i| {
                    let last = i == BATCH - 1;
                    segment(
                        ip,
                        start.wrapping_add((i * mss) as u32),
                        if last { 17 } else { mss },
                        if last { ACK | PSH } else { ACK },
                    )
                })
                .collect();
            let (count, data) = frame(&packets);
            assert_eq!(count, BATCH);
            assert_eq!(&data[..2], &[1, if ip == 20 { 1 } else { 4 }]);
            let fields: Vec<_> = data[2..LEN]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|x| u16::from_ne_bytes([x[0], x[1]]) as usize)
                .collect();
            assert_eq!(fields, [ip + TCP, mss, ip, 16]);
            let packet = &data[LEN..];
            let tcp_len = packet.len() - ip;
            if ip == 20 {
                assert_eq!(&packet[2..4], &(packet.len() as u16).to_be_bytes());
                assert_eq!(fold(&packet[..ip], 0), 0xffff);
            } else {
                assert_eq!(&packet[4..6], &(tcp_len as u16).to_be_bytes());
            }
            assert_eq!(
                &packet[ip + 16..ip + 18],
                &((tcp_len + 7 + 6) as u16).to_be_bytes()
            );
            assert_eq!(packet[ip + 13], ACK | PSH);
            assert_eq!(
                &packet[ip + TCP..],
                packets
                    .iter()
                    .flat_map(|p| &p[ip + TCP..])
                    .copied()
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn preserve_flow_sequence_flags_and_packet_boundaries() {
        let first = segment(20, 1, 1460, ACK);
        for field in [12, 20, 22, 27, 28, 32, 33, 34] {
            let mut other = segment(20, 1461, 1460, ACK);
            other[field] ^= 1;
            let (count, data) = frame(&[first.clone(), other]);
            assert_eq!(count, 1);
            assert_eq!(&data[..LEN], &[0; LEN]);
            assert_eq!(&data[LEN..], first);
        }
        let (count, _) = frame(&[
            first.clone(),
            segment(20, 1461, 1460, ACK | PSH),
            segment(20, 2921, 1460, ACK),
        ]);
        assert_eq!(count, 2);
        let (count, _) = frame(&[segment(20, 1, 34000, ACK), segment(20, 34001, 34000, ACK)]);
        assert_eq!(count, 1);
        let error = write_frame([first.as_slice()].into_iter(), |_| Ok(1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }
}
