use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use serde_json::{Value, json};

use super::{Owner, QuicConnection};

// Accessed at connection setup and sampling. Release the table lock before reading sessions or procfs.
static CONNECTIONS: Mutex<Vec<(u64, Weak<Owner>)>> = Mutex::new(Vec::new());

pub(super) fn register(connection: &QuicConnection) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut connections = CONNECTIONS.lock().unwrap_or_else(PoisonError::into_inner);
    connections.retain(|(_, owner)| owner.strong_count() != 0);
    connections.push((
        NEXT.fetch_add(1, Ordering::Relaxed),
        Arc::downgrade(&connection.0),
    ));
}

impl QuicConnection {
    pub(crate) fn set_hysteria_pool(&self, id: u64, limit: usize) -> crate::Result<()> {
        self.shared().with(|session| {
            session.hysteria_pool = Some((id, limit));
            Ok(())
        })
    }
}

pub fn connection_snapshots() -> Vec<Value> {
    let connections = CONNECTIONS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let mut snapshots = Vec::new();
    let mut sizes = HashMap::<u64, usize>::new();
    for (id, owner) in connections {
        let Some(owner) = owner.upgrade() else {
            continue;
        };
        let Ok((stats, rx, rtt, batches, full_batches, udp, pool, buffers)) = owner.0.with(|s| {
            let engine = &s.engine;
            Ok((
                engine.statistics(),
                engine.receive_statistics(),
                engine.congestion_state().smoothed_rtt().as_micros(),
                s.receive_batches,
                s.full_batches,
                s.network.as_ref().map(|network| network.udp_sockets()),
                s.hysteria_pool,
                engine.buffer_usage(),
            ))
        }) else {
            continue;
        };
        let (active, candidate) = match udp {
            Some((active, candidate)) => (
                active.socket_snapshot(),
                candidate.and_then(|s| s.socket_snapshot()),
            ),
            None => (None, None),
        };
        let mut snapshot = json!({
            "id": id, "rttUs": rtt,
            "packetsReceived": stats.packets_received, "packetsDiscarded": stats.packets_discarded,
            "packetsSent": stats.packets_sent, "packetsLost": stats.packets_lost,
            "packetsAcked": rx.packets_acked, "bytesReceived": stats.bytes_received,
            "ackFramesSent": rx.ack_frames_sent, "ackRangesSent": rx.ack_ranges_sent,
            "ackRangesEvicted": rx.ack_ranges_evicted, "reorderedPackets": rx.reordered_packets,
            "outOfOrderStreamFrames": rx.out_of_order_stream_frames,
            "dataBlocked": rx.data_blocked, "streamDataBlocked": rx.stream_data_blocked,
            "receiveBatches": batches, "fullBatches": full_batches,
            "udp": active, "candidateUdp": candidate,
            "receiveWindow": buffers.0, "largestStreamWindow": buffers.1,
            "sendBufferedBytes": buffers.2, "receiveOutstandingBytes": buffers.3,
        });
        if let Some((id, limit)) = pool {
            *sizes.entry(id).or_default() += 1;
            snapshot["hy2PoolId"] = json!(id);
            snapshot["hy2PoolLimit"] = json!(limit);
        }
        snapshots.push(snapshot);
    }
    for snapshot in &mut snapshots {
        if let Some(id) = snapshot["hy2PoolId"].as_u64() {
            snapshot["hy2PoolSize"] = json!(sizes[&id]);
        }
    }
    if snapshots
        .iter()
        .any(|s| s["udp"]["inode"].is_u64() || s["candidateUdp"]["inode"].is_u64())
    {
        let mut queues = HashMap::new();
        for path in ["/proc/self/net/udp", "/proc/self/net/udp6"] {
            if let Ok(table) = std::fs::read_to_string(path) {
                queues.extend(table.lines().filter_map(udp_queue));
            }
        }
        for snapshot in &mut snapshots {
            for field in ["udp", "candidateUdp"] {
                let udp = &mut snapshot[field];
                if let Some((queued, drops)) = udp["inode"].as_u64().and_then(|i| queues.get(&i)) {
                    udp["rxQueue"] = json!(queued);
                    udp["drops"] = json!(drops);
                }
            }
        }
    }
    snapshots
}

// In /proc/net/udp{,6}, queue sizes are hexadecimal but inode and drops are decimal.
// Multiple peers may share a local port. Match by inode.
fn udp_queue(line: &str) -> Option<(u64, (u64, u64))> {
    let mut fields = line.split_ascii_whitespace();
    let (_, rx) = fields.nth(4)?.split_once(':')?;
    let inode = fields.nth(4)?.parse().ok()?;
    let drops = fields.nth(2)?.parse().ok()?;
    Some((inode, (u64::from_str_radix(rx, 16).ok()?, drops)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_queue_uses_inode_and_keeps_missing_stats_unknown() {
        let row = " 72: 0100007F:EEAF 00000000:0000 07 00000000:00000C80 00:00000000 00000000 1000 0 12345 2 0000000000000000 19";
        assert_eq!(udp_queue(row), Some((12345, (3200, 19))));
        assert_eq!(udp_queue(row.trim_end_matches(" 19")), None);
        assert_eq!(
            udp_queue("sl local_address rem_address st tx_queue rx_queue"),
            None
        );
    }
}
