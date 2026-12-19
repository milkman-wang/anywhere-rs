#![cfg(target_os = "linux")]

use std::time::Duration;

use anywhere_core::networking::transport::Dialer;
use anywhere_engine::{Destination, FlowState, TunnelConfig};
use anywhere_platform::TunDevice;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[tokio::test]
async fn direct_copy_counts_both_directions_and_preserves_half_close() {
    timeout(Duration::from_secs(15), async {
        let config = TunnelConfig {
            flow_log_capacity: 8,
            ..TunnelConfig::default()
        };
        let device = TunDevice::start_sockets(Dialer::system(), config.clone()).unwrap();
        let ingress = device.sockets();
        for (ip, server_first) in [("127.0.0.1", false), ("::1", true)] {
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            let upstream = TcpListener::bind((ip, 0)).await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            ingress
                .tcp(
                    stream,
                    Destination::Address(upstream.local_addr().unwrap()),
                    None,
                )
                .unwrap();
            let (mut server, _) = upstream.accept().await.unwrap();
            assert_eq!(device.stats().await.unwrap().tcp_connections, 1);
            let (first, second) = if server_first {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            transfer(first, second, 11).await;
            transfer(second, first, 77).await;
            while device.stats().await.unwrap().tcp_connections != 0 {
                tokio::task::yield_now().await;
            }
            let total = if server_first { 2 * LEN } else { LEN } as u64;
            let stats = device.stats().await.unwrap();
            assert_eq!(
                (stats.uploaded_bytes, stats.downloaded_bytes),
                (total, total)
            );
            assert_eq!(stats.failed_flows, 0);
            assert_eq!(stats.spliced_bytes, 2 * total);
            let ledger = device.traffic_ledger().snapshot();
            assert_eq!(
                (ledger.total_bytes_out(), ledger.total_bytes_in()),
                (total, total)
            );
            let reports = device.recent_flows().await.unwrap();
            assert!(reports.iter().any(|r| r.state == FlowState::Closed
                && r.uploaded_bytes == LEN as u64
                && r.downloaded_bytes == LEN as u64));
            if !server_first {
                device.switch(config.clone()).await.unwrap();
            }
        }
        device.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

const LEN: usize = 2 * 1024 * 1024 + 137;

async fn transfer(sender: &mut TcpStream, receiver: &mut TcpStream, seed: u8) {
    let expected: Vec<_> = (0..LEN).map(|i| (i as u8).wrapping_mul(seed)).collect();
    let mut actual = Vec::new();
    tokio::join!(
        async {
            sender.write_all(&expected).await.unwrap();
            sender.shutdown().await.unwrap();
        },
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            receiver.read_to_end(&mut actual).await.unwrap();
        }
    );
    assert_eq!(actual.len(), expected.len());
    assert!(actual == expected);
}
