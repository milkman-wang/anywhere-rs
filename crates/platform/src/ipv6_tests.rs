// Simulate TUN with local datagrams and verify checksums independently in network byte order.
use std::net::Ipv6Addr;

use anywhere_core::networking::dns::{TYPE_A, build_query};
use anywhere_core::networking::transport::SystemPlatform;
use anywhere_engine::OutboundPacket;
use tokio::net::UnixDatagram;
use tokio::time::timeout;

use super::*;

const CLIENT: &str = "fd00:1::1234";
const SERVER: &str = "2001:4860:4860::8888";

fn sum(data: &[u8], initial: u32) -> u16 {
    let mut total = initial;
    for pair in data.chunks(2) {
        total += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while total > 65535 {
        total = (total & 65535) + (total >> 16);
    }
    total as u16
}

fn pseudo(ip: &[u8]) -> u16 {
    assert_eq!(ip[0] >> 4, 6);
    assert_eq!(ip[4..6], ((ip.len() - 40) as u16).to_be_bytes());
    sum(&ip[8..40], (ip.len() - 40) as u32 + u32::from(ip[6]))
}

fn tcp(ack: Option<u32>, data: &[u8]) -> Vec<u8> {
    let offset = if ack.is_some() { 60 } else { 64 };
    let mut ip = vec![0; offset];
    ip[0] = 0x60;
    ip[6..8].copy_from_slice(&[6, 64]);
    ip[8..24].copy_from_slice(&CLIENT.parse::<Ipv6Addr>().unwrap().octets());
    ip[24..40].copy_from_slice(&SERVER.parse::<Ipv6Addr>().unwrap().octets());
    ip[40..44].copy_from_slice(&[0xab, 0xcd, 0, 53]);
    ip[54..56].fill(255);
    if let Some(ack) = ack {
        ip[47] = 1;
        ip[48..52].copy_from_slice(&ack.to_be_bytes());
        ip[52..54].copy_from_slice(&[0x50, 0x18]);
    } else {
        ip[52..54].copy_from_slice(&[0x60, 2]);
        ip[60..64].copy_from_slice(&[2, 4, 5, 160]); // MSS 1440
    }
    ip.extend_from_slice(data);
    let len = (ip.len() - 40) as u16;
    ip[4..6].copy_from_slice(&len.to_be_bytes());
    let seed = pseudo(&ip);
    let checksum = if data.is_empty() {
        !sum(&ip[40..], u32::from(seed))
    } else {
        seed
    };
    ip[56..58].copy_from_slice(&checksum.to_be_bytes());
    ip
}

fn start(
    profile: &TunnelProfile,
    config: TunnelConfig,
    prefix: usize,
) -> (TunDevice, UnixDatagram) {
    let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let format = if prefix == 0 {
        Format::Raw
    } else {
        Format::Vnet
    };
    (
        TunDevice::start_driver(fd.into(), profile.dialer(SystemPlatform), config, format, 1)
            .unwrap(),
        UnixDatagram::from_std(peer).unwrap(),
    )
}

async fn receive(peer: &UnixDatagram) -> Vec<u8> {
    let mut frame = vec![0; 65585];
    let n = timeout(Duration::from_secs(3), peer.recv(&mut frame))
        .await
        .unwrap()
        .unwrap();
    frame.truncate(n);
    frame
}

async fn syn(peer: &UnixDatagram, prefix: usize) -> u32 {
    let packet = tcp(None, &[]);
    peer.send(&[&vec![0; prefix][..], &packet].concat())
        .await
        .unwrap();
    let reply = receive(peer).await;
    let ip = &reply[prefix..];
    assert_eq!(ip[53], 0x12);
    assert_eq!(&ip[8..24], &packet[24..40]);
    assert_eq!(&ip[24..40], &packet[8..24]);
    assert_eq!(sum(&ip[40..], u32::from(pseudo(ip))), 65535);
    u32::from_be_bytes(ip[44..48].try_into().unwrap()).wrapping_add(1)
}

fn dns_packet(server: &str, query: &[u8]) -> OutboundPacket {
    let ip: std::net::IpAddr = server.parse().unwrap();
    let source = if ip.is_ipv6() { CLIENT } else { "10.0.0.2" };
    OutboundPacket::datagram(
        query,
        std::net::SocketAddr::new(source.parse().unwrap(), 45678),
        std::net::SocketAddr::new(ip, 53),
    )
    .unwrap()
}

#[tokio::test]
async fn raw_and_vnet_ipv6_tcp_and_udp_checksums() {
    let profile = TunnelProfile::from_json(None, "", "", &[]).unwrap();
    for prefix in [0, vnet::LEN] {
        let (device, peer) = start(&profile, profile.config(), prefix);
        syn(&peer, prefix).await;
        let query = build_query("v6.example.org", TYPE_A, 9).unwrap();
        let packet = dns_packet(SERVER, &query);
        peer.send(&[&vec![0; prefix][..], packet.as_bytes()].concat())
            .await
            .unwrap();
        let reply = receive(&peer).await;
        let ip = &reply[prefix..];
        assert_eq!(ip[6], 17);
        assert_eq!(&ip[40..42], &53u16.to_be_bytes());
        assert_eq!(&ip[48..50], &query[..2]);
        assert_eq!(sum(&ip[40..], u32::from(pseudo(ip))), 65535);
        assert_eq!(device.stats().await.unwrap().dns_answers, 1);
        device.shutdown().await.unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn strict_global_ipv6_proxy_forwards_dns_and_tcpv6_gso() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    // Inspect destination headers and payload at a plaintext Shadowsocks peer over IPv6.
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let proxy = serde_json::json!({"serverAddress":"[::1]", "serverPort":addr.port(),
        "outbound":{"protocol":"shadowsocks","shadowsocks":{"method":"none","password":""}}});
    let profile = TunnelProfile::from_json(
        Some(&proxy.to_string()),
        r#"{"proxyMode":"strictGlobal"}"#,
        "",
        &[],
    )
    .unwrap();
    let mut config = profile.config();
    config.dns = None;
    let (device, peer) = start(&profile, config, vnet::LEN);
    timeout(Duration::from_secs(8), async {
        let query = build_query("v6.example.org", TYPE_A, 42).unwrap();
        for server in [
            "10.8.0.1",
            "8.8.8.8",
            "8.8.4.4",
            SERVER,
            "2001:4860:4860::8844",
            "198.19.16.1",
            "198.18.0.1",
        ] {
            let packet = dns_packet(server, &query);
            peer.send(&[&[0; vnet::LEN][..], packet.as_bytes()].concat())
                .await
                .unwrap();
            let mut buf = [0; 512];
            let (n, src) = udp.recv_from(&mut buf).await.unwrap();
            let decoded =
                anywhere_core::networking::protocols::shadowsocks::decode_udp_packet(&buf[..n])
                    .unwrap();
            assert_eq!(
                decoded.host.parse::<std::net::IpAddr>().unwrap(),
                server.parse::<std::net::IpAddr>().unwrap()
            );
            assert_eq!(decoded.port, 53);
            assert_eq!(decoded.payload, query);
            udp.send_to(&buf[..n], src).await.unwrap();
            let frame = receive(&peer).await;
            let ip = &frame[vnet::LEN..];
            let header = if ip[0] >> 4 == 6 {
                assert_eq!(sum(&ip[40..], u32::from(pseudo(ip))), 65535);
                48
            } else {
                28
            };
            assert_eq!(&ip[header..], query);
        }
        assert_eq!(device.stats().await.unwrap().dns_answers, 0);
        let ack = syn(&peer, vnet::LEN).await;
        let data = vec![0x5a; 36001];
        let mut frame = vec![1, 4];
        for field in [60u16, 1440, 40, 16] {
            frame.extend_from_slice(&field.to_ne_bytes());
        }
        let virtio = frame.clone();
        frame.extend_from_slice(&tcp(Some(ack), &data));
        peer.send(&frame).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut upload = vec![0; 19 + data.len()];
        stream.read_exact(&mut upload).await.unwrap();
        assert_eq!(upload[0], 4);
        assert_eq!(
            &upload[1..17],
            &SERVER.parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&upload[17..19], &53u16.to_be_bytes());
        assert_eq!(&upload[19..], data);
        stream.write_all(&data).await.unwrap();
        let mut download = Vec::new();
        let mut gso = false;
        while download.len() < data.len() {
            let frame = receive(&peer).await;
            let ip = &frame[vnet::LEN..];
            if ip.len() == 60 {
                continue;
            }
            assert_eq!(&frame[6..10], &virtio[6..10]);
            assert_eq!(ip[56..58], pseudo(ip).to_be_bytes());
            if ip.len() > 1500 {
                assert_eq!(&frame[..6], &virtio[..6]);
                gso = true;
            }
            download.extend_from_slice(&ip[60..]);
        }
        assert!(gso);
        assert_eq!(download, data);
    })
    .await
    .unwrap();
    device.shutdown().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ipv6_quic_initial_reaches_the_configured_peer() {
    use anywhere_core::networking::protocols::quic::{
        QuicConfig, QuicConnection, connection_snapshots,
    };
    use tokio::net::UdpSocket;

    let peer = UdpSocket::bind("[::1]:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    let dialer = Dialer::system();
    let config = QuicConfig::new("test.example", vec!["h3".into()]);
    let dial = QuicConnection::connect(&dialer, "[::1]", remote.port(), config);
    tokio::pin!(dial);
    let mut buf = [0; 4096];
    tokio::select! {
        result = &mut dial => panic!("handshake completed early: {result:?}"),
        received = timeout(Duration::from_secs(3), peer.recv_from(&mut buf)) => {
            let (len,local) = received.unwrap().unwrap();
            assert!(len >= 1200 && buf[0] & 0xc0 == 0xc0);
            let sockets = connection_snapshots();
            let udp = sockets.iter().map(|s| &s["udp"]).find(|s| s["local"] == local.to_string()).unwrap();
            assert_eq!(udp["peer"],remote.to_string());
            assert_eq!(udp["connected"], std::env::var_os("ANYWHERE_QUIC_CONNECTED").as_deref() == Some("1".as_ref()));
        }
    }
}
