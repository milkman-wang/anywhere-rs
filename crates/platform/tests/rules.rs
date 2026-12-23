//! Flows entering through a listener must leave by the outbound their rule names.
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::protocols::core::socks_address;
use anywhere_core::networking::transport::Dialer;
use anywhere_engine::{Destination, Origin, Route, SocketIngress, TunnelConfig};
use anywhere_platform::{RuleList, TunDevice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

struct Proxy {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Proxy {
    async fn start() -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
        Self { tcp, udp }
    }

    /// An unencrypted Shadowsocks node shows the requested destination on the wire.
    fn node(&self) -> serde_json::Value {
        serde_json::json!({
            "serverAddress": "127.0.0.1",
            "serverPort": self.tcp.local_addr().unwrap().port(),
            "outbound": {
                "protocol": "shadowsocks",
                "shadowsocks": {"method": "none", "password": ""}
            }
        })
    }

    async fn expect_tcp(&self, target: &Destination, payload: &[u8]) {
        let expected = [header(target), payload.to_vec()].concat();
        let (mut stream, _) = self.tcp.accept().await.unwrap();
        let mut data = vec![0; expected.len()];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(data, expected);
    }

    async fn expect_udp(&self, target: &Destination, payload: &[u8]) {
        let mut data = [0; 512];
        let (length, _) = self.udp.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..length], [header(target), payload.to_vec()].concat());
    }
}

fn header(target: &Destination) -> Vec<u8> {
    match target {
        Destination::Address(a) => socks_address::encode(&a.ip().to_string(), a.port()),
        Destination::Domain(host, port) => socks_address::encode(host, *port),
    }
    .unwrap()
}

fn address(text: &str) -> Destination {
    Destination::Address(text.parse().unwrap())
}

fn domain(host: &str, port: u16) -> Destination {
    Destination::Domain(host.into(), port)
}

async fn open(ingress: &SocketIngress, target: &Destination, payload: &[u8]) -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    ingress.tcp(stream, target.clone(), None).unwrap();
    client.write_all(payload).await.unwrap();
    client
}

fn send_udp(ingress: &SocketIngress, target: &Destination, payload: &[u8]) {
    let association = ingress.associate(|_| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        Ok((Arc::new(UdpSocket::from_std(socket)?), Vec::new()))
    });
    association.send("127.0.0.1:9".parse().unwrap(), target.clone(), payload);
    std::mem::forget(association);
}

#[tokio::test]
async fn ordered_rules_choose_between_nodes() {
    timeout(Duration::from_secs(20), async {
        let (default, video, fallback) =
            (Proxy::start().await, Proxy::start().await, Proxy::start().await);
        let rules = serde_json::json!({
            "domainStrategy": "IPIfNonMatch",
            "outbounds": {"video": video.node(), "lan": fallback.node()},
            "rules": [
                {"name": "ads", "domain": ["domain:ads.test"], "outbound": "block"},
                {"name": "socks", "inbound": ["socks"], "port": "81", "outbound": "video"},
                {"name": "sniffed", "protocol": ["http"], "domain": ["domain:video.test"], "outbound": "video"},
                {"name": "udp", "network": "udp", "domain": ["domain:video.test"], "outbound": "video"},
                {"name": "resolved", "ip": ["127.0.0.0/8", "::1"], "outbound": "lan"},
            ]
        });
        let node = serde_json::from_value(default.node()).unwrap();
        let route = Route::Proxy(Arc::new(node));
        let rules = RuleList::from_json(&rules.to_string(), route).unwrap();
        let mut config = TunnelConfig::default().with_router(rules);
        config.sniffing = true;
        let device = TunDevice::start_sockets(Dialer::system(), config).unwrap();
        let tproxy = device.sockets();
        let socks = device.sockets().with_origin(Origin::Socks);
        let http = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();

        // A sniffed name picks the node. The node still receives the original address.
        let target = address("192.0.2.1:80");
        let _a = open(&tproxy, &target, &http("www.video.test")).await;
        video.expect_tcp(&target, &http("www.video.test")).await;
        let _b = open(&tproxy, &target, &http("other.test")).await;
        default.expect_tcp(&target, &http("other.test")).await;

        // The listener is part of the match.
        let target = address("192.0.2.1:81");
        let _c = open(&socks, &target, b"x").await;
        video.expect_tcp(&target, b"x").await;
        let _d = open(&tproxy, &target, b"y").await;
        default.expect_tcp(&target, b"y").await;

        // An unmatched name is resolved for the address rules, but sent on as a name.
        let target = domain("localhost", 82);
        let _e = open(&socks, &target, b"z").await;
        fallback.expect_tcp(&target, b"z").await;

        let mut blocked = open(&socks, &domain("x.ads.test", 80), b"no").await;
        assert!(!matches!(blocked.read(&mut [0; 1]).await, Ok(1..)));

        let target = domain("video.test", 5000);
        send_udp(&socks, &target, b"udp");
        video.expect_udp(&target, b"udp").await;
        let target = address("127.0.0.1:5000");
        send_udp(&tproxy, &target, b"lan");
        fallback.expect_udp(&target, b"lan").await;
        send_udp(&socks, &domain("ads.test", 5000), b"no");
        while device.stats().await.unwrap().rejected_flows != 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        device.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
