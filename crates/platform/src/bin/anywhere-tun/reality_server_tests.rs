use std::sync::Mutex;
use std::time::Duration;

use anywhere_core::networking::protocols::tls::{TlsClient, TlsServer};
use anywhere_core::networking::transport::ByteTransport;
use anywhere_core::utilities::base64;
use anywhere_engine::{TunnelConfig, VlessUdpMode};
use anywhere_platform::TunDevice;
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::super::ss_server::tests::{
    destinations, echo, exchange_tcp, exchange_udp, open as open_flow, within,
};
use super::super::tls_server::tests::{Running, UUID, VISION, connect, file, load, run};
use super::super::tls_server::{handshake, serve};
use super::*;

const PRIVATE: [u8; 32] = [7; 32];

fn public() -> String {
    let key = anywhere_core::crypto::x25519::public_key_for(&PRIVATE).unwrap();
    base64::encode_url(&key)
}

/// Sends two records after each handshake and then echoes what it reads.
async fn target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let read = |name| std::fs::read(file(name)).unwrap();
    let tls = Arc::new(
        TlsServer::new(
            &read("test_certificate.pem"),
            &read("test_key.pem"),
            &["h2".into()],
        )
        .unwrap(),
    );
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = tls.clone();
            tokio::spawn(async move {
                let (mut reader, mut writer) = handshake(&stream, &tls).await.ok()?;
                for part in [&[1; 300][..], &[2; 77]] {
                    let mut output = Vec::new();
                    writer.append(part, &mut output).ok()?;
                    writer.flush(&mut output).ok()?;
                    write(&stream, &output).await.ok()?;
                }
                loop {
                    let mut output = Vec::new();
                    while let Some(data) = reader.next_payload().ok()? {
                        writer.append(&data, &mut output).ok()?;
                    }
                    writer.flush(&mut output).ok()?;
                    write(&stream, &output).await.ok()?;
                    super::read(&stream, reader.reserve().0).await.ok()?;
                }
                #[allow(unreachable_code)]
                Some(())
            });
        }
    });
    port
}

fn options(target: u16, flow: &str) -> Value {
    json!({
        "protocol": "vless", "listen": "[::]:1", "users": [{"uuid": UUID, "flow": flow}],
        "reality": {
            "target": format!("127.0.0.1:{target}"), "server_names": ["Localhost"],
            "private_key": base64::encode_url(&PRIVATE), "short_ids": ["", "0123abcd"],
        },
    })
}

fn node(flow: &str) -> Value {
    json!({
        "uuid": UUID, "flow": flow, "encryption": "none", "transport": "raw",
        "security": "reality",
        "reality": {
            "serverName": "localhost", "publicKey": public(), "shortId": "0123abcd",
            "fingerprint": "chrome_155",
        },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_reach_every_destination_type() {
    within(async {
        let target = target().await;
        let (port, _echo) = echo().await;
        for (flow, udp) in [("", VlessUdpMode::Native), (VISION, VlessUdpMode::Xudp)] {
            let server = run(&options(target, flow));
            let client = connect("127.0.0.1", server.port, "vless", node(flow), udp);
            for destination in destinations(port) {
                exchange_tcp(&client, destination.clone(), 0).await;
                exchange_tcp(&client, destination.clone(), 3_000_001).await;
                exchange_udp(&client, destination).await;
            }
            let stats = server.device.stats().await.unwrap();
            assert_eq!(stats.failed_flows, 0);
        }
    })
    .await;
}

fn stranger() -> TlsClient {
    let tls = json!({
        "serverName": "localhost", "insecureSkipVerify": true, "alpn": ["h2"],
        "fingerprint": "chrome_155",
    });
    TlsClient::new(serde_json::from_value(tls).unwrap(), Dialer::system())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_talk_to_the_target() {
    within(async {
        let target = target().await;
        let server = run(&options(target, VISION));
        let connection = stranger().connect("127.0.0.1", server.port).await.unwrap();
        assert_eq!(connection.negotiated_alpn(), Some("h2"));
        connection.send(Bytes::from_static(b"ping")).await.unwrap();
        let mut data = Vec::new();
        while data.len() < 300 + 77 + 4 {
            data.extend_from_slice(&connection.receive().await.unwrap().unwrap());
        }
        assert!(data.ends_with(b"ping"));

        // Wrong clients see the same, and nothing they send leaves the server.
        let (port, _echo) = echo().await;
        for (field, value) in [
            ("shortId", json!("0123abce")),
            ("serverName", json!("example.com")),
            ("publicKey", json!(base64::encode_url(&[9; 32]))),
        ] {
            let mut node = node(VISION);
            node["reality"][field] = value;
            let client = connect("127.0.0.1", server.port, "vless", node, VlessUdpMode::Xudp);
            let mut stream = open_flow(&client, destinations(port)[0].clone()).await;
            let mut data = Vec::new();
            let _ = stream.write_all(b"x").await;
            let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut data)).await;
            assert!(data.is_empty());
        }
        let stats = server.device.stats().await.unwrap();
        assert_eq!((stats.uploaded_bytes, stats.tcp_connections), (0, 0));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probes_cannot_tell_the_server_from_the_target() {
    within(async {
        // Not TLS, so every byte and the end of the stream can be compared.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let _ = stream.read_to_end(&mut data).await;
                    data.reverse();
                    let _ = stream.write_all(&data).await;
                });
            }
        });
        let server = run(&options(target, VISION));
        let large = vec![9; 1_000_000];
        for probe in [
            &b""[..],
            b"GET / HTTP/1.1\r\n\r\n",
            b"\x16\x03\x01\x02\0\x01",
            &large,
        ] {
            for port in [target, server.port] {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                stream.write_all(probe).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.unwrap();
                answer.reverse();
                assert!(answer == probe);
            }
        }
    })
    .await;
}

/// The sizes of the records that a client receives before it sends application data.
async fn sizes(port: u16, start: impl FnOnce(u16)) -> Vec<usize> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data = Arc::new(Mutex::new(Vec::new()));
    start(listener.local_addr().unwrap().port());
    let (near, _) = listener.accept().await.unwrap();
    let far = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let copied = data.clone();
    let task = tokio::spawn(async move {
        let up = copy(&near, &far);
        let down = async {
            loop {
                let mut part = BytesMut::with_capacity(COPY);
                read(&far, &mut part).await?;
                copied.lock().unwrap().extend_from_slice(&part);
                write(&near, &part).await?;
            }
            #[allow(unreachable_code)]
            io::Result::Ok(())
        };
        tokio::try_join!(up, down)
    });
    sleep(Duration::from_secs(1)).await;
    task.abort();
    let data = data.lock().unwrap();
    let (mut rest, mut sizes) = (&data[..], Vec::new());
    while let Some((header, body)) = rest.split_first_chunk::<5>() {
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        sizes.push(length);
        rest = &body[length..];
    }
    sizes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_have_the_sizes_of_the_target() {
    within(async {
        let target = target().await;
        let server: Running = run(&options(target, VISION));
        // Learning what follows the handshake takes five seconds.
        sleep(Duration::from_secs(6)).await;
        let direct = sizes(target, |port| {
            tokio::spawn(async move {
                let _connection = stranger().connect("127.0.0.1", port).await;
                std::future::pending::<()>().await;
            });
        })
        .await;
        let mut clients = Vec::new();
        let ours = sizes(server.port, |port| {
            let client = connect("127.0.0.1", port, "vless", node(VISION), VlessUdpMode::Xudp);
            clients.push(client.sockets());
            tokio::spawn(async move {
                // The destination does not exist, so nothing follows the handshake.
                let destination = "127.0.0.1:1".parse().unwrap();
                let mut stream =
                    open_flow(&client, anywhere_engine::Destination::Address(destination)).await;
                let _ = stream.write_all(b"x").await;
                std::future::pending::<()>().await;
            });
        })
        .await;
        assert!(direct.len() >= 5 && direct[direct.len() - 2..] == [317, 94]);
        // The size of an ECDSA signature varies.
        for (ours, direct) in ours.iter().zip(&direct) {
            assert!(ours.abs_diff(*direct) <= 3, "{ours} {direct}");
        }
        assert!(ours.len() >= direct.len());
        assert_eq!(ours[direct.len() - 2..direct.len()], [317, 94]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_target_is_not_the_server() {
    within(async {
        for listen in ["127.0.0.1:0", "[::]:0"] {
            let listener = TcpListener::bind(listen).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let device =
                TunDevice::start_sockets(Dialer::system(), TunnelConfig::default()).unwrap();
            let served = serve(
                listener,
                load(&options(port, VISION)).unwrap(),
                watch::channel(Dialer::system()).1,
                device.sockets(),
            );
            assert_eq!(
                served.await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    })
    .await;
}

#[test]
fn configuration() {
    let valid = options(443, VISION);
    assert!(load(&valid).is_ok());
    for (field, value) in [
        ("target", json!("example.com")),
        ("target", json!(":443")),
        ("target", json!("example.com:0")),
        ("server_names", json!([])),
        ("server_names", json!([""])),
        ("server_names", json!(["example.com "])),
        ("server_names", json!(["example.com:443"])),
        ("target", json!("https://example.com:443")),
        ("target", json!("example.com:443:443")),
        ("private_key", json!("short")),
        ("short_ids", json!([])),
        ("short_ids", json!(["0123456789abcdef00"])),
        ("short_ids", json!(["xy"])),
        ("max_time", json!(1)),
    ] {
        let mut options = valid.clone();
        options["reality"][field] = value;
        assert!(load(&options).is_err(), "{options}");
    }
    for (field, value) in [
        ("alpn", json!(["h2"])),
        (
            "certificate",
            file("test_certificate.pem").to_string_lossy().into(),
        ),
        ("reality", Value::Null),
    ] {
        let mut options = valid.clone();
        options[field] = value;
        assert!(load(&options).is_err(), "{options}");
    }
}
