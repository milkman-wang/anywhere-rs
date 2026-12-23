use anywhere_core::networking::protocols::http3;
use anywhere_core::networking::protocols::quic::{QuicConfig, QuicConnection};
use anywhere_core::networking::transport::Dialer;
use anywhere_engine::TunnelConfig;
use anywhere_platform::{TunDevice, TunnelProfile};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::super::ss_server::bind_udp;
use super::super::ss_server::tests::{
    destinations, echo, exchange_tcp, exchange_udp, open, within,
};
use super::super::tls_server::Loaded;
use super::super::tls_server::tests::{file, parse};
use super::*;

fn options(extra: Value) -> Value {
    let mut options = json!({
        "protocol": "hysteria2", "listen": "[::]:1",
        "users": [{"password": "other"}, {"password": "secret"}],
        "certificate": file("test_certificate.pem"), "key": file("test_key.pem"),
    });
    for (key, value) in extra.as_object().unwrap() {
        options[key] = value.clone();
    }
    options
}

struct Running {
    device: TunDevice,
    port: u16,
    tasks: JoinSet<io::Result<()>>,
}

fn start(extra: Value, port: u16) -> Running {
    let Loaded::Hysteria(server) = parse(&options(extra)).unwrap() else {
        panic!("another protocol");
    };
    let device = TunDevice::start_sockets(Dialer::system(), TunnelConfig::default()).unwrap();
    let socket = bind_udp(SocketAddr::new("::".parse().unwrap(), port), None).unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    tasks.spawn(serve(socket, server, device.sockets()));
    Running {
        device,
        port,
        tasks,
    }
}

fn client(ip: &str, port: u16, extra: Value) -> TunDevice {
    let mut node = json!({
        "password": "secret", "congestionControl": "bbr", "serverName": "localhost",
        "insecureSkipVerify": true,
    });
    for (key, value) in extra.as_object().unwrap() {
        node[key] = value.clone();
    }
    let node = json!({
        "serverAddress": ip, "serverPort": port,
        "outbound": {"protocol": "hysteria", "hysteria": node},
    });
    let config = TunnelProfile::from_json(
        Some(&node.to_string()),
        r#"{"proxyMode":"strictGlobal"}"#,
        "",
        &[],
    )
    .unwrap()
    .config();
    TunDevice::start_sockets(Dialer::system(), config).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_option_reaches_every_destination_type() {
    within(async {
        let (port, _echo) = echo().await;
        let salamander = json!({"type": "salamander", "password": "mask"});
        let gecko = json!({"type": "gecko", "password": "mask"});
        let brutal = json!({
            "congestionControl": "brutal", "uploadMbps": 500, "downloadMbps": 500,
        });
        let mut tasks = JoinSet::new();
        for (server, node) in [
            (json!({}), json!({})),
            (json!({"up_mbps": 300, "down_mbps": 200}), brutal.clone()),
            (json!({"ignore_client_bandwidth": true}), brutal),
            (
                json!({"obfuscation": salamander}),
                json!({"obfuscation": salamander}),
            ),
            (json!({"obfuscation": gecko}), json!({"obfuscation": gecko})),
        ] {
            tasks.spawn(async move {
                let server = start(server, 0);
                let clients = ["127.0.0.1", "::1"].map(|ip| client(ip, server.port, node.clone()));
                for client in &clients {
                    for destination in destinations(port) {
                        exchange_tcp(client, destination.clone(), 0).await;
                        exchange_tcp(client, destination.clone(), 3_000_001).await;
                        exchange_udp(client, destination.clone()).await;
                        exchange_tcp(client, destination, 70_001).await;
                    }
                }
                // The client reports the end of a stream after a while.
                while server.device.stats().await.unwrap().tcp_connections != 0 {
                    sleep(Duration::from_millis(20)).await;
                }
                let stats = server.device.stats().await.unwrap();
                assert_eq!(stats.failed_flows, 0, "{node}");
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_and_clients_share_the_socket() {
    within(async {
        let (port, _echo) = echo().await;
        let server = start(json!({}), 0);
        let mut tasks = JoinSet::new();
        for index in 0..6 {
            let ip = ["127.0.0.1", "::1"][index % 2];
            let client = Arc::new(client(ip, server.port, json!({})));
            for stream in 0..20 {
                let client = client.clone();
                let destination = destinations(port)[stream % 3].clone();
                tasks.spawn(async move {
                    exchange_tcp(&client, destination, 100_000 + 7777 * stream).await;
                });
            }
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_passwords_reach_nothing() {
    within(async {
        let (port, _echo) = echo().await;
        let obfuscation = json!({"type": "salamander", "password": "mask"});
        for (server, node) in [
            (json!({}), json!({"password": "Secret"})),
            (
                json!({"obfuscation": obfuscation}),
                json!({"obfuscation": {"type": "salamander", "password": "Mask"}}),
            ),
            (json!({"obfuscation": obfuscation}), json!({})),
        ] {
            let server = start(server, 0);
            let client = client("127.0.0.1", server.port, node.clone());
            let mut stream = open(&client, destinations(port)[0].clone()).await;
            let mut data = Vec::new();
            let _ = stream.write_all(b"x").await;
            let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut data)).await;
            assert!(data.is_empty(), "{node}");
            let stats = server.device.stats().await.unwrap();
            assert_eq!((stats.uploaded_bytes, stats.tcp_connections), (0, 0));
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_direction_ends_on_its_own_and_errors_arrive() {
    within(async {
        let server = start(json!({}), 0);
        let client = client("127.0.0.1", server.port, json!({}));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Destination::Address(upstream.local_addr().unwrap());

        // The remote finishes first, and the client still uploads.
        let mut near = open(&client, target.clone()).await;
        let (mut far, _) = upstream.accept().await.unwrap();
        far.write_all(b"bye").await.unwrap();
        far.shutdown().await.unwrap();
        let mut data = Vec::new();
        near.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"bye");
        near.write_all(&[7; 200_000]).await.unwrap();
        drop(near);
        data.clear();
        far.read_to_end(&mut data).await.unwrap();
        assert_eq!(data.len(), 200_000);

        // A reset from the remote must not look like a complete download.
        let mut near = open(&client, target).await;
        let (mut far, _) = upstream.accept().await.unwrap();
        far.write_all(b"part").await.unwrap();
        near.read_exact(&mut [0; 4]).await.unwrap();
        far.set_zero_linger().unwrap();
        drop(far);
        assert!(!matches!(near.read(&mut [0; 4]).await, Ok(1..)));
        while client.stats().await.unwrap().failed_flows == 0 {
            sleep(Duration::from_millis(20)).await;
        }

        let closed = upstream.local_addr().unwrap();
        drop(upstream);
        let mut near = open(&client, Destination::Address(closed)).await;
        let started = Instant::now();
        assert!(!matches!(near.read(&mut [0; 4]).await, Ok(1..)));
        assert!(started.elapsed() < Duration::from_secs(5));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flows_end_with_the_client() {
    within(async {
        let server = start(json!({}), 0);
        let client = client("127.0.0.1", server.port, json!({}));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Destination::Address(upstream.local_addr().unwrap());
        let _near = open(&client, target).await;
        let (mut far, _) = upstream.accept().await.unwrap();
        far.write_all(b"data").await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);
        let _ = far.read(&mut [0; 4]).await;
        while server.device.stats().await.unwrap().tcp_connections != 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_notice_a_restart() {
    within(async {
        let (port, _echo) = echo().await;
        let mut server = start(json!({}), 0);
        let client = client("127.0.0.1", server.port, json!({}));
        exchange_tcp(&client, destinations(port)[0].clone(), 100).await;
        let address = server.port;
        server.tasks.shutdown().await;
        drop(server);
        // Its last tasks release the socket on their own.
        while bind_udp(SocketAddr::new("::".parse().unwrap(), address), None).is_err() {
            sleep(Duration::from_millis(10)).await;
        }
        // Without the closing packets of the first server, its successor resets the client.
        let _server = start(json!({}), address);
        // This request may still use the old connection and fail with it.
        let near = open(&client, destinations(port)[0].clone()).await;
        let _ = { near }.read(&mut [0; 1]).await;
        exchange_tcp(&client, destinations(port)[0].clone(), 100).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_request_can_be_a_packet() {
    within(async {
        let (port, _echo) = echo().await;
        let server = start(json!({}), 0);
        let client = client("127.0.0.1", server.port, json!({}));
        exchange_udp(&client, destinations(port)[0].clone()).await;
    })
    .await;
}

/// Without the engine, for streams that our own client would not send.
async fn authenticated(port: u16) -> (QuicConnection, http3::Client) {
    let mut options = QuicConfig::new("localhost", vec!["h3".into()]);
    options.allow_insecure = true;
    options.datagrams = true;
    let quic = QuicConnection::connect(&Dialer::system(), "127.0.0.1", port, options)
        .await
        .unwrap();
    let http = http3::Client::connect(quic.clone()).await.unwrap();
    let request = http::Request::post("https://hysteria/auth")
        .header("hysteria-auth", "secret")
        .body(())
        .unwrap();
    let stream = http.request(request, true).await.unwrap();
    assert_eq!(stream.response().await.unwrap().status().as_u16(), 233);
    (quic, http)
}

fn request(address: &str) -> Vec<u8> {
    let mut data = vec![0x44, 0x01, address.len() as u8];
    data.extend(address.as_bytes());
    data.push(0);
    data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_incomplete_request_affects_no_other_stream() {
    within(async {
        let (port, _echo) = echo().await;
        let server = start(json!({}), 0);
        let (quic, _http) = authenticated(server.port).await;
        let live = quic.open_bi().await.unwrap();
        let target = request(&format!("127.0.0.1:{port}"));
        live.send(target.into()).await.unwrap();
        live.receive().await.unwrap().unwrap();
        for data in [&[][..], &[0x44], &[0x44, 1, 5, b'1'], &[0x44, 1, 0, 0]] {
            let odd = quic.open_bi().await.unwrap();
            odd.write(data.to_vec().into(), true).await.unwrap();
        }
        sleep(Duration::from_millis(300)).await;
        live.send((&b"still"[..]).into()).await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"still") {
            data.extend(live.receive().await.unwrap().unwrap());
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_close_still_delivers_the_upload() {
    within(async {
        let server = start(json!({}), 0);
        let (quic, _http) = authenticated(server.port).await;
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut data = request(&upstream.local_addr().unwrap().to_string());
        data.extend([7; 100_000]);
        let near = quic.open_bi().await.unwrap();
        near.write(data.into(), true).await.unwrap();
        near.close(0);
        let (mut far, _) = upstream.accept().await.unwrap();
        let mut data = Vec::new();
        far.read_to_end(&mut data).await.unwrap();
        assert_eq!(data.len(), 100_000);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_incomplete_upload_does_not_look_complete() {
    within(async {
        for ends_first in [false, true] {
            let server = start(json!({}), 0);
            let (quic, _http) = authenticated(server.port).await;
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let near = quic.open_bi().await.unwrap();
            let target = request(&upstream.local_addr().unwrap().to_string());
            near.send(target.into()).await.unwrap();
            let (mut far, _) = upstream.accept().await.unwrap();
            if ends_first {
                far.shutdown().await.unwrap();
                sleep(Duration::from_millis(100)).await;
            }
            near.send(vec![7; 100_000].into()).await.unwrap();
            far.read_exact(&mut vec![0; 100_000]).await.unwrap();
            // On a busy path, the closing packet could be lost.
            sleep(Duration::from_millis(100)).await;
            quic.close_with_error(0x100, "");
            assert!(far.read(&mut [0; 1]).await.is_err());
        }

        // An application resets its connection to our client.
        let server = start(json!({}), 0);
        let client = client("127.0.0.1", server.port, json!({}));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Destination::Address(upstream.local_addr().unwrap());
        let mut near = open(&client, target).await;
        near.write_all(&[7; 10_000]).await.unwrap();
        let (mut far, _) = upstream.accept().await.unwrap();
        far.read_exact(&mut [0; 10_000]).await.unwrap();
        near.set_zero_linger().unwrap();
        drop(near);
        assert!(far.read(&mut [0; 1]).await.is_err());
    })
    .await;
}

#[test]
fn rejects_options_of_other_protocols() {
    for extra in [
        json!({"alpn": ["h2"]}),
        json!({"users": []}),
        json!({"users": [{"uuid": "11111111-2222-4333-8444-555555555555"}]}),
        json!({"obfuscation": {"type": "unknown", "password": "mask"}}),
        json!({"obfuscation": {"type": "salamander", "password": ""}}),
        json!({"protocol": "trojan", "up_mbps": 5}),
        json!({"protocol": "anytls", "ignore_client_bandwidth": true}),
    ] {
        assert!(parse(&options(extra.clone())).is_err(), "{extra}");
    }
    assert!(parse(&options(json!({"up_mbps": 5, "down_mbps": 6}))).is_ok());
}
