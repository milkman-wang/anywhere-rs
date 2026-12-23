use std::path::PathBuf;

use anywhere_core::networking::transport::Dialer;
use anywhere_engine::{TunnelConfig, VlessUdpMode};
use anywhere_platform::{TunDevice, TunnelProfile};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep;

use super::ss_server::bind_tcp;
use super::ss_server::tests::{destinations, echo, exchange_tcp, exchange_udp, open, within};
use super::*;

pub(in super::super) const UUID: &str = "11111111-2222-4333-8444-555555555555";
pub(in super::super) const VISION: &str = "xtls-rprx-vision";

/// The tests may run on another machine than the build.
pub(in super::super) fn file(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("anywhere-{}-{name}", std::process::id()));
    let data = match name {
        "test_key.pem" => include_str!("test_key.pem"),
        _ => include_str!("test_certificate.pem"),
    };
    static WRITE: Mutex<()> = Mutex::new(());
    let _guard = WRITE.lock();
    if !path.exists() {
        std::fs::write(&path, data).unwrap();
    }
    path
}

fn options(protocol: &str, user: Value) -> Value {
    json!({
        "protocol": protocol, "listen": "[::]:1", "users": [{"password": "other"}, user],
        "certificate": file("test_certificate.pem"), "key": file("test_key.pem"),
        "alpn": ["h2", "http/1.1"],
    })
}

pub(in super::super) fn load(options: &Value) -> io::Result<Server> {
    parse(options).map(|server| match server {
        Loaded::Tls(server) => server,
        Loaded::Hysteria(_) => panic!("another protocol"),
    })
}

pub(in super::super) fn parse(options: &Value) -> io::Result<Loaded> {
    // Tests run in parallel.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let name = format!(
        "anywhere-server-{}-{}.json",
        std::process::id(),
        NEXT.fetch_add(1, Relaxed)
    );
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, options.to_string()).unwrap();
    let server = super::load(&path);
    std::fs::remove_file(path).unwrap();
    server
}

pub(in super::super) struct Running {
    pub device: TunDevice,
    pub port: u16,
    _tasks: JoinSet<io::Result<()>>,
}

fn start(protocol: &str, user: Value) -> Running {
    let mut options = options(protocol, user);
    if protocol == "vless" {
        options["users"].as_array_mut().unwrap().remove(0);
    }
    run(&options)
}

pub(in super::super) fn run(options: &Value) -> Running {
    let server = load(options).unwrap();
    let device = TunDevice::start_sockets(Dialer::system(), TunnelConfig::default()).unwrap();
    let listener = bind_tcp("[::]:0".parse().unwrap(), None).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    let dialer = watch::channel(Dialer::system()).1;
    tasks.spawn(serve(listener, server, dialer, device.sockets()));
    Running {
        device,
        port,
        _tasks: tasks,
    }
}

fn client(ip: &str, port: u16, protocol: &str, user: &Value, udp: VlessUdpMode) -> TunDevice {
    let tls = json!({
        "serverName": "localhost", "insecureSkipVerify": true, "alpn": ["h2", "http/1.1"],
    });
    let mut node = if protocol == "vless" {
        json!({"encryption": "none", "transport": "raw", "security": "tls", "tls": tls})
    } else {
        json!({"security": {"type": "tls", "tls": tls}})
    };
    for (key, value) in user.as_object().unwrap() {
        node[key] = value.clone();
    }
    connect(ip, port, protocol, node, udp)
}

pub(in super::super) fn connect(
    ip: &str,
    port: u16,
    protocol: &str,
    node: Value,
    udp: VlessUdpMode,
) -> TunDevice {
    let node = json!({
        "serverAddress": ip, "serverPort": port,
        "outbound": {"protocol": protocol, protocol: node},
    });
    let mut config = TunnelProfile::from_json(
        Some(&node.to_string()),
        r#"{"proxyMode":"strictGlobal"}"#,
        "",
        &[],
    )
    .unwrap()
    .config();
    config.vless_udp = udp;
    TunDevice::start_sockets(Dialer::system(), config).unwrap()
}

fn users() -> [(&'static str, Value); 4] {
    [
        ("trojan", json!({"password": "secret"})),
        ("anytls", json!({"password": "secret"})),
        ("vless", json!({"uuid": UUID})),
        ("vless", json!({"uuid": UUID, "flow": VISION})),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_protocol_reaches_every_destination_type() {
    within(async {
        let (port, _echo) = echo().await;
        for (protocol, user) in users() {
            let server = start(protocol, user.clone());
            for (ip, udp) in [
                ("127.0.0.1", VlessUdpMode::Xudp),
                ("::1", VlessUdpMode::Native),
            ] {
                if user.get("flow").is_some() && udp == VlessUdpMode::Native {
                    continue;
                }
                let client = client(ip, server.port, protocol, &user, udp);
                for destination in destinations(port) {
                    exchange_tcp(&client, destination.clone(), 0).await;
                    exchange_tcp(&client, destination.clone(), 3_000_001).await;
                    exchange_udp(&client, destination.clone()).await;
                    // AnyTLS sends the next stream over the same connection.
                    exchange_tcp(&client, destination, 70_001).await;
                }
            }
            let stats = server.device.stats().await.unwrap();
            assert_eq!(stats.failed_flows, 0, "{protocol} {user}");
        }
    })
    .await;
}

/// Records that look like a TLS 1.3 connection to Vision.
fn inner_tls() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let record = |kind: u8, body: &[u8]| {
        let mut record = vec![kind, 3, 3];
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    };
    let mut hello = vec![2, 0, 0, 0, 3, 3];
    hello.extend([7; 32]);
    hello.push(0);
    hello.extend([0x13, 0x01, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    (
        record(22, &[1; 300]),
        record(22, &hello),
        record(23, &[9; 16000]),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vision_leaves_the_outer_tls_after_the_inner_handshake() {
    within(async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Destination::Address(upstream.local_addr().unwrap());
        let user = json!({"uuid": UUID, "flow": VISION});
        let server = start("vless", user.clone());
        let client = client("127.0.0.1", server.port, "vless", &user, VlessUdpMode::Xudp);
        let (client_hello, server_hello, data) = inner_tls();
        let mut near = open(&client, target).await;
        near.write_all(&client_hello).await.unwrap();
        let (mut far, _) = upstream.accept().await.unwrap();
        let mut buffer = vec![0; data.len()];
        far.read_exact(&mut buffer[..client_hello.len()])
            .await
            .unwrap();
        far.write_all(&server_hello).await.unwrap();
        near.read_exact(&mut buffer[..server_hello.len()])
            .await
            .unwrap();
        for _ in 0..200 {
            for (from, to) in [(&mut near, &mut far)] {
                from.write_all(&data).await.unwrap();
                to.read_exact(&mut buffer).await.unwrap();
                assert!(buffer == data);
                to.write_all(&data).await.unwrap();
                from.read_exact(&mut buffer).await.unwrap();
                assert!(buffer == data);
            }
        }
        #[cfg(target_os = "linux")]
        assert!(server.device.stats().await.unwrap().spliced_bytes > 2 * 150 * 16000);
        far.shutdown().await.unwrap();
        assert_eq!(near.read(&mut buffer).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_credentials_reach_nothing() {
    within(async {
        let (port, _echo) = echo().await;
        for (protocol, user) in users() {
            let server = start(protocol, user.clone());
            let mut wrong = user.clone();
            if protocol == "vless" {
                wrong["uuid"] = json!("11111111-2222-4333-8444-555555555556");
            } else {
                wrong["password"] = json!("Secret");
            }
            let mut attempts = vec![wrong];
            if user.get("flow").is_some() {
                attempts.push(json!({"uuid": UUID}));
            } else if protocol == "vless" {
                attempts.push(json!({"uuid": UUID, "flow": VISION}));
            }
            for user in attempts {
                let client = client(
                    "127.0.0.1",
                    server.port,
                    protocol,
                    &user,
                    VlessUdpMode::Xudp,
                );
                let mut stream = open(&client, destinations(port)[0].clone()).await;
                let mut data = Vec::new();
                let _ = stream.write_all(b"x").await;
                let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut data)).await;
                assert!(data.is_empty(), "{protocol} {user}");
            }
            let stats = server.device.stats().await.unwrap();
            assert_eq!((stats.uploaded_bytes, stats.tcp_connections), (0, 0));
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anytls_reports_refused_streams_and_ends_with_the_client() {
    within(async {
        let user = json!({"password": "secret"});
        let server = start("anytls", user.clone());
        let client = client(
            "127.0.0.1",
            server.port,
            "anytls",
            &user,
            VlessUdpMode::Xudp,
        );
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let mut stream = open(&client, Destination::Address(address)).await;
        let mut data = Vec::new();
        let _ = stream.read_to_end(&mut data).await;
        assert!(data.is_empty());

        // The server's own flow ends soon after the client leaves.
        let quiet = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Destination::Address(quiet.local_addr().unwrap());
        let mut stream = open(&client, target.clone()).await;
        stream.write_all(b"request").await.unwrap();
        let (mut far, _) = quiet.accept().await.unwrap();
        far.read_exact(&mut [0; 7]).await.unwrap();
        drop(stream);
        assert_eq!(far.read(&mut [0; 1]).await.unwrap(), 0);
        idle(&server).await;

        // The client does not answer when the other side ends the stream.
        let mut stream = open(&client, target).await;
        stream.write_all(b"request").await.unwrap();
        let (far, _) = quiet.accept().await.unwrap();
        drop(far);
        idle(&server).await;
    })
    .await;
}

async fn idle(server: &Running) {
    while server.device.stats().await.unwrap().tcp_connections != 0 {
        sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn configuration_and_certificate_renewal() {
    let valid = options("trojan", json!({"name": "a", "password": "secret"}));
    let mut server = load(&valid).unwrap();
    for (field, value) in [
        ("listen", json!("[::]:0")),
        ("protocol", json!("vmess")),
        ("users", json!([])),
        ("users", json!([{"password": ""}])),
        ("users", json!([{"password": "a"}, {"password": "a"}])),
        ("users", json!([{"password": "a", "flow": VISION}])),
        ("certificate", file("test_key.pem").to_string_lossy().into()),
        ("key", json!("/nonexistent")),
        ("alpn", json!([""])),
        ("fallback", json!("127.0.0.1:80")),
    ] {
        let mut options = valid.clone();
        options[field] = value;
        assert!(load(&options).is_err(), "{options}");
    }
    for user in [
        json!({"uuid": "short-but-valid"}),
        json!({"uuid": UUID, "flow": VISION}),
    ] {
        let mut options = options("vless", user);
        options["users"].as_array_mut().unwrap().remove(0);
        assert!(load(&options).is_ok());
    }
    let mut unknown = options("vless", json!({"uuid": UUID, "flow": "xtls-rprx-direct"}));
    unknown["users"].as_array_mut().unwrap().remove(0);
    assert!(load(&unknown).is_err());

    let tls = server.certificate.current(&server.configuration);
    let expire = |server: &mut Server| {
        let certificate = server.certificate.current.get_mut().unwrap();
        certificate.checked = Instant::now().checked_sub(CERTIFICATE_CHECK).unwrap();
        certificate.modified = [None; 2];
    };
    assert!(Arc::ptr_eq(
        &tls,
        &server.certificate.current(&server.configuration)
    ));
    expire(&mut server);
    assert!(!Arc::ptr_eq(
        &tls,
        &server.certificate.current(&server.configuration)
    ));
    let tls = server.certificate.current(&server.configuration);
    server.configuration.key = Some("/nonexistent".into());
    expire(&mut server);
    assert!(Arc::ptr_eq(
        &tls,
        &server.certificate.current(&server.configuration)
    ));
}
