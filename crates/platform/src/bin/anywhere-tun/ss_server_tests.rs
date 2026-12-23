use anywhere_core::crypto::aead::{Aead, AeadAlgorithm};
use anywhere_core::networking::protocols::shadowsocks::{
    ShadowsocksConfiguration, ShadowsocksUdpCodec, ShadowsocksUdpMode,
};
use anywhere_core::networking::transport::Dialer;
use anywhere_engine::TunnelConfig;
use anywhere_platform::{TunDevice, TunnelProfile};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const AES128: &str = "2022-blake3-aes-128-gcm";
const AES256: &str = "2022-blake3-aes-256-gcm";
const CHACHA: &str = "2022-blake3-chacha20-poly1305";
const KEY16: [&str; 3] = [
    "AQEBAQEBAQEBAQEBAQEBAQ==",
    "AgICAgICAgICAgICAgICAg==",
    "AwMDAwMDAwMDAwMDAwMDAw==",
];
const KEY32: [&str; 3] = [
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
];

struct Server {
    device: TunDevice,
    port: u16,
    tasks: JoinSet<io::Result<()>>,
}

pub(in super::super) async fn within<T>(future: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(20), future).await.unwrap()
}

/// Binds TCP and UDP to the same port. Another program may have one of them.
fn bind_pair<T>(udp: impl Fn(SocketAddr) -> io::Result<T>) -> (TcpListener, T) {
    std::iter::repeat_with(|| {
        let tcp = bind_tcp("[::]:0".parse().unwrap(), None).unwrap();
        udp(tcp.local_addr().unwrap()).map(|udp| (tcp, udp))
    })
    .take(20)
    .find_map(Result::ok)
    .unwrap()
}

fn serve(method: &str, password: &str, users: &[&str], config: TunnelConfig) -> Server {
    let users: Vec<_> = users.iter().map(|p| json!({"password": p})).collect();
    let options = json!({
        "listen": "[::]:1", "method": method, "password": password, "users": users,
    });
    let server = ShadowsocksServer::new(&serde_json::from_value(options).unwrap()).unwrap();
    let server = Arc::new(server);
    let (tcp, udp) = bind_pair(|address| bind_udp(address, None));
    let port = tcp.local_addr().unwrap().port();
    let device = TunDevice::start_sockets(Dialer::system(), config).unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(serve_tcp(tcp, server.clone(), device.sockets()));
    tasks.spawn(serve_udp(udp, server, device.sockets()));
    Server {
        device,
        port,
        tasks,
    }
}

fn proxy(ip: &str, port: u16, method: &str, password: &str) -> TunnelConfig {
    let node = json!({
        "serverAddress": ip, "serverPort": port,
        "outbound": {
            "protocol": "shadowsocks",
            "shadowsocks": {"method": method, "password": password},
        },
    });
    TunnelProfile::from_json(
        Some(&node.to_string()),
        r#"{"proxyMode":"strictGlobal"}"#,
        "",
        &[],
    )
    .unwrap()
    .config()
}

fn client(ip: &str, port: u16, method: &str, password: &str) -> TunDevice {
    TunDevice::start_sockets(Dialer::system(), proxy(ip, port, method, password)).unwrap()
}

pub(in super::super) async fn open(device: &TunDevice, destination: Destination) -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stream, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let ingress = device.sockets();
    ingress.tcp(accepted.unwrap().0, destination, None).unwrap();
    stream.unwrap()
}

/// Greets TCP clients, then echoes until they close their side. Echoes UDP packets.
pub(in super::super) async fn echo() -> (u16, JoinSet<()>) {
    let (tcp, udp) = bind_pair(|address| {
        let udp = socket(address, Type::DGRAM, None)?;
        udp.bind(&address.into())?;
        UdpSocket::from_std(udp.into())
    });
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                if writer.write_all(b"hello").await.is_ok() {
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                }
            });
        }
    });
    tasks.spawn(async move {
        let mut data = vec![0; 65535];
        loop {
            let (n, source) = udp.recv_from(&mut data).await.unwrap();
            udp.send_to(&data[..n], source).await.unwrap();
        }
    });
    (port, tasks)
}

pub(in super::super) fn destinations(port: u16) -> [Destination; 3] {
    [
        Destination::Address(SocketAddr::new("127.0.0.1".parse().unwrap(), port)),
        Destination::Address(SocketAddr::new("::1".parse().unwrap(), port)),
        Destination::Domain("localhost".into(), port),
    ]
}

pub(in super::super) async fn exchange_tcp(
    device: &TunDevice,
    destination: Destination,
    len: usize,
) {
    let mut stream = open(device, destination).await;
    let mut greeting = [0; 5];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"hello");
    let sent: Vec<_> = (0..len).map(|i| (i * i / 7 + i) as u8).collect();
    let (mut reader, mut writer) = stream.split();
    let mut received = vec![0; len];
    let (written, read) = tokio::join!(writer.write_all(&sent), reader.read_exact(&mut received));
    written.unwrap();
    read.unwrap();
    assert!(received == sent);
}

pub(in super::super) async fn exchange_udp(device: &TunDevice, destination: Destination) {
    let replies = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = device
        .sockets()
        .associate(move |_| Ok((replies.clone(), Vec::new())));
    let mut buffer = vec![0; 9000];
    for len in [1, 1200, 1452, 8000] {
        let payload = vec![len as u8; len];
        association.send(app.local_addr().unwrap(), destination.clone(), &payload);
        let (n, _) = app.recv_from(&mut buffer).await.unwrap();
        assert!(buffer[..n] == payload);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_client_reaches_every_destination_type() {
    within(async {
        let (port, _echo) = echo().await;
        for (method, keys, users) in [
            (AES128, KEY16, false),
            (AES256, KEY32, false),
            (CHACHA, KEY32, false),
            (AES128, KEY16, true),
            (AES256, KEY32, true),
        ] {
            let users = if users { &keys[1..] } else { &[] };
            let server = serve(method, keys[0], users, TunnelConfig::default());
            let passwords: Vec<_> = match users {
                [] => vec![keys[0].to_owned()],
                _ => users.iter().map(|u| format!("{}:{u}", keys[0])).collect(),
            };
            for (password, ip) in passwords.iter().zip(["127.0.0.1", "::1"]) {
                let client = client(ip, server.port, method, password);
                for destination in destinations(port) {
                    exchange_tcp(&client, destination.clone(), 0).await;
                    exchange_tcp(&client, destination.clone(), 3_000_001).await;
                    exchange_udp(&client, destination).await;
                }
            }
            assert_eq!(server.device.stats().await.unwrap().failed_flows, 0);
        }
    })
    .await;
}

#[tokio::test]
async fn domains_reach_the_engine_unresolved() {
    within(async {
        let (port, _echo) = echo().await;
        let server = serve(AES128, KEY16[0], &[], TunnelConfig::default());
        let client = client("127.0.0.1", server.port, AES128, KEY16[0]);
        let mut stream = open(&client, Destination::Domain("localhost".into(), port)).await;
        stream.read_exact(&mut [0; 5]).await.unwrap();
        let flows = server.device.active_flows().await.unwrap();
        assert_eq!(flows[0].domain.as_deref(), Some("localhost"));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_route_can_be_another_proxy() {
    within(async {
        let (port, _echo) = echo().await;
        let exit = serve(AES256, KEY32[0], &[], TunnelConfig::default());
        let route = proxy("127.0.0.1", exit.port, AES256, KEY32[0]);
        let entry = serve(CHACHA, KEY32[1], &[], route);
        let client = client("::1", entry.port, CHACHA, KEY32[1]);
        for destination in destinations(port) {
            exchange_tcp(&client, destination.clone(), 1_000_003).await;
            exchange_udp(&client, destination).await;
        }
    })
    .await;
}

struct Request {
    kind: u8,
    age: i64,
    padding: u16,
    payload: &'static [u8],
}

impl Default for Request {
    fn default() -> Self {
        Self {
            kind: 0,
            age: 0,
            padding: 9,
            payload: b"",
        }
    }
}

impl Request {
    /// Builds the wire format without the client code. The key is KEY16[0].
    fn encode(&self, salt: u8, port: u16) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
        hasher.update(&[1; 16]).update(&[salt; 16]);
        let key = hasher.finalize();
        let mut aead = Aead::new(AeadAlgorithm::Aes128Gcm, &key.as_bytes()[..16]).unwrap();
        let mut body = vec![1, 127, 0, 0, 1];
        body.extend(port.to_be_bytes());
        body.extend(self.padding.to_be_bytes());
        body.resize(body.len() + usize::from(self.padding), 0);
        body.extend(self.payload);
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
        let mut header = vec![self.kind];
        header.extend((now - self.age).to_be_bytes());
        header.extend((body.len() as u16).to_be_bytes());
        let mut wire = vec![salt; 16];
        let mut nonce = [0; 12];
        aead.seal_append(&nonce, &[], &header, &mut wire).unwrap();
        nonce[0] = 1;
        aead.seal_append(&nonce, &[], &body, &mut wire).unwrap();
        wire
    }
}

async fn request(port: u16, parts: &[&[u8]]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.set_nodelay(true)?;
    for part in parts {
        stream.write_all(part).await?;
        sleep(Duration::from_millis(30)).await;
    }
    let mut data = vec![0; 4096];
    let n = stream.read(&mut data).await?;
    data.truncate(n);
    Ok(data)
}

/// An echo may share a record with the greeting.
fn assert_reply(wire: &[u8], echo: usize) {
    let greeting = 16 + (27 + 16) + (5 + 16);
    let separate = if echo == 0 { 0 } else { (2 + 16) + (echo + 16) };
    let len = wire.len();
    assert!(
        len == greeting + echo || len == greeting + separate,
        "{len}"
    );
}

#[tokio::test]
async fn every_invalid_request_is_reset_without_a_reply() {
    within(async {
        let (port, _echo) = echo().await;
        let server = serve(AES128, KEY16[0], &[], TunnelConfig::default());
        for (salt, options) in [
            Request::default(),
            Request {
                age: 29,
                ..Request::default()
            },
            Request {
                age: -29,
                padding: 0,
                payload: b"x",
                ..Request::default()
            },
        ]
        .iter()
        .enumerate()
        {
            let wire = options.encode(salt as u8, port);
            // The variable header may arrive later than the fixed one.
            let reply = request(server.port, &[&wire[..43], &wire[43..]])
                .await
                .unwrap();
            // The greeting shares the first write with the response header.
            assert_reply(&reply, options.payload.len());
        }
        let replayed = Request::default().encode(0, port);
        let stale = |age, salt| {
            Request {
                age,
                ..Request::default()
            }
            .encode(salt, port)
        };
        let wrong_type = Request {
            kind: 1,
            ..Request::default()
        }
        .encode(12, port);
        let unpadded = Request {
            padding: 0,
            ..Request::default()
        }
        .encode(13, port);
        let own_port = Request::default().encode(14, server.port);
        let fresh = Request::default().encode(15, port);
        let mut corrupt = Request::default().encode(16, port);
        *corrupt.last_mut().unwrap() ^= 1;
        let cases: [(&str, &[&[u8]]); 10] = [
            ("replayed salt", &[&replayed]),
            ("old", &[&stale(32, 10)]),
            ("future", &[&stale(-32, 11)]),
            ("server type", &[&wrong_type]),
            ("no padding or payload", &[&unpadded]),
            ("loop", &[&own_port]),
            ("short first read", &[&fresh[..42]]),
            ("corrupt variable header", &[&corrupt]),
            ("one byte", &[&[7]]),
            ("noise", &[&[7; 5000]]),
        ];
        for (name, parts) in cases {
            let error = request(server.port, parts).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{name}");
        }
        for (method, password) in [
            (AES128, KEY16[1].to_owned()),
            (AES128, format!("{}:{}", KEY16[0], KEY16[1])),
            (AES256, KEY32[0].to_owned()),
        ] {
            let client = client("127.0.0.1", server.port, method, &password);
            let mut stream = open(&client, destinations(port)[0].clone()).await;
            let mut data = Vec::new();
            let _ = stream.read_to_end(&mut data).await;
            assert!(data.is_empty(), "{method} {password}");
        }
        // Only the payload of the last valid request passed.
        assert_eq!(server.device.stats().await.unwrap().uploaded_bytes, 1);

        // The client's half-close passes through, and the end is orderly.
        let mut stream = TcpStream::connect(("127.0.0.1", server.port))
            .await
            .unwrap();
        let wire = Request {
            payload: b"bye",
            ..Request::default()
        }
        .encode(20, port);
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_reply(&data, 3);
    })
    .await;
}

#[tokio::test]
async fn unknown_users_are_rejected() {
    within(async {
        let (port, _echo) = echo().await;
        let server = serve(AES128, KEY16[0], &KEY16[1..2], TunnelConfig::default());
        for password in [KEY16[0].to_owned(), format!("{}:{}", KEY16[0], KEY16[2])] {
            let client = client("127.0.0.1", server.port, AES128, &password);
            let mut stream = open(&client, destinations(port)[0].clone()).await;
            let mut data = Vec::new();
            let _ = stream.read_to_end(&mut data).await;
            assert!(data.is_empty());
        }
        assert_eq!(server.device.stats().await.unwrap().uploaded_bytes, 0);
    })
    .await;
}

#[tokio::test]
async fn idle_probes_do_not_lock_out_clients() {
    within(async {
        let (port, _echo) = echo().await;
        let server = serve(AES128, KEY16[0], &[], TunnelConfig::default());
        let mut probes = Vec::new();
        for _ in 0..HANDSHAKES {
            probes.push(
                TcpStream::connect(("127.0.0.1", server.port))
                    .await
                    .unwrap(),
            );
        }
        let wire = Request::default().encode(1, port);
        assert!(!request(server.port, &[&wire]).await.unwrap().is_empty());
        let error = probes[0].read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    })
    .await;
}

#[tokio::test]
async fn udp_sessions_follow_the_client_and_ignore_replays() {
    within(async {
        for (method, key) in [(AES128, KEY16[0]), (CHACHA, KEY32[0])] {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = upstream.local_addr().unwrap().port();
            let mut server = serve(method, key, &[], TunnelConfig::default());
            let codec = |password: &str| {
                let mode = ShadowsocksUdpMode::for_configuration(&ShadowsocksConfiguration {
                    password: password.into(),
                    method: method.into(),
                });
                ShadowsocksUdpCodec::new(mode.unwrap())
            };
            let mut client = codec(key);
            let mut wrong = codec(if key == KEY16[0] { KEY16[1] } else { KEY32[1] });
            let sockets = [
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                UdpSocket::bind("[::1]:0").await.unwrap(),
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ];
            for socket in &sockets {
                let ip = socket.local_addr().unwrap().ip();
                socket.connect((ip, server.port)).await.unwrap();
            }
            let mut buffer = vec![0; 2048];
            let mut plain = Vec::new();
            let mut source = None;
            for (index, socket) in sockets[..2].iter().enumerate() {
                let packet = client.encrypt(&[index as u8], "127.0.0.1", port).unwrap();
                socket.send(&packet).await.unwrap();
                let (n, from) = upstream.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], [index as u8]);
                assert_eq!(*source.get_or_insert(from), from);
                // Neither a replay nor a forgery moves the session.
                sockets[2].send(&packet).await.unwrap();
                let forged = wrong.encrypt(b"wrong", "127.0.0.1", port).unwrap();
                sockets[2].send(&forged).await.unwrap();
                sleep(Duration::from_millis(50)).await;
                upstream.send_to(b"reply", from).await.unwrap();
                let n = socket.recv(&mut buffer).await.unwrap();
                let reply = client.decrypt(&buffer[..n], &mut plain).unwrap();
                assert_eq!((reply.payload, reply.port), (&b"reply"[..], port));
            }
            assert!(upstream.try_recv_from(&mut buffer).is_err());
            assert!(sockets[2].try_recv(&mut buffer).is_err());

            // The server never relays to itself.
            let own = client.encrypt(b"loop", "127.0.0.1", server.port).unwrap();
            sockets[1].send(&own).await.unwrap();
            sleep(Duration::from_millis(50)).await;
            assert_eq!(server.device.stats().await.unwrap().udp_flows, 1);
            assert!(server.tasks.try_join_next().is_none());
        }
    })
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transparent_replies_can_share_the_port() {
    let server = bind_udp("0.0.0.0:0".parse().unwrap(), None).unwrap();
    let port = server.local_addr().unwrap().port();
    assert!(bind_udp(([0; 4], port).into(), None).is_err());
    let reply = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    reply.set_reuse_address(true).unwrap();
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    reply.bind(&address.into()).unwrap();
}

#[test]
fn configuration_file() {
    let path = std::env::temp_dir().join(format!("anywhere-ss-{}.json", std::process::id()));
    let write = |text: String| std::fs::write(&path, text).unwrap();
    write(format!(
        r#"{{"listen":"[::]:23333","method":"{AES256}","password":"{}","users":[{{"name":"a","password":"{}"}}],"udp":false}}"#,
        KEY32[0], KEY32[1]
    ));
    let (config, _) = load(&path).unwrap();
    assert!(config.tcp && !config.udp && config.users[0].name == "a");
    let parse = |args: &str| {
        let path = path.display();
        let args = format!("--direct --ss-server {path} {args}");
        super::super::Files::parse(args.split_whitespace().map(Into::into)).map(Option::unwrap)
    };
    assert!(!parse("").unwrap().use_tun());
    assert!(parse("--stdin-tun --socks 1080").unwrap().use_tun());
    assert!(parse("").unwrap().load_ss_server().unwrap().is_some());
    assert!(parse(&format!("--stats-file {}", path.display())).is_err());
    let valid = json!({"listen": "[::]:1", "method": AES128, "password": KEY16[0]});
    for (field, value) in [
        ("listen", json!("[::]:0")),
        ("listen", json!("23333")),
        ("method", json!("aes-128-gcm")),
        ("method", json!(AES256)),
        ("password", json!("secret")),
        ("password", json!(format!("{}:{}", KEY16[0], KEY16[1]))),
        (
            "users",
            json!([{"password": KEY16[1]}, {"password": KEY16[1]}]),
        ),
        ("users", json!([{"password": "x"}])),
        ("user", json!([])),
    ] {
        let mut config = valid.clone();
        config[field] = value;
        write(config.to_string());
        assert!(load(&path).is_err(), "{config}");
    }
    write(valid.to_string());
    assert!(load(&path).is_ok());
    std::fs::remove_file(&path).unwrap();
}
