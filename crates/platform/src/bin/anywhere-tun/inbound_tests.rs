use super::Files;

#[test]
fn listener_arguments() {
    let parse =
        |args: &str| Files::parse(args.split_whitespace().map(Into::into)).map(Option::unwrap);
    let options = parse("--direct --socks 1080 --socks-auth user:p:a --tproxy 12345").unwrap();
    assert!(!options.use_tun());
    assert_eq!(options.socks.unwrap(), "127.0.0.1:1080".parse().unwrap());
    assert_eq!(
        options.router.tproxy.unwrap(),
        "[::]:12345".parse().unwrap()
    );
    for args in [
        "--direct",
        "--direct --stdin-tun --tproxy 1234",
        "--direct --tun tun0 --socks [::1]:1080 --tproxy 127.0.0.1:1234",
    ] {
        assert!(parse(args).unwrap().use_tun());
    }
    for args in [
        "--tproxy 0",
        "--tproxy 65536",
        "--socks abc",
        "--socks 1 --socks 2",
        "--socks-auth a:b",
        "--socks 1 --socks-auth u:",
        "--stdin-tun --tun tun0",
        "--socks 1 --vnet-hdr",
    ] {
        assert!(parse(&format!("--direct {args}")).is_err(), "{args}");
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use anywhere_core::networking::dns::{TYPE_A, build_query};
    use anywhere_core::networking::protocols::core::socks_address;
    use anywhere_core::networking::transport::Dialer;
    use anywhere_engine::{Route, TunnelConfig};
    use anywhere_platform::{TunDevice, TunnelProfile};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::timeout;

    use super::super::{socks, tproxy};

    async fn mock_proxy() -> (TunDevice, TcpListener, UdpSocket) {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        let node = serde_json::json!({
            "serverAddress": "127.0.0.1",
            "serverPort": address.port(),
            "outbound": {
                "protocol": "shadowsocks",
                "shadowsocks": {"method":"none","password":""}
            }
        });
        let profile = TunnelProfile::from_json(
            Some(&node.to_string()),
            r#"{"proxyMode":"strictGlobal"}"#,
            "",
            &[],
        )
        .unwrap();
        let device = TunDevice::start_sockets(Dialer::system(), profile.config()).unwrap();
        (device, tcp, udp)
    }

    async fn listen(device: &TunDevice, auth: Option<&str>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(socks::serve(
            listener,
            device.sockets(),
            auth.map(|a| Arc::new(socks::Credentials::parse(a).unwrap())),
        ));
        address
    }

    async fn exchange(stream: &mut TcpStream, send: &[u8], expected: &[u8]) {
        stream.write_all(send).await.unwrap();
        let mut actual = vec![0; expected.len()];
        stream.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn socks_authentication_and_remote_domain_connect() {
        timeout(Duration::from_secs(5), async {
            let (device, proxy, _) = mock_proxy().await;
            let addr = listen(&device, Some("u:p")).await;
            let mut stream = TcpStream::connect(addr).await.unwrap();
            exchange(&mut stream, &[5, 1, 0], &[5, 255]).await;
            for pass in *b"xp" {
                let mut client = TcpStream::connect(addr).await.unwrap();
                exchange(&mut client, &[5, 2, 0, 2], &[5, 2]).await;
                exchange(
                    &mut client,
                    &[1, 1, b'u', 1, pass],
                    &[1, u8::from(pass != b'p')],
                )
                .await;
                if pass != b'p' {
                    assert!(client.read_u8().await.is_err());
                    continue;
                }
                let target = socks_address::encode("remote.invalid", 443).unwrap();
                let request = [&[5, 1, 0][..], &target, b"hello"].concat();
                exchange(&mut client, &request, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let (mut peer, _) = proxy.accept().await.unwrap();
                let mut data = vec![0; target.len() + 5];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(data, &request[3..]);
                peer.write_all(b"world").await.unwrap();
                exchange(&mut client, b"", b"world").await;
                assert_eq!(
                    device.active_flows().await.unwrap()[0].domain.as_deref(),
                    Some("remote.invalid")
                );
            }
            device.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn socks_policy_rejection_is_reported_before_success() {
        let device = TunDevice::start_sockets(
            Dialer::system(),
            TunnelConfig::default().with_router(Route::Reject),
        )
        .unwrap();
        let mut client = TcpStream::connect(listen(&device, None).await)
            .await
            .unwrap();
        timeout(Duration::from_secs(3), async {
            exchange(&mut client, &[5, 1, 0], &[5, 0]).await;
            exchange(
                &mut client,
                &[5, 1, 0, 1, 127, 0, 0, 1, 0, 80],
                &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
            )
            .await;
            assert_eq!(device.stats().await.unwrap().rejected_flows, 1);
        })
        .await
        .unwrap();
        device.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn socks_udp_keeps_domains_separate_and_forwards_dns_until_control_close() {
        timeout(Duration::from_secs(5), async {
            let (device, _, proxy) = mock_proxy().await;
            let mut stream = TcpStream::connect(listen(&device, None).await)
                .await
                .unwrap();
            exchange(&mut stream, &[5, 1, 0], &[5, 0]).await;
            exchange(
                &mut stream,
                &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0],
                &[5, 0, 0, 1, 127, 0, 0, 1],
            )
            .await;
            let relay = ("127.0.0.1", stream.read_u16().await.unwrap());
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(relay).await.unwrap();
            let query = build_query("example.org", TYPE_A, 23).unwrap();
            let mut buffer = [0; 512];
            for host in [
                "a.invalid",
                "b.invalid",
                "8.8.8.8",
                "2001:4860:4860::8888",
                "10.8.0.1",
                "198.18.0.1",
            ] {
                let header = socks_address::encode(host, 53).unwrap();
                let packet = [&[0; 3][..], &header, &query].concat();
                client.send(&packet).await.unwrap();
                let (n, src) = proxy.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], &packet[3..]);
                proxy.send_to(&buffer[..n], src).await.unwrap();
                let n = client.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], packet);
            }
            let stats = device.stats().await.unwrap();
            assert_eq!((stats.udp_flows, stats.dns_answers), (6, 0));
            drop(stream);
            while device.stats().await.unwrap().udp_flows != 0 {
                tokio::task::yield_now().await;
            }
            device.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }

    // The companion script installs rules in a new network namespace. No echo server
    // listens at the original destination. Verify the address on the proxy wire.
    #[tokio::test]
    #[ignore = "run tests/tproxy.sh in a disposable Linux network namespace"]
    async fn nft_tproxy_tcp_udp_dual_stack() {
        timeout(Duration::from_secs(10), async {
            let (device, tcp, udp) = mock_proxy().await;
            let (listener, socket) = tproxy::bind("[::]:25380".parse().unwrap()).unwrap();
            let task = tokio::spawn(tproxy::serve(listener, socket, device.sockets(), Some(255)));
            for ip in ["127.0.0.1", "::1"] {
                let address = (ip, 25381);
                let header = socks_address::encode(ip, 25381).unwrap();
                let mut client = TcpStream::connect(address).await.unwrap();
                client.write_all(b"tcp").await.unwrap();
                let (mut peer, _) = tcp.accept().await.unwrap();
                let mut data = vec![0; header.len() + 3];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(data, [&header[..], b"tcp"].concat());
                peer.write_all(b"reply").await.unwrap();
                exchange(&mut client, b"", b"reply").await;

                let client = UdpSocket::bind((ip, 0)).await.unwrap();
                client.connect(address).await.unwrap();
                let mut buffer = [0; 512];
                let mut last = None;
                for payload in [b"one", b"two"] {
                    client.send(payload).await.unwrap();
                    let (n, source) = udp.recv_from(&mut buffer).await.unwrap();
                    if let Some(previous) = last {
                        assert_eq!(previous, source);
                    }
                    last = Some(source);
                    assert_eq!(&buffer[..n], [&header[..], payload].concat());
                    udp.send_to(&buffer[..n], source).await.unwrap();
                    let (n, from) = client.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(from, client.peer_addr().unwrap());
                    assert_eq!(&buffer[..n], payload);
                }
            }
            assert_eq!(device.stats().await.unwrap().udp_flows, 2);
            task.abort();
            device.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }
}
