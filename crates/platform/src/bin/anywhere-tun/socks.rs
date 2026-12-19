use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::dns::normalized_host;
use anywhere_core::networking::protocols::core::socks_address::{
    self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6,
};
use anywhere_engine::{Destination, SocketIngress};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;
const PASSWORD: u8 = 2;

pub(super) struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    pub fn parse(value: &str) -> Option<Self> {
        let (username, password) = value.split_once(':')?;
        if !(1..=255).contains(&username.len()) || !(1..=255).contains(&password.len()) {
            return None;
        }
        Some(Self {
            username: username.into(),
            password: password.into(),
        })
    }
}

pub(super) async fn serve(
    listener: TcpListener,
    ingress: SocketIngress,
    auth: Option<Arc<Credentials>>,
) -> io::Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                clients.spawn(handle(stream, ingress.clone(), auth.clone()));
            }
            Some(result) = clients.join_next(), if !clients.is_empty() => {
                if let Err(error) = result { return Err(io::Error::other(error)); }
            }
        }
    }
}

async fn handle(
    mut stream: TcpStream,
    ingress: SocketIngress,
    auth: Option<Arc<Credentials>>,
) -> io::Result<()> {
    let Some((command, destination)) = timeout(
        Duration::from_secs(10),
        handshake(&mut stream, auth.as_deref()),
    )
    .await??
    else {
        return Ok(());
    };
    match (command, destination) {
        (CONNECT, destination) => ingress.tcp(stream, destination, Some(connect_reply)),
        (ASSOCIATE, Destination::Address(client)) => associate(stream, ingress, client).await,
        _ => stream.write_all(&failure(8)).await,
    }
}

async fn field(stream: &mut (impl AsyncRead + Unpin), buffer: &mut [u8; 255]) -> io::Result<usize> {
    let len = usize::from(stream.read_u8().await?);
    stream.read_exact(&mut buffer[..len]).await?;
    Ok(len)
}

async fn handshake(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: Option<&Credentials>,
) -> io::Result<Option<(u8, Destination)>> {
    if stream.read_u8().await? != 5 {
        return Ok(None);
    }
    let mut buffer = [0; 255];
    let len = field(stream, &mut buffer).await?;
    let method = if auth.is_some() { PASSWORD } else { 0 };
    if !buffer[..len].contains(&method) {
        stream.write_all(&[5, 255]).await?;
        return Ok(None);
    }
    stream.write_all(&[5, method]).await?;
    if let Some(auth) = auth {
        if stream.read_u8().await? != 1 {
            return Ok(None);
        }
        let len = field(stream, &mut buffer).await?;
        let user = &buffer[..len] == auth.username.as_bytes();
        let len = field(stream, &mut buffer).await?;
        let valid = user && &buffer[..len] == auth.password.as_bytes();
        stream.write_all(&[1, u8::from(!valid)]).await?;
        if !valid {
            return Ok(None);
        }
    }
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    let [5, command, 0, kind] = request else {
        return Ok(None);
    };
    if !matches!(command, CONNECT | ASSOCIATE) {
        stream.write_all(&failure(7)).await?;
        return Ok(None);
    }
    let len = match kind {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(stream.read_u8().await?),
        _ => {
            stream.write_all(&failure(8)).await?;
            return Ok(None);
        }
    };
    stream.read_exact(&mut buffer[..len]).await?;
    let port = stream.read_u16().await?;
    let Some(target) = destination(kind, &buffer[..len], port) else {
        stream.write_all(&failure(8)).await?;
        return Ok(None);
    };
    Ok(Some((command, target)))
}

fn destination(kind: u8, address: &[u8], port: u16) -> Option<Destination> {
    let ip = match kind {
        ATYP_IPV4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(address).ok()?)),
        ATYP_IPV6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?)),
        ATYP_DOMAIN => {
            let name = std::str::from_utf8(address).ok()?;
            if let Ok(ip) = name.parse::<IpAddr>() {
                ip
            } else {
                return Some(Destination::Domain(normalized_host(name)?.into(), port));
            }
        }
        _ => return None,
    };
    Some(Destination::Address(SocketAddr::new(
        ip.to_canonical(),
        port,
    )))
}

fn datagram(packet: &[u8]) -> Option<(Destination, &[u8])> {
    let [0, 0, 0, kind, rest @ ..] = packet else {
        return None;
    };
    let (len, rest) = match *kind {
        ATYP_IPV4 => (4, rest),
        ATYP_IPV6 => (16, rest),
        ATYP_DOMAIN => {
            let (&len, rest) = rest.split_first()?;
            (usize::from(len), rest)
        }
        _ => return None,
    };
    let (address, rest) = rest.split_at_checked(len)?;
    let (port, payload) = rest.split_first_chunk::<2>()?;
    Some((
        destination(*kind, address, u16::from_be_bytes(*port))?,
        payload,
    ))
}

fn failure(code: u8) -> [u8; 10] {
    [5, code, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]
}

fn connect_reply(result: io::Result<SocketAddr>) -> Vec<u8> {
    match result {
        Ok(bound) => {
            let mut reply = vec![5, 0, 0];
            reply.extend(socks_address::encode(&bound.ip().to_string(), bound.port()).unwrap());
            reply
        }
        Err(e) => failure(match e.kind() {
            io::ErrorKind::PermissionDenied => 2,
            io::ErrorKind::NetworkUnreachable => 3,
            io::ErrorKind::HostUnreachable => 4,
            io::ErrorKind::ConnectionRefused => 5,
            _ => 1,
        })
        .to_vec(),
    }
}

async fn associate(
    mut stream: TcpStream,
    ingress: SocketIngress,
    client: SocketAddr,
) -> io::Result<()> {
    let peer = stream.peer_addr()?.ip().to_canonical();
    if !client.ip().is_unspecified() && client.ip() != peer {
        return stream.write_all(&failure(2)).await;
    }
    let socket = match UdpSocket::bind((stream.local_addr()?.ip().to_canonical(), 0)).await {
        Ok(socket) => Arc::new(socket),
        Err(_) => return stream.write_all(&failure(1)).await,
    };
    stream
        .write_all(&connect_reply(socket.local_addr()))
        .await?;
    let sender = socket.clone();
    let association = ingress.associate(move |destination| {
        let mut header = vec![0; 3];
        header.extend(
            match destination {
                Destination::Address(addr) => {
                    socks_address::encode(&addr.ip().to_string(), addr.port())
                }
                Destination::Domain(name, port) => socks_address::encode(name, *port),
            }
            .ok_or(io::ErrorKind::InvalidData)?,
        );
        Ok((sender.clone(), header))
    });
    let mut port = client.port();
    let mut packet = vec![0; 65535];
    loop {
        tokio::select! {
            biased;
            _ = stream.read_u8() => return Ok(()),
            result = socket.recv_from(&mut packet) => {
                let (n, source) = result?;
                if source.ip() == peer && (port == 0 || port == source.port())
                    && let Some((destination, payload)) = datagram(&packet[..n]) {
                    port = source.port();
                    association.send(source, destination, payload);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn negotiation_keeps_pipelined_data_and_checks_password() {
        let auth = Credentials::parse("u:p").unwrap();
        for pass in *b"xp" {
            let (mut client, mut server) = tokio::io::duplex(128);
            client
                .write_all(&[
                    5, 2, 0, 2, 1, 1, b'u', 1, pass, 5, 1, 0, 3, 3, b'a', b'.', b'b', 1, 187, 42,
                ])
                .await
                .unwrap();
            let result = handshake(&mut server, Some(&auth)).await.unwrap();
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2, 1, u8::from(pass != b'p')]);
            if pass == b'p' {
                assert_eq!(
                    result,
                    Some((CONNECT, Destination::Domain("a.b".into(), 443)))
                );
                assert_eq!(server.read_u8().await.unwrap(), 42);
            } else {
                assert!(result.is_none());
            }
        }
    }

    #[tokio::test]
    async fn method_selection_and_udp_request() {
        for (request, auth, expected) in [
            (&[5, 1, 0][..], Credentials::parse("u:p"), [5, 255]),
            (&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0][..], None, [5, 0]),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(request).await.unwrap();
            let result = handshake(&mut server, auth.as_ref()).await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, expected);
            if auth.is_some() {
                assert!(result.is_none());
            } else {
                assert_eq!(
                    result,
                    Some((
                        ASSOCIATE,
                        Destination::Address("0.0.0.0:0".parse().unwrap())
                    ))
                );
            }
        }
    }

    #[test]
    fn udp_headers_reject_fragments_and_truncation() {
        for host in ["192.0.2.1", "2001:db8::1", "dns.invalid"] {
            let mut data = vec![0; 3];
            data.extend(socks_address::encode(host, 53).unwrap());
            for n in 0..data.len() {
                assert!(datagram(&data[..n]).is_none());
            }
            data.push(7);
            let expected = match host.parse() {
                Ok(ip) => Destination::Address(SocketAddr::new(ip, 53)),
                Err(_) => Destination::Domain(host.into(), 53),
            };
            assert_eq!(datagram(&data), Some((expected, &[7][..])));
            data[2] = 1;
            assert!(datagram(&data).is_none());
        }
    }
}
