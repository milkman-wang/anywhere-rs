use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};

use super::{error, violation};
use crate::networking::protocols::core::socks_address::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::transport::{DatagramTransport, DialResolution, Dialer, UdpTransport};
use crate::{ProxyError, Result};

pub(in crate::networking::protocols) struct Association {
    control: AnyProxyConnection,
    peer: Option<SocketAddr>,
    pub port: u16,
    header: Vec<u8>,
}

impl Association {
    pub(super) fn new(
        control: AnyProxyConnection,
        peer: Option<SocketAddr>,
        port: u16,
        destination: Vec<u8>,
    ) -> Self {
        Self {
            control,
            peer,
            port,
            header: [&[0; 3][..], &destination].concat(),
        }
    }

    pub async fn bind(
        self,
        dialer: &Dialer,
        relay: Option<AnyProxyConnection>,
    ) -> Result<AnyProxyConnection> {
        let relay = match (self.peer, relay) {
            (Some(peer), None) => Relay::Socket(
                UdpTransport::connect(
                    dialer,
                    &crate::networking::transport::socket_host(peer),
                    self.port,
                    DialResolution::Proxies,
                )
                .await?,
            ),
            (None, Some(tunnel)) => Relay::Tunnel(tunnel),
            _ => return Err(violation("UDP relay does not match the control path")),
        };
        Ok(AnyProxyConnection::new(Socks5UdpConnection {
            control: self.control,
            relay,
            header: self.header,
        }))
    }
}

enum Relay {
    Socket(UdpTransport),
    Tunnel(AnyProxyConnection),
}

struct Socks5UdpConnection {
    control: AnyProxyConnection,
    relay: Relay,
    header: Vec<u8>,
}

impl Socks5UdpConnection {
    async fn receive_datagram(&self) -> Result<Option<Bytes>> {
        match &self.relay {
            Relay::Socket(socket) => socket.receive().await.map(Some),
            Relay::Tunnel(tunnel) => tunnel.receive_raw().await,
        }
    }
}

impl ProxyConnection for Socks5UdpConnection {
    fn is_connected(&self) -> bool {
        self.control.is_connected()
            && match &self.relay {
                Relay::Socket(socket) => socket.is_ready(),
                Relay::Tunnel(tunnel) => tunnel.is_connected(),
            }
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        if data.len() > 65507 - self.header.len() {
            return Err(error(ProxyError::PacketTooLarge));
        }
        let mut packet = BytesMut::with_capacity(self.header.len() + data.len());
        packet.extend_from_slice(&self.header);
        packet.extend_from_slice(&data);
        match &self.relay {
            Relay::Socket(socket) => socket.send(packet.freeze()).await,
            Relay::Tunnel(tunnel) => tunnel.send_raw(packet.freeze()).await,
        }
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        loop {
            let datagram = tokio::select! {
                biased;
                control = self.control.receive_raw() => {
                    self.cancel();
                    return match control? {
                        None => Ok(None),
                        Some(_) => Err(violation("unexpected data on UDP control stream")),
                    };
                }
                packet = self.receive_datagram() => packet,
            };
            match datagram {
                Ok(Some(packet)) => {
                    if let Some(payload) = payload(packet) {
                        return Ok(Some(payload));
                    }
                }
                closed => {
                    self.cancel();
                    return closed;
                }
            }
        }
    }

    fn cancel(&self) {
        self.control.cancel();
        match &self.relay {
            Relay::Socket(socket) => socket.cancel(),
            Relay::Tunnel(tunnel) => tunnel.cancel(),
        }
    }
}

fn payload(packet: Bytes) -> Option<Bytes> {
    let [0, 0, 0, kind, rest @ ..] = packet.as_ref() else {
        return None;
    };
    let address_len = match *kind {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN if *rest.first()? != 0 => 1 + usize::from(rest[0]),
        _ => return None,
    };
    let offset = 4 + address_len + 2;
    (offset <= packet.len()).then(|| packet.slice(offset..))
}
