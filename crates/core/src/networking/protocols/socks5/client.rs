use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;

use super::udp::Association;
use super::{Socks5Configuration, error, violation};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::socks_address::{self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use crate::networking::protocols::core::{
    AnyProxyConnection, Handshake, TunneledTransport, handshake_timeout, retry_with_fast_stop,
};
use crate::networking::transport::{AnyByteTransport, DialResolution, Dialer, TcpTransport};
use crate::{ProxyError, Result, Traced, Wire};

const VERSION: u8 = 5;
const PASSWORD: u8 = 2;
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

pub(in crate::networking::protocols) struct Socks5Client {
    credentials: Option<Bytes>,
    destination: Vec<u8>,
}

impl Socks5Client {
    pub fn new(settings: &Socks5Configuration, host: &str, port: u16) -> Result<Self> {
        let credentials =
            match (&settings.username, &settings.password) {
                (None, None) => None,
                (Some(user), Some(password)) if user.len() <= 255 && password.len() <= 255 => {
                    let mut packet = Vec::with_capacity(3 + user.len() + password.len());
                    packet.extend_from_slice(&[1, user.len() as u8]);
                    packet.extend_from_slice(user.as_bytes());
                    packet.push(password.len() as u8);
                    packet.extend_from_slice(password.as_bytes());
                    Some(Bytes::from(packet))
                }
                _ => return Err(error(ProxyError::InvalidConfiguration {
                    detail:
                        "username and password must be supplied together and fit in 255 bytes each"
                            .into(),
                })),
            };
        let destination =
            socks_address::encode(host, port).ok_or_else(|| violation("invalid destination"))?;
        Ok(Self {
            credentials,
            destination,
        })
    }

    pub async fn connect(
        self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        initial_data: Option<Bytes>,
    ) -> Result<AnyProxyConnection> {
        let (stream, _, _) = self.establish(dialer, config, tunnel, CONNECT).await?;
        stream.finish().with_initial_data(initial_data).await
    }

    pub async fn associate(
        self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
    ) -> Result<Association> {
        let (stream, peer, port) = self
            .establish(dialer, config, tunnel, UDP_ASSOCIATE)
            .await?;
        if port == 0 || !stream.buffered().is_empty() {
            return Err(violation("invalid UDP association reply"));
        }
        Ok(Association::new(
            stream.finish(),
            peer,
            port,
            self.destination,
        ))
    }

    async fn establish(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        command: u8,
    ) -> Result<(Handshake, Option<SocketAddr>, u16)> {
        let (transport, peer) = if let Some(tunnel) = tunnel {
            (AnyByteTransport::new(TunneledTransport::new(tunnel)), None)
        } else {
            let tcp = retry_with_fast_stop(5, Duration::from_millis(200), |_| {
                TcpTransport::connect(
                    dialer,
                    config.connect_address(),
                    config.server_port,
                    DialResolution::Proxies,
                )
            })
            .await?;
            let peer = if command == UDP_ASSOCIATE {
                Some(tcp.peer_addr()?)
            } else {
                None
            };
            (AnyByteTransport::new(tcp), peer)
        };
        let operation = if command == UDP_ASSOCIATE {
            "UDP associate"
        } else {
            "handshake"
        };
        let endpoint = format!("{}:{}", config.connect_address(), config.server_port);
        let mut stream = Handshake::new(Wire::Socks5, transport);
        let port = handshake_timeout(dialer, Wire::Socks5, self.negotiate(&mut stream, command))
            .await
            .traced(Wire::Socks5, operation, Some(endpoint))?;
        Ok((stream, peer, port))
    }

    async fn negotiate(&self, stream: &mut Handshake, command: u8) -> Result<u16> {
        let method = if self.credentials.is_some() {
            PASSWORD
        } else {
            0
        };
        stream
            .send(Bytes::copy_from_slice(&[VERSION, 1, method]))
            .await?;
        let reply = stream
            .read_exact_or(2, || {
                violation("server closed the connection during greeting")
            })
            .await?;
        if reply[0] != VERSION {
            return Err(violation(&format!(
                "unexpected server version {}",
                reply[0]
            )));
        }
        if reply[1] != method {
            return Err(match reply[1] {
                0xff => violation("server accepted none of the offered auth methods"),
                selected => violation(&format!("expected auth method {method}, got {selected}")),
            });
        }
        if let Some(credentials) = &self.credentials {
            stream.send(credentials.clone()).await?;
            let reply = stream
                .read_exact_or(2, || {
                    violation("server closed the connection during authentication")
                })
                .await?;
            if reply[0] != 1 {
                return Err(violation("unexpected authentication version"));
            }
            if reply[1] != 0 {
                return Err(violation(&format!(
                    "authentication failed (status {})",
                    reply[1]
                )));
            }
        }
        let address: &[u8] = if command == CONNECT {
            &self.destination
        } else {
            &[ATYP_IPV4, 0, 0, 0, 0, 0, 0]
        };
        stream
            .send(Bytes::from([&[VERSION, command, 0][..], address].concat()))
            .await?;
        let reply = stream
            .read_exact_or(4, || {
                violation("server closed the connection during command")
            })
            .await?;
        if reply[0] != VERSION || reply[2] != 0 {
            return Err(violation("invalid command response"));
        }
        if reply[1] != 0 {
            return Err(violation(&format!("command failed (reply {})", reply[1])));
        }
        let unbound = || violation("server closed the connection before sending the bound address");
        let len = match reply[3] {
            ATYP_IPV4 => 4,
            ATYP_IPV6 => 16,
            ATYP_DOMAIN => usize::from(stream.read_exact_or(1, unbound).await?[0]),
            other => return Err(violation(&format!("unknown address type {other}"))),
        };
        if len == 0 {
            return Err(violation("empty bound address"));
        }
        let address = stream.read_exact_or(len + 2, unbound).await?;
        Ok(u16::from_be_bytes([address[len], address[len + 1]]))
    }
}
