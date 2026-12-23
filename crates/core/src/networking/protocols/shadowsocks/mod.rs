mod aead;
mod cipher;
mod client;
mod configuration;
mod connection;
mod key_derivation;
mod protocol;
mod server;
mod server_udp;
mod shadowsocks2022;
mod udp;

pub use aead::{ShadowsocksAeadReader, ShadowsocksAeadWriter};
pub use cipher::ShadowsocksCipher;
pub use client::ShadowsocksClient;
pub use configuration::ShadowsocksConfiguration;
pub use connection::{ShadowsocksConnection, open};
pub use protocol::{UdpPacket, build_address_header, decode_udp_packet};
pub use server::{
    ShadowsocksRequest, ShadowsocksServer, ShadowsocksServerConfiguration, ShadowsocksServerReader,
    ShadowsocksServerUser, ShadowsocksServerWriter,
};
pub use server_udp::{ShadowsocksUdpSealer, ShadowsocksUdpServer};
pub use shadowsocks2022::Shadowsocks2022Connection;
pub use udp::{ShadowsocksUdpCodec, ShadowsocksUdpMode};

use crate::{AnywhereError, CipherError, Error, ProxyError, Wire};

fn cipher_error(failure: CipherError) -> Error {
    AnywhereError::Proxy(Wire::Shadowsocks, ProxyError::Cipher(failure)).into()
}

fn invalid_address() -> Error {
    AnywhereError::Proxy(
        Wire::Shadowsocks,
        ProxyError::ProtocolViolation {
            detail: "invalid address header".into(),
        },
    )
    .into()
}

fn invalid_configuration(detail: impl Into<String>) -> Error {
    AnywhereError::Proxy(
        Wire::Shadowsocks,
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}
