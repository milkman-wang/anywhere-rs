mod client;
mod configuration;
mod connection;
pub mod encryption;
pub mod grpc;
pub mod http_upgrade;
pub(super) mod vision;
pub mod vision_udp;
pub mod websocket;
pub mod xhttp;

pub(super) use client::VlessClient;
pub use configuration::{VISION_FLOW, VlessConfiguration, XraySecurityLayer, XrayTransportLayer};

use crate::{AnywhereError, Error, LogScope, ProxyError, Wire};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Vless, reason).into()
}

fn security_failure(security: &XraySecurityLayer, error: Error, endpoint: Option<String>) -> Error {
    match security {
        XraySecurityLayer::None => error,
        XraySecurityLayer::Tls(_) => error.traced(LogScope::TLS, "handshake", endpoint),
        XraySecurityLayer::Reality(_) => error.traced(LogScope::REALITY, "handshake", endpoint),
    }
}
