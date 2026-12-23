mod configuration;
mod obfuscation;
mod pool;
mod protocol;
mod server;
mod session;
mod udp;

use crate::{AnywhereError, Error, ProxyError, Wire};

pub use configuration::{
    HysteriaConfiguration, HysteriaCongestionControl, HysteriaObfuscation,
    HysteriaRuntimeConfiguration,
};
pub(super) use pool::Pool;
pub use server::{HysteriaHandler, HysteriaResponder, HysteriaServer, HysteriaServerStream};
pub(super) use session::Session;

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Hysteria, reason).into()
}

fn invalid(detail: &str) -> Error {
    error(ProxyError::InvalidConfiguration {
        detail: detail.into(),
    })
}

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}
