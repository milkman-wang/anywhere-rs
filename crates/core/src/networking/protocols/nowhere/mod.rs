mod configuration;
mod morph;
mod pool;
mod protocol;
mod session;
mod stream;
mod udp;

use crate::{AnywhereError, Error, ProxyError, TlsError, Wire};

pub use configuration::{
    APPLICATION_PROTOCOL, NowhereConfiguration, NowhereMorphCipher, NowhereMorphGrade,
    NowhereMorphPrelude, NowhereNetwork,
};
pub(crate) use pool::Pool;
pub(crate) use session::Reservation;

fn error(error: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Nowhere, error).into()
}

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

fn invalid(detail: &str) -> Error {
    error(ProxyError::InvalidConfiguration {
        detail: detail.into(),
    })
}

fn closed() -> Error {
    error(ProxyError::StreamClosed)
}

fn unnegotiated() -> Error {
    AnywhereError::Tls(TlsError::HandshakeFailed {
        detail: "portal did not negotiate the Nowhere application protocol".into(),
    })
    .into()
}
