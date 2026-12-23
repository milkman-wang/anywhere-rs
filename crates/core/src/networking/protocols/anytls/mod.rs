mod configuration;
mod padding;
mod pool;
mod protocol;
mod server;
mod session;
mod stream;

pub use configuration::AnyTlsConfiguration;
pub(super) use pool::Pool;
pub(super) use protocol::Request;
pub use server::{AnyTlsEvent, AnyTlsServerSession};
pub(super) use stream::Stream;

use crate::{AnywhereError, Error, ProxyError, Wire};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::AnyTls, reason).into()
}

fn closed() -> Error {
    error(ProxyError::StreamClosed)
}
