mod handshake;
mod proxy_client;
mod proxy_connection;
mod proxy_request;
mod retry;
pub mod socks_address;
mod tunneled_transport;

pub(super) use handshake::{Handshake, handshake_timeout};
pub use proxy_client::ProxyClient;
pub use proxy_connection::{AnyProxyConnection, ProxyConnection};
pub use proxy_request::ProxyRequest;
pub use retry::{is_permanent, retry_with_fast_stop};
pub use tunneled_transport::TunneledTransport;

pub(super) fn chrome_user_agent() -> &'static str {
    static USER_AGENT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let days = crate::utilities::unix_time().saturating_sub(1_768_262_400) / 86_400;
        let version = 144 + days / 35;
        format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36"
        )
    });
    &USER_AGENT
}
