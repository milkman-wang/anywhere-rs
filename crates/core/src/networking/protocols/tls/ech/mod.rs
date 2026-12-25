mod config;
mod config_resolver;
mod encryption;

pub use config::{ECH_EXTENSION_CODEPOINT, EchCipherSuite, EchConfig, EchConfigExtension};
pub(super) use config_resolver::config_list;
pub use config_resolver::{decode_base64, ech_settings, resolve_immediate};
pub use encryption::{
    AEAD_TAG_LEN, EchClientContext, EchOutcome, encode_inner_client_hello, outer_extension_data,
    parse_retry_config_list,
};

use super::client::handshake_failed;
use super::client_hello_builder::{EchClientHello, build_ech_client_hello};
use crate::Result;
use crate::crypto::random;

pub(super) fn client_hello(
    config_list: &[u8],
    outer_random: &[u8; 32],
    session_id: &[u8],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> Result<EchClientHello> {
    let configs = EchConfig::parse_list(config_list)?;
    let config = EchConfig::pick(&configs)
        .ok_or_else(|| handshake_failed("ECHConfigList contains no usable config"))?;
    let cipher_suite = config
        .pick_cipher_suite()
        .ok_or_else(|| handshake_failed("ECH config offers no supported cipher suite"))?;
    let inner_random: [u8; 32] = random::array();
    build_ech_client_hello(
        outer_random,
        &inner_random,
        session_id,
        server_name,
        public_key,
        alpn,
        config,
        cipher_suite,
    )
}
