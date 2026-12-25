mod frame;
mod session;

use std::fmt;
use std::sync::{Arc, LazyLock, PoisonError};

pub use frame::{Frame, Network, Status, Target};
use session::{Carrier, Carriers};

use super::error;
use crate::crypto::random;
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyClient};
use crate::{Error, ProxyError, Result};

fn invalid(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

fn closed(detail: &str) -> Error {
    error(ProxyError::ConnectionClosed {
        detail: Some(detail.into()),
    })
}

pub fn global_id(source_address: &str) -> [u8; 8] {
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(random::array);
    let mut result = [0; 8];
    blake3::Hasher::new_keyed(&KEY)
        .update(source_address.as_bytes())
        .finalize_xof()
        .fill(&mut result);
    result
}

#[derive(Clone, Default)]
pub struct Pool {
    carriers: Arc<Carriers>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VisionUdpPool").finish_non_exhaustive()
    }
}

impl Pool {
    pub async fn connect(
        &self,
        client: &ProxyClient,
        config: &ProxyConfiguration,
        host: &str,
        port: u16,
        source_address: Option<&str>,
    ) -> Result<AnyProxyConnection> {
        let target = Target::new(Network::Udp, host, port)?;
        let id = source_address.map(global_id);
        let stream = {
            let mut carriers = self.carriers.lock().unwrap_or_else(PoisonError::into_inner);
            let existing = if id.is_none() {
                carriers
                    .iter()
                    .filter(|c| c.reusable(config, client.dialer()))
                    .find_map(|c| c.reserve(&target, None))
            } else {
                None
            };
            if let Some(stream) = existing {
                stream
            } else {
                let carrier = Carrier::new(
                    Arc::downgrade(&self.carriers),
                    config,
                    client.dialer(),
                    id.is_some(),
                );
                let stream = carrier
                    .reserve(&target, id)
                    .ok_or_else(|| closed("mux client closed"))?;
                carriers.push(carrier);
                stream
            }
        };
        stream.open(client).await
    }

    pub fn clear(&self) {
        let carriers =
            std::mem::take(&mut *self.carriers.lock().unwrap_or_else(PoisonError::into_inner));
        for carrier in carriers {
            carrier.shutdown(Ok(()), None);
        }
    }
}
