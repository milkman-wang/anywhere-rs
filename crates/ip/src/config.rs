use std::time::Duration;

use crate::wire::ipv6::MINIMUM_MTU;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub max_connections: usize,
    pub ack_delay: Option<Duration>,
    pub max_window: u32,
    pub max_send_buffer: u32,
    pub buffer_growth_budget: usize,
    /// The most an IPv6 TCP packet can take, whatever segment size the peer announces.
    pub ipv6_mtu: usize,
    /// Set when TCP peers are across a network rather than in the local kernel.
    pub congestion_control: bool,
}

impl Config {
    pub const BASELINE_WINDOW: u32 = 64 * 1460;

    pub(crate) fn normalized(self) -> Self {
        Self {
            max_connections: self.max_connections.max(1),
            ack_delay: self.ack_delay.filter(|delay| !delay.is_zero()),
            max_window: self.max_window.max(Self::BASELINE_WINDOW),
            max_send_buffer: self.max_send_buffer.max(Self::BASELINE_WINDOW),
            buffer_growth_budget: self.buffer_growth_budget,
            ipv6_mtu: self.ipv6_mtu.max(MINIMUM_MTU),
            congestion_control: self.congestion_control,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            ack_delay: None,
            max_window: Self::BASELINE_WINDOW,
            max_send_buffer: Self::BASELINE_WINDOW,
            buffer_growth_budget: 0,
            ipv6_mtu: usize::from(u16::MAX),
            congestion_control: false,
        }
    }
}
