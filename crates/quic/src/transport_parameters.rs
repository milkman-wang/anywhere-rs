use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use crate::{
    coding::{DecodeError, Reader},
    id::{ConnectionId, StatelessResetToken},
    stream::MAX_STREAM_COUNT,
    varint,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreferredAddress {
    pub ipv4: Option<SocketAddrV4>,
    pub ipv6: Option<SocketAddrV6>,
    pub connection_id: ConnectionId,
    pub stateless_reset_token: StatelessResetToken,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportParameters {
    pub original_destination_connection_id: Option<ConnectionId>,
    pub max_idle_timeout: Duration,
    pub stateless_reset_token: Option<StatelessResetToken>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: Duration,
    pub disable_active_migration: bool,
    pub preferred_address: Option<PreferredAddress>,
    pub active_connection_id_limit: u64,
    pub initial_source_connection_id: Option<ConnectionId>,
    pub retry_source_connection_id: Option<ConnectionId>,
    pub max_datagram_frame_size: u64,
}

impl TransportParameters {
    pub const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u64 = 65527;
    pub const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;
    pub const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);
    pub const DEFAULT_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;
    pub const MIN_MAX_UDP_PAYLOAD_SIZE: u64 = 1200;
    pub const MAX_ACK_DELAY_EXPONENT: u64 = 20;
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout: Duration::ZERO,
            stateless_reset_token: None,
            max_udp_payload_size: Self::DEFAULT_MAX_UDP_PAYLOAD_SIZE,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: Self::DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay: Self::DEFAULT_MAX_ACK_DELAY,
            disable_active_migration: false,
            preferred_address: None,
            active_connection_id_limit: Self::DEFAULT_ACTIVE_CONNECTION_ID_LIMIT,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: 0,
        }
    }
}

mod id {
    pub(super) const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub(super) const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub(super) const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub(super) const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub(super) const INITIAL_MAX_DATA: u64 = 0x04;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub(super) const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub(super) const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub(super) const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub(super) const ACK_DELAY_EXPONENT: u64 = 0x0A;
    pub(super) const MAX_ACK_DELAY: u64 = 0x0B;
    pub(super) const DISABLE_ACTIVE_MIGRATION: u64 = 0x0C;
    pub(super) const PREFERRED_ADDRESS: u64 = 0x0D;
    pub(super) const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0E;
    pub(super) const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0F;
    pub(super) const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
    pub(super) const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

    pub(super) const fn is_reserved_for_greasing(id: u64) -> bool {
        id >= 27 && (id - 27).is_multiple_of(31)
    }
}

fn put_integer(out: &mut Vec<u8>, id: u64, value: u64) {
    varint::append(id, out);
    varint::append(varint::encoded_len(value) as u64, out);
    varint::append(value, out);
}

fn put_bytes(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    varint::append(id, out);
    varint::append(value.len() as u64, out);
    out.extend_from_slice(value);
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis())
        .unwrap_or(u64::MAX)
        .min(varint::MAX)
}

impl TransportParameters {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        if let Some(connection_id) = &self.original_destination_connection_id {
            put_bytes(
                &mut out,
                id::ORIGINAL_DESTINATION_CONNECTION_ID,
                connection_id.as_bytes(),
            );
        }
        if let Some(token) = &self.stateless_reset_token {
            put_bytes(&mut out, id::STATELESS_RESET_TOKEN, token.as_bytes());
        }
        if !self.max_idle_timeout.is_zero() {
            put_integer(
                &mut out,
                id::MAX_IDLE_TIMEOUT,
                milliseconds(self.max_idle_timeout),
            );
        }
        if self.max_udp_payload_size != Self::DEFAULT_MAX_UDP_PAYLOAD_SIZE {
            put_integer(
                &mut out,
                id::MAX_UDP_PAYLOAD_SIZE,
                self.max_udp_payload_size,
            );
        }
        for (id, value) in [
            (id::INITIAL_MAX_DATA, self.initial_max_data),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (id::INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (id::INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
        ] {
            if value > 0 {
                put_integer(&mut out, id, value.min(varint::MAX));
            }
        }
        if self.ack_delay_exponent != Self::DEFAULT_ACK_DELAY_EXPONENT {
            put_integer(&mut out, id::ACK_DELAY_EXPONENT, self.ack_delay_exponent);
        }
        if self.max_ack_delay != Self::DEFAULT_MAX_ACK_DELAY {
            put_integer(
                &mut out,
                id::MAX_ACK_DELAY,
                milliseconds(self.max_ack_delay),
            );
        }
        if self.disable_active_migration {
            put_bytes(&mut out, id::DISABLE_ACTIVE_MIGRATION, &[]);
        }
        if self.active_connection_id_limit != Self::DEFAULT_ACTIVE_CONNECTION_ID_LIMIT {
            put_integer(
                &mut out,
                id::ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            );
        }
        if let Some(connection_id) = &self.initial_source_connection_id {
            put_bytes(
                &mut out,
                id::INITIAL_SOURCE_CONNECTION_ID,
                connection_id.as_bytes(),
            );
        }
        if self.max_datagram_frame_size > 0 {
            put_integer(
                &mut out,
                id::MAX_DATAGRAM_FRAME_SIZE,
                self.max_datagram_frame_size.min(varint::MAX),
            );
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut parameters = Self::default();
        let mut reader = Reader::new(bytes);
        let mut seen_known = 0u64;
        let mut seen_other = Vec::new();
        while !reader.is_empty() {
            let header = reader
                .read_varint()
                .and_then(|id| Ok((id, reader.read_varint()?)));
            let Ok((id, length)) = header else {
                return Err("truncated parameter header");
            };
            let value = usize::try_from(length)
                .ok()
                .and_then(|length| reader.read_bytes(length).ok())
                .ok_or("parameter overruns buffer")?;
            if !id::is_reserved_for_greasing(id) {
                let is_new = if id < 64 {
                    let bit = 1u64 << id;
                    let is_new = seen_known & bit == 0;
                    seen_known |= bit;
                    is_new
                } else if seen_other.contains(&id) {
                    false
                } else {
                    seen_other.push(id);
                    true
                };
                if !is_new {
                    return Err("duplicate parameter");
                }
            }
            let integer = || match varint::read(value) {
                Some((integer, consumed)) if consumed == value.len() => Ok(integer),
                _ => Err("malformed integer parameter"),
            };
            let connection_id = || ConnectionId::new(value).ok_or("connection ID too long");
            match id {
                id::ORIGINAL_DESTINATION_CONNECTION_ID => {
                    parameters.original_destination_connection_id = Some(connection_id()?);
                }
                id::MAX_IDLE_TIMEOUT => {
                    parameters.max_idle_timeout = Duration::from_millis(integer()?);
                }
                id::STATELESS_RESET_TOKEN => {
                    parameters.stateless_reset_token = Some(
                        StatelessResetToken::from_slice(value)
                            .ok_or("stateless reset token must be 16 bytes")?,
                    );
                }
                id::MAX_UDP_PAYLOAD_SIZE => {
                    let size = integer()?;
                    if size < Self::MIN_MAX_UDP_PAYLOAD_SIZE {
                        return Err("max_udp_payload_size below 1200");
                    }
                    parameters.max_udp_payload_size = size;
                }
                id::INITIAL_MAX_DATA => parameters.initial_max_data = integer()?,
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    parameters.initial_max_stream_data_bidi_local = integer()?;
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    parameters.initial_max_stream_data_bidi_remote = integer()?;
                }
                id::INITIAL_MAX_STREAM_DATA_UNI => {
                    parameters.initial_max_stream_data_uni = integer()?;
                }
                id::INITIAL_MAX_STREAMS_BIDI => {
                    let count = integer()?;
                    if count > MAX_STREAM_COUNT {
                        return Err("initial_max_streams_bidi exceeds 2^60");
                    }
                    parameters.initial_max_streams_bidi = count;
                }
                id::INITIAL_MAX_STREAMS_UNI => {
                    let count = integer()?;
                    if count > MAX_STREAM_COUNT {
                        return Err("initial_max_streams_uni exceeds 2^60");
                    }
                    parameters.initial_max_streams_uni = count;
                }
                id::ACK_DELAY_EXPONENT => {
                    let exponent = integer()?;
                    if exponent > Self::MAX_ACK_DELAY_EXPONENT {
                        return Err("ack_delay_exponent above 20");
                    }
                    parameters.ack_delay_exponent = exponent;
                }
                id::MAX_ACK_DELAY => {
                    let delay = integer()?;
                    if delay >= 1 << 14 {
                        return Err("max_ack_delay not below 2^14");
                    }
                    parameters.max_ack_delay = Duration::from_millis(delay);
                }
                id::DISABLE_ACTIVE_MIGRATION => {
                    if !value.is_empty() {
                        return Err("disable_active_migration must be empty");
                    }
                    parameters.disable_active_migration = true;
                }
                id::PREFERRED_ADDRESS => {
                    parameters.preferred_address = Some(
                        decode_preferred_address(value)
                            .map_err(|_| "malformed preferred_address")?,
                    );
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    let limit = integer()?;
                    if limit < 2 {
                        return Err("active_connection_id_limit below 2");
                    }
                    parameters.active_connection_id_limit = limit;
                }
                id::INITIAL_SOURCE_CONNECTION_ID => {
                    parameters.initial_source_connection_id = Some(connection_id()?);
                }
                id::RETRY_SOURCE_CONNECTION_ID => {
                    parameters.retry_source_connection_id = Some(connection_id()?);
                }
                id::MAX_DATAGRAM_FRAME_SIZE => {
                    parameters.max_datagram_frame_size = integer()?;
                }
                _ => {}
            }
        }
        Ok(parameters)
    }
}

fn decode_preferred_address(value: &[u8]) -> Result<PreferredAddress, DecodeError> {
    let mut reader = Reader::new(value);
    let ipv4 = SocketAddrV4::new(Ipv4Addr::from(reader.read_u32()?), reader.read_u16()?);
    let ipv6_address = Ipv6Addr::from(reader.read_array::<16>()?);
    let ipv6 = SocketAddrV6::new(ipv6_address, reader.read_u16()?, 0, 0);
    let id_length = usize::from(reader.read_u8()?);
    let connection_id = ConnectionId::new(reader.read_bytes(id_length)?).ok_or(DecodeError)?;
    let stateless_reset_token = StatelessResetToken::new(reader.read_array()?);
    if !reader.is_empty() {
        return Err(DecodeError);
    }
    Ok(PreferredAddress {
        ipv4: (!ipv4.ip().is_unspecified() || ipv4.port() != 0).then_some(ipv4),
        ipv6: (!ipv6.ip().is_unspecified() || ipv6.port() != 0).then_some(ipv6),
        connection_id,
        stateless_reset_token,
    })
}
