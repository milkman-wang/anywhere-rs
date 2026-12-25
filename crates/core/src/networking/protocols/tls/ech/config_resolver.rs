use crate::models::TlsConfiguration;
use crate::networking::transport::Dialer;
use crate::utilities::base64;
use crate::{AnywhereError, Error, Result, TlsError};

fn handshake_failed(detail: impl Into<String>) -> Error {
    AnywhereError::Tls(TlsError::HandshakeFailed {
        detail: detail.into(),
    })
    .into()
}

pub fn resolve_immediate(spec: Option<&str>) -> Option<Vec<u8>> {
    let trimmed = spec?.trim();
    if trimmed.is_empty() {
        return None;
    }
    decode_base64(trimmed)
}

pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut normalized: String = text
        .trim()
        .chars()
        .map(|character| match character {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !normalized.len().is_multiple_of(4) {
        normalized.push('=');
    }
    let digits = normalized.trim_end_matches('=');
    let padding = normalized.len() - digits.len();
    let expected_padding = match digits.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    if padding != expected_padding
        || digits
            .bytes()
            .any(|byte| byte == b'=' || byte.is_ascii_whitespace())
    {
        return None;
    }
    base64::decode(digits)
}

pub fn ech_settings(query_value: Option<&str>) -> (Option<String>, bool) {
    match query_value {
        None | Some("") => (None, false),
        Some(value) if resolve_immediate(Some(value)).is_none() => (None, true),
        Some(value) => (Some(value.to_owned()), true),
    }
}

pub(in super::super) async fn config_list(
    configuration: &TlsConfiguration,
    dialer: &Dialer,
) -> Result<Option<Vec<u8>>> {
    if !configuration.ech_enabled {
        return Ok(None);
    }
    let Some(spec) = configuration.ech_config.as_deref() else {
        return match dialer.ech_config_list(&configuration.server_name).await {
            Some(resolved) => Ok(Some(resolved)),
            None => Err(handshake_failed(format!(
                "no ECH config published in DNS for {}",
                configuration.server_name
            ))),
        };
    };
    match resolve_immediate(Some(spec)) {
        Some(decoded) => Ok(Some(decoded)),
        None => Err(handshake_failed("ECHConfigList is not valid base64")),
    }
}
