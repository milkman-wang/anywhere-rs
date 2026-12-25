use std::net::Ipv6Addr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Request, StatusCode, Uri, header};
use tokio::sync::Mutex;

use super::{GrpcConfiguration, codec, error, invalid};
use crate::networking::protocols::core::chrome_user_agent;
use crate::networking::protocols::http2::{Client, Stream};
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{ProxyError, Result, Traced, Wire};

pub async fn connect(
    transport: AnyByteTransport,
    settings: &GrpcConfiguration,
    fallback_host: &str,
    initial_data: Bytes,
) -> Result<AnyByteTransport> {
    let method = settings.resolved_path();
    let request = request(settings, fallback_host, &method)?;
    let window = u32::try_from(settings.initial_windows_size)
        .ok()
        .filter(|&w| w > 0);
    let keepalive = (settings.idle_timeout > 0).then(|| {
        let deadline = if settings.health_check_timeout > 0 {
            settings.health_check_timeout
        } else {
            20
        };
        (
            Duration::from_secs(settings.idle_timeout as u64),
            Duration::from_secs(deadline as u64),
        )
    });
    let setup = async {
        let client = Client::with_settings(transport, window, keepalive).await?;
        client.request(request, false).await
    };
    let rpc = GrpcTransport {
        stream: setup
            .await
            .traced(Wire::Grpc, "preface/HEADERS write", None)?,
        multi: settings.multi_mode,
        reader: Mutex::default(),
        writer: Mutex::new(()),
    };
    if !initial_data.is_empty() {
        rpc.send(initial_data)
            .await
            .traced(Wire::Vless, "handshake", None)?;
    }
    Ok(AnyByteTransport::new(rpc))
}

fn request(settings: &GrpcConfiguration, fallback: &str, method: &str) -> Result<Request<()>> {
    let authority = settings.resolved_authority(None, None, fallback);
    let authority = if let Ok(ip) = authority.parse::<Ipv6Addr>() {
        format!("[{ip}]")
    } else {
        authority.to_owned()
    };
    let bad_request = |err: http::Error| {
        error(ProxyError::InvalidConfiguration {
            detail: err.to_string(),
        })
    };
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(method)
        .build()
        .map_err(bad_request)?;
    let user_agent = if settings.user_agent.is_empty() {
        chrome_user_agent()
    } else {
        &settings.user_agent
    };
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(header::TE, "trailers")
        .header(header::USER_AGENT, user_agent)
        .header("grpc-encoding", "identity")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .map_err(bad_request)
}

struct GrpcTransport {
    stream: Stream,
    multi: bool,
    reader: Mutex<Reader>,
    writer: Mutex<()>,
}

#[derive(Default)]
struct Reader {
    headers_checked: bool,
    buffer: BytesMut,
    finished: bool,
}

impl GrpcTransport {
    async fn read(&self, reader: &mut Reader) -> Result<Option<Bytes>> {
        if reader.finished {
            return Ok(None);
        }
        if !reader.headers_checked {
            let response = self.stream.response().await?;
            if response.status() != StatusCode::OK {
                return Err(invalid(&format!(
                    "gRPC response rejected (status {})",
                    response.status().as_u16()
                )));
            }
            let headers = response.headers();
            if headers.contains_key("grpc-status") {
                self.check_status(headers)?;
                return Ok(None);
            }
            let content_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if !content_type
                .split([';', '+'])
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/grpc"))
            {
                return Err(invalid("invalid gRPC response content type"));
            }
            reader.headers_checked = true;
        }
        loop {
            if let Some(data) = codec::decode(&mut reader.buffer, self.multi)? {
                return Ok(Some(data));
            }
            let Some(chunk) = self.stream.receive().await? else {
                if !reader.buffer.is_empty() {
                    return Err(invalid("truncated gRPC message"));
                }
                let trailers = self
                    .stream
                    .trailers()
                    .await
                    .ok_or_else(|| invalid("missing gRPC trailers"))?;
                self.check_status(&trailers)?;
                return Ok(None);
            };
            reader.buffer.extend_from_slice(&chunk);
        }
    }

    fn check_status(&self, headers: &HeaderMap) -> Result<()> {
        let status = headers
            .get("grpc-status")
            .and_then(|s| s.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&s| s >= 0)
            .ok_or_else(|| invalid("missing or invalid grpc-status"))?;
        if status == 0 {
            return Ok(());
        }
        Err(error(ProxyError::RpcFailed {
            status,
            method: status_name(status),
            message: headers
                .get("grpc-message")
                .map(|v| decode_message(v.as_bytes())),
        }))
    }
}

fn status_name(code: i32) -> String {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => return format!("UNKNOWN({code})"),
    }
    .into()
}

fn decode_message(mut input: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    while let Some((&byte, rest)) = input.split_first() {
        if byte == b'%'
            && let [hi, lo, tail @ ..] = rest
            && let (Some(a), Some(b)) = (char::from(*hi).to_digit(16), char::from(*lo).to_digit(16))
        {
            bytes.push((a * 16 + b) as u8);
            input = tail;
        } else {
            bytes.push(byte);
            input = rest;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

impl ByteTransport for GrpcTransport {
    fn is_ready(&self) -> bool {
        self.stream.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        let _turn = self.writer.lock().await;
        for chunk in data.chunks(codec::CHUNK) {
            self.stream.send(codec::encode(chunk, self.multi)).await?;
        }
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        let result = self.read(&mut reader).await;
        if !matches!(&result, Ok(Some(_))) {
            reader.finished = true;
            self.cancel();
        }
        result
    }

    fn cancel(&self) {
        self.stream.cancel();
    }
}
