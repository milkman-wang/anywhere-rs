use bytes::{Buf, Bytes, BytesMut};
use http::{Request, StatusCode};
use tokio::sync::Mutex;

use super::{error, upload_rejected, violation};
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{ProxyError, Result, Traced, Wire};

const MAX_HEAD: usize = 64 * 1024;

pub(super) struct Exchange {
    transport: AnyByteTransport,
    reader: Mutex<Reader>,
}

impl Exchange {
    pub async fn start(
        transport: &AnyByteTransport,
        request: Request<Bytes>,
        streaming: bool,
    ) -> Result<Self> {
        let (parts, data) = request.into_parts();
        let uri = parts.uri;
        let mut output = BytesMut::from(
            format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\n",
                parts.method,
                uri.path_and_query().unwrap(),
                uri.authority().unwrap()
            )
            .as_bytes(),
        );
        for (name, value) in &parts.headers {
            output.extend_from_slice(name.as_str().as_bytes());
            output.extend_from_slice(b": ");
            output.extend_from_slice(value.as_bytes());
            output.extend_from_slice(b"\r\n");
        }
        if streaming {
            output.extend_from_slice(b"Connection: close\r\nTransfer-Encoding: chunked\r\n");
        }
        output.extend_from_slice(b"\r\n");
        output.extend_from_slice(&data);
        transport.send(output.freeze()).await?;
        Ok(Self {
            transport: transport.clone(),
            reader: Mutex::default(),
        })
    }

    pub async fn response(&self) -> Result<()> {
        self.reader
            .lock()
            .await
            .headers(&self.transport, false)
            .await
    }

    pub async fn accept(&self) -> Result<()> {
        self.reader
            .lock()
            .await
            .headers(&self.transport, true)
            .await
    }

    pub async fn finish_post(self, buffered: &mut BytesMut) -> Result<()> {
        let mut reader = self.reader.into_inner();
        reader.buffer = std::mem::take(buffered);
        while reader.read(&self.transport).await?.is_some() {}
        *buffered = reader.buffer;
        Ok(())
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut chunk = BytesMut::with_capacity(data.len() + 20);
        chunk.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(b"\r\n");
        self.transport.send(chunk.freeze()).await
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        self.reader.lock().await.read(&self.transport).await
    }

    pub fn cancel(&self) {
        self.transport.cancel();
    }
    pub fn is_ready(&self) -> bool {
        self.transport.is_ready()
    }
}

#[derive(Default)]
enum Body {
    #[default]
    Pending,
    UntilEof,
    Length(usize),
    ChunkHeader,
    Chunk(usize),
    ChunkEnd,
    Trailers(usize),
    Done,
}

#[derive(Default)]
struct Reader {
    buffer: BytesMut,
    body: Body,
}

impl Reader {
    async fn more(&mut self, io: &AnyByteTransport, operation: Option<&str>) -> Result<()> {
        let received = io.receive().await;
        let received = match operation {
            Some(operation) => received.traced(Wire::XHttp, operation, None),
            None => received,
        };
        let data = received?.filter(|data| !data.is_empty()).ok_or_else(|| {
            if matches!(self.body, Body::Pending) {
                error(ProxyError::HandshakeFailed {
                    detail: "empty response from server".into(),
                })
            } else {
                violation("truncated HTTP/1.1 response")
            }
        })?;
        if self.buffer.is_empty() {
            self.buffer = data.into();
        } else {
            self.buffer.extend_from_slice(&data);
        }
        Ok(())
    }

    async fn through(
        &mut self,
        io: &AnyByteTransport,
        end: &[u8],
        limit: usize,
        operation: Option<&str>,
        overflow: &str,
    ) -> Result<Bytes> {
        let mut scan = 0;
        loop {
            let upto = self.buffer.len().min(limit);
            if let Some(pos) = self.buffer[scan..upto]
                .windows(end.len())
                .position(|w| w == end)
            {
                let line = self.buffer.split_to(scan + pos).freeze();
                self.buffer.advance(end.len());
                return Ok(line);
            }
            if upto >= limit {
                return Err(violation(overflow));
            }
            scan = upto.saturating_sub(end.len() - 1);
            self.more(io, operation).await?;
        }
    }

    async fn headers(&mut self, io: &AnyByteTransport, download: bool) -> Result<()> {
        let operation = download.then_some("response read");
        let mut remaining = MAX_HEAD;
        while matches!(self.body, Body::Pending) {
            let head = self
                .through(
                    io,
                    b"\r\n\r\n",
                    remaining,
                    operation,
                    "response headers too large",
                )
                .await?;
            remaining -= head.len() + 4;
            let malformed = || violation("malformed HTTP/1.1 response");
            let mut lines = std::str::from_utf8(&head)
                .map_err(|_| violation("response headers could not be decoded"))?
                .split("\r\n");
            let line = lines.next().unwrap_or_default();
            let code = line
                .strip_prefix("HTTP/1.1 ")
                .and_then(|s| s.split(' ').next())
                .ok_or_else(malformed)?;
            let status = StatusCode::from_bytes(code.as_bytes()).map_err(|_| malformed())?;
            if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
                continue;
            }
            if status != StatusCode::OK {
                return Err(if download {
                    violation(&format!("expected HTTP 200, got {line}"))
                } else {
                    upload_rejected(status)
                });
            }
            let mut length = None;
            let mut chunked = false;
            for line in lines {
                let (name, value) = line.split_once(':').ok_or_else(malformed)?;
                let value = value.trim_ascii();
                if name.eq_ignore_ascii_case("content-length") {
                    if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(malformed());
                    }
                    length = Some(value.parse::<usize>().map_err(|_| malformed())?);
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    if chunked || !value.eq_ignore_ascii_case("chunked") {
                        return Err(malformed());
                    }
                    chunked = true;
                }
            }
            self.body = match (chunked, length) {
                (true, Some(_)) => return Err(malformed()),
                (true, None) => Body::ChunkHeader,
                (false, Some(length)) => Body::Length(length),
                (false, None) => Body::UntilEof,
            };
        }
        Ok(())
    }

    async fn read(&mut self, io: &AnyByteTransport) -> Result<Option<Bytes>> {
        self.headers(io, false).await?;
        loop {
            match self.body {
                Body::Pending => unreachable!(),
                Body::Done | Body::Length(0) => return Ok(None),
                Body::UntilEof if self.buffer.is_empty() => return io.receive().await,
                Body::UntilEof => return Ok(Some(self.buffer.split().freeze())),
                Body::Length(left) | Body::Chunk(left) => {
                    if self.buffer.is_empty() {
                        self.more(io, None).await?;
                    }
                    let n = left.min(self.buffer.len());
                    self.body = if matches!(self.body, Body::Length(_)) {
                        Body::Length(left - n)
                    } else if n == left {
                        Body::ChunkEnd
                    } else {
                        Body::Chunk(left - n)
                    };
                    return Ok(Some(self.buffer.split_to(n).freeze()));
                }
                Body::ChunkHeader => {
                    let line = self
                        .through(io, b"\r\n", 8192, None, "malformed chunked framing")
                        .await?;
                    let size = line.split(|b| *b == b';').next().unwrap();
                    let size = std::str::from_utf8(size)
                        .ok()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|s| usize::from_str_radix(s, 16).ok())
                        .ok_or_else(|| violation("malformed chunked framing"))?;
                    self.body = if size == 0 {
                        Body::Trailers(MAX_HEAD)
                    } else {
                        Body::Chunk(size)
                    };
                }
                Body::ChunkEnd => {
                    while self.buffer.len() < 2 {
                        self.more(io, None).await?;
                    }
                    if !self.buffer.starts_with(b"\r\n") {
                        return Err(violation("malformed chunked framing"));
                    }
                    self.buffer.advance(2);
                    self.body = Body::ChunkHeader;
                }
                Body::Trailers(left) => {
                    let line = self
                        .through(io, b"\r\n", left, None, "malformed chunked framing")
                        .await?;
                    self.body = if line.is_empty() {
                        Body::Done
                    } else {
                        Body::Trailers(left - line.len() - 2)
                    };
                }
            }
        }
    }
}
