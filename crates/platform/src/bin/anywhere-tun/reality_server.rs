//! Connections for a REALITY server. The target sees everything until a client proves itself.
use std::io;
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;

use anywhere_core::networking::protocols::tls::{
    RealityFlight, RealityHello, RealityServer, TlsServerReader, TlsServerWriter,
};
use anywhere_core::networking::transport::{Dialer, TcpTransport};
use anywhere_engine::Destination;
use bytes::{Buf, BytesMut};
use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use super::ss_server::{HANDSHAKE_TIMEOUT, is_listener, read};
use super::tls_server::write;

const COPY: usize = 16 * 1024;

pub(super) enum Accepted {
    Client(TlsServerReader, TlsServerWriter),
    Stranger(Stranger),
}

/// A connection that belongs to the target, with data from it that the peer has not received.
pub(super) struct Stranger {
    target: TcpTransport,
    answer: BytesMut,
}

pub(super) async fn accept(
    stream: &TcpStream,
    bound: SocketAddr,
    server: &RealityServer,
    dialer: &Dialer,
) -> io::Result<Accepted> {
    let is_own = |address| is_listener(bound, &Destination::Address(address));
    let target = timeout(HANDSHAKE_TIMEOUT, server.connect(dialer, is_own))
        .await?
        .map_err(io::Error::other)?;
    let far = target.stream().map_err(io::Error::other)?;
    let mut input = BytesMut::with_capacity(4096);
    let mut answer = BytesMut::with_capacity(COPY);
    let Some(mut flight) = open(stream, &far, server, &mut input, &mut answer).await? else {
        return Ok(Accepted::Stranger(Stranger { target, answer }));
    };
    let mut output = std::mem::take(&mut flight.output);
    let finish = async {
        write(stream, &output).await?;
        loop {
            output.clear();
            if let Some(streams) = server
                .finish(&mut flight, &mut input, &mut output)
                .map_err(io::Error::other)?
            {
                write(stream, &output).await?;
                return io::Result::Ok(streams);
            }
            read(stream, &mut input).await?;
        }
    };
    let (reader, writer) = timeout(HANDSHAKE_TIMEOUT, finish).await??;
    Ok(Accepted::Client(reader, writer))
}

/// Returns nothing if the target has to answer the peer itself.
async fn open(
    stream: &TcpStream,
    far: &Arc<TcpStream>,
    server: &RealityServer,
    input: &mut BytesMut,
    answer: &mut BytesMut,
) -> io::Result<Option<RealityFlight>> {
    let deadline = sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);
    let hello = loop {
        let known = input.len();
        tokio::select! {
            result = read(stream, input) => if result.is_err() {
                return Ok(None);
            },
            _ = read(far, answer) => return Ok(None),
            () = &mut deadline => return Ok(None),
        }
        write(far, &input[known..]).await?;
        match server.open(input) {
            RealityHello::Incomplete => {}
            RealityHello::Stranger => return Ok(None),
            RealityHello::Client(hello) => break hello,
        }
    };
    input.advance(hello.consumed);
    loop {
        tokio::select! {
            result = read(far, answer) => if result.is_err() {
                return Ok(None);
            },
            () = &mut deadline => return Ok(None),
        }
        match hello.answer(answer) {
            Ok(None) => {}
            Ok(flight) => return Ok(flight),
            Err(_) => return Ok(None),
        }
    }
}

impl Stranger {
    pub async fn relay(self, stream: TcpStream) -> io::Result<()> {
        let far = self.target.stream().map_err(io::Error::other)?;
        let down = async {
            write(&stream, &self.answer).await?;
            copy(&far, &stream).await
        };
        tokio::try_join!(copy(&stream, &far), down).map(drop)
    }
}

async fn copy(from: &TcpStream, to: &TcpStream) -> io::Result<()> {
    let mut buffer = BytesMut::new();
    loop {
        from.readable().await?;
        buffer.reserve(COPY);
        match read(from, &mut buffer).await {
            Ok(()) => write(to, &buffer.split()).await?,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    SockRef::from(to).shutdown(Shutdown::Write)
}

#[cfg(test)]
#[path = "reality_server_tests.rs"]
mod tests;
