//! A Hysteria2 server over QUIC.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anywhere_core::networking::protocols::core::socks_address::ATYP_DOMAIN;
use anywhere_core::networking::protocols::hysteria::{
    HysteriaHandler, HysteriaResponder, HysteriaServer, HysteriaServerStream,
};
use anywhere_core::networking::protocols::quic::QuicServerTls;
use anywhere_engine::{Destination, Reply, SocketIngress, UdpAssociation};
use tokio::net::UdpSocket;

use super::socks::destination;
use super::ss_server::is_listener;
use super::tls_server::Server;

const SESSIONS: usize = 4096;
/// The client does not announce the end of a UDP session.
const SESSION_IDLE: Duration = Duration::from_secs(300);
const SWEEP: Duration = Duration::from_secs(60);

pub(super) async fn serve(
    socket: UdpSocket,
    server: Server<QuicServerTls>,
    ingress: SocketIngress,
) -> io::Result<()> {
    let bound = socket.local_addr()?;
    let Server {
        configuration,
        users,
        certificate,
    } = server;
    HysteriaServer::new(socket, &configuration, users)?
        .serve(
            || certificate.current(&configuration),
            |responder| {
                let mut source = responder.remote_addr();
                source.set_ip(source.ip().to_canonical());
                Client {
                    bound,
                    source,
                    ingress: ingress.clone(),
                    responder,
                    sessions: HashMap::new(),
                    started: Instant::now(),
                    swept: Duration::ZERO,
                }
            },
        )
        .await
}

struct Session {
    association: UdpAssociation,
    /// Seconds after the start of the connection.
    used: Arc<AtomicU64>,
}

struct Client {
    bound: SocketAddr,
    /// Identifies the flows in the engine, also after the client moves.
    source: SocketAddr,
    ingress: SocketIngress,
    responder: HysteriaResponder,
    sessions: HashMap<u32, Session>,
    started: Instant,
    swept: Duration,
}

impl Client {
    fn target(address: &str) -> Option<Destination> {
        let (host, port) = address.rsplit_once(':')?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        destination(ATYP_DOMAIN, host.as_bytes(), port.parse().ok()?)
    }

    fn associate(&self, id: u32, used: Arc<AtomicU64>) -> UdpAssociation {
        let (responder, started) = (self.responder.clone(), self.started);
        self.ingress.associate_encoded(move |target| {
            let address = match target {
                Destination::Address(address) => address.to_string(),
                Destination::Domain(name, port) => format!("{name}:{port}"),
            };
            let (responder, used) = (responder.clone(), used.clone());
            Ok(Reply::Direct(Box::new(move |payload| {
                used.store(started.elapsed().as_secs(), Relaxed);
                responder.send(id, &address, payload)
            })))
        })
    }
}

impl HysteriaHandler for Client {
    fn stream(&mut self, stream: HysteriaServerStream, address: &str) {
        if let Some(target) = Self::target(address) {
            // A full dispatcher drops the stream, which resets it.
            let _ = self.ingress.hysteria(stream, self.source, target);
        }
    }

    fn packet(&mut self, session: u32, address: &str, payload: &[u8]) {
        let target = Self::target(address).filter(|target| !is_listener(self.bound, target));
        let Some(target) = target else {
            return;
        };
        let now = self.started.elapsed();
        if now >= self.swept + SWEEP {
            self.swept = now;
            let limit = SESSION_IDLE.as_secs();
            self.sessions
                .retain(|_, session| session.used.load(Relaxed) + limit > now.as_secs());
        }
        if !self.sessions.contains_key(&session) {
            if self.sessions.len() >= SESSIONS {
                return;
            }
            let used = Arc::new(AtomicU64::new(0));
            let association = self.associate(session, used.clone());
            self.sessions.insert(session, Session { association, used });
        }
        let session = &self.sessions[&session];
        session.used.store(now.as_secs(), Relaxed);
        session.association.send(self.source, target, payload);
    }
}

#[cfg(test)]
#[path = "hysteria_server_tests.rs"]
mod tests;
