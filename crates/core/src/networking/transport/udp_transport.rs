use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::Bytes;
use rustix::fd::AsFd;
use rustix::io::Errno;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::cancellation::Cancellation;
use super::dial::{DialResolution, Dialer};
use super::path_ledger::Enrollment;
use super::{DatagramTransport, posix, transport_error, udp_batch};
use crate::{AnywhereError, DnsError, Result, TransportError, TransportOperation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDiagnostics {
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub shared_source_port: bool,
    pub sent_datagrams: u64,
    pub received_datagrams: u64,
    pub sendmmsg_calls: u64,
    pub recvmmsg_calls: u64,
    pub send_batch_error: Option<i32>,
    pub receive_batch_error: Option<i32>,
}

#[derive(Debug, Default)]
struct Bindings {
    port: u16,
    peers: HashMap<SocketAddr, Weak<UdpSocket>>,
}

#[derive(Clone, Debug, Default)]
pub struct UdpSourcePort(Arc<Mutex<[Bindings; 2]>>);

#[derive(Clone, Copy)]
enum Binding<'a> {
    Connected,
    Shared(&'a UdpSourcePort),
    #[cfg(target_os = "linux")]
    Unconnected,
}

#[derive(Debug)]
struct State {
    offload: udp_batch::Offload,
    socket: Option<Arc<UdpSocket>>,
    failure: Option<TransportError>,
    diagnostics: UdpDiagnostics,
}

#[derive(Debug)]
pub struct UdpTransport {
    endpoint: String,
    // Only unconnected sockets require an explicit peer on each send and receive.
    destination: Option<SocketAddr>,
    state: Box<Mutex<State>>,
    cancellation: Arc<Cancellation>,
    _path: Option<Enrollment>,
}

impl UdpTransport {
    pub async fn connect(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<Self> {
        Self::connect_inner(dialer, host, port, resolution, Binding::Connected).await
    }

    pub(crate) async fn connect_quic(dialer: &Dialer, host: &str, port: u16) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        return Self::connect(dialer, host, port, DialResolution::Proxies).await;
        #[cfg(target_os = "linux")]
        {
            let binding =
                if std::env::var_os("ANYWHERE_QUIC_CONNECTED").as_deref() == Some("1".as_ref()) {
                    Binding::Connected
                } else {
                    Binding::Unconnected
                };
            let transport =
                Self::connect_inner(dialer, host, port, DialResolution::Proxies, binding).await?;
            let enabled = |name| std::env::var_os(name).as_deref() != Some("0".as_ref());
            transport.configure_offload(enabled("ANYWHERE_QUIC_GRO"), enabled("ANYWHERE_QUIC_GSO"));
            Ok(transport)
        }
    }

    #[cfg(target_os = "linux")]
    fn configure_offload(&self, gro: bool, gso: bool) {
        use nix::sys::socket::{setsockopt, sockopt};
        let mut state = self.lock();
        state.offload.stats.gro = gro
            && state
                .socket
                .as_ref()
                .is_some_and(|socket| setsockopt(&**socket, sockopt::UdpGroSegment, &true).is_ok());
        state.offload.stats.gso = gso;
    }

    pub async fn connect_with_source_port(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
        source: &UdpSourcePort,
    ) -> Result<Self> {
        Self::connect_inner(dialer, host, port, resolution, Binding::Shared(source)).await
    }

    async fn connect_inner(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
        binding: Binding<'_>,
    ) -> Result<Self> {
        if port == 0 {
            return Err(transport_error(TransportError::ConnectionFailed {
                endpoint: Some(format!("{host}:{port}")),
                detail: "invalid UDP port".into(),
            }));
        }
        let mut candidates = dialer.candidates(host, port, resolution).await?;
        let mut last = None;
        while let Some(peer) = candidates.next() {
            match open(dialer, peer, binding) {
                Ok((socket, diagnostics, destination)) => {
                    let cancellation = Arc::new(Cancellation::default());
                    let path = Enrollment::new(socket.local_addr(), &cancellation);
                    return Ok(Self {
                        endpoint: format!("{host}:{port}"),
                        destination,
                        state: Box::new(Mutex::new(State {
                            offload: udp_batch::Offload::default(),
                            socket: Some(socket),
                            failure: None,
                            diagnostics,
                        })),
                        cancellation,
                        _path: path,
                    });
                }
                Err(error) => {
                    candidates.refused(&error);
                    last = Some(posix(TransportOperation::Connect, &error));
                }
            }
        }
        Err(match last {
            Some(failure) => transport_error(failure),
            None => AnywhereError::Dns(DnsError::NoAddresses { host: host.into() }).into(),
        })
    }

    pub fn endpoint_description(&self) -> &str {
        &self.endpoint
    }

    pub fn diagnostics(&self) -> UdpDiagnostics {
        self.lock().diagnostics
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn socket_snapshot(&self) -> Option<serde_json::Value> {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

        let (socket, diagnostics, offload) = {
            let state = self.lock();
            (
                state.socket.clone()?,
                state.diagnostics,
                state.offload.stats,
            )
        };
        let average =
            (offload.messages != 0).then(|| offload.segments as f64 / offload.messages as f64);
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))
            .ok()
            .map(|m| m.ino());
        let socket = SockRef::from(&*socket);
        Some(serde_json::json!({
            "groEnabled": offload.gro, "recvMessages": offload.messages,
            "recvSegments": offload.segments, "avgSegmentsPerRecv": average,
            "sourceMismatchDrops": offload.mismatches,
            "gsoEnabled": offload.gso, "gsoCalls": offload.gso_calls,
            "gsoSegments": offload.gso_segments, "gsoError": offload.gso_error,
            "inode": inode, "local": diagnostics.local_addr, "peer": diagnostics.peer_addr,
            "rcvbuf": socket.recv_buffer_size().ok(), "sndbuf": socket.send_buffer_size().ok(),
            "connected": self.destination.is_none(),
            "sendBatchError": diagnostics.send_batch_error,
            "received": diagnostics.received_datagrams, "sent": diagnostics.sent_datagrams,
            "recvmmsg": diagnostics.recvmmsg_calls, "sendmmsg": diagnostics.sendmmsg_calls,
            "receiveBatchError": diagnostics.receive_batch_error,
        }))
    }

    pub(crate) fn socket_addrs(&self) -> Result<(SocketAddr, SocketAddr)> {
        let socket = self.active()?;
        let failed = |error: io::Error| transport_error(posix(TransportOperation::Connect, &error));
        Ok((
            socket.local_addr().map_err(failed)?,
            match self.destination {
                Some(peer) => peer,
                None => socket.peer_addr().map_err(failed)?,
            },
        ))
    }

    pub fn try_send(&self, datagram: &[u8]) -> Result<bool> {
        let socket = self.active()?;
        let fd = SockRef::from(&*socket);
        let result = match self.destination {
            Some(peer) => fd.send_to(datagram, &peer.into()),
            None => fd.send(datagram),
        };
        match result {
            Ok(_) => {
                self.lock().diagnostics.sent_datagrams += 1;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            #[cfg(target_os = "linux")]
            Err(error) if self.ignore_icmp(&socket, &error) => Ok(false),
            Err(error) => Err(self.fail(TransportOperation::Send, &error)),
        }
    }

    pub async fn send_batch(&self, mut datagrams: &[Bytes]) -> Result<()> {
        let socket = self.active()?;
        while !datagrams.is_empty() {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(self.latched()),
                ready = socket.writable() => {
                    ready.map_err(|error| self.fail(TransportOperation::Send, &error))?;
                }
            }
            let sent = {
                let mut state = self.lock();
                if let Some(failure) = &state.failure {
                    return Err(transport_error(failure.clone()));
                }
                let State {
                    diagnostics,
                    #[cfg(target_os = "linux")]
                    offload,
                    ..
                } = &mut *state;
                udp_batch::send(
                    &socket,
                    datagrams,
                    self.destination,
                    diagnostics,
                    #[cfg(target_os = "linux")]
                    offload,
                )
            };
            match sent {
                Ok(count) => datagrams = &datagrams[count..],
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                #[cfg(target_os = "linux")]
                Err(err) if self.ignore_icmp(&socket, &err) => continue,
                Err(err) => return Err(self.fail(TransportOperation::Send, &err)),
            }
        }
        Ok(())
    }

    pub async fn receive_batch(&self, limit: usize, datagrams: &mut Vec<Bytes>) -> Result<()> {
        self.receive_into(limit, datagrams, None).await
    }

    pub(crate) async fn receive_into(
        &self,
        limit: usize,
        datagrams: &mut Vec<Bytes>,
        mut raw: Option<&mut udp_batch::RawBatch>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        let socket = {
            let mut state = self.active_state()?;
            let n = state.offload.drain(limit, datagrams);
            if n != 0 {
                state.diagnostics.received_datagrams += n as u64;
                return Ok(());
            }
            state
                .socket
                .clone()
                .ok_or_else(|| transport_error(TransportError::NotConnected))?
        };
        #[cfg(not(target_os = "linux"))]
        let socket = self.active()?;
        let before = datagrams.len();
        let interest = if cfg!(target_os = "linux") && self.destination.is_some() {
            Interest::READABLE | Interest::ERROR
        } else {
            Interest::READABLE
        };
        loop {
            let ready = tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(self.latched()),
                ready = socket.ready(interest) => {
                    ready.map_err(|error| self.fail(TransportOperation::Receive, &error))?
                }
            };
            // EPOLLERR can arrive alone. Drain the error queue independently to EAGAIN
            // so Tokio clears only error readiness and preserves readable data.
            #[cfg(target_os = "linux")]
            if ready.is_error()
                && let Some(peer) = self.destination
            {
                let error = match socket.try_io(Interest::ERROR, || queued_error(&socket, peer)) {
                    Ok(err) if err.ignore => continue,
                    Ok(err) => io::Error::from_raw_os_error(err.code),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(err) => err,
                };
                return Err(self.fail(TransportOperation::Receive, &error));
            }
            if !ready.is_readable() {
                continue;
            }
            let received = {
                let mut state = self.lock();
                if let Some(failure) = &state.failure {
                    return Err(transport_error(failure.clone()));
                }
                let State {
                    diagnostics,
                    offload,
                    ..
                } = &mut *state;
                udp_batch::receive(
                    &socket,
                    limit,
                    datagrams,
                    raw.as_deref_mut(),
                    self.destination,
                    diagnostics,
                    offload,
                )
            };
            match received {
                Ok(true) => return Ok(()),
                // Keep reading after a batch of wrong peers without clearing readiness.
                Ok(false) => tokio::task::yield_now().await,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    if datagrams.len() > before {
                        return Ok(());
                    }
                }
                #[cfg(target_os = "linux")]
                Err(err) if self.ignore_icmp(&socket, &err) => {
                    if datagrams.len() > before {
                        return Ok(());
                    }
                }
                Err(err) => {
                    let error = self.fail(TransportOperation::Receive, &err);
                    return if datagrams.len() > before {
                        Ok(())
                    } else {
                        Err(error)
                    };
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn ignore_icmp(&self, socket: &UdpSocket, error: &io::Error) -> bool {
        self.destination.is_some_and(|peer| {
            queued_error(socket, peer)
                .is_ok_and(|err| err.ignore && Some(err.code) == error.raw_os_error())
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn active_state(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        if self.cancellation.is_lost() {
            return Err(self.stranded());
        }
        let state = self.lock();
        if let Some(failure) = &state.failure {
            return Err(transport_error(failure.clone()));
        }
        Ok(state)
    }

    fn active(&self) -> Result<Arc<UdpSocket>> {
        self.active_state()?
            .socket
            .clone()
            .ok_or_else(|| transport_error(TransportError::NotConnected))
    }

    fn stranded(&self) -> crate::Error {
        self.fail(
            TransportOperation::Receive,
            &io::Error::from_raw_os_error(Errno::ADDRNOTAVAIL.raw_os_error()),
        )
    }

    fn latched(&self) -> crate::Error {
        if self.cancellation.is_lost() {
            return self.stranded();
        }
        transport_error(
            self.lock()
                .failure
                .clone()
                .unwrap_or(TransportError::Terminated),
        )
    }

    fn fail(&self, operation: TransportOperation, error: &io::Error) -> crate::Error {
        let dropped;
        let failure = {
            let mut state = self.lock();
            dropped = state.socket.take();
            state
                .failure
                .get_or_insert_with(|| posix(operation, error))
                .clone()
        };
        drop(dropped);
        self.cancellation.cancel();
        transport_error(failure)
    }
}

#[cfg(target_os = "linux")]
struct QueuedError {
    code: i32,
    ignore: bool,
}

// msg_name is the original destination. The ICMP sender may be a router
// and lacks the original port even on loopback.
#[cfg(target_os = "linux")]
fn queued_error(socket: &UdpSocket, peer: SocketAddr) -> io::Result<QueuedError> {
    use nix::libc;
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use std::os::fd::AsRawFd;

    let mut control = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in6);
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut [],
        Some(&mut control),
        MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
    )?;
    let destination = msg.address.and_then(|addr| {
        addr.as_sockaddr_in()
            .copied()
            .map(SocketAddr::from)
            .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
    });
    for message in msg.cmsgs()? {
        let err = match message {
            ControlMessageOwned::Ipv4RecvErr(err, _) | ControlMessageOwned::Ipv6RecvErr(err, _) => {
                err
            }
            _ => continue,
        };
        let code = err.ee_errno as i32;
        let ignore = matches!(
            err.ee_origin,
            libc::SO_EE_ORIGIN_ICMP | libc::SO_EE_ORIGIN_ICMP6
        ) && (destination.is_some_and(|addr| !udp_batch::same_peer(addr, peer))
            || matches!(code, libc::EHOSTUNREACH | libc::ENETUNREACH));
        return Ok(QueuedError { code, ignore });
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn protected_socket(dialer: &Dialer, peer: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
    dialer.protect(socket.as_fd(), peer.ip())?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn bind_quic(dialer: &Dialer, socket: &Socket, peer: SocketAddr) -> io::Result<SocketAddr> {
    use nix::sys::socket::{setsockopt, sockopt};

    // Probe the route to select a local IP and allow address fallback before migration.
    // Protect both sockets and leave the data socket unconnected.
    let route = protected_socket(dialer, peer)?;
    route.connect(&peer.into())?;
    let route = std::net::UdpSocket::from(route);
    let mut bind = route.local_addr()?;
    bind.set_port(0);
    socket.bind(&bind.into())?;
    // Keep fast ECONNREFUSED reporting on unconnected UDP sockets.
    if peer.is_ipv4() {
        setsockopt(socket, sockopt::Ipv4RecvErr, &true)?;
    } else {
        setsockopt(socket, sockopt::Ipv6RecvErr, &true)?;
    }
    route.peer_addr()
}

#[cfg(unix)]
fn share_port(socket: &Socket) -> io::Result<()> {
    socket.set_reuse_port(true)
}

#[cfg(not(unix))]
fn share_port(_: &Socket) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn open(
    dialer: &Dialer,
    peer: SocketAddr,
    binding: Binding<'_>,
) -> io::Result<(Arc<UdpSocket>, UdpDiagnostics, Option<SocketAddr>)> {
    let local = match peer.ip() {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = protected_socket(dialer, peer)?;
    #[cfg(target_os = "linux")]
    super::udp_buffers::configure(&socket);
    socket.set_nonblocking(true)?;
    let (source, destination) = match binding {
        Binding::Connected => (None, None),
        Binding::Shared(source) => (Some(source), None),
        #[cfg(target_os = "linux")]
        Binding::Unconnected => (None, Some(bind_quic(dialer, &socket, peer)?)),
    };
    let mut ports = source.map(|source| source.0.lock().unwrap_or_else(PoisonError::into_inner));
    let shared = ports.as_mut().and_then(|ports| {
        let bindings = &mut ports[usize::from(peer.is_ipv6())];
        bindings
            .peers
            .retain(|_, socket| socket.strong_count() != 0);
        if bindings.peers.contains_key(&peer)
            || (peer.is_ipv6() && socket.set_only_v6(true).is_err())
            || share_port(&socket).is_err()
        {
            return None;
        }
        Some(bindings)
    });
    let previous = shared.as_ref().map_or(0, |bindings| bindings.port);
    if destination.is_none() {
        if previous == 0
            || socket
                .bind(&SocketAddr::new(local, previous).into())
                .is_err()
        {
            socket.bind(&SocketAddr::new(local, 0).into())?;
        }
        socket.connect(&peer.into())?;
    }
    let socket = std::net::UdpSocket::from(socket);
    if previous != 0 {
        loop {
            match socket.recv(&mut [0]) {
                Ok(_) => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
    }
    let local_addr = socket.local_addr()?;
    let socket = Arc::new(UdpSocket::from_std(socket)?);
    let diagnostics = UdpDiagnostics {
        local_addr,
        peer_addr: destination.unwrap_or(peer),
        shared_source_port: shared.is_some(),
        sent_datagrams: 0,
        received_datagrams: 0,
        sendmmsg_calls: 0,
        recvmmsg_calls: 0,
        send_batch_error: None,
        receive_batch_error: None,
    };
    if let Some(bindings) = shared {
        bindings.port = local_addr.port();
        bindings.peers.insert(peer, Arc::downgrade(&socket));
    }
    Ok((socket, diagnostics, destination))
}

impl DatagramTransport for UdpTransport {
    fn is_ready(&self) -> bool {
        let state = self.lock();
        state.socket.is_some() && state.failure.is_none()
    }

    async fn send(&self, datagram: Bytes) -> Result<()> {
        self.send_batch(std::slice::from_ref(&datagram)).await
    }

    async fn send_batch(&self, datagrams: &[Bytes]) -> Result<()> {
        UdpTransport::send_batch(self, datagrams).await
    }

    async fn receive(&self) -> Result<Bytes> {
        let mut datagrams = Vec::with_capacity(1);
        self.receive_batch(1, &mut datagrams).await?;
        datagrams
            .pop()
            .ok_or_else(|| transport_error(TransportError::NotConnected))
    }

    async fn receive_batch(&self, limit: usize, datagrams: &mut Vec<Bytes>) -> Result<()> {
        UdpTransport::receive_batch(self, limit, datagrams).await
    }

    fn cancel(&self) {
        let dropped = {
            let mut state = self.lock();
            state.failure.get_or_insert(TransportError::Terminated);
            state.socket.take()
        };
        drop(dropped);
        self.cancellation.cancel();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::networking::transport::SystemPlatform;

    #[tokio::test]
    async fn unconnected_data_and_route_probe_both_require_protection() {
        use crate::networking::transport::{BoxFuture, Platform};
        use std::os::fd::BorrowedFd;
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        struct Protect(Arc<AtomicUsize>, usize);
        impl Platform for Protect {
            fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
                let socket = SockRef::from(&socket);
                assert_eq!(socket.r#type()?, Type::DGRAM);
                assert_eq!(socket.local_addr()?.as_socket().unwrap().port(), 0);
                if self.0.fetch_add(1, Relaxed) == self.1 {
                    return Err(Errno::PERM.into());
                }
                Ok(())
            }
            fn resolve<'a>(
                &'a self,
                _: &'a str,
                _: DialResolution,
            ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
                unreachable!()
            }
        }
        for peer in ["127.0.0.1:443", "[::1]:443"] {
            for rejected in 0..=1 {
                let calls = Arc::new(AtomicUsize::new(0));
                let dialer = Dialer::new(Protect(calls.clone(), rejected));
                let error = open(&dialer, peer.parse().unwrap(), Binding::Unconnected).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(calls.load(Relaxed), rejected + 1);
            }
        }
    }

    async fn unconnected(peer: SocketAddr) -> UdpTransport {
        UdpTransport::connect_inner(
            &Dialer::new(SystemPlatform),
            &peer.ip().to_string(),
            peer.port(),
            DialResolution::System,
            Binding::Unconnected,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn unconnected_peer_filter_and_explicit_destination() {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let peer = UdpSocket::bind((ip, 0)).await.unwrap();
            let other = UdpSocket::bind((ip, 0)).await.unwrap();
            let client = unconnected(peer.local_addr().unwrap()).await;
            let (local, remote) = client.socket_addrs().unwrap();
            assert_eq!(remote, peer.local_addr().unwrap());
            assert_eq!(local.ip(), ip);
            assert!(client.active().unwrap().peer_addr().is_err());
            assert!(client._path.is_some());
            let packets = [Bytes::from_static(b"one"), Bytes::from_static(b"two")];
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                client.send_batch(&packets).await.unwrap();
                assert!(client.try_send(b"three").unwrap());
                for expected in [&b"one"[..], b"two", b"three"] {
                    let mut buf = [0; 16];
                    let (n, source) = peer.recv_from(&mut buf).await.unwrap();
                    assert_eq!(source, local);
                    assert_eq!(&buf[..n], expected);
                }
                // Skip a wrong peer before receiving the expected datagram.
                other.send_to(b"wrong", local).await.unwrap();
                peer.send_to(b"ok", local).await.unwrap();
                assert_eq!(client.receive().await.unwrap(), &b"ok"[..]);
                // A batch of wrong peers must not clear readiness for subsequent packets.
                for _ in 0..2 {
                    other.send_to(b"bad", local).await.unwrap();
                }
                peer.send_to(b"next", local).await.unwrap();
                let mut owned = Vec::new();
                client.receive_batch(2, &mut owned).await.unwrap();
                assert_eq!(owned, [Bytes::from_static(b"next")]);
                for mode in 0..3 {
                    let mut batch = udp_batch::RawBatch::default();
                    let mut owned = Vec::new();
                    if mode == 2 {
                        client.lock().diagnostics.receive_batch_error =
                            Some(Errno::NOSYS.raw_os_error());
                    }
                    other.send_to(b"bad", local).await.unwrap();
                    peer.send_to(b"", local).await.unwrap();
                    other.send_to(b"bad", local).await.unwrap();
                    peer.send_to(b"last", local).await.unwrap();
                    client
                        .receive_into(32, &mut owned, (mode != 1).then_some(&mut batch))
                        .await
                        .unwrap();
                    let valid = [&b""[..], b"last"];
                    assert!(
                        batch
                            .iter()
                            .chain(owned.iter().map(Bytes::as_ref))
                            .eq(valid)
                    );
                    assert_eq!(batch.iter().len(), if mode == 0 { 2 } else { 0 });
                }
            })
            .await
            .unwrap();
            let stats = client.socket_snapshot().unwrap();
            assert_eq!(stats["connected"], false);
            assert_eq!(stats["sourceMismatchDrops"], 9);
            assert_eq!(stats["received"], 8);
            assert_eq!(stats["sent"], 3);
            assert_eq!(stats["sendmmsg"], 1);
            assert_eq!(stats["recvmmsg"], 4);
        }
    }

    #[tokio::test]
    async fn quic_offload_preserves_dual_stack_datagrams_and_fallback() {
        use nix::sys::socket::{setsockopt, sockopt};

        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            for binding in [Binding::Unconnected, Binding::Connected] {
                let peer = UdpSocket::bind((ip, 0)).await.unwrap();
                let other = UdpSocket::bind((ip, 0)).await.unwrap();
                let client = UdpTransport::connect_inner(
                    &Dialer::new(SystemPlatform),
                    &ip.to_string(),
                    peer.local_addr().unwrap().port(),
                    DialResolution::System,
                    binding,
                )
                .await
                .unwrap();
                client.configure_offload(true, true);
                let local = client.diagnostics().local_addr;
                peer.connect(local).await.unwrap();
                let packets = [
                    Bytes::from(vec![1; 1200]),
                    Bytes::from(vec![2; 1200]),
                    Bytes::from(vec![3; 73]),
                ];
                tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    client.send_batch(&packets).await.unwrap();
                    let mut buf = [0; 4096];
                    for expected in &packets {
                        let len = peer.recv(&mut buf).await.unwrap();
                        assert_eq!(&buf[..len], expected.as_ref());
                    }
                    let tx = client.socket_snapshot().unwrap();
                    assert_eq!(tx["sent"], 3);
                    if tx["gsoEnabled"] == true {
                        assert_eq!(tx["gsoSegments"], 3);
                    } else {
                        assert!(tx["gsoError"].is_number());
                    }
                    // Reuse a slot without ancillary data before GSO. Older kernels send individually.
                    peer.send(b"plain").await.unwrap();
                    let mut out = Vec::new();
                    client.receive_batch(32, &mut out).await.unwrap();
                    assert_eq!(out[0], &b"plain"[..]);
                    let gso = setsockopt(&peer, sockopt::UdpGsoSegment, &1200).is_ok();
                    let joined = packets.concat();
                    for mode in 0..3 {
                        if mode == 2 {
                            client.lock().diagnostics.receive_batch_error =
                                Some(Errno::NOSYS.raw_os_error());
                        }
                        if mode == 1 && client.destination.is_some() {
                            other.send_to(b"wrong", local).await.unwrap();
                        }
                        if gso {
                            peer.send(&joined).await.unwrap();
                        } else {
                            for packet in &packets {
                                peer.send(packet).await.unwrap();
                            }
                        }
                        let mut got = Vec::new();
                        while got.len() < packets.len() {
                            let mut batch = udp_batch::RawBatch::default();
                            let before = got.len();
                            let limit = [32, 1, 2][mode];
                            client
                                .receive_into(limit, &mut got, (mode == 0).then_some(&mut batch))
                                .await
                                .unwrap();
                            got.extend(batch.iter().map(Bytes::copy_from_slice));
                            assert!((1..=limit).contains(&(got.len() - before)));
                        }
                        assert_eq!(got, packets);
                    }
                    let rx = client.socket_snapshot().unwrap();
                    assert_eq!(
                        rx["sourceMismatchDrops"],
                        u64::from(client.destination.is_some())
                    );
                    assert_eq!(rx["received"], 10);
                    assert_eq!(rx["recvSegments"], 10);
                    assert!(rx["recvmmsg"].as_u64().unwrap() >= 2);
                    assert!(rx["avgSegmentsPerRecv"].as_f64().unwrap() >= 1.0);
                    eprintln!("{ip} GRO/GSO {rx}");
                })
                .await
                .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn unconnected_port_unreachable_is_latched() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(addr).await.unwrap();
            let client = unconnected(peer.local_addr().unwrap()).await;
            drop(peer);
            client.send(Bytes::from_static(b"probe")).await.unwrap();
            let mut out = Vec::new();
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                client.receive_batch(32, &mut out),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(
                matches!(error.root(), AnywhereError::Transport(TransportError::Posix(_, code))
                if *code == Errno::CONNREFUSED.raw_os_error())
            );
            assert!(!client.is_ready());
        }
    }

    #[tokio::test]
    async fn unconnected_error_queue_alone_wakes_single_receive() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(addr).await.unwrap();
            let client = unconnected(peer.local_addr().unwrap()).await;
            let socket = client.active().unwrap();
            drop(peer);
            client.send(Bytes::from_static(b"probe")).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let ready = socket.ready(Interest::READABLE | Interest::ERROR).await.unwrap();
                assert!(ready.is_error() && !ready.is_readable());
                // Clear SO_ERROR so only MSG_ERRQUEUE can supply the refusal.
                let refused = Errno::CONNREFUSED.raw_os_error();
                assert_eq!(socket.take_error().unwrap().unwrap().raw_os_error(), Some(refused));
                for _ in 0..2 {
                    let error = client.receive().await.unwrap_err();
                    assert!(matches!(
                        error.root(),
                        AnywhereError::Transport(TransportError::Posix(TransportOperation::Receive, code))
                            if *code == refused
                    ));
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn recvmmsg_and_single_recv_preserve_datagrams_and_counts() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpTransport::connect(
            &Dialer::new(SystemPlatform),
            "127.0.0.1",
            peer.local_addr().unwrap().port(),
            DialResolution::System,
        )
        .await
        .unwrap();
        assert_eq!(client.socket_snapshot().unwrap()["connected"], true);
        peer.connect(client.diagnostics().local_addr).await.unwrap();
        let payloads = [&b""[..], &b"abc"[..], &[7; 1452][..]];
        let mut owned = Vec::new();
        for mode in 0..3 {
            for packet in payloads {
                peer.send(packet).await.unwrap();
            }
            let mut batch = udp_batch::RawBatch::default();
            owned.clear();
            if mode == 2 {
                client.lock().diagnostics.receive_batch_error = Some(Errno::NOSYS.raw_os_error());
            }
            client
                .receive_into(32, &mut owned, (mode != 1).then_some(&mut batch))
                .await
                .unwrap();
            if mode == 0 {
                assert!(owned.is_empty());
                assert!(batch.iter().eq(payloads));
            } else {
                assert_eq!(batch.iter().len(), 0);
                assert!(owned.iter().map(Bytes::as_ref).eq(payloads));
            }
        }
        let stats = client.diagnostics();
        assert_eq!(stats.received_datagrams, 9);
        assert_eq!(stats.recvmmsg_calls, 2);
    }
}
