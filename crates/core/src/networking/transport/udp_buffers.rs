// Linux 的 getsockopt 返回值包含内核记账开销，是 setsockopt 请求值的两倍。
use std::sync::{LazyLock, Mutex, PoisonError};

use rustix::net::sockopt;
use socket2::Socket;

const RECEIVE: usize = 2 * 1024 * 1024;
const SEND: usize = 512 * 1024;

#[derive(Default)]
struct Buffers {
    sockets: u64,
    forced: u64,
    limited: u64,
    receive: Option<usize>,
    send: Option<usize>,
}

static BUFFERS: LazyLock<Mutex<Buffers>> = LazyLock::new(Mutex::default);

pub(super) fn configure(socket: &Socket) {
    // 普通设置可能成功但被 rmem_max 截断。强制设置失败时保留普通设置。
    let _ = socket.set_recv_buffer_size(RECEIVE);
    let mut receive = socket.recv_buffer_size().ok();
    let forced = receive.is_none_or(|size| size < 2 * RECEIVE)
        && sockopt::set_socket_recv_buffer_size_force(socket, RECEIVE).is_ok();
    if forced {
        receive = socket.recv_buffer_size().ok();
    }
    let _ = socket.set_send_buffer_size(SEND);
    let send = socket.send_buffer_size().ok();
    let mut stats = BUFFERS.lock().unwrap_or_else(PoisonError::into_inner);
    stats.sockets += 1;
    stats.forced += u64::from(forced);
    stats.limited += u64::from(receive.is_some_and(|size| size < 2 * RECEIVE));
    stats.receive = receive;
    stats.send = send;
}

pub fn udp_buffer_stats() -> serde_json::Value {
    let stats = BUFFERS.lock().unwrap_or_else(PoisonError::into_inner);
    serde_json::json!({
        "configured": stats.sockets, "receiveForced": stats.forced, "receiveLimited": stats.limited,
        "lastRcvbuf": stats.receive, "lastSndbuf": stats.send,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Type};

    #[test]
    fn kernel_buffer_limits_are_reported_even_without_privileges() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        configure(&socket);
        let snapshot = udp_buffer_stats();
        let receive = socket.recv_buffer_size().unwrap();
        let send = socket.send_buffer_size().unwrap();
        assert_eq!(snapshot["lastRcvbuf"], receive);
        assert_eq!(snapshot["lastSndbuf"], send);
        assert!(receive > 0 && receive <= 2 * RECEIVE);
        assert!(send > 0 && send <= 2 * SEND);
        if let Ok(max) = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            && max.trim().parse::<usize>().unwrap() >= RECEIVE
        {
            assert_eq!(receive, 2 * RECEIVE);
        }
    }
}
