use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anywhere_core::networking::transport::Dialer;
use anywhere_engine::RESOLVER_ADDRESS;
use anywhere_platform::{PacketPort, TunDevice, TunnelProfile};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
const CLIENT_PORT: u16 = 53_000;

#[derive(Default)]
struct Loop {
    inbound: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
    outbound: Mutex<Vec<Vec<u8>>>,
    sent: Condvar,
    closed: AtomicBool,
}

impl Loop {
    fn push(&self, packet: Vec<u8>) {
        self.inbound.lock().unwrap().push_back(packet);
        self.ready.notify_all();
    }

    fn wait_for_reply(&self, timeout: Duration) -> Option<Vec<u8>> {
        let outbound = self.outbound.lock().unwrap();
        let (mut outbound, _) = self
            .sent
            .wait_timeout_while(outbound, timeout, |packets| packets.is_empty())
            .unwrap();
        outbound.pop()
    }
}

impl PacketPort for Loop {
    fn receive(&self, limit: usize, packet: &mut dyn FnMut(&[u8])) -> io::Result<usize> {
        let mut inbound = self.inbound.lock().unwrap();
        while inbound.is_empty() && !self.closed.load(Ordering::Acquire) {
            inbound = self.ready.wait(inbound).unwrap();
        }
        if self.closed.load(Ordering::Acquire) {
            return Ok(0);
        }
        let count = inbound.len().min(limit);
        for bytes in inbound.drain(..count) {
            packet(&bytes);
        }
        Ok(count)
    }

    fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        self.outbound.lock().unwrap().push(packet.to_vec());
        self.sent.notify_all();
        Ok(())
    }

    fn close(&self) {
        let _guard = self.inbound.lock().unwrap();
        self.closed.store(true, Ordering::Release);
        self.ready.notify_all();
    }
}

fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for chunk in chunks {
        for pair in chunk.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            sum += u32::from(word);
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.extend_from_slice(&[0, 0, 1, 0, 1]);
    dns
}

fn udp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    ports: (u16, u16),
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&ports.0.to_be_bytes());
    udp.extend_from_slice(&ports.1.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    let sum = checksum(&[&pseudo, &udp]);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let total = (20 + udp.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, 17, 0, 0]);
    ip.extend_from_slice(&source.octets());
    ip.extend_from_slice(&destination.octets());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(&udp);
    ip
}

async fn resolve(port: &Arc<Loop>, id: u16) -> Vec<u8> {
    port.push(udp_packet(
        CLIENT,
        RESOLVER_ADDRESS,
        (CLIENT_PORT, 53),
        &dns_query(id, "example.com"),
    ));
    let waiting = port.clone();
    tokio::task::spawn_blocking(move || waiting.wait_for_reply(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("the tunnel answered the DNS query")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_dns_answers_with_a_synthetic_address_through_a_packet_port() {
    let profile = TunnelProfile::from_json(None, "", "", &[]).unwrap();
    let port = Arc::new(Loop::default());
    let device = TunDevice::start_port(port.clone(), Dialer::system(), profile.config()).unwrap();

    let reply = resolve(&port, 0x1234).await;

    assert_eq!(reply[0] >> 4, 4);
    assert_eq!(reply[9], 17);
    assert_eq!(reply[12..16], RESOLVER_ADDRESS.octets());
    assert_eq!(reply[16..20], CLIENT.octets());
    let udp = &reply[usize::from(reply[0] & 0x0f) * 4..];
    assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 53);
    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), CLIENT_PORT);
    let dns = &udp[8..];
    assert_eq!(u16::from_be_bytes([dns[0], dns[1]]), 0x1234);
    assert!(u16::from_be_bytes([dns[6], dns[7]]) >= 1, "answer count");
    let answer = &dns[dns.len() - 16..];
    assert_eq!(answer[2..4], [0, 1], "A record");
    let address = Ipv4Addr::new(answer[12], answer[13], answer[14], answer[15]);
    assert_eq!(
        address.octets()[..2],
        [198, 18],
        "synthetic address {address}"
    );

    device.shutdown().await.unwrap();
    assert!(port.closed.load(Ordering::Acquire));
    assert_eq!(Arc::strong_count(&port), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adopting_the_current_port_keeps_it_open() {
    let profile = TunnelProfile::from_json(None, "", "", &[]).unwrap();
    let port = Arc::new(Loop::default());
    let device = TunDevice::start_port(port.clone(), Dialer::system(), profile.config()).unwrap();

    device.adopt_port(port.clone()).await.unwrap();
    let reply = resolve(&port, 0x4321).await;

    assert!(!port.closed.load(Ordering::Acquire));
    let udp = &reply[usize::from(reply[0] & 0x0f) * 4..];
    assert_eq!(u16::from_be_bytes([udp[8], udp[9]]), 0x4321);
    device.shutdown().await.unwrap();
}
