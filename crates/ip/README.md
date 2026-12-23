# anywhere-ip

A user-space TCP/IP stack for TUN devices, written in Rust for Linux and Android. It reads raw IPv4 and
IPv6 packets from a TUN device, terminates TCP connections locally as `TcpStream`s, hands UDP datagrams
to the caller and produces the packets to write back to the device.

The crate depends only on `rustix`, on Linux and Android, contains no `unsafe` code and is not tied to
an async runtime: every waiting operation is available as a `poll_*` method driven by a
`std::task::Waker` and as an `async fn`.

## Usage

```rust
use std::sync::Arc;
use anywhere_ip::{Config, Handler, InboundDatagram, OutboundPacket, PendingConnection, Stack};

struct Tunnel { /* TUN writer, relay handles */ }

impl Handler for Tunnel {
    fn output(&self, packets: Vec<OutboundPacket>) {
        for packet in &packets {
            self.write(packet.as_bytes());
        }
    }

    fn accept(&self, connection: PendingConnection) {
        let destination = connection.destination();
        if let Some(stream) = connection.accept() {
            self.relay(stream, destination);
        }
    }

    fn datagrams(&self, datagrams: Vec<InboundDatagram>) {
        self.forward(datagrams);
    }
}

let stack = Arc::new(Stack::new(Config::default(), tunnel));

std::thread::spawn({
    let stack = Arc::clone(&stack);
    move || stack.run_timer()
});

stack.input(packet_read_from_tun);
```

`input` takes one packet and `input_batch` any iterator of packets; a batch is grouped by connection so
that each connection is locked once and answers with one acknowledgment. Packets are raw IP: on Linux
open the device with `IFF_NO_PI`, on Android use the `VpnService` descriptor as is. Every
`OutboundPacket` exposes its bytes (`as_bytes`, `Deref<Target = [u8]>`) and its family (`is_ipv6`).

`Stack` is `Send + Sync`. `input` may be called from several threads, as with a multi-queue TUN device,
provided the packets of one connection stay on one thread.

## TCP

- A SYN for a new connection is first checked by `Handler::filter(source, destination)`, which returns a
  `Verdict`: `Accept`, `Reset` (answer with RST) or `Drop` (stay silent).
- Once the three-way handshake completes, the connection is offered to `Handler::accept` as a
  `PendingConnection`. `accept()` returns its `TcpStream`; `reject(reset)` refuses it, and so does
  dropping it. Data that arrives in the meantime is buffered and acknowledged upon acceptance.
- Segments that belong to no known connection are answered with RST when `Handler::resets_stray`
  returns `true`.

`TcpStream` API:

| Method | Behaviour |
| --- | --- |
| `receive()` / `poll_receive` | Next chunk of received bytes, `None` after the peer's FIN |
| `consume(n)` | Reopens the receive window by `n` bytes; call it once received data has been forwarded. Returns `true` when the peer had filled the window and was waiting for this call |
| `send(data)` | Completes once all of the data has been taken into the send buffer |
| `poll_send` / `try_send(data)` | Takes as much as fits and returns the count; `try_send` returns `0` when full |
| `send_with(limit, fill)` / `poll_send_with` | Waits for room, then lets `fill` write up to `limit` bytes straight into segment buffers (`IoSliceMut`s), e.g. with a vectored read from the remote socket |
| `shutdown_write()` | Sends FIN after the queued data |
| `acknowledged()` / `poll_acknowledged` | Completes once everything sent has been acknowledged |
| `close()` | Graceful close; resets instead when received data was never consumed. Dropping the stream does the same |
| `close_discarding_received()` | Graceful close that discards unconsumed received data |
| `abort()` / `abandon()` | Ends the connection with or without sending RST |

Failures are reported as `ConnectionError`: `Reset`, `Aborted` and `Closed`; it converts into
`std::io::Error`.

There is no congestion control, no Nagle delay and no checksum verification on input: the peer is the
local host on the other side of the TUN device.

## UDP and ICMP

- Each `InboundDatagram` carries `source()`, `destination()` and `payload()`. Replies are built with
  `OutboundPacket::datagram(payload, source, destination)` or, to receive straight into the packet,
  `OutboundPacket::datagram_with(source, destination, capacity, fill)`.
  `OutboundPacket::unreachable(reason, &datagram)` answers a datagram with ICMP network, host or port
  unreachable.
- `DatagramTemplate::new(source, destination)` writes only the IP and UDP headers of the datagrams of
  one flow, for a caller that puts header and payload into their final place itself, such as a ring
  slot or the two parts of a `writev`. `write(header, payload)` fills the first `header_len()` bytes of
  `header`. `write_with_sum(header, payload_len, payload_sum)` does the same for a payload the caller
  does not hold as a slice, from its length and its Internet checksum partial sum: the payload's
  16-bit big-endian words added with end-around carry, which `DatagramTemplate::payload_sum` computes.
  The sum is only used when `needs_payload_sum()` is `true`; IPv4 datagrams are sent without a UDP
  checksum. Both return `false` when the payload exceeds `max_payload_len()` or `header` is too short.
  A template can be shared between threads.
- ICMP and ICMPv6 echo requests are answered by the stack itself.
- An IPv4 packet carrying any other protocol is answered with ICMP protocol unreachable; an IPv6
  packet with an unknown next header is answered with ICMPv6 parameter problem.
- Fragments are joined before anything else sees them. Pieces wait up to 30 seconds and take up to
  1 MiB in total. A packet with overlapping pieces is dropped.
- `OutboundPacket::ipv6_fragments(mtu)` splits an IPv6 packet that exceeds the MTU of the interface.
  `Config::ipv6_mtu` limits TCP segments the same way when a peer announces more.
- IPv4 packets with options, and packets from or to unspecified, broadcast, multicast or
  loopback addresses, are dropped.

## Timers

`run_timer()` blocks its thread and drives retransmission, persist, connection-state timeouts and
delayed ACKs until the stack is shut down. It sleeps until the next deadline and not at all while the
stack is idle. A caller that runs its own timer calls `tick()` every `Stack::TICK_INTERVAL` (200 ms)
instead.

On Linux and Android, `Stack::new` counts ticks on `CLOCK_BOOTTIME`, which keeps counting while the
device is suspended, so connection timeouts account for the time spent asleep; elsewhere it uses the
monotonic clock of `std`. `Stack::with_clock(config, handler, clock)` counts them on a clock of the
caller's: a function that returns the time elapsed since any fixed origin. On Linux and Android
`run_timer()` sleeps on a `CLOCK_BOOTTIME` timer, so a deadline that passes during a suspension fires
as soon as the device resumes; elsewhere it sleeps on the monotonic clock. Either way it checks every
deadline against the stack's clock when it wakes, so a timer fires late, never early.

`abort_all_connections()` resets every existing connection but keeps accepting new ones; `shutdown()`
resets everything and stops the stack, and so does dropping it.

## Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `max_connections` | 1024 | Connections tracked at once; when full, one in TIME-WAIT or closing is reclaimed to make room |
| `ack_delay` | `None` | Enables delayed ACKs with this delay |
| `max_window` | `Config::BASELINE_WINDOW` | Upper bound for the receive window |
| `max_send_buffer` | `Config::BASELINE_WINDOW` | Upper bound for the send buffer |
| `buffer_growth_budget` | 0 | Bytes shared by all connections for growing windows and send buffers beyond the baseline |

The segment size follows the MSS the peer announces, so any TUN MTU up to 65535 works without
configuration.

## Requirements

Rust 1.88 or later.
