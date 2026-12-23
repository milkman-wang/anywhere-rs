# anywhere-quic

A QUIC version 1 implementation for user-space tunnels, written in Rust for Linux and Android. It
covers RFC 9000, RFC 9001, RFC 9002 and RFC 9221 (DATAGRAM frames).

The crate performs no I/O of its own. The caller owns the UDP socket, the clock, the timers and the
TLS 1.3 handshake; `Connection` turns received datagrams into events and produces the datagrams to send.
It contains no `unsafe` code and no platform-specific code.

## Usage

```rust
use anywhere_quic::{Connection, Instant, Path, TransportParameters};

let mut connection = Connection::new(
    transport_parameters,
    Path::new(local_address, server_address),
    Box::new(tls_provider),
    Instant::now(),
);

connection.receive(&datagram, path, Instant::now());
while let Some(event) = connection.poll_event() {
    handle(event);
}

let mut buffer = [0u8; 1500];
while let Some(transmit) = connection.write(&mut buffer, Instant::now()) {
    socket.send_to(&buffer[..transmit.len], transmit.path.remote)?;
}
connection.finish_writing(Instant::now());
timer.arm(connection.next_timeout());
```

`Connection::builder(transport_parameters, path, tls)` additionally takes `Settings`, a congestion
controller and explicit connection IDs before `build(now)`. When the timer fires, call
`handle_timeout(now)`, drain the events and run the write sequence again.

### Server

`ConnectionBuilder::accept` builds the other role from the client's first Initial packet. The caller
owns the endpoint: `Invariants` reads the connection IDs of a datagram to find its connection, and
builds Version Negotiation and Stateless Reset packets for those that have none. Give every
connection the same `StatelessResetKey`, and a common prefix to its connection IDs. Until the
client's address is validated, a connection sends at most three times what it received.

## Driving a connection

Every method takes `&mut self`, so the borrow checker enforces the single driver that the protocol
needs. `Connection` is `Send`; wrap it in a `Mutex` or keep it on one task and feed it through a
channel when other threads open streams or queue data.

| Sequence | Steps |
| --- | --- |
| Receive | `receive(datagram, path, now)` for each datagram, then `poll_event()` until `None` or `drain_events()` |
| Write | `write(buffer, now)` until it returns `None`, then `finish_writing(now)`, then arm a timer from `next_timeout()` |
| Timer | `handle_timeout(now)`, then the events, then the write sequence |

After `open_stream`, `send`, `finish_sending`, `reset_stream`, `stop_sending`, `shutdown_stream`,
`send_datagram`, `send_datagrams`, `close`, `migrate` or `set_congestion_controller`, run the write
sequence. `extend_receive_window` returns `true` only when a `MAX_STREAM_DATA` or `MAX_DATA` update is
due, and only then is a write needed.

### Write batches and pacing

`write` stops returning new packets once the batch reaches `send_quantum()` bytes or the pacer blocks;
ACK-only packets are still produced. `finish_writing` closes the batch and sets the pacing deadline
reported by `next_timeout()`. Re-arm the timer after every write sequence, otherwise a connection with
queued data stalls. A deadline that is routinely late by more than half a pacing interval lowers the
sending rate, because the pacer compensates for at most half of each wait.

The buffer passed to `write` should hold `Settings::max_send_udp_payload_size` bytes. Each call fills
at most one datagram, so a driver that uses `UDP_SEGMENT` or `sendmmsg` calls it with consecutive slices
of one large buffer.

### Timers and clocks

`next_timeout()` is the earliest of several independent deadlines. `next_timeout_of(kind)` exposes each
`TimeoutKind`, and `next_precise_timeout()` / `next_coarse_timeout()` fold them into two groups: pacing,
ACK delay, loss detection, path validation and PMTUD need a tight timer; connection ID retirement,
keep-alive, handshake, idle and closing tolerate seconds of slack. A driver that cares about energy arms
the precise group on an exact timer and the coarse group on a coalescing one. `handle_timeout(now)` is
the same call either way; it checks every deadline against `now`.

The connection never reads a clock. Every entry point takes an `Instant`, which is a count of
nanoseconds on a timeline the driver chooses and uses consistently. `Instant::now()` is the monotonic
clock of `std`, which stops while the device is suspended. A VPN that survives suspension should build
instants with `Instant::from_nanos` from `CLOCK_BOOTTIME` on Linux or
`SystemClock.elapsedRealtimeNanos()` on Android, so idle and keep-alive expiries account for the time
spent asleep.

## Features

- Bidirectional and unidirectional streams with flow control: `open_stream`, `send`, `finish_sending`,
  `reset_stream`, `stop_sending`, `shutdown_stream` and `extend_receive_window`. Receive windows grow up
  to `Settings::max_stream_window` and `Settings::max_connection_window` when they fill within two
  round trips.
- Unreliable datagrams: `send_datagram` and `send_datagrams`, delivered as `Event::DatagramReceived`.
- Loss recovery per RFC 9002 with pluggable congestion control, see below.
- Pacing, path MTU discovery (`Settings::pmtud_probes`) and keep-alive.
- Connection migration with path validation: `migrate(path, immediately, now)` and
  `cancel_pending_migration`.
- Key updates, initiated before the AEAD confidentiality limit and followed when the server initiates.
- Deferred certificate verification: a TLS provider returns `HandshakeAction::VerifyPeer`, the
  connection emits `Event::PeerVerificationRequested`, and the result is reported with
  `complete_peer_verification`.
- TLS keying material exporter: `export_keying_material(label, context, length)`.
- The client's Initial CRYPTO data is split into reordered frames mixed with PING and PADDING, with
  the TLS server name split across frames.
- `InitialPeek` decrypts a client's Initial packets (version 1 or 2) and returns its CRYPTO data, for
  code that inspects QUIC flows read from the TUN device.

## TLS

The handshake itself comes from the caller through `TlsProvider`:

```rust
pub trait TlsProvider: Send {
    fn start_handshake(&mut self, local_transport_parameters: &[u8])
        -> Result<Vec<HandshakeAction>, TlsError>;
    fn receive_crypto_data(&mut self, data: &[u8], level: EncryptionLevel)
        -> Result<Vec<HandshakeAction>, TlsError>;
    fn complete_peer_verification(&mut self, result: Result<(), TlsError>)
        -> Result<Vec<HandshakeAction>, TlsError>;
    fn export_keying_material(&mut self, label: &str, context: &[u8], length: usize)
        -> Option<Vec<u8>>;
}
```

The provider returns `HandshakeAction`s to send CRYPTO data, install the handshake and application
traffic secrets, pass the server's transport parameters, request peer verification and finish the
handshake. A `TlsError` carries the TLS alert that closes the connection. `TLS_AES_128_GCM_SHA256`,
`TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` are supported; packet protection, key
derivation and random numbers come from BoringSSL through [`boring`](https://crates.io/crates/boring).
The ChaCha20 keystream for header protection, which `boring` does not expose, comes from
[`anywhere-crypto`](../crypto/README.md).

Provider and congestion controller methods run inside the connection's methods. They must not block:
a provider defers certificate trust evaluation by returning `VerifyPeer` instead of completing the
handshake. The connection keeps acknowledging handshake packets and buffers 1-RTT packets until
`complete_peer_verification` is called; the handshake timeout keeps running meanwhile.

## Congestion control

`congestion::NewReno` is the default. `congestion::Cubic`, `congestion::Bbr` and `congestion::Brutal`
are selected through the builder or at runtime with `set_congestion_controller`; a custom controller
implements `congestion::Controller`. `set_brutal_bandwidth` changes the rate of a `Brutal` controller
in place.

## Delivered payloads

The `Bytes` carried by `Event::StreamData` and `Event::DatagramReceived` are slices of a buffer that
also holds the payloads of up to three neighbouring packets, and keeping one alive keeps that buffer
alive. Copy a payload that is going to sit in a queue for long.

## Exclusions

These optional parts of the RFCs are not implemented.

| Feature | RFC | Behaviour |
| --- | --- | --- |
| Address validation with tokens | RFC 9000 §8.1 | A server sends neither Retry nor `NEW_TOKEN`. The handshake validates the address. |
| 0-RTT | RFC 9001 §4.6 | A client never sends 0-RTT packets, and a server rejects them. |
| ECN | RFC 9000 §13.4 | Outgoing packets are not marked, ACK frames carry no ECN counts and received counts are ignored. |
| `NEW_TOKEN` | RFC 9000 §8.1.3 | Tokens are parsed and discarded. A Retry token is used only for the connection that received it. |
| Preferred address | RFC 9000 §9.6 | The parameter is decoded, but the client never migrates to it. |
| Skipping packet numbers | RFC 9000 §21.4 | Packet numbers are always consecutive. |

QUIC version 2, compatible version negotiation and greasing the QUIC bit are not implemented;
`InitialPeek` alone understands version 2 Initial packets.

`congestion::Brutal` with a non-zero rate sends at that rate and raises it to compensate for up to 20%
measured loss instead of backing off, so it does not meet RFC 9002 §7. With a rate of 0 it behaves as
CUBIC.

## Requirements

Rust 1.88 or later. `boring` builds BoringSSL from source, which needs CMake, a C and C++ compiler and
libclang. For Android, set `ANDROID_NDK_HOME` to the NDK; the build then uses the NDK's CMake toolchain
file:

```bash
ANDROID_NDK_HOME=/path/to/ndk cargo build --target aarch64-linux-android
```

Leave `CC_aarch64_linux_android` unset: on a macOS host it replaces the toolchain file's compiler and
the BoringSSL build fails.
