use std::net::SocketAddr;

use super::*;
use crate::{Invariants, StatelessResetKey, TlsAlert, TlsError, random::Pcg32};

const HELLO: usize = 600;

/// Exchanges the secrets in the clear, in messages of realistic sizes.
struct FakeTls {
    is_server: bool,
    parameters: Vec<u8>,
    received: [Vec<u8>; 2],
    flight: usize,
}

impl FakeTls {
    fn boxed(is_server: bool, flight: usize) -> Box<Self> {
        Box::new(Self {
            is_server,
            parameters: Vec::new(),
            received: Default::default(),
            flight,
        })
    }

    fn message(&self, length: usize) -> Vec<u8> {
        let mut message = (length as u16).to_be_bytes().to_vec();
        message.extend((self.parameters.len() as u16).to_be_bytes());
        message.extend(&self.parameters);
        message.resize(length, 0);
        message
    }

    fn take(&mut self, level: usize) -> Option<Vec<u8>> {
        let buffer = &mut self.received[level];
        let length = usize::from(u16::from_be_bytes([*buffer.first()?, *buffer.get(1)?]));
        (buffer.len() >= length).then(|| buffer.drain(..length).collect())
    }

    fn secrets(&self, first: u8) -> (Vec<u8>, Vec<u8>) {
        let (client, server) = (vec![first; 32], vec![first + 1; 32]);
        if self.is_server {
            (client, server)
        } else {
            (server, client)
        }
    }

    fn handshake_keys(&self) -> HandshakeAction {
        let (read_secret, write_secret) = self.secrets(1);
        HandshakeAction::InstallHandshakeKeys {
            cipher_suite: crate::CipherSuite::Aes128GcmSha256,
            read_secret,
            write_secret,
        }
    }

    fn application_keys(&self) -> HandshakeAction {
        let (read_secret, write_secret) = self.secrets(3);
        HandshakeAction::InstallApplicationKeys {
            cipher_suite: crate::CipherSuite::Aes128GcmSha256,
            read_secret,
            write_secret,
        }
    }
}

fn parameters_of(message: &[u8]) -> HandshakeAction {
    let length = usize::from(u16::from_be_bytes([message[2], message[3]]));
    HandshakeAction::SetRemoteTransportParameters(message[4..4 + length].to_vec())
}

fn send(level: EncryptionLevel, data: Vec<u8>) -> HandshakeAction {
    HandshakeAction::SendCryptoData { data, level }
}

impl TlsProvider for FakeTls {
    fn start_handshake(&mut self, parameters: &[u8]) -> Result<Vec<HandshakeAction>, TlsError> {
        self.parameters = parameters.to_vec();
        if self.is_server {
            return Ok(Vec::new());
        }
        Ok(vec![send(EncryptionLevel::Initial, self.message(HELLO))])
    }

    fn receive_crypto_data(
        &mut self,
        data: &[u8],
        level: EncryptionLevel,
    ) -> Result<Vec<HandshakeAction>, TlsError> {
        let index = match level {
            EncryptionLevel::Initial => 0,
            EncryptionLevel::Handshake => 1,
            EncryptionLevel::Application => return Err(TlsAlert::INTERNAL_ERROR.into()),
        };
        self.received[index].extend_from_slice(data);
        let Some(message) = self.take(index) else {
            return Ok(Vec::new());
        };
        Ok(match (self.is_server, index) {
            (true, 0) => vec![
                parameters_of(&message),
                send(EncryptionLevel::Initial, self.message(200)),
                self.handshake_keys(),
                send(EncryptionLevel::Handshake, self.message(self.flight)),
            ],
            (false, 0) => vec![parameters_of(&message), self.handshake_keys()],
            (false, _) => vec![
                send(EncryptionLevel::Handshake, self.message(200)),
                self.application_keys(),
                HandshakeAction::HandshakeComplete,
            ],
            (true, _) => vec![self.application_keys(), HandshakeAction::HandshakeComplete],
        })
    }
}

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn parameters() -> TransportParameters {
    TransportParameters {
        max_idle_timeout: Duration::from_secs(30),
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_local: 1 << 18,
        initial_max_stream_data_bidi_remote: 1 << 18,
        initial_max_stream_data_uni: 1 << 18,
        initial_max_streams_bidi: 8,
        initial_max_streams_uni: 8,
        max_datagram_frame_size: 1200,
        ..Default::default()
    }
}

const KEY: StatelessResetKey = StatelessResetKey::new([7; 32]);

struct Pair {
    client: Connection,
    server: Option<Connection>,
    client_path: Path,
    flight: usize,
    settings: Settings,
    now: Nanos,
    /// One in this many packets is lost.
    loss: u32,
    /// Larger datagrams do not arrive.
    mtu: usize,
    random: Pcg32,
    in_flight: VecDeque<(Nanos, bool, Vec<u8>, Path)>,
}

impl Pair {
    fn new(flight: usize, loss: u32, seed: u64) -> Self {
        Self::with_client(flight, loss, seed, parameters())
    }

    fn with_client(flight: usize, loss: u32, seed: u64, parameters: TransportParameters) -> Self {
        let client_path = Path::new(address(1), address(2));
        let now = 1_000_000;
        let client = Connection::builder(parameters, client_path, FakeTls::boxed(false, 0))
            .build(Instant::from_nanos(now))
            .unwrap();
        Self {
            client,
            server: None,
            client_path,
            flight,
            settings: Settings::default(),
            now,
            loss,
            mtu: 1500,
            random: Pcg32::seeded(seed),
            in_flight: VecDeque::new(),
        }
    }

    fn transmit(&mut self) {
        let now = Instant::from_nanos(self.now);
        let mut buffer = [0; 1500];
        for is_server in [false, true] {
            let Some(endpoint) = (if is_server {
                self.server.as_mut()
            } else {
                Some(&mut self.client)
            }) else {
                continue;
            };
            while let Some(sent) = endpoint.write(&mut buffer, now) {
                if sent.len <= self.mtu && (self.loss == 0 || self.random.below(self.loss) != 0) {
                    let arrival = self.now + 10 * time::MILLISECOND;
                    let packet = buffer[..sent.len].to_vec();
                    self.in_flight
                        .push_back((arrival, is_server, packet, sent.path));
                }
            }
            endpoint.finish_writing(now);
        }
    }

    fn deliver(&mut self, from_server: bool, packet: &[u8], path: Path) {
        let now = Instant::from_nanos(self.now);
        let path = Path::new(path.remote, path.local);
        if from_server {
            if path == self.client_path {
                self.client.receive(packet, path, now);
            }
            return;
        }
        if self.server.is_none() {
            let Some(Invariants::Initial {
                destination_id,
                source_id,
            }) = Invariants::parse(packet, 8)
            else {
                return;
            };
            let server = Connection::builder(parameters(), path, FakeTls::boxed(true, self.flight))
                .accept(destination_id, source_id)
                .stateless_reset_key(KEY)
                .settings(self.settings.clone())
                .build(now)
                .unwrap();
            self.server = Some(server);
        }
        if let Some(server) = self.server.as_mut() {
            server.receive(packet, path, now);
        }
    }

    /// Runs until the condition holds or the limit in milliseconds passes.
    fn run(&mut self, limit: u64, mut until: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.now + limit * time::MILLISECOND;
        loop {
            self.transmit();
            if until(self) {
                return true;
            }
            let timers = [Some(&self.client), self.server.as_ref()]
                .into_iter()
                .flatten()
                .filter_map(Connection::next_timeout)
                .map(Instant::as_nanos);
            let next = timers
                .chain(self.in_flight.front().map(|packet| packet.0))
                .min()
                .unwrap_or(end);
            if next >= end {
                self.now = end;
                return false;
            }
            self.now = self.now.max(next);
            while self
                .in_flight
                .front()
                .is_some_and(|packet| packet.0 <= self.now)
            {
                let (_, from_server, packet, path) = self.in_flight.pop_front().unwrap();
                self.deliver(from_server, &packet, path);
            }
            let now = Instant::from_nanos(self.now);
            self.client.handle_timeout(now);
            if let Some(server) = self.server.as_mut() {
                server.handle_timeout(now);
            }
        }
    }

    fn connect(&mut self) {
        let done = self.run(60_000, |pair| {
            pair.client.is_handshake_confirmed()
                && pair
                    .server
                    .as_ref()
                    .is_some_and(|server| server.state() == ConnectionState::Established)
        });
        assert!(done, "{:?} {:?}", self.client, self.server);
    }

    fn server(&mut self) -> &mut Connection {
        self.server.as_mut().unwrap()
    }
}

fn received(connection: &mut Connection, buffer: &mut Vec<u8>) -> bool {
    let mut is_finished = false;
    let events: Vec<_> = connection.drain_events().collect();
    for event in events {
        if let Event::StreamData { id, data, fin } = event {
            buffer.extend_from_slice(&data);
            connection.extend_receive_window(id, data.len());
            is_finished |= fin;
        }
    }
    is_finished
}

#[test]
fn accepts_a_connection_and_exchanges_data() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    assert!(pair.server().is_handshake_confirmed());
    let request = pair.client.open_stream(true).unwrap();
    assert_eq!(request.0, 0);
    pair.client.send(request, b"request", true).unwrap();
    let mut data = Vec::new();
    assert!(pair.run(1000, |pair| received(pair.server(), &mut data)));
    assert_eq!(data, b"request");
    pair.server().send(request, b"response", true).unwrap();
    data.clear();
    assert!(pair.run(1000, |pair| received(&mut pair.client, &mut data)));
    assert_eq!(data, b"response");
    for (bidirectional, id) in [(true, 1), (false, 3)] {
        let opened = pair.server().open_stream(bidirectional).unwrap();
        assert_eq!(opened.0, id);
        pair.server().send(opened, b"pushed", true).unwrap();
        data.clear();
        assert!(pair.run(1000, |pair| received(&mut pair.client, &mut data)));
        assert_eq!(data, b"pushed");
    }
    pair.server().close(7, "done", Instant::from_nanos(0));
    assert!(pair.run(1000, |pair| pair.client.state()
        == ConnectionState::Draining));
    assert!(matches!(
        pair.client.close_reason(),
        Some(CloseReason::PeerApplicationError { code: 7, .. })
    ));
}

#[test]
fn survives_loss_during_the_handshake_and_after_it() {
    for seed in 0..200 {
        let mut pair = Pair::new(5000, 6, seed);
        pair.connect();
        let stream = pair.client.open_stream(true).unwrap();
        let payload: Vec<u8> = (0..100_000).map(|n| (n % 251) as u8).collect();
        assert_eq!(
            pair.client.send(stream, &payload, true).unwrap(),
            payload.len()
        );
        let mut data = Vec::new();
        assert!(
            pair.run(20_000, |pair| received(pair.server(), &mut data)),
            "seed {seed}: {}",
            data.len()
        );
        assert_eq!(data, payload);
    }
}

#[test]
fn sends_at_most_three_times_as_much_to_an_unverified_address() {
    let mut pair = Pair::new(20_000, 0, 1);
    pair.transmit();
    let (.., packet, path) = pair.in_flight.pop_front().unwrap();
    assert!(pair.in_flight.is_empty());
    pair.deliver(false, &packet, path);
    // The client is silent from here on.
    for _ in 0..50 {
        let now = Instant::from_nanos(pair.now);
        let server = pair.server.as_mut().unwrap();
        while server.write(&mut [0; 1500], now).is_some() {}
        server.finish_writing(now);
        pair.now += 200 * time::MILLISECOND;
        server.handle_timeout(Instant::from_nanos(pair.now));
    }
    let statistics = pair.server().statistics();
    assert!(statistics.bytes_sent > packet.len() as u64);
    assert!(statistics.bytes_sent <= 3 * packet.len() as u64);

    // A real client gets a flight that is larger than the limit.
    let mut pair = Pair::new(20_000, 0, 1);
    pair.connect();
}

#[test]
fn follows_a_client_to_another_port() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    let stream = pair.client.open_stream(true).unwrap();
    pair.client.send(stream, b"before", false).unwrap();
    let mut data = Vec::new();
    pair.run(500, |pair| received(pair.server(), &mut data));
    pair.client_path = Path::new(address(9), address(2));
    pair.client.active.path = pair.client_path;
    pair.client.send(stream, b"after", true).unwrap();
    assert!(pair.run(500, |pair| received(pair.server(), &mut data)));
    assert_eq!(data, b"beforeafter");
    assert_eq!(pair.server().path().remote, address(9));
    pair.server().send(stream, b"answer", true).unwrap();
    data.clear();
    assert!(pair.run(500, |pair| received(&mut pair.client, &mut data)));
    assert_eq!(data, b"answer");
}

#[test]
fn a_client_can_move_to_a_network_with_smaller_packets() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    pair.run(5000, |_| false);
    assert!(pair.server().active.max_udp_payload_size > 1350);
    let stream = pair.client.open_stream(true).unwrap();
    pair.client.send(stream, b"before", false).unwrap();
    pair.run(500, |_| false);
    pair.mtu = 1350;
    pair.client_path = Path::new(SocketAddr::from(([127, 0, 0, 9], 1)), address(2));
    pair.client.active.path = pair.client_path;
    pair.client.send(stream, b"after", true).unwrap();
    pair.run(500, |_| false);
    pair.server().send(stream, &[1; 200_000], true).unwrap();
    let mut data = Vec::new();
    assert!(pair.run(10_000, |pair| received(&mut pair.client, &mut data)));
    assert_eq!(data.len(), 200_000);
    assert!(pair.server().active.max_udp_payload_size > 1200);
}

#[test]
fn a_stopped_stream_is_reset_even_if_its_end_has_arrived() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    pair.run(200, |_| false);
    let stream = pair.client.open_stream(true).unwrap();
    pair.client.send(stream, b"request", true).unwrap();
    pair.run(200, |_| false);
    // The data is lost, but not the end.
    pair.server().send(stream, &[1; 1000], false).unwrap();
    pair.loss = 1;
    pair.transmit();
    pair.loss = 0;
    pair.server().finish_sending(stream).unwrap();
    pair.client.stop_sending(stream, 5).unwrap();
    pair.client.drain_events().for_each(drop);
    pair.server().drain_events().for_each(drop);
    let mut closed = [false; 2];
    assert!(pair.run(5000, |pair| {
        let is_closed =
            |event: Event| matches!(event, Event::StreamClosed { id, .. } if id == stream);
        closed[0] |= pair.client.drain_events().any(is_closed);
        closed[1] |= pair.server().drain_events().any(is_closed);
        closed == [true; 2]
    }));
}

#[test]
fn streams_share_the_send_buffer() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    pair.server().settings.max_connection_send_buffer_size = 1 << 20;
    pair.server().settings.max_stream_send_buffer_size = 1 << 19;
    // Idle streams take nothing away.
    for _ in 0..4 {
        pair.server().open_stream(true).unwrap();
    }
    pair.server().local_bidi_max_streams = 8;
    let data = vec![1; 1 << 20];
    let mut streams = Vec::new();
    for limit in [1 << 19, 1 << 18, 1 << 17, 1 << 16] {
        let stream = pair.server().open_stream(true).unwrap();
        assert_eq!(pair.server().send(stream, &data, false).unwrap(), limit);
        streams.push((stream, limit));
    }
    // Acknowledgements make room on every stream.
    let mut writable = 0;
    pair.run(5000, |pair| {
        let events: Vec<_> = pair.client.drain_events().collect();
        for event in events {
            if let Event::StreamData { id, data, .. } = event {
                pair.client.extend_receive_window(id, data.len());
            }
        }
        writable += pair
            .server()
            .drain_events()
            .filter(|event| matches!(event, Event::StreamWritable(_)))
            .count();
        writable == 4
    });
    assert_eq!(writable, 4);
}

#[test]
fn a_peer_without_a_datagram_limit_may_take_them_anyway() {
    for assumed in [0, 1200] {
        let silent = TransportParameters {
            max_datagram_frame_size: 0,
            ..parameters()
        };
        let mut pair = Pair::with_client(3000, 0, 1, silent);
        pair.settings.assumed_max_datagram_frame_size = assumed;
        pair.connect();
        assert_eq!(
            pair.server().max_datagram_payload_size() > 1100,
            assumed > 0
        );
    }
}

#[test]
fn answers_probes_of_a_migrating_client() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    pair.run(200, |_| false);
    let path = Path::new(address(9), address(2));
    let now = Instant::from_nanos(pair.now);
    pair.client.migrate(path, false, now).unwrap();
    pair.transmit();
    // The probe alone does not move the server.
    let (.., packet, sent) = pair.in_flight.pop_back().unwrap();
    assert_eq!(sent, path);
    pair.deliver(false, &packet, sent);
    assert_eq!(pair.server().path().remote, address(1));
    pair.client_path = path;
    assert!(pair.run(1000, |pair| pair.client.path() == path));
    let stream = pair.client.open_stream(true).unwrap();
    pair.client.send(stream, b"moved", true).unwrap();
    let mut data = Vec::new();
    assert!(pair.run(500, |pair| received(pair.server(), &mut data)));
    assert_eq!(pair.server().path().remote, address(9));
}

#[test]
fn all_ids_of_a_connection_share_a_prefix() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    let ids = pair.server().source_connection_ids();
    assert!(ids.len() > 1);
    for id in &ids {
        assert_eq!(id.as_bytes()[..4], ids[0].as_bytes()[..4]);
    }
}

#[test]
fn a_restarted_server_resets_old_connections() {
    let mut pair = Pair::new(3000, 0, 1);
    pair.connect();
    pair.run(200, |_| false);
    pair.server = None;
    let stream = pair.client.open_stream(true).unwrap();
    pair.client.send(stream, &[1; 100], false).unwrap();
    pair.in_flight.clear();
    pair.transmit();
    let (.., packet, _) = pair.in_flight.pop_front().unwrap();
    let Some(Invariants::Short { destination_id }) = Invariants::parse(&packet, 8) else {
        panic!("not a short header");
    };
    let reset = Invariants::stateless_reset(packet.len(), &KEY.token(&destination_id)).unwrap();
    assert!(reset.len() < packet.len());
    let now = Instant::from_nanos(pair.now);
    pair.client.receive(&reset, pair.client_path, now);
    assert!(matches!(
        pair.client.close_reason(),
        Some(CloseReason::StatelessReset)
    ));
}

#[test]
fn routes_datagrams_by_their_invariants() {
    let (destination, source) = (ConnectionId::random(12), ConnectionId::random(5));
    let mut packet = vec![0xC0, 0xFA, 0xCE, 0xB0, 0x0C, 12];
    packet.extend(destination.as_bytes());
    packet.push(5);
    packet.extend(source.as_bytes());
    assert_eq!(
        Invariants::parse(&packet, 8),
        None,
        "too short for an answer"
    );
    packet.resize(1200, 0);
    let unknown = Invariants::UnknownVersion {
        destination_id: destination,
        source_id: source,
    };
    assert_eq!(Invariants::parse(&packet, 8), Some(unknown));
    let answer = Invariants::version_negotiation(&destination, &source);
    assert_eq!(answer[1..6], [0, 0, 0, 0, 5]);
    assert_eq!(answer[6..11], *source.as_bytes());
    assert_eq!(answer[12..24], *destination.as_bytes());
    assert_eq!(answer[24..], [0, 0, 0, 1]);
    for length in 0..40 {
        Invariants::parse(&packet[..length], 8);
        Invariants::parse(&vec![0xFF; length], 8);
        Invariants::parse(&vec![0x40; length], 8);
    }
}
