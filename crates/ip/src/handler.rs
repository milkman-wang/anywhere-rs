use std::{net::SocketAddr, sync::Arc};

use crate::{InboundDatagram, OutboundPacket, PendingConnection};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Reset,
    Drop,
}

pub trait Handler: Send + Sync + 'static {
    fn output(&self, packets: Vec<OutboundPacket>);

    /// All batches of a TCP connection use the same shard.
    fn output_tcp(&self, _shard: usize, packets: Vec<OutboundPacket>) {
        self.output(packets);
    }

    fn output_tcp_packet(&self, shard: usize, packet: OutboundPacket) {
        self.output_tcp(shard, vec![packet]);
    }

    fn accept(&self, connection: PendingConnection);

    fn datagrams(&self, datagrams: Vec<InboundDatagram>);

    fn filter(&self, _source: SocketAddr, _destination: SocketAddr) -> Verdict {
        Verdict::Accept
    }

    fn resets_stray(&self, _source: SocketAddr, _destination: SocketAddr) -> bool {
        true
    }
}

impl<H: Handler + ?Sized> Handler for Arc<H> {
    fn output(&self, packets: Vec<OutboundPacket>) {
        (**self).output(packets);
    }

    fn output_tcp(&self, shard: usize, packets: Vec<OutboundPacket>) {
        (**self).output_tcp(shard, packets);
    }

    fn output_tcp_packet(&self, shard: usize, packet: OutboundPacket) {
        (**self).output_tcp_packet(shard, packet);
    }

    fn accept(&self, connection: PendingConnection) {
        (**self).accept(connection);
    }

    fn datagrams(&self, datagrams: Vec<InboundDatagram>) {
        (**self).datagrams(datagrams);
    }

    fn filter(&self, source: SocketAddr, destination: SocketAddr) -> Verdict {
        (**self).filter(source, destination)
    }

    fn resets_stray(&self, source: SocketAddr, destination: SocketAddr) -> bool {
        (**self).resets_stray(source, destination)
    }
}
