//! Works around a stall in smoltcp 0.14, for the native and browser runtimes.
//!
//! When a peer reopens a closed receive window, smoltcp replaces its
//! zero-window probe timer with no timer at all, even if data is unacknowledged.
//! If that data was lost, nothing sends it again. Three duplicate
//! acknowledgements make smoltcp retransmit it and start its timer.
use smoltcp::wire::{Ipv6Address, Ipv6Packet, TcpPacket};

/// The duplicate acknowledgements that trigger a fast retransmission.
pub const DUPLICATE_ACKS: usize = 3;

const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;

/// Whether the peer of one connection has closed its receive window.
#[derive(Default)]
pub struct WindowWatch {
    closed: bool,
}

impl WindowWatch {
    /// Observe a valid incoming TCP packet. If it reopens the window, return an
    /// acknowledgement to feed to the stack [`DUPLICATE_ACKS`] times after it.
    /// The stack ignores these if no data is unacknowledged.
    pub fn reopened(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let ip = Ipv6Packet::new_checked(packet).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        if tcp.syn() || tcp.rst() || !tcp.ack() {
            return None;
        }
        let was_closed = std::mem::replace(&mut self.closed, tcp.window_len() == 0);
        if !was_closed || self.closed {
            return None;
        }
        let (source, destination): (Ipv6Address, Ipv6Address) = (ip.src_addr(), ip.dst_addr());
        let next = tcp.seq_number() + tcp.segment_len();
        let mut ack = packet[..IPV6_HEADER + TCP_HEADER].to_vec();
        Ipv6Packet::new_unchecked(&mut ack[..]).set_payload_len(TCP_HEADER as u16);
        let mut tcp = TcpPacket::new_unchecked(&mut ack[IPV6_HEADER..]);
        tcp.set_header_len(TCP_HEADER as u8);
        tcp.set_seq_number(next);
        tcp.set_fin(false);
        tcp.set_psh(false);
        tcp.fill_checksum(&source.into(), &destination.into());
        Some(ack)
    }
}
