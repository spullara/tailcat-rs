//! TCP loss recovery and congestion control, for the native and browser runtimes.
//!
//! smoltcp 0.14 ignores selective acknowledgements, repairs one lost segment per
//! round trip at best, ignores duplicate acknowledgements that change the window,
//! and otherwise waits at least a second to retransmit. A [`Sender`] sits between
//! smoltcp and the tunnel and does this work instead. Loss detection follows QUIC
//! (RFC 9002): each transmission has its own number, and one is lost if a later
//! one arrives first. On a path that changes the packet order, a transmission also
//! gets extra time to arrive, as in RACK (RFC 8985), and a window reduction is
//! undone if nothing was lost. smoltcp still owns the connection, buffers, and
//! flow control.
use smoltcp::wire::{Ipv6Packet, TcpOption, TcpPacket, TcpSeqNumber};
use std::{collections::VecDeque, time::Duration};

const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
/// The payload of a full segment in a 1280-byte packet.
const SEGMENT: usize = 1220;
const INITIAL_WINDOW: usize = 10 * SEGMENT;
const MIN_WINDOW: usize = 2 * SEGMENT;
const MAX_WINDOW: usize = 4 << 20;
/// Transmissions that must overtake another before it counts as lost, until the
/// path is known to change the packet order.
const REORDER_PACKETS: u64 = 3;
const MIN_REORDER_TIME: Duration = Duration::from_millis(2);
/// How long a receiver may hold back an acknowledgement.
const ACK_DELAY: Duration = Duration::from_millis(50);
/// Wait at most one more round-trip time for late packets.
const MAX_REORDERING: u32 = 4;
const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq)]
enum State {
    Queued,
    InFlight { number: u64, at: Duration },
    Lost,
    Received,
}

struct Segment {
    start: TcpSeqNumber,
    end: TcpSeqNumber,
    packet: Vec<u8>,
    state: State,
    retransmitted: bool,
    /// Its loss made the window smaller, and it is not known if the loss was real.
    suspect: bool,
}
impl Segment {
    fn len(&self) -> usize {
        self.end - self.start
    }
    /// Remove the bytes before `start`. smoltcp ignores the FIN of a segment
    /// whose data it already has.
    fn trim(&mut self, start: TcpSeqNumber) {
        let Some(tcp) = tcp(&self.packet) else { return };
        let payload = IPV6_HEADER + tcp.header_len() as usize;
        self.packet.drain(payload..payload + (start - self.start));
        self.start = start;
        edit(&mut self.packet, |tcp| tcp.set_seq_number(start));
    }
}

/// The sending half of one TCP connection. Times are relative to any fixed point.
pub struct Sender {
    segments: VecDeque<Segment>,
    /// The end of the newest data from smoltcp.
    next: Option<TcpSeqNumber>,
    acknowledged: Option<TcpSeqNumber>,
    /// Whether the peer sends selective acknowledgements.
    selective: bool,
    peer_window_closed: bool,
    /// The acknowledgement and window that smoltcp last sent.
    reply: Option<(TcpSeqNumber, u16)>,
    syn_at: Option<Duration>,

    next_number: u64,
    /// The newest transmission known to have arrived.
    arrived: u64,
    /// Losses up to this transmission belong to one congestion event.
    recovery: u64,
    /// The window and the end of slow start to restore if no suspect was lost.
    undo: Option<(usize, usize)>,
    /// How long to wait for late packets, in quarters of the round-trip time.
    /// Zero until the path changes the packet order.
    reordering: u32,
    /// Raise `reordering` again only for transmissions after this one.
    reordering_raised: u64,
    /// The smoothed round-trip time and its variation.
    rtt: Option<(Duration, Duration)>,
    latest_rtt: Duration,
    /// The last transmission or progress, from which the timeout runs.
    active_at: Duration,
    timeouts: u32,

    window: usize,
    slow_start_end: usize,
    growth: usize,
    limited: bool,
}
impl Default for Sender {
    fn default() -> Self {
        Self {
            segments: VecDeque::new(),
            next: None,
            acknowledged: None,
            selective: false,
            peer_window_closed: false,
            reply: None,
            syn_at: None,
            next_number: 1,
            arrived: 0,
            recovery: 0,
            undo: None,
            reordering: 0,
            reordering_raised: 0,
            rtt: None,
            latest_rtt: Duration::ZERO,
            active_at: Duration::ZERO,
            timeouts: 0,
            window: INITIAL_WINDOW,
            slow_start_end: usize::MAX,
            growth: 0,
            limited: false,
        }
    }
}

impl Sender {
    /// Take a packet that smoltcp sends. Data waits for [`Sender::poll`].
    pub fn outgoing(&mut self, now: Duration, mut packet: Vec<u8>, ready: &mut Vec<Vec<u8>>) {
        let Some(tcp) = tcp(&packet) else {
            ready.push(packet);
            return;
        };
        let start = tcp.seq_number();
        let end = start + tcp.segment_len();
        if tcp.syn() || tcp.rst() {
            if tcp.rst() {
                self.segments.clear();
            } else {
                // A repeated SYN makes its round-trip time ambiguous.
                self.syn_at = self.next.is_none().then_some(now);
                self.next = Some(end);
            }
            ready.push(packet);
            return;
        }
        let reply = Some((tcp.ack_number(), tcp.window_len()));
        let new_reply = std::mem::replace(&mut self.reply, reply) != reply;
        let Some(next) = self.next.filter(|_| start != end) else {
            ready.push(packet);
            return;
        };
        // smoltcp repeats a zero-window probe, and later sends its byte again
        // with more data. So send it now, and do not count it as sent.
        let probe = self.peer_window_closed && start >= next && end - start == 1;
        if self.selective && end <= next {
            // This is a retransmission by smoltcp, which is not needed here.
            if new_reply {
                packet.truncate(IPV6_HEADER + TCP_HEADER);
                edit(&mut packet, |tcp| {
                    tcp.set_header_len(TCP_HEADER as u8);
                    tcp.set_seq_number(next);
                    tcp.set_fin(false);
                    tcp.set_psh(false);
                });
                ready.push(packet);
            }
            return;
        }
        if self.segments.is_empty() && now.saturating_sub(self.active_at) > self.timeout() {
            // The path may have changed while the connection was idle.
            self.window = self.window.min(INITIAL_WINDOW);
        }
        while self.segments.back().is_some_and(|s| s.start >= start) {
            self.segments.pop_back();
        }
        let state = if probe {
            ready.push(packet.clone());
            self.next_number += 1;
            State::InFlight {
                number: self.next_number - 1,
                at: now,
            }
        } else {
            self.next = Some(end.max(next));
            State::Queued
        };
        self.segments.push_back(Segment {
            start,
            end,
            packet,
            state,
            retransmitted: false,
            suspect: false,
        });
    }

    /// Observe a valid packet from the peer.
    pub fn incoming(&mut self, now: Duration, packet: &[u8]) {
        let Some(tcp) = tcp(packet) else { return };
        let mut selected = [None; 3];
        let mut options = tcp.options();
        while let Ok((rest, option)) = TcpOption::parse(options) {
            match option {
                TcpOption::EndOfList => break,
                TcpOption::SackPermitted if tcp.syn() => self.selective = true,
                TcpOption::SackRange(ranges) => selected = ranges,
                _ => {}
            }
            options = rest;
            if options.is_empty() {
                break;
            }
        }
        if !tcp.ack() || tcp.rst() {
            return;
        }
        if let Some(at) = self.syn_at.take() {
            self.measure(now.saturating_sub(at));
        }
        let was_closed = std::mem::replace(
            &mut self.peer_window_closed,
            !tcp.syn() && tcp.window_len() == 0,
        );
        if was_closed && !self.peer_window_closed {
            self.timeouts = 0;
            self.active_at = now;
        }
        let ack = tcp.ack_number();
        if self.acknowledged.is_some_and(|a| ack < a) {
            return;
        }
        self.acknowledged = Some(ack);
        // An accepted zero-window probe is past `next`.
        self.next = self.next.map(|next| next.max(ack));

        let before = self.arrived;
        let mut progress = false;
        let mut grown = 0;
        let mut sample = None;
        let min_rtt = self.latest_rtt / 2;
        let (arrived, recovery) = (&mut self.arrived, self.recovery);
        let (mut overtaken, mut found, mut repaired) = (false, false, false);
        let mut receive = |segment: &Segment| {
            progress |= segment.state != State::Received;
            let State::InFlight { number, at } = segment.state else {
                found |= segment.suspect && segment.state == State::Lost;
                return;
            };
            let elapsed = now.saturating_sub(at);
            if segment.retransmitted && elapsed < min_rtt {
                found |= segment.suspect;
                return; // More likely an earlier transmission.
            }
            repaired |= segment.suspect;
            overtaken |= !segment.retransmitted && number < before;
            if number > recovery {
                grown += segment.len();
            }
            if number > *arrived {
                *arrived = number;
                sample = (!segment.retransmitted).then_some(elapsed);
            }
        };
        while let Some(segment) = self.segments.front()
            && segment.end <= ack
        {
            receive(segment);
            self.segments.pop_front();
        }
        if let Some(segment) = self.segments.front_mut()
            && segment.start < ack
        {
            segment.trim(ack);
        }
        for (left, right) in selected.into_iter().flatten() {
            let (left, right) = (TcpSeqNumber(left as i32), TcpSeqNumber(right as i32));
            for segment in &mut self.segments {
                if segment.start >= left && segment.end <= right {
                    receive(segment);
                    segment.state = State::Received;
                    segment.suspect = false;
                }
            }
        }
        // The peer may discard data that it only acknowledged selectively.
        if let Some(segment) = self.segments.front_mut()
            && segment.state == State::Received
        {
            segment.state = State::Lost;
        }
        if let Some(sample) = sample {
            self.measure(sample);
        }
        if progress {
            self.timeouts = 0;
            self.active_at = now;
        }
        if overtaken && self.reordering == 0 || found && self.arrived > self.reordering_raised {
            self.reordering = (self.reordering + 1).min(MAX_REORDERING);
            self.reordering_raised = self.next_number - 1;
        }
        if repaired {
            self.keep_reduction();
        } else if found
            && !self.segments.iter().any(|s| s.suspect)
            && let Some((window, slow_start_end)) = self.undo.take()
        {
            self.window = self.window.max(window);
            self.slow_start_end = slow_start_end;
        }
        if self.arrived > before {
            self.detect_losses(now);
        }
        if self.limited {
            self.grow(grown);
        }
    }

    /// Append the packets that may be sent now. Call this often: it runs the timers.
    pub fn poll(&mut self, now: Duration, ready: &mut Vec<Vec<u8>>) {
        if self.segments.is_empty() {
            self.limited = false;
            return;
        }
        self.detect_losses(now);
        let mut in_flight: usize = 0;
        let mut waiting = false;
        for segment in &self.segments {
            match segment.state {
                State::InFlight { .. } => in_flight += segment.len(),
                State::Queued | State::Lost => waiting = true,
                State::Received => {}
            }
        }
        let sent = self.segments.iter().any(|s| s.state != State::Queued);
        let mut probe = sent && now.saturating_sub(self.active_at) >= self.timeout();
        if probe {
            self.timeouts += 1;
            if self.timeouts == 3 {
                self.keep_reduction();
                self.slow_start_end = (self.window / 2).max(MIN_WINDOW);
                self.window = MIN_WINDOW;
            }
        } else if !waiting {
            self.limited = false;
            return;
        }
        self.limited = false;
        for segment in &mut self.segments {
            if segment.state == State::Received {
                continue;
            }
            // A probe repeats the first missing segment, whatever its state.
            if !std::mem::take(&mut probe) {
                if matches!(segment.state, State::InFlight { .. }) {
                    continue;
                }
                if in_flight + segment.len() > self.window {
                    self.limited = true;
                    break;
                }
            }
            if !matches!(segment.state, State::InFlight { .. }) {
                in_flight += segment.len();
            }
            segment.retransmitted |= segment.state != State::Queued;
            segment.state = State::InFlight {
                number: self.next_number,
                at: now,
            };
            self.next_number += 1;
            self.active_at = now;
            if let Some((ack, window)) = self.reply
                && tcp(&segment.packet)
                    .is_some_and(|tcp| (tcp.ack_number(), tcp.window_len()) != (ack, window))
            {
                edit(&mut segment.packet, |tcp| {
                    tcp.set_ack_number(ack);
                    tcp.set_window_len(window);
                });
            }
            ready.push(segment.packet.clone());
        }
    }

    fn detect_losses(&mut self, now: Duration) {
        let rtt = self.rtt.map_or(self.latest_rtt, |(smoothed, _)| smoothed);
        let rtt = rtt.max(self.latest_rtt);
        let patience = rtt + (rtt / 4 * self.reordering.max(1)).max(MIN_REORDER_TIME);
        let mut congested = false;
        for segment in &mut self.segments {
            if let State::InFlight { number, at } = segment.state
                && number < self.arrived
                && (self.reordering == 0 && number + REORDER_PACKETS <= self.arrived
                    || now.saturating_sub(at) >= patience)
            {
                segment.state = State::Lost;
                segment.suspect = true;
                congested |= number > self.recovery;
            }
        }
        if congested {
            self.undo.get_or_insert((self.window, self.slow_start_end));
            self.recovery = self.next_number - 1;
            self.window = (self.window * 7 / 10).max(MIN_WINDOW);
            self.slow_start_end = self.window;
            self.growth = 0;
        }
    }

    /// Something was really lost, so do not undo the last window reduction.
    fn keep_reduction(&mut self) {
        self.undo = None;
        for segment in &mut self.segments {
            segment.suspect = false;
        }
    }

    fn grow(&mut self, bytes: usize) {
        if self.window < self.slow_start_end {
            self.window += bytes;
        } else {
            // RFC 9438 section 4.3: the growth that is as fast as Reno's.
            self.growth += bytes * 53 / 100;
            if self.growth >= self.window {
                self.growth -= self.window;
                self.window += SEGMENT;
            }
        }
        self.window = self.window.min(MAX_WINDOW);
    }

    fn measure(&mut self, sample: Duration) {
        self.latest_rtt = sample;
        self.rtt = Some(match self.rtt {
            None => (sample, sample / 2),
            Some((smoothed, variation)) => (
                (smoothed * 7 + sample) / 8,
                (variation * 3 + smoothed.abs_diff(sample)) / 4,
            ),
        });
    }

    fn timeout(&self) -> Duration {
        self.rtt
            .map_or(INITIAL_TIMEOUT, |(smoothed, variation)| {
                smoothed + variation * 4 + ACK_DELAY
            })
            .saturating_mul(1 << self.timeouts.min(8))
            .min(MAX_TIMEOUT)
    }
}

fn tcp(packet: &[u8]) -> Option<TcpPacket<&[u8]>> {
    TcpPacket::new_checked(packet.get(IPV6_HEADER..)?).ok()
}

fn edit(packet: &mut [u8], change: impl FnOnce(&mut TcpPacket<&mut [u8]>)) {
    let length = (packet.len() - IPV6_HEADER) as u16;
    let mut ip = Ipv6Packet::new_unchecked(&mut *packet);
    ip.set_payload_len(length);
    let (source, destination) = (ip.src_addr(), ip.dst_addr());
    let mut tcp = TcpPacket::new_unchecked(&mut packet[IPV6_HEADER..]);
    change(&mut tcp);
    tcp.fill_checksum(&source.into(), &destination.into());
}
