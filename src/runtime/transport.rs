//! Encrypts and decrypts batches of packets on several threads, in order, and
//! moves each batch to or from the kernel in as few system calls as possible.
use super::*;
use crate::wireguard::{DATA_OVERHEAD, Session, Tunn};
use futures_util::future::{BoxFuture, FutureExt, ready};
use std::ops::Range;

/// Batches that may wait for encryption, decryption, or a socket.
pub(super) const MAX_BATCHES: usize = 64;
/// Smaller batches are not worth another thread.
const PARALLEL_PACKETS: usize = 8;
/// The kernel accepts at most 64 segments and one maximum-size datagram.
const MAX_SEGMENTS: usize = 64;
const MAX_BATCH_BYTES: usize = 65000;

/// A UDP socket that moves several datagrams at once where the system can.
pub(super) struct UdpPort {
    socket: UdpSocket,
    #[cfg(target_os = "linux")]
    offload: quinn_udp::UdpSocketState,
}
impl UdpPort {
    pub fn new(socket: UdpSocket) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        let offload = {
            let offload = quinn_udp::UdpSocketState::new((&socket).into())?;
            allow_fragmentation(&socket)?;
            offload
        };
        Ok(Self {
            socket,
            #[cfg(target_os = "linux")]
            offload,
        })
    }

    pub async fn send_to(&self, data: &[u8], endpoint: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(data, endpoint).await
    }

    /// Send datagrams of `size` bytes each; the last may be shorter.
    #[cfg(target_os = "linux")]
    async fn send_batch(
        &self,
        data: &[u8],
        size: usize,
        endpoint: SocketAddr,
    ) -> std::io::Result<()> {
        for contents in data.chunks(size * self.offload.max_gso_segments().clamp(1, MAX_SEGMENTS)) {
            let transmit = quinn_udp::Transmit {
                destination: endpoint,
                ecn: None,
                contents,
                segment_size: (contents.len() > size).then_some(size),
                src_ip: None,
            };
            self.socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    self.offload.try_send((&self.socket).into(), &transmit)
                })
                .await?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    async fn send_batch(
        &self,
        data: &[u8],
        size: usize,
        endpoint: SocketAddr,
    ) -> std::io::Result<()> {
        for datagram in data.chunks(size) {
            self.send_to(datagram, endpoint).await?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn receive_buffers(&self) -> Vec<Vec<u8>> {
        let size = if self.offload.gro_segments() > 1 {
            u16::MAX as usize
        } else {
            MAX_DATAGRAM
        };
        vec![vec![0; size]; quinn_udp::BATCH_SIZE.min(16)]
    }
    #[cfg(not(target_os = "linux"))]
    pub fn receive_buffers(&self) -> Vec<Vec<u8>> {
        vec![vec![0; MAX_DATAGRAM]]
    }

    /// Receive at least one batch.
    #[cfg(target_os = "linux")]
    pub async fn receive(
        &self,
        buffers: &mut [Vec<u8>],
        mut each: impl FnMut(Datagrams),
    ) -> std::io::Result<()> {
        let mut meta = vec![quinn_udp::RecvMeta::default(); buffers.len()];
        let count = self
            .socket
            .async_io(tokio::io::Interest::READABLE, || {
                let mut slices = buffers
                    .iter_mut()
                    .map(|buffer| std::io::IoSliceMut::new(buffer))
                    .collect::<Vec<_>>();
                self.offload
                    .recv((&self.socket).into(), &mut slices, &mut meta)
            })
            .await?;
        for (meta, buffer) in meta.iter().zip(buffers).take(count) {
            if !plausible(&buffer[..meta.stride.min(meta.len)]) {
                continue;
            }
            each(Datagrams {
                data: buffer[..meta.len].to_vec(),
                size: meta.stride.max(1),
                source: meta.addr,
            });
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    pub async fn receive(
        &self,
        buffers: &mut [Vec<u8>],
        mut each: impl FnMut(Datagrams),
    ) -> std::io::Result<()> {
        let (length, source) = self.socket.recv_from(&mut buffers[0]).await?;
        if !plausible(&buffers[0][..length]) {
            return Ok(());
        }
        each(Datagrams {
            data: buffers[0][..length].to_vec(),
            size: length.max(1),
            source,
        });
        Ok(())
    }
}

/// Whether a datagram can be a STUN, disco, or WireGuard message. This keeps
/// junk out of the queue.
fn plausible(datagram: &[u8]) -> bool {
    datagram.starts_with(&[1, 1])
        || datagram.starts_with(DISCO_MAGIC)
        || wireguard::Tunn::parse_incoming_packet(datagram).is_ok()
}

/// `quinn-udp` forbids fragmentation, because QUIC finds the path MTU itself.
/// WireGuard does not, so go back to the system's defaults. Otherwise full packets
/// do not fit on paths such as another tunnel.
#[cfg(target_os = "linux")]
fn allow_fragmentation(socket: &UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let set = |level, option, value: libc::c_int| {
        // SAFETY: the descriptor is open, and `value` outlives the call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw const value).cast(),
                size_of_val(&value) as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    if socket.local_addr()?.is_ipv4() {
        set(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_WANT,
        )
    } else {
        set(
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_WANT,
        )?;
        set(libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)
    }
}

/// Datagrams of `size` bytes each from one source; the last may be shorter.
pub(super) struct Datagrams {
    pub data: Vec<u8>,
    pub size: usize,
    pub source: SocketAddr,
}

/// Packets for one peer that can leave in one system call.
pub(super) struct Outgoing {
    pub key: [u8; 32],
    pub endpoint: SocketAddr,
    packets: Vec<Vec<u8>>,
}
impl Outgoing {
    pub fn new(key: [u8; 32], endpoint: SocketAddr, packet: Vec<u8>) -> Self {
        Self {
            key,
            endpoint,
            packets: vec![packet],
        }
    }
    /// Add a packet, or give it back if it must start another batch.
    pub fn add(
        &mut self,
        key: &[u8; 32],
        endpoint: SocketAddr,
        packet: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let size = self.packets[0].len();
        // Only the last datagram may be shorter than the others.
        let fits = self.key == *key
            && self.endpoint == endpoint
            && packet.len() <= size
            && self.packets.last().is_some_and(|last| last.len() == size)
            && self.packets.len() < MAX_SEGMENTS
            && (self.packets.len() + 1) * (size + DATA_OVERHEAD) <= MAX_BATCH_BYTES;
        if !fits {
            return Some(packet);
        }
        self.packets.push(packet);
        None
    }
    /// Reserve packet numbers now, and encrypt on another thread if that helps.
    pub fn seal(self, tunnel: &mut Tunn) -> Option<Sealed> {
        let (session, first) = tunnel.reserve(&self.packets)?;
        let size = self.packets[0].len() + DATA_OVERHEAD;
        let length = self
            .packets
            .iter()
            .map(|packet| packet.len() + DATA_OVERHEAD)
            .sum();
        let parallel = self.packets.len() >= PARALLEL_PACKETS;
        let seal = move || {
            let mut data = Vec::with_capacity(self.packets.len() * size);
            for (counter, packet) in (first..).zip(&self.packets) {
                session.seal(counter, packet, &mut data);
            }
            data
        };
        Some(Sealed {
            key: self.key,
            endpoint: self.endpoint,
            size,
            length,
            data: run(parallel, seal),
        })
    }
}

pub(super) struct Sealed {
    key: [u8; 32],
    endpoint: SocketAddr,
    size: usize,
    length: usize,
    data: BoxFuture<'static, Option<Vec<u8>>>,
}

/// Send batches in order until the queue closes. Falls back to the relay.
pub(super) async fn send_batches(
    mut queue: mpsc::Receiver<Sealed>,
    udp: Arc<UdpPort>,
    udp6: Option<Arc<UdpPort>>,
    relay: mpsc::Sender<([u8; 32], Vec<u8>)>,
) {
    let mut waiting = None;
    loop {
        let next = match waiting.take() {
            Some(batch) => Some(batch),
            None => queue.recv().await,
        };
        let Some(batch) = next else { break };
        let Some(mut data) = batch.data.await else {
            continue;
        };
        // Join small batches that are already waiting.
        while waiting.is_none()
            && let Ok(next) = queue.try_recv()
        {
            let joins = next.key == batch.key
                && next.endpoint == batch.endpoint
                && next.size == batch.size
                && data.len().is_multiple_of(batch.size)
                && data.len() + next.length <= MAX_BATCH_BYTES.min(MAX_SEGMENTS * batch.size);
            if joins {
                data.extend(next.data.await.unwrap_or_default());
            } else {
                waiting = Some(next);
            }
        }
        let port = if batch.endpoint.is_ipv4() {
            Some(&udp)
        } else {
            udp6.as_ref()
        };
        if let Some(port) = port
            && port
                .send_batch(&data, batch.size, batch.endpoint)
                .await
                .is_ok()
        {
            continue;
        }
        // The kernel may have rejected only the batch, not its datagrams.
        for datagram in data.chunks(batch.size) {
            if let Some(port) = port
                && port.send_to(datagram, batch.endpoint).await.is_ok()
            {
                continue;
            }
            let _ = relay.try_send((batch.key, datagram.to_vec()));
        }
    }
}

/// Decrypted packets that the tunnel must still accept, in order.
pub(super) struct Opened {
    pub key: [u8; 32],
    pub session: Arc<Session>,
    pub data: Vec<u8>,
    /// Each packet's number and place in `data`.
    pub packets: Vec<(u64, Range<usize>)>,
}

pub(super) fn open(
    key: [u8; 32],
    session: Arc<Session>,
    mut datagrams: Datagrams,
) -> BoxFuture<'static, Option<Opened>> {
    let parallel = datagrams.data.len() >= PARALLEL_PACKETS * datagrams.size;
    run(parallel, move || {
        let mut packets = Vec::new();
        for (index, datagram) in datagrams.data.chunks_mut(datagrams.size).enumerate() {
            if let Some((counter, range)) = session.open(datagram) {
                let start = index * datagrams.size;
                packets.push((counter, start + range.start..start + range.end));
            }
        }
        Opened {
            key,
            session,
            data: datagrams.data,
            packets,
        }
    })
}

fn run<T: Send + 'static>(
    parallel: bool,
    work: impl FnOnce() -> T + Send + 'static,
) -> BoxFuture<'static, Option<T>> {
    if parallel {
        tokio::spawn(async move { work() }).map(Result::ok).boxed()
    } else {
        ready(Some(work())).boxed()
    }
}
