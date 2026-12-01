use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{
        RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use tokio::{io::Interest, net::UdpSocket};

use crate::{
    config::{self, FdbEntry},
    protocol::VxlanHdr,
    udp_batch::{BatchSender, Datagram},
};

/// Tunnel traffic statistics, similar to `ip -s link show` on Linux.
#[derive(Debug, Default)]
pub struct TunnelStats {
    /// RX: packets received from remote VTEPs (UDP → feth).
    pub rx_packets: AtomicU64,
    /// RX: bytes received (inner frame bytes, excluding VXLAN header).
    pub rx_bytes: AtomicU64,
    /// RX: packets dropped (invalid VXLAN header, wrong VNI, too short).
    pub rx_drops: AtomicU64,
    /// RX: packets with invalid VXLAN header.
    pub rx_invalid: AtomicU64,

    /// TX: packets sent to remote VTEPs (feth → UDP).
    pub tx_packets: AtomicU64,
    /// TX: bytes sent (inner frame bytes, excluding VXLAN header).
    pub tx_bytes: AtomicU64,
    /// TX: send errors.
    pub tx_errors: AtomicU64,
    /// TX: packets dropped due to empty FDB lookup.
    pub tx_no_route: AtomicU64,
    /// TX: frames dropped because the BPF→TX channel was full.
    pub tx_chan_drops: AtomicU64,
    pub tx_syscalls: AtomicU64,
    pub tx_batch_calls: AtomicU64,
    pub tx_batch_packets: AtomicU64,
    pub tx_max_batch: AtomicU64,
    pub rx_chan_drops: AtomicU64,
    pub tx_stale_drops: AtomicU64,
    pub network_restarts: AtomicU64,
}

/// Maximum UDP datagram size: full 16-bit UDP length field.
/// Avoids truncation on `recvfrom` regardless of inner MTU.
pub(crate) const MAX_UDP_BUF: usize = 65535;

/// Maximum single ethernet frame from BPF.
/// Covers jumbo frames (9000) + ethernet header (14) + VLAN tags (4) + margin.
pub(crate) const MAX_ETHER_BUF: usize = 9216;

/// Socket receive buffer size (4 MiB).
const SO_RCVBUF_SIZE: libc::c_int = 4 * 1024 * 1024;
/// Socket send buffer size (4 MiB).
const SO_SNDBUF_SIZE: libc::c_int = 4 * 1024 * 1024;

/// Result of an FDB lookup — either a borrowed slice (static/BUM) or an
/// owned single address (learned).
pub(crate) enum FdbLookup<'a> {
    /// One or more static destinations (unicast hit or BUM flood list).
    Static(&'a [SocketAddr]),
    /// A single destination resolved from the learned MAC table.
    Learned(SocketAddr),
}

impl FdbLookup<'_> {
    pub(crate) fn as_slice(&self) -> &[SocketAddr] {
        match self {
            Self::Static(s) => s,
            Self::Learned(addr) => std::slice::from_ref(addr),
        }
    }
}

/// Forwarding database: maps destination MAC to remote VTEP(s).
///
/// - Unicast entries (`mac != 00:00:00:00:00:00`) map to a single VTEP.
/// - BUM entries (`mac == 00:00:00:00:00:00`) are collected into a flood list;
///   frames with no unicast match are sent to all BUM destinations.
#[derive(Debug)]
pub struct Fdb {
    /// Exact MAC → VTEP mapping.
    pub unicast: HashMap<[u8; 6], SocketAddr>,
    /// Flood list for broadcast / unknown-unicast / multicast.
    pub bum: Vec<SocketAddr>,
    /// Learned destination socket address preserves receiving port and IPv6 scope.
    pub learned: RwLock<HashMap<[u8; 6], (SocketAddr, Instant)>>,
    /// Maximum number of learned MAC entries.
    max_learned: usize,
    /// VXLAN destination port used when forwarding to learned peers.
    vxlan_port: u16,
    peers: HashMap<std::net::IpAddr, SocketAddr>,
    learning: bool,
    restrict_peers: bool,
    pub(crate) ageing_time: std::time::Duration,
}

impl Fdb {
    pub(crate) fn new(entries: &[FdbEntry], server: &config::ForwardingConfig) -> Self {
        let mut unicast = HashMap::new();
        let mut bum = Vec::new();
        for entry in entries {
            if entry.is_bum() {
                bum.push(entry.dst);
            } else {
                unicast.insert(entry.mac, entry.dst);
            }
        }
        Self {
            unicast,
            bum,
            learned: RwLock::new(HashMap::new()),
            max_learned: server.max_learned,
            vxlan_port: server.destination_port,
            peers: entries
                .iter()
                .map(|entry| (entry.dst.ip(), entry.dst))
                .collect(),
            learning: server.learning,
            restrict_peers: server.restrict_peers,
            ageing_time: std::time::Duration::from_secs(server.ageing_time_secs),
        }
    }

    /// Record the source MAC → remote VTEP IP from an incoming frame.
    pub(crate) fn learn(&self, src_mac: [u8; 6], peer: SocketAddr) {
        if !self.learning || src_mac == [0; 6] || src_mac[0] & 1 != 0 || !self.accepts(peer) {
            return;
        }
        let mut table = self.learned.write().unwrap();
        let is_new = !table.contains_key(&src_mac);
        if table.len() >= self.max_learned && is_new {
            table.retain(|_, (_, ts)| ts.elapsed() < self.ageing_time);
        }
        if table.len() >= self.max_learned && is_new {
            tracing::trace!(
                mac = %config::format_mac(&src_mac),
                peer = %peer,
                table_size = table.len(),
                max = self.max_learned,
                "learned table full, dropping new entry",
            );
            return;
        }
        let destination = self.peers.get(&peer.ip()).copied().unwrap_or_else(|| {
            let mut destination = peer;
            destination.set_port(self.vxlan_port);
            destination
        });
        table.insert(src_mac, (destination, Instant::now()));
        if is_new {
            tracing::trace!(
                mac = %config::format_mac(&src_mac),
                peer_ip = %peer.ip(),
                table_size = table.len(),
                "learned new MAC",
            );
        }
    }

    pub(crate) fn accepts(&self, peer: SocketAddr) -> bool {
        !self.restrict_peers || self.peers.contains_key(&peer.ip())
    }

    /// Evict all expired entries.  Called periodically from the event loop.
    pub(crate) fn gc_learned(&self) {
        let mut table = self.learned.write().unwrap();
        let before = table.len();
        table.retain(|_, (_, ts)| ts.elapsed() < self.ageing_time);
        let evicted = before - table.len();
        if evicted > 0 {
            tracing::debug!(evicted, remaining = table.len(), "learned MAC GC");
        }
    }

    /// Look up destinations for a destination MAC.
    ///
    /// Resolution order (mirrors Linux `vxlan_xmit`):
    /// 1. Broadcast/multicast → BUM flood list.
    /// 2. Static unicast FDB entry → single VTEP.
    /// 3. Learned MAC → single VTEP (IP from learned table + configured port).
    /// 4. Unknown unicast → BUM flood list.
    pub(crate) fn lookup(&self, dst_mac: [u8; 6]) -> FdbLookup<'_> {
        // Broadcast / multicast — always flood.
        if dst_mac[0] & 0x01 != 0 {
            return FdbLookup::Static(&self.bum);
        }
        // Static unicast.
        if let Some(addr) = self.unicast.get(&dst_mac) {
            return FdbLookup::Static(std::slice::from_ref(addr));
        }
        // Learned unicast.
        let table = self.learned.read().unwrap();
        if let Some(&(destination, ts)) = table.get(&dst_mac)
            && ts.elapsed() < self.ageing_time
        {
            return FdbLookup::Learned(destination);
        }
        // Unknown unicast — flood.
        FdbLookup::Static(&self.bum)
    }
}

/// Shared TX helpers. Socket ownership and per-network lifecycle live in runtime.
pub(crate) struct VxlanServer;

impl VxlanServer {
    /// Send queued datagrams, retrying only the unsent suffix after partial
    /// progress. EAGAIN clears Tokio readiness and waits, rather than dropping.
    pub(crate) async fn send_pending(
        socket: &UdpSocket,
        stats: &TunnelStats,
        vxlan_hdr: &VxlanHdr,
        sender: &mut BatchSender,
        packets: &[Datagram<'_>],
    ) -> io::Result<()> {
        let hdr_bytes = vxlan_hdr.as_bytes();
        let mut offset = 0;
        while offset < packets.len() {
            let readiness =
                tokio::time::timeout(std::time::Duration::from_secs(3), socket.writable())
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UDP socket stayed unwritable",
                        ))
                    });
            if let Err(error) = readiness {
                stats
                    .tx_errors
                    .fetch_add((packets.len() - offset) as u64, Relaxed);
                tracing::warn!(%error, "UDP writable wait failed; requesting transport rebuild");
                return Err(error);
            }
            let attempted = sender.attempt_len(packets.len() - offset);
            let result = socket.try_io(Interest::WRITABLE, || {
                stats.tx_syscalls.fetch_add(1, Relaxed);
                stats.tx_max_batch.fetch_max(attempted as u64, Relaxed);
                if attempted > 1 {
                    stats.tx_batch_calls.fetch_add(1, Relaxed);
                }
                sender.send(socket.as_raw_fd(), hdr_bytes, &packets[offset..])
            });
            match result {
                Ok(n) => {
                    stats.tx_packets.fetch_add(n as u64, Relaxed);
                    let bytes: usize = packets[offset..offset + n]
                        .iter()
                        .map(|p| p.frame.len())
                        .sum();
                    stats.tx_bytes.fetch_add(bytes as u64, Relaxed);
                    if attempted > 1 {
                        stats.tx_batch_packets.fetch_add(n as u64, Relaxed);
                    }
                    offset += n;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => {
                    // A fatal native error may not report its partially sent
                    // prefix. Do not retry the whole batch and create duplicates.
                    stats
                        .tx_errors
                        .fetch_add((packets.len() - offset) as u64, Relaxed);
                    tracing::warn!(%error, remaining=packets.len()-offset, "VXLAN UDP send failed");
                    if requires_transport_restart(&error) {
                        return Err(error);
                    }
                    break;
                }
            }
        }
        Ok(())
    }
}

fn requires_transport_restart(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EADDRNOTAVAIL | libc::ENETDOWN | libc::ENXIO | libc::ENODEV | libc::EBADF)
    )
}

/// Enlarge the kernel socket buffers to reduce packet drops under load.
pub(crate) fn set_sock_buf_size(fd: std::os::fd::RawFd) {
    for (opt, size) in [
        (libc::SO_RCVBUF, SO_RCVBUF_SIZE),
        (libc::SO_SNDBUF, SO_SNDBUF_SIZE),
    ] {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                std::ptr::addr_of!(size).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        };
        if ret < 0 {
            let e = io::Error::last_os_error();
            tracing::warn!(
                opt = if opt == libc::SO_RCVBUF { "SO_RCVBUF" } else { "SO_SNDBUF" },
                size,
                error = %e,
                "failed to set socket buffer size, using default",
            );
        }
    }
}

#[cfg(test)]
mod batching_tests {
    use super::*;

    #[tokio::test]
    async fn partial_send_and_eintr_do_not_duplicate_or_drop_datagrams() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut sender = BatchSender::partial_and_interrupted_for_test();
        let frames: Vec<_> = (0..8u8).map(|i| vec![i; 32]).collect();
        let packets: Vec<_> = frames
            .iter()
            .map(|frame| Datagram {
                frame,
                destination: receiver.local_addr().unwrap(),
            })
            .collect();
        let stats = TunnelStats::default();
        let header = VxlanHdr::new(100);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            VxlanServer::send_pending(&socket, &stats, &header, &mut sender, &packets),
        )
        .await
        .unwrap()
        .unwrap();
        let mut buf = [0u8; 256];
        for frame in &frames {
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..8], header.as_bytes());
            assert_eq!(&buf[8..n], frame);
        }
        assert!(
            matches!(receiver.try_recv(&mut buf), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert_eq!(stats.tx_packets.load(Relaxed), 8);
        assert_eq!(stats.tx_errors.load(Relaxed), 0);
        assert!(stats.tx_syscalls.load(Relaxed) > 8);
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn unreachable_peer_does_not_require_transport_rebuild() {
        assert!(!requires_transport_restart(&io::Error::from_raw_os_error(
            libc::EHOSTUNREACH
        )));
        assert!(!requires_transport_restart(&io::Error::from_raw_os_error(
            libc::ENETUNREACH
        )));
        assert!(!requires_transport_restart(&io::Error::from_raw_os_error(
            libc::EMSGSIZE
        )));
        assert!(requires_transport_restart(&io::Error::from_raw_os_error(
            libc::ENODEV
        )));
    }

    #[tokio::test]
    async fn removed_bind_address_exits_tx_instead_of_logging_and_continuing() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stats = TunnelStats::default();
        let header = VxlanHdr::new(100);
        let packet = || Datagram {
            frame: b"test frame",
            destination: "127.0.0.1:4789".parse().unwrap(),
        };
        let mut sender = BatchSender::missing_address_for_test();
        let result =
            VxlanServer::send_pending(&socket, &stats, &header, &mut sender, &[packet(), packet()])
                .await;
        assert_eq!(
            result.unwrap_err().raw_os_error(),
            Some(libc::EADDRNOTAVAIL)
        );
        assert_eq!(stats.tx_syscalls.load(Relaxed), 1);
        assert_eq!(stats.tx_errors.load(Relaxed), 2);
        assert_eq!(stats.tx_packets.load(Relaxed), 0);
    }
}

#[cfg(test)]
mod fdb_tests {
    use super::*;

    fn settings() -> config::ForwardingConfig {
        serde_yaml::from_str(
            "listen: '0.0.0.0:4789'\nvni: 100\nmax_learned: 1\nrestrict_peers: true",
        )
        .unwrap()
    }

    #[test]
    fn learning_uses_configured_peer_port_and_filters_sources() {
        let mut settings = settings();
        let peer = "192.0.2.1:8472".parse().unwrap();
        let fdb = Fdb::new(
            &[FdbEntry {
                mac: [0; 6],
                dst: peer,
            }],
            &settings,
        );
        let mac = [2, 0, 0, 0, 0, 1];
        fdb.learn(mac, "192.0.2.9:55555".parse().unwrap());
        assert!(fdb.learned.read().unwrap().is_empty());
        fdb.learn(mac, "192.0.2.1:55555".parse().unwrap());
        assert_eq!(fdb.lookup(mac).as_slice(), &[peer]);
        fdb.learn([0xff; 6], peer);
        fdb.learn([0; 6], peer);
        fdb.learn([2, 0, 0, 0, 0, 2], peer);
        assert_eq!(fdb.learned.read().unwrap().len(), 1);
        settings.learning = false;
        let disabled = Fdb::new(&[], &settings);
        disabled.learn(mac, peer);
        assert!(disabled.learned.read().unwrap().is_empty());
    }

    #[test]
    fn dynamic_ipv6_learning_preserves_scope_and_expired_entries_release_capacity() {
        let mut settings = settings();
        settings.restrict_peers = false;
        settings.destination_port = 8472;
        let fdb = Fdb::new(&[], &settings);
        let mac = [2, 0, 0, 0, 0, 1];
        let incoming = "[fe80::1%7]:55555".parse().unwrap();
        let destination: SocketAddr = "[fe80::1%7]:8472".parse().unwrap();
        fdb.learn(mac, incoming);
        assert_eq!(fdb.lookup(mac).as_slice(), &[destination]);
        fdb.learned.write().unwrap().get_mut(&mac).unwrap().1 =
            Instant::now().checked_sub(fdb.ageing_time).unwrap();
        assert_eq!(fdb.lookup(mac).as_slice(), []);
        let other = [2, 0, 0, 0, 0, 2];
        fdb.learn(other, incoming);
        assert_eq!(fdb.lookup(other).as_slice(), &[destination]);
        assert!(!fdb.learned.read().unwrap().contains_key(&mac));
    }
}
