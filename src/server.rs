use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use tokio::{io::Interest, net::UdpSocket, task::JoinSet};

use crate::{
    config::{self, FdbEntry},
    protocol::{self, EthernetHeader, VxlanHdr},
    udp_batch::{BatchSender, Datagram},
    underlay::Underlay,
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
    pub transport_rebinds: AtomicU64,
    pub transport_up: AtomicBool,
}

/// Maximum UDP datagram size: full 16-bit UDP length field.
/// Avoids truncation on `recvfrom` regardless of inner MTU.
const MAX_UDP_BUF: usize = 65535;

/// Maximum single ethernet frame from BPF.
/// Covers jumbo frames (9000) + ethernet header (14) + VLAN tags (4) + margin.
const MAX_ETHER_BUF: usize = 9216;

/// Socket receive buffer size (4 MiB).
const SO_RCVBUF_SIZE: libc::c_int = 4 * 1024 * 1024;
/// Socket send buffer size (4 MiB).
const SO_SNDBUF_SIZE: libc::c_int = 4 * 1024 * 1024;

/// Default channel capacity between the BPF reader and TX handler.
const DEFAULT_BPF_CHANNEL_CAP: usize = 2048;

/// Result of an FDB lookup — either a borrowed slice (static/BUM) or an
/// owned single address (learned).
enum FdbLookup<'a> {
    /// One or more static destinations (unicast hit or BUM flood list).
    Static(&'a [SocketAddr]),
    /// A single destination resolved from the learned MAC table.
    Learned(SocketAddr),
}

impl FdbLookup<'_> {
    fn as_slice(&self) -> &[SocketAddr] {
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
    ageing_time: std::time::Duration,
}

impl Fdb {
    fn new(entries: &[FdbEntry], server: &config::ServerConfig) -> Self {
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
    fn learn(&self, src_mac: [u8; 6], peer: SocketAddr) {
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

    fn accepts(&self, peer: SocketAddr) -> bool {
        !self.restrict_peers || self.peers.contains_key(&peer.ip())
    }

    /// Evict all expired entries.  Called periodically from the event loop.
    fn gc_learned(&self) {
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
    fn lookup(&self, dst_mac: [u8; 6]) -> FdbLookup<'_> {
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

/// A userspace VXLAN tunnel server.
///
/// Bridges between a tokio UDP socket (outer VXLAN transport) and a feth
/// interface (inner L2 domain).
///
/// ```text
///  Remote VTEP ──UDP──▶ VxlanServer ──feth──▶ macOS network stack
///                           ◀──feth──          ◀──UDP──
/// ```
///
/// RX path: UDP recv → parse VXLAN header → validate VNI → write inner frame to feth
/// TX path: feth recv → FDB lookup → VXLAN encap → UDP sendmsg to VTEP(s)
pub struct VxlanServer {
    vni: u32,
    listen: SocketAddr,
    underlay_interface: Option<String>,
    feth_io: feth_rs::feth_tokio::AsyncFethIO,
    fdb: Arc<Fdb>,
    stats: Arc<TunnelStats>,
    bpf_channel_cap: usize,
    tx_batch_size: usize,
}

impl VxlanServer {
    /// Create a new server from the parsed config.
    pub fn new(config: &config::Config) -> io::Result<Self> {
        let fdb = Fdb::new(&config.fdb, &config.server);

        tracing::info!(
            listen = %config.server.listen,
            vni = config.server.vni,
            feth = %config.interface.io.name(),
            bum_peers = fdb.bum.len(),
            unicast_entries = fdb.unicast.len(),
            max_learned = config.server.max_learned,
            underlay = ?config.server.underlay_interface,
            "vxlan server configured",
        );

        let feth_io = feth_rs::feth_tokio::AsyncFethIO::open(&config.interface.io.name())?;
        let bpf_channel_cap = config
            .server
            .bpf_channel_cap
            .unwrap_or(DEFAULT_BPF_CHANNEL_CAP);
        Ok(Self {
            vni: config.server.vni,
            listen: config.server.listen,
            underlay_interface: config.server.underlay_interface.clone(),
            feth_io,
            fdb: Arc::new(fdb),
            stats: Arc::new(TunnelStats::default()),
            bpf_channel_cap,
            tx_batch_size: config.server.tx_batch_size,
        })
    }

    /// Get a shared reference to the FDB for use by the inspect API.
    pub fn fdb(&self) -> &Arc<Fdb> {
        &self.fdb
    }

    /// Get a shared reference to the tunnel stats for use by the inspect API.
    pub fn stats(&self) -> &Arc<TunnelStats> {
        &self.stats
    }

    /// Keep feth, FDB and the BPF reader alive while rebuilding failed transports.
    /// All spawned tasks are cancelled and joined before interface teardown.
    pub async fn run(
        self,
        shutdown: impl std::future::Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let vxlan_hdr = VxlanHdr::new(self.vni);
        let (mut reader, writer) = self.feth_io.into_split();
        let (bpf_tx, mut bpf_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(self.bpf_channel_cap);
        let mut tasks = JoinSet::new();
        let read_stats = self.stats.clone();
        tasks.spawn(async move {
            let mut buffer = vec![0; MAX_ETHER_BUF];
            loop {
                let n = reader.recv(&mut buffer).await?;
                enqueue_frame(&bpf_tx, &read_stats, &buffer[..n])?;
                while let Some(n) = reader.try_next_frame(&mut buffer)? {
                    enqueue_frame(&bpf_tx, &read_stats, &buffer[..n])?;
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });
        let gc_fdb = self.fdb.clone();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(
                (gc_fdb.ageing_time / 2).max(std::time::Duration::from_secs(1)),
            );
            loop {
                interval.tick().await;
                gc_fdb.gc_learned();
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });
        tokio::pin!(shutdown);
        let result = loop {
            let transport = Underlay::bind(self.listen, self.underlay_interface.as_deref());
            match transport {
                Ok((socket, underlay)) => {
                    set_sock_buf_size(socket.as_raw_fd());
                    self.stats.transport_up.store(true, Relaxed);
                    let error = tokio::select! {
                        result = &mut shutdown => break result,
                        result = tasks.join_next() => break task_result(result),
                        result = Self::tx_loop(&socket, &self.fdb, &self.stats, &vxlan_hdr, self.tx_batch_size, &mut bpf_rx) => result,
                        result = Self::rx_loop(&socket, &underlay, &writer, &self.fdb, &self.stats, self.vni) => result,
                        result = underlay.monitor() => result,
                    };
                    tracing::warn!(error = ?error.err(), "rebuilding UDP transport; retaining feth and FDB");
                }
                Err(error) => {
                    tracing::warn!(%error, "underlay unavailable; waiting to bind UDP transport");
                }
            }
            self.stats.transport_up.store(false, Relaxed);
            self.stats.transport_rebinds.fetch_add(1, Relaxed);
            // Bounded retry rate; the BPF queue drops excess frames while offline.
            tokio::select! {
                result = &mut shutdown => break result,
                result = tasks.join_next() => break task_result(result),
                () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            }
        };
        self.stats.transport_up.store(false, Relaxed);
        tasks.shutdown().await;
        result
    }

    async fn tx_loop(
        socket: &UdpSocket,
        fdb: &Fdb,
        stats: &TunnelStats,
        header: &VxlanHdr,
        batch_size: usize,
        receiver: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let mut sender = BatchSender::new();
        let mut frames = Vec::with_capacity(batch_size);
        tracing::info!(batch_size, native = sender.enabled(), "UDP TX ready");
        while receiver.recv_many(&mut frames, batch_size).await != 0 {
            // Keep each batch on one VTEP so a failed destination cannot discard
            // packets belonging to other peers in the same syscall.
            let mut destinations: HashMap<SocketAddr, Vec<Datagram<'_>>> = HashMap::new();
            for frame in &frames {
                let Ok((eth, _)) = EthernetHeader::from_bytes(frame) else {
                    continue;
                };
                let lookup = fdb.lookup(eth.dst_mac);
                if lookup.as_slice().is_empty() {
                    stats.tx_no_route.fetch_add(1, Relaxed);
                }
                for &destination in lookup.as_slice() {
                    destinations
                        .entry(destination)
                        .or_default()
                        .push(Datagram { frame, destination });
                }
            }
            for packets in destinations.values() {
                for chunk in packets.chunks(batch_size) {
                    Self::send_pending(socket, stats, header, &mut sender, chunk).await?;
                }
            }
            frames.clear();
        }
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "BPF reader stopped",
        ))
    }

    async fn rx_loop(
        socket: &UdpSocket,
        underlay: &Underlay,
        writer: &feth_rs::feth_tokio::NdrvWriter,
        fdb: &Fdb,
        stats: &TunnelStats,
        vni: u32,
    ) -> io::Result<()> {
        let mut buffer = vec![0; MAX_UDP_BUF];
        loop {
            let packet = underlay.recv(socket, &mut buffer).await?;
            if !underlay.accepts(&packet) {
                stats.rx_drops.fetch_add(1, Relaxed);
                continue;
            }
            Self::do_handle_rx(writer, fdb, stats, vni, &buffer[..packet.len], packet.peer);
        }
    }

    /// Handle an incoming UDP datagram: parse VXLAN, validate VNI, learn source
    /// MAC, inject inner frame via the NDRV writer.
    fn do_handle_rx(
        writer: &feth_rs::feth_tokio::NdrvWriter,
        fdb: &Fdb,
        stats: &TunnelStats,
        vni: u32,
        data: &[u8],
        peer: SocketAddr,
    ) {
        if !fdb.accepts(peer) {
            stats.rx_drops.fetch_add(1, Relaxed);
            return;
        }
        let Ok((vxlan, inner_frame)) = VxlanHdr::from_bytes(data) else {
            stats.rx_invalid.fetch_add(1, Relaxed);
            return;
        };

        if vxlan.vni() != vni {
            stats.rx_drops.fetch_add(1, Relaxed);
            return;
        }

        if inner_frame.len() < protocol::ETH_HEADER_LEN {
            stats.rx_drops.fetch_add(1, Relaxed);
            return;
        }

        // Learn the source MAC only from accepted VTEPs.
        if let Ok((eth, _)) = EthernetHeader::from_bytes(inner_frame) {
            fdb.learn(eth.src_mac, peer);
        }

        if let Err(e) = writer.send(inner_frame) {
            tracing::warn!(error = %e, "failed to inject frame into feth");
            stats.rx_drops.fetch_add(1, Relaxed);
            return;
        }

        stats.rx_packets.fetch_add(1, Relaxed);
        stats.rx_bytes.fetch_add(inner_frame.len() as u64, Relaxed);
    }

    /// Send queued datagrams, retrying only the unsent suffix after partial
    /// progress. EAGAIN clears Tokio readiness and waits, rather than dropping.
    async fn send_pending(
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

fn task_result(result: Option<Result<io::Result<()>, tokio::task::JoinError>>) -> io::Result<()> {
    match result {
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) => Err(io::Error::other(error)),
        _ => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "forwarding task unexpectedly stopped",
        )),
    }
}

fn enqueue_frame(
    sender: &tokio::sync::mpsc::Sender<Vec<u8>>,
    stats: &TunnelStats,
    frame: &[u8],
) -> io::Result<()> {
    match sender.try_send(frame.to_vec()) {
        Ok(()) => Ok(()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            stats.tx_chan_drops.fetch_add(1, Relaxed);
            Ok(())
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "TX queue closed"))
        }
    }
}

/// Enlarge the kernel socket buffers to reduce packet drops under load.
fn set_sock_buf_size(fd: std::os::fd::RawFd) {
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

    fn settings() -> config::ServerConfig {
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
