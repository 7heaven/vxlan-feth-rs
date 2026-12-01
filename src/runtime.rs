//! A shared UDP transport dispatches to isolated VNI networks. Only the global
//! supervisor owns process shutdown; a network failure restarts that network.
use crate::{
    config::{Config, NetworkConfig, TransportConfig},
    health,
    interfaces::Interfaces,
    protocol::{ETH_HEADER_LEN, EthernetHeader, VxlanHdr},
    server::{Fdb, MAX_ETHER_BUF, MAX_UDP_BUF, TunnelStats, VxlanServer, set_sock_buf_size},
    udp_batch::{BatchSender, Datagram},
    underlay::Underlay,
};
use std::os::fd::AsRawFd;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, watch},
    task::JoinSet,
};

#[derive(Debug, Default)]
pub struct TransportStats {
    pub up: AtomicBool,
    pub rebinds: AtomicU64,
    pub rx_invalid: AtomicU64,
    pub rx_drops: AtomicU64,
    pub rx_unknown_vni: AtomicU64,
}

pub struct TransportState {
    pub config: TransportConfig,
    pub stats: TransportStats,
    availability: watch::Sender<bool>,
    notify: Arc<Notify>,
}
impl TransportState {
    fn new(config: TransportConfig) -> Self {
        let (availability, _) = watch::channel(false);
        Self {
            config,
            stats: TransportStats::default(),
            availability,
            notify: Arc::new(Notify::new()),
        }
    }
    fn set_up(&self, up: bool) {
        self.stats.up.store(up, Relaxed);
        self.availability.send_replace(up);
    }
}

pub struct NetworkState {
    pub config: NetworkConfig,
    pub fdb: Arc<Fdb>,
    pub stats: Arc<TunnelStats>,
    pub transport: Arc<TransportState>,
    pub up: AtomicBool,
    pub last_error: RwLock<Option<String>>,
    generation: AtomicU64,
    rx: RwLock<Option<mpsc::Sender<RxFrame>>>,
}
impl NetworkState {
    fn new(config: NetworkConfig, transport: Arc<TransportState>) -> Self {
        Self {
            fdb: Arc::new(Fdb::new(&config.fdb, &config.forwarding)),
            config,
            stats: Arc::new(TunnelStats::default()),
            transport,
            up: AtomicBool::new(false),
            last_error: RwLock::new(None),
            generation: AtomicU64::new(0),
            rx: RwLock::new(None),
        }
    }
}

pub struct Registry {
    pub networks: BTreeMap<String, Arc<NetworkState>>,
    pub transports: BTreeMap<String, Arc<TransportState>>,
}
impl Registry {
    pub fn new(config: &Config) -> Self {
        let transports: BTreeMap<_, _> = config
            .transports
            .iter()
            .map(|(name, settings)| {
                (
                    name.clone(),
                    Arc::new(TransportState::new(settings.clone())),
                )
            })
            .collect();
        let networks = config
            .networks
            .iter()
            .map(|network| {
                let transport = transports[&network.transport].clone();
                (
                    network.name.clone(),
                    Arc::new(NetworkState::new(network.clone(), transport)),
                )
            })
            .collect();
        Self {
            networks,
            transports,
        }
    }

    pub fn network(&self, name: Option<&str>) -> Result<&Arc<NetworkState>, String> {
        if let Some(name) = name {
            return self
                .networks
                .get(name)
                .ok_or_else(|| format!("unknown network: {name}"));
        }
        if self.networks.len() == 1 {
            return Ok(self.networks.values().next().expect("one network"));
        }
        Err("multiple networks configured; select one with --network NAME".into())
    }
}

// Close raw I/O before destroying interfaces on startup rollback as well as exit.
struct OpenedNetwork {
    io: feth_rs::feth_tokio::AsyncFethIO,
    interfaces: Interfaces,
}
impl OpenedNetwork {
    fn create(config: &NetworkConfig) -> io::Result<Self> {
        let interfaces = Interfaces::create(&config.interface)?;
        let io = feth_rs::feth_tokio::AsyncFethIO::open(&config.interface.io.name())?;
        Ok(Self { io, interfaces })
    }
}

pub struct Service {
    registry: Arc<Registry>,
    initial: BTreeMap<String, OpenedNetwork>,
}
impl Service {
    pub fn new(config: &Config) -> io::Result<Self> {
        config.validate()?;
        let registry = Arc::new(Registry::new(config));
        let mut initial = BTreeMap::new();
        for network in &config.networks {
            initial.insert(network.name.clone(), OpenedNetwork::create(network)?);
        }
        // Finish all link creation before starting IPConfiguration. Creating a
        // later feth must not race DHCP startup on an earlier network.
        for network in &config.networks {
            initial
                .get_mut(&network.name)
                .expect("network created")
                .interfaces
                .configure_ip(&network.interface)?;
        }
        Ok(Self { registry, initial })
    }
    pub fn registry(&self) -> Arc<Registry> {
        self.registry.clone()
    }

    pub async fn run(
        mut self,
        shutdown: impl std::future::Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let (stop, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let mut queues: BTreeMap<String, Vec<TxQueue>> = BTreeMap::new();
        for (name, state) in &self.registry.networks {
            let (sender, receiver) =
                mpsc::channel(state.config.forwarding.bpf_channel_cap.unwrap_or(2048));
            queues
                .entry(state.config.transport.clone())
                .or_default()
                .push(TxQueue {
                    state: state.clone(),
                    receiver,
                });
            let initial = self.initial.remove(name).expect("all networks opened");
            tasks.spawn(supervise_network(
                state.clone(),
                initial,
                sender,
                stop_rx.clone(),
            ));
        }
        for (name, transport) in &self.registry.transports {
            let routes = self
                .registry
                .networks
                .values()
                .filter(|network| &network.config.transport == name)
                .map(|state| (state.config.vni, state.clone()))
                .collect();
            tasks.spawn(run_transport(
                transport.clone(),
                routes,
                queues.remove(name).expect("referenced transport"),
                stop_rx.clone(),
            ));
        }
        let mut result = tokio::select! {
            result = shutdown => result,
            result = tasks.join_next() => task_result(result),
        };
        stop.send_replace(true);
        // Every worker observes stop and drains its own I/O before dropping feth.
        while let Some(joined) = tasks.join_next().await {
            if let Err(error) = joined.map_err(io::Error::other).and_then(|result| result)
                && result.is_ok()
            {
                result = Err(error);
            }
        }
        result
    }
}

struct RxFrame {
    frame: Vec<u8>,
    peer: std::net::SocketAddr,
}
struct TxFrame {
    frame: Vec<u8>,
    generation: u64,
}
struct TxQueue {
    state: Arc<NetworkState>,
    receiver: mpsc::Receiver<TxFrame>,
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn supervise_network(
    state: Arc<NetworkState>,
    initial: OpenedNetwork,
    tx: mpsc::Sender<TxFrame>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let OpenedNetwork { io, mut interfaces } = initial;
    let mut initial_io = Some(io);
    let mut recover_ip = false;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let opened = interfaces.verify_identity().and_then(|()| {
            initial_io.take().map_or_else(
                || feth_rs::feth_tokio::AsyncFethIO::open(&state.config.interface.io.name()),
                Ok,
            )
        });
        let outcome = match opened {
            Ok(io) => {
                let configured = if recover_ip {
                    interfaces.recover_ip(&state.config.interface)
                } else {
                    Ok(())
                };
                match configured {
                    Ok(()) => run_network(&state, io, &tx, &mut stop, &mut interfaces).await,
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        state.up.store(false, Relaxed);
        state.rx.write().unwrap().take();
        match outcome {
            Ok(()) => return Ok(()),
            Err(error) => {
                tracing::warn!(network = state.config.name, %error, "recovering isolated VXLAN network; retaining feth");
                *state.last_error.write().unwrap() = Some(error.to_string());
                state.stats.network_restarts.fetch_add(1, Relaxed);
                state.fdb.learned.write().unwrap().clear();
                recover_ip = true;
            }
        }
        tokio::select! {
            () = stopped(&mut stop) => return Ok(()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

async fn run_network(
    state: &NetworkState,
    io: feth_rs::feth_tokio::AsyncFethIO,
    tx: &mpsc::Sender<TxFrame>,
    stop: &mut watch::Receiver<bool>,
    interfaces: &mut Interfaces,
) -> io::Result<()> {
    let (mut reader, writer) = io.into_split();
    let (sender, mut receiver) = mpsc::channel(state.config.forwarding.rx_channel_cap);
    let generation = state.generation.fetch_add(1, Relaxed) + 1;
    *state.rx.write().unwrap() = Some(sender);
    state.up.store(true, Relaxed);
    *state.last_error.write().unwrap() = None;
    tracing::info!(
        network = state.config.name,
        vni = state.config.vni,
        generation,
        "VXLAN network ready"
    );
    let result = tokio::select! {
        () = stopped(stop) => Ok(()),
        result = bpf_loop(state, &mut reader, tx, generation) => result,
        result = inject_loop(state, &writer, &mut receiver) => result,
        result = network_health(state) => result,
        result = gc_loop(&state.fdb) => result,
        result = maintain_ip(state, interfaces) => result,
    };
    state.up.store(false, Relaxed);
    state.rx.write().unwrap().take();
    drop(reader);
    drop(writer);
    result
}

async fn bpf_loop(
    state: &NetworkState,
    reader: &mut feth_rs::feth_tokio::BpfReader,
    tx: &mpsc::Sender<TxFrame>,
    generation: u64,
) -> io::Result<()> {
    let mut buffer = vec![0; MAX_ETHER_BUF];
    loop {
        let n = reader.recv(&mut buffer).await?;
        enqueue_tx(state, tx, &buffer[..n], generation)?;
        while let Some(n) = reader.try_next_frame(&mut buffer)? {
            enqueue_tx(state, tx, &buffer[..n], generation)?;
        }
    }
}

fn enqueue_tx(
    state: &NetworkState,
    sender: &mpsc::Sender<TxFrame>,
    frame: &[u8],
    generation: u64,
) -> io::Result<()> {
    match sender.try_send(TxFrame {
        frame: frame.to_vec(),
        generation,
    }) {
        Ok(()) => {
            state.transport.notify.notify_one();
            Ok(())
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            state.stats.tx_chan_drops.fetch_add(1, Relaxed);
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "transport TX queue closed",
        )),
    }
}

async fn inject_loop(
    state: &NetworkState,
    writer: &feth_rs::feth_tokio::NdrvWriter,
    receiver: &mut mpsc::Receiver<RxFrame>,
) -> io::Result<()> {
    while let Some(packet) = receiver.recv().await {
        match writer.send(&packet.frame) {
            Ok(n) if n == packet.frame.len() => {
                let (eth, _) =
                    EthernetHeader::from_bytes(&packet.frame).expect("validated inner frame");
                state.fdb.learn(eth.src_mac, packet.peer);
                state.stats.rx_packets.fetch_add(1, Relaxed);
                state.stats.rx_bytes.fetch_add(n as u64, Relaxed);
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short feth injection",
                ));
            }
            Err(error) => {
                state.stats.rx_drops.fetch_add(1, Relaxed);
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EBADF
                            | libc::ENODEV
                            | libc::ENXIO
                            | libc::ENETDOWN
                            | libc::ENOTCONN
                            | libc::EPIPE
                    )
                ) {
                    return Err(error);
                }
                tracing::debug!(network = state.config.name, %error, "dropping frame rejected by feth");
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "network RX queue closed",
    ))
}

async fn maintain_ip(state: &NetworkState, interfaces: &mut Interfaces) -> io::Result<()> {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;
        if state.transport.stats.up.load(Relaxed) {
            interfaces.maintain_ip(&state.config.interface)?;
        }
    }
}

async fn gc_loop(fdb: &Fdb) -> io::Result<()> {
    let mut interval = tokio::time::interval((fdb.ageing_time / 2).max(Duration::from_secs(1)));
    loop {
        interval.tick().await;
        fdb.gc_learned();
    }
}

async fn network_health(state: &NetworkState) -> io::Result<()> {
    if state.config.health.is_none() {
        return std::future::pending().await;
    }
    let mut availability = state.transport.availability.subscribe();
    let interface = state.config.interface.ip.name();
    loop {
        if availability.wait_for(|up| *up).await.is_err() {
            return Ok(());
        }
        tokio::select! {
            result = health::monitor(state.config.health.as_ref(), &interface) => return result,
            _ = availability.wait_for(|up| !*up) => {}
        }
        // A shared transport outage is handled there, not by recreating each feth.
    }
}

async fn run_transport(
    state: Arc<TransportState>,
    routes: HashMap<u32, Arc<NetworkState>>,
    mut queues: Vec<TxQueue>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut first = 0;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        match Underlay::bind(
            state.config.listen,
            state.config.underlay_interface.as_deref(),
        ) {
            Ok((socket, underlay)) => {
                set_sock_buf_size(socket.as_raw_fd());
                state.set_up(true);
                tracing::info!(listen = %state.config.listen, networks = routes.len(), "UDP TX ready");
                let result = tokio::select! {
                    () = stopped(&mut stop) => { state.set_up(false); return Ok(()); },
                    result = receive_loop(&socket, &underlay, &state, &routes) => result,
                    result = transmit_loop(&socket, &state.notify, &mut queues, &mut first) => result,
                    result = underlay.monitor() => result,
                };
                tracing::warn!(error = ?result.err(), listen = %state.config.listen, "rebuilding shared UDP transport; retaining all feth and FDB state");
            }
            Err(error) => {
                tracing::warn!(%error, listen = %state.config.listen, "underlay unavailable; waiting to bind UDP transport");
            }
        }
        state.set_up(false);
        state.stats.rebinds.fetch_add(1, Relaxed);
        tokio::select! {
            () = stopped(&mut stop) => return Ok(()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

async fn receive_loop(
    socket: &UdpSocket,
    underlay: &Underlay,
    transport: &TransportState,
    routes: &HashMap<u32, Arc<NetworkState>>,
) -> io::Result<()> {
    let mut buffer = vec![0; MAX_UDP_BUF];
    loop {
        let packet = underlay.recv(socket, &mut buffer).await?;
        if !underlay.accepts(&packet) {
            transport.stats.rx_drops.fetch_add(1, Relaxed);
            continue;
        }
        dispatch(transport, routes, &buffer[..packet.len], packet.peer);
    }
}

fn dispatch(
    transport: &TransportState,
    routes: &HashMap<u32, Arc<NetworkState>>,
    packet: &[u8],
    peer: std::net::SocketAddr,
) {
    let Ok((header, frame)) = VxlanHdr::from_bytes(packet) else {
        transport.stats.rx_invalid.fetch_add(1, Relaxed);
        return;
    };
    let Some(state) = routes.get(&header.vni()) else {
        transport.stats.rx_unknown_vni.fetch_add(1, Relaxed);
        return;
    };
    if frame.len() < ETH_HEADER_LEN
        || frame.len() > state.config.interface.io.mtu as usize + ETH_HEADER_LEN + 8
        || !state.fdb.accepts(peer)
    {
        state.stats.rx_drops.fetch_add(1, Relaxed);
        return;
    }
    let sender = state.rx.read().unwrap().clone();
    let Some(sender) = sender else {
        state.stats.rx_drops.fetch_add(1, Relaxed);
        return;
    };
    match sender.try_send(RxFrame {
        frame: frame.to_vec(),
        peer,
    }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            state.stats.rx_chan_drops.fetch_add(1, Relaxed);
            state.stats.rx_drops.fetch_add(1, Relaxed);
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            state.stats.rx_drops.fetch_add(1, Relaxed);
        }
    }
}

async fn transmit_loop(
    socket: &UdpSocket,
    notify: &Notify,
    queues: &mut [TxQueue],
    first: &mut usize,
) -> io::Result<()> {
    let mut sender = BatchSender::new();
    loop {
        let notified = notify.notified();
        let mut processed = false;
        for offset in 0..queues.len() {
            let index = (*first + offset) % queues.len();
            let queue = &mut queues[index];
            let limit = queue.state.config.forwarding.tx_batch_size;
            let mut frames = Vec::with_capacity(limit);
            for _ in 0..limit {
                match queue.receiver.try_recv() {
                    Ok(frame) => {
                        processed = true;
                        if queue.state.up.load(Relaxed)
                            && frame.generation == queue.state.generation.load(Relaxed)
                        {
                            frames.push(frame.frame);
                        } else {
                            queue.state.stats.tx_stale_drops.fetch_add(1, Relaxed);
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "network TX producer stopped",
                        ));
                    }
                }
            }
            send_frames(socket, &queue.state, &mut sender, &frames).await?;
        }
        if !queues.is_empty() {
            *first = (*first + 1) % queues.len();
        }
        if processed {
            tokio::task::yield_now().await;
        } else {
            notified.await;
        }
    }
}

async fn send_frames(
    socket: &UdpSocket,
    state: &NetworkState,
    sender: &mut BatchSender,
    frames: &[Vec<u8>],
) -> io::Result<()> {
    let mut destinations: HashMap<_, Vec<Datagram<'_>>> = HashMap::new();
    for frame in frames {
        let Ok((eth, _)) = EthernetHeader::from_bytes(frame) else {
            continue;
        };
        let lookup = state.fdb.lookup(eth.dst_mac);
        if lookup.as_slice().is_empty() {
            state.stats.tx_no_route.fetch_add(1, Relaxed);
        }
        for &destination in lookup.as_slice() {
            destinations
                .entry(destination)
                .or_default()
                .push(Datagram { frame, destination });
        }
    }
    let header = VxlanHdr::new(state.config.vni);
    for packets in destinations.values() {
        for chunk in packets.chunks(state.config.forwarding.tx_batch_size) {
            VxlanServer::send_pending(socket, &state.stats, &header, sender, chunk).await?;
        }
    }
    Ok(())
}

fn task_result(result: Option<Result<io::Result<()>, tokio::task::JoinError>>) -> io::Result<()> {
    match result {
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) => Err(io::Error::other(error)),
        _ => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "VXLAN worker unexpectedly stopped",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Arc<Registry> {
        let config: Config = serde_yaml::from_str(
            r"
transports:
  uplink: {listen: '127.0.0.1:4789', underlay_interface: lo0}
networks:
  - name: a
    transport: uplink
    vni: 100
    rx_channel_cap: 1
    restrict_peers: true
    interface:
      io: {unit: 101, mtu: 1450}
      ip: {unit: 100, mtu: 1450}
    fdb: [{mac: '00:00:00:00:00:00', dst: '127.0.0.1:8472'}]
  - name: b
    transport: uplink
    vni: 200
    rx_channel_cap: 1
    restrict_peers: true
    interface:
      io: {unit: 201, mtu: 1450}
      ip: {unit: 200, mtu: 1450}
    fdb: [{mac: '00:00:00:00:00:00', dst: '127.0.0.2:8472'}]
",
        )
        .unwrap();
        config.validate().unwrap();
        Arc::new(Registry::new(&config))
    }

    fn frame(value: u8) -> Vec<u8> {
        let mut frame = vec![0xff; 6];
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x88, 0xb5, value]);
        frame
    }

    fn packet(vni: u32, value: u8) -> Vec<u8> {
        let mut packet = VxlanHdr::new(vni).as_bytes().to_vec();
        packet.extend(frame(value));
        packet
    }

    fn attach(state: &NetworkState) -> mpsc::Receiver<RxFrame> {
        let (sender, receiver) = mpsc::channel(state.config.forwarding.rx_channel_cap);
        *state.rx.write().unwrap() = Some(sender);
        state.up.store(true, Relaxed);
        state.generation.store(1, Relaxed);
        receiver
    }

    #[tokio::test]
    async fn same_port_dispatch_isolates_vnis_peers_and_congested_rx_queues() {
        let registry = registry();
        let a = &registry.networks["a"];
        let b = &registry.networks["b"];
        let mut rx_a = attach(a);
        let mut rx_b = attach(b);
        let routes = HashMap::from([(100, a.clone()), (200, b.clone())]);
        let transport = &registry.transports["uplink"];
        let peer_a = "127.0.0.1:55555".parse().unwrap();
        let peer_b = "127.0.0.2:55555".parse().unwrap();
        dispatch(transport, &routes, &packet(100, 1), peer_a);
        dispatch(transport, &routes, &packet(100, 2), peer_a); // only A's queue overflows
        dispatch(transport, &routes, &packet(200, 3), peer_a); // wrong peer for B
        dispatch(transport, &routes, &packet(200, 4), peer_b);
        dispatch(transport, &routes, &packet(300, 5), peer_a);
        dispatch(transport, &routes, &[0; 4], peer_a);
        assert_eq!(rx_a.try_recv().unwrap().frame, frame(1));
        assert_eq!(rx_b.try_recv().unwrap().frame, frame(4));
        assert!(rx_a.try_recv().is_err());
        assert!(rx_b.try_recv().is_err());
        assert_eq!(a.stats.rx_chan_drops.load(Relaxed), 1);
        assert_eq!(b.stats.rx_chan_drops.load(Relaxed), 0);
        assert_eq!(b.stats.rx_drops.load(Relaxed), 1);
        assert_eq!(transport.stats.rx_unknown_vni.load(Relaxed), 1);
        assert_eq!(transport.stats.rx_invalid.load(Relaxed), 1);
        let mac = [2, 0, 0, 0, 0, 1];
        a.fdb.learn(mac, peer_a);
        b.fdb.learn(mac, peer_b);
        assert_eq!(
            a.fdb.lookup(mac).as_slice(),
            &["127.0.0.1:8472".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert_eq!(
            b.fdb.lookup(mac).as_slice(),
            &["127.0.0.2:8472".parse::<std::net::SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn shared_socket_tx_keeps_vni_and_source_port_and_discards_old_generations() {
        let registry = registry();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut queues = Vec::new();
        let mut senders = Vec::new();
        let mut states = Vec::new();
        for state in registry.networks.values() {
            let mut config = state.config.clone();
            config.fdb[0].dst = peer.local_addr().unwrap();
            let state = Arc::new(NetworkState::new(config, state.transport.clone()));
            state.up.store(true, Relaxed);
            state.generation.store(2, Relaxed);
            let (sender, receiver) = mpsc::channel(8);
            sender
                .try_send(TxFrame {
                    frame: frame(0),
                    generation: 1,
                })
                .unwrap();
            sender
                .try_send(TxFrame {
                    frame: frame(state.config.vni as u8),
                    generation: 2,
                })
                .unwrap();
            queues.push(TxQueue {
                state: state.clone(),
                receiver,
            });
            senders.push(sender);
            states.push(state);
        }
        let notify = Notify::new();
        let mut first = 0;
        let transmit = transmit_loop(&socket, &notify, &mut queues, &mut first);
        let receive = async {
            let mut received = HashMap::new();
            let mut buffer = [0; 256];
            for _ in 0..2 {
                let (n, source) = peer.recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, socket.local_addr().unwrap());
                let (header, inner) = VxlanHdr::from_bytes(&buffer[..n]).unwrap();
                received.insert(header.vni(), inner.to_vec());
            }
            assert_eq!(received[&100], frame(100));
            assert_eq!(received[&200], frame(200));
        };
        tokio::select! {
            result = transmit => panic!("TX stopped: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(2), receive) => result.unwrap(),
        }
        for state in states {
            assert_eq!(state.stats.tx_stale_drops.load(Relaxed), 1);
        }
        drop(senders);
    }

    #[tokio::test]
    async fn inactive_network_drops_its_packets_without_affecting_other_networks() {
        let registry = registry();
        let a = registry.networks["a"].clone();
        let b = registry.networks["b"].clone();
        let mut rx_b = attach(&b);
        let routes = HashMap::from([(100, a.clone()), (200, b)]);
        let transport = &registry.transports["uplink"];
        dispatch(
            transport,
            &routes,
            &packet(100, 1),
            "127.0.0.1:50000".parse().unwrap(),
        );
        dispatch(
            transport,
            &routes,
            &packet(200, 2),
            "127.0.0.2:50000".parse().unwrap(),
        );
        assert_eq!(a.stats.rx_drops.load(Relaxed), 1);
        assert_eq!(rx_b.try_recv().unwrap().frame, frame(2));
        assert!(registry.network(None).is_err());
        assert_eq!(registry.network(Some("a")).unwrap().config.vni, 100);
        assert!(registry.network(Some("missing")).is_err());
    }
    #[tokio::test]
    async fn packets_enqueued_after_tx_goes_idle_wake_the_shared_sender() {
        let registry = registry();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = registry.networks["a"].config.clone();
        config.fdb[0].dst = peer.local_addr().unwrap();
        let transport = registry.transports["uplink"].clone();
        let state = Arc::new(NetworkState::new(config, transport.clone()));
        state.up.store(true, Relaxed);
        state.generation.store(1, Relaxed);
        let (sender, receiver) = mpsc::channel(8);
        let mut queues = [TxQueue {
            state: state.clone(),
            receiver,
        }];
        let mut first = 0;
        let receive = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            enqueue_tx(&state, &sender, &frame(9), 1).unwrap();
            let mut buffer = [0; 256];
            let (n, _) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], packet(100, 9));
        };
        tokio::select! {
            result = transmit_loop(&socket, &transport.notify, &mut queues, &mut first) => panic!("TX stopped: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(2), receive) => result.unwrap(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_shared_transport_does_not_start_network_watchdogs() {
        let registry = registry();
        let mut config = registry.networks["a"].config.clone();
        config.health = Some(
            serde_yaml::from_str("target: 10.0.0.1\nstartup_grace_secs: 0\nfailures: 1").unwrap(),
        );
        let state = NetworkState::new(config, registry.transports["uplink"].clone());
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), network_health(&state))
                .await
                .is_err()
        );
        assert_eq!(state.stats.network_restarts.load(Relaxed), 0);
    }
    #[tokio::test]
    async fn invalid_inner_frame_sizes_do_not_enter_network_queues() {
        let registry = registry();
        let a = registry.networks["a"].clone();
        let b = registry.networks["b"].clone();
        let mut rx_a = attach(&a);
        let mut rx_b = attach(&b);
        let routes = HashMap::from([(100, a.clone()), (200, b)]);
        let transport = &registry.transports["uplink"];
        let mut oversized = packet(100, 1);
        oversized.resize(2000, 0);
        dispatch(
            transport,
            &routes,
            &oversized,
            "127.0.0.1:50000".parse().unwrap(),
        );
        dispatch(
            transport,
            &routes,
            VxlanHdr::new(100).as_bytes(),
            "127.0.0.1:50000".parse().unwrap(),
        );
        dispatch(
            transport,
            &routes,
            &packet(200, 2),
            "127.0.0.2:50000".parse().unwrap(),
        );
        assert_eq!(a.stats.rx_drops.load(Relaxed), 2);
        assert!(rx_a.try_recv().is_err());
        assert_eq!(rx_b.try_recv().unwrap().frame, frame(2));
    }
}
