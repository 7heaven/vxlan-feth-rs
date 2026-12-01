use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use futures::{StreamExt, future};
use serde::{Deserialize, Serialize};
use tarpc::{context::Context, server::Channel};

use crate::{config, runtime::Registry};

pub const CONTROL_SOCK_PATH: &str = "/var/run/vxlan-feth/control.sock";

pub const DEFAULT_SOCK_PATH: &str = "/var/run/vxlan-feth/feth100.sock";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdbUnicastEntry {
    pub mac: String,
    pub dst: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdbBumEntry {
    pub dst: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdbInfo {
    pub unicast: Vec<FdbUnicastEntry>,
    pub bum: Vec<FdbBumEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedEntry {
    pub mac: String,
    pub peer_ip: String,
    pub age_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsInfo {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_drops: u64,
    pub rx_invalid: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub tx_no_route: u64,
    pub tx_chan_drops: u64,
    #[serde(default)]
    pub tx_syscalls: u64,
    #[serde(default)]
    pub tx_batch_calls: u64,
    #[serde(default)]
    pub tx_batch_packets: u64,
    #[serde(default)]
    pub tx_max_batch: u64,
    #[serde(default)]
    pub transport_rebinds: u64,
    #[serde(default)]
    pub transport_up: bool,
    #[serde(default)]
    pub rx_chan_drops: u64,
    #[serde(default)]
    pub tx_stale_drops: u64,
    #[serde(default)]
    pub network_restarts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub name: String,
    pub transport: String,
    pub vni: u32,
    pub ip_interface: String,
    pub io_interface: String,
    pub up: bool,
    pub transport_up: bool,
    pub restarts: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportInfo {
    pub name: String,
    pub listen: String,
    pub underlay_interface: Option<String>,
    pub up: bool,
    pub rebinds: u64,
    pub rx_invalid: u64,
    pub rx_drops: u64,
    pub rx_unknown_vni: u64,
}

#[tarpc::service]
pub trait Inspect {
    async fn get_networks() -> Vec<NetworkInfo>;
    async fn get_transports() -> Vec<TransportInfo>;
    async fn get_fdb(network: Option<String>) -> Result<FdbInfo, String>;
    async fn get_learned(network: Option<String>) -> Result<Vec<LearnedEntry>, String>;
    async fn get_stats(network: Option<String>) -> Result<StatsInfo, String>;
}

#[derive(Clone)]
struct InspectServer {
    registry: Arc<Registry>,
}

#[allow(clippy::unused_async_trait_impl)] // tarpc RPC methods intentionally return ready responses.
impl Inspect for InspectServer {
    async fn get_networks(self, _: Context) -> Vec<NetworkInfo> {
        use std::sync::atomic::Ordering::Relaxed;
        self.registry
            .networks
            .values()
            .map(|state| NetworkInfo {
                name: state.config.name.clone(),
                transport: state.config.transport.clone(),
                vni: state.config.vni,
                ip_interface: state.config.interface.ip.name(),
                io_interface: state.config.interface.io.name(),
                up: state.up.load(Relaxed),
                transport_up: state.transport.stats.up.load(Relaxed),
                restarts: state.stats.network_restarts.load(Relaxed),
                last_error: state.last_error.read().unwrap().clone(),
            })
            .collect()
    }

    async fn get_transports(self, _: Context) -> Vec<TransportInfo> {
        use std::sync::atomic::Ordering::Relaxed;
        self.registry
            .transports
            .iter()
            .map(|(name, state)| TransportInfo {
                name: name.clone(),
                listen: state.config.listen.to_string(),
                underlay_interface: state.config.underlay_interface.clone(),
                up: state.stats.up.load(Relaxed),
                rebinds: state.stats.rebinds.load(Relaxed),
                rx_invalid: state.stats.rx_invalid.load(Relaxed),
                rx_drops: state.stats.rx_drops.load(Relaxed),
                rx_unknown_vni: state.stats.rx_unknown_vni.load(Relaxed),
            })
            .collect()
    }

    async fn get_fdb(self, _: Context, network: Option<String>) -> Result<FdbInfo, String> {
        let state = self.registry.network(network.as_deref())?;
        Ok(FdbInfo {
            unicast: state
                .fdb
                .unicast
                .iter()
                .map(|(mac, dst)| FdbUnicastEntry {
                    mac: config::format_mac(mac).to_string(),
                    dst: dst.to_string(),
                })
                .collect(),
            bum: state
                .fdb
                .bum
                .iter()
                .map(|dst| FdbBumEntry {
                    dst: dst.to_string(),
                })
                .collect(),
        })
    }

    async fn get_learned(
        self,
        _: Context,
        network: Option<String>,
    ) -> Result<Vec<LearnedEntry>, String> {
        let state = self.registry.network(network.as_deref())?;
        let table = state.fdb.learned.read().unwrap();
        Ok(table
            .iter()
            .map(|(mac, (peer, ts))| LearnedEntry {
                mac: config::format_mac(mac).to_string(),
                peer_ip: peer.to_string(),
                age_secs: ts.elapsed().as_secs(),
            })
            .collect())
    }

    async fn get_stats(self, _: Context, network: Option<String>) -> Result<StatsInfo, String> {
        use std::sync::atomic::Ordering::Relaxed;
        let state = self.registry.network(network.as_deref())?;
        let stats = &state.stats;
        Ok(StatsInfo {
            rx_packets: stats.rx_packets.load(Relaxed),
            rx_bytes: stats.rx_bytes.load(Relaxed),
            rx_drops: stats.rx_drops.load(Relaxed),
            rx_invalid: stats.rx_invalid.load(Relaxed),
            tx_packets: stats.tx_packets.load(Relaxed),
            tx_bytes: stats.tx_bytes.load(Relaxed),
            tx_errors: stats.tx_errors.load(Relaxed),
            tx_no_route: stats.tx_no_route.load(Relaxed),
            tx_chan_drops: stats.tx_chan_drops.load(Relaxed),
            tx_syscalls: stats.tx_syscalls.load(Relaxed),
            tx_batch_calls: stats.tx_batch_calls.load(Relaxed),
            tx_batch_packets: stats.tx_batch_packets.load(Relaxed),
            tx_max_batch: stats.tx_max_batch.load(Relaxed),
            transport_rebinds: state.transport.stats.rebinds.load(Relaxed),
            transport_up: state.transport.stats.up.load(Relaxed),
            rx_chan_drops: stats.rx_chan_drops.load(Relaxed),
            tx_stale_drops: stats.tx_stale_drops.load(Relaxed),
            network_restarts: stats.network_restarts.load(Relaxed),
        })
    }
}

/// Owns both the API lock and the socket inode. Never removes another instance's path.
pub struct SocketGuard {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
    _lock: std::fs::File,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && metadata.dev() == self.dev
            && metadata.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn bind(path: &Path) -> std::io::Result<(tokio::net::UnixListener, SocketGuard)> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    };
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "inspect socket is owned by another instance",
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "refusing to replace a non-socket or differently owned inspect path",
                ));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    std::fs::remove_file(path)?;
                }
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        "inspect socket is already active",
                    ));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    let guard = SocketGuard {
        path: path.to_owned(),
        dev: metadata.dev(),
        ino: metadata.ino(),
        _lock: lock,
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok((listener, guard))
}

pub async fn serve(
    listener: tokio::net::UnixListener,
    registry: Arc<Registry>,
) -> std::io::Result<()> {
    let mut incoming = tarpc::serde_transport::unix::listen_on(
        listener,
        tarpc::tokio_serde::formats::Json::default,
    )
    .await?;

    while let Some(result) = incoming.next().await {
        match result {
            Ok(transport) => {
                tracing::debug!("inspect client connected");

                let server = InspectServer {
                    registry: registry.clone(),
                };
                let channel = tarpc::server::BaseChannel::with_defaults(transport);
                tokio::spawn(channel.execute(server.serve()).for_each(|resp| {
                    tokio::spawn(resp);
                    future::ready(())
                }));
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to accept inspect connection");
            }
        }
    }
    Ok(())
}

pub async fn connect(path: &Path) -> std::io::Result<InspectClient> {
    let transport =
        tarpc::serde_transport::unix::connect(path, tarpc::tokio_serde::formats::Json::default)
            .await?;
    Ok(InspectClient::new(tarpc::client::Config::default(), transport).spawn())
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    #[tokio::test]
    async fn refuses_active_or_non_socket_paths_and_reclaims_stale_sockets() {
        let directory = std::env::temp_dir().join(format!("vxlan-api-test-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("inspect.sock");
        std::fs::write(&path, "keep me").unwrap();
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
        std::fs::remove_file(&path).unwrap();
        let old = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(old);
        let (listener, guard) = bind(&path).unwrap();
        assert!(bind(&path).is_err());
        drop(listener);
        drop(guard);
        assert!(!path.exists());
        std::fs::remove_file(directory.join("inspect.sock.lock")).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
    #[tokio::test]
    async fn management_rpc_lists_networks_and_requires_unambiguous_selection() {
        let config: crate::config::Config =
            serde_yaml::from_str(include_str!("../vxlan-feth-multi-example.yaml")).unwrap();
        config.validate().unwrap();
        let registry = Arc::new(Registry::new(&config));
        registry.networks["lan-a"]
            .stats
            .rx_packets
            .store(7, std::sync::atomic::Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!("vxlan-rpc-test-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("inspect.sock");
        let (listener, guard) = bind(&path).unwrap();
        let task = tokio::spawn(serve(listener, registry));
        let client = connect(&path).await.unwrap();
        let networks = client
            .get_networks(tarpc::context::current())
            .await
            .unwrap();
        assert_eq!(
            networks
                .iter()
                .map(|info| info.name.as_str())
                .collect::<Vec<_>>(),
            ["lan-a", "lan-b"]
        );
        assert!(
            client
                .get_stats(tarpc::context::current(), None)
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            client
                .get_stats(tarpc::context::current(), Some("lan-a".into()))
                .await
                .unwrap()
                .unwrap()
                .rx_packets,
            7
        );
        assert_eq!(
            client
                .get_stats(tarpc::context::current(), Some("lan-b".into()))
                .await
                .unwrap()
                .unwrap()
                .rx_packets,
            0
        );
        assert!(
            client
                .get_fdb(tarpc::context::current(), Some("missing".into()))
                .await
                .unwrap()
                .is_err()
        );
        task.abort();
        let _ = task.await;
        drop(client);
        drop(guard);
        std::fs::remove_file(directory.join("inspect.sock.lock")).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
