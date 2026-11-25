use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use futures::{StreamExt, future};
use serde::{Deserialize, Serialize};
use tarpc::{context::Context, server::Channel};

use crate::{
    config,
    server::{Fdb, TunnelStats},
};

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
}

#[tarpc::service]
pub trait Inspect {
    async fn get_fdb() -> FdbInfo;
    async fn get_learned() -> Vec<LearnedEntry>;
    async fn get_stats() -> StatsInfo;
}

#[derive(Clone)]
struct InspectServer {
    fdb: Arc<Fdb>,
    stats: Arc<TunnelStats>,
}

#[allow(clippy::unused_async_trait_impl)] // tarpc RPC methods intentionally return ready responses.
impl Inspect for InspectServer {
    async fn get_fdb(self, _: Context) -> FdbInfo {
        let unicast = self
            .fdb
            .unicast
            .iter()
            .map(|(mac, dst)| FdbUnicastEntry {
                mac: config::format_mac(mac).to_string(),
                dst: dst.to_string(),
            })
            .collect();
        let bum = self
            .fdb
            .bum
            .iter()
            .map(|dst| FdbBumEntry {
                dst: dst.to_string(),
            })
            .collect();
        FdbInfo { unicast, bum }
    }

    async fn get_learned(self, _: Context) -> Vec<LearnedEntry> {
        let table = self.fdb.learned.read().unwrap();
        table
            .iter()
            .map(|(mac, (ip, ts))| LearnedEntry {
                mac: config::format_mac(mac).to_string(),
                peer_ip: ip.to_string(),
                age_secs: ts.elapsed().as_secs(),
            })
            .collect()
    }

    async fn get_stats(self, _: Context) -> StatsInfo {
        use std::sync::atomic::Ordering::Relaxed;
        StatsInfo {
            rx_packets: self.stats.rx_packets.load(Relaxed),
            rx_bytes: self.stats.rx_bytes.load(Relaxed),
            rx_drops: self.stats.rx_drops.load(Relaxed),
            rx_invalid: self.stats.rx_invalid.load(Relaxed),
            tx_packets: self.stats.tx_packets.load(Relaxed),
            tx_bytes: self.stats.tx_bytes.load(Relaxed),
            tx_errors: self.stats.tx_errors.load(Relaxed),
            tx_no_route: self.stats.tx_no_route.load(Relaxed),
            tx_chan_drops: self.stats.tx_chan_drops.load(Relaxed),
            tx_syscalls: self.stats.tx_syscalls.load(Relaxed),
            tx_batch_calls: self.stats.tx_batch_calls.load(Relaxed),
            tx_batch_packets: self.stats.tx_batch_packets.load(Relaxed),
            tx_max_batch: self.stats.tx_max_batch.load(Relaxed),
            transport_rebinds: self.stats.transport_rebinds.load(Relaxed),
            transport_up: self.stats.transport_up.load(Relaxed),
        }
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
    fdb: Arc<Fdb>,
    stats: Arc<TunnelStats>,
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
                    fdb: Arc::clone(&fdb),
                    stats: Arc::clone(&stats),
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
}
