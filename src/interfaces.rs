use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::Command,
    time::Instant,
};

use feth_rs::{
    builder::{Backend, FethBuilder, FethHandle},
    feth::MacAddr,
};

use crate::config::{InterfaceConfig, Ipv4Mode, Ipv6Mode};
use crate::ip_state::{DhcpWait, ServiceState, Summary};

pub const RUNTIME_DIR: &str = "/var/run/vxlan-feth";

pub fn prepare_runtime_dir() -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o755).create(RUNTIME_DIR) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = std::fs::symlink_metadata(RUNTIME_DIR)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory must be a root-owned directory without group/other write access",
        ));
    }
    Ok(())
}

fn lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    // Keep the inode on disk: unlinking a lock file permits competing locks.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "interface already owned by another instance: {}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

struct OwnedInterface {
    handle: FethHandle,
    index: u32,
}

impl OwnedInterface {
    fn new(handle: FethHandle) -> io::Result<Self> {
        match crate::underlay::interface_index(handle.name()) {
            Ok(index) => Ok(Self { handle, index }),
            Err(error) => {
                let _ = handle.destroy();
                Err(error)
            }
        }
    }
}

impl Drop for OwnedInterface {
    fn drop(&mut self) {
        if crate::underlay::interface_index(self.handle.name()).ok() == Some(self.index)
            && let Err(error) = self.handle.destroy()
        {
            tracing::warn!(%error, interface = self.handle.name(), "interface cleanup failed");
        }
    }
}

/// Drops only the interfaces created by this process, including startup rollback.
pub struct Interfaces {
    // Destruction order: IO, then IP, then release both locks.
    io: Option<OwnedInterface>,
    ip: OwnedInterface,
    _locks: Vec<File>,
    dhcp: bool,
    automatic_v6: bool,
    dhcp_wait: DhcpWait,
}

impl Interfaces {
    pub fn create(config: &InterfaceConfig) -> io::Result<Self> {
        let mut names = [config.io.name(), config.ip.name()];
        names.sort();
        let locks = names
            .iter()
            .map(|name| lock(&Path::new(RUNTIME_DIR).join(format!("{name}.lock"))))
            .collect::<io::Result<Vec<_>>>()?;
        for name in &names {
            if crate::underlay::interface_index(name).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to replace existing interface {name}; choose unused units"),
                ));
            }
        }
        let builder = FethBuilder::new()
            .backend(Backend::Ifconfig)
            .unit(config.ip.unit)
            .mac(config.ip.mac.unwrap_or_else(MacAddr::random))
            .mtu(config.ip.mtu)
            .up();
        let ip = OwnedInterface::new(builder.build().map_err(io::Error::other)?)?;
        let mut interfaces = Self {
            io: None,
            ip,
            _locks: locks,
            dhcp: false,
            automatic_v6: false,
            dhcp_wait: DhcpWait::default(),
        };
        let io = FethBuilder::new()
            .backend(Backend::Ifconfig)
            .unit(config.io.unit)
            .peer(config.ip.name())
            .mac(config.io.mac.unwrap_or_else(MacAddr::random))
            .mtu(config.io.mtu)
            .up()
            .build()
            .map_err(io::Error::other)?;
        interfaces.io = Some(OwnedInterface::new(io)?);
        for name in &names {
            // BPF/NDRV do not materialize hardware checksum/segmentation metadata.
            for capability in ["-txcsum", "-rxcsum", "-tso4", "-tso6", "-lro"] {
                let output = Command::new("/sbin/ifconfig")
                    .args([name, capability])
                    .output()?;
                if !output.status.success() {
                    tracing::debug!(interface = name, capability, "offload option unsupported");
                }
            }
        }
        tracing::info!(
            ip = config.ip.name(),
            io = config.io.name(),
            "feth pair ready"
        );
        Ok(interfaces)
    }

    /// Never attach raw I/O to a replacement interface that this process does not own.
    pub fn verify_identity(&self) -> io::Result<()> {
        for interface in self.io.iter().chain(std::iter::once(&self.ip)) {
            if crate::underlay::interface_index(interface.handle.name()).ok()
                != Some(interface.index)
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "owned overlay {} disappeared or was replaced; restart the service after resolving the interface conflict",
                        interface.handle.name()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Reset only this network's protocol services; keeping feth avoids configd
    /// link-change processing that can remove other transient DHCP services.
    pub fn recover_ip(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        self.verify_identity()?;
        if let Some(io) = &self.io {
            io.handle.up().map_err(io::Error::other)?;
        }
        self.ip.handle.up().map_err(io::Error::other)?;
        let name = config.ip.name();
        if self.dhcp {
            command("/usr/sbin/ipconfig", &["set", &name, "NONE"])?;
        }
        if self.automatic_v6 {
            command("/usr/sbin/ipconfig", &["set", &name, "NONE-V6"])?;
        }
        self.configure_ip(config)
    }

    pub fn configure_ip(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        self.configure_ipv4(config)?;
        self.configure_ipv6(config)
    }

    /// configd may remove transient ipconfig services after unrelated link events.
    /// Repair only missing services/addresses, without interrupting a healthy lease.
    pub fn maintain_ip(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        self.verify_identity()?;
        self.ensure_up()?;
        let name = config.ip.name();
        let summary = if self.dhcp || self.automatic_v6 {
            let Some(summary) = query_summary(&name)? else {
                return Ok(());
            };
            Some(summary)
        } else {
            None
        };
        let v4_missing = match config.ip.ipv4_mode() {
            Ipv4Mode::None => false,
            Ipv4Mode::Dhcp => summary
                .as_ref()
                .expect("DHCP summary")
                .service("ipv4", "dhcp")
                .needs_repair(),
            Ipv4Mode::Static => {
                let (address, _) = config.ip.parse_address()?;
                !crate::underlay::has_address(
                    Some(&name),
                    address.parse().map_err(io::Error::other)?,
                )?
            }
        };
        let v6_missing = match config.ip.ipv6 {
            Ipv6Mode::None => false,
            Ipv6Mode::Automatic => summary
                .as_ref()
                .expect("IPv6 summary")
                .service("ipv6", "automatic")
                .needs_repair(),
            Ipv6Mode::Static => {
                let (address, _) = config
                    .ip
                    .address6
                    .as_deref()
                    .expect("validated IPv6 address")
                    .split_once('/')
                    .expect("validated CIDR");
                !crate::underlay::has_address(
                    Some(&name),
                    address.parse().map_err(io::Error::other)?,
                )?
            }
        };
        let dhcp_timed_out = if self.dhcp {
            self.dhcp_wait.observe(
                Instant::now(),
                summary
                    .as_ref()
                    .expect("DHCP summary")
                    .service("ipv4", "dhcp"),
                config.ip.dhcp_timeout_secs,
                config.ip.dhcp_retry_max_secs,
            )
        } else {
            false
        };
        if dhcp_timed_out {
            self.dhcp_wait.retry();
            tracing::warn!(
                interface = name,
                timeout_secs = config.ip.dhcp_timeout_secs,
                "DHCP address wait expired; retrying IPv4 only with capped backoff"
            );
        }
        if v4_missing || v6_missing || dhcp_timed_out {
            tracing::warn!(
                interface = name,
                v4_missing,
                v6_missing,
                "restoring missing overlay IP configuration"
            );
            self.ip.handle.up().map_err(io::Error::other)?;
            if v4_missing || dhcp_timed_out {
                if self.dhcp
                    && (dhcp_timed_out
                        || summary
                            .as_ref()
                            .is_some_and(|s| s.service("ipv4", "dhcp") == ServiceState::Inactive))
                {
                    command("/usr/sbin/ipconfig", &["set", &name, "NONE"])?;
                }
                self.configure_ipv4(config)?;
            }
            if v6_missing {
                if self.automatic_v6
                    && summary
                        .as_ref()
                        .is_some_and(|s| s.service("ipv6", "automatic") == ServiceState::Inactive)
                {
                    command("/usr/sbin/ipconfig", &["set", &name, "NONE-V6"])?;
                }
                self.configure_ipv6(config)?;
            }
        }
        Ok(())
    }

    fn ensure_up(&self) -> io::Result<()> {
        for interface in self.io.iter().chain(std::iter::once(&self.ip)) {
            if !crate::underlay::interface_is_up(interface.handle.name())? {
                tracing::warn!(
                    interface = interface.handle.name(),
                    "restoring administratively down overlay interface"
                );
                interface.handle.up().map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    fn configure_ipv4(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        let name = config.ip.name();
        if config.ip.ipv4_mode() == Ipv4Mode::Static {
            let (address, prefix) = config.ip.parse_address()?;
            self.ip
                .handle
                .set_inet(address, prefix)
                .map_err(io::Error::other)?;
        }
        if config.ip.ipv4_mode() == Ipv4Mode::Dhcp {
            self.dhcp = true;
            command("/usr/sbin/ipconfig", &["set", &name, "DHCP"])?;
            self.dhcp_wait.configured(
                Instant::now(),
                config.ip.dhcp_timeout_secs,
                config.ip.dhcp_retry_max_secs,
            );
        }
        Ok(())
    }

    fn configure_ipv6(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        let name = config.ip.name();
        match config.ip.ipv6 {
            Ipv6Mode::None => {}
            Ipv6Mode::Static => command(
                "/sbin/ifconfig",
                &[
                    &name,
                    "inet6",
                    config
                        .ip
                        .address6
                        .as_deref()
                        .expect("validated IPv6 address"),
                    "alias",
                ],
            )?,
            Ipv6Mode::Automatic => {
                self.automatic_v6 = true;
                command("/usr/sbin/ipconfig", &["set", &name, "AUTOMATIC-V6"])?;
            }
        }
        Ok(())
    }
}

impl Drop for Interfaces {
    fn drop(&mut self) {
        // Verify identity before changing services as well as destroying interfaces.
        if crate::underlay::interface_index(self.ip.handle.name()).ok() == Some(self.ip.index) {
            if self.dhcp
                && let Err(error) = command(
                    "/usr/sbin/ipconfig",
                    &["set", self.ip.handle.name(), "NONE"],
                )
            {
                tracing::warn!(%error, "IPv4 service cleanup failed");
            }
            if self.automatic_v6
                && let Err(error) = command(
                    "/usr/sbin/ipconfig",
                    &["set", self.ip.handle.name(), "NONE-V6"],
                )
            {
                tracing::warn!(%error, "IPv6 service cleanup failed");
            }
        }
    }
}

fn query_summary(name: &str) -> io::Result<Option<Summary>> {
    let output = Command::new("/usr/sbin/ipconfig")
        .args(["getsummary", name])
        .output()?;
    if !output.status.success() {
        tracing::warn!(interface = name, status = %output.status,
            "IP configuration query failed; retaining protocol services");
        return Ok(None);
    }
    match Summary::parse(&String::from_utf8_lossy(&output.stdout)) {
        Ok(summary) => Ok(Some(summary)),
        Err(error) => {
            tracing::warn!(interface = name, %error,
                "cannot interpret IP configuration; retaining protocol services");
            Ok(None)
        }
    }
}

fn command(binary: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(binary).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{binary} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_lock_excludes_other_instances_until_released() {
        let path = std::env::temp_dir().join(format!("vxlan-lock-test-{}", std::process::id()));
        let first = lock(&path).unwrap();
        assert!(lock(&path).is_err());
        drop(first);
        let second = lock(&path).unwrap();
        drop(second);
        std::fs::remove_file(path).unwrap();
    }
}
