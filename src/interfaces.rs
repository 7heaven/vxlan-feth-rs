use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::Command,
};

use feth_rs::{
    builder::{Backend, FethBuilder, FethHandle},
    feth::MacAddr,
};

use crate::config::{InterfaceConfig, Ipv4Mode, Ipv6Mode};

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
        let mut builder = FethBuilder::new()
            .backend(Backend::Ifconfig)
            .unit(config.ip.unit)
            .mac(config.ip.mac.unwrap_or_else(MacAddr::random))
            .mtu(config.ip.mtu)
            .up();
        if config.ip.ipv4_mode() == Ipv4Mode::Static {
            let (address, prefix) = config.ip.parse_address()?;
            builder = builder.addr(address, prefix);
        }
        let ip = OwnedInterface::new(builder.build().map_err(io::Error::other)?)?;
        let mut interfaces = Self {
            io: None,
            ip,
            _locks: locks,
            dhcp: false,
            automatic_v6: false,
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

    pub fn configure_ip(&mut self, config: &InterfaceConfig) -> io::Result<()> {
        let name = config.ip.name();
        if config.ip.ipv4_mode() == Ipv4Mode::Dhcp {
            self.dhcp = true;
            command("/usr/sbin/ipconfig", &[&name, "DHCP"])?;
        }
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
                command("/usr/sbin/ipconfig", &[&name, "AUTOMATIC-V6"])?;
            }
        }
        Ok(())
    }
}

impl Drop for Interfaces {
    fn drop(&mut self) {
        // Verify identity before changing services as well as destroying interfaces.
        if crate::underlay::interface_index(self.ip.handle.name()).ok() == Some(self.ip.index) {
            if self.dhcp {
                let _ = command("/usr/sbin/ipconfig", &[self.ip.handle.name(), "NONE"]);
            }
            if self.automatic_v6 {
                let _ = command("/usr/sbin/ipconfig", &[self.ip.handle.name(), "NONE-V6"]);
            }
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
