use std::{
    collections::{BTreeMap, HashSet},
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use feth_rs::feth::MacAddr;
use serde::Deserialize;

/// Top-level configuration loaded from YAML.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyConfig {
    pub server: ServerConfig,
    /// Optional end-to-end probe through the overlay, independent of DHCP.
    pub health: Option<HealthConfig>,
    pub interface: InterfaceConfig,
    #[serde(default)]
    pub fdb: Vec<FdbEntry>,
}

/// Normalized configuration used by the runtime. Old single-network YAML is accepted.
#[derive(Debug, Clone, Deserialize)]
#[serde(from = "ConfigFile")]
pub struct Config {
    pub api: PathBuf,
    pub transports: BTreeMap<String, TransportConfig>,
    pub networks: Vec<NetworkConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    pub listen: SocketAddr,
    pub underlay_interface: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkConfig {
    pub name: String,
    pub transport: String,
    pub vni: u32,
    pub interface: InterfaceConfig,
    pub health: Option<HealthConfig>,
    #[serde(default)]
    pub fdb: Vec<FdbEntry>,
    #[serde(flatten)]
    pub forwarding: ForwardingConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MultiConfig {
    api: Option<PathBuf>,
    transports: BTreeMap<String, TransportConfig>,
    networks: Vec<NetworkConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ConfigFile {
    Legacy(Box<LegacyConfig>),
    Multi(MultiConfig),
}

impl From<ConfigFile> for Config {
    fn from(file: ConfigFile) -> Self {
        match file {
            ConfigFile::Legacy(legacy) => Self {
                api: legacy.api_path(),
                transports: BTreeMap::from([(
                    "default".into(),
                    TransportConfig {
                        listen: legacy.server.listen,
                        underlay_interface: legacy.server.underlay_interface,
                    },
                )]),
                networks: vec![NetworkConfig {
                    name: "default".into(),
                    transport: "default".into(),
                    vni: legacy.server.vni,
                    forwarding: legacy.server.forwarding,
                    interface: legacy.interface,
                    health: legacy.health,
                    fdb: legacy.fdb,
                }],
            },
            ConfigFile::Multi(multi) => Self {
                api: multi
                    .api
                    .unwrap_or_else(|| PathBuf::from("/var/run/vxlan-feth/control.sock")),
                transports: multi.transports,
                networks: multi.networks,
            },
        }
    }
}

impl Config {
    pub fn api_path(&self) -> PathBuf {
        self.api.clone()
    }

    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let config: Self = serde_yaml::from_str(&std::fs::read_to_string(path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> io::Result<()> {
        let fail = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        if self.transports.is_empty() || self.networks.is_empty() {
            return Err(fail("at least one transport and network are required"));
        }
        let mut names = HashSet::new();
        let mut vnis = HashSet::new();
        let mut units = HashSet::new();
        for network in &self.networks {
            if !valid_name(&network.name) || !names.insert(&network.name) {
                return Err(fail(
                    "network names must be unique ASCII identifiers (letters, digits, - or _)",
                ));
            }
            let transport = self
                .transports
                .get(&network.transport)
                .ok_or_else(|| fail("network references an unknown transport"))?;
            if !vnis.insert((&network.transport, network.vni)) {
                return Err(fail("VNI must be unique within a transport"));
            }
            for unit in [network.interface.ip.unit, network.interface.io.unit] {
                if !units.insert(unit) {
                    return Err(fail("feth units must be unique across all networks"));
                }
            }
            LegacyConfig {
                server: ServerConfig {
                    listen: transport.listen,
                    underlay_interface: transport.underlay_interface.clone(),
                    vni: network.vni,
                    api: Some(self.api.to_string_lossy().into_owned()),
                    forwarding: network.forwarding.clone(),
                },
                interface: network.interface.clone(),
                health: network.health.clone(),
                fdb: network.fdb.clone(),
            }
            .validate()?;
        }
        let transports: Vec<_> = self.transports.iter().collect();
        for (i, (name, transport)) in transports.iter().enumerate() {
            if !valid_name(name) {
                return Err(fail("invalid transport name"));
            }
            if let Some(underlay) = &transport.underlay_interface
                && self.networks.iter().any(|network| {
                    underlay == &network.interface.ip.name()
                        || underlay == &network.interface.io.name()
                })
            {
                return Err(fail(
                    "an overlay feth cannot be used as any transport's underlay",
                ));
            }
            if !self
                .networks
                .iter()
                .any(|network| &network.transport == *name)
            {
                return Err(fail("each transport must be referenced by a network"));
            }
            for (_, other) in &transports[..i] {
                if transport.listen.port() == other.listen.port()
                    && transport.listen.is_ipv4() == other.listen.is_ipv4()
                    && (transport.listen.ip() == other.listen.ip()
                        || transport.listen.ip().is_unspecified()
                        || other.listen.ip().is_unspecified())
                {
                    return Err(fail(
                        "transport listen addresses overlap; share one transport for different VNIs",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Consecutive failed overlay probes request a clean worker restart.
#[derive(Debug, Clone, Deserialize)]
pub struct HealthConfig {
    pub target: IpAddr,
    #[serde(default = "default_probe_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_probe_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_probe_failures")]
    pub failures: u32,
    #[serde(default = "default_probe_grace")]
    pub startup_grace_secs: u64,
}
fn default_probe_interval() -> u64 {
    10
}
fn default_probe_timeout() -> u64 {
    2
}
fn default_probe_failures() -> u32 {
    3
}
fn default_probe_grace() -> u64 {
    30
}

/// VXLAN server settings.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// Local bind address (e.g. "0.0.0.0:4789").
    pub listen: SocketAddr,
    /// Underlay interface carrying VXLAN UDP, independent of any VPN software.
    pub underlay_interface: Option<String>,
    /// 24-bit VXLAN Network Identifier.
    pub vni: u32,
    /// Inspect API unix socket path (e.g. "/tmp/vxlan-feth.sock").
    /// Defaults to /var/run/vxlan-feth/feth<IP-side unit>.sock.
    pub api: Option<String>,
    #[serde(flatten)]
    pub forwarding: ForwardingConfig,
}

/// Settings belonging to one isolated L2 network, not to the shared UDP socket.
#[derive(Debug, Clone, Deserialize)]
pub struct ForwardingConfig {
    /// Destination port for dynamically discovered VTEPs (not their source port).
    #[serde(default = "default_destination_port")]
    pub destination_port: u16,
    /// If true, accept RX only from IPs present in the static FDB.
    #[serde(default)]
    pub restrict_peers: bool,
    #[serde(default = "default_learning")]
    pub learning: bool,
    #[serde(default = "default_mac_limit")]
    pub max_learned: usize,
    #[serde(default = "default_ageing_time")]
    pub ageing_time_secs: u64,
    /// BPF→TX channel capacity. Defaults to 2048.
    pub bpf_channel_cap: Option<usize>,
    /// Maximum frames/datagrams per TX batch (1 disables batching).
    #[serde(default = "default_tx_batch_size")]
    pub tx_batch_size: usize,
    /// Independent bounded decapsulation queue.
    #[serde(default = "default_channel_cap")]
    pub rx_channel_cap: usize,
}
fn default_channel_cap() -> usize {
    2048
}

fn default_destination_port() -> u16 {
    4789
}
fn default_learning() -> bool {
    true
}
fn default_mac_limit() -> usize {
    4096
}
fn default_ageing_time() -> u64 {
    300
}

fn default_tx_batch_size() -> usize {
    64
}

/// feth interface pair settings.
#[derive(Debug, Clone, Deserialize)]
pub struct InterfaceConfig {
    /// I/O-side feth — raw frames, no IP.
    pub io: FethSideConfig,
    /// IP-side feth — carries the overlay address.
    pub ip: FethSideConfig,
}

/// Per-side feth interface settings.
#[derive(Debug, Clone, Deserialize)]
pub struct FethSideConfig {
    /// Unit number (e.g. 101 → feth101).
    pub unit: u32,
    /// IP address with prefix length (e.g. "10.0.0.2/24"). Only meaningful for the IP side.
    pub address: Option<String>,
    /// Omitted: static if address is present, otherwise none.
    pub ipv4: Option<Ipv4Mode>,
    #[serde(default)]
    pub ipv6: Ipv6Mode,
    pub address6: Option<String>,
    /// MTU for this interface.
    pub mtu: u32,
    /// Initial DHCP address wait and maximum retry wait (monotonic seconds).
    #[serde(default = "default_dhcp_timeout")]
    pub dhcp_timeout_secs: u64,
    #[serde(default = "default_dhcp_retry_max")]
    pub dhcp_retry_max_secs: u64,
    /// MAC address (e.g. "02:aa:bb:cc:dd:ee"). Random if omitted.
    #[serde(default, deserialize_with = "deserialize_optional_mac")]
    pub mac: Option<MacAddr>,
}

fn default_dhcp_timeout() -> u64 {
    120
}

fn default_dhcp_retry_max() -> u64 {
    300
}

/// A forwarding database entry mapping a MAC address to a remote VTEP.
///
/// `00:00:00:00:00:00` is the BUM (broadcast, unknown-unicast, multicast)
/// wildcard — packets with no specific FDB match are flooded to all BUM
/// entries.
#[derive(Debug, Clone, Deserialize)]
pub struct FdbEntry {
    /// Destination MAC address. Use `00:00:00:00:00:00` for BUM flooding.
    #[serde(deserialize_with = "deserialize_mac")]
    pub mac: [u8; 6],
    /// Remote VTEP socket address (ip:port).
    pub dst: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv4Mode {
    None,
    Static,
    Dhcp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Mode {
    #[default]
    None,
    Static,
    Automatic,
}

impl LegacyConfig {
    pub fn api_path(&self) -> PathBuf {
        self.server.api.as_ref().map_or_else(
            || {
                PathBuf::from(format!(
                    "/var/run/vxlan-feth/{}.sock",
                    self.interface.ip.name()
                ))
            },
            PathBuf::from,
        )
    }

    /// Validate before creating interfaces or binding sockets.
    pub fn validate(&self) -> io::Result<()> {
        let fail = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        let server = &self.server;
        if server.vni > 0x00ff_ffff {
            return Err(fail("vni must fit in 24 bits"));
        }
        if server.listen.port() == 0 || server.forwarding.destination_port == 0 {
            return Err(fail("listen and destination ports must be nonzero"));
        }
        if !(1..=64).contains(&server.forwarding.tx_batch_size) {
            return Err(fail("tx_batch_size must be 1..=64"));
        }
        if server.forwarding.bpf_channel_cap == Some(0)
            || server.forwarding.rx_channel_cap == 0
            || server.forwarding.max_learned == 0
            || server.forwarding.ageing_time_secs == 0
        {
            return Err(fail(
                "queue capacity, max_learned and ageing_time_secs must be nonzero",
            ));
        }
        if self.interface.io.unit == self.interface.ip.unit {
            return Err(fail("IO-side and IP-side feth units must differ"));
        }
        if let Some(name) = &server.underlay_interface {
            if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('\0') {
                return Err(fail("invalid underlay interface name"));
            }
            if name == &self.interface.io.name() || name == &self.interface.ip.name() {
                return Err(fail(
                    "underlay interface must differ from the overlay feth pair",
                ));
            }
        }
        self.interface.validate()?;
        if let Some(api) = &server.api
            && (!Path::new(api).is_absolute() || api.contains(['\0', '\n', '\r']))
        {
            return Err(fail("api must be an absolute, single-line socket path"));
        }
        let ip = &self.interface.ip;
        if let Some(health) = &self.health {
            if health.interval_secs == 0
                || health.timeout_secs == 0
                || health.failures == 0
                || health.target.is_unspecified()
                || health.target.is_multicast()
                || health.target.is_loopback()
            {
                return Err(fail(
                    "health requires a unicast overlay target and nonzero interval, timeout and failures",
                ));
            }
            if (health.target.is_ipv4() && ip.ipv4_mode() == Ipv4Mode::None)
                || (health.target.is_ipv6() && ip.ipv6 == Ipv6Mode::None)
            {
                return Err(fail(
                    "health target requires an enabled overlay IP configuration of the same family",
                ));
            }
        }
        let mut peer_ports = std::collections::HashMap::new();
        for entry in &self.fdb {
            if entry.dst.is_ipv4() != server.listen.is_ipv4()
                || entry.dst.port() == 0
                || entry.dst.ip().is_unspecified()
                || entry.dst.ip().is_multicast()
            {
                return Err(fail(
                    "FDB peers must be unicast addresses in the listen address family, with nonzero ports",
                ));
            }
            // One receiving port per VTEP; UDP source ports are intentionally ignored.
            if let Some(previous) = peer_ports.insert(entry.dst.ip(), entry.dst.port())
                && previous != entry.dst.port()
            {
                return Err(fail("a VTEP IP must have one configured destination port"));
            }
        }
        Ok(())
    }
}

impl InterfaceConfig {
    fn validate(&self) -> io::Result<()> {
        let fail = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        for side in [&self.io, &self.ip] {
            feth_rs::feth::validate_name(&side.name()).map_err(io::Error::other)?;
            if !(576..=9000).contains(&side.mtu) {
                return Err(fail("feth MTU must be 576..=9000"));
            }
            if let Some(mac) = side.mac
                && (mac.0 == [0; 6] || mac.0[0] & 1 != 0)
            {
                return Err(fail("interface MAC must be nonzero unicast"));
            }
        }
        if self.io.mtu != self.ip.mtu {
            return Err(fail("feth pair MTUs must match"));
        }
        let ip = &self.ip;
        if ip.dhcp_timeout_secs == 0
            || ip.dhcp_retry_max_secs < ip.dhcp_timeout_secs
            || ip.dhcp_retry_max_secs > 86_400
        {
            return Err(fail(
                "DHCP wait must be nonzero and <= retry maximum <= 86400 seconds",
            ));
        }
        match (ip.ipv4_mode(), ip.address.as_deref()) {
            (Ipv4Mode::Static, Some(_)) => {
                ip.parse_address()?;
            }
            (Ipv4Mode::Static, None) => return Err(fail("static IPv4 requires address")),
            (_, Some(_)) => return Err(fail("address is only valid with static IPv4")),
            (_, None) => {}
        }
        match (ip.ipv6, ip.address6.as_deref()) {
            (Ipv6Mode::Static, Some(addr)) => {
                parse_cidr::<Ipv6Addr>(addr, 128)?;
            }
            (Ipv6Mode::Static, None) => return Err(fail("static IPv6 requires address6")),
            (_, Some(_)) => return Err(fail("address6 is only valid with static IPv6")),
            (_, None) => {}
        }
        if ip.ipv6 != Ipv6Mode::None && ip.mtu < 1280 {
            return Err(fail("IPv6 requires an overlay MTU of at least 1280"));
        }
        let io = &self.io;
        if io.address.is_some()
            || io.address6.is_some()
            || io.ipv4_mode() != Ipv4Mode::None
            || io.ipv6 != Ipv6Mode::None
        {
            return Err(fail("IO-side feth must stay unnumbered"));
        }
        Ok(())
    }
}

fn parse_cidr<T: std::str::FromStr>(addr: &str, max_prefix: u8) -> io::Result<(&str, u8)> {
    let fail = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid CIDR address: {addr}"),
        )
    };
    let (ip, prefix) = addr.split_once('/').ok_or_else(fail)?;
    ip.parse::<T>().map_err(|_| fail())?;
    let prefix: u8 = prefix.parse().map_err(|_| fail())?;
    if prefix > max_prefix {
        return Err(fail());
    }
    Ok((ip, prefix))
}

impl FethSideConfig {
    pub fn name(&self) -> String {
        format!("feth{}", self.unit)
    }

    pub fn ipv4_mode(&self) -> Ipv4Mode {
        self.ipv4.unwrap_or(if self.address.is_some() {
            Ipv4Mode::Static
        } else {
            Ipv4Mode::None
        })
    }

    pub fn parse_address(&self) -> io::Result<(&str, u8)> {
        let addr = self
            .address
            .as_deref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "address is required"))?;
        parse_cidr::<Ipv4Addr>(addr, 32)
    }
}

impl FdbEntry {
    /// Returns `true` if this is a BUM wildcard entry (all-zeros MAC).
    pub fn is_bum(&self) -> bool {
        self.mac == [0; 6]
    }
}

/// Display a MAC address in colon-separated hex.
pub fn format_mac(mac: &[u8; 6]) -> impl fmt::Display + '_ {
    struct MacFmt<'a>(&'a [u8; 6]);
    impl fmt::Display for MacFmt<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let m = self.0;
            write!(
                f,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        }
    }
    MacFmt(mac)
}

fn deserialize_mac<'de, D>(deserializer: D) -> Result<[u8; 6], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    let mac: MacAddr = s.parse().map_err(serde::de::Error::custom)?;
    Ok(mac.0)
}

fn deserialize_optional_mac<'de, D>(deserializer: D) -> Result<Option<MacAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(s) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let mac: MacAddr = s.parse().map_err(serde::de::Error::custom)?;
    Ok(Some(mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> LegacyConfig {
        serde_yaml::from_str(
            r"
server: {listen: '0.0.0.0:4789', vni: 100, underlay_interface: en0}
interface:
  io: {unit: 101, mtu: 1450}
  ip: {unit: 100, mtu: 1450}
",
        )
        .unwrap()
    }

    #[test]
    fn unnumbered_and_dhcp_need_no_bootstrap_address() {
        let mut cfg = config();
        cfg.validate().unwrap();
        cfg.interface.ip.ipv4 = Some(Ipv4Mode::Dhcp);
        cfg.validate().unwrap();
        assert_eq!(
            cfg.api_path(),
            PathBuf::from("/var/run/vxlan-feth/feth100.sock")
        );
    }

    #[test]
    fn dhcp_wait_defaults_and_limits_are_validated() {
        let mut cfg = config();
        assert_eq!(cfg.interface.ip.dhcp_timeout_secs, 120);
        assert_eq!(cfg.interface.ip.dhcp_retry_max_secs, 300);
        cfg.interface.ip.dhcp_timeout_secs = 0;
        assert!(cfg.validate().is_err());
        cfg.interface.ip.dhcp_timeout_secs = 301;
        assert!(cfg.validate().is_err());
        cfg.interface.ip.dhcp_timeout_secs = 5;
        cfg.interface.ip.dhcp_retry_max_secs = 10;
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_values_before_startup() {
        let mut cfg = config();
        cfg.server.vni = 0x0100_0000;
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.server.forwarding.bpf_channel_cap = Some(0);
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.interface.ip.address = Some("10.0.0.1/33".into());
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.interface.ip.address = Some("garbage/24".into());
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.interface.io.unit = 100;
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.server.underlay_interface = Some("feth100".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn supports_static_dual_stack_and_rejects_conflicting_modes() {
        let mut cfg = config();
        cfg.interface.ip.address = Some("10.0.0.2/24".into());
        cfg.interface.ip.ipv6 = Ipv6Mode::Static;
        cfg.interface.ip.address6 = Some("fd00::2/64".into());
        cfg.validate().unwrap();
        cfg.interface.ip.ipv4 = Some(Ipv4Mode::Dhcp);
        assert!(cfg.validate().is_err());
        cfg.interface.ip.address = None;
        cfg.interface.ip.address6 = Some("fd00::2/129".into());
        assert!(cfg.validate().is_err());
    }
}

#[cfg(test)]
mod multi_tests {
    use super::*;

    fn config() -> Config {
        serde_yaml::from_str(
            r"
transports:
  uplink: {listen: '127.0.0.1:4789', underlay_interface: lo0}
networks:
  - name: a
    transport: uplink
    vni: 100
    interface:
      io: {unit: 101, mtu: 1450}
      ip: {unit: 100, mtu: 1450}
  - name: b
    transport: uplink
    vni: 200
    interface:
      io: {unit: 201, mtu: 1450}
      ip: {unit: 200, mtu: 1450}
",
        )
        .unwrap()
    }

    #[test]
    fn legacy_config_preserves_settings_and_socket_path() {
        let config: Config =
            serde_yaml::from_str(include_str!("../vxlan-feth-example.yaml")).unwrap();
        config.validate().unwrap();
        assert_eq!(config.networks.len(), 1);
        assert_eq!(config.networks[0].name, "default");
        assert_eq!(config.networks[0].vni, 100);
        assert!(config.networks[0].forwarding.restrict_peers);
        assert_eq!(
            config.api_path(),
            PathBuf::from("/var/run/vxlan-feth/feth100.sock")
        );
    }

    #[test]
    fn shared_port_accepts_distinct_vnis_but_rejects_duplicate_vni_or_units() {
        let mut cfg = config();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.api_path(),
            PathBuf::from("/var/run/vxlan-feth/control.sock")
        );
        cfg.networks[1].vni = 100;
        assert!(cfg.validate().unwrap_err().to_string().contains("VNI"));
        cfg = config();
        cfg.networks[1].interface.io.unit = 100;
        assert!(cfg.validate().unwrap_err().to_string().contains("feth"));
        cfg = config();
        cfg.networks[1].name = "a".into();
        assert!(cfg.validate().is_err());
        cfg = config();
        cfg.networks[1].transport = "missing".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn same_vni_on_distinct_transports_is_valid_but_overlapping_listeners_are_not() {
        let mut cfg = config();
        let other = TransportConfig {
            listen: "127.0.0.1:4790".parse().unwrap(),
            underlay_interface: Some("lo0".into()),
        };
        cfg.transports.insert("other".into(), other);
        cfg.networks[1].transport = "other".into();
        cfg.networks[1].vni = 100;
        cfg.validate().unwrap();
        cfg.transports.get_mut("other").unwrap().listen = "0.0.0.0:4789".parse().unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("overlap"));
    }

    #[test]
    fn mixed_configuration_formats_and_zero_rx_capacity_are_rejected() {
        let mut cfg = config();
        cfg.networks[0].forwarding.rx_channel_cap = 0;
        assert!(cfg.validate().is_err());
        let mixed = format!(
            "{}\ntransports: {{}}\nnetworks: []",
            include_str!("../vxlan-feth-example.yaml")
        );
        assert!(serde_yaml::from_str::<Config>(&mixed).is_err());
    }
}
