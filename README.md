# vxlan-feth-rs

Userspace VXLAN for macOS, using a selected network interface for outer UDP and
a [feth](https://github.com/realityone/feth-rs) pair for inner Ethernet frames.
The transport has no dependency on Tailscale or any other VPN software.

```text
remote VTEP <-- VXLAN/UDP --> selected underlay (en0, en1, utunN, ...)
                                      |
                            UDP socket + VNI validation
                                      |
                                 feth101 (I/O)
                                      |
                                 feth100 (L2 endpoint)
                                      |
                          macOS IP stack or a user-managed bridge
```

The UDP socket uses Darwin `IP_BOUND_IF` / `IPV6_BOUND_IF` when
`server.underlay_interface` is set. Incoming packet info is checked as well,
so only packets received on that interface are decapsulated. It receives VXLAN traffic addressed to this
computer; it does not promiscuously capture transit packets addressed to other
hosts. Omit the interface to let the operating system select routes. Configure
one outer address family per instance (`0.0.0.0:4789` or `[::]:4789`).

## Build and run

Requires macOS, Rust and the Xcode command line tools. Release packages target
macOS 13 or newer; feth availability must also be verified on each supported OS.

```sh
cargo build --locked --release
cp vxlan-feth-example.yaml vxlan-feth.yaml
# Edit the underlay, VNI, peer addresses, feth units and optional IP configuration.
./target/release/vxlan-feth check vxlan-feth.yaml
sudo ./target/release/vxlan-feth server up vxlan-feth.yaml
```

Start with [vxlan-feth-example.yaml](vxlan-feth-example.yaml). The default example
creates an unnumbered L2 endpoint and restricts incoming VTEPs to configured FDB
source IPs. For host IP connectivity use `interface.ip.ipv4: static` plus
`address: 10.0.0.2/24`, or `ipv4: dhcp` without an address. DHCP needs a server on
the remote L2 network. Set a unique stable `mac` if DHCP leases should survive
process restarts. IPv6 supports `none`, `static` (with `address6`) and `automatic`
(router advertisements, SLAAC and DHCPv6 via macOS IPConfiguration). No bootstrap
IP or DHCP-specific supervisor is needed. The I/O-side feth remains unnumbered.

Static IPv4 `address` configurations from earlier versions continue to work when
`ipv4` is omitted. MAC addresses are random if omitted. Use different feth units
and API paths for multiple instances; use distinct outer listen addresses/ports
if the instances share an underlay. A configured explicit listen IP must belong
to the selected underlay. For IPv6 link-local peers, include a numeric scope ID
in the socket address, for example `[fe80::1%4]:4789`.

## Forwarding and MTU

Broadcast, multicast and unknown unicast frames flood to all zero-MAC FDB entries.
Known unicast uses static entries first, then learned entries. Learning capacity
and ageing are configured independently of host IP addresses. Learned destinations
use the configured VTEP receive port, preserving IPv6 scope IDs; incoming UDP
source ports are not used as reply ports. `restrict_peers: true` filters source
IPs against the FDB before injection and learning. It is an address filter, not
authentication. This release supports unicast underlay peers and head-end
replication; underlay multicast groups and EVPN are outside its scope.

Both feth MTUs must match. With an outer IP MTU of 1500 and no inner VLAN tag,
use at most 1450 over IPv4 or 1430 over IPv6. Subtract another four bytes for each
inner VLAN tag. VPN paths may have smaller effective MTUs. Oversized send errors
are counted; there is no automatic PMTU negotiation or inner-packet resizing.

TX drains queued frames in batches of up to 64 without a batching timer. The
private Darwin `sendmsg_x` symbol is resolved at runtime, with a public `sendmsg`
fallback; `tx_batch_size: 1` always uses `sendmsg`. Batches keep destinations
separate so an unreachable peer does not discard another peer's traffic. Fixed
UDP source ports are currently used; per-flow source-port hashing is not enabled.

## Recovery and lifecycle

The worker checks the selected interface identity and an explicit bound address
every two seconds. If the interface disappears, is recreated, or loses that
address, the worker drops the old UDP socket and retries binding every two
seconds. It retains feth, FDB and IPConfiguration services. Local socket/device
errors also request a rebind; ordinary peer route failures drop packets and
increment counters. An idle tunnel does not trigger recovery. While the underlay
is unavailable, the bounded TX queue can drop frames.

An optional `health` section probes an explicitly configured overlay IP through
the IP-side feth after a startup grace period. Consecutive failures cause a clean
nonzero exit so launchd can restart the service. This is independent of DHCP and
does not discover or assume a gateway. Select a target that reliably answers
ICMP. A remote outage can also fail this probe, so enable it deliberately. In a
foreground session an exit is reported to the shell; automatic process restart
requires a supervisor. Probe timeouts and intervals both contribute to detection
time. This watchdog does not detect an entire process frozen by SIGSTOP.

SIGINT and SIGTERM cancel and join forwarding tasks, remove managed DHCP/IPv6
services and destroy only the feth pair created by that process. Startup failures
also roll back created interfaces. Existing interfaces are never automatically
replaced; per-interface locks exclude competing instances. SIGKILL or a system
crash can leave feth behind: inspect and remove only those known to belong to the
old instance before restarting, or choose unused units. Stale API sockets are
reclaimed under a socket lock, with type/owner checks. Other files and active
sockets are not removed.

## Inspect

```sh
sudo vxlan-feth inspect stats
sudo vxlan-feth inspect fdb
sudo vxlan-feth inspect learned
# For another instance:
sudo vxlan-feth inspect -s /var/run/vxlan-feth/feth200.sock stats
```

The default API path follows the IP-side feth unit; the CLI default is feth100.
The runtime directory is `/var/run/vxlan-feth`, and socket permissions are 0660.
RX/TX bytes both count inner Ethernet frame bytes. Stats include queue drops,
send syscall/batch counts and transport rebind attempts. API availability indicates
the process is running, not that a remote peer is reachable.

## Linux peer example

Replace the documentation addresses with your actual underlay addresses:

```sh
ip link add vxlan100 type vxlan id 100 dev eth0 local 192.0.2.10 dstport 4789 nolearning
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 192.0.2.20
ip addr add 10.0.0.1/24 dev vxlan100
ip link set vxlan100 mtu 1450 up
```

On the Mac, bind to the matching underlay, configure the peer as
`192.0.2.10:4789`, and assign `10.0.0.2/24` to the IP-side feth for a ping test.

## Distribution and Homebrew

Build the current architecture and a formula pointing to the local archive:

```sh
python3 scripts/package-release.py --offline
```

`dist/` contains a versioned `.tar.gz`, `SHA256SUMS`, `release.json` and a generated
`vxlan-feth.rb`. The archive includes a standalone executable, example YAML,
README, license and build information (revision, dirty state, compiler and target).
Recipients do not need Rust. They can extract the matching architecture archive,
edit the YAML, run `bin/vxlan-feth check CONFIG`, then run the server with sudo.

For a public release, use your actual release download directory:

```sh
python3 scripts/package-release.py \
  --base-url https://github.com/OWNER/REPO/releases/download/v0.1.0
```

Upload the generated archives and checksums to that directory, then copy the
generated formula into `Formula/vxlan-feth.rb` in a `homebrew-TAP` repository.
The script generates checksums and download URLs; it does not upload, publish,
install Homebrew packages or start services. A formula generated without
`--base-url` contains local file URLs and is for local validation only.

For a universal executable, install both Rust targets and build on macOS:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
python3 scripts/package-release.py --universal \
  --base-url https://github.com/OWNER/REPO/releases/download/v0.1.0
```

Alternatively repeat `--target` to produce separate architecture packages in one
invocation. The universal build uses `lipo` and refreshes its ad-hoc signature.
Ad-hoc signatures are not Developer ID signing or Apple notarization; downloaded
archives may be subject to Gatekeeper. For broad distribution, sign and notarize
release executables before generating final checksums. Only the native architecture
is covered by the local verification here; run the same tests and actual feth
forwarding checks on Intel, Apple Silicon and each supported macOS release before
claiming compatibility.

Recipients using your published tap can install and manage the service with:

```sh
brew tap OWNER/TAP
brew install OWNER/TAP/vxlan-feth
# Edit $(brew --prefix)/etc/vxlan-feth/config.yaml first.
vxlan-feth check "$(brew --prefix)/etc/vxlan-feth/config.yaml"
sudo brew services start vxlan-feth
sudo brew services restart vxlan-feth
sudo brew services stop vxlan-feth
```

Homebrew selects its prefix on each computer; no `/opt/homebrew` or user home
path is embedded in the formula template. Configuration is installed under `etc`
using Homebrew's configuration-file handling. The service runs the worker directly
as root, without a Tailscale-specific shell supervisor. Logs are under Homebrew's
`var/log` directory.

Historical local deployment files are retained under
[examples/legacy-deployment](examples/legacy-deployment/README.md) and are not distributed.

## Development checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Loopback tests need permission to bind local UDP/Unix sockets. They do not create
feth devices or alter host routes. Privileged end-to-end feth, DHCP, sleep/wake,
interface recreation and cross-host forwarding remain integration checks.
