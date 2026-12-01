# vxlan-feth-rs

Userspace VXLAN for macOS, using a selected network interface for outer UDP and a
[feth](https://github.com/realityone/feth-rs) pair for inner Ethernet frames. The
transport has no dependency on Tailscale or any other VPN software.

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
`transports.<name>.underlay_interface` is set. Incoming packet info is checked as
well, so only packets received on that interface are decapsulated. It receives
VXLAN traffic addressed to this computer; it does not promiscuously capture
transit packets addressed to other hosts. Omit the interface to let the operating
system select routes. Configure one outer address family per transport
(`0.0.0.0:4789` or `[::]:4789`).

## Build and run

Requires macOS, Rust and the Xcode command line tools. Release packages target
macOS 13 or newer; feth availability must also be verified on each supported OS.

```sh
cargo build --locked --release
cp vxlan-feth-multi-example.yaml vxlan-feth.yaml
# Edit the underlay, VNI, peer addresses, feth units and optional IP configuration.
./target/release/vxlan-feth check vxlan-feth.yaml
sudo ./target/release/vxlan-feth server up vxlan-feth.yaml
```

Start with [vxlan-feth-multi-example.yaml](vxlan-feth-multi-example.yaml). Each
example network creates an unnumbered L2 endpoint and restricts incoming VTEPs to
configured FDB source IPs. For host IP connectivity use
`networks[].interface.ip.ipv4: static` plus `address: 10.0.0.2/24`, or `ipv4:
dhcp` without an address. DHCP needs a server on the remote L2 network. Set a
unique stable `mac` if DHCP leases should survive process restarts. IPv6 supports
`none`, `static` (with `address6`) and `automatic` (router advertisements, SLAAC
and DHCPv6 via macOS IPConfiguration). No bootstrap IP or DHCP-specific supervisor
is needed. The I/O-side feth remains unnumbered.

Static IPv4 `address` configurations from earlier versions continue to work when
`ipv4` is omitted. MAC addresses are random if omitted. Use different feth units
across networks. Separate processes also need distinct management paths and non-
overlapping outer listen addresses/ports. A configured explicit listen IP must
belong to the selected underlay. For IPv6 link-local peers, include a numeric
scope ID in the socket address, for example `[fe80::1%4]:4789`.

## Forwarding and MTU

Broadcast, multicast and unknown unicast frames flood to all zero-MAC FDB entries.
Known unicast uses static entries first, then learned entries. Learning capacity
and ageing are configured independently of host IP addresses. Learned destinations
use the configured VTEP receive port, preserving IPv6 scope IDs; incoming UDP
source ports are not used as reply ports. `restrict_peers: true` filters source
IPs against the FDB before injection and learning. It is an address filter, not
authentication. This release supports unicast underlay peers and head-end
replication; underlay multicast groups and EVPN are outside its scope.

Both feth MTUs must match. With an outer IP MTU of 1500 and no inner VLAN tag, use
at most 1450 over IPv4 or 1430 over IPv6. Subtract another four bytes for each
inner VLAN tag. VPN paths may have smaller effective MTUs. Oversized send errors
are counted; there is no automatic PMTU negotiation or inner-packet resizing.

TX drains queued frames in batches of up to 64 without a batching timer. The
private Darwin `sendmsg_x` symbol is resolved at runtime, with a public `sendmsg`
fallback; `tx_batch_size: 1` always uses `sendmsg`. Batches keep destinations
separate so an unreachable peer does not discard another peer's traffic. Fixed UDP
source ports are currently used; per-flow source-port hashing is not enabled.

## Multiple VNIs on one UDP port

Use [vxlan-feth-multi-example.yaml](vxlan-feth-multi-example.yaml) for the new
configuration format. `transports` defines listening sockets and underlay
interfaces; `networks` defines named L2 networks referencing those transports.
Each network has its own VNI, feth pair, FDB, peer allowlist, MTU, bounded RX/TX
queues, counters, IP configuration and optional health probe.

```yaml
transports:
  uplink: {underlay_interface: en0, listen: "0.0.0.0:4789"}
networks:
  - name: lan-a
    transport: uplink
    vni: 100
    interface:
      io: {unit: 101, mtu: 1450}
      ip: {unit: 100, mtu: 1450, ipv4: none}
    restrict_peers: true
    fdb: [{mac: "00:00:00:00:00:00", dst: "192.0.2.10:4789"}]
  - name: lan-b
    transport: uplink
    vni: 200
    interface:
      io: {unit: 201, mtu: 1450}
      ip: {unit: 200, mtu: 1450, ipv4: none}
    restrict_peers: true
    fdb: [{mac: "00:00:00:00:00:00", dst: "192.0.2.20:4789"}]
```

One RX task per transport validates the ingress interface, parses the VXLAN header
and selects a network by VNI. Unknown VNIs are dropped and counted at transport
level. Peer filtering and bounded-queue admission happen after VNI selection. The
receiver never waits for one network's queue to become writable. MAC addresses and
flood lists are independent across networks, so duplicate MACs in separate VNIs do
not collide. Traffic is not bridged between VNIs.

TX services each network's queue in bounded batches, rotating the first queue each
round. Every batch retains one network's VNI and one destination. A network
recovery increments its generation, and queued frames from older generations are
discarded. All networks on a transport share its socket/source port.

Network names and all feth units must be unique. A VNI must be unique within its
transport; the same VNI may be reused on different transports. Overlapping listen
addresses (including wildcard/specific-address conflicts) are rejected even when
underlay names differ; share a transport to share a port. Distinct transports use
non-overlapping local listening endpoints. Configuration is validated before
interfaces are created. If initial setup of any network fails, previously created
networks are rolled back. Dynamic network add/remove is not implemented; restart
the service after editing the configuration. All feth links are created before any
IP configuration starts, so later link creation cannot race earlier DHCP startup.

VNI separation is L2 isolation, not separate host routing tables. All numbered
feth interfaces use the same macOS IP stack. Use distinct inner subnets and
consider default route/DNS changes if enabling DHCP on several networks.

## Recovery and lifecycle

A shared transport subscribes to Darwin kernel link lifecycle events, so it can
detect detach/attach even if the name, index and MAC are immediately reused. It
also checks link identity/state and an explicit bound address every two seconds.
Missing/recreated underlays or local socket/device errors cause socket rebinding
every two seconds while retaining every network's feth, FDB and IPConfiguration
services. Ordinary remote route errors drop that peer's packets; idle networks do
not trigger recovery. While offline, bounded TX queues may drop frames.

An optional `health` section belongs to a network. It probes a configured overlay
IP through that network's IP-side feth after a startup grace period. Consecutive
failures reopen only that network's raw I/O and reset its managed IP services,
retaining its feth, clearing its learned MACs and discarding old queued TX frames.
Other networks and the shared UDP socket remain running. Avoiding link recreation
also prevents macOS link-change processing from clearing other transient DHCP
services. Probes pause during transport outages and restart their grace period
when the transport returns. The probe is independent of DHCP and does not assume a
gateway. Select a reliable ICMP responder; a remote outage can fail the probe too.
This watchdog does not detect a process frozen by SIGSTOP.

While a transport is up, each network checks its managed IP configuration every
five seconds. Missing DHCP/IPv6 automatic services or static addresses are
reapplied without restarting the network, replacing feth, clearing its FDB or
renewing a healthy lease. This repairs transient configuration removed by macOS
link-change handling. Administrative DOWN is repaired independently of address or
service presence, on both sides of the pair. Service summaries are checked per
IP family: missing or explicitly inactive services are restored, while a failed
query or an unrecognized summary does not reset an existing service. IPv6 waiting
for RA is not treated as failure merely because no global address is available.

DHCP has its own monotonic address deadline, even before the first lease and
without an optional health probe. The IP-side settings `dhcp_timeout_secs`
(default 120) and `dhcp_retry_max_secs` (default 300) control the initial wait and
capped exponential retry interval. Expiry restarts only DHCP, retaining feth,
IPv6 services and learned MACs. A successful lease resets the retry interval.
Link-local fallback addresses do not count as DHCP success. The deadline is
checked by the five-second maintenance loop while the transport is available.

SIGINT and SIGTERM stop network I/O before tearing down its feth and wait for all
workers before process exit. If an
owned overlay feth is externally deleted or replaced, only that network stays
unavailable; resolve the conflict and restart the service rather than attaching to
an unowned replacement. Inherited blocked shutdown signals are explicitly
unblocked. Startup failures also roll back created interfaces. Existing feth are
never automatically replaced; per-interface locks exclude competing instances.
SIGKILL or a system crash can leave feth behind: inspect and remove only
interfaces known to belong to the old instance before restarting. Stale API
sockets are reclaimed under a socket lock with type/owner checks; active sockets
and other files are preserved.

## Inspect

```sh
sudo vxlan-feth inspect networks
sudo vxlan-feth inspect transports
sudo vxlan-feth inspect stats --network lan-a
sudo vxlan-feth inspect fdb --network lan-b
sudo vxlan-feth inspect learned --network lan-a
# Override the management socket if using a custom path or another process:
sudo vxlan-feth inspect -s /var/run/vxlan-feth/control.sock networks
```

With one configured network, `--network` can be omitted. With several networks,
per-network queries require the name and never silently select the first one.
`networks` shows feth/transport readiness, restart count and last recovery error;
`transports` shows socket readiness, rebind attempts, invalid frames, ingress
rejections and unknown VNI counts. Per-network stats include RX queue overflow,
old-generation TX drops and network recovery attempts. RX/TX bytes both count
inner Ethernet frame bytes. `up` means raw I/O is ready, not remote reachability.

The default API socket for the new format is `/var/run/vxlan-feth/control.sock`.
Old `server`/`interface`/`fdb` configurations remain supported as network
`default`, keeping their original API path (`/var/run/vxlan-feth/feth<unit>.sock`
unless explicitly set). The CLI prefers the control socket when present, otherwise
feth100's socket. Use `-s` to disambiguate processes or select another legacy
unit. Socket permissions remain 0660. Restart the daemon with the new binary
before using the new management client; the RPC protocol has changed.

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

`dist/` contains a versioned `.tar.gz`, `SHA256SUMS`, `release.json` and a
generated `vxlan-feth.rb`. The archive includes a standalone executable, README,
both configuration examples, license and build information (revision, dirty state,
compiler and target). Recipients do not need Rust. They can extract the matching
architecture archive, edit the YAML, run `bin/vxlan-feth check CONFIG`, then run
the server with sudo.

For a public release, use your actual release download directory:

```sh
python3 scripts/package-release.py \
  --base-url https://github.com/OWNER/REPO/releases/download/v0.1.0
```

Upload the generated archives and checksums to that directory, then copy the
generated formula into `Formula/vxlan-feth.rb` in a `homebrew-TAP` repository. The
script generates checksums and download URLs; it does not upload, publish, install
Homebrew packages or start services. A formula generated without `--base-url`
contains local file URLs and is for local validation only.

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
release executables before generating final checksums. Only the native
architecture is covered by the local verification here; run the same tests and
actual feth forwarding checks on Intel, Apple Silicon and each supported macOS
release before claiming compatibility.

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

Homebrew selects its prefix on each computer; no `/opt/homebrew` or user home path
is embedded in the formula template. Configuration is installed under `etc` using
Homebrew's configuration-file handling. The service runs the worker directly as
root, without a Tailscale-specific shell supervisor. Logs are under Homebrew's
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
feth devices or alter host routes.

For privileged macOS DHCP/ARP and graceful shutdown checks:

```sh
cargo build --locked
sudo python3 scripts/verify-macos-lifecycle.py --binary target/debug/vxlan-feth
sudo python3 scripts/verify-macos-multivni.py --binary target/debug/vxlan-feth
```

The lifecycle check covers DHCP/ARP, blocked inherited SIGTERM/SIGINT, IPv6
automatic configuration and cleanup using feth610–615. The multi-VNI check uses
feth620–631 and covers simultaneous DHCP/ARP on one UDP port, identical remote
MACs in isolated FDBs, unknown VNI rejection, per-network health recovery without
feth recreation, shared underlay recreation without overlay recreation, missing
DHCP service repair, startup rollback and SIGTERM cleanup. Tests refuse existing
interfaces and use unbridged temporary feth, local UDP peers and DHCP replies
without default gateway/DNS options. Physical interfaces are not modified.
Sleep/wake, cross-host forwarding, Intel and other macOS versions require separate
validation.