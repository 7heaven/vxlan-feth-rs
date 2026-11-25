#!/bin/sh
set -eu
cd /path/to/vxlan-feth-rs
for iface in feth100 feth101; do
  if /sbin/ifconfig "$iface" >/dev/null 2>&1; then
    echo "Refusing to replace existing $iface" >&2
    exit 1
  fi
done
trap '' HUP
./target/release/vxlan-feth server up ./tailscale-example.yaml > ./example.log 2>&1 < /dev/null &
server_pid=$!
echo "$server_pid" > ./example.pid
sleep 2
if ! kill -0 "$server_pid" 2>/dev/null; then
  cat ./example.log
  exit 1
fi
for iface in feth100 feth101; do
  for cap in -txcsum -rxcsum -tso4 -tso6 -lro; do
    /sbin/ifconfig "$iface" "$cap" 2>/dev/null || true
  done
done
/sbin/ifconfig feth100 inet 192.0.2.2 -alias
/usr/sbin/ipconfig set feth100 DHCP
echo "VXLAN started: PID $server_pid; DHCP requested on feth100"
