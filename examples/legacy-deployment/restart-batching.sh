#!/bin/sh
set -eu
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1
brew services restart example/local/vxlan-feth
i=0
while [ "$i" -lt 30 ]; do
  addr=$(/usr/sbin/ipconfig getifaddr feth100 2>/dev/null || true)
  case "$addr" in 198.51.100.*) break;; esac
  sleep 1
  i=$((i+1))
done
case "$addr" in 198.51.100.*) ;; *) echo "DHCP recovery failed" >&2; exit 1;; esac
/sbin/ping -b feth100 -S "$addr" -c 3 -W 1500 198.51.100.1
/sbin/ping -b feth100 -S "$addr" -D -s 1472 -c 3 -W 1500 198.51.100.1
/usr/bin/python3 /path/to/vxlan-feth-rs/homebrew/verify-batching.py "$addr"
brew services info example/local/vxlan-feth
