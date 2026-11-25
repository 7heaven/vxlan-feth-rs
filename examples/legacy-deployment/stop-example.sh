#!/bin/sh
set -eu
cd /path/to/vxlan-feth-rs
server_pid=$(cat ./example.pid)
case "$server_pid" in ''|*[!0-9]*) echo "Invalid PID" >&2; exit 1;; esac
command=$(/bin/ps -p "$server_pid" -o command=)
case "$command" in
  './target/release/vxlan-feth server up ./tailscale-example.yaml') ;;
  *) echo "PID does not match this VXLAN instance; refusing to stop it." >&2; exit 1;;
esac
/usr/sbin/ipconfig set feth100 NONE
kill -INT "$server_pid"
echo "Stop requested for VXLAN PID $server_pid; the program will remove its feth pair."
