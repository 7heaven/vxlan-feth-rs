#!/bin/sh
set -eu
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1
service=example/local/vxlan-feth

wait_dhcp() {
  i=0
  while [ "$i" -lt 30 ]; do
    addr=$(/usr/sbin/ipconfig getifaddr feth100 2>/dev/null || true)
    case "$addr" in
      198.51.100.*) echo "DHCP address: $addr"; return 0 ;;
    esac
    sleep 1
    i=$((i+1))
  done
  /usr/bin/tail -30 /opt/homebrew/var/log/vxlan-feth/service.log
  /usr/bin/tail -30 /opt/homebrew/var/log/vxlan-feth/error.log
  return 1
}

# Stop only the temporary instance started in this session.
old_pid=$(/bin/cat /path/to/vxlan-feth-rs/example.pid)
old_command=$(/bin/ps -p "$old_pid" -o command= || true)
if [ "$old_command" = './target/release/vxlan-feth server up ./tailscale-example.yaml' ]; then
  /bin/sh /path/to/vxlan-feth-rs/stop-example.sh
  i=0
  while /bin/kill -0 "$old_pid" 2>/dev/null && [ "$i" -lt 20 ]; do
    sleep 0.2
    i=$((i+1))
  done
  if /bin/kill -0 "$old_pid" 2>/dev/null; then
    echo "Temporary VXLAN ignored SIGINT; terminating it with SIGTERM"
    /bin/kill -TERM "$old_pid"
    i=0
    while /bin/kill -0 "$old_pid" 2>/dev/null && [ "$i" -lt 20 ]; do
      sleep 0.2
      i=$((i+1))
    done
    if /bin/kill -0 "$old_pid" 2>/dev/null; then
      echo "Temporary VXLAN ignored SIGTERM; using SIGKILL"
      /bin/kill -KILL "$old_pid"
      sleep 1
      if /bin/kill -0 "$old_pid" 2>/dev/null; then
        echo "Temporary VXLAN did not stop; refusing to start another copy" >&2
        exit 1
      fi
    fi
  fi
fi

brew services start "$service"
wait_dhcp
/sbin/ping -b feth100 -S "$addr" -c 2 -W 1500 198.51.100.1

# Verify service shutdown cleans the interfaces, then leave the service running.
brew services stop "$service"
cleanup_ok=1
if /sbin/ifconfig feth100 >/dev/null 2>&1 || /sbin/ifconfig feth101 >/dev/null 2>&1; then
  echo "Interface cleanup check failed" >&2
  cleanup_ok=0
else
  echo "Service stop removed feth100 and feth101: PASS"
fi
brew services start "$service"
wait_dhcp
/sbin/ping -b feth100 -S "$addr" -D -s 1472 -c 3 -W 1500 198.51.100.1
brew services info "$service"
/opt/homebrew/bin/vxlan-feth inspect -s /opt/homebrew/var/run/vxlan-feth/inspect.sock stats
test "$cleanup_ok" = 1
