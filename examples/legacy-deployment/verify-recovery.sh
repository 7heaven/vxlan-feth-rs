#!/bin/sh
set -eu
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1
alias_present=0
underlay=
stopped_child=
success=0

worker() {
  /usr/bin/pgrep -f '^/opt/homebrew/opt/vxlan-feth/bin/vxlan-feth server up /opt/homebrew/etc/vxlan-feth/example.yaml$' | /usr/bin/head -1 || true
}
finish() {
  trap - EXIT INT TERM
  if [ -n "$stopped_child" ]; then kill -CONT "$stopped_child" 2>/dev/null || true; fi
  if [ "$alias_present" = 1 ]; then /sbin/ifconfig "$underlay" inet 192.0.2.254 -alias 2>/dev/null || true; fi
  if [ "$success" != 1 ]; then
    echo "Recovery test failed; restoring the service"
    brew services restart example/local/vxlan-feth || true
  fi
}
trap finish EXIT
trap 'exit 1' INT TERM

wait_ready() {
  prior=${1:-none}
  i=0
  while [ "$i" -lt 75 ]; do
    next=$(worker)
    addr=$(/usr/sbin/ipconfig getifaddr feth100 2>/dev/null || true)
    if [ -n "$next" ] && [ "$next" != "$prior" ] && [ -n "$addr" ]; then
      if /sbin/ping -n -q -b feth100 -S "$addr" -c 1 -t 2 -W 1000 198.51.100.1 >/dev/null 2>&1; then
        echo "Ready: worker=$next LAN=$addr"
        return 0
      fi
    fi
    sleep 1
    i=$((i+1))
  done
  tail -25 /opt/homebrew/var/log/vxlan-feth/service.log
  tail -15 /opt/homebrew/var/log/vxlan-feth/error.log
  return 1
}

brew services restart example/local/vxlan-feth
wait_ready

underlay=$(/sbin/route -n get default | /usr/bin/awk '$1 == "interface:" {print $2; exit}')
case "$underlay" in en[0-9]*) ;; *) echo "Unexpected physical default interface: $underlay"; exit 1;; esac
if /sbin/ifconfig -a | /usr/bin/grep -q 'inet 192.0.2.254 '; then echo "Test address already in use"; exit 1; fi
before=$(worker)
/sbin/ifconfig "$underlay" inet 192.0.2.254 netmask 255.255.255.255 alias
alias_present=1
echo "Added temporary address on $underlay; waiting for automatic recovery"
wait_ready "$before"
echo "Underlay address change recovery: PASS"

before=$(worker)
/sbin/ifconfig "$underlay" inet 192.0.2.254 -alias
alias_present=0
echo "Removed temporary address; waiting for automatic recovery"
wait_ready "$before"
echo "Underlay address removal recovery: PASS"

# Let the new worker establish the successful-gateway baseline before freezing it.
sleep 13
stopped_child=$(worker)
echo "Temporarily pausing VXLAN worker $stopped_child to simulate a silent stall"
kill -STOP "$stopped_child"
wait_ready "$stopped_child"
stopped_child=
echo "Silent stall recovery without manual restart: PASS"

/sbin/ping -b feth100 -S "$addr" -D -s 1472 -c 3 -W 1500 198.51.100.1
/opt/homebrew/bin/vxlan-feth inspect -s /opt/homebrew/var/run/vxlan-feth/inspect.sock stats
brew services info example/local/vxlan-feth
success=1
