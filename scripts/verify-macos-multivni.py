#!/usr/bin/env python3
"""Root-only multi-VNI integration checks using temporary feth and loopback peers.

Checks shared-port DHCP/ARP, duplicate MAC isolation, per-network recovery retaining feth,
shared transport rebind without overlay recreation, rollback and cleanup.
No physical interfaces, external routers, gateway or DNS settings are modified.
"""
import argparse
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time


def command(*args):
    return subprocess.run(args, capture_output=True, text=True)


def checked(*args):
    result = command(*args)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def index(name):
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return None


def available(names):
    for name in names:
        assert index(name) is None, name + ' already exists; refusing to replace it'


def port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        return reservation.getsockname()[1]


def wait_until(predicate, timeout, process=None, log=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None:
            assert process.poll() is None, log.read_text()
        result = predicate()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError('condition timed out\n' + (log.read_text() if log else ''))


def load_peer(vni, subnet):
    spec = importlib.util.spec_from_file_location('peer_%s' % vni,
            Path(__file__).with_name('verify-macos-lifecycle.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.VXLAN = bytes([8, 0, 0, 0]) + (vni << 8).to_bytes(4, 'big')
    module.CLIENT_IP = socket.inet_aton(subnet + '.2')
    module.SERVER_IP = socket.inet_aton(subnet + '.1')
    return module, module.Peer()


def network(name, vni, unit, peer=None, health=False):
    settings = {
        'name': name, 'transport': 'uplink', 'vni': vni, 'restrict_peers': True,
        'interface': {'io': {'unit': unit + 1, 'mtu': 1280},
                      'ip': {'unit': unit, 'mtu': 1280, 'ipv4': 'dhcp' if peer else 'none',
                             'mac': '02:64:00:00:%02x:%02x' % (unit >> 8, unit & 255)}},
        'fdb': [{'mac': '00:00:00:00:00:00', 'dst': '127.0.0.1:%d' % peer.port}] if peer else [],
    }
    if health:
        settings['health'] = {'target': '198.18.100.99', 'startup_grace_secs': 20,
                              'interval_secs': 1, 'timeout_secs': 1, 'failures': 2}
    return settings


class Worker:
    def __init__(self, binary, directory, config):
        self.binary = binary
        self.api = directory / 'inspect.sock'
        self.log = directory / 'worker.log'
        self.config = directory / 'config.json'
        config['api'] = str(self.api)
        self.config.write_text(json.dumps(config))
        self.names = ['feth%d' % n['interface'][side]['unit']
                      for n in config['networks'] for side in ('ip', 'io')]
        self.proc = None
        available(self.names)

    def inspect(self, query, network=None):
        args = [str(self.binary), 'inspect', '-s', str(self.api), query]
        if network:
            args.extend(['--network', network])
        return command(*args)

    def __enter__(self):
        self.output = self.log.open('w')
        self.proc = subprocess.Popen([str(self.binary), 'server', 'up', str(self.config)],
                                     stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output)
        try:
            wait_until(lambda: self.inspect('networks').returncode == 0, 10, self.proc, self.log)
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.output.close()
        for name in self.names:
            assert index(name) is None, name + ' leaked after shutdown'

    def __exit__(self, kind, *_):
        self.close()
        if kind is None:
            assert self.proc.returncode == 0, self.log.read_text()
            assert not self.api.exists(), 'API socket leaked'
            for name in self.names:
                assert index(name) is None, name + ' leaked'


def shared_port(binary, directory):
    module_a, peer_a = load_peer(100, '198.18.100')
    _, peer_b = load_peer(200, '198.18.200')
    client_port = port()
    config = {'transports': {'uplink': {'listen': '127.0.0.1:%d' % client_port,
                                      'underlay_interface': 'lo0'}},
              'networks': [network('a', 100, 620, peer_a, health=True), network('b', 200, 622, peer_b)]}
    with peer_a, peer_b, Worker(binary, directory, config) as worker:
        def leased():
            return (command('/usr/sbin/ipconfig', 'getifaddr', 'feth620').stdout.strip() == '198.18.100.2'
                    and command('/usr/sbin/ipconfig', 'getifaddr', 'feth622').stdout.strip() == '198.18.200.2')
        try:
            wait_until(leased, 18, worker.proc, worker.log)
        except BaseException:
            print('DHCP peer messages:', peer_a.messages, peer_b.messages, file=sys.stderr, flush=True)
            print('Peer endpoints:', peer_a.client, peer_b.client, file=sys.stderr, flush=True)
            for name in ['a', 'b']:
                result = worker.inspect('stats', name)
                print(name, result.stdout, result.stderr, file=sys.stderr, flush=True)
            for name in ['feth620', 'feth622']:
                print(command('/sbin/ifconfig', name).stdout, file=sys.stderr, flush=True)
                print(command('/usr/sbin/ipconfig', 'getpacket', name).stdout, file=sys.stderr, flush=True)
            raise
        assert peer_a.client == peer_b.client == ('127.0.0.1', client_port)
        peer_a.probe_arp()
        peer_b.probe_arp()
        for name, peer, other in [('a', peer_a, peer_b), ('b', peer_b, peer_a)]:
            learned = worker.inspect('learned', name)
            assert learned.returncode == 0, learned.stderr
            assert '127.0.0.1:%d' % peer.port in learned.stdout, learned.stdout
            assert '127.0.0.1:%d' % other.port not in learned.stdout, learned.stdout
        assert worker.inspect('stats').returncode != 0, 'ambiguous network selection accepted'
        # Unknown VNI must never be injected or learned in an existing network.
        peer_a.socket.sendto(bytes([8, 0, 0, 0]) + (999 << 8).to_bytes(4, 'big') + b'\xff' * 14, peer_a.client)
        wait_until(lambda: 'unknown-vni=1' in worker.inspect('transports').stdout, 3, worker.proc, worker.log)
        original_a = (index('feth620'), index('feth621'))
        original_b = (index('feth622'), index('feth623'))
        print('Shared UDP port, per-VNI DHCP/ARP, duplicate MAC isolation and unknown VNI: PASS', flush=True)
        def recovered():
            text = worker.inspect('stats', 'a').stdout
            return re.search(r'network-restarts: [1-9][0-9]*', text) and leased()
        try:
            wait_until(recovered, 35, worker.proc, worker.log)
        except BaseException:
            for name in ['a', 'b']:
                result = worker.inspect('stats', name)
                print(name, result.stdout, result.stderr, file=sys.stderr, flush=True)
            print('Recovery DHCP peer messages:', peer_a.messages, peer_b.messages, file=sys.stderr, flush=True)
            for name in ['feth620', 'feth622']:
                print(command('/sbin/ifconfig', name).stdout, file=sys.stderr, flush=True)
                print(command('/usr/sbin/ipconfig', 'getsummary', name).stdout, file=sys.stderr, flush=True)
            raise
        assert (index('feth620'), index('feth621')) == original_a, 'health recovery recreated feth'
        assert (index('feth622'), index('feth623')) == original_b, 'healthy network recreated'
        assert 'network-restarts: 0' in worker.inspect('stats', 'b').stdout
        assert peer_a.client == peer_b.client == ('127.0.0.1', client_port), 'shared transport changed during network recovery'
        peer_b.arp_reply.clear()
        peer_b.probe_arp()
        print('Failed health probe resets only its own I/O and DHCP, preserving all feth: PASS', flush=True)
        checked('/usr/sbin/ipconfig', 'set', 'feth622', 'NONE')
        wait_until(leased, 10, worker.proc, worker.log)
        assert (index('feth622'), index('feth623')) == original_b
        assert 'network-restarts: 0' in worker.inspect('stats', 'b').stdout
        print('Missing DHCP service restored without recreating feth or restarting network: PASS', flush=True)
    print('Multi-network SIGTERM cleanup: PASS', flush=True)


def ip_repair(binary, directory):
    _, peer_a = load_peer(100, '198.18.100')
    _, peer_b = load_peer(200, '198.18.200')
    peer_a.respond.clear()
    a = network('a', 100, 632, peer_a)
    a['interface']['ip'].update(ipv6='automatic', dhcp_timeout_secs=5, dhcp_retry_max_secs=10)
    config = {'transports': {'uplink': {'listen': '127.0.0.1:%d' % port(),
                                      'underlay_interface': 'lo0'}},
              'networks': [a, network('b', 200, 634, peer_b)]}
    with peer_a, peer_b, Worker(binary, directory, config) as worker:
        def address(unit, expected):
            return command('/usr/sbin/ipconfig', 'getifaddr', 'feth%d' % unit).stdout.strip() == expected
        def leased():
            return address(632, '198.18.100.2') and address(634, '198.18.200.2')
        original = {name: index(name) for name in worker.names}
        wait_until(lambda: 'DHCP address wait expired' in worker.log.read_text(),
                   15, worker.proc, worker.log)
        assert address(634, '198.18.200.2'), worker.log.read_text()
        assert 'Automatic' in checked('/usr/sbin/ipconfig', 'getsummary', 'feth632')
        assert 'network-restarts: 0' in worker.inspect('stats', 'a').stdout
        peer_a.respond.set()
        wait_until(leased, 20, worker.proc, worker.log)
        print('Initial DHCP timeout without health probe recovers in place, preserving IPv6 and other VNI: PASS', flush=True)
        for name in ['feth632', 'feth633']:
            checked('/sbin/ifconfig', name, 'down')
            wait_until(lambda: bool(re.search(r'flags=.*<[^>]*\bUP\b',
                       checked('/sbin/ifconfig', name))) and leased(),
                       20, worker.proc, worker.log)
        print('IP-side and I/O-side administrative DOWN repaired without restarting worker: PASS', flush=True)
        checked('/usr/sbin/ipconfig', 'set', 'feth632', 'NONE-V6')
        wait_until(lambda: 'Automatic' in command('/usr/sbin/ipconfig', 'getsummary', 'feth632').stdout,
                   12, worker.proc, worker.log)
        assert leased(), worker.log.read_text()
        checked('/usr/sbin/ipconfig', 'set', 'feth632', 'NONE')
        wait_until(leased, 15, worker.proc, worker.log)
        assert {name: index(name) for name in worker.names} == original
        assert all('network-restarts: 0' in worker.inspect('stats', n).stdout for n in ['a', 'b'])
        print('IPv4/IPv6 missing services repaired independently; all feth identities and worker retained: PASS', flush=True)


def rebind(binary, directory):
    underlay = ['feth630', 'feth631']
    available(underlay)
    owned = {}
    try:
        for name in underlay:
            checked('/sbin/ifconfig', name, 'create')
            owned[name] = index(name)
        checked('/sbin/ifconfig', underlay[0], 'peer', underlay[1])
        for name in underlay:
            checked('/sbin/ifconfig', name, 'up')
        config = {'transports': {'uplink': {'listen': '0.0.0.0:%d' % port(), 'underlay_interface': underlay[0]}},
                  'networks': [network('a', 100, 624), network('b', 200, 626)]}
        with Worker(binary, directory, config) as worker:
            wait_until(lambda: 'up=true' in worker.inspect('transports').stdout, 5, worker.proc, worker.log)
            previous = {name: index(name) for name in worker.names}
            checked('/sbin/ifconfig', underlay[0], 'destroy')
            checked('/sbin/ifconfig', underlay[0], 'create')
            owned[underlay[0]] = index(underlay[0])
            checked('/sbin/ifconfig', underlay[0], 'peer', underlay[1])
            checked('/sbin/ifconfig', underlay[0], 'up')
            def rebound():
                text = worker.inspect('transports').stdout
                return 'up=true' in text and re.search(r'rebinds=[1-9][0-9]*', text)
            wait_until(rebound, 10, worker.proc, worker.log)
            assert {name: index(name) for name in worker.names} == previous, 'transport rebind recreated overlays'
            print('Shared underlay recreation retains all overlay feth pairs: PASS', flush=True)
    finally:
        for name in reversed(underlay):
            if owned.get(name) is not None and index(name) == owned[name]:
                checked('/sbin/ifconfig', name, 'destroy')


def rollback(binary, directory):
    names = ['feth628', 'feth629', 'feth630', 'feth631']
    available(names)
    checked('/sbin/ifconfig', 'feth631', 'create')
    original = index('feth631')
    try:
        config = {'api': str(directory / 'inspect.sock'),
                  'transports': {'uplink': {'listen': '127.0.0.1:%d' % port(), 'underlay_interface': 'lo0'}},
                  'networks': [network('a', 100, 628), network('b', 200, 630)]}
        path = directory / 'config.json'
        path.write_text(json.dumps(config))
        result = command(str(binary), 'server', 'up', str(path))
        assert result.returncode != 0, 'existing feth was accepted'
        assert index('feth631') == original, 'unrelated feth was replaced'
        assert all(index(name) is None for name in names[:3]), 'partial startup leaked interfaces'
        assert not (directory / 'inspect.sock').exists(), 'failed startup leaked API socket'
        print('Later network startup failure rolls back prior networks and preserves existing feth: PASS', flush=True)
    finally:
        if index('feth631') == original:
            checked('/sbin/ifconfig', 'feth631', 'destroy')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('run with sudo; this test creates temporary unbridged feth interfaces')
    with tempfile.TemporaryDirectory(prefix='vxlan-multivni-') as temporary:
        directory = Path(temporary)
        for name, test in [('ip-repair', ip_repair), ('shared-port', shared_port), ('rebind', rebind), ('rollback', rollback)]:
            case = directory / name
            case.mkdir()
            test(args.binary.resolve(), case)


if __name__ == '__main__':
    main()
