#!/usr/bin/env python3
"""Root-only DHCP/ARP and graceful-exit regression test on loopback.

Creates unbridged feth pairs, with a minimal VXLAN DHCP peer on 127.0.0.1.
No router or external network is needed. No gateway/DNS options are offered.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

CLIENT_IP = socket.inet_aton('192.0.2.2')
SERVER_IP = socket.inet_aton('192.0.2.1')
SERVER_MAC = bytes.fromhex('026400006101')
VXLAN = bytes([8, 0, 0, 0, 0, 0, 101, 0])


def command(*args):
    return subprocess.run(args, capture_output=True, text=True)


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def dhcp_type(options):
    offset = 0
    while offset < len(options):
        kind = options[offset]
        offset += 1
        if kind == 255:
            break
        if kind == 0:
            continue
        if offset == len(options):
            break
        size = options[offset]
        offset += 1
        value = options[offset:offset + size]
        offset += size
        if kind == 53 and size == 1:
            return value[0]
    return None


class Peer:
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 0))
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self.stop = threading.Event()
        self.respond = threading.Event()
        self.respond.set()
        self.arp_reply = threading.Event()
        self.messages = []
        self.client = None
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                packet, sender = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            if packet[:8] != VXLAN or len(packet) < 22:
                continue
            frame = packet[8:]
            if frame[12:14] == b'\x08\x06':
                arp = frame[14:]
                if len(arp) >= 28 and arp[6:8] == b'\0\2' and arp[14:18] == CLIENT_IP:
                    self.arp_reply.set()
                continue
            if frame[12:14] != b'\x08\x00' or len(frame) < 34:
                continue
            ihl = (frame[14] & 15) * 4
            if frame[23] != 17 or len(frame) < 14 + ihl + 8:
                continue
            udp = frame[14 + ihl:]
            if udp[:4] != struct.pack('!HH', 68, 67):
                continue
            request = udp[8:]
            if len(request) < 240 or request[236:240] != bytes.fromhex('63825363'):
                continue
            kind = dhcp_type(request[240:])
            if kind not in (1, 3):
                continue
            self.messages.append(kind)
            self.client = sender
            if not self.respond.is_set():
                continue
            reply = bytearray(request[:240])
            reply[0] = 2
            reply[16:20] = CLIENT_IP
            reply[20:24] = SERVER_IP
            reply += bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + SERVER_IP
            reply += bytes([51, 4]) + struct.pack('!I', 60)
            reply += bytes([1, 4, 255, 255, 255, 0, 255])
            reply = reply.ljust(300, b'\0')
            udp_reply = struct.pack('!HHHH', 67, 68, 8 + len(reply), 0) + reply
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp_reply),
                             1, 0, 64, 17, 0, SERVER_IP, b'\xff' * 4)
            ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
            self.socket.sendto(VXLAN + b'\xff' * 6 + SERVER_MAC + b'\x08\x00' + ip + udp_reply, sender)

    def probe_arp(self):
        arp = struct.pack('!HHBBH', 1, 0x800, 6, 4, 1)
        arp += SERVER_MAC + SERVER_IP + b'\0' * 6 + CLIENT_IP
        self.socket.sendto(VXLAN + b'\xff' * 6 + SERVER_MAC + b'\x08\x06' + arp, self.client)
        assert self.arp_reply.wait(3), 'No ARP reply returned through VXLAN'

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=2)
        self.socket.close()


def verify(binary, directory, peer, mode, ipv6, underlay, stop_signal, unit):
    ip_name, io_name = 'feth%d' % unit, 'feth%d' % (unit + 1)
    for name in (ip_name, io_name):
        assert command('/sbin/ifconfig', name).returncode != 0, name + ' already exists'
    api = directory / (ip_name + '.sock')
    config = directory / (ip_name + '.json')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        client_port = reservation.getsockname()[1]
    config.write_text(json.dumps({
        'server': {'listen': '127.0.0.1:%d' % client_port, 'vni': 101,
                   'destination_port': peer.port,
                   'underlay_interface': underlay, 'api': str(api), 'restrict_peers': True},
        'interface': {'io': {'unit': unit + 1, 'mtu': 1280},
                      'ip': {'unit': unit, 'mtu': 1280, 'ipv4': mode, 'ipv6': ipv6}},
        'fdb': [{'mac': '00:00:00:00:00:00', 'dst': '127.0.0.1:%d' % peer.port}],
    }))
    log_path = directory / (ip_name + '.log')
    with log_path.open('w') as log:
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
        try:
            proc = subprocess.Popen([str(binary), 'server', 'up', str(config)],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                assert proc.poll() is None, log_path.read_text()
                if mode == 'dhcp':
                    if command('/usr/sbin/ipconfig', 'getifaddr', ip_name).stdout.strip() == '192.0.2.2':
                        break
                elif ('VXLAN forwarding started' in log_path.read_text()
                      and ('UDP TX ready' in log_path.read_text() if underlay == 'lo0'
                           else 'underlay unavailable' in log_path.read_text())):
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('startup/DHCP timed out: ' + log_path.read_text())
            if mode == 'dhcp':
                assert 1 in peer.messages and 3 in peer.messages, peer.messages
                peer.probe_arp()
            started = time.monotonic()
            proc.send_signal(stop_signal)
            status = proc.wait(timeout=5)
            elapsed = time.monotonic() - started
            assert status == 0, log_path.read_text()
            assert not api.exists(), 'inspect socket leaked'
            for name in (ip_name, io_name):
                assert command('/sbin/ifconfig', name).returncode != 0, name + ' leaked'
            print('%s/%s, underlay=%s, %s: PASS (exit %.3fs, interfaces/API removed)' %
                  (mode, ipv6, underlay, signal.Signals(stop_signal).name, elapsed), flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for name in (io_name, ip_name):
                command('/sbin/ifconfig', name, 'destroy')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('run with sudo; this test creates and removes temporary feth interfaces')
    with tempfile.TemporaryDirectory(prefix='vxlan-lifecycle-') as temporary, Peer() as peer:
        directory = Path(temporary)
        verify(args.binary.resolve(), directory, peer, 'dhcp', 'none', 'lo0', signal.SIGTERM, 610)
        verify(args.binary.resolve(), directory, peer, 'none', 'none', 'feth619', signal.SIGINT, 612)
        verify(args.binary.resolve(), directory, peer, 'none', 'automatic', 'lo0', signal.SIGTERM, 614)


if __name__ == '__main__':
    main()
