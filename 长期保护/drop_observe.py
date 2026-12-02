"""Darwin drop observation for an already guarded trial. No pcap or DNS text is saved."""
import collections
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

TCPDUMP = '/usr/sbin/tcpdump'
CAPTURE = ['/usr/bin/sudo', '-n', TCPDUMP, '-p', '-n', '-i', 'droptap',
           '--immediate-mode', '-U', '-s', '640', '-w', '-']
DNS_NAME = re.compile(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{1,63}\Z')
PHASES = ('before', 'fault')


def _options(buf):
    offset = 0
    while offset + 4 <= len(buf):
        key, size = struct.unpack_from('<HH', buf, offset)
        if not key:
            break
        offset += 4
        if offset + size > len(buf):
            raise ValueError('bad-option')
        yield key, buf[offset:offset+size]
        offset += (size+3) & ~3


def dns_question(payload):
    if len(payload) < 12 or payload[2] & 128 or payload[4:6] != b'\x00\x01':
        return None
    pos, labels = 12, []
    while pos < len(payload):
        n = payload[pos]
        pos += 1
        if not n:
            if labels and pos + 4 <= len(payload):
                return '.'.join(labels)
            break
        if n > 63 or pos+n > len(payload) or pos+n-12 > 254:
            break
        label = payload[pos:pos+n]
        if not re.fullmatch(b'[A-Za-z0-9_-]+', label):
            break
        labels.append(label.decode('ascii').lower())
        pos += n
    return None


def _port53(dlt, packet):
    if dlt == 1:
        if len(packet) < 14:
            return
        proto = int.from_bytes(packet[12:14], 'big')
        offset = 14
        while proto in (0x8100, 0x88a8) and len(packet)>=offset+4:
            proto = int.from_bytes(packet[offset+2:offset+4], 'big')
            offset += 4
        if proto not in (0x0800, 0x86dd):
            return
        packet = packet[offset:]
    elif dlt in (0, 108):
        packet = packet[4:]
    elif dlt not in (12, 101, 228, 229):
        return
    if not packet:
        return
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        offset = (packet[0] & 15)*4
        if offset < 20 or int.from_bytes(packet[6:8],'big') & 0x1fff:
            return
        proto = packet[9]
        packet = packet[:int.from_bytes(packet[2:4], 'big')]
    elif version == 6 and len(packet) >= 40:
        proto, offset = packet[6], 40
        packet = packet[:40+int.from_bytes(packet[4:6], 'big')]
        for _ in range(8):
            if proto not in (0, 43, 44, 51, 60):
                break
            if len(packet) < offset+8:
                return
            following = packet[offset]
            if proto == 44:
                if int.from_bytes(packet[offset+2:offset+4], 'big') >> 3:
                    return
                length = 8
            else:
                length = (packet[offset+1]+2)*4 if proto == 51 else (packet[offset+1]+1)*8
            offset += length
            proto = following
    else:
        return
    data = packet[offset:]
    if proto not in (6, 17) or len(data)<8 or data[2:4] != b'\x00\x35':
        return
    if proto == 17:
        return True, dns_question(data[8:int.from_bytes(data[4:6],'big')])
    if len(data)<20:
        return True, None
    off = (data[12]>>4)*4
    frame = data[off:]
    if off < 20 or len(frame)<2:
        return True, None
    return True, dns_question(frame[2:2+int.from_bytes(frame[:2], 'big')])


def read_drops(stream):
    # Apple tcpdump cannot seek on a piped pcapng input. Consume one native
    # block at a time. Unrelated drops and process metadata are discarded.
    interfaces = []
    while True:
        hdr = stream.read(8)
        if not hdr:
            return
        if len(hdr)!=8:
            raise ValueError('short-block')
        kind, size = struct.unpack('<II', hdr)
        if not 12 <= size <= 262144 or size % 4:
            raise ValueError('invalid-block-size')
        data = stream.read(size-8)
        if len(data)!=size-8 or data[-4:]!=hdr[4:]:
            raise ValueError('incomplete-block')
        block = data[:-4]
        if kind == 0x0a0d0d0a:
            if block[:4]!=b'\x4d\x3c\x2b\x1a':
                raise ValueError('unexpected-endianness')
            interfaces.clear()
        elif kind == 1:
            dlt, = struct.unpack_from('<H',block)
            raw = dict(_options(block[8:])).get(2,b'').rstrip(b'\0')
            interfaces.append((dlt,'wifi' if raw==b'en0' else 'other' if raw else 'unspecified'))
        elif kind == 6:
            index,hi,lo,cap,orig=struct.unpack_from('<5I',block)
            end = 20 + ((cap+3) & ~3)
            if index>=len(interfaces) or end>len(block):
                raise ValueError('invalid-packet')
            opts = dict(_options(block[end:]))
            reason = opts.get(0x8007)
            if reason is None or len(reason)!=4:
                continue
            dlt, iface = interfaces[index]
            hit = _port53(dlt,block[20:20+cap])
            if hit is None:
                continue
            flags = int.from_bytes(opts.get(2,b''),'little') & 3
            direction = {1:'in',2:'out'}.get(flags,'unspecified')
            code = int.from_bytes(reason,'little')
            yield (iface,direction,'drop-%08x'%code),hit[1]


def send_control(name):
    labels = b''.join(bytes([len(s)]) + s.encode('ascii') for s in name.split('.'))
    request = struct.pack('!6H', secrets.randbelow(65536), 0x100, 1, 0, 0, 0) + labels + b'\x00\x00\x01\x00\x01'
    # A reserved name, documentation-only address, and TTL 1 limit even a
    # failed control to the local link. No real hostname or resolver is used.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_BOUND_IF', 25), socket.if_nametoindex('en0'))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        try:
            sock.sendto(request, ('192.0.2.53', 53))
        except OSError as error:
            # Some filter paths report the local denial to the sender.
            if error.errno not in (1, 13, 51, 65):
                raise


def _stop(child):
    if not child:
        return
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        if child.poll() is not None:
            return
        try:
            child.send_signal(sig)
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            continue


def _worker():
    # This unprivileged supervisor does not need the network. EOF from the
    # controller (including SIGKILL) and the local deadline each stop capture.
    if os.geteuid() == 0 or sys.platform != 'darwin':
        return 2
    capture = decoder = None
    finish_requested = False
    try:
        capture = subprocess.Popen(CAPTURE, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        decoder = subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--decode'], stdin=capture.stdout)
        capture.stdout.close()
        deadline = time.monotonic() + 195
        while capture.poll() is None and decoder.poll() is None and time.monotonic() < deadline:
            if select.select([sys.stdin.buffer], [], [], .2)[0]:
                finish_requested = True
                break
    finally:
        _stop(capture)
        if decoder is not None:
            try:
                decoder.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _stop(decoder)
    return 0 if finish_requested and decoder is not None and decoder.returncode == 0 else 2


class DropObserver:
    def __init__(self, node_host, window):
        host = node_host.rstrip('.').lower()
        if not (len(host) <= 253 and DNS_NAME.fullmatch(host)):
            raise ValueError('node-hostname-required')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('node-hostname-required')
        self.host, self.window = host, window
        self.cv = threading.Condition()
        self.pending, self.controls = {}, {}
        self.counts = collections.Counter()
        self.phase = 'before'
        self.ready = self.closed = self.decode_error = False
        self.loss = None
        self.proc = None

    def observe(self, row):
        signature, name = row
        signature = tuple(signature)
        with self.cv:
            if name in self.pending:
                self.pending[name] = signature
                self.cv.notify_all()
            else:
                kind = 'node' if name == self.host else 'other' if name else 'undecoded'
                self.counts[(self.phase, signature, kind)] += 1

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.observe(json.loads(line))
        except (OSError, ValueError, TypeError):
            self.decode_error = True

    def _status(self):
        for line in self.proc.stderr:
            with self.cv:
                if 'listening on droptap' in line:
                    self.ready = True
                loss = re.match(r'^(\d+) packets? dropped by kernel', line)
                if loss:
                    self.loss = int(loss[1])
                self.cv.notify_all()

    def __enter__(self):
        self.token = self.window.runtime()['runtime_token']
        if not self.token:
            raise RuntimeError('guard-token-unavailable')
        self.proc = subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--capture'],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, errors='replace', bufsize=1)
        self.readers = [threading.Thread(target=fn, daemon=True) for fn in (self._read, self._status)]
        for reader in self.readers:
            reader.start()
        with self.cv:
            self.cv.wait_for(lambda: self.ready, timeout=5)
        if not self.ready:
            self.__exit__(None,None,None)
            raise RuntimeError('droptap-unavailable')
        return self

    def control(self, label):
        if label not in ('before', 'after') or label in self.controls:
            raise ValueError('invalid-control-phase')
        before = self.window.counters()['guard_hits']
        if self.window.runtime()['runtime_token'] != self.token:
            raise RuntimeError('guard-token-changed')
        name = 'sr-drop-' + secrets.token_hex(12) + '.invalid'
        with self.cv:
            self.pending[name] = None
        send_control(name)
        with self.cv:
            self.cv.wait_for(lambda: self.pending.get(name) is not None, timeout=3)
            signature = self.pending.pop(name)
        after = self.window.counters()['guard_hits']
        if self.window.runtime()['runtime_token'] != self.token:
            raise RuntimeError('guard-token-changed')
        # Several packet-filter stages may report the kernel drop. Require
        # matching pre/post calibration and an increase in the guard counters.
        verified = bool(signature and signature[0] != 'other' and after > before)
        self.controls[label] = dict(signature=signature, counter_advanced=after>before, verified=verified)
        return verified

    def mark_fault(self):
        if not self.controls.get('before',{}).get('verified'):
            raise RuntimeError('drop-observer-control-unconfirmed')
        with self.cv:
            self.phase = 'fault'

    def __exit__(self, *args):
        if self.proc is None:
            return
        self.proc.stdin.close()
        self.proc.wait(timeout=12)
        for reader in self.readers:
            reader.join(timeout=2)
        self.proc.stdout.close()
        self.proc.stderr.close()
        self.closed = self.proc.returncode == 0 and not self.decode_error and all(not r.is_alive() for r in self.readers)

    def snapshot(self):
        start, end = (self.controls.get(key, {}) for key in ('before','after'))
        calibrated = bool(self.closed and self.loss == 0 and start.get('verified') and end.get('verified')
                          and start['signature'] == end['signature'])
        counts = {p: dict(node=0, other=0, undecoded=0) for p in PHASES}
        unclassified = 0
        with self.cv:
            for (phase, signature, kind), count in self.counts.items():
                if signature == start.get('signature'):
                    counts[phase][kind] += count
                else:
                    unclassified += count
        if not calibrated:
            result = 'insufficient-evidence'
        elif counts['fault']['node']:
            result = 'node-name-drop-observed'
        elif counts['fault']['other']:
            result = 'other-names-observed-node-not-seen'
        else:
            result = 'insufficient-evidence'
        return dict(classification=result, calibrated=calibrated, controls=self.controls.copy(),
                    kernel_dropped=self.loss, classified=counts, other_drop_signatures=unclassified)


if __name__ == '__main__':
    if sys.argv[1:] == ['--capture']:
        sys.exit(_worker())
    if sys.argv[1:] == ['--decode']:
        try:
            for drop in read_drops(sys.stdin.buffer):
                print(json.dumps(drop), flush=True)
        except (ValueError, OSError, struct.error):
            sys.exit(2)

