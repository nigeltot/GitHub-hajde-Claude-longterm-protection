"""Observe Darwin routing messages without writing to the routing socket.

The RTM v5 layout is defined by the system SDK's net/route.h. All recorded
destination and gateway identifiers are keyed with a fresh per-run secret.
"""
import collections
import datetime
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time


HEADER = struct.Struct('=HBBH2xiiiii')
ADDRESS_OFFSET = 92
TYPES = {1: 'add', 2: 'delete', 3: 'change', 4: 'get'}
HOST, SCOPED = 0x4, 0x1000000

LOG_PREDICATE = (
    '(process == "MacPacketTunnel" AND eventMessage CONTAINS[c] "IPv4 routes are invalid" '
    'AND eventMessage CONTAINS[c] "Destination address is loopback") OR '
    '(process == "nesessionmanager" AND eventMessage CONTAINS[c] "failed to add an IPv4 route")'
)


def collect_route_logs(start_unix, end_unix, timeout=12):
    """Count two specific system log events in [start_unix, end_unix)."""
    result = dict(start_unix=start_unix, end_unix=end_unix, ok=False, error=None,
                  counts=None, first_unix={}, last_unix={})
    if not (math.isfinite(start_unix) and math.isfinite(end_unix) and start_unix < end_unix):
        return dict(result, error='invalid-window')
    # log show accepts integer epoch seconds. Query an encompassing interval,
    # then enforce exact microsecond boundaries on the parsed events locally.
    args = ['/usr/bin/log', 'show', '--style', 'ndjson', '--info', '--debug',
            '--start', '@' + str(math.floor(start_unix)), '--end', '@' + str(math.ceil(end_unix)),
            '--predicate', LOG_PREDICATE]
    try:
        query = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return dict(result, error='timeout')
    except OSError as exc:
        return dict(result, error='os-error', os_errno=exc.errno)
    if query.returncode:
        return dict(result, error='log-show-failed', returncode=query.returncode)
    counts = {'loopback_ipv4_invalid': 0, 'failed_add_ipv4_route': 0}
    first, last = {}, {}
    completed = False
    records = 0
    for line in query.stdout.splitlines():
        try:
            row = json.loads(line)
            if row.get('finished') == 1:
                completed = row['count'] == records
                continue
            records += 1
            when = datetime.datetime.strptime(row['timestamp'], '%Y-%m-%d %H:%M:%S.%f%z').timestamp()
            if not start_unix <= when < end_unix:
                continue
            process = os.path.basename(row['processImagePath'])
            message = row['eventMessage'].lower()
        except (AttributeError, KeyError, TypeError, ValueError):
            return dict(result, error='unreadable-log-output')
        if (process == 'MacPacketTunnel' and 'ipv4 routes are invalid' in message
                and 'destination address is loopback' in message):
            key = 'loopback_ipv4_invalid'
        elif process == 'nesessionmanager' and 'failed to add an ipv4 route' in message:
            key = 'failed_add_ipv4_route'
        else:
            continue
        counts[key] += 1
        first[key] = min(when, first.get(key, when))
        last[key] = max(when, last.get(key, when))
    if not completed:
        return dict(result, error='incomplete-log-output')
    return dict(result, ok=True, counts=counts, first_unix=first, last_unix=last)


def parse_ipv4(message):
    if len(message) < 4 or message[3] not in TYPES:
        return None
    if len(message) < ADDRESS_OFFSET:
        raise ValueError('short-rtm')
    size, version, kind, index, flags, bits, pid, seq, error = HEADER.unpack_from(message)
    if size != len(message) or version != 5:
        raise ValueError('unexpected-rtm-layout')
    addresses = {}
    offset = ADDRESS_OFFSET
    for i in range(8):
        if bits & (1 << i):
            if offset >= size:
                raise ValueError('missing-sockaddr')
            length = message[offset]
            if offset + length > size:
                raise ValueError('short-sockaddr')
            addresses[i] = message[offset:offset + length]
            offset += ((length + 3) & ~3) if length else 4
    destination = addresses.get(0, b'')
    if len(destination) < 8 or destination[1] != socket.AF_INET:
        return None
    dst = ipaddress.IPv4Address(destination[4:8])
    prefix = 32 if flags & HOST else None
    if prefix is None and 2 in addresses:
        mask = int.from_bytes(addresses[2][4:8].ljust(4, b'\0'), 'big')
        inverted = (~mask) & 0xffffffff
        if inverted & (inverted + 1) == 0:
            prefix = bin(mask).count('1')
    gw = addresses.get(1, b'')
    gateway = 'unspecified'
    if len(gw) >= 2 and gw[1] == 18:
        gateway = 'link'
    elif len(gw) >= 8 and gw[1] == socket.AF_INET:
        gateway = ipaddress.IPv4Address(gw[4:8])
    ifp = addresses.get(4, b'')
    if not index and len(ifp) >= 4 and ifp[1] == 18:
        index = int.from_bytes(ifp[2:4], sys.byteorder)
    return kind, dst, prefix, gateway, index, flags, pid, seq, error


def ifname(index):
    try:
        return socket.if_indextoname(index) if index else 'unspecified'
    except OSError:
        return 'gone'


def private_interface(name):
    if re.fullmatch(r'(en|utun|lo)[0-9]+', name) or name in ('unspecified', 'gone'):
        return name
    return 'other'


def netstat_address(text):
    if text == 'default':
        return ipaddress.IPv4Address(0), 0
    address, sep, mask = text.partition('/')
    parts = address.split('.')
    if len(parts) > 4 or not all(p.isdecimal() for p in parts):
        raise ValueError('invalid-netstat-route')
    ipv4 = ipaddress.IPv4Address('.'.join(parts + ['0'] * (4-len(parts))))
    prefix = int(mask) if sep else len(parts)*8
    if not 0 <= prefix <= 32:
        raise ValueError('invalid-prefix')
    return ipv4, prefix


class RouteTrace:
    def __init__(self, peers):
        self.peers = {ipaddress.ip_address(dest) for _, dest, _ in peers}
        self.secret = os.urandom(32)
        self.events = collections.deque(maxlen=4096)
        self.counts = collections.Counter()
        self.tables = []
        self.phase = 'before'
        self.health = {'start_control':False,'end_control':False}
        self.condition = threading.Condition()
        self.stop = threading.Event()
        self.gets = collections.deque(maxlen=64)
        self.processes = {}
        self.sock = self.worker = None

    def key(self, address):
        return hmac.new(self.secret, address.packed, hashlib.sha256).hexdigest()[:16]

    def classify(self, dst, prefix):
        if dst in self.peers:
            return 'known-peer'
        if prefix == 0 and int(dst) == 0:
            return 'default'
        if prefix == 1 and int(dst) in (0, 2**31):
            return 'half-default'
        if dst.is_loopback:
            return 'loopback'
        if dst.is_link_local:
            return 'link-local'
        if dst.is_multicast:
            return 'multicast'
        return 'private' if dst.is_private else 'public'

    def read_events(self):
        while not self.stop.is_set():
            try:
                msg = self.sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self.stop.is_set():
                    with self.condition:
                        self.health['socket_error'] = exc.errno
                break
            now = time.time()
            try:
                parsed = parse_ipv4(msg)
            except ValueError:
                with self.condition:
                    self.counts['invalid_messages'] += 1
                continue
            if not parsed:
                continue
            kind, dst, prefix, gateway, index, flags, pid, seq, error = parsed
            with self.condition:
                if kind == 4:
                    if dst in (ipaddress.IPv4Address('127.0.0.1'), ipaddress.IPv4Address('192.0.2.1')):
                        self.gets.append((pid, dst, error))
                        self.condition.notify_all()
                    continue
                self.counts[TYPES[kind]] += 1
                if len(self.events) == self.events.maxlen:
                    self.counts['discarded_old_events'] += 1
                self.events.append({
                    'at':now,'phase':self.phase,'op':TYPES[kind],'errno':error,
                    'error_name':errno.errorcode.get(error,'other') if error else 'OK',
                    'destination':self.classify(dst,prefix),'dst_id':self.key(dst),
                    'prefix':prefix,'iface':private_interface(ifname(index)),
                    'gateway_id':self.key(gateway) if isinstance(gateway,ipaddress.IPv4Address) else gateway,
                    'host':bool(flags & HOST),'scoped':bool(flags & SCOPED),'flags':flags,
                    'sender_pid':pid,'seq':seq,
                })

    def control(self, missing=False):
        # A scoped numeric GET asks the local kernel only. Darwin's route(8)
        # can exit zero on a failed GET, so use the observed kernel errno.
        dst = ipaddress.IPv4Address('192.0.2.1' if missing else '127.0.0.1')
        args = ['/sbin/route', '-n', 'get', '-inet']
        if missing:
            args.extend(['-ifscope', 'lo0'])
        p = subprocess.Popen([*args, str(dst)],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            return False
        with self.condition:
            expected = errno.ESRCH if missing else 0
            return self.condition.wait_for(lambda: (p.pid, dst, expected) in self.gets, timeout=2)

    def mark(self, phase):
        with self.condition:
            self.phase = phase
        # Take a protected baseline before stopping the VPN and a second table
        # during impairment. Tokens correlate the same route within this run.
        query = subprocess.run(['/usr/sbin/netstat','-rn','-f','inet','-W'],capture_output=True,text=True,timeout=3)
        routes = []
        for line in query.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                dst,prefix = netstat_address(parts[0])
            except ValueError:
                continue
            try:
                gw = self.key(ipaddress.IPv4Address(parts[1]))
            except ValueError:
                gw = 'link'
            routes.append(dict(destination=self.classify(dst,prefix),dst_id=self.key(dst),
                               prefix=prefix,gateway_id=gw,iface=private_interface(parts[3]),flags=parts[2]))
        rows = subprocess.run(['/bin/ps','-axo','pid=,comm='],capture_output=True,text=True,errors='replace',timeout=3)
        with self.condition:
            for line in rows.stdout.splitlines():
                parts = line.strip().split(None,1)
                if len(parts)==2 and os.path.basename(parts[1]) in ('configd','nesessionmanager','MacPacketTunnel','neagent'):
                    self.processes[int(parts[0])] = os.path.basename(parts[1])
            self.tables.append({'at':time.time(),'phase':phase,'ok':query.returncode==0 and bool(routes),'routes':routes})

    def start(self):
        self.sock = socket.socket(socket.AF_ROUTE,socket.SOCK_RAW,0)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,256*1024)
            self.sock.settimeout(.25)
            self.worker = threading.Thread(target=self.read_events,daemon=True)
            self.worker.start()
            self.health['start_control'] = self.control()
            if not self.health['start_control']:
                raise RuntimeError('route-socket-control-not-observed')
            self.health['start_missing_route_esrch'] = self.control(missing=True)
            self.mark('before')
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.sock is None:
            return
        try:
            if self.health['start_control'] and self.worker and self.worker.is_alive():
                self.health['end_control'] = self.control()
                self.health['end_missing_route_esrch'] = self.control(missing=True)
        finally:
            self.stop.set()
            if self.worker and self.worker.is_alive():
                self.worker.join(timeout=1)
            self.sock.close()
            self.sock = None

    def snapshot(self):
        with self.condition:
            events=[dict(row,sender=self.processes.get(row['sender_pid'],'other' if row['sender_pid'] else 'kernel'))
                    for row in self.events]
            return dict(health=dict(self.health),counts=dict(self.counts),tables=list(self.tables),events=events)

    __enter__ = start

    def __exit__(self, typ, value, tb):
        self.close()
