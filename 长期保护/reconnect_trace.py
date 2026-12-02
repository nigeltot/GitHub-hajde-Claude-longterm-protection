"""Summarize local tunnel diagnostics without saving peer addresses or raw packets."""
from collections import Counter
import ipaddress
import re
import subprocess
import threading
import time


PACKET = re.compile(
    r'^([0-9]+\.[0-9]+)\s+\(en0,\s*(in|out)\)\s+IP6?\s+'
    r'(\S+)\.(\d+)\s+>\s+(\S+)\.(\d+):\s+(.*)$'
)


class TransportTrace:
    def __init__(self, peers, node_host=None):
        self.peers = {
            (str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)), int(port))
            for src, dst, port in peers
        }
        if not 1 <= len(self.peers) <= 6 or any(not 0 < p <= 65535 or p in (53, 853)
                                                for _, _, p in self.peers):
            raise ValueError('invalid trace peers')
        predicates = [
            f'((src host {src} and dst host {dst} and dst port {port}) or '
            f'(src host {dst} and dst host {src} and src port {port}))'
            for src, dst, port in sorted(self.peers)
        ]
        self.filter = '(dst port 53) or (tcp and (' + ' or '.join(predicates) + '))'
        self.lock = threading.Lock()
        self.events = Counter()
        self.node_query = None
        if node_host and re.fullmatch(r'[A-Za-z0-9.-]+', node_host) and '.' in node_host:
            self.node_query = re.compile(
                r'\b(?:A|AAAA|HTTPS|SVCB|CNAME|ANY|TYPE[0-9]+)\?\s+'
                + re.escape(node_host.rstrip('.')) + r'\.(?=\s|$)', re.I)

    def observe(self, line):
        match = PACKET.match(line)
        if not match:
            return
        stamp, direction, src, src_port, dst, dst_port, detail = match.groups()
        if direction == 'out' and dst_port == '53':
            with self.lock:
                self.events[(int(float(stamp)), direction, 'wifi-port53')] += 1
                if self.node_query is not None and self.node_query.search(detail):
                    self.events[(int(float(stamp)), direction, 'node-dns-query')] += 1
            return
        pair = (src, dst, int(dst_port)) if direction == 'out' else (dst, src, int(src_port))
        if pair not in self.peers:
            return
        flag = re.search(r'\bFlags \[([^\]]*)\]', detail)
        length = re.search(r'\blength (\d+)\s*$', detail)
        category = 'tcp'
        if flag and 'R' in flag[1]:
            category = 'reset'
        elif flag and 'S' in flag[1]:
            category = 'syn-ack' if '.' in flag[1] else 'syn'
        elif length and int(length[1]) > 0:
            category = 'data'
        with self.lock:
            self.events[(int(float(stamp)), direction, category)] += 1

    def summarize(self, boundary=None):
        with self.lock:
            counts = Counter()
            for (stamp, direction, category), count in self.events.items():
                phase = 'before' if boundary is None or stamp < int(boundary) else 'after'
                counts[(phase, direction + '-' + category)] += count
        return {phase: {kind: value for (name, kind), value in counts.items() if name == phase}
                for phase in ('before', 'after')}


def network_snapshot(endpoint, connection, peers):
    try:
        live = endpoint.outer_peers()
        established = len(live)
        remembered = set(live).intersection(peers)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        established = None
        remembered = set()
    paths = Counter()
    for _, dst, _ in peers:
        name = connection.interface_for(str(dst))
        paths['wifi' if name == 'en0' else 'tunnel' if name and name.startswith('utun')
              else 'other' if name else 'missing'] += 1
    return {'at': time.time(), 'established_count': established,
            'known_peer_established_count': len(remembered), 'routes_for_known_peers': dict(paths)}
