"""Live DNS observation. Save only marked probe names, interface and packet timestamps."""
import json
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parent
HEADER = re.compile(r'^(\d+\.\d+)\s+\(([^,()]+),\s*out\)\s+IP6?\s+\S+\s+>\s+\S+\.53:')
MARKER = re.compile(r'\b(srfix-[a-z0-9-]+)\.test\.dnscheck\.tools\.', re.I)


def parse_observation(line):
    header = HEADER.match(line)
    token = MARKER.search(line) if header else None
    if token:
        return header[1], header[2], token[1].lower()
    return None


class Capture:
    def __init__(self, *, packet_filter='dst port 53', line_observer=None):
        self.packet_filter = packet_filter
        self.line_observer = line_observer
        self.process = self.reader = self.pulser = self.log = None
        self.problem = None
        self.start_token = self.end_token = None
        self.controls = {}
        self.condition = threading.Condition()
        self.stopping = threading.Event()
        self.health = {}

    def start(self):
        self.log = (ROOT/'capture-status.txt').open('x')
        self.process = subprocess.Popen(
            ['/usr/bin/sudo', '-n', '/usr/sbin/tcpdump', '-p', '-i', 'pktap,all', '-k', 'ID',
             '-s', '512', '-nn', '-tt', '-l', self.packet_filter],
            stdout=subprocess.PIPE, stderr=self.log, text=True, errors='replace', bufsize=1)
        self.reader = threading.Thread(target=self.consume, daemon=True)
        self.reader.start()
        deadline = time.monotonic()+6
        while time.monotonic() < deadline and self.process.poll() is None and not self.problem:
            if 'listening on pktap,all' in (ROOT/'capture-status.txt').read_text():
                self.start_token = self.control('start')
                self.pulser = threading.Thread(target=self.pulse, daemon=True)
                self.pulser.start()
                return
            time.sleep(.1)
        raise RuntimeError('抓包进程未就绪，未开始试验')

    def consume(self):
        try:
            with (ROOT/'observations.tsv').open('x', buffering=1) as out:
                for line in self.process.stdout:
                    if self.line_observer is not None:
                        self.line_observer(line)
                    row = parse_observation(line)
                    if not row:
                        continue
                    timestamp, interface, token = row
                    print(timestamp, interface, token, sep='\t', file=out)
                    if interface == 'lo0' and token.startswith('srfix-control-'):
                        with self.condition:
                            if token in self.controls:
                                self.controls[token]['received'] = float(timestamp)
                                self.condition.notify_all()
        except Exception as exc:
            self.problem = 'reader-' + type(exc).__name__
        finally:
            if not self.stopping.is_set() and not self.problem:
                self.problem = 'reader-ended-early'
            with self.condition:
                self.condition.notify_all()

    def control(self, label='manual'):
        """Send a unique loopback UDP query and wait for its decoded outbound marker."""
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,24}', label):
            raise ValueError('Invalid control label')
        if self.process is None or self.process.poll() is not None or self.problem:
            raise RuntimeError('抓包或回环对照不可用')
        token = 'srfix-control-' + label + '-' + secrets.token_hex(5)
        labels = (token + '.test.dnscheck.tools').split('.')
        packet = struct.pack('!HHHHHH', secrets.randbelow(65536), 256, 1, 0, 0, 0)
        packet += b''.join(bytes([len(s)])+s.encode('ascii') for s in labels) + b'\0' + struct.pack('!HH', 16, 1)
        with self.condition:
            self.controls[token] = {'label': label, 'received': None}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet, ('127.0.0.1', 53))
        with self.condition:
            self.condition.wait_for(lambda: self.controls[token]['received'] is not None or self.problem,
                                    timeout=1.5)
            if self.controls[token]['received'] is None:
                raise RuntimeError('本地抓包对照未被观察到')
        return token

    def pulse(self):
        while not self.stopping.wait(1.0):
            try:
                self.control('periodic')
            except (RuntimeError, OSError):
                self.problem = self.problem or 'periodic-control-missing'
                return

    def stop(self):
        """Stop the capture even if controls fail. Save/read health separately from system restoration."""
        self.stopping.set()
        if self.pulser:
            self.pulser.join(timeout=2)
        if self.process and self.process.poll() is None:
            try:
                self.end_token = self.control('end')
            except (RuntimeError, OSError):
                self.problem = self.problem or 'end-control-missing'
            for sig in (signal.SIGINT, signal.SIGTERM):
                if self.process.poll() is not None:
                    break
                self.process.send_signal(sig)
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
            if self.process.poll() is None:
                raise RuntimeError('抓包进程未停止，请在本终端按 Ctrl+C')
        if self.reader:
            self.reader.join(timeout=2)
        if self.log:
            self.log.close()
        status_path = ROOT/'capture-status.txt'
        status = status_path.read_text() if status_path.exists() else ''
        drop = re.search(r'^(\d+) packets? dropped by kernel\s*$', status, re.M)
        drop_count = int(drop[1]) if drop else None
        with self.condition:
            control_times = sorted(c['received'] for c in self.controls.values() if c['received'] is not None)
            pulses = [c for c in self.controls.values() if c['label'] == 'periodic']
            received = sum(c['received'] is not None for c in pulses)
            all_received = all(c['received'] is not None for c in self.controls.values())
        reader_finished = bool(self.reader and not self.reader.is_alive())
        self.health = dict(
            healthy=bool(not self.problem and self.start_token and self.end_token and
                         pulses and all_received and reader_finished and drop_count == 0),
            kernel_dropped=drop_count, start_control=bool(self.start_token), end_control=bool(self.end_token),
            periodic_sent=len(pulses), periodic_seen=received, reader_finished=reader_finished,
            control_times=control_times, problem=self.problem)
        with (ROOT/'capture-health.json').open('x') as out:
            json.dump(self.health, out)
        return self.health
