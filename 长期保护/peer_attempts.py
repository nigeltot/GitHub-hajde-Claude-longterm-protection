"""Read-only, bounded polling of IP sockets owned by the selected packet tunnel."""
from collections import Counter
import ipaddress
import os
import subprocess
import threading
import time


STATES = {'CLOSED', 'LISTEN', 'SYN_SENT', 'SYN_RECEIVED', 'SYN_RCVD', 'ESTABLISHED',
          'CLOSE_WAIT', 'FIN_WAIT_1', 'FIN_WAIT_2', 'CLOSING', 'LAST_ACK', 'TIME_WAIT'}
PHASES = {'before', 'before-stop', 'after-start', 'restored'}


def run(args):
    return subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=1,
                          stdin=subprocess.DEVNULL, env={'LC_ALL':'C','PATH':'/usr/bin:/usr/sbin:/bin:/sbin'})


def identity(pid):
    res = run(['/bin/ps', '-p', pid, '-o', 'uid=,lstart=,comm='])
    fields = res.stdout.strip().split(None, 6)
    if (res.returncode or len(fields) != 7 or fields[0] != str(os.getuid())
            or '/Shadowrocket.app/' not in fields[6] or not fields[6].endswith('/MacPacketTunnel')):
        return None
    return (pid, *fields[1:6])


def socket_tuple(name):
    host, delim, port = name.rpartition(':')
    if not delim or not port.isdigit():
        raise ValueError('invalid numeric socket')
    if host == '*':
        return None, int(port)
    return ipaddress.ip_address(host.strip('[]').split('%', 1)[0]), int(port)


def source_kind(src, sources):
    if src in sources:
        return 'baseline-wifi-address'
    if src is None or src.is_unspecified:
        return 'unspecified'
    if src.is_loopback:
        return 'loopback'
    if src.is_link_local:
        return 'link-local'
    return 'other'


def socket_records(text):
    fd = {}
    for line in text.splitlines():
        if line.startswith('f'):
            if fd:
                yield fd
            fd = {'fd':True}
        elif fd and line[:1] in ('P', 'n'):
            fd[line[0]] = line[1:]
        elif fd and line.startswith('TST='):
            fd['state'] = line[4:]
    if fd:
        yield fd


def parse(text, pid, peers, ports, sources):
    if [line[1:] for line in text.splitlines() if line.startswith('p')] != [pid]:
        return {'status':'process-record-missing'}
    hits = Counter()
    rows = malformed = udp_unconnected = 0
    for row in socket_records(text):
        proto = row.get('P')
        if proto not in ('TCP', 'UDP'):
            continue
        rows += 1
        name = row.get('n', '')
        if not name:
            malformed += 1
            continue
        if '->' not in name:
            if proto == 'UDP':
                udp_unconnected += 1
            continue
        try:
            local, remote = name.split('->')
            src, _ = socket_tuple(local)
            dst, port = socket_tuple(remote)
        except ValueError:
            malformed += 1
            continue
        if port not in ports or dst is None:
            continue
        match = 'known-peer' if (dst, port) in peers else 'same-port-other-address'
        state = row.get('state')
        state = 'connected-udp' if proto == 'UDP' else state if state in STATES else 'unknown-tcp-state'
        hits[(match, proto, state, source_kind(src, sources))] += 1
    status = 'partial' if malformed else 'readable' if rows else 'no-ip-socket-rows-unverified'
    return {'status':status,'ip_socket_rows':rows,'malformed':malformed,'udp_unconnected':udp_unconnected,
            'matches':[{'target':target,'proto':proto,'state':state,'source':source,'count':n}
                       for (target, proto, state, source), n in sorted(hits.items())]}


class PeerAttempts:
    def __init__(self, peers, *, interval=.4, duration=170):
        if os.getuid() == 0 or os.geteuid() != os.getuid():
            raise RuntimeError('use the login user for socket observations')
        if not .2 <= interval <= 3 or not 1 <= duration <= 300:
            raise ValueError('invalid socket observation interval')
        if not 1 <= len(peers) <= 6:
            raise ValueError('invalid peer count')
        self.peers = {(ipaddress.ip_address(dst), int(port)) for _, dst, port in peers}
        self.sources = {ipaddress.ip_address(src) for src, _, _ in peers}
        self.ports = {port for _, port in self.peers}
        if any(not 0 < p <= 65535 for p in self.ports):
            raise ValueError('invalid peer port')
        self.interval, self.duration = interval, duration
        self.condition = threading.Condition()
        self.stop = threading.Event()
        self.phase = 'before'
        self.samples = []
        self.expired = False
        self.worker = None
        self.last_process = None

    def observe(self):
        result = run(['/usr/bin/pgrep','-x','MacPacketTunnel'])
        pids = result.stdout.split()
        if result.returncode == 1 and not pids and not result.stderr:
            return {'status':'process-absent'}
        if result.returncode or len(pids) != 1 or not pids[0].isdigit():
            return {'status':'process-unavailable'}
        pid = pids[0]
        owner = identity(pid)
        if owner is None:
            return {'status':'process-identity-unverified'}
        result = run(['/usr/sbin/lsof','-nP','-a','-p',pid,'-i','-FpfPnT'])
        if identity(pid) != owner:
            return {'status':'process-changed-during-sample'}
        if result.returncode == 1 and not result.stdout and not result.stderr:
            return {'status':'no-ip-socket-rows-unverified'}
        if result.returncode or result.stderr:
            return {'status':'socket-list-unavailable'}
        obs = parse(result.stdout, pid, self.peers, self.ports, self.sources)
        obs['changed_process_since_last_read'] = self.last_process is not None and owner != self.last_process
        self.last_process = owner
        return obs

    def poll(self):
        deadline = time.monotonic() + self.duration
        while not self.stop.is_set() and time.monotonic() < deadline:
            start = time.time()
            with self.condition:
                phase = self.phase
            try:
                sample = self.observe()
            except subprocess.TimeoutExpired:
                sample = {'status':'sample-timed-out'}
            except (OSError, ValueError):
                sample = {'status':'observer-unavailable'}
            with self.condition:
                self.samples.append(dict(sample, at=start, until=time.time(), phase=phase))
                self.condition.notify_all()
            self.stop.wait(self.interval)
        with self.condition:
            self.expired = not self.stop.is_set()
            self.condition.notify_all()

    def mark(self, phase):
        if phase not in PHASES:
            raise ValueError('unknown observation phase')
        with self.condition:
            self.phase = phase

    def wait_known(self, seconds=3):
        if not 0 <= seconds <= 10:
            raise ValueError('invalid wait time')
        def seen():
            return any(s['status'] == 'readable' and any(
                m['target'] == 'known-peer' and m['state'] == 'ESTABLISHED'
                and m['source'] == 'baseline-wifi-address' for m in s['matches']) for s in self.samples)
        with self.condition:
            self.condition.wait_for(lambda: seen() or self.expired,timeout=seconds)
            return seen()

    def snapshot(self):
        with self.condition:
            return {'samples':list(self.samples),'status_counts':dict(Counter(s['status'] for s in self.samples)),
                    'period_limit_reached':self.expired}

    def __enter__(self):
        if self.worker is not None:
            raise RuntimeError('socket observer already used')
        self.worker = threading.Thread(target=self.poll, daemon=True)
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join(timeout=6)
        if self.worker.is_alive():
            raise RuntimeError('socket observer did not stop')
