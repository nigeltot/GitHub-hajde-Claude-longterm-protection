"""A loopback-only DNS answer for one recently verified VPN peer; no upstream."""
import collections
import ipaddress
import math
import re
import socket
import struct
import threading
import time


DNS = struct.Struct('!HHHHHH')
LOOPBACK = '127.0.0.1'
MAX_MESSAGE = 4096
LABEL = re.compile(rb'[A-Za-z0-9](?:[-A-Za-z0-9]{0,61}[A-Za-z0-9])?')


def parse_question(packet, additional):
    labels = []
    pos = DNS.size
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length > 63 or pos + length > len(packet) or pos + length - DNS.size >= 255:
            raise ValueError('bad DNS labels')
        labels.append(packet[pos:pos+length].lower())
        pos += length
    else:
        raise ValueError('incomplete DNS name')
    if pos + 4 > len(packet):
        raise ValueError('incomplete DNS question')
    kind, family = struct.unpack_from('!HH', packet, pos)
    end = pos + 4
    opt = b''
    if additional:
        if len(packet) < end + 11 or packet[end] != 0:
            raise ValueError('bad additional record')
        opt_kind, size, flags, length = struct.unpack_from('!HHIH', packet, end+1)
        if opt_kind != 41 or (flags >> 16) & 255 or len(packet) != end + 11 + length:
            raise ValueError('unsupported additional record')
        opt = b'\0' + struct.pack('!HHIH',41,min(1232,max(size,512)),0,0)
    elif len(packet) != end:
        raise ValueError('unexpected trailing record')
    return tuple(labels),kind,family,packet[DNS.size:end],opt


def recv_exact(conn, size, deadline):
    buf = bytearray()
    while len(buf) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return b''
        conn.settimeout(remaining)
        chunk = conn.recv(size - len(buf))
        if not chunk:
            return b''
        buf.extend(chunk)
    return bytes(buf)


class NodeResolver:
    """The caller supplies the IP and timestamp of a confirmed live upstream socket.

    A persisted observation must retain its original observed_at on restart.
    The result naturally expires, even if the wall clock moves backwards.
    """
    def __init__(self,node_host,peer_ipv4,*,observed_at=None,max_age=240,ttl=8,port=0,prebound=None):
        host = node_host[:-1] if node_host.endswith('.') else node_host
        self.labels = tuple(part.lower() for part in host.encode('ascii').split(b'.'))
        if not 1 < len(self.labels) or len(host) > 253 or not all(LABEL.fullmatch(x) for x in self.labels):
            raise ValueError('invalid node hostname')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('node hostname required')
        address = ipaddress.IPv4Address(peer_ipv4)
        if not address.is_global or address.is_multicast or address.is_reserved:
            raise ValueError('public IPv4 unicast required')
        if not (type(ttl) is int and 1 <= ttl <= 60 and type(max_age) is int and 1 <= max_age <= 86400):
            raise ValueError('invalid cache bounds')
        now = time.time()
        if observed_at is None:
            observed_at = now
        if not math.isfinite(observed_at) or observed_at > now or observed_at < 0:
            raise ValueError('invalid verified socket timestamp')
        self.packed = address.packed
        self.expires = observed_at + max_age
        self.monotonic_end = time.monotonic() + max(0,self.expires - now)
        self.ttl = ttl
        self.lock = threading.Lock()
        self.phase = 'before'
        self.counts = {'before':collections.Counter(),'fault':collections.Counter()}
        self._init_listener(port,prebound)

    def _init_listener(self,port,prebound):
        if type(port) is not int or (port != 0 and not 1024 <= port <= 65535):
            raise ValueError('unprivileged loopback port required')
        self.port = port
        self.prebound = prebound
        self.stop = threading.Event()
        self.udp = self.tcp = None
        self.workers = []

    def remaining(self):
        return max(0,min(self.expires-time.time(),self.monotonic_end-time.monotonic()))

    def mark_fault(self):
        with self.lock:
            self.phase = 'fault'

    def snapshot(self):
        with self.lock:
            return {'counts':{phase:dict(items) for phase,items in self.counts.items()},
                    'expired':self.remaining() <= 0,'remaining_s':int(self.remaining()),
                    'upstream_requests':0}

    def count(self,proto,kind):
        with self.lock:
            self.counts[self.phase][proto+'_'+kind] += 1

    def answer(self, packet, proto):
        if len(packet) < DNS.size:
            self.count(proto,'malformed')
            return b''
        ident,flags,qd,an,ns,ar = DNS.unpack_from(packet)
        if flags & 0x8000:
            self.count(proto,'unexpected_response')
            return b''
        response_flags = 0x8000 | (flags & 0x0100)
        try:
            if len(packet)>MAX_MESSAGE or (flags & 0x7e40) or (qd,an,ns)!=(1,0,0) or ar>1:
                raise ValueError('unsupported question')
            labels,kind,family,question,opt = parse_question(packet,ar)
        except ValueError:
            self.count(proto,'malformed')
            return DNS.pack(ident,response_flags|1,0,0,0,0)
        answer = b''
        remaining = self.remaining()
        if labels != self.labels or family != 1:
            code, category = 5, 'refused_other'
        elif remaining <= 0:
            code, category = 2, 'expired'
        elif kind == 1:
            code, category = 0, 'a_answer'
            response_flags |= 0x0400
            ttl = min(self.ttl,int(remaining))
            answer = b'\xc0\x0c' + struct.pack('!HHIH',1,1,ttl,4) + self.packed
        elif kind == 28:
            code, category = 0, 'aaaa_nodata'
            response_flags |= 0x0400
        else:
            code, category = 5, 'refused_type'
        self.count(proto,category)
        return DNS.pack(ident,response_flags|code,1,int(bool(answer)),0,int(bool(opt)))+question+answer+opt

    def serve_udp(self):
        while not self.stop.is_set():
            try:
                packet, peer = self.udp.recvfrom(MAX_MESSAGE+1)
                if ipaddress.IPv4Address(peer[0]).is_loopback:
                    reply = self.answer(packet,'udp')
                    if reply:
                        self.udp.sendto(reply, peer)
            except socket.timeout:
                pass
            except OSError:
                if not self.stop.is_set():
                    self.count('udp','io_error')
                break

    def serve_tcp(self):
        while not self.stop.is_set():
            try:
                conn, peer = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self.stop.is_set():
                    self.count('tcp','accept_error')
                break
            with conn:
                if not ipaddress.IPv4Address(peer[0]).is_loopback:
                    continue
                deadline = time.monotonic()+1.5
                try:
                    for _ in range(8):
                        header = recv_exact(conn,2,deadline)
                        if not header:
                            break
                        size = int.from_bytes(header,'big')
                        if not DNS.size <= size <= MAX_MESSAGE:
                            self.count('tcp','malformed')
                            break
                        packet = recv_exact(conn,size,deadline)
                        if not packet:
                            break
                        reply = self.answer(packet,'tcp')
                        if reply:
                            conn.sendall(len(reply).to_bytes(2,'big')+reply)
                except OSError:
                    pass

    def _bind(self):
        requested = self.port
        for attempt in range(8):
            self.udp = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            try:
                self.tcp = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                self.udp.bind((LOOPBACK,requested))
                self.port = self.udp.getsockname()[1]
                self.tcp.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                self.tcp.bind((LOOPBACK,self.port))
                self.tcp.listen(8)
                break
            except OSError:
                self.udp.close()
                if self.tcp:
                    self.tcp.close()
                self.udp=self.tcp=None
                if requested or attempt==7:
                    raise

    def __enter__(self):
        if self.udp is not None or self.stop.is_set():
            raise RuntimeError('resolver already used')
        try:
            if self.prebound is None:
                self._bind()
            else:
                udp,tcp=self.prebound
                address=udp.getsockname()
                if (self.port not in (0,address[1]) or address!=tcp.getsockname() or address[0]!=LOOPBACK
                        or udp.family!=socket.AF_INET or tcp.family!=socket.AF_INET
                        or udp.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_DGRAM
                        or tcp.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM):
                    raise RuntimeError('invalid-prebound-loopback-sockets')
                self.udp=udp.dup()
                self.tcp=tcp.dup()
                self.tcp.listen(8)
                self.port=address[1]
            self.udp.settimeout(.15)
            self.tcp.settimeout(.15)
            for handler in (self.serve_udp,self.serve_tcp,self.serve_tcp):
                worker = threading.Thread(target=handler,daemon=True)
                worker.start()
                self.workers.append(worker)
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*_):
        self.stop.set()
        for sock in (self.udp,self.tcp):
            if sock:
                sock.close()
        for worker in self.workers:
            worker.join(timeout=3)
        if any(worker.is_alive() for worker in self.workers):
            raise RuntimeError('node DNS worker did not stop')
