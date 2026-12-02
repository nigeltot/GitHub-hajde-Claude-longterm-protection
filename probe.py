"""Non-privileged probes. Each output contains only generated names, timing and outcomes."""
import concurrent.futures
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
DEADLINE = 4.0
IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)  # Darwin netinet/in.h
PINNED = {'one.one.one.one': '1.1.1.1', 'dns.google': '8.8.8.8'}


def generated(phase, role):
    return f'srfix-{phase}-{role}-{secrets.token_hex(5)}.test.dnscheck.tools.'


# DNSServiceQueryRecord and its callback follow the macOS SDK dns_sd.h ABI.
# Use an opaque pointer for fullname: callback parameters besides error can be undefined on error.
DNSReply = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                           ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16,
                           ctypes.c_uint16, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)
DNS = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
DNS.DNSServiceQueryRecord.argtypes = (ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32,
    ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16, DNSReply, ctypes.c_void_p)
DNS.DNSServiceQueryRecord.restype = ctypes.c_int32
DNS.DNSServiceRefSockFD.argtypes = (ctypes.c_void_p,)
DNS.DNSServiceRefSockFD.restype = ctypes.c_int
DNS.DNSServiceProcessResult.argtypes = (ctypes.c_void_p,)
DNS.DNSServiceProcessResult.restype = ctypes.c_int32
DNS.DNSServiceRefDeallocate.argtypes = (ctypes.c_void_p,)
DNS.DNSServiceRefDeallocate.restype = None
RECORD_TYPES = {'A': 1, 'AAAA': 28, 'TXT': 16, 'SOA': 6}


def system_query(phase, index, record):
    name = generated(phase, f'sys{index}')
    query_name = name.encode('ascii')
    rrtype = RECORD_TYPES[record]
    handle = ctypes.c_void_p()
    result = dict(name=name, record=record, start=time.time(), attempted=False, answer='unobserved')

    @DNSReply
    def reply(ref, flags, iface, error, fullname, kind, rrclass, length, data, ttl, context):
        if error == -65554:
            result['answer'] = 'negative'  # kDNSServiceErr_NoSuchRecord
        elif error:
            result['callback_rc'] = error
        elif (flags & 2 and kind == rrtype and rrclass == 1 and fullname
              and ctypes.string_at(fullname).lower() == query_name.lower()):
            result['answer'] = 'record'  # kDNSServiceFlagsAdd

    rc = DNS.DNSServiceQueryRecord(ctypes.byref(handle), 0, 0, query_name, rrtype, 1, reply, None)
    result['submit_rc'] = rc
    if rc == 0 and handle.value:
        result['attempted'] = True
        result['accepted_at'] = time.time()
        try:
            fd = DNS.DNSServiceRefSockFD(handle)
            if fd < 0:
                result['reader_error'] = 'invalid-fd'
            deadline = time.monotonic() + DEADLINE
            while fd >= 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    break
                process_rc = DNS.DNSServiceProcessResult(handle)
                if process_rc:
                    result['process_rc'] = process_rc
                    break
        except (OSError, ValueError) as exc:
            result['reader_error'] = type(exc).__name__
        finally:
            DNS.DNSServiceRefDeallocate(handle)
    result['end'] = time.time()
    return result


def bound_timeout(sock, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('DNS probe deadline')
    sock.settimeout(remaining)


def read_exact(sock, length, deadline):
    data = bytearray()
    while len(data) < length:
        bound_timeout(sock, deadline)
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


def direct(phase, protocol, address, *, local_control=False):
    name = ('sr-guard-'+secrets.token_hex(12)+'.invalid.' if local_control else generated(phase, 'direct' + protocol))
    start = time.time()
    deadline = time.monotonic() + (1.2 if local_control else DEADLINE)
    result = dict(name=name, protocol=protocol, transport_family=4, start=start, responded=False, attempted=False)
    try:
        address = str(ipaddress.IPv4Address(address))
        tid = secrets.randbelow(65536)
        q = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.rstrip('.').split('.'))
        q += b'\x00' + struct.pack('!HH', 1, 1)
        request = struct.pack('!HHHHHH', tid, 0x100, 1, 0, 0, 0) + q
        kind = socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, kind) as s:
            bound_timeout(s, deadline)
            s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en0'))
            if local_control:
                s.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
            result['attempted'] = True
            s.connect((address, 53))
            bound_timeout(s, deadline)
            if protocol == 'udp':
                s.sendall(request)
                bound_timeout(s, deadline)
                response = s.recv(4096)
            else:
                s.sendall(struct.pack('!H', len(request)) + request)
                response_size = struct.unpack('!H', read_exact(s, 2, deadline))[0]
                response = read_exact(s, response_size, deadline)
        if len(response) >= 12 + len(q):
            rtid, flags, count = struct.unpack('!HHH', response[:6])
            result['responded'] = rtid == tid and bool(flags & 0x8000) and count == 1 and response[12:12 + len(q)].lower() == q.lower()
            if result['responded']:
                result['rcode'] = flags & 15
    except (OSError, ValueError, EOFError, struct.error) as e:
        result['error'] = type(e).__name__
        if local_control:
            result['errno'] = e.errno if isinstance(e,OSError) else None
    result['end'] = time.time()
    return result


def local_stdout(argv):
    try:
        p = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                           text=True, timeout=2)
        return p.stdout if p.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def route_context(address):
    # Both commands read OS state. The route lookup sends no network queries.
    vpn = local_stdout(['/usr/sbin/scutil', '--nc', 'status', 'Shadowrocket'])
    tunnel_names = set(re.findall(r'^\s*InterfaceName\s*:\s*(utun\d+)\s*$', vpn, re.M))
    route = local_stdout(['/sbin/route', '-n', 'get', '-inet', address])
    match = re.search(r'^\s*interface:\s*(\w+)\s*$', route, re.M)
    interface = match.group(1) if match else None
    return dict(route_if=interface, route_via_shadowrocket=bool(
        vpn.splitlines()[:1] == ['Connected'] and len(tunnel_names) == 1 and interface in tunnel_names))


def https(host, healthy_control=False):
    start = time.time()
    connect,maximum=(8,12) if healthy_control else (4,5)
    timing=('namelookup','connect','appconnect','starttransfer','total')
    fmt='%{http_code}|%{remote_ip}|'+'|'.join('%{time_'+k+'}' for k in timing)
    address = PINNED[host]
    if not ipaddress.IPv4Address(address).is_global:
        raise ValueError('HTTPS control must use a public IPv4 endpoint')
    # Request only the public homepage, with certificate verification and no DNS lookup.
    # Each curl has a fresh TCP/TLS connection. Never follow redirects to unpinned targets.
    result = dict(host=host, start=start, attempted=False, pinned=True, pin_ok=False, **route_context(address))
    try:
        result['attempted'] = True
        p = subprocess.run(['/usr/bin/curl', '-q', '--noproxy', '*', '--proto', '=https', '--http1.1',
                            '--resolve', f'{host}:443:{address}', '--connect-timeout', str(connect), '--max-time', str(maximum),
                            '-s', '-o', '/dev/null', '-w', fmt, f'https://{host}/'],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=maximum+1)
        values=p.stdout.strip().split('|')
        code,remote=(values+['',''])[:2]
        if len(values)==2+len(timing) and all(re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,6}',v) for v in values[2:]):
            result['timings_ms']={name:round(float(v)*1000) for name,v in zip(timing,values[2:])}
        result.update(rc=p.returncode, http=code, pin_ok=remote == address)
    except (OSError, subprocess.TimeoutExpired) as e:
        result['error'] = type(e).__name__
    result['end'] = time.time()
    return result


def main():
    healthy_control=len(sys.argv)==3 and sys.argv[2]=='--healthy'
    if (len(sys.argv)!=2 and not healthy_control) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,24}', sys.argv[1]):
        sys.exit('Expected one phase name (lowercase letters, digits and hyphens).')
    phase = sys.argv[1]
    target = ROOT / f'result-{phase}.json'
    if target.exists():
        sys.exit('Phase already recorded. Choose a unique phase.')
    addresses = json.loads((ROOT / 'baseline.json').read_text()).get('wifi_dns', [])
    if isinstance(addresses, str):
        addresses = [addresses]
    address = None
    for candidate in addresses:
        try:
            address = str(ipaddress.IPv4Address(candidate))
            break
        except (ipaddress.AddressValueError, TypeError):
            continue
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        queries = [pool.submit(system_query,phase,i,rr) for i,rr in enumerate(('A','AAAA','TXT','SOA')*2)]
        forced = [pool.submit(direct,phase,proto,address) for proto in ('udp','tcp')] if address else []
        pages = [pool.submit(https,h,healthy_control) for h in PINNED]
        result = dict(phase=phase,start=start,system=[f.result() for f in queries],
                      direct=[f.result() for f in forced],https=[f.result() for f in pages],end=time.time())
    if not address:
        result['direct_skip'] = 'No IPv4 Wi-Fi resolver in baseline'
    with tempfile.NamedTemporaryFile('w',dir=ROOT,prefix='.probe-',delete=False) as tmp:
        json.dump(result,tmp)
        tmpname = tmp.name
    try:
        os.link(tmpname,target)
    finally:
        os.unlink(tmpname)
    print(f'{phase}: results saved',flush=True)


if __name__ == '__main__':
    main()
