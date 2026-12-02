"""Bounded read-only connectivity probes for the supported Shadowrocket Wi-Fi setup.

The public probe targets receive unauthenticated TLS connections. JSON exposes
outcomes and interface names, never resolver answers or proxy addresses.
"""
import concurrent.futures
import ctypes
import ipaddress
import json
import os
import plistlib
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

TARGETS = {'one.one.one.one': '1.1.1.1', 'dns.google': '8.8.8.8'}
CLEAN_ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}


class Unsupported(Exception):
    pass


def command(args, timeout=3):
    try:
        result = subprocess.run(args, env=CLEAN_ENV, cwd='/', stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def interface_for(address):
    family = '-inet6' if ':' in address else '-inet'
    route = command(['/sbin/route', '-n', 'get', family, address]) or ''
    match = re.search(r'^\s*interface:\s*([a-z]+[0-9]+)\s*$', route, re.M)
    return match[1] if match else None


def proxy_summary(text):
    if text is None or '<dictionary> {' not in text:
        raise Unsupported('proxy-settings-unreadable')
    scalars = dict(re.findall(r'^  (\w+) : (.*?)\s*$', text, re.M))
    for key in ('ProxyAutoConfigEnable', 'ProxyAutoDiscoveryEnable', 'HTTPSEnable', 'SOCKSEnable'):
        if scalars.get(key, '0') not in ('0', '1'):
            raise Unsupported('proxy-settings-unsupported')
    if (scalars.get('ProxyAutoConfigEnable') == '1' or scalars.get('ProxyAutoDiscoveryEnable') == '1'
            or any(k.startswith('ProxyAutoConfig') and k != 'ProxyAutoConfigEnable'
                   for k in scalars if scalars.get('ProxyAutoConfigEnable') != '0')):
        raise Unsupported('automatic-proxy-unsupported')
    if scalars.get('HTTPSEnable') != '1':
        if scalars.get('SOCKSEnable') == '1':
            raise Unsupported('socks-proxy-unsupported')
        return 'direct', None
    host, port = scalars.get('HTTPSProxy'), scalars.get('HTTPSPort', '')
    if host in ('127.0.0.1', '::1') and port.isascii() and port.isdecimal() and 0 < int(port) < 65536:
        return 'loopback-connect', (host, int(port))
    raise Unsupported('nonliteral-or-nonloopback-proxy')


def effective_proxy(host):
    # CFNetwork selects exceptions per URL. Avoid executing PAC or looking up credentials.
    # CFNetworkCopyProxiesForURL returns an ordered array, not always one route.
    cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
    net = ctypes.CDLL('/System/Library/Frameworks/CFNetwork.framework/CFNetwork')
    ptr, word = ctypes.c_void_p, ctypes.c_long
    def declare(lib, name, result, *args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, list(args)
        return fn
    create_url = declare(cf, 'CFURLCreateWithBytes', ptr, ptr, ctypes.c_char_p, word, ctypes.c_uint32, ptr)
    copy_settings = declare(net, 'CFNetworkCopySystemProxySettings', ptr)
    select_proxies = declare(net, 'CFNetworkCopyProxiesForURL', ptr, ptr, ptr)
    serialize = declare(cf, 'CFPropertyListCreateData', ptr, ptr, ptr, word, ctypes.c_ulong, ptr)
    size_of = declare(cf, 'CFDataGetLength', word, ptr)
    contents = declare(cf, 'CFDataGetBytePtr', ptr, ptr)
    release = declare(cf, 'CFRelease', None, ptr)
    url = ('https://' + host + '/').encode('ascii')
    objects = []
    def take(p):
        if not p:
            raise Unsupported('proxy-selection-unavailable')
        objects.append(p)
        return p
    try:
        u = take(create_url(None, url, len(url), 0x08000100, None))
        settings = take(copy_settings())
        selected = take(select_proxies(u, settings))
        data = take(serialize(None, selected, 100, 0, None))  # XML property-list format
        n = size_of(data)
        if not 0 < n < 65536:
            raise Unsupported('proxy-selection-unavailable')
        entries = plistlib.loads(ctypes.string_at(contents(data), n))
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise Unsupported('multiple-proxy-paths')
        entry = entries[0]
        kind = entry.get('kCFProxyTypeKey')
        if any(key in entry for key in ('kCFProxyUsernameKey', 'kCFProxyPasswordKey')):
            raise Unsupported('proxy-auth-unsupported')
        if kind == 'kCFProxyTypeNone':
            return None
        if kind not in ('kCFProxyTypeHTTPS', 'kCFProxyTypeHTTP'):
            raise Unsupported('proxy-selection-unsupported')
        return entry.get('kCFProxyHostNameKey'), entry.get('kCFProxyPortNumberKey')
    finally:
        for value in reversed(objects):
            release(value)


def topology():
    result = {'wifi_if': None, 'tunnel_if': None, 'proxy_mode': 'unknown'}
    hardware = command(['/usr/sbin/networksetup', '-listallhardwareports']) or ''
    hardware_wifi = re.findall(r'^Hardware Port: (?:Wi-Fi|AirPort)\nDevice: (en\d+)\s*$', hardware, re.M)
    if len(hardware_wifi) != 1:
        return result, None, 'wifi-hardware-unknown'
    result['wifi_if'] = hardware_wifi[0]
    if hardware_wifi != ['en0']:
        return result, None, 'wifi-interface-unsupported'
    wifi = command(['/sbin/ifconfig', 'en0']) or ''
    if not re.search(r'^\s*status: active\s*$', wifi, re.M):
        return result, None, 'wifi-link-down'
    status = command(['/usr/sbin/scutil', '--nc', 'status', 'Shadowrocket']) or ''
    if status.splitlines()[:1] != ['Connected']:
        return result, None, 'vpn-not-connected'
    tunnels = set(re.findall(r'^\s*InterfaceName\s*:\s*(utun\d+)\s*$', status, re.M))
    if len(tunnels) != 1:
        return result, None, 'tunnel-not-unique'
    tun = result['tunnel_if'] = tunnels.pop()
    # Apple's current reachability inventory should show exactly our network pair.
    # Refuse alternate physical uplinks and multi-VPN setups within this en0-only scope.
    inventory = command(['/usr/sbin/scutil', '--nwi']) or ''
    match = re.search(r'^Network interfaces:\s*([^\n]+)$', inventory, re.M)
    if not match or set(match[1].split()) != {tun, 'en0'}:
        return result, None, 'network-interface-changed'
    if not all(interface_for(addr) == tun for addr in TARGETS.values()):
        return result, None, 'control-route-outside-vpn'
    resolvers = (command(['/usr/sbin/scutil', '--dns']) or '').split('DNS configuration (for scoped queries)')[0]
    default = [r for r in re.split(r'^resolver #\d+\s*$', resolvers, flags=re.M)[1:]
               if not re.search(r'^\s*domain\s*:', r, re.M) and 'nameserver[' in r]
    if not default or any(not re.search(r'\bif_index\s*:\s*\d+\s*\('+tun+r'\)', r) for r in default):
        return result, None, 'system-resolver-path-unknown'
    try:
        result['proxy_mode'], endpoint = proxy_summary(command(['/usr/sbin/scutil', '--proxy']))
    except Unsupported as e:
        return result, None, str(e)
    return result, endpoint, None


def resolve_system(host):
    # getaddrinfo() does not offer a per-request deadline. Run it in a disposable
    # isolated process so blocked mDNSResponder calls cannot stall the service.
    program = ('import json,socket,sys;'
               'print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo('
               'sys.argv[1],443,socket.AF_INET,socket.SOCK_STREAM)})))')
    data = command([sys.executable, '-I', '-B', '-c', program, host], timeout=5)
    try:
        ips = json.loads(data or 'null')
        if not isinstance(ips, list) or not 0 < len(ips) <= 8:
            return []
        return [str(ipaddress.IPv4Address(addr)) for addr in ips]
    except (TypeError, ValueError):
        return []


TIMINGS=('namelookup','connect','appconnect','starttransfer','total')


def curl(host, tunnel, pin=None, proxy=None, *, healthy_control=False):
    connect_limit,max_time=(8,12) if healthy_control else (3,5)
    output='%{http_code}|%{remote_ip}|%{http_connect}|%{ssl_verify_result}|'+'|'.join(
        '%{time_'+part+'}' for part in TIMINGS)
    args = ['/usr/bin/curl', '-q', '-4', '--proto', '=https', '--http1.1',
            '--connect-timeout', str(connect_limit), '--max-time', str(max_time), '-s', '-o', '/dev/null',
            '-w', output]
    if proxy:
        addr, port = proxy
        route = ('[' + addr + ']') if ':' in addr else addr
        # IPv6 loopback needs its own address family; DNS for CONNECT is handled by the proxy.
        if ':' in addr:
            args.remove('-4')
        args += ['--proxy', 'http://' + route + ':' + str(port), '--noproxy', '', '--proxytunnel']
    else:
        args += ['--noproxy', '*', '--interface', tunnel]
        if pin:
            args += ['--resolve', host + ':443:' + pin]
    # Capture only numeric status and transport evidence, even for TLS/CONNECT failure.
    record = {'ok': False, 'rc': None, 'http': None, 'verify_rc': None, 'connect_http': None}
    try:
        result = subprocess.run(args + ['https://' + host + '/'], env=CLEAN_ENV, cwd='/',
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=max_time+1)
    except (OSError, subprocess.TimeoutExpired):
        return record
    record['rc'] = result.returncode
    values = result.stdout.strip().split('|')
    if len(values)==4+len(TIMINGS) and all(re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,6}',value) for value in values[4:]):
        record['timings_ms']={name:round(float(value)*1000) for name,value in zip(TIMINGS,values[4:])}
    if len(values) != 4+len(TIMINGS) or not all(x.isascii() and x.isdecimal() for x in (values[0], values[2], values[3])):
        return record
    record.update(http=int(values[0]), connect_http=int(values[2]), verify_rc=int(values[3]))
    if result.returncode or not 200 <= record['http'] < 400 or record['verify_rc'] != 0:
        return record
    try:
        remote = ipaddress.ip_address(values[1])
    except ValueError:
        return record
    if proxy:
        record['ok'] = record['connect_http'] == 200 and str(remote) == proxy[0]
    else:
        record['ok'] = (not pin or str(remote) == pin) and interface_for(str(remote)) == tunnel
    return record


def check_host(host, tunnel, endpoint, healthy_control=False):
    selected = effective_proxy(host)
    if selected != endpoint:
        raise Unsupported('proxy-exception-or-scope')
    # Both hosts are checked in the same bounded suite. On a healthy link
    # serialize that host's three TLS connections; outage probes stay parallel.
    with concurrent.futures.ThreadPoolExecutor(max_workers=1 if healthy_control else 3) as pool:
        def request(**route):
            return pool.submit(curl,host,tunnel,healthy_control=healthy_control,**route)
        fixed=request(pin=TARGETS[host])
        proxied=request(proxy=endpoint) if endpoint else None
        answers=resolve_system(host)
        dns_ok=bool(answers) and all(interface_for(addr)==tunnel for addr in answers)
        named=request().result() if dns_ok else {}
        fixed,proxied=fixed.result(),proxied.result() if proxied else {}
    return {'target': host, 'system_dns': dns_ok, 'address_count': len(answers),
            'named_https': named.get('ok', False), 'fixed_https': fixed['ok'],
            'proxy_https': proxied.get('ok'), 'fixed': fixed, 'named': named, 'proxied': proxied}


def report(topology_only=False, healthy_control=False):
    before, endpoint, error = topology()
    out = dict(before, state='unsupported', reason=error or 'topology-only', checks=[])
    if error:
        if error in ('wifi-link-down', 'vpn-not-connected'):
            out['state'] = 'unreachable'
        return out
    if topology_only:
        out['state'] = 'eligible'
        return out
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(TARGETS)) as pool:
            futures = [pool.submit(check_host, host, before['tunnel_if'], endpoint, healthy_control) for host in TARGETS]
            checks = [f.result() for f in futures]
    except (Unsupported, OSError, ValueError) as exc:
        out['reason'] = str(exc) if isinstance(exc, Unsupported) else 'proxy-selection-unavailable'
        return out
    out['checks'] = checks
    after, endpoint_after, why = topology()
    if why or after != before or endpoint != endpoint_after:
        out['reason'] = 'topology-changed-during-probe'
        return out
    for field in ('fixed_https', 'system_dns', 'named_https', 'proxy_https'):
        if any(c[field] is False for c in checks):
            out.update(state='unreachable', reason=field+'-failed')
            return out
    out.update(state='healthy', reason='checks-passed')
    return out


def collect_group(args, timeout):
    # Keep the leader unreaped while killing the whole group so its PID cannot be
    # recycled. The response is a single bounded JSON line, not an exit-status promise.
    p = subprocess.Popen(args, env=CLEAN_ENV, cwd='/', start_new_session=True, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    data = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as poll:
            poll.register(p.stdout, selectors.EVENT_READ)
            while len(data) < 16384:
                left = deadline - time.monotonic()
                if left <= 0 or not poll.select(left):
                    break
                chunk = os.read(p.stdout.fileno(), 2048)
                if not chunk:
                    break
                data.extend(chunk)
                if b'\n' in data:
                    return bytes(data).partition(b'\n')[0]
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.stdin.close()
        p.stdout.close()
        p.wait()
    return b''


def cancel_if_orphaned():
    # Parent crash/kill closes the only writing endpoint. Prevent outstanding
    # DNS/curl helpers continuing after their supervising CLI has disappeared.
    try:
        os.read(0, 1)
    finally:
        os.killpg(os.getpgrp(), signal.SIGKILL)


def bounded_report(topology_only=False, healthy_control=False):
    mode = '--topology-worker' if topology_only else '--healthy-worker' if healthy_control else '--worker'
    try:
        raw = collect_group([sys.executable, '-I', '-B', os.path.abspath(__file__), mode],
                            timeout=8 if topology_only else 48 if healthy_control else 21)
        data = json.loads(raw or 'null')
        if isinstance(data, dict) and data.get('state') in ('eligible', 'healthy', 'unreachable', 'unsupported'):
            return data
    except (OSError, ValueError):
        pass
    return {'state': 'unsupported', 'reason': 'probe-timeout-or-worker-error', 'wifi_if': None,
            'tunnel_if': None, 'proxy_mode': 'unknown', 'checks': []}


def main():
    if os.geteuid() == 0:
        sys.exit('Run probes as an unprivileged account.')
    if sys.argv[1:] in (['--worker'], ['--topology-worker'], ['--healthy-worker']):
        if os.getpgrp() != os.getpid() or not stat.S_ISFIFO(os.fstat(0).st_mode):
            sys.exit('Internal worker requires a private process group and its owner pipe.')
        threading.Thread(target=cancel_if_orphaned, daemon=True).start()
        print(json.dumps(report(sys.argv[1]=='--topology-worker',sys.argv[1]=='--healthy-worker'), separators=(',', ':')), flush=True)
        return 0
    if sys.argv[1:] not in ([], ['--topology'], ['--healthy']):
        sys.exit('usage: connectivity.py [--topology|--healthy]')
    data = bounded_report(sys.argv[1:]==['--topology'],sys.argv[1:]==['--healthy'])
    print(json.dumps(data, separators=(',', ':')), flush=True)
    return {'healthy': 0, 'eligible': 0, 'unreachable': 1, 'unsupported': 2}[data['state']]


if __name__ == '__main__':
    sys.exit(main())
