"""A real, entirely loopback TLS origin and an HTTP CONNECT proxy with a controllable 502."""
import contextlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


connectivity = load('connectivity')
recovery = load('recovery')
LOCAL = '127.0.0.1'
NAMES = ('localhost', LOCAL)


def headers(sock):
    data = bytearray()
    while len(data) < 8192 and b'\r\n\r\n' not in data:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, handler):
        super().__init__((LOCAL, 0), handler)
        self.records = []
        self.lock = threading.Lock()

    def record(self, **entry):
        with self.lock:
            self.records.append(entry)


@contextlib.contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with self.server.context.wrap_socket(self.request, server_side=True) as tls:
            request = headers(tls).lower()
            authorized = b'authorization:' in request
            ok = request.startswith(b'get / http/1.1\r\n') and not authorized
            self.server.record(ok=ok, authorization=authorized)
            tls.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n' if ok
                        else b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = headers(self.request).lower()
        line = data.partition(b'\r\n')[0]
        expected = {f'connect {name}:{self.server.origin_port} http/1.1'.encode() for name in NAMES}
        allowed = line in expected and b'authorization:' not in data
        bad = self.server.unavailable.is_set()
        self.server.record(valid_connect=allowed, failed=bad, authorization=b'authorization:' in data)
        if bad or not allowed:
            self.request.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        # The CONNECT request cannot select any upstream other than our exact local listener.
        with socket.create_connection((LOCAL, self.server.origin_port), timeout=3) as origin:
            self.request.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            while True:
                ready, _, _ = select.select([self.request, origin], [], [], 4)
                if not ready:
                    break
                for source in ready:
                    chunk = source.recv(65536)
                    if not chunk:
                        return
                    dest = origin if source is self.request else self.request
                    dest.sendall(chunk)


def make_certificate(directory):
    cert, key = directory/'certificate.pem', directory/'key.pem'
    conf = directory/'openssl-test.cnf'
    conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                    '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n'
                    'basicConstraints=critical,CA:TRUE\n')
    subprocess.run(['/usr/bin/openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-config',str(conf),'-out',str(cert),'-keyout',str(key)],check=True,capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    return ctx, str(cert)


def instrument_local_port(real_run, port, ca):
    def run(cmd, **kwargs):
        if cmd[0] == '/usr/bin/curl':
            # Production fixes port 443 and uses the OS trust store. Substitute only the
            # local listener port and the process-local CA. Keep the actual TLS, proxy,
            # --resolve, interface, response classification and timeouts from production.
            if cmd[-1] not in {f'https://{name}/' for name in NAMES}:
                raise AssertionError('only an exact loopback origin is allowed')
            args = list(cmd)
            if '--resolve' in args:
                i = args.index('--resolve') + 1
                host, supplied_port, addr = args[i].split(':')
                assert host in NAMES and supplied_port == '443' and addr == LOCAL
                args[i] = f'{host}:{port}:{addr}'
            if '--proxy' in args:
                assert args[args.index('--proxy')+1].startswith('http://127.0.0.1:')
            else:
                assert args[args.index('--interface')+1] == 'lo0'
            args[-1:] = ['--cacert', ca, args[-1][:-1]+f':{port}/']
            return real_run(args, **kwargs)
        if cmd[0] == '/sbin/route':
            assert ipaddress.ip_address(cmd[-1]).is_loopback
        elif cmd[0] == sys.executable:
            assert cmd[-1] in NAMES
        else:
            raise AssertionError('unexpected external tool')
        return real_run(cmd, **kwargs)
    return run


def execute():
    if os.geteuid() == 0:
        raise RuntimeError('Run this fixture without elevated privileges.')
    stages = []
    previous = {}
    guard, generation = '1'*64, '2'*64  # isolated policy context; no host PF ownership claimed
    def reject_refresh():
        raise AssertionError('A proxy-specific failure must not refresh the real DNS resolver.')
    with tempfile.TemporaryDirectory(prefix='dns-guard-loopback-') as directory:
        tls, ca = make_certificate(Path(directory))
        os.chmod(directory,0o700)
        origin = LocalServer(Origin)
        origin.context = tls
        proxy = LocalServer(Proxy)
        proxy.origin_port = origin.server_address[1]
        proxy.unavailable = threading.Event()
        real_run = subprocess.run
        with serving(origin), serving(proxy), mock.patch.object(
                connectivity.subprocess, 'run', side_effect=instrument_local_port(real_run,proxy.origin_port,ca)):
            for stage in ('healthy', 'proxy-502', 'recovered'):
                if stage == 'proxy-502':
                    proxy.unavailable.set()
                else:
                    proxy.unavailable.clear()
                results = []
                for name in NAMES:
                    addresses = connectivity.resolve_system(name)
                    assert addresses and all(ipaddress.ip_address(a).is_loopback for a in addresses)
                    fixed = connectivity.curl(name,'lo0',pin=LOCAL)
                    direct = connectivity.curl(name,'lo0')
                    proxied = connectivity.curl(name,'lo0',proxy=proxy.server_address)
                    results.append(dict(target='loopback-name' if name=='localhost' else 'loopback-literal',
                                        system_dns=True, fixed_https=fixed['ok'], named_https=direct['ok'],
                                        proxy_https=proxied['ok'],fixed=fixed, named=direct, proxied=proxied))
                assert all(x['fixed_https'] and x['named_https'] for x in results), results
                assert all(x['proxy_https'] == (stage != 'proxy-502') for x in results), results
                http = 502 if stage == 'proxy-502' else 200
                assert all(x['proxied']['connect_http']==http for x in results), results
                health = ('healthy' if all(x['proxy_https'] for x in results) else 'unreachable')
                row = {'state':health,'reason':'checks-passed' if health=='healthy' else 'proxy_https-failed','checks':results}
                saves = []
                previous, choice = recovery.step(previous,row,time.time(),guard,generation,
                    persist=lambda value:saves.append(dict(value)), verify_context=lambda:(guard,generation),
                    refresh=reject_refresh)
                assert saves and not previous['refresh_times']
                assert choice['action']==('recheck' if stage=='proxy-502' else 'passive'), choice
                if stage=='recovered':
                    assert choice['reason']=='recovery-observed'
                stages.append(dict(phase=stage,connectivity=row,recovery_policy=choice))
        assert len(proxy.records)==6 and sum(x['failed'] for x in proxy.records)==2
        assert len(origin.records)==16 and all(x['ok'] for x in origin.records)
        assert all(x['valid_connect'] and not x['authorization'] for x in proxy.records)
    return {'scope':'macOS 非特权回环 TLS 源站 + CONNECT 代理；未操作 Wi-Fi、实际 VPN、系统代理、PF 或系统 DNS。'
                    '本回执不用于证明物理网卡无泄漏或正式安装。',
            'source':'production connectivity.curl and recovery.step; only local target port and per-process CA adapted',
            'accepted':True,'temporary_ca_installed_in_system':False,'os_resolver_refresh_issued':False,
            'connect_requests':len(proxy.records),'fault_502_count':2,'origin_tls_http_successes':len(origin.records),
            'authorization_headers_observed':False,'phases':stages}


class LoopbackRecoveryTest(unittest.TestCase):
    def test_real_proxy_failure_and_recovery_preserves_direct_tls(self):
        self.assertTrue(execute()['accepted'])


if __name__ == '__main__':
    if sys.argv[1:] != ['--receipt']:
        unittest.main()
    else:
        receipt = execute()
        stamp = datetime.now().astimezone()
        receipt['finished_at'] = stamp.isoformat(timespec='seconds')
        location = HERE.parent/'报告'/('回环代理故障与恢复-'+stamp.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3)+'.json')
        fd = os.open(str(location),os.O_EXCL|os.O_CREAT|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as f:
            json.dump(receipt,f,ensure_ascii=False,indent=2)
            f.write('\n')
        print(location.name)
