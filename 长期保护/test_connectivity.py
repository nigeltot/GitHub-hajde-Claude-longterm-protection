"""Offline regression tests, including a real TLS handshake over a loopback CONNECT proxy."""
import importlib.util
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent

def load(filename):
    spec = importlib.util.spec_from_file_location(filename, HERE/(filename+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

c = load('connectivity')
a = load('acceptance')


class ConnectivityTest(unittest.TestCase):
    summary = '<dictionary> {\n  HTTPSEnable : 1\n  HTTPSProxy : 127.0.0.1\n  HTTPSPort : 8080\n}'

    def test_proxy_only_accepts_explicit_loopback_without_auto_configs(self):
        self.assertEqual(c.proxy_summary(self.summary), ('loopback-connect', ('127.0.0.1', 8080)))
        for s in (self.summary.replace('127.0.0.1', 'proxy.invalid'),
                  self.summary.replace('  HTTPSEnable', '  ProxyAutoDiscoveryEnable : 1\n  HTTPSEnable'),
                  '<dictionary> {\n  SOCKSEnable : 1\n}'):
            with self.assertRaises(c.Unsupported):
                c.proxy_summary(s)

    def test_current_interface_moved(self):
        command = 'Hardware Port: Wi-Fi\nDevice: en1\n'
        with mock.patch.object(c, 'command', return_value=command), mock.patch.object(c, 'curl') as cur:
            self.assertEqual(c.report()['reason'], 'wifi-interface-unsupported')
            cur.assert_not_called()

    def test_named_dns_and_proxy_each_required_even_if_fixed_tls_passes(self):
        topo = ({'wifi_if':'en0', 'tunnel_if':'utun1', 'proxy_mode':'loopback-connect'}, ('127.0.0.1',8080), None)
        for key in ('system_dns','named_https','proxy_https'):
            check = dict(system_dns=True,named_https=True,fixed_https=True,proxy_https=True)
            check[key] = False
            with mock.patch.object(c,'topology',return_value=topo), mock.patch.object(c,'check_host',return_value=check):
                self.assertEqual(c.report()['reason'], key+'-failed')

    def test_healthy_and_outage_share_cert_route_and_numeric_timings(self):
        sample='200|1.1.1.1|0|0|0.000010|0.020000|0.060000|0.090000|0.100000'
        reply=subprocess.CompletedProcess([],0,sample,'')
        for healthy,limits in ((True,('8','12')),(False,('3','5'))):
            with mock.patch.object(c.subprocess,'run',return_value=reply) as run, \
                 mock.patch.object(c,'interface_for',return_value='utun1'):
                row=c.curl('one.one.one.one','utun1',pin='1.1.1.1',healthy_control=healthy)
            command=run.call_args.args[0]
            self.assertEqual(tuple(command[command.index(k)+1] for k in ('--connect-timeout','--max-time')),limits)
            self.assertTrue(row['ok'])
            self.assertEqual(row['timings_ms'],dict(namelookup=0,connect=20,appconnect=60,starttransfer=90,total=100))
            self.assertNotIn('1.1.1.1',str(row))
        reply.stdout=reply.stdout.replace('|0|0|','|0|60|')
        with mock.patch.object(c.subprocess,'run',return_value=reply):
            self.assertFalse(c.curl('one.one.one.one','utun1',pin='1.1.1.1',healthy_control=True)['ok'])

    def test_healthy_worker_serializes_three_paths_to_each_host(self):
        import time
        lock=threading.Lock()
        active=maximum=0
        def fetch(host,tun,**options):
            nonlocal active,maximum
            self.assertTrue(options['healthy_control'])
            with lock:
                active+=1
                maximum=max(active,maximum)
            time.sleep(.015)
            with lock:
                active-=1
            return {'ok':True}
        with mock.patch.object(c,'curl',side_effect=fetch) as curl, \
             mock.patch.object(c,'effective_proxy',return_value=('127.0.0.1',5000)), \
             mock.patch.object(c,'resolve_system',return_value=['1.1.1.1']), \
             mock.patch.object(c,'interface_for',return_value='utun1'):
            result=c.check_host('one.one.one.one','utun1',('127.0.0.1',5000),True)
        self.assertEqual((maximum,curl.call_count),(1,3))
        self.assertTrue(all(result[k] for k in ('system_dns','named_https','fixed_https','proxy_https')))

    def test_path_changed_while_probing(self):
        before = ({'wifi_if':'en0','tunnel_if':'utun0','proxy_mode':'direct'},None,None)
        after = (dict(before[0],tunnel_if='utun1'),None,None)
        with mock.patch.object(c,'topology',side_effect=[before,after]), mock.patch.object(c,'check_host',return_value={}):
            self.assertEqual(c.report()['reason'], 'topology-changed-during-probe')

    def test_unreadable_worker_never_reports_success(self):
        with mock.patch.object(c,'collect_group',return_value=b''):
            self.assertEqual(c.bounded_report()['state'],'unsupported')

    def test_timeout_reaps_descendant_group(self):
        import sys
        import time
        with tempfile.TemporaryDirectory() as td:
            side_effect = Path(td)/'should-not-exist'
            child = 'import time,pathlib,sys; time.sleep(.8); pathlib.Path(sys.argv[1]).touch()'
            leader = 'import subprocess,sys,time; subprocess.Popen([sys.executable,"-c",sys.argv[1],sys.argv[2]]); time.sleep(5)'
            args = [sys.executable, '-c', leader, child, str(side_effect)]
            self.assertEqual(c.collect_group(args, timeout=.3), b'')
            time.sleep(.75)
            self.assertFalse(side_effect.exists())

    def test_owner_pipe_closed_stops_worker_and_pending_network_child(self):
        import sys
        import time
        child = 'import time,pathlib,sys; time.sleep(.6); pathlib.Path(sys.argv[1]).touch()'
        worker = ("import runpy,threading,subprocess,sys,time; mod=runpy.run_path(sys.argv[1]);"
                  "threading.Thread(target=mod['cancel_if_orphaned'],daemon=True).start();"
                  "subprocess.Popen([sys.executable,'-c',sys.argv[2],sys.argv[3]]);"
                  "print('ready',flush=True); time.sleep(4)")
        with tempfile.TemporaryDirectory() as td:
            side_effect = Path(td)/'orphan-ran'
            proc = subprocess.Popen([sys.executable,'-I','-B','-c',worker,str(HERE/'connectivity.py'),child,
                                     str(side_effect)], start_new_session=True, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE)
            try:
                self.assertEqual(proc.stdout.readline().strip(), b'ready')
                proc.stdin.close()
                self.assertLess(proc.wait(timeout=3),0)
                time.sleep(.7)
                self.assertFalse(side_effect.exists())
            finally:
                proc.stdout.close()
                if not proc.stdin.closed:
                    proc.stdin.close()

    def test_standalone_acceptance_never_starts_a_fault(self):
        with mock.patch.object(a.sys, 'argv', ['acceptance.py']), mock.patch.object(a, 'run') as run:
            with self.assertRaisesRegex(SystemExit, 'manage.py --trial'):
                a.main()
            run.assert_not_called()

    def test_recovery_retries_failed_application_path(self):
        with mock.patch.object(a,'app_connectivity',side_effect=[{'state':'unreachable'},{'state':'healthy'}]), \
                mock.patch.object(a.time,'sleep'):
            self.assertEqual([r['state'] for r in a.app_recovery(2)],['unreachable','healthy'])

    def test_nondeterministic_proxy_path_does_not_guess_or_send(self):
        with mock.patch.object(c,'effective_proxy',return_value=None), mock.patch.object(c,'curl') as curl:
            with self.assertRaises(c.Unsupported):
                c.check_host('not-used.invalid', 'utun0', ('127.0.0.1',8080))
            curl.assert_not_called()


class LocalTunnelTest(unittest.TestCase):
    def test_authenticated_tls_through_anonymous_connect_proxy(self):
        with tempfile.TemporaryDirectory() as d, socket.socket() as server:
            cert = str(Path(d)/'cert.pem')
            key = str(Path(d)/'key.pem')
            config = Path(d)/'test.cnf'
            config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                              '[dn]\nCN=probe.invalid\n[ext]\nsubjectAltName=DNS:probe.invalid\n'
                              'basicConstraints=critical,CA:TRUE\n')
            subprocess.run(['/usr/bin/openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1',
                            '-config',str(config),'-out',cert,'-keyout',key],capture_output=True,check=True)
            server.bind(('127.0.0.1',0)); server.listen(1); server.settimeout(7)
            seen = []
            def headers(s):
                request = b''
                while b'\r\n\r\n' not in request and len(request)<8192:
                    b = s.recv(1024)
                    if not b:
                        break
                    request += b
                return request.lower()
            def serve():
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(5)
                    seen.append(headers(peer))
                    peer.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    tls.load_cert_chain(cert, key)
                    with tls.wrap_socket(peer,server_side=True) as s:
                        seen.append(headers(s))
                        s.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            original = subprocess.run
            def local_trust(argv, **kw):
                return original([*argv[:-1],'--cacert',cert,argv[-1]],**kw)
            with mock.patch.object(c.subprocess,'run',side_effect=local_trust):
                result = c.curl('probe.invalid','unused',proxy=server.getsockname())
            worker.join(8)
            self.assertTrue(result['ok'],result)
            self.assertEqual(result['connect_http'],200)
            self.assertEqual(result['http'],204)
            self.assertTrue(seen[0].startswith(b'connect probe.invalid:443 '))
            self.assertTrue(seen[1].startswith(b'get / '))
            self.assertTrue(all(b'authorization:' not in message for message in seen))


if __name__ == '__main__':
    unittest.main()
