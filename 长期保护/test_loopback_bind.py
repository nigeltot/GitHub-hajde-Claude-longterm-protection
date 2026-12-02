"""Unprivileged loopback and Unix FD tests. No PF or system resolver changes."""
import array
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


b=load('loopback_bind')
dns=load('node_dns')


class LoopbackBindTests(unittest.TestCase):
    def test_exclusivity_pins_and_fixtures(self):
        self.assertEqual(hashlib.sha256(b.BINDER.encode('ascii')).hexdigest(),b.BINDER_SHA)
        view='DNS configuration\n resolver #1\n nameserver[0] : 192.0.2.1\n'
        self.assertFalse(b.resolver_conflict(view))
        self.assertTrue(b.resolver_conflict(view+' nameserver[0] : 127.0.0.1\n'))
        self.assertTrue(b.resolver_conflict(view+' nameserver[0] : ::ffff:127.0.0.1\n'))
        with self.assertRaises(RuntimeError):
            b.resolver_conflict('DNS configuration unavailable')
        header='Proto Recv-Q Send-Q Local Address Foreign Address (state)\n'
        self.assertTrue(b.existing_listener(header+'tcp46 0 0 *.53 *.* LISTEN','tcp'))
        self.assertFalse(b.existing_listener(header+'tcp4 0 0 127.0.0.1.5300 *.* LISTEN','tcp'))
        self.assertTrue(b.existing_listener(header+'udp4 0 0 *.53 *.*','udp'))

    def test_live_local_handoff_resolver_and_descriptor_lifetime(self):
        # Only change UID requirement and privileged port for this local fixture.
        code=b.BINDER.replace('if os.geteuid() != 0:', 'if os.geteuid() == 0:').replace('port = 53','port = 0')
        argv=[sys.executable,'-I','-B','-c',code]
        with b._handoff(argv,0) as pair:
            port=pair[0].getsockname()[1]
            self.assertGreaterEqual(port,1024)
            with dns.NodeResolver('node.example.test','8.8.8.8',prebound=pair) as server:
                self.assertEqual(server.port,port)
                self.assertNotEqual(server.udp.fileno(),pair[0].fileno())
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                    client.settimeout(1)
                    client.sendto(dns.DNS.pack(77,256,1,0,0,0)+b'\x04node\x07example\x04test\0\0\1\0\1',
                                  ('127.0.0.1',port))
                    answer=client.recv(256)
                    self.assertEqual(dns.DNS.unpack_from(answer)[3],1)
            self.assertGreaterEqual(pair[1].fileno(),0)
        self.assertEqual([sock.fileno() for sock in pair],[-1,-1])

    def test_reject_incomplete_transfer_and_failed_binder(self):
        fds_before=len(os.listdir('/dev/fd'))
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            receiver,sender=socket.socketpair()
            with receiver,sender:
                sender.sendmsg([b'B'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[sock.fileno()]))])
                with self.assertRaises(RuntimeError):
                    b.receive_pair(receiver,53)
        with self.assertRaises(RuntimeError):
            with b._handoff([sys.executable,'-I','-B','-c','raise SystemExit(2)'],53):
                self.fail('unexpectedly activated')
        self.assertEqual(len(os.listdir('/dev/fd')),fds_before)

    def test_busy_tcp_rolls_back_udp_bind_and_keeps_original_listener(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as original:
            original.bind(('127.0.0.1',0))
            original.listen(1)
            addr=original.getsockname()
            code=b.BINDER.replace('if os.geteuid() != 0:', 'if os.geteuid() == 0:').replace('port = 53','port = '+str(addr[1]))
            with self.assertRaises(RuntimeError),b._handoff([sys.executable,'-I','-B','-c',code],addr[1]):
                self.fail('unexpectedly activated')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                udp.bind(addr)
            with socket.create_connection(addr,timeout=1) as client:
                conn,_=original.accept()
                conn.close()

    def test_declines_active_dns_and_occupied_port_before_sudo(self):
        window=Mock()
        window.runtime.return_value={'runtime_token':'one'}
        window.status.return_value={'phase':'guard'}
        active='DNS configuration\n nameserver[0] : 127.0.0.1\n'
        free='DNS configuration\n nameserver[0] : 192.0.2.1\n'
        occupied='Local Address Foreign Address\nudp4 0 0 *.53 *.*'
        for args in ([active],[free,occupied]):
            with patch.object(b,'inventory',side_effect=args), patch.object(b,'_handoff') as handoff:
                with self.assertRaises(RuntimeError),b.bound_dns53(window):
                    self.fail('unexpectedly activated')
                handoff.assert_not_called()
