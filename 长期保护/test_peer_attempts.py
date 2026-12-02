"""Synthetic socket records and failure paths, without creating sockets."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, mock

P = Path(__file__).resolve().with_name('peer_attempts.py')
spec = importlib.util.spec_from_file_location('peer_attempts', P)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
PEERS = [('192.0.2.4', '203.0.113.6', 46789)]


class PeerAttemptTests(TestCase):
    def test_observed_states_redacted(self):
        fixture = '''p123
f20
PTCP
n192.0.2.4:50123->203.0.113.6:46789
TST=SYN_SENT
f21
PUDP
n[::]:47982->[2001:db8::9]:46789
f22
PTCP
n192.0.2.4:49644->203.0.113.6:80
TST=ESTABLISHED
f23
PUDP
n*:*
'''
        peer = module.PeerAttempts(PEERS)
        record = module.parse(fixture, '123', peer.peers, peer.ports, peer.sources)
        self.assertEqual(record['status'], 'readable')
        self.assertEqual(record['udp_unconnected'], 1)
        self.assertEqual(record['matches'],[
            dict(target='known-peer',proto='TCP',state='SYN_SENT',source='baseline-wifi-address',count=1),
            dict(target='same-port-other-address',proto='UDP',state='connected-udp',source='unspecified',count=1)])
        for private in ('192.0.2.', '203.0.113.', 'db8', '46789', '47982', '49644'):
            self.assertNotIn(private, json.dumps(record))

    def test_incomplete_and_zero_distinct(self):
        peer = module.PeerAttempts(PEERS)
        def check(text):
            return module.parse(text, '7', peer.peers, peer.ports, peer.sources)
        self.assertEqual(check('p6\nf1\nPTCP')['status'],'process-record-missing')
        self.assertEqual(check('p7\n')['status'],'no-ip-socket-rows-unverified')
        self.assertEqual(check('p7\nf1\nPTCP\nn*:27\nTST=LISTEN')['matches'],[])
        self.assertEqual(check('p7\nf1\nPTCP\nn*:27\nTST=LISTEN')['status'],'readable')
        self.assertEqual(check('p7\nf1\nPTCP\nn10.0.0.5:4->malformed')['status'],'partial')

    def test_pid_reuse_drops_observation(self):
        peer = module.PeerAttempts(PEERS)
        response = SimpleNamespace(returncode=0,stdout='17',stderr='')
        with mock.patch.object(module,'run',return_value=response), mock.patch.object(
                module,'identity',side_effect=[('17','old'),('17','new')]):
            self.assertEqual(peer.observe(),{'status':'process-changed-during-sample'})

    def test_no_visible_inet_rows_is_inconclusive(self):
        peer = module.PeerAttempts(PEERS)
        responses = [SimpleNamespace(returncode=0,stdout='17',stderr=''),
                     SimpleNamespace(returncode=1,stdout='',stderr='')]
        with mock.patch.object(module,'run',side_effect=responses), mock.patch.object(
                module,'identity',return_value=('17','birth')):
            self.assertEqual(peer.observe(),{'status':'no-ip-socket-rows-unverified'})

    def test_background_baseline_and_phase(self):
        peer = module.PeerAttempts(PEERS)
        good = {'status':'readable','matches':[dict(target='known-peer',state='ESTABLISHED',
                                                    source='baseline-wifi-address')]}
        with mock.patch.object(peer, 'observe', return_value=good):
            peer.mark('before-stop')
            with peer:
                self.assertTrue(peer.wait_known(1))
        self.assertEqual(peer.snapshot()['samples'][0]['phase'],'before-stop')
        self.assertFalse(peer.worker.is_alive())
