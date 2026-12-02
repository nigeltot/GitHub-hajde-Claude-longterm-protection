"""Offline regression tests. All names and packets here are synthetic fixtures."""
from copy import deepcopy
import hashlib
from pathlib import Path
import plistlib
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERDICT = runpy.run_path(str(ROOT / 'verdict.py'))
MANAGE = runpy.run_path(str(ROOT / '长期保护/manage.py'))
ACCEPT = runpy.run_path(str(ROOT / '长期保护/acceptance.py'))
TUN = 'utun7'


class Trace:
    def __init__(self):
        page = dict(attempted=True, pinned=True, route_via_shadowrocket=True,
                    route_if=TUN, rc=28, http='000')
        queries = [dict(name='probe-%d.example.' % i, record=record, attempted=True,
                        submit_rc=0, accepted_at=2.1) for i, record in enumerate(('A','AAAA','TXT','SOA') * 2)]
        active = [dict(protocol=p, name=p+'.example.', attempted=True, responded=False) for p in ('udp','tcp')]
        self.batch = dict(start=2, end=5, https=[deepcopy(page), deepcopy(page)], system=queries, direct=active)
        self.packets = [(3, TUN, q['name'].split('.')[0]) for q in queries]

    def grade(self, **changes):
        kwargs = dict(batch=self.batch, start=1, end=6, physical_control=True, healthy=True,
                      recovered=True, fault_hits=3, guard_hits=4, packets=self.packets,
                      capture={'healthy':True,'control_times':[3]}, restored=True, guarded=True,
                      observed_until=9)
        kwargs.update(changes)
        return VERDICT['grade'](**kwargs)


class AcceptanceEvidence(unittest.TestCase):
    def test_complete_evidence(self):
        result = Trace().grade()
        self.assertEqual(result['掉线窗口结论'], '本次掉线窗口未观察到泄漏')
        self.assertEqual(result['零泄漏判断尚缺的证据'], [])

    def test_visible_system_or_forced_query(self):
        for tag, verdict in [('probe-2', '观察到系统明文DNS泄漏'), ('tcp', '主动直连DNS出现在WiFi出口')]:
            with self.subTest(tag=tag):
                t = Trace()
                t.packets.append((4,'en0',tag))
                self.assertEqual(t.grade()['掉线窗口结论'], verdict)

    def test_omitted_evidence_stays_inconclusive(self):
        for changes in [dict(guard_hits=0), dict(fault_hits=0), dict(recovered=False),
                        dict(restored=False), dict(physical_control=False),
                        dict(capture={'healthy':False,'control_times':[3]}),
                        dict(capture={'healthy':True,'control_times':[0,9]})]:
            with self.subTest(changes=changes):
                self.assertEqual(Trace().grade(**changes)['掉线窗口结论'], '证据不足')

    def test_return_code_and_exact_tunnel(self):
        t = Trace()
        t.batch['system'][1]['submit_rc'] = 1
        self.assertEqual(t.grade()['掉线窗口结论'], '证据不足')
        t = Trace()
        t.packets[0] = (3, 'utun8', t.packets[0][2])
        self.assertEqual(t.grade()['掉线窗口结论'], '证据不足')

    def test_dns_or_transport_failure_cannot_mask_other_path(self):
        t = Trace()
        t.batch['https'][0]['rc'] = 6  # DNS error rather than a transport outage
        self.assertEqual(t.grade()['掉线窗口结论'], '证据不足')
        t = Trace()
        t.batch['direct'][0]['responded'] = True
        self.assertEqual(t.grade()['掉线窗口结论'], '证据不足')

    def test_delayed_retry_counted_separately(self):
        t = Trace()
        t.packets.append((7, 'en0', 'probe-4'))
        result = t.grade()
        self.assertEqual(result['故障窗口WiFi可见的系统测试域名数'], 0)
        self.assertEqual(result['恢复观察期WiFi可见的故障测试域名数'], 1)


class InstalledAssets(unittest.TestCase):
    def test_exact_package_and_service(self):
        data = MANAGE['package']()
        names = ('service.sh', 'rules.pf', 'local.wifi-dns-guard.plist', 'connectivity.py', 'recovery.py')
        self.assertEqual(MANAGE['ASSETS'], names)
        self.assertEqual(tuple(hashlib.sha256(blob).hexdigest() for blob in data), MANAGE['PINNED'])
        self.assertEqual(len(data), len(names))
        self.assertEqual(MANAGE['V1_PINNED'], (
            'ef73d91f27e4ddb1778daf71ced4b2f50927766079478e59d4520bba310ee337',
            'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b',
            'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d',
        ))
        info = plistlib.loads(data[2])
        self.assertEqual(info['ProgramArguments'], [
            '/Library/PrivilegedHelperTools/local.wifi-dns-guard/service.sh','run'])
        self.assertTrue(info['RunAtLoad'] and info['KeepAlive'])
        self.assertEqual((info['UserName'], info['GroupName']), ('root','wheel'))

    def test_check_rejects_overbroad_rule(self):
        rules = (ROOT/'长期保护/rules.pf').read_text()
        args = ('state = running\npid = 1001\n', 'anchor "com.apple/*" all\n', 'Status: Enabled\n')
        self.assertEqual(ACCEPT['check_program'](*args, rules), 1001)
        with self.assertRaises(RuntimeError):
            ACCEPT['check_program'](*args, rules.replace('port = 53', 'port = 443', 1))

    def test_service_change_or_counter_reset_rejected(self):
        counts = {key: 2 for key in ACCEPT['LABELS']}
        self.assertTrue(ACCEPT['same_resident']([(1001, counts), (1001, counts.copy())]))
        self.assertFalse(ACCEPT['same_resident']([(1001, counts), (1002, counts.copy())]))
        reduced = counts.copy()
        reduced['cxwifi534u'] = 0
        self.assertFalse(ACCEPT['same_resident']([(1001, counts), (1001, reduced)]))


if __name__ == '__main__':
    unittest.main()
