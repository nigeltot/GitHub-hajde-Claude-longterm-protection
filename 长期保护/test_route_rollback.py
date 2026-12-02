"""Offline route-trial crash ordering, receipt and fallback checks."""
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import TestCase, main, mock

spec = importlib.util.spec_from_file_location('trial_root', Path(__file__).with_name('trial_root.py'))
root = importlib.util.module_from_spec(spec)
spec.loader.exec_module(root)
TOKEN = 'd' * 32


class RouteRollback(TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.state = {'route_reload_token': TOKEN, 'route_profile_restored': True}
        self.meta = {'mode': root.ROUTE, 'old_version': 'legacy', 'boot': 'same'}
        self.patch('save')

    def patch(self, name, **kwargs):
        return self.stack.enter_context(mock.patch.object(root, name, **kwargs))

    def restore_from_disabled_baseline(self):
        def registration_exists(path):
            self.assertEqual(Path(path), root.REGISTERED)
            return False

        with mock.patch.object(root.os.path, 'lexists', side_effect=registration_exists):
            root.restore(self.meta, self.state, 'owner-exited')

    def test_guard_precedes_release_and_final_https(self):
        order = []
        self.patch('boot', return_value='same')
        self.patch('info', side_effect=['Enabled', 'Disabled'])
        self.patch('show', return_value='rule')
        self.patch('clear')
        self.patch('own_token', return_value=None)
        self.patch('loaded', return_value=False)
        self.patch('resident_job', return_value=None)
        self.patch('bundle', return_value='legacy')
        self.patch('unlock')
        self.patch('PLIST', new=Path('/nonexistent/test-route.plist'))
        self.patch('restore_candidate', side_effect=lambda m: order.append('release'))
        def reload(state, stage):
            order.append(stage)
            state['route_original_reloaded'] = True
        self.patch('reload_route_vpn', side_effect=reload)
        self.patch('wait_vpn',return_value=True)
        self.patch('original_https', side_effect=lambda m,timeout: order.append('https') or {'ok':True})
        self.state.update(mutated=True, candidate_intent=True)
        self.restore_from_disabled_baseline()
        self.assertEqual(order, ['guarded', 'release', 'https'])
        self.assertTrue(self.state['restored'] and self.state['route_https_healthy'])
        self.assertTrue(self.state['rollback_configuration_restored'] and self.state['rollback_connectivity_verified'])

    def test_no_receipt_never_reloads_unknown_profile(self):
        self.state['route_profile_restored'] = False
        self.patch('route_receipt', return_value=False)
        reload = self.patch('reload_route_vpn')
        start = self.patch('start_original_vpn')
        self.patch('wait_vpn', return_value=True)
        probe=self.patch('original_https')
        root.finish_route_recovery(self.meta, self.state)
        start.assert_called_once()
        reload.assert_not_called()
        self.assertFalse(self.state['route_profile_restored'])
        self.assertFalse(self.state.get('route_original_reloaded',False))
        probe.assert_not_called()

    def test_slow_site_retries_same_original_tunnel_without_bouncing_it(self):
        self.state['route_original_reloaded'] = True
        probe=self.patch('original_https', side_effect=[{'ok':False,'reason':'https-failed'},{'ok':True}])
        retry = self.patch('reload_route_vpn')
        self.patch('start_original_vpn')
        self.patch('wait_vpn', return_value=True)
        root.finish_route_recovery(self.meta,self.state)
        retry.assert_not_called()
        self.assertEqual(probe.call_count,2)
        self.assertTrue(all(0<row.kwargs['timeout']<=23 for row in probe.call_args_list))
        self.assertTrue(self.state['route_https_healthy'])

    def test_offline_after_config_restoration_stops_after_two_fresh_probes(self):
        self.state.update(route_original_reloaded=True,route_https_healthy=True,mutated=True)
        for name,value in [('boot','same'),('info','Disabled'),('own_token',None),('loaded',False),
                           ('resident_job',None),('bundle','legacy'),('wait_vpn',True)]:
            self.patch(name,return_value=value)
        self.patch('clear')
        self.patch('unlock')
        self.patch('PLIST',new=Path('/nonexistent/test-route.plist'))
        self.state['route_guarded_attempt']=True
        restart=self.patch('reload_route_vpn')
        probe=self.patch('original_https',return_value={'ok':False,'reason':'deadline'})
        self.restore_from_disabled_baseline()
        self.assertTrue(self.state['rollback_configuration_restored'])
        self.assertFalse(self.state['restored'] or self.state['rollback_connectivity_verified'])
        self.assertEqual(probe.call_count,2)
        root.finish_route_recovery(self.meta,self.state)
        self.assertEqual(probe.call_count,2)
        restart.assert_not_called()

    def test_expired_overall_deadline_allows_local_recovery_but_never_starts_health_probes(self):
        self.state['route_probe_deadline']=0
        self.state['route_baseline_attempt']=True
        self.state['route_original_start_requested']=True
        self.patch('wait_vpn',side_effect=[False,True])
        start=self.patch('start_original_vpn')
        probe=self.patch('original_https')
        root.finish_route_recovery(self.meta,self.state)
        start.assert_called_once()
        probe.assert_not_called()
        self.assertFalse(self.state['route_https_healthy'])

    def test_restart_after_baseline_stop_does_not_loop(self):
        self.state.update(route_original_reloaded=False, route_baseline_attempt=True)
        retry = self.patch('reload_route_vpn')
        start = self.patch('start_original_vpn')
        self.patch('wait_vpn',return_value=False)
        root.finish_route_recovery(self.meta,self.state)
        start.assert_called_once()
        retry.assert_not_called()
        self.assertFalse(self.state['route_https_healthy'])

    def test_receipt_checks_token_mode_and_symlink(self):
        if os.geteuid()==0:
            self.skipTest('read test as console user')
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            line = next(line for line in root.RECEIPT_CHECK.splitlines() if line.startswith('folder = '))
            program = root.RECEIPT_CHECK.replace(line, 'folder = Path(' + repr(tmp) + ')')
            def check(mode):
                return subprocess.run([sys.executable,'-I','-B','-c',program,TOKEN,mode],
                                      capture_output=True,timeout=3).returncode
            self.assertEqual(check('ready'),0)
            file = folder/'restored.json'
            record = {'version':1, 'trial':TOKEN,'profile_restored':True,'compiled_restored':True}
            file.write_text(json.dumps(record))
            file.chmod(0o600)
            self.assertEqual(check('restored'),0)
            self.assertNotEqual(check('ready'),0)
            file.write_text(json.dumps(dict(record,trial='c'*32)))
            self.assertNotEqual(check('restored'),0)
            file.rename(folder/'other')
            file.symlink_to(folder/'other')
            self.assertNotEqual(check('restored'),0)

    def test_restored_health_requires_two_pins_and_unchanged_tunnel(self):
        source = """
TARGETS = {'one.example':'192.0.2.1','two.example':'192.0.2.2'}
import threading
both=threading.Barrier(2)
calls = []
def topology():
    return {'tunnel_if': 'utun42'}, None, None
def curl(host, interface, pin, *, healthy_control):
    assert interface == 'utun42' and pin == TARGETS[host] and healthy_control is True
    both.wait(timeout=.5)
    calls.append(host)
    return {'ok': True,'rc':0,'http':200,'verify_rc':0}
"""
        for suffix, expected in [
                ("\nprevious = topology\ndef topology():\n"
                 "    if calls: assert set(calls) == set(TARGETS)\n    return previous()\n", 0),
                ("\noriginal = topology\ndef topology():\n    if calls: return {},None,'changed'\n"
                 "    return original()\n", 11),
                ("\ndef curl(host, interface, pin, *, healthy_control): return {'ok':host == 'one.example'}\n", 12)]:
            completed = subprocess.run([sys.executable,'-I','-B','-c',root.PINNED_ROUTE_HEALTH],
                                       input=(source + suffix).encode(), capture_output=True, timeout=2)
            self.assertEqual(completed.returncode, expected)

    def test_parent_accepts_only_two_complete_numeric_checks_in_same_probe(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            (base/'retired').mkdir()
            source=base/'retired'/'connectivity.py'
            source.write_bytes(b'reviewed fixture')
            self.patch('BASE',new=base)
            current=list(root.CURRENT)
            current[3]=sha256(source.read_bytes()).hexdigest()
            self.patch('CURRENT',new=tuple(current))
            self.patch('secure',return_value=True)
            run=self.patch('route_user_check')
            row=[0,200,0,600,800,930]
            for rc,data,ok in [(0,[row,row],True),(0,[row],False),(0,[row,[0,302,11,4,5,7]],False),
                               (0,[row,[0,200,0,4,'sensitive data',7]],False),(11,[row,row],False),
                               (None,[],False)]:
                run.return_value=(rc,json.dumps(data).encode())
                result=root.original_https(self.meta,timeout=20)
                self.assertIs(result['ok'],ok)
                self.assertNotIn('sensitive',json.dumps(result))


if __name__ == '__main__':
    main()
