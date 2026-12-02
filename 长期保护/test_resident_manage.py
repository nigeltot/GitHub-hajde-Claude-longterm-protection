"""Management entry-point and state transitions with system calls and probes replaced."""
import contextlib
import copy
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('resident_manage', HERE / 'resident_manage.py')
manager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manager)
entry = manager.module('manage')
OWNER = {'token': 'c' * 32, 'port': 56789, 'phase': 'enabled'}
LIVE = {'staged': True, 'loaded': True, 'registered': True, 'pid': 123,
        'metrics': {'pid': 123, 'port': 56789, 'instance': 'born', 'remaining_s': 99, 'ready': True}}
ACTIVE_PROFILE = dict(OWNER, source='managed', compiled='managed', effective=True)
RESTORED = {'phase': 'restored', 'source': 'original', 'compiled': 'original', 'restored_receipt': True}
PROOF = {'accepted': True, 'registered_verified': True, 'restored_disabled': True,
         'profile_restored': True, 'token': OWNER['token'], 'port': OWNER['port']}


class Management(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.apps = self.patch('check_apps')
        self.enrolled = self.patch('enrolled_path', return_value=('identity','binding','peer'))
        self.path = self.patch('network_path', return_value=('utun55', ('127.0.0.1', 9090)))
        self.clear = self.patch('namespace_clear')
        self.profile = self.patch('profile_status', return_value=RESTORED)
        self.job = self.patch('node').return_value
        self.job.status.return_value = LIVE
        self.job.ready.return_value = LIVE['metrics']
        row = dict.fromkeys(('system_dns', 'named_https', 'fixed_https', 'proxy_https'), True)
        self.probe = self.patch('connectivity', return_value={
            'state': 'healthy', 'proxy_mode': 'loopback-connect',
            'checks': [dict(row,target='one.one.one.one'), dict(row,target='dns.google')]})
        self.tx = mock.Mock()
        self.tx.identity.return_value = None
        self.pf_state = ('disabled', False)
        self.pf_actions = []
        self.report = {}

    def patch(self, name, **kwargs):
        return self.stack.enter_context(mock.patch.object(manager, name, **kwargs))

    def pf(self, action, report):
        self.pf_actions.append(action)
        if action == 'status':
            report['最终常驻状态'], report['运行中规则已验证'] = self.pf_state
            report['防火墙运行实例摘要'] = 'a'*64
        else:
            self.pf_state = ('absent' if action == 'uninstall' else 'disabled', False)

    def run_action(self, verb):
        manager.manage_locked(verb, self.report, self.pf, self.tx)

    def activate(self, *_):
        self.tx.identity.return_value = OWNER
        self.profile.return_value = ACTIVE_PROFILE
        self.pf_state = ('enabled', True)
        return PROOF

    def test_normal_enable_reads_back_same_instance_without_plain_dns_fallback(self):
        self.tx.enable.side_effect = self.activate
        self.run_action('enable')
        self.assertTrue(self.report['可使用Claude'])
        self.assertEqual(self.report['组合保护状态'], 'enabled')
        self.assertEqual(self.pf_actions, ['status'] * 3)
        self.tx.enable.assert_called_once()
        self.apps.assert_called_once()

    def test_still_enabled_and_unhealthy_during_outage(self):
        self.activate()
        self.probe.return_value['checks'][1]['proxy_https'] = False
        self.run_action('enable')
        self.assertFalse(self.report['可使用Claude'])
        self.assertEqual(self.report['组合保护状态'], 'enabled')
        self.tx.enable.assert_not_called()
        self.tx.disable.assert_not_called()

    def test_short_lived_worker_and_short_lived_pf_cannot_mark_claude_ready(self):
        self.activate()
        self.job.status.side_effect = [LIVE, dict(LIVE, pid=234)]
        self.run_action('status')
        self.assertFalse(self.report['可使用Claude'])
        self.job.status.side_effect = None
        self.probe.side_effect = lambda: setattr(self, 'pf_state', ('scheduled', False)) or {}
        self.run_action('status')
        self.assertEqual(self.report['组合保护状态'], '配置待核对')

    def test_cache_expired_or_profile_mismatch_skips_internet_probe(self):
        self.activate()
        self.job.ready.side_effect = RuntimeError('expired')
        self.run_action('status')
        self.assertFalse(self.report['本机节点缓存可用'])
        self.probe.assert_not_called()
        self.profile.return_value = dict(ACTIVE_PROFILE, port=64444)
        self.run_action('status')
        self.probe.assert_not_called()
        self.tx.disable.assert_not_called()

    def test_changed_live_upstream_during_probe_cannot_mark_claude_ready(self):
        self.activate()
        self.enrolled.side_effect = [True, False]
        self.run_action('status')
        self.assertFalse(self.report['当前节点与本机登记一致'])
        self.assertFalse(self.report['可使用Claude'])
        self.tx.disable.assert_not_called()

    def timeout_row(self,index=1):
        result=copy.deepcopy(self.probe.return_value)
        result['state']='unreachable'
        result['checks'][index].update(proxy_https=False,proxied={'rc':28,'verify_rc':0,'timings_ms':{'total':12000}})
        return result

    def empty_reply_samples(self):
        healthy = copy.deepcopy(self.probe.return_value)
        healthy.update(wifi_if='en0', tunnel_if='utun1', reason='checks-passed')
        for site in healthy['checks']:
            for kind in ('fixed', 'named', 'proxied'):
                site[kind] = dict(rc=0, http=200, verify_rc=0, connect_http=200 if kind == 'proxied' else 0)
        partial = copy.deepcopy(healthy)
        partial.update(state='unreachable', reason='fixed_https-failed')
        partial['checks'][1].update(fixed_https=False, fixed=dict(rc=52, http=0, verify_rc=0, connect_http=0,
            timings_ms=dict(namelookup=0, connect=0, appconnect=2393, starttransfer=0, total=11623)))
        return partial, healthy

    def test_one_verified_empty_reply_requires_a_new_complete_round(self):
        partial, healthy = self.empty_reply_samples()
        self.probe.side_effect = [partial, healthy]
        records = []
        self.assertEqual(manager.confirm_live(lambda:'stable', records), healthy)
        self.assertEqual([r['outcome'] for r in records], ['empty-reply-retry', 'passed'])
        self.probe.side_effect = [partial] * 3
        records = []
        with self.assertRaisesRegex(manager.LiveCheckError, 'full-check-empty-reply'):
            manager.confirm_live(lambda:'stable', records)
        self.assertEqual(len(records), 3)

        healthy['checks'][0]['proxied'].pop('http')
        self.probe.side_effect = [partial, healthy]
        with self.assertRaisesRegex(manager.LiveCheckError, 'full-check-failed'):
            manager.confirm_live(lambda:'stable', [])

    def test_empty_reply_never_retries_on_ambiguous_or_multiple_failures(self):
        partial, _ = self.empty_reply_samples()
        altered = [
            (('checks', 1, 'fixed', 'verify_rc'), 60), (('checks', 1, 'fixed', 'http'), 503),
            (('checks', 1, 'fixed', 'connect_http'), 200), (('checks', 1, 'fixed', 'rc'), 35),
            (('checks', 1, 'fixed', 'timings_ms', 'appconnect'), 0),
            (('checks', 1, 'fixed', 'timings_ms', 'connect'), 2394),
            (('checks', 1, 'fixed', 'timings_ms', 'starttransfer'), 1),
            (('checks', 1, 'fixed', 'timings_ms', 'total'), 12001),
            (('checks', 1, 'fixed', 'timings_ms', 'total'), None),
            (('checks', 1, 'fixed', 'verify_rc'), None),
            (('checks', 1, 'named_https'), False), (('checks', 0, 'system_dns'), False),
            (('checks', 0, 'fixed_https'), False), (('checks', 0, 'proxied', 'connect_http'), None),
            (('reason',), 'topology-changed-during-probe'), (('state',), 'unsupported'),
        ]
        for keys, value in altered:
            with self.subTest(keys=keys, value=value):
                check = copy.deepcopy(partial)
                parent = check
                for key in keys[:-1]:
                    parent = parent[key]
                if value is None:
                    del parent[keys[-1]]
                else:
                    parent[keys[-1]] = value
                self.probe.side_effect = [check]
                with self.assertRaisesRegex(manager.LiveCheckError, 'full-check-failed'):
                    manager.confirm_live(lambda:'stable', [])

    def test_identity_changes_between_empty_reply_and_retry_skip_next_probe(self):
        partial, _ = self.empty_reply_samples()
        self.probe.side_effect = [partial]
        with self.assertRaisesRegex(manager.LiveCheckError, 'identity-changed'):
            manager.confirm_live(mock.Mock(side_effect=['guard', 'guard', 'changed']), [])
        self.probe.assert_called_once()

    def test_only_a_single_complete_round_can_pass(self):
        samples = [self.timeout_row(0),self.timeout_row(1),self.probe.return_value]
        self.probe.side_effect=samples
        outcomes=[]
        self.assertEqual(manager.confirm_live(lambda:('guard','node'),outcomes),samples[-1])
        self.assertEqual([r['outcome'] for r in outcomes],['timeout-retry','timeout-retry','passed'])
        self.assertEqual(outcomes[0]['check']['checks'][0]['proxied']['timings_ms']['total'],12000)
        self.probe.side_effect=[samples[0],samples[1],samples[0]]
        with self.assertRaisesRegex(manager.LiveCheckError,'full-check-timed-out'):
            manager.confirm_live(lambda:('guard','node'),[])

    def test_identity_change_or_budget_exhaustion_stops_further_requests(self):
        self.probe.side_effect=[self.timeout_row(),self.probe.return_value]
        state={'path':1}
        def changing():
            state['path']+=1
            return state
        with self.assertRaisesRegex(manager.LiveCheckError,'identity-changed'):
            manager.confirm_live(changing,[])
        self.assertEqual(self.probe.call_count,1)
        with self.assertRaisesRegex(manager.LiveCheckError,'insufficient-window'):
            manager.confirm_live(lambda:'stable',[],remaining=lambda:72)
        self.assertEqual(self.probe.call_count,1)

    def test_registered_and_active_paths_use_the_same_private_digest(self):
        enrolled=('fingerprint','wifi-binding','private-outer-endpoint')
        network=('utun55',('127.0.0.1',9090),'configuration')
        stamp=manager.path_stamp(OWNER,LIVE,'f'*64,enrolled,network)
        self.assertEqual(len(stamp),64)
        self.assertNotIn('private',stamp)
        self.assertEqual(stamp,manager.path_stamp(dict(OWNER,phase='armed'),LIVE,'f'*64,enrolled,network))
        self.assertNotEqual(stamp,manager.path_stamp(OWNER,LIVE,'a'*64,enrolled,network))
        self.activate()
        self.report['registered_readback']={'path_stamp':'b'*64}
        self.run_action('status')
        self.probe.assert_not_called()
        self.assertFalse(self.report['登记路径一致'])

    def test_permanent_tls_failure_and_duplicate_target_never_retry(self):
        partial=self.timeout_row()
        partial['checks'][1]['proxied']['verify_rc']=20
        duplicate=copy.deepcopy(self.probe.return_value)
        duplicate['checks'][1]['target']='one.one.one.one'
        for check in (partial,duplicate):
            self.probe.return_value=check
            self.probe.reset_mock()
            with self.assertRaisesRegex(manager.LiveCheckError,'full-check-failed'):
                manager.confirm_live(lambda:'same',[])
            self.assertEqual(self.probe.call_count,1)

    def test_legacy_registration_is_identified_and_can_be_disabled_without_an_online_check(self):
        self.pf_state = ('enabled', True)
        self.run_action('status')
        self.assertFalse(self.report['可使用Claude'])
        with self.assertRaises(RuntimeError):
            self.run_action('install')
        self.tx.enable.assert_not_called()
        self.run_action('disable')
        self.assertEqual(self.report['组合保护状态'], 'disabled')
        self.assertIn('disable', self.pf_actions)
        self.probe.assert_not_called()

    def test_ownerless_profile_or_job_collision_never_runs_root_teardown(self):
        self.profile.return_value = dict(RESTORED, compiled='conflict')
        with self.assertRaises(RuntimeError):
            self.run_action('uninstall')
        self.profile.return_value = RESTORED
        self.clear.side_effect = RuntimeError('foreign')
        with self.assertRaises(RuntimeError):
            self.run_action('disable')
        self.assertEqual(self.pf_actions, [])
        self.tx.disable.assert_not_called()

    def test_integrated_disable_confirms_original_profile_even_offline(self):
        self.activate()
        def stopped(report, action):
            self.assertEqual(action, 'uninstall')
            self.pf_state = ('absent', False)
            self.profile.return_value = RESTORED
            self.tx.identity.return_value = None
            return {'disabled': True, 'profile_restored': True, 'network': 'Disconnected'}
        self.tx.disable.side_effect = stopped
        self.run_action('uninstall')
        self.assertEqual(self.report['组合保护状态'], 'disabled')
        self.assertFalse(self.report['可使用Claude'])
        self.probe.assert_not_called()

    def test_restore_receipt_cannot_mask_remaining_job_or_wrong_pf_baseline(self):
        self.tx.rehearsal.return_value = PROOF
        self.clear.side_effect = [None, RuntimeError('still loaded')]
        with self.assertRaisesRegex(RuntimeError, 'still loaded'):
            self.run_action('--rehearsal')
        self.clear.side_effect = None
        self.tx.rehearsal.side_effect = lambda _: setattr(self, 'pf_state', ('absent', False)) or PROOF
        with self.assertRaisesRegex(RuntimeError, '原状恢复'):
            self.run_action('--rehearsal')

    def test_rehearsal_must_confirm_all_proofs_and_exact_previous_disabled_state(self):
        for key in ('accepted', 'restored_disabled', 'profile_restored', 'registered_verified'):
            with self.subTest(key=key):
                self.tx.rehearsal.return_value = dict(PROOF, **{key: False})
                with self.assertRaises(RuntimeError):
                    self.run_action('--rehearsal')
        self.tx.rehearsal.return_value = PROOF
        self.run_action('--rehearsal')
        self.assertEqual(self.report['组合保护状态'], 'disabled')
        self.tx.enable.assert_not_called()

    def test_prevents_managing_with_claude_open_and_still_permits_status(self):
        self.apps.side_effect = RuntimeError('Claude active')
        for action in ('enable', '--rehearsal', 'disable', 'uninstall'):
            with self.subTest(action=action), self.assertRaisesRegex(RuntimeError, 'Claude active'):
                self.run_action(action)
        self.run_action('status')
        self.assertEqual(set(self.pf_actions), {'status'})
        self.tx.enable.assert_not_called()
        self.tx.disable.assert_not_called()
        self.tx.rehearsal.assert_not_called()

    def test_user_entry_delegates_every_resident_action(self):
        resident = mock.Mock()
        resident.dispatch.side_effect = lambda action, report, worker: report.update(可使用Claude=True)
        modules = mock.Mock()
        for verb in ('install', 'enable', 'status', 'disable', 'stop', 'uninstall', '--rehearsal'):
            with self.subTest(verb=verb), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(entry.sys, 'argv', ['manage.py', verb]))
                stack.enter_context(mock.patch.object(entry.sys.stdin, 'isatty', return_value=True))
                stack.enter_context(mock.patch.object(entry.os, 'umask'))
                stack.enter_context(mock.patch.object(entry.os, 'geteuid', return_value=502))
                stack.enter_context(mock.patch.object(entry.signal, 'signal'))
                stack.enter_context(mock.patch.object(entry, 'network_snapshot', return_value={'wifi': 'On'}))
                stack.enter_context(mock.patch.object(entry, 'save_report'))
                stack.enter_context(mock.patch.object(entry.importlib.util, 'spec_from_file_location', return_value=modules))
                stack.enter_context(mock.patch.object(entry.importlib.util, 'module_from_spec', return_value=resident))
                execute = stack.enter_context(mock.patch.object(entry.subprocess, 'run', return_value=mock.Mock(returncode=0)))
                legacy = stack.enter_context(mock.patch.object(entry.subprocess, 'call'))
                self.assertEqual(entry.main(), 0)
                self.assertEqual(resident.dispatch.call_args.args[0], 'disable' if verb == 'stop' else verb)
                self.assertEqual(execute.call_args_list, [mock.call(['/usr/bin/sudo', '-v']), mock.call(['/usr/bin/sudo', '-k'])])
                legacy.assert_not_called()

    def test_final_readback_error_revokes_overall_acceptance_without_losing_transaction_evidence(self):
        resident = mock.Mock()
        def late_error(action, report, local_pf):
            report.update(PROOF)
            raise RuntimeError('unconfirmed final readback')
        resident.dispatch.side_effect = late_error
        for action in ('enable', '--rehearsal'):
            with self.subTest(action=action), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(entry.sys, 'argv', ['manage.py', action]))
                stack.enter_context(mock.patch.object(entry.sys.stdin, 'isatty', return_value=True))
                stack.enter_context(mock.patch.object(entry.os, 'umask'))
                stack.enter_context(mock.patch.object(entry.os, 'geteuid', return_value=502))
                stack.enter_context(mock.patch.object(entry.signal, 'signal'))
                stack.enter_context(mock.patch.object(entry, 'network_snapshot', return_value={'wifi': 'On'}))
                store = stack.enter_context(mock.patch.object(entry, 'save_report'))
                stack.enter_context(mock.patch.object(entry.importlib.util, 'spec_from_file_location', return_value=mock.Mock()))
                stack.enter_context(mock.patch.object(entry.importlib.util, 'module_from_spec', return_value=resident))
                stack.enter_context(mock.patch.object(entry.subprocess, 'run', return_value=mock.Mock(returncode=0)))
                stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                self.assertNotEqual(entry.main(), 0)
                report = store.call_args.args[0]
                self.assertFalse(report['accepted'])
                self.assertTrue(report['registered_verified'])

    def test_same_user_lock_excludes_concurrent_cli_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            support = home / 'Library' / 'Application Support' / 'Mac-DNS-断线验证'
            support.parent.mkdir(parents=True)
            with mock.patch.object(manager.Path, 'home', return_value=home), mock.patch.object(manager, 'SUPPORT', support):
                with manager.management_lock():
                    with self.assertRaisesRegex(RuntimeError, '已有管理操作'):
                        with manager.management_lock():
                            self.fail('concurrent entry')
                lock = support / 'management.lock'
                lock.unlink()
                lock.symlink_to(home / 'unrelated')
                with self.assertRaises(OSError):
                    with manager.management_lock():
                        self.fail('foreign lock')


if __name__ == '__main__':
    unittest.main()
