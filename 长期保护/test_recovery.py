"""Offline policy, command boundaries, and supervisor death regressions."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('recovery_unit', HERE/'recovery.py')
rec = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rec)
GUARD = 'a' * 64
GEN = 'b' * 64
HEALTHY = {'state': 'healthy'}
FAILED = {'state': 'unreachable', 'reason': 'system_dns-failed',
          'checks': [{'fixed_https': True, 'system_dns': False}] * 2}


def advance(prev, report, now=10010, guard=GUARD, path=GEN, **kwargs):
    return rec.next_step(prev, report, now, guard, path, **kwargs)


class SequencedRecovery(unittest.TestCase):
    def test_ring_keeps_repeated_states_and_resets_on_new_monitor(self):
        prev={}
        for seq in range(1,22):
            row={'seq':seq,'monitor_pid':102,'state':'healthy' if seq>=6 else 'unreachable'}
            prev={'history':rec.sample_history(prev,row),'sample':row}
        self.assertEqual([r['seq'] for r in prev['history']],list(range(10,22)))
        fresh=dict(row,seq=22,monitor_pid=103)
        self.assertEqual(rec.sample_history(prev,fresh),[fresh])
        gap=dict(row,seq=29)
        self.assertEqual(rec.sample_history(prev,gap),[gap])

    def test_full_outage_never_triggers_slow_health_probe(self):
        previous={'sample':{'state':'unreachable'}}
        site=dict(system_dns=True,fixed_https=False,named_https=False,proxy_https=False,
                  fixed={'rc':28},named={'rc':28},proxied={'rc':28})
        row=dict(state='unreachable',proxy_mode='loopback-connect',checks=[site]*2)
        self.assertFalse(rec.partially_recovered(previous,row))
        partial=dict(row,checks=[site,dict(site,fixed_https=True)])
        self.assertTrue(rec.partially_recovered(previous,partial))
        self.assertFalse(rec.partially_recovered({'sample':{'state':'healthy'}},partial))
        invalid=dict(row,checks=[dict(site,proxied={'rc':60}),dict(site,fixed_https=True)])
        self.assertFalse(rec.partially_recovered(previous,invalid))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.good = advance({}, HEALTHY, 10000)[0]
        self.bad = advance(self.good, FAILED, 10005)[0]

    def test_only_two_failing_resolvers_with_live_fixed_tls_allow_one_attempt(self):
        record, action = advance(self.bad, FAILED)
        self.assertEqual(action['action'], 'refresh')
        self.assertTrue(record['reserved'])
        for n in range(5):
            record, choice = advance(record, FAILED, 10030 + n*40)
            self.assertNotEqual(choice['action'], 'refresh')
        self.assertEqual(choice['delay'], 600)

    def test_full_outage_and_proxy_failure_never_issue_signals(self):
        for reason, fixed in [('fixed_https-failed', False), ('proxy_https-failed', True)]:
            r = {'state': 'unreachable', 'reason': reason,
                 'checks': [{'fixed_https': fixed, 'system_dns': True}] * 2}
            self.assertNotEqual(advance(self.bad, r)[1]['action'], 'refresh')

    def test_topology_changes_and_missing_evidence_cancel_streak(self):
        for guard, path in [(None, GEN), (GUARD, None), (GUARD, 'c'*64), ('c'*64, GEN)]:
            self.assertNotEqual(advance(self.bad, FAILED, guard=guard, path=path)[1]['action'], 'refresh')
        self.assertNotEqual(advance(self.bad, FAILED, changed=True)[1]['action'], 'refresh')

    def test_budget_persists_across_healthy_and_repeated_failures(self):
        h = self.good
        for index in range(3):
            for k in range(2):
                h, option = advance(h, FAILED, 10100+index*60+k*20)
            self.assertEqual(option['action']=='refresh', index < 2)
            h, option = advance(h, HEALTHY, 10150+index*60)
            self.assertEqual(option['reason'], 'recovery-observed')

    def test_reserve_and_verify_before_issuing_action(self):
        events=[]
        def persist(v): events.append(('write',v['reserved'],v.get('last_refresh')))
        def verify(): events.append('certify'); return GUARD, GEN
        def refresh():events.append('send'); return True
        selection = 'c' * 64
        before = dict(self.bad, pending_selection=selection)
        row, _=rec.step(before, FAILED, 10100, GUARD, GEN, persist=persist,
                        verify_context=verify, refresh=refresh, read_selection=lambda:selection)
        self.assertEqual(events,[('write',True,None),'certify','send',('write',True,'issued')])
        self.assertEqual(row['outcome'], 'verified-dns-only-failure')
        denied = Mock()
        r,_ = rec.step(before,FAILED,10100,GUARD,GEN,persist=persist,
                       verify_context=lambda:(None,None),refresh=denied,read_selection=lambda:selection)
        self.assertEqual(r['last_refresh'],'not-issued')
        denied.assert_not_called()

    def test_private_selection_denial_keeps_monitoring_without_resetting_resolver(self):
        selection = 'c' * 64
        for previous, stamp, expected_reason in (
                (self.bad, None, 'selection-unverified'),
                (dict(self.bad, pending_selection=selection), None, 'selection-unverified'),
                (dict(self.bad, pending_selection=selection), 'd' * 64, 'selection-changed')):
            refresh = Mock()
            row, _ = rec.step(previous, FAILED, 10100, GUARD, GEN, persist=lambda _:None,
                              verify_context=lambda:(GUARD, GEN), refresh=refresh,
                              read_selection=lambda:stamp)
            self.assertEqual(row['last_refresh'], 'not-issued')
            self.assertEqual(row['last_refresh_reason'], expected_reason)
            refresh.assert_not_called()
            self.assertEqual(advance(row, HEALTHY, 10115)[1]['reason'], 'recovery-observed')

    def test_healthy_never_claimed_from_action_or_stale_probe(self):
        r, _ = advance(self.bad,FAILED)
        self.assertEqual(r['last_healthy'],10000)
        self.assertEqual(advance(r, {'state':'unsupported'})[1]['action'], 'passive')
        self.assertNotEqual(advance({}, FAILED)[1]['action'], 'refresh')

    def test_probe_uses_bounded_public_cli_and_dropped_account(self):
        who = Mock()
        for flag,state,rc in [(True,'eligible',0),(False,'unreachable',1),(True,'unsupported',2)]:
            with patch.object(rec,'run',return_value=(rc,json.dumps({'state':state}).encode())) as f:
                self.assertEqual(rec.probe(who,topology=flag)['state'],state)
                args,timeout=f.call_args.args
                self.assertNotIn('--worker',args)
                self.assertNotIn('--topology-worker',args)
                self.assertEqual('--topology' in args,flag)
                self.assertIs(f.call_args.kwargs['account'],who)
                self.assertLessEqual(timeout,24)

    def test_signal_only_published_running_apple_service(self):
        responses=[(0,b'program = /tmp/mDNSResponder\nstate = running\n'),(1,b'')]
        with patch.object(rec,'run',side_effect=responses) as command:
            self.assertFalse(rec.refresh_resolver())
            self.assertTrue(all(c.args[0][1]=='print' for c in command.call_args_list))
        with patch.object(rec,'run',side_effect=[(0,b'program = /usr/sbin/mDNSResponder\nstate = running\n'),(0,b'')]) as command:
            self.assertTrue(rec.refresh_resolver())
            self.assertEqual(command.call_args_list[1].args[0],['/bin/launchctl','kill','SIGHUP',rec.LABELS[0]])

    def test_diagnostic_signal_coalesces_and_preserves_sample_history(self):
        q = rec.ProbeRequests()
        try:
            for _ in range(20):
                q.request()
            self.assertTrue(q.take(100))
            self.assertFalse(q.take(101))
            q.request(); q.request()
            self.assertFalse(q.take(103))
            self.assertFalse(q.take(109))
            self.assertTrue(q.take(110))
            self.assertFalse(q.take(120))
        finally:
            q.close()
        first = rec.sample_record({}, HEALTHY, 1, 2, (GUARD, GEN), 'scheduled')
        later = rec.sample_record({'sample': first}, FAILED, 3, 4, (GUARD, GEN), 'requested')
        self.assertEqual((later['seq'], later['state'], later['previous_state'], later['source']),
                         (2, 'unreachable', 'healthy', 'requested'))

    def test_short_sleep_rechecks_unchanged_network_without_waiting_for_healthy_interval(self):
        samples=[]
        requests=Mock()
        requests.take.return_value=False
        with patch.object(rec,'cancel_on_parent_exit',return_value=41), \
             patch.object(rec.os,'getppid',side_effect=[41,41,1]), \
             patch.object(rec,'ProbeRequests',return_value=requests), \
             patch.object(rec.signal,'signal'), \
             patch.object(rec,'read',return_value={}), \
             patch.object(rec,'system_wake_epoch',side_effect=[100,100,190]), \
             patch.object(rec.time,'time',return_value=200), \
             patch.object(rec,'context',return_value=(GUARD,GEN)), \
             patch.object(rec,'console_user'), \
             patch.object(rec,'probe',side_effect=lambda _,topology=False:({'state':'eligible'} if topology else HEALTHY)), \
             patch.object(rec,'save',side_effect=lambda _,row:samples.append(dict(row['sample']))):
            rec.monitor()
        self.assertEqual([(row['wake_epoch'],row['source']) for row in samples],
                         [(100,'scheduled'),(190,'scheduled')])

    @unittest.skipUnless(sys.platform=='darwin','Darwin process ownership watch')
    def test_real_usr1_wakes_monitor_without_mutating_scheduled_policy(self):
        with tempfile.TemporaryDirectory() as d:
            store = Path(d)/'result'
            failure = Path(d)/'fail'
            child = f"import sys;sys.path.insert(0,{str(HERE)!r});" + """
import recovery as r
import json
from pathlib import Path
p = Path(sys.argv[1]); flag = Path(sys.argv[2])
r.read = lambda path: {}
r.console_user = lambda: object()
r.context = lambda: ('a'*64, 'b'*64)
r.probe = lambda acct, topology=False: ({'state': 'eligible'} if topology
    else {'state': 'unreachable' if flag.exists() else 'healthy'})
def write(path, row):
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(row)); tmp.replace(p)
r.save = write
r.monitor()
"""
            proc = subprocess.Popen([sys.executable,'-IB','-c',child,str(store),str(failure)],
                                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
            try:
                def result_after(seq):
                    for _ in range(150):
                        if store.exists():
                            row = json.loads(store.read_text())
                            if row['sample']['seq'] >= seq:
                                return row
                        time.sleep(0.02)
                    self.fail('monitor failed to observe requested sample')
                first = result_after(1)
                failure.touch()
                started = time.time()
                proc.send_signal(signal.SIGUSR1)
                second = result_after(2)
                self.assertLess(time.time()-started, 3)
                self.assertEqual(second['sample']['state'], 'unreachable')
                self.assertEqual(second['sample']['previous_state'], 'healthy')
                self.assertEqual(second['sample']['source'], 'requested')
                self.assertEqual(second['sample']['monitor_pid'], proc.pid)
                for key in ('checked','next_check','failures','refresh_times','last_refresh'):
                    self.assertEqual(first[key], second[key])
            finally:
                proc.terminate();proc.wait(timeout=3)

    @unittest.skipUnless(sys.platform=='darwin','Darwin process ownership watch')
    def test_abrupt_supervisor_loss_terminates_worker_and_sleeping_subprocess(self):
        with tempfile.TemporaryDirectory() as d:
            flag=Path(d)/'finished'
            ready=Path(d)/'probe-started'
            imports=f'import sys;sys.path.insert(0,{str(HERE)!r});import recovery as r;'
            task=('import os,signal,time,pathlib;pathlib.Path('+repr(str(ready))+').write_text(str(os.getpid()));time.sleep(45)')
            middle=imports+'''r.cancel_on_parent_exit()
try:
    r.run([sys.executable,'-IB','-c',sys.argv[2]],45)
finally:
    from pathlib import Path
    Path(sys.argv[1]).touch()
'''
            outer='import subprocess,sys,time;subprocess.Popen(sys.argv[1:]);time.sleep(45)'
            supervisor=subprocess.Popen([sys.executable,'-IB','-c',outer,sys.executable,'-IB','-c',middle,str(flag),task],
                                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(200):
                    if ready.exists() and ready.read_text():break
                    time.sleep(.02)
                self.assertTrue(ready.exists())
                pid=int(ready.read_text())
                supervisor.kill();supervisor.wait(timeout=2)
                for _ in range(200):
                    if flag.exists():break
                    time.sleep(.02)
                self.assertTrue(flag.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid,0)
            finally:
                if supervisor.poll() is None:supervisor.kill();supervisor.wait(timeout=2)
                if ready.exists() and not flag.exists():
                    try:os.kill(int(ready.read_text()),signal.SIGKILL)
                    except ProcessLookupError:pass


if __name__=='__main__':
    unittest.main()
