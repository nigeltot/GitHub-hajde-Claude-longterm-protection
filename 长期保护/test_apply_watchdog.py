"""File/inode crash-point simulations; no administrator, network, or system mutations."""
import contextlib
import copy
import importlib.util
from pathlib import Path
import tempfile
import time
from unittest import TestCase, main, mock

HERE=Path(__file__).resolve().parent

def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'))
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

wd,client=load('trial_root'),load('trial_watchdog')


class ApplyTests(TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for k,path in {'INSTALL':root/'candidate', 'OLD':root/'backup','PLIST':root/'watchdog.plist',
                       'RUNTIME':root/'runtime','REGISTERED':root/'public.plist'}.items():
            self.patch(wd,k,new=path)
        now=time.time()
        self.meta={'mode':'apply','boot':'boot','client':100,'stamp':'stamp'}
        self.sample={'monitor_pid':5,'seq':4,'state':'healthy','previous_state':'unreachable','guard':'f'*64,
                     'generation':'e'*64,'start':now-1,'end':now}
        self.live={'pid':42,'sample':self.sample,'runtime_token':'a'*64}
        loss=copy.deepcopy(self.live)
        loss['sample'].update(state='unreachable',previous_state='healthy',seq=3)
        self.state={'phase':'guard','loss':loss,'recover_at':now-2,'fault_hits':1,'guard_before_fault':2,
                    'until':now+60}
        self.disk=copy.deepcopy(self.state)
        wd.INSTALL.mkdir()
        (wd.INSTALL/'launch.plist').write_text('owned-by-test')
        wd.RUNTIME.mkdir()
        (wd.RUNTIME/'reference').write_text('Token : 2')
        self.patch(wd,'secure',return_value=True)
        self.patch(wd,'bundle',return_value='candidate')
        self.patch(wd,'show',return_value='')
        self.patch(wd,'resident_status',return_value=self.live)
        self.patch(wd,'status_counts',return_value=3)
        self.patch(wd,'boot',return_value='boot')
        self.patch(wd,'owner_stamp',return_value='stamp')
        self.patch(wd,'read',side_effect=lambda k:copy.deepcopy(self.disk))
        self.patch(wd,'save',side_effect=self.store)
        self.patch(wd,'unlock')
        self.patch(wd,'info',return_value='Enabled')
        self.patch(wd,'own_token',return_value='1')
        self.patch(wd,'references',return_value={'1':None,'2':None})

    def patch(self,mod,name,**args):
        return self.stack.enter_context(mock.patch.object(mod,name,**args))

    def store(self,key,obj):
        self.disk=copy.deepcopy(obj)

    def publish(self):
        return wd.publish_candidate(self.meta,self.state,'d'*64,time.monotonic()+60)

    def test_window_accepts_endpoint_ipaddress_values(self):
        import ipaddress,json
        addresses=tuple(map(ipaddress.ip_address,('192.0.2.2','198.51.100.12','2001:db8::1','2001:db8::2')))
        peers=[(addresses[0],addresses[1],444),(addresses[2],addresses[3],444)]
        with mock.patch.object(client,'root',return_value={}) as root, mock.patch.object(client.Window,'wait'):
            client.Window('trial',1234,peers)
        wire=json.loads(root.call_args.args[-1])
        self.assertEqual(wire,[[str(s),str(d),p] for s,d,p in peers])

    def test_rejects_trial_mode_or_missing_real_fault_even_with_candidate_ready(self):
        with self.assertRaisesRegex(RuntimeError,'outage'):
            wd.publish_candidate(dict(self.meta,mode='trial'),self.state,'a'*64,time.monotonic()+60)
        self.state['fault_hits']=0
        with self.assertRaisesRegex(RuntimeError,'outage'):
            self.publish()
        self.assertFalse(wd.REGISTERED.exists())

    def test_intent_without_link_is_harmless(self):
        self.patch(wd.os,'link',side_effect=OSError('simulated loss'))
        # The journal already persists before link() is attempted.
        with self.assertRaises(OSError):
            self.publish()
        self.assertIn('publish_intent',self.disk)
        self.assertNotIn('committed',self.disk)
        wd.revoke_intent(self.disk)
        self.assertFalse(wd.REGISTERED.exists())

    def test_dead_after_link_before_commit_revokes_only_our_inode(self):
        def interrupted(key,obj):
            if obj.get('committed'):
                raise OSError('simulated power loss before durable marker')
            self.store(key,obj)
        self.patch(wd,'save',side_effect=interrupted)
        with self.assertRaises(OSError):
            self.publish()
        self.assertTrue(wd.REGISTERED.samefile(wd.INSTALL/'launch.plist'))
        self.assertNotIn('committed',self.disk)
        wd.revoke_intent(self.disk)
        self.assertFalse(wd.REGISTERED.exists())
        self.assertTrue((wd.INSTALL/'launch.plist').is_file())

    def test_refuses_foreign_replacement_after_uncommitted_link(self):
        self.publish()
        wd.REGISTERED.unlink()
        wd.REGISTERED.write_text('other')
        with self.assertRaisesRegex(RuntimeError,'unexpected-persistent'):
            wd.revoke_intent(self.disk)
        self.assertEqual(wd.REGISTERED.read_text(),'other')

    def test_owner_exit_prevents_commit(self):
        self.patch(wd,'owner_stamp',return_value='')
        with self.assertRaisesRegex(RuntimeError,'expired'):
            self.publish()
        self.assertNotIn('committed',self.disk)
        wd.revoke_intent(self.disk)
        self.assertFalse(wd.REGISTERED.exists())

    def test_same_generation_monitor_is_required(self):
        self.sample['generation']='c'*64
        with self.assertRaisesRegex(RuntimeError,'replaced'):
            self.publish()
        self.assertFalse(wd.REGISTERED.exists())

    def test_after_durable_commit_restart_keeps_guard_and_only_releases_trial_reference(self):
        old_mem=copy.deepcopy(self.state)
        self.publish()
        self.assertTrue(self.disk['committed'])
        self.assertTrue(wd.REGISTERED.samefile(wd.INSTALL/'launch.plist'))
        self.patch(wd,'own_token',return_value='1')
        self.patch(wd,'references',side_effect=[{'1':None,'2':None},{'2':None}])
        cmds=self.patch(wd,'cmd')
        wd.restore(self.meta,old_mem,'watchdog-restarted')
        self.assertEqual(self.disk['phase'],'applied')
        self.assertFalse(self.disk['restored'])
        self.assertTrue(wd.REGISTERED.exists())
        cmds.assert_called_once_with([wd.PF,'-X','1'])

    def test_shared_or_lost_reference_prevents_durable_commit(self):
        self.patch(wd,'own_token',return_value='2')
        with self.assertRaisesRegex(RuntimeError,'independent-pf'):
            self.publish()
        self.assertNotIn('committed',self.disk)
        wd.revoke_intent(self.disk)
        self.assertFalse(wd.REGISTERED.exists())

    def test_cannot_release_candidate_reference(self):
        self.publish()
        self.patch(wd,'own_token',return_value='2')
        cmds=self.patch(wd,'cmd')
        with self.assertRaisesRegex(RuntimeError,'independent-pf'):
            wd.finish_committed(self.meta,self.disk)
        cmds.assert_not_called()
        self.assertTrue(wd.REGISTERED.exists())

    def test_exact_apple_default_hook_whitelist(self):
        wd.check_default_hook('scrub-anchor "com.apple/*" all fragment reassemble\ndummynet-anchor "com.apple/*" all\nanchor "com.apple/*" all')
        for extra in ['pass out all', 'anchor "other/*" all', 'scrub-anchor "com.apple/*" all no-df',
                      'dummynet-anchor "com.apple/*" all from any', 'anchor "com.apple/*" all']:
            with self.assertRaises(RuntimeError):
                wd.check_default_hook('anchor "com.apple/*" all\n'+extra)

    def test_complete_sample_retries_and_never_combines_sites(self):
        rows=[{'state':'unreachable','checks':[True,False]},{'state':'unreachable','checks':[False,True]},
              {'state':'healthy','checks':[True,True]}]
        history={}
        self.patch(client,'connectivity',side_effect=rows)
        self.patch(client.time,'sleep')
        self.assertEqual(client.require_healthy('pre',history),rows[2])
        self.assertEqual(history['pre_attempts'],rows)

    def sequence(self,states):
        start=time.time()-50
        observations=[]
        for index,state in enumerate(states):
            observations.append(dict(self.sample,seq=21+index,state=state,
                start=start+index*2,end=start+index*2+1,
                previous_state=states[max(index-1,0)],wake_epoch=99))
        return observations

    def transition(self,rows,start=None,old=None):
        before=dict(self.live,sample=rows[0] if old is None else old)
        live=dict(self.live,sample=rows[-1],history=rows)
        return wd.check_sample(live,rows[-1]['state'],before['sample']['state'],
                               before,rows[1]['start'] if start is None else start)

    def test_history_verifies_real_transition_even_if_latest_is_a_repeat(self):
        for old,new in [('healthy','unreachable'),('unreachable','healthy')]:
            rows=self.sequence([old,old,new,new])
            self.assertEqual(self.transition(rows)['sample'],rows[2])
            with self.assertRaisesRegex(RuntimeError,'outside-window'):
                self.transition(rows,rows[2]['end'])

    def test_rejects_gaps_new_monitor_and_detours_even_when_final_healthy(self):
        for bad in ({'seq':1},{'guard':'a'*64},{'generation':'2'*64},{'wake_epoch':199},
                    {'monitor_pid':2001},{'previous_state':'healthy'},{'start':1}):
            with self.subTest(bad=bad):
                rows=self.sequence(['unreachable','unreachable','healthy','healthy'])
                rows[1].update(bad)
                with self.assertRaises(RuntimeError):
                    self.transition(rows,start=1)
        for states in (['unreachable','unsupported','healthy'],['unreachable','healthy','unreachable','healthy']):
            with self.assertRaises(RuntimeError):
                self.transition(self.sequence(states))

    def test_missing_or_changed_anchor_and_mismatched_head_cannot_use_history(self):
        rows=self.sequence(['healthy','unreachable','unreachable'])
        for old in (dict(rows[0],seq=1),dict(rows[0],end=rows[0]['end']-.1)):
            with self.assertRaisesRegex(RuntimeError,'anchor-missing'):
                self.transition(rows,old=old)
        live=dict(self.live,sample=dict(rows[-1],end=rows[-1]['end']+.1),history=rows)
        with self.assertRaisesRegex(RuntimeError,'head-mismatch'):
            wd.check_sample(live,'unreachable','healthy',dict(self.live,sample=rows[0]),rows[1]['start'])

    def test_registration_cannot_cross_another_outage_or_monitor_restart(self):
        for states,changed in [(['healthy','healthy','healthy'],False),
                               (['healthy','unreachable','healthy'],True)]:
            rows=self.sequence(states)
            live=dict(self.live,sample=rows[-1],history=rows)
            state=dict(self.state,recovery_sample=rows[0],loss=dict(self.live,sample=rows[0]))
            with mock.patch.object(wd,'resident_status',return_value=live):
                if changed:
                    with self.assertRaises(RuntimeError):
                        wd.verify_registered_health(state)
                else:
                    wd.verify_registered_health(state)
                    live['pid']+=1
                    with self.assertRaises(RuntimeError):
                        wd.verify_registered_health(state)

    def test_ledger_only_admits_the_running_installed_monitors_process(self):
        for uid,ppid,program,accepted in [
                (0,42,b'/usr/bin/python3 -I -B '+bytes(wd.INSTALL/'recovery.py')+b' --monitor',True),
                (501,42,b'/usr/bin/python3 -I -B '+bytes(wd.INSTALL/'recovery.py')+b' --monitor',False),
                (0,43,b'/usr/bin/python3 -I -B '+bytes(wd.INSTALL/'recovery.py')+b' --monitor',False),
                (0,42,b'/usr/bin/python3 -I -B /different/script --monitor',False)]:
            result=mock.Mock(returncode=0,stdout=f'{uid} {ppid} '.encode()+program)
            with self.subTest(accepted=accepted), mock.patch.object(wd,'cmd',return_value=result):
                self.assertEqual(wd.owned_monitor(42,105),accepted)

    def test_unsupported_configuration_stops_once(self):
        attempt=self.patch(client,'connectivity',return_value={'state':'unsupported'})
        with self.assertRaises(RuntimeError):
            client.require_healthy('pre',{})
        attempt.assert_called_once()


if __name__=='__main__':
    main()
