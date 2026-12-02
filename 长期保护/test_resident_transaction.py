"""Offline crash-point tests for persistent root and ordinary-user transactions."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import test_apply_watchdog as base
import resident_transaction as tx

root=base.wd


class ParticipantDiagnostics(unittest.TestCase):
    def test_seed_failure_keeps_only_anonymous_phase_outcomes_and_numbers(self):
        detail=dict(phase='pinned-https',operation='seed',private='secret-node',
                    tls_targets=[{'ok':True,'rc':0,'http':200,'appconnect_ms':3214},
                                 {'ok':False,'rc':28,'http':0,'total_ms':12000,'ip':'secret-peer'}])
        payload=dict(error='node-seed-failed-pinned-https',node_proof_failure=detail)
        proc=mock.Mock(stdout=io.BytesIO(json.dumps(payload).encode()+b'\n'))
        with mock.patch.object(tx.select,'select',return_value=([proc.stdout],[],[])):
            with self.assertRaises(tx.ParticipantProofError) as caught:
                tx.read_response(proc,1)
        safe=caught.exception.diagnostic
        self.assertEqual((safe['operation'],safe['phase']),('seed','pinned-https'))
        self.assertEqual(safe['tls_targets'][1]['total_ms'],12000)
        self.assertNotIn('secret',json.dumps(safe))

class Publication(base.ApplyTests):
    def setUp(self):
        super().setUp()
        self.meta.update(nonce='a'*12)
        self.state.update(node_token='b'*32,node_operation='try',route_reload_token='b'*32)
        self.base=self.patch(root,'BASE',new=root.REGISTERED.parent/'transaction')
        self.base.mkdir()
        self.patch(root,'DECISION',new=self.base.parent/'ballot')
        self.store('state',self.state)
        root.record_decision(self.meta,self.state,'pending')

    def publish(self):
        # The inherited cases validate the legacy apply path.
        self.state.pop('node_token',None)
        return super().publish()

    def register(self):
        now=time.monotonic()+30
        return root.publish_candidate(self.meta,self.state,'d'*64,now,tentative=True)

    def test_rehearsal_owns_actual_link_but_cannot_commit(self):
        row=self.register()
        self.assertEqual(row['phase'],'registered')
        self.assertTrue(root.REGISTERED.samefile(root.INSTALL/'launch.plist'))
        with self.assertRaisesRegex(RuntimeError,'unverified'):
            root.commit_registered(self.meta,row,'d'*64,time.monotonic()+30)
        self.assertEqual(root.node_decision(self.meta,row),'pending')
        root.record_decision(self.meta,row,'abort')
        with self.assertRaisesRegex(RuntimeError,'incompatible'):
            root.record_decision(self.meta,row,'commit')
        root.revoke_intent(row)
        self.assertFalse(root.REGISTERED.exists())

    def test_failed_owner_cannot_cross_final_commit(self):
        self.state['node_operation']='keep'
        row=self.register()
        self.patch(root,'owner_stamp',return_value='')
        with self.assertRaisesRegex(RuntimeError,'expired'):
            root.commit_registered(self.meta,row,'d'*64,time.monotonic()+30)
        self.assertEqual(root.node_decision(self.meta,row),'pending')

    def test_power_loss_between_global_decision_and_private_ack_finishes_commit(self):
        self.state['node_operation']='keep'
        row=self.register()
        root.record_decision(self.meta,row,'commit')
        finish=self.patch(root,'finish_committed')
        revoke=self.patch(root,'revoke_intent')
        root.restore(self.meta,row,'worker-restarted')
        finish.assert_called_once()
        self.assertTrue(finish.call_args.args[1]['committed'])
        revoke.assert_not_called()

    def test_wrong_proof_never_commits_staged_registration(self):
        self.state['node_operation']='keep'
        row=self.register()
        with self.assertRaisesRegex(RuntimeError,'unverified'):
            root.commit_registered(self.meta,row,'f'*64,time.monotonic()+30)
        self.assertEqual(root.node_decision(self.meta,row),'pending')

    def test_missing_trial_pf_reference_does_not_commit(self):
        self.state['node_operation']='keep'
        row=self.register()
        self.patch(root,'own_token',return_value=None)
        with self.assertRaisesRegex(RuntimeError,'missing-trial-reference'):
            root.commit_registered(self.meta,row,'d'*64,time.monotonic()+30)

    def test_pending_cannot_overwrite_terminal_abort(self):
        root.record_decision(self.meta,self.state,'abort')
        with self.assertRaises(RuntimeError):
            root.record_decision(self.meta,self.state,'pending')
        row=dict(self.state,node_token='c'*32)
        self.assertIsNone(root.node_decision(self.meta,row))

    def test_success_only_after_both_registered_and_current(self):
        self.state['node_operation']='keep'
        row=self.register()
        after=root.commit_registered(self.meta,row,'d'*64,time.monotonic()+30)
        self.assertTrue(after['committed'])
        self.assertEqual(root.node_decision(self.meta,row),'commit')


class Ordinary(unittest.TestCase):
    def test_worker_after_controller_loss_reverts_a_prepared_login_job_and_profile(self):
        new=tx.record('a'*12,'a'*32,55000)
        with contextlib.ExitStack() as stack:
            patch=stack.enter_context
            job=patch(mock.patch.object(tx.node,'NodeLaunch')).return_value
            job.seed.return_value={'generation':'f'*24}
            job.wait_for_fresh_proof.return_value=dict(verified=True,tls_ok=2,same_endpoint=True,renewed=True,
                                                        same_instance=True,loopback_verified=True)
            change=patch(mock.patch.object(tx.profile,'ResidentProfile')).return_value
            patch(mock.patch.object(tx,'decision',side_effect=['pending']*5+['abort']))
            patch(mock.patch.object(tx,'send_line'))
            save=patch(mock.patch.object(tx,'save'))
            restore=patch(mock.patch.object(tx,'restore_profile'))
            patch(mock.patch.object(tx.signal,'signal'))
            patch(mock.patch.object(tx.os,'umask'))
            stdin=patch(mock.patch.object(tx.sys,'stdin'))
            stdin.buffer=io.BytesIO(b'STAGE\nPROFILE\nPREPARE\n')
            patch(mock.patch.object(tx.select,'select',return_value=([1],[],[])))
            self.assertEqual(tx.user_worker(new),0)
            job.commit.assert_called_once()
            change.commit.assert_called_once()
            restore.assert_called_once_with(new,allow_untouched=False)
            job.cleanup.assert_called_once()
            self.assertEqual(save.call_args.args[1],'restored')

    def test_only_pure_https_timeouts_allow_full_preflight_retry(self):
        site=dict(system_dns=True,fixed_https=True,named_https=True,proxy_https=False,proxied={'rc':28})
        row=dict(state='unreachable',proxy_mode='loopback-connect',checks=[site,site])
        self.assertTrue(tx.w.only_frontend_timeouts(row))
        for change in ({'system_dns':False},{'proxied':{'rc':60}},{'named_https':False}):
            self.assertFalse(tx.w.only_frontend_timeouts(dict(row,checks=[dict(site,**change),site])))
        pinned=dict(pinned=True,attempted=True,route_via_shadowrocket=True,rc=28,http='000')
        self.assertTrue(tx.w.only_pinned_timeouts({'https':[pinned,pinned]}))
        for change in ({'route_via_shadowrocket':False},{'rc':60},{'http':'403'}):
            self.assertFalse(tx.w.only_pinned_timeouts({'https':[pinned,dict(pinned,**change)]}))

    def test_retry_finishes_clean_capture_and_repeats_full_tests(self):
        row=dict(state='unreachable',proxy_mode='loopback-connect',checks=[
            dict(system_dns=True,named_https=True,fixed_https=True,proxy_https=False,proxied={'rc':28})]*2)
        with tempfile.TemporaryDirectory() as name, contextlib.ExitStack() as scope:
            patch=scope.enter_context
            window=mock.Mock(evidence={})
            window.status.return_value=dict(phase='guard',until=time.time()+400)
            observe,verify,ep,v,ac,physical=(mock.Mock() for _ in range(6))
            caps=[mock.Mock(problem=None),mock.Mock(problem=None)]
            caps[0].stop.return_value=dict(healthy=True,kernel_dropped=0)
            observe.Capture.side_effect=caps
            verify.ready.return_value=({'base':True},['p'])
            verify.probe.return_value=dict(start=time.time(),direct=[dict(protocol=k,attempted=True,
                responded=False) for k in ('tcp','udp')])
            ac.positive_by_phase.return_value=(True,True,4)
            physical.count=0
            v.hits.return_value=0
            net=patch(mock.patch.object(tx.w,'connectivity',side_effect=[row,dict(state='healthy')]))
            patch(mock.patch.object(tx.w.time,'sleep'))
            cap,*_=tx.w.serial_preflight(window,Path(name),observe,verify,ep,v,ac,physical,
                                         {'base':True},['p'],lambda: True)
            self.assertIs(cap,caps[1])
            caps[0].stop.assert_called_once()
            caps[1].stop.assert_not_called()
            self.assertEqual(net.call_count,2)
            self.assertEqual(verify.probe.call_count,2)
            self.assertTrue(window.evidence['warm_preflight_attempts'][0]['retryable_timeout'])

    def test_controller_accepts_retained_real_transition_after_later_healthy_poke(self):
        now=time.time()-20
        initial={'seq':10,'state':'unreachable','previous_state':'healthy','monitor_pid':3,'start':now,
                 'end':now+1,'wake_epoch':200,'guard':'b'*64,'generation':'c'*64}
        recovered=dict(initial,seq=11,state='healthy',previous_state='unreachable',start=now+4,end=now+5)
        later=dict(recovered,seq=12,previous_state='healthy',start=now+7,end=now+8)
        anchor={'pid':10,'runtime_token':'k','sample':initial}
        window=mock.Mock()
        window.runtime.return_value=dict(anchor,sample=later,history=[initial,recovered,later])
        answer=tx.w.monitor_transition(window,anchor,'healthy','unreachable',now+2,time.monotonic())
        self.assertEqual(answer['sample'],recovered)
        self.assertTrue(answer['observed'])
        window.runtime.return_value['history']=[initial,later]
        failed=tx.w.monitor_transition(window,anchor,'healthy','unreachable',now+2,time.monotonic())
        self.assertFalse(failed['observed'])
        self.assertEqual(failed['last_observations'][-1]['seq'],12)
        self.assertTrue(failed['last_rejection'])

    def test_registered_real_components_use_status_checker_and_keep_every_failed_round(self):
        manager=tx.module('resident_manage')
        row=tx.record('a'*12,'b'*32,50004)
        window=mock.Mock(nonce=row['nonce'])
        cfg={'selected_digest':'same','profile_digest':'candidate'}
        window.status.return_value={'phase':'registered','until':time.time()+200,
            'node_token':row['token'],'persistent_guard_registered':True,'loss':{'runtime_token':'e'*64}}
        job,verify=mock.Mock(),mock.Mock()
        job.status.return_value={'registered':True,'staged':True,'loaded':True,'pid':22,
            'metrics':{'ready':True,'remaining_s':500,'instance':'unique'}}
        job.ready.return_value={'pid':22,'instance':'unique'}
        verify.ready.return_value=(cfg,['p'])
        profile={'phase':'enabled','effective':True,'token':row['token'],'port':row['port']}
        sites=[dict(target=k,system_dns=True,named_https=True,fixed_https=True,proxy_https=True)
               for k in ('one.one.one.one','dns.google')]
        ok=dict(state='healthy',proxy_mode='loopback-connect',checks=sites)
        timeout=dict(ok,state='unreachable',checks=[sites[0],dict(sites[1],proxy_https=False,proxied={'rc':28})])
        for success in (True,False):
            out={}
            with contextlib.ExitStack() as scope:
                patch=scope.enter_context
                patch(mock.patch.object(tx,'module',return_value=manager))
                patch(mock.patch.object(tx,'identity',return_value=row))
                patch(mock.patch.object(tx,'decision',return_value='pending'))
                patch(mock.patch.object(tx.w,'root',return_value={'registered':True,'effective':True,'same_instance':True}))
                patch(mock.patch.object(manager,'profile_status',return_value=profile))
                patch(mock.patch.object(manager,'enrolled_path',return_value=('private-peer-binding',)))
                patch(mock.patch.object(manager,'network_path',return_value=('private-tunnel-and-proxy',)))
                patch(mock.patch.object(manager,'connectivity',side_effect=[timeout,ok] if success else [timeout]*3))
                patch(mock.patch.object(manager.time,'sleep'))
                if success:
                    tx.registered_proof(window,row,job,cfg,['p'],None,verify,out)
                else:
                    with self.assertRaises(manager.LiveCheckError):
                        tx.registered_proof(window,row,job,cfg,['p'],None,verify,out)
            self.assertEqual(out['verified'],success)
            self.assertEqual(len(out['attempts']),2 if success else 3)
            self.assertTrue(all(r.get('path_stamp') for r in out['component_reads']))
            self.assertNotIn('private-peer-binding',json.dumps(out))
            self.assertNotIn('private-tunnel-and-proxy',json.dumps(out))
            if success:
                self.assertEqual(len(out['path_stamp']),64)
                self.assertIs(out['https'],ok)

    def test_node_enrollment_while_pf_is_untouched_and_failure_cleans_both_watchdogs(self):
        for stage_ok in (False,True):
            events=[]
            win=mock.Mock(nonce='d'*12)
            win.status.return_value={'phase':'armed','mutated':False}
            win.end.side_effect=lambda:events.append('root-end') or {'phase':'restored','mutated':False}
            def command(cmd):
                events.append('bind' if cmd.startswith('bind-') else cmd)
                if cmd=='pf-only':
                    raise RuntimeError('stop after checked ordering')
            win.command.side_effect=command
            actor=mock.Mock()
            actor.reply.side_effect=lambda seconds:events.append('user-armed') or {'armed':True}
            actor.join.side_effect=lambda:events.append('user-end')
            def stage(cmd,seconds):
                self.assertEqual((cmd,seconds),('STAGE',155))
                events.append('seed-and-prove')
                if not stage_ok:
                    raise RuntimeError('seed timed out')
                return {'background_proof':{'verified':True}}
            actor.call.side_effect=stage
            verify,ep=mock.Mock(),mock.Mock()
            verify.ready.return_value=({'vpn':'Connected'},['same-peer'])
            report={}
            with contextlib.ExitStack() as scope:
                patch=scope.enter_context
                patch(mock.patch.object(tx,'identity',return_value=None))
                patch(mock.patch.object(tx.w,'mod',side_effect=[verify,ep]))
                patch(mock.patch.object(tx.w,'canaries'))
                patch(mock.patch.object(tx.w,'verify_trace_rollback'))
                patch(mock.patch.object(tx.w,'Window',return_value=win))
                patch(mock.patch.object(tx,'Participant',return_value=actor))
                patch(mock.patch.object(tx.node,'NodeLaunch'))
                with self.assertRaises(RuntimeError):
                    tx.run(report,False)
            self.assertEqual(events,['bind','user-armed','seed-and-prove']+(['pf-only'] if stage_ok else [])+
                             ['root-end','user-end'])
            self.assertIs(report['node_registration_before_pf']['proved'],stage_ok)
            self.assertFalse(report['accepted'])

    def test_root_healthy_sample_requires_live_identity_generation_time_and_sequence(self):
        live={'runtime_token':'guard','pid':2,'health':{'last_healthy':100},
              'sample':{'state':'healthy','seq':4,'generation':'e'*64,'guard':'c'*64,
                        'monitor_pid':2,'start':99.,'end':100.}}
        self.assertTrue(tx.fresh_sample(live,'guard','e'*64,98,101))
        for modify in ({'generation':'f'*64},{'start':97},{'end':102},{'state':'unreachable'},
                       {'guard':'unverified'},{'seq':0},{'start':None}):
            other={**live,'sample':dict(live['sample'],**modify)}
            self.assertFalse(tx.fresh_sample(other,'guard','e'*64,98,101))
        self.assertFalse(tx.fresh_sample(live,'different','e'*64,98,101))
        self.assertFalse(tx.fresh_sample(live,'guard','e'*64,98,145))

    def test_post_reconnect_gate_pokes_stale_history_then_accepts_same_path(self):
        window=mock.Mock(evidence={})
        now=time.time()
        initial=dict(state='healthy',seq=1,generation='a'*64,guard='d'*64,monitor_pid=11,
                     start=now-90,end=now-89,reason='old-control')
        fresh=dict(initial,seq=2,start=now-2,end=now-1,reason='fresh-control')
        window.runtime.side_effect=[{'runtime_token':'guard','pid':20,'sample':row} for row in (initial,fresh)]
        monitor=tx.CurrentMonitor(window,'guard',now-3)
        with mock.patch.object(tx,'login_generation',return_value='a'*64),mock.patch.object(tx.time,'sleep'):
            evidence=monitor('after_reconnect')
        self.assertEqual(evidence['sample']['seq'],2)
        window.poke.assert_called_once()
        history=window.evidence['warm_monitor_preflight']['after_reconnect']
        self.assertEqual([row['eligible'] for row in history],[False,True])

    def test_user_checks_two_db_states_on_disable(self):
        row=tx.record('a'*12,'b'*32,49152)
        with mock.patch.object(tx.profile,'status',return_value=dict(phase='enabled',token=row['token'])), \
             mock.patch.object(tx.profile,'disable',return_value=dict(phase='restored',restored_receipt=False)):
            with self.assertRaisesRegex(RuntimeError,'restore'):
                tx.restore_profile(row)

    def test_absent_profile_journal_after_global_commit_never_authorizes_removal(self):
        row=tx.record('a'*12,'b'*32,49152)
        with mock.patch.object(tx.profile,'status',return_value={'phase':'absent'}):
            with self.assertRaisesRegex(RuntimeError,'unrelated'):
                tx.restore_profile(row)
            self.assertIsNone(tx.restore_profile(row,allow_untouched=True))

    def test_provider_start_failure_after_confirmed_tunnel_stop_allows_offline_disable(self):
        row=dict(tx.record('a'*12,'b'*32,49152),resume_vpn=True)
        with contextlib.ExitStack() as scope:
            patch=scope.enter_context
            job=patch(mock.patch.object(tx.node,'NodeLaunch')).return_value
            job.status.return_value={'staged':False,'registered':False,'loaded':False}
            patch(mock.patch.object(tx,'decision',return_value='commit'))
            restore=patch(mock.patch.object(tx,'restore_profile'))
            stop=patch(mock.patch.object(tx,'stop_old_tunnel'))
            save=patch(mock.patch.object(tx,'save'))
            start=patch(mock.patch.object(tx,'vpn_action',return_value=False))
            patch(mock.patch.object(tx,'vpn',return_value='Disconnected'))
            result=tx.complete_disable(row)
        self.assertTrue(result['disabled'] and result['reload_pending'])
        restore.assert_called_once_with(row,allow_untouched=False)
        stop.assert_called_once()
        job.cleanup.assert_called_once()
        save.assert_called_once_with(row,'restored')
        start.assert_called_once_with('start')

    def test_unconfirmed_stop_keeps_old_resolver_loaded(self):
        row=dict(tx.record('a'*12,'b'*32,49152),resume_vpn=False)
        with contextlib.ExitStack() as scope:
            patch=scope.enter_context
            job=patch(mock.patch.object(tx.node,'NodeLaunch')).return_value
            patch(mock.patch.object(tx,'decision',return_value='commit'))
            patch(mock.patch.object(tx,'restore_profile'))
            patch(mock.patch.object(tx,'stop_old_tunnel',side_effect=RuntimeError('still active')))
            with self.assertRaisesRegex(RuntimeError,'still active'):
                tx.complete_disable(row)
            job.cleanup.assert_not_called()

    def test_stale_terminal_is_reaped_only_with_matching_root_nonce_and_user_token(self):
        row=tx.record('a'*12,'b'*32,49152)
        with mock.patch.object(tx.w,'root',side_effect=[{'phase':'applied'},
                {'phase':'applied','node_token':'c'*32}]) as root:
            with self.assertRaises(RuntimeError):
                tx.reap_owned_terminal(row)
            self.assertEqual(root.call_count,2)
        with mock.patch.object(tx.w,'root',side_effect=[{'phase':'applied'},
                {'phase':'applied','node_token':row['token']},{}]) as root:
            tx.reap_owned_terminal(row)
            self.assertEqual(root.call_args.args,('reap',row['nonce']))

    def test_foreign_profile_never_is_replaced(self):
        row=tx.record('a'*12,'b'*32,49152)
        with mock.patch.object(tx.profile,'status',return_value=dict(phase='enabled',token='e'*32)), \
             mock.patch.object(tx.profile,'disable') as stop:
            with self.assertRaisesRegex(RuntimeError,'unrelated'):
                tx.restore_profile(row)
            stop.assert_not_called()


if __name__=='__main__':
    unittest.main()
