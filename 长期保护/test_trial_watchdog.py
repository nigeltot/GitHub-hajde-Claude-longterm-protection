"""Pure rollback state/packet tests. No privilege, service or network access."""
import contextlib
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, main, mock
import json
import tempfile

HERE=Path(__file__).resolve().parent


def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wd=load('trial_root')
cli=load('trial_watchdog')
trace=load('reconnect_trace')


class RollbackTests(TestCase):
    def test_old_cli_cannot_enable_only_the_firewall(self):
        with mock.patch.object(cli.subprocess,'run') as commands:
            self.assertEqual(cli.main(['--apply']),2)
            commands.assert_not_called()

    def test_late_cleanup_exception_invalidates_a_preliminary_pass(self):
        def partial(callback,report):
            report['accepted']=True
            raise TypeError('late error')
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(cli,'PROJECT',Path(tmp)))
            stack.enter_context(mock.patch.object(cli.sys.stdin,'isatty',return_value=True))
            stack.enter_context(mock.patch.object(cli.os,'geteuid',return_value=501))
            original=cli.mod
            stack.enter_context(mock.patch.object(cli,'mod',side_effect=lambda name,*args:
                mock.Mock() if name=='verify' else original(name,*args)))
            stack.enter_context(mock.patch.object(cli.subprocess,'run',return_value=SimpleNamespace(returncode=0)))
            stack.enter_context(mock.patch.object(cli,'run_trial',side_effect=partial))
            data={}
            self.assertEqual(cli.main(['--trial'],batch_report=data),2)
            self.assertIs(data['accepted'],False)
            self.assertEqual(data['error'],'TypeError')

    def test_dns_candidate_requires_two_proxy_sites_physical_control_and_real_node(self):
        good=dict(system_dns=True,proxy_https=True,named_https=True,fixed_https=True)
        recovered=dict(state='healthy',proxy_mode='loopback-connect',checks=[dict(good),dict(good)])
        attempts=[dict(protocol=p,attempted=True,responded=False) for p in ('udp','tcp')]
        evidence=dict(protected_connectivity={'protected_recovery':recovered},
            outer_tcp={'before':{'out-data':7},'after':{'in-data':2}},
            wifi_dns_control={'before':5,'after':5,'counter_advanced':False,'attempts':attempts},
            fault_dns_control={'before':5,'after':6,'counter_advanced':True,'attempts':attempts},
            final_pf_dns_count=6,capture={'healthy':True,'kernel_dropped':0},profile_values_restored=True,
            transport_samples=[{'known_peer_established_count':1}],node_resolver={'counts':{'fault':{'udp_a_answer':1}}})
        def ok():
            return all(cli.dns_reconnect_checks(evidence,'node-resolver-trial').values())
        self.assertTrue(ok())
        for bad in ({'final_pf_dns_count':5},{'fault_dns_control':{}},{'capture':{'healthy':True,'kernel_dropped':1}},
                    {'fault_dns_control':{'attempts':[dict(r,responded=True) for r in attempts]}}):
            with self.subTest(bad=bad),mock.patch.dict(evidence,bad):
                self.assertFalse(ok())
        for key in good:
            with self.subTest(key=key),mock.patch.dict(recovered['checks'][0],{key:None}):
                self.assertFalse(ok())
        for key,bad in [('outer_tcp',{}),('outer_tcp',{'after':{'in-data':3,'out-data':3,'out-wifi-port53':1},'before':{}}),
                        ('outer_tcp',{'before':{},'after':{}}),('wifi_dns_control',{}),('profile_values_restored',False),
                        ('node_resolver',{}),('transport_samples',[{'known_peer_established_count':0}])]:
            with self.subTest(key=key),mock.patch.dict(evidence,{key:bad}):
                self.assertFalse(ok())
        with mock.patch.dict(recovered,{'proxy_mode':'direct'}):
            self.assertFalse(ok())
        with mock.patch.dict(recovered,{'checks':[good]}):
            self.assertFalse(ok())
        self.assertFalse(all(cli.dns_reconnect_checks(evidence,'dns-drop-trace').values()))
        with mock.patch.dict(evidence,{'dns_drops':{'calibrated':True}}):
            self.assertTrue(all(cli.dns_reconnect_checks(evidence,'dns-drop-trace').values()))

    def test_dns_control_requires_same_guard_and_capture_and_positive_pf_delta(self):
        window,capture,sender=mock.Mock(),mock.Mock(),mock.Mock()
        def runtime(token):
            return {'runtime_token':token}
        sender.return_value={'attempts':[],'target_source':'configured-wifi-ipv4'}
        with mock.patch.object(cli,'wifi_dns_probes',sender),mock.patch.object(cli.time,'monotonic',side_effect=[0,2,3]):
            window.runtime.side_effect=[runtime('new')]
            with self.assertRaises(RuntimeError):
                cli.guarded_dns_control(window,capture,'initial')
            sender.assert_not_called()
            for n in (5,7):
                window.runtime.side_effect=[runtime('same'),runtime('same')]
                window.counters.side_effect=[{'guard_hits':5},{'guard_hits':n}]
                result=cli.guarded_dns_control(window,capture,'same')
                self.assertEqual(result['counter_advanced'],n>5)
            self.assertEqual(sender.call_count,2)
            self.assertEqual(capture.control.call_args_list,[mock.call('wifi-dns-start'),mock.call('wifi-dns-end')]*2)

    def test_reconnect_capture_counts_known_peer_and_discards_dns_and_other_ports(self):
        watch=trace.TransportTrace([('192.0.2.10','203.0.113.20',9001)],node_host='current-node.example')
        for row in (
                '100.00 (en0, out) IP 192.0.2.10.50001 > 203.0.113.20.9001: Flags [P.], length 32',
                '101.10 (en0, out) IP 192.0.2.10.50002 > 203.0.113.20.9001: Flags [S], length 0',
                '101.25 (en0, in) IP 203.0.113.20.9001 > 192.0.2.10.50002: Flags [S.], length 0',
                '101.30 (en0, in) IP 203.0.113.20.9001 > 192.0.2.10.50002: Flags [P.], length 24',
                '101.00 (en0, out) IP 192.0.2.10.50001 > 203.0.113.20.53: 40 NXDomain',
                '101.15 (en0, out) IP 192.0.2.10.50001 > 203.0.113.20.53: 12+ A? current-node.example. (40)',
                '101.15 (en0, out) IP 192.0.2.10.50001 > 203.0.113.20.53: 12+ A? unrelated.current-node.example. (40)',
                '101.00 (utun4, out) IP 192.0.2.10.50001 > 203.0.113.20.9001: Flags [S], length 0'):
            watch.observe(row)
        self.assertEqual(watch.summarize(101),{
            'before':{'out-data':1},'after':{'out-syn':1,'in-syn-ack':1,'in-data':1,
                                             'out-wifi-port53':3,'out-node-dns-query':1}})

    def test_root_pin_and_packet(self):
        blob=(HERE/'trial_root.py').read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(),cli.ROOT_SHA)
        with mock.patch.object(cli.subprocess,'run',return_value=SimpleNamespace(stdout=b'{}',returncode=0)) as run:
            cli.root('prepare','trial','aaa','1001','[]')
        payload=run.call_args.kwargs['input']
        self.assertEqual(int.from_bytes(payload[:4],'big'),len(blob))
        self.assertEqual(payload[4:4+len(blob)],blob)
        pos=4+len(blob)
        self.assertEqual(payload[pos:pos+6],b'\0\0\0\2[]')
        self.assertNotIn('[]',run.call_args.args[0])
        pos+=6
        for key in ('service.sh','rules.pf','local.wifi-dns-guard.plist','connectivity.py','recovery.py'):
            length=int.from_bytes(payload[pos:pos+4],'big'); pos+=4
            self.assertEqual(payload[pos:pos+length],(HERE/key).read_bytes()); pos+=length
        self.assertEqual(pos,len(payload))

    def test_finalize_restored_requires_no_unknown_resident(self):
        meta={'mode':'trial','old_version':'legacy'}
        with mock.patch.object(wd,'save'),mock.patch.object(wd,'bundle',return_value='legacy'), \
             mock.patch.object(wd,'resident_job',return_value=123),mock.patch.object(wd,'unlock') as unlock:
            with self.assertRaisesRegex(RuntimeError,'original-disabled'):
                wd.restore(meta,{'mutated':False},'owner-exited')
            unlock.assert_not_called()

    def test_restarts_after_atomic_rename_preserve_original(self):
        for previous in ('legacy','previous','timed-probe','candidate','absent'):
            for phase in ('before','old-moved','candidate-live','candidate-retired','old-restored'):
                with self.subTest(previous=previous,phase=phase),tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
                    work=Path(tmp)
                    paths=dict(BASE=work,INSTALL=work/'installed',OLD=work/'original',NEXT=work/'candidate',
                               RUNTIME=work/'runtime',REGISTERED=work/'persistent')
                    for k,v in paths.items():stack.enter_context(mock.patch.object(wd,k,v))
                    def write(path, value):
                        if value!='absent':
                            path.mkdir();(path/'version').write_text(value)
                    def bundle(path):
                        return (path/'version').read_text() if path.is_dir() else 'absent'
                    stack.enter_context(mock.patch.object(wd,'bundle',side_effect=bundle))
                    stack.enter_context(mock.patch.object(wd,'resident_job',return_value=None))
                    commands=stack.enter_context(mock.patch.object(wd,'cmd',return_value=SimpleNamespace(stdout=b'')))
                    if phase in ('before','old-restored'):
                        write(wd.INSTALL,previous)
                    if phase in ('old-moved','candidate-live','candidate-retired'):
                        write(wd.OLD,previous)
                    if phase in ('before','old-moved'):
                        write(wd.NEXT,'candidate')
                    if phase=='candidate-live':
                        write(wd.INSTALL,'candidate')
                    if phase in ('candidate-retired','old-restored'):
                        write(work/'retired','candidate')
                    wd.restore_candidate({'old_version':previous})
                    self.assertEqual(bundle(wd.INSTALL),previous)
                    self.assertFalse(wd.OLD.exists())
                    self.assertEqual(any(c.args[0][-1]=='cleanup' for c in commands.call_args_list),
                                     phase=='candidate-live')

    def test_canary_timeout_performs_no_pf_operations(self):
        meta={'mode':'canary-timeout','client':999,'stamp':'owner','boot':'fixed'}
        state={'phase':'new','ack':0,'mutated':False}
        with mock.patch.object(wd,'read',side_effect=lambda k:meta if k=='meta' else state), \
             mock.patch.object(wd,'save'),mock.patch.object(wd,'boot',return_value='fixed'), \
             mock.patch.object(wd,'cmd',side_effect=AssertionError('unexpected system command')), \
             mock.patch.object(wd,'restore') as finish,mock.patch.object(wd.time,'time',side_effect=[100,110]), \
             mock.patch.object(wd.time,'monotonic',return_value=0):
            wd.daemon()
            self.assertEqual(finish.call_args.args[-1],'hard-timeout')

    def test_candidate_digest_and_main_artifact_agree(self):
        names=('service.sh','rules.pf','local.wifi-dns-guard.plist','connectivity.py','recovery.py')
        self.assertEqual(tuple(cli.asset_hashes()[n] for n in names),wd.CURRENT)

    def test_wifi_reconnect_intent_precedes_turning_the_radio_off(self):
        events=[]
        state={}
        with mock.patch.object(wd,'wifi_power',return_value=True), \
             mock.patch.object(wd,'vpn_status',return_value='Connected'), \
             mock.patch.object(wd,'save',side_effect=lambda _, row:events.append(dict(row))), \
             mock.patch.object(wd,'set_wifi',side_effect=lambda on:events.append(on)), \
             mock.patch.object(wd.time,'sleep'):
            wd.bounce(state,'wifi-bounce')
        self.assertEqual(events[0]['reconnect_intent'],'wifi-bounce')
        self.assertIs(events[1],False)
        self.assertTrue(events[2]['wifi_went_off'])
        self.assertIs(events[3],True)

    def test_watchdog_reap_restores_wifi_and_vpn_after_client_exit(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            events=[]
            patches={
                'PLIST':Path(tmp)/'watchdog', 'REGISTERED':Path(tmp)/'resident',
                'bundle':mock.Mock(return_value='legacy'), 'resident_job':mock.Mock(return_value=None),
                'unlock':mock.Mock(), 'save':mock.Mock(), 'wifi_power':mock.Mock(return_value=False),
                'set_wifi':mock.Mock(side_effect=lambda on:events.append(('wifi',on))),
                'cmd':mock.Mock(return_value=SimpleNamespace(stdout=b'associated',returncode=0)),
                'start_original_vpn':mock.Mock(side_effect=lambda:events.append(('vpn',True))),
            }
            for key, value in patches.items():
                stack.enter_context(mock.patch.object(wd,key,value))
            state={'mutated':False,'reconnect_intent':'wifi-bounce'}
            wd.restore({'mode':'trial','old_version':'legacy'},state,'owner-exited')
        self.assertEqual(events,[('wifi',True),('vpn',True)])
        self.assertTrue(state['restored'])


if __name__=='__main__':
    main()
