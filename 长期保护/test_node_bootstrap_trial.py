"""Offline regressions for protected recovery starting from a broken proxy."""
import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock


def load():
    path=Path(__file__).with_name('trial_watchdog.py')
    spec=importlib.util.spec_from_file_location('bootstrap_trial_watchdog',path)
    agent=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    return agent


class BootstrapTrialTests(unittest.TestCase):
    def setUp(self):
        self.agent=load()

    def test_preguard_authenticated_peer_precedes_filter(self):
        cli=self.agent
        calls=[]
        window=mock.Mock()
        window.evidence={}
        window.command.side_effect=lambda name:calls.append(name)
        peers=[('local','remote',1234)]
        baseline={'selected_digest':'fixture'}
        verify=mock.Mock()
        verify.ready.return_value=baseline,peers
        def positive(*a,**kw):
            self.assertEqual(kw['expected_peers'],peers)
            calls.append('two-pins')
            a[0][kw['label']]={'pinned_https':True}
        with mock.patch.object(cli,'mod',side_effect=[verify,mock.Mock()]), \
                mock.patch.object(cli,'verify_trace_rollback',side_effect=positive), \
                mock.patch.object(cli,'measure_dns_reconnect',return_value={'tested':True}) as candidate:
            actual=cli.measure_reconnect(window,baseline,peers,'node-resolver53-trial')
        self.assertEqual(actual,{'tested':True})
        self.assertEqual(calls,['pf-only','two-pins','guard'])
        self.assertEqual(candidate.call_args.kwargs['peer_observed_at'],
                         window.evidence['protected_connectivity']['before_guard_pinned']['peer_observed_at'])

    def test_unhealthy_guard_runtime_is_accepted_only_with_verified_token(self):
        cli=self.agent
        window=mock.Mock()
        window.status.return_value={'phase':'guard'}
        window.runtime.return_value={'sample':{'state':'unreachable'},'runtime_token':'verified'}
        self.assertEqual(cli.wait_for_guard_runtime(window),'verified')
        window.status.return_value={'phase':'restored'}
        with self.assertRaises(RuntimeError):
            cli.wait_for_guard_runtime(window)

    def test_standard_port_requires_safe_actual_high_port_attempt_without_node_hits(self):
        trial=dict(mode='--node-resolver-trial',disconnect_confirmed=True,baseline_unchanged=True,
                   restored_disabled=True,profile_values_restored=True,
                   connectivity={'after_rollback':{'state':'healthy'}},
                   rollback=dict(reason='requested-finish',route_profile_restored=True,route_original_reloaded=True,
                                 route_https_healthy=True,pf_returned_disabled=True),
                   node_resolver={'expired':False,'counts':{'before':{},'fault':{'udp_refused_other':2}}})
        attempts=[{'protocol':p,'attempted':True,'responded':False} for p in ('udp','tcp')]
        trial.update(wifi_dns_control={'before':0,'attempts':attempts},fault_dns_control={'attempts':attempts},
                     final_pf_dns_count=1,capture={'healthy':True,'kernel_dropped':0},
                     outer_tcp={'before':{},'after':{'in-data':1}})
        self.assertTrue(self.agent.retry_standard_port(trial))
        for patch in ({'disconnect_confirmed':False},{'error':'KeyboardInterrupt'},{'baseline_unchanged':False}):
            self.assertFalse(self.agent.retry_standard_port(dict(trial,**patch)))
        for key in ('udp_a_answer','tcp_aaaa_nodata','tcp_refused_type','udp_expired'):
            with self.subTest(key=key):
                changed=copy.deepcopy(trial)
                changed['node_resolver']['counts']['fault'][key]=1
                self.assertFalse(self.agent.retry_standard_port(changed))

    def test_diagnostics_allow_only_numeric_http_results(self):
        site={'system_dns':True,'fixed':{'http':403,'rc':0,'remote_ip':'secret','verify_rc':0},
              'proxied':{'http':'secret','connect_http':None,'rc':28}}
        with mock.patch.object(self.agent.subprocess,'run',return_value=SimpleNamespace(
                stdout=json.dumps({'state':'unreachable','checks':[site]}))):
            row=self.agent.connectivity()['checks'][0]
        self.assertEqual(row['fixed'],{'http':403,'rc':0,'verify_rc':0})
        self.assertEqual(row['proxied'],{'connect_http':None,'rc':28})


if __name__=='__main__':
    unittest.main()
