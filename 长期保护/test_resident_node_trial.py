"""Offline checks for the same-process evidence used in a guarded reconnect."""
import importlib.util
from pathlib import Path
from unittest import TestCase, mock


spec=importlib.util.spec_from_file_location('trial',Path(__file__).with_name('resident_node_trial.py'))
trial=importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class ResidentTrialTests(TestCase):
    def test_only_counts_answers_after_disconnect(self):
        before={'pid':27,'instance':'one','ready':True,'remaining_s':300,'counters':{'udp_a_answer':5}}
        after=dict(before,remaining_s=287,counters={'udp_a_answer':6,'udp_aaaa_nodata':1})
        with mock.patch.object(trial,'launch') as make:
            make.return_value.ready.side_effect=[before,before,after]
            service=trial.TrialService()
            self.assertEqual(service.remaining(),300)
            service.mark_fault()
            snap=service.snapshot()
        self.assertTrue(snap['same_service_instance'])
        self.assertEqual(snap['counts']['fault']['udp_a_answer'],1)
        self.assertEqual(snap['counts']['fault']['udp_aaaa_nodata'],1)

    def test_wrong_instance_or_counter_reset_cannot_pass(self):
        row={'pid':27,'instance':'one','ready':True,'remaining_s':300,'counters':{'udp_a_answer':5}}
        for after in (dict(row,instance='two'),dict(row,counters={}),dict(row,ready=False),dict(row,remaining_s=0)):
            with self.assertRaises(RuntimeError):
                trial.count_delta(row,after)
