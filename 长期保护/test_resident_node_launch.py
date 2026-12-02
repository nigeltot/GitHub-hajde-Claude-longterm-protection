"""Local filesystem and mocked launchctl tests. No service or networking changes."""
import importlib.util
import json
from pathlib import Path
import plistlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


spec=importlib.util.spec_from_file_location('nodejob',Path(__file__).with_name('resident_node_launch.py'))
jobmod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(jobmod)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder=Path(temp.name)
        self.home=folder/'home'
        (self.home/'Library'/'Application Support').mkdir(parents=True)
        source=folder/'source'/'service'
        source.mkdir(parents=True)
        for name in jobmod.ASSETS:
            base=source.parent if name=='endpoint.py' else source
            (base/name).write_text('x=2\n')
        self.job=jobmod.NodeLaunch('4'*32,54123,home=self.home,source=source)
        self.path=None
        self.pid=12345
        self.report_pid=self.pid
        self.report_ready=True
        self.actions=[]
        task=mock.patch.object(jobmod,'run',side_effect=self.command)
        task.start();self.addCleanup(task.stop)
        reserve=mock.patch.object(jobmod,'vacant_port')
        self.reserve=reserve.start();self.addCleanup(reserve.stop)

    def command(self,args,timeout=10):
        self.actions.append(args)
        output=''
        code=0
        if args[0]==jobmod.LAUNCHCTL:
            if args[1]=='print':
                if self.path is None:
                    code=113
                else:
                    output=('job = {\n path = '+str(self.path)+'\n program = '+jobmod.PYTHON+
                        '\n arguments = {\n'+'\n'.join(self.job.arguments('serve'))+
                        '\n }\n pid = '+str(self.pid)+'\n}')
            elif args[1]=='bootstrap':
                self.path=Path(args[-1])
            elif args[1]=='bootout':
                self.path=None
            else:
                self.fail('unexpected launchctl command')
        else:
            self.assertEqual(args[0],jobmod.PYTHON)
            output=json.dumps(dict(pid=self.report_pid,port=self.job.port,ready=self.report_ready,
                                   alive=True,remaining_s=300,instance='test-process'))
        return SimpleNamespace(returncode=code,stdout=output)

    def test_immutable_package_temporary_then_commit_and_idempotent_cleanup(self):
        j=self.job
        j.stage();j.stage()
        self.assertFalse(j.registered.exists())
        (j.source/'node_dns.py').write_text('x=3')
        self.assertEqual((j.code/'node_dns.py').read_text(),'x=2\n')
        j.seed()
        j.start();j.start()
        self.reserve.assert_called_once_with(j.port)
        self.assertEqual(j.ready()['pid'],self.pid)
        self.assertFalse(j.status()['registered'])
        data=plistlib.loads(j.plist.read_bytes())
        for name,kind in [('NodeUDP','dgram'),('NodeTCP','stream')]:
            sock=data['Sockets'][name]
            self.assertEqual((sock['SockNodeName'],sock['SockType'],sock['SockServiceName'],sock['SockFamily']),
                             ('127.0.0.1',kind,j.port,'IPv4'))
        j.commit();j.commit()
        self.assertTrue(j.status()['registered'])
        self.path=j.registered   # fresh GUI login loads from the auto-loading directory
        j.disable();j.disable()
        self.assertFalse(j.registered.exists())
        self.assertTrue(j.root.exists())
        j.cleanup();j.cleanup()
        self.assertFalse(j.root.exists())
        self.assertFalse(j.retired.exists())

    def test_foreign_label_is_preserved(self):
        self.path='/another/job.plist'
        with self.assertRaisesRegex(RuntimeError,'foreign-node-launch-service'):
            self.job.stage()
        self.assertFalse(any(a[1]=='bootout' for a in self.actions))

    def test_symlink_registration_is_never_removed(self):
        j=self.job
        j.stage()
        j.agents.mkdir()
        j.registered.symlink_to(j.plist)
        with self.assertRaises(OSError):
            j.disable()
        self.assertTrue(j.registered.is_symlink())
        self.assertTrue(j.plist.exists())

    def test_tampered_assets_and_nonowned_plist_are_rejected(self):
        j=self.job
        j.stage()
        j.agents.mkdir()
        j.registered.write_bytes(j.plist.read_bytes())
        with self.assertRaisesRegex(RuntimeError,'foreign-node-login-item'):
            j.cleanup()
        self.assertTrue(j.registered.exists())
        j.registered.unlink()
        (j.code/'endpoint.py').write_text('tampered')
        with self.assertRaisesRegex(RuntimeError,'digest-mismatch'):
            j.start()
        self.reserve.assert_not_called()

    def test_wrong_metrics_pid_is_rejected_and_port_collision_refuses_bootstrap(self):
        j=self.job
        j.stage()
        self.reserve.side_effect=RuntimeError('port-busy')
        with self.assertRaisesRegex(RuntimeError,'port-busy'):
            j.start()
        self.assertFalse(any(a[1]=='bootstrap' for a in self.actions))
        self.reserve.side_effect=None
        j.start()
        self.report_pid=999
        with self.assertRaisesRegex(RuntimeError,'process-mismatch'):
            j.status()
        with self.assertRaisesRegex(RuntimeError,'readiness-not-verified'):
            j.ready(.02)
        self.report_pid=self.pid
        self.report_ready=False
        with self.assertRaisesRegex(RuntimeError,'readiness-not-verified'):
            j.ready(.02)

    def test_seed_supervisor_preserves_safe_failed_phase_and_timings(self):
        job=self.job
        job.stage()
        failing=dict(phase='pinned-https',private_hostname='local-secret',tls_targets=[
            dict(ok=True,rc=0,http=200,verify_rc=0,connect_ms=100,appconnect_ms=5000,total_ms=7000),
            dict(ok=False,rc=28,http=0,verify_rc=0,connect_ms=20,appconnect_ms=0,total_ms=12000)])
        failed=SimpleNamespace(returncode=2,stdout=json.dumps({'error':'seed-proof-failed','diagnostic':failing}))
        def execution(args,timeout=10):
            if args[0]==jobmod.LAUNCHCTL:
                return self.command(args,timeout)
            self.assertEqual(timeout,50)
            return failed
        with mock.patch.object(jobmod,'run',side_effect=execution),self.assertRaises(jobmod.NodeProofError) as result:
            job.seed()
        self.assertLessEqual(len(str(result.exception)),90)
        self.assertIn('pinned-https',str(result.exception))
        self.assertNotIn('local-secret',str(result.exception)+json.dumps(result.exception.diagnostic))
        self.assertEqual(result.exception.diagnostic['tls_targets'][1]['total_ms'],12000)
        self.assertEqual(result.exception.diagnostic['tls_targets'][0]['http'],200)
        def timeout(args,timeout):
            flag=job.state/'seed-check.json'
            flag.write_text(json.dumps({'phase':'peer-before'}));flag.chmod(0o600)
            raise jobmod.subprocess.TimeoutExpired(args,timeout)
        with mock.patch.object(jobmod,'run',side_effect=timeout),self.assertRaisesRegex(
                jobmod.NodeProofError,'node-seed-deadline-peer-before'):
            job.worker('seed',50)

    def test_fresh_proof_matches_seed_pid_and_same_instance_only(self):
        seed,generation='1'*24,'2'*24
        targets=jobmod.safe_targets([{'ok':True,'rc':0,'http':200,'verify_rc':0}]*2)
        rounds=[dict(tls_targets=targets,binding_verified=True,peer_verified=True)]
        evidence=dict(attempt=1,phase='committed',tls_ok=2,same_endpoint=True,tls_targets=targets,rounds=rounds,
                      from_generation=seed,to_generation=generation)
        result=dict(pid=42,instance='3'*32,generation=generation,ready=True,alive=True,
                    loopback_verified=True,remaining_s=123,last_refresh='verified',background_proof=evidence)
        with mock.patch.object(self.job,'ready',side_effect=[dict(result,last_refresh='checking'),result]):
            safe=self.job.wait_for_fresh_proof(seed,1)
        self.assertEqual(safe,dict(verified=True,tls_ok=2,same_endpoint=True,renewed=True,
                                   same_instance=True,loopback_verified=True,attempt=1,tls_targets=targets,rounds=rounds))
        for invalid in (dict(pid=77),dict(instance='4'*32),dict(generation=seed),dict(loopback_verified=False),
                        dict(background_proof=dict(evidence,to_generation='5'*24)),
                        dict(background_proof=dict(evidence,from_generation='6'*24)),
                        dict(background_proof=dict(evidence,tls_ok=1)),
                        dict(background_proof=dict(evidence,same_endpoint=False)),
                        dict(background_proof=dict(evidence,rounds=[])),
                        dict(background_proof=dict(evidence,rounds=[dict(rounds[0],binding_verified=False)]))):
            with self.subTest(invalid=invalid),mock.patch.object(self.job,'ready',side_effect=[result,dict(result,**invalid)]):
                with self.assertRaisesRegex(RuntimeError,'node-background-'):
                    self.job.wait_for_fresh_proof(seed,1)
        failed=dict(result,last_refresh='no-new-proof',background_proof=dict(evidence,phase='/private/location'))
        with mock.patch.object(self.job,'ready',side_effect=[result,failed]):
            with self.assertRaisesRegex(RuntimeError,'^node-background-proof-failed-unavailable(?:-[ab][a-z0-9]+){2}$'):
                self.job.wait_for_fresh_proof(seed,1)

    def test_cleanup_resumes_partial_retirement_and_refuses_symlink(self):
        j=self.job
        j.stage()
        j.root.rename(j.retired)
        (j.retired/'package'/'node_dns.py').unlink()
        outsider=self.home/'test'
        outsider.write_text('keep')
        symlink=j.retired/'state'/'link'
        symlink.symlink_to(outsider)
        with self.assertRaisesRegex(RuntimeError,'unsafe-node-state-content'):
            j.cleanup()
        self.assertEqual(outsider.read_text(),'keep')
        symlink.unlink()
        j.cleanup()
        self.assertFalse(j.retired.exists())
