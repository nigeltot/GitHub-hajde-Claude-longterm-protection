"""Exercise the shipped shell's ownership/rollback logic with local fixture directories."""
import hashlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('dns_manager', HERE / 'manage.py')
manager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manager)
spec = importlib.util.spec_from_file_location('watchdog', HERE / 'trial_root.py')
watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watchdog)


class BundleRollback(unittest.TestCase):
    def fixture(self, folder, values):
        folder.mkdir()
        for name, body in zip(('service.sh', 'rules.pf', 'launch.plist', 'connectivity.py', 'recovery.py'), values):
            (folder / name).write_bytes(body)

    def test_recognizes_only_whole_v1_or_v2_and_restores_uninstalled_bundle(self):
        old = [b'old service', b'scoped rules', b'launch job']
        new = [b'new service', *old[1:], b'checker', b'recovery']
        h = lambda x: hashlib.sha256(x).hexdigest()
        shell = manager.worker_source().partition('trap finish EXIT')[0]
        for original, body in zip(manager.PINNED, new):
            shell = shell.replace(original, h(body))
        shell = shell.replace(manager.V1_PINNED[0], h(old[0]))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / 'stage'
            stage.mkdir()
            self.fixture(stage / 'retired', old)
            self.fixture(root / 'candidate', new)
            # Mock only system effects: no launchctl, PF, sudo, root path or network.
            shell += '''
secure() { [[ ! -L "$1" ]]; }
stage="$1/stage"; base="$1/candidate"; removed_bundle=1; original=disabled
unpublish() { return 0; }
stop_job() { return 0; }
directory_ok "$base" && directory_ok "$stage/retired" || exit 1
touch "$base/unowned"
if directory_ok "$base" || remove_files "$base"; then exit 2; fi
test -f "$base/unowned" || exit 3
rm "$base/unowned"
remove_files "$base" || exit 7
undo || exit 4
directory_ok "$base" && ! exists "$base/recovery.py" || exit 5
'''
            subprocess.run(['/bin/bash', '-c', shell, 'fixture', td], check=True)
            self.assertEqual((root / 'candidate' / 'service.sh').read_bytes(), old[0])
            self.assertFalse((stage / 'retired').exists())

    def test_runtime_assets_match_reviewed_pins(self):
        self.assertEqual(len(manager.package()), 5)
        self.assertEqual(manager.PINNED[1:3], manager.V1_PINNED[1:3])
        self.assertEqual(manager.PREVIOUS_PINNED, watchdog.PREVIOUS)
        self.assertEqual(manager.TIMED_PROBE_PINNED, watchdog.TIMED_PROBE_RELEASE)
        self.assertEqual(manager.PINNED, watchdog.CURRENT)

    def test_active_pf_identity_uses_the_same_bytes_as_the_trial(self):
        shell = manager.worker_source().partition('trap finish EXIT')[0]
        shell = shell.replace('/bin/launchctl print "$target"', "echo '  pid = 4321'")
        shell += '\nsecure() { [[ -f "$1" && ! -L "$1" ]]; }\nruntime="$1"\nguard_instance\n'
        with tempfile.TemporaryDirectory() as td:
            runtime=Path(td)
            owner, reference = b'owned boot\n', b'Token : 12345\n'
            (runtime/'owner').write_bytes(owner)
            (runtime/'reference').write_bytes(reference)
            value=subprocess.check_output(['/bin/bash','-c',shell,'fixture',td],text=True).strip()
            self.assertEqual(value,'INSTANCE '+hashlib.sha256(owner+reference+b'4321').hexdigest())

    def test_old_complete_manifests_are_maintenance_only_not_install_payloads(self):
        old = (b'service', b'rules', b'plist', b'old health', b'old recovery')
        new = (*old[:3], b'new health', b'new recovery')
        manifest = lambda assets: tuple(hashlib.sha256(b).hexdigest() for b in assets)
        source = manager.ROOT_WORKER.replace('@PREVIOUS_SUMS@', ' '.join(manifest(old)))
        for marker, digest in zip(('@SERVICE@','@RULES@','@PLIST@','@CONNECTIVITY@','@RECOVERY@'), manifest(new)):
            source = source.replace(marker, digest)
        shell = source.partition('trap finish EXIT')[0] + '''
secure() { [[ ! -L "$1" ]]; }
directory_ok "$1/old" && directory_ok "$1/new" || exit 1
directory_ok "$1/mixed" && exit 2
remove_files "$1/old" || exit 3
'''
        def payload(assets):
            return SimpleNamespace(buffer=io.BytesIO(b''.join(len(b).to_bytes(4, 'big') + b for b in assets)))
        with tempfile.TemporaryDirectory() as td, mock.patch.object(watchdog, 'CURRENT', manifest(new)), \
                mock.patch.object(watchdog, 'PREVIOUS', manifest(old)), mock.patch.object(watchdog, 'secure', return_value=True):
            work = Path(td)
            self.fixture(work/'old', old)
            self.fixture(work/'new', new)
            self.fixture(work/'mixed', (*old[:4], new[-1]))
            self.assertEqual(watchdog.bundle(work/'old'), 'previous')
            self.assertEqual(watchdog.bundle(work/'new'), 'candidate')
            with self.assertRaisesRegex(RuntimeError, 'unrecognized-helper'):
                watchdog.bundle(work/'mixed')
            with mock.patch.object(watchdog.sys, 'stdin', payload(old)), self.assertRaisesRegex(RuntimeError, 'unrecognized-candidate'):
                watchdog.candidate_payload()
            with mock.patch.object(watchdog.sys, 'stdin', payload(new)):
                self.assertEqual(tuple(watchdog.candidate_payload().values()), new)
            subprocess.run(['/bin/bash', '-c', shell, 'fixture', td], check=True)
            self.assertFalse((work/'old').exists())
            self.assertTrue((work/'mixed').exists())

    def test_resumable_backup_cleanup_uses_the_original_version_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            old = (b'service', b'rules', b'plist', b'old probe', b'monitor')
            manifest = tuple(hashlib.sha256(b).hexdigest() for b in old)
            backup = work/'backup'
            self.fixture(backup, old)
            (backup/'service.sh').unlink()  # reaping can be interrupted after one deletion
            with mock.patch.object(watchdog, 'OLD', backup), mock.patch.object(watchdog, 'BASE', work), \
                    mock.patch.object(watchdog, 'PREVIOUS', manifest), mock.patch.object(watchdog, 'secure', return_value=True):
                (backup/'connectivity.py').write_bytes(b'unknown')
                with self.assertRaisesRegex(RuntimeError, 'unrecognized-backup-file'):
                    watchdog.drop_applied_backup({'old_version':'previous'})
                self.assertTrue((backup/'rules.pf').is_file())
                (backup/'connectivity.py').write_bytes(old[3])
                watchdog.drop_applied_backup({'old_version':'previous'})
                self.assertFalse(backup.exists())

if __name__ == '__main__':
    unittest.main()
