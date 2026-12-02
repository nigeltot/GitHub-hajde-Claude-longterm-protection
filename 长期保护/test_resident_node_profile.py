"""Local fixture databases and private subprocesses. No real DNS or VPN activity."""
from contextlib import closing
from pathlib import Path
import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import resident_node_profile as profile
from test_node_dns_profile import fixture


def use_fixture(path):
    path=path.resolve()
    t=profile.t
    t.PROJECT=path
    t.PROFILE,t.COMPILED=path/'default.db',path/'rule.db'
    t.SUPPORT=path/'support'
    t.BACKUPS,t.RECEIPTS=t.SUPPORT/'backups',t.SUPPORT/'receipts'


class ResidentNodeProfileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name).resolve()
        fixture(self.path)
        orig={n:getattr(profile.t,n) for n in ('PROJECT','PROFILE','COMPILED','SUPPORT','BACKUPS','RECEIPTS')}
        self.addCleanup(lambda:[setattr(profile.t,k,v) for k,v in orig.items()])
        use_fixture(self.path)
        self.token=secrets.token_hex(16)
        self.folder=profile._base()

    def _worker(self,*,timeout=30,fail_after=None):
        boot="""from pathlib import Path
import sys,os
sys.path.insert(0,sys.argv[1])
import resident_node_profile as p
from test_resident_node_profile import use_fixture
use_fixture(Path(sys.argv[2]))
"""
        if fail_after:
            boot+="""
orig=p.t._apply
def crash_after_one(edit,restore):
    orig(edit,restore)
    if not restore:
        os._exit(88)
p.t._apply=crash_after_one
"""
        return subprocess.Popen([sys.executable,'-I','-B','-c',boot+
                         'p._worker(1053,int(sys.argv[4]),sys.argv[3])',
                         str(Path(profile.__file__).parent),str(self.path),self.token,str(timeout)],
                         stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0,
                         start_new_session=True)

    def _stage(self,p):
        self.assertEqual(profile.t._line(p.stdout,5),b'BACKED\n')
        p.stdin.write(b'APPLY\n')

    def test_commit_restart_readback_disable_exact_backups(self):
        original=profile.t._node_edits(profile.t.PROFILE,profile.t.COMPILED,1053)[1].old_blob
        with self._worker() as p:
            self._stage(p)
            self.assertEqual(profile.t._line(p.stdout,5),b'ACTIVE\n')
            self.assertEqual(profile.status(self.path)['phase'],'pending')
            with self.assertRaisesRegex(RuntimeError,'busy'):
                profile.disable(self.path,self.token)
            p.stdin.write(b'COMMIT\n')
            self.assertEqual(profile.t._line(p.stdout,5),b'COMMITTED\n')
            self.assertEqual(p.wait(timeout=5),0)
        self.assertTrue(profile.recover(self.path)['effective'])
        with self.assertRaisesRegex(RuntimeError,'token changed'):
            profile.disable(self.path,secrets.token_hex(16))
        result=profile.disable(self.path,self.token)
        self.assertEqual((result['phase'],result['source'],result['compiled'],result['restored_receipt']),
                         ('restored','original','original',True))
        self.assertEqual(profile.disable(self.path,self.token),result)
        with closing(sqlite3.connect(profile.t.COMPILED)) as conn:
            self.assertEqual(conn.execute('SELECT value FROM rule').fetchone()[0],original)

    def test_controller_pipe_disappears_without_commit(self):
        with self._worker() as p:
            self._stage(p)
            self.assertEqual(profile.t._line(p.stdout,5),b'ACTIVE\n')
            p.stdin.close()
            self.assertEqual(p.wait(timeout=5),0)
        self.assertTrue(profile.status(self.path)['restored_receipt'])

    def test_worker_timeout_without_network_or_controller_commands(self):
        with self._worker(timeout=15) as p:
            self._stage(p)
            self.assertEqual(profile.t._line(p.stdout,5),b'ACTIVE\n')
            self.assertEqual(p.wait(timeout=21),0)
        self.assertTrue(profile.status(self.path)['restored_receipt'])

    def test_killed_controller_closes_only_pipe_and_worker_reverts(self):
        boot="""from pathlib import Path
import sys,time
sys.path.insert(0,sys.argv[1])
from test_resident_node_profile import ResidentNodeProfileTests
q=ResidentNodeProfileTests()
q.path=Path(sys.argv[2]);q.token=sys.argv[3]
p=q._worker()
q._stage(p)
assert p.stdout.readline()==b'ACTIVE\\n'
print('READY',flush=True)
time.sleep(15)
"""
        with subprocess.Popen([sys.executable,'-I','-B','-c',boot,str(Path(profile.__file__).parent),
                     str(self.path),self.token],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as owner:
            self.assertEqual(profile.t._line(owner.stdout,5),b'READY\n')
            owner.kill()
        receipt=profile.ResidentProfile(self.path,1053,token=self.token)
        self.assertTrue(receipt.wait_restored(6))
        self.assertFalse(profile.status(self.path)['effective'])

    def test_durable_recovery_after_worker_death_between_writes(self):
        with self._worker(fail_after=1) as p:
            self._stage(p)
            self.assertEqual(p.wait(timeout=5),88)
        partial=profile.status(self.path)
        self.assertEqual((partial['source'],partial['compiled']),('managed','original'))
        self.assertTrue(profile.recover(self.path,self.token)['restored_receipt'])

    def test_user_override_is_preserved_and_no_false_restoration_receipt(self):
        with self._worker() as p:
            self._stage(p)
            self.assertEqual(profile.t._line(p.stdout,5),b'ACTIVE\n')
            with closing(sqlite3.connect(profile.t.PROFILE)) as db,db:
                db.execute('UPDATE config SET value=? WHERE name=?',('user-choice',profile.t.NODE_DNS))
            p.stdin.close()
            self.assertNotEqual(p.wait(timeout=5),0)
        result=profile.status(self.path)
        self.assertEqual(result['phase'],'restoring')
        self.assertEqual(result['source'],'conflict')
        self.assertFalse(result['restored_receipt'])

    def test_backup_tampering_blocks_destructive_recovery(self):
        with self._worker(fail_after=1) as p:
            self._stage(p)
            self.assertEqual(p.wait(timeout=5),88)
        copied=profile._copies(self.token)/profile.t.PROFILE.name
        with copied.open('ab') as modified:modified.write(b'changed')
        with self.assertRaisesRegex(RuntimeError,'backup changed'):
            profile.recover(self.path,self.token)
        self.assertFalse(profile.t._receipt_present(profile._receipt(self.token),self.token))

    def test_untouched_second_store_is_not_rolled_back_if_another_writer_sets_same_value(self):
        with self._worker(fail_after=1) as p:
            self._stage(p)
            self.assertEqual(p.wait(timeout=5),88)
        state=profile._load(self.folder)
        self.assertEqual(state['attempted'],1)
        compiled=profile._edits(state)[1]
        profile.t._apply(compiled,False)
        with self.assertRaisesRegex(RuntimeError,'readback mismatch'):
            profile.recover(self.path,self.token)
        with closing(sqlite3.connect(profile.t.COMPILED)) as db:
            self.assertEqual(compiled.read(db),compiled.modified)


if __name__=='__main__':
    unittest.main()
