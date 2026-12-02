import os
from pathlib import Path
import plistlib
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from unittest.mock import patch

import trial_loopback_profile as trial


def populate(folder):
    p,c = folder/'default.db', folder/'rule.db'
    uid = plistlib.UID
    values = ['198.18.0.0/15',trial.TARGET,'192.0.2.0/24']
    archive = {'$archiver':'NSKeyedArchiver','$top':{'root':uid(1)},'$objects':[
        '$null',{'NS.keys':[uid(2)],'NS.objects':[uid(3)]},trial.KEY,
        {'$class':uid(4),'NS.objects':[uid(5),uid(6),uid(7)]},{'$classes':['NSArray']},*values]}
    with closing(sqlite3.connect(p)) as db, db:
        db.execute('CREATE VIRTUAL TABLE config USING fts3(section,name,value)')
        db.execute('INSERT INTO config VALUES(?,?,?)',('general',trial.KEY,', '.join(values)))
        db.execute('INSERT INTO config VALUES(?,?,?)',('general','other','untouched'))
    with closing(sqlite3.connect(c)) as db, db:
        db.execute('CREATE TABLE rule(name TEXT,key TEXT,value BLOB,PRIMARY KEY(name,key))')
        db.execute('INSERT INTO rule VALUES(?,?,?)',(p.name,'general',plistlib.dumps(archive,fmt=plistlib.FMT_BINARY)))
    return p,c


def read_edit(edit):
    with closing(trial._connect(edit.db,'ro')) as db:
        return trial._value(db,edit)


# The subprocess uses only databases generated for this test. The executable worker
# itself never accepts paths for either of the live profile databases.
WORKER = '''
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import trial_loopback_profile as t
d=Path(sys.argv[2]).resolve()
t.PROFILE,t.COMPILED=d/'default.db',d/'rule.db'
t.PROJECT = d
t.SUPPORT = d/'support'
t.BACKUPS = t.SUPPORT/'private-backups'
t.RECEIPTS = t.SUPPORT/'receipts'
t._worker(t.receipt_dir(),15,sys.argv[3])
'''


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder=Path(self.temp.name)
        self.profile,self.cache=populate(self.folder)
        self.edits=trial._edits(self.profile,self.cache)
        support = self.folder/'support'
        scoped_paths = patch.multiple(trial, SUPPORT=support, RECEIPTS=support/'receipts', BACKUPS=support/'private-backups')
        scoped_paths.start()
        self.addCleanup(scoped_paths.stop)
        self.receipts = trial.receipt_dir()
        self.change = trial.TemporaryProfile(trial.PROJECT, self.receipts)

    def begin_worker(self):
        proc=subprocess.Popen([sys.executable,'-I','-B','-c',WORKER,
                               str(Path(trial.__file__).resolve().parent),str(self.folder),self.change.token],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,bufsize=0)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.stdin.close)
        self.addCleanup(self.finish_worker,proc)
        self.assertEqual(trial._line(proc.stdout,5),b'BACKED\n')
        proc.stdin.write(b'APPLY\n')
        self.assertEqual(trial._line(proc.stdout,5),b'ACTIVE\n')
        self.assertEqual([read_edit(e) for e in self.edits],[e.modified for e in self.edits])
        self.assertFalse(self.change.wait_restored(0))
        return proc

    def finish_worker(self,proc):
        proc.stdin.close()
        proc.wait(timeout=10)

    def test_eof_restores_exact_originals_and_keeps_private_backups(self):
        proc=self.begin_worker()
        proc.stdin.write(b'CHECK\n')
        self.assertEqual(trial._line(proc.stdout,3),b'ACTIVE\n')
        self.finish_worker(proc)
        self.assertEqual(proc.returncode,0)
        self.assertTrue(self.change.wait_restored(0))
        self.assertEqual(self.change.restored_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual([read_edit(e) for e in self.edits],[e.original for e in self.edits])
        self.assertEqual({p.name for p in self.change.folder.iterdir()}, {'restored.json', 'state.txt'})
        backup_dir=trial.backup_dir()/self.change.folder.name
        self.assertEqual(backup_dir.stat().st_mode & 0o777,0o700)
        for e,path in zip(self.edits,[backup_dir/'profile.sqlite',backup_dir/'compiled.sqlite']):
            self.assertEqual(path.stat().st_mode & 0o077,0)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(trial._value(db,e),e.original)
        with closing(sqlite3.connect(self.profile)) as db:
            self.assertEqual(db.execute("SELECT value FROM config WHERE name='other'").fetchone(),('untouched',))

    def test_deadline_restores_despite_open_pipe(self):
        proc=self.begin_worker()
        self.assertEqual(proc.wait(timeout=22),0)
        self.assertTrue(self.change.wait_restored(0))
        self.assertEqual([read_edit(e) for e in self.edits],[e.original for e in self.edits])

    def test_controller_killed_restores_without_network_or_cleanup(self):
        # Only the short-lived test controller owns the worker's stdin pipe.
        controller_program = r"""
import subprocess,sys,time
child=subprocess.Popen([sys.executable,'-I','-B','-c',sys.argv[1],*sys.argv[2:]],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,start_new_session=True)
assert child.stdout.readline()==b'BACKED\n'
child.stdin.write(b'APPLY\n')
child.stdin.flush()
assert child.stdout.readline()==b'ACTIVE\n'
print('READY',flush=True)
time.sleep(40)
"""
        controller=subprocess.Popen([sys.executable,'-I','-B','-c',controller_program,WORKER,
                                      str(Path(trial.__file__).resolve().parent),str(self.folder),self.change.token],
                                     stdout=subprocess.PIPE,bufsize=0)
        try:
            self.assertEqual(trial._line(controller.stdout,5),b'READY\n')
            os.kill(controller.pid,signal.SIGKILL)
            controller.wait(timeout=3)
            self.assertTrue(self.change.wait_restored(5))
            self.assertEqual([read_edit(e) for e in self.edits],[e.original for e in self.edits])
        finally:
            if controller.poll() is None:
                controller.kill()
            controller.wait(timeout=3)
            controller.stdout.close()

    def test_restore_idempotent_and_does_not_overwrite_other_edit(self):
        s,c=self.edits
        trial._apply(s,False)
        trial._apply(c,False)
        with closing(sqlite3.connect(self.cache)) as db,db:
            db.execute('UPDATE rule SET value=?',(b'concurrent user edit',))
        with self.assertRaises(RuntimeError):
            trial._restore(self.edits)
        self.assertEqual(read_edit(s),s.original)
        self.assertEqual(read_edit(c),b'concurrent user edit')
        trial._restore([s])

    def test_concurrent_change_prevents_worker_completion_receipt(self):
        proc = self.begin_worker()
        with closing(sqlite3.connect(self.cache)) as db, db:
            db.execute('UPDATE rule SET value=?', (b'new user setting',))
        self.finish_worker(proc)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(self.change.wait_restored(.1))
        self.assertEqual(read_edit(self.edits[0]), self.edits[0].original)
        self.assertEqual(read_edit(self.edits[1]), b'new user setting')

    def test_private_locations_and_symlink_fail_closed(self):
        self.assertEqual(self.receipts.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.receipts.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(trial.backup_dir().stat().st_mode & 0o777, 0o700)
        self.assertNotEqual(trial.backup_dir(), self.receipts)
        self.receipts.rmdir()
        self.receipts.symlink_to(trial.backup_dir(), target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'unsafe'):
            trial.receipt_dir()

    def test_stale_wrong_token_is_rejected(self):
        self.change.folder.mkdir(mode=0o700)
        wrong = trial.TemporaryProfile(trial.PROJECT, self.receipts)
        self.change.restored_path.write_bytes(trial._receipt_bytes(wrong.token))
        self.assertFalse(self.change.wait_restored(.05))

    def test_diverged_exclusion_lists_stop_before_mutation(self):
        s,c=self.edits
        with closing(sqlite3.connect(self.profile)) as db,db:
            db.execute("UPDATE config SET value=value||',192.0.2.1/32' WHERE name=?",(trial.KEY,))
        with self.assertRaisesRegex(RuntimeError,'differ'):
            trial._edits(self.profile,self.cache)
        self.assertEqual(read_edit(c),c.original)


if __name__=='__main__':
    unittest.main()
