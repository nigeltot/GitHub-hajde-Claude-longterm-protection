"""Exercise an absent-key node resolver addition on private fixture DBs only."""
from contextlib import closing
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import trial_loopback_profile as t


def fixture(folder):
    profile,compiled=folder/'default.db',folder/'rule.db'
    u=plistlib.UID
    data={'$version':100000,'$archiver':'NSKeyedArchiver','$top':{'root':u(1)},'$objects':[
        '$null',{'NS.keys':[u(2),u(3)],'NS.objects':[u(4),u(4)],'$class':u(5)},
        'dns-server','fallback-dns-server',{'NS.objects':[u(6)],'$class':u(7)},
        {'$classes':['NSMutableDictionary','NSDictionary','NSObject']},'system',
        {'$classes':['NSMutableArray','NSArray','NSObject']}]}
    with closing(sqlite3.connect(profile)) as db, db:
        db.execute('CREATE VIRTUAL TABLE config USING fts3(section,name,value,option,ext,remarks,created)')
        db.executemany('INSERT INTO config VALUES(?,?,?,?,?,?,?)',[
            ('general','dns-server','system','','','',0),('general','fallback-dns-server','system','','','',0)])
    with closing(sqlite3.connect(compiled)) as db, db:
        db.execute('CREATE TABLE rule (name TEXT, key TEXT, value BLOB, PRIMARY KEY(name,key))')
        db.execute('INSERT INTO rule VALUES(?,?,?)',(profile.name,'general',plistlib.dumps(data,fmt=plistlib.FMT_BINARY)))
    return profile,compiled


class NodeDNSProfile(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.profile,self.compiled=fixture(self.folder)
        self.edits=t._node_edits(self.profile,self.compiled,1053)

    def test_both_databases_restore_exact_values(self):
        for edit in self.edits:
            t._apply(edit,False)
            with closing(sqlite3.connect(edit.db)) as db:
                self.assertEqual(t._value(db,edit),edit.modified)
        t._restore(self.edits)
        source,compiled=self.edits
        for edit in self.edits:
            with closing(sqlite3.connect(edit.db)) as db:
                self.assertIsNone(t._value(db,edit))
        with closing(sqlite3.connect(self.compiled)) as db:
            self.assertEqual(compiled.blob(db),compiled.old_blob)

    def test_fail_closed_on_existing_or_user_modified_resolver(self):
        source,compiled=self.edits
        t._apply(source,False)
        with self.assertRaisesRegex(RuntimeError,'existing node DNS'):
            t._node_edits(self.profile,self.compiled,1053)
        with closing(sqlite3.connect(self.profile)) as db,db:
            db.execute('UPDATE config SET value=? WHERE name=?',('user-change',t.NODE_DNS))
        with self.assertRaisesRegex(RuntimeError,'conflict'):
            t._apply(source,True)
        with closing(sqlite3.connect(self.profile)) as db:
            self.assertEqual(source.read(db)[3],'user-change')

    def test_compiled_concurrent_change_to_other_settings_survives(self):
        _,compiled=self.edits
        t._apply(compiled,False)
        with closing(sqlite3.connect(self.compiled)) as db,db:
            archive,root,objects,names=t._dns_archive(compiled.blob(db))
            idx=len(objects)
            objects.extend(['other','new-value'])
            root['NS.keys'].append(plistlib.UID(idx))
            root['NS.objects'].append(plistlib.UID(idx+1))
            db.execute('UPDATE rule SET value=?',(plistlib.dumps(archive,fmt=plistlib.FMT_BINARY),))
        t._apply(compiled,True)
        with closing(sqlite3.connect(self.compiled)) as db:
            _,root,objects,names=t._dns_archive(compiled.blob(db))
            self.assertEqual(t._ref(objects,root['NS.objects'][names.index('other')]),'new-value')
            self.assertIsNone(compiled.read(db))

    def test_compiled_preexisting_mapping_is_preserved(self):
        _,compiled=self.edits
        t._apply(compiled,False)
        with self.assertRaisesRegex(RuntimeError,'existing compiled'):
            t._node_edits(self.profile,self.compiled,1053)
        with closing(sqlite3.connect(self.compiled)) as db:
            self.assertEqual(compiled.read(db),('127.0.0.1:1053',))

    def test_resolver_is_strictly_loopback(self):
        for val in (0,-1,65536,'443','8.8.8.8',False):
            with self.subTest(val=val),self.assertRaises(RuntimeError):
                t._resolver_value(val)
        self.assertEqual(t._resolver_value(53),'127.0.0.1')

    def test_worker_restores_and_publishes_receipt_on_orphaned_controller_pipe(self):
        support=self.folder/'support'
        with patch.multiple(t,SUPPORT=support,RECEIPTS=support/'receipts',BACKUPS=support/'backups'):
            receipt=t.receipt_dir()
            change=t.TemporaryProfile(t.PROJECT,receipt,node_dns_port=1053)
            worker='''
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
import trial_loopback_profile as t
folder=Path(sys.argv[2]).resolve()
t.PROJECT=folder
t.PROFILE,t.COMPILED=folder/'default.db',folder/'rule.db'
t.SUPPORT=folder/'support'
t.RECEIPTS,t.BACKUPS=t.SUPPORT/'receipts',t.SUPPORT/'backups'
t._worker(t.receipt_dir(),15,sys.argv[3],1053)
'''
            with subprocess.Popen([sys.executable,'-I','-B','-c',worker,str(Path(t.__file__).parent),
                     str(self.folder),change.token],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL,start_new_session=True,bufsize=0) as proc:
                self.assertEqual(t._line(proc.stdout,5),b'BACKED\n')
                proc.stdin.write(b'APPLY\n')
                self.assertEqual(t._line(proc.stdout,5),b'ACTIVE\n')
                proc.stdin.close()
                self.assertEqual(proc.wait(5),0)
            self.assertTrue(change.wait_restored(0))
            with closing(sqlite3.connect(self.profile)) as db:
                self.assertIsNone(self.edits[0].read(db))
            self.assertTrue((change.backup_dir/'profile.sqlite').is_file())
