"""A private, user-owned experiment on Shadowrocket's loopback route exclusion.

The controller must arm its independent network rollback before entering the
context. This separate process owns the profile rollback and never runs as root.
"""
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import select
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass

PROJECT = Path(__file__).resolve().parents[1]
PROFILE = Path.home() / 'Library/Containers/com.liguangming.Shadowrocket/Data/Documents/Databases/default.db'
COMPILED = Path.home() / 'Library/Group Containers/group.com.liguangming.Shadowrocket/rule.db'
SUPPORT = Path.home() / 'Library/Application Support/Mac-DNS-断线验证'
RECEIPTS = SUPPORT / 'route-profile-receipts'
BACKUPS = SUPPORT / 'route-profile-backups'
KEY = 'tun-excluded-routes'
TARGET = '127.0.0.0/8'
NODE_DNS = 'proxy-dns-server'
ROW_COLUMNS = 'docid,section,name,value,option,ext,remarks,created'


@dataclass(frozen=True)
class Edit:
    db: Path
    query: str
    update: str
    where: tuple
    original: object
    modified: object


def _assert(ok, why):
    if not ok:
        raise RuntimeError(why)


def _connect(path, mode):
    return sqlite3.connect(path.as_uri() + '?mode=' + mode, uri=True, timeout=2)


def _ref(objects, ref):
    _assert(isinstance(ref, plistlib.UID) and 0 <= ref.data < len(objects), 'unexpected archive reference')
    return objects[ref.data]


def _compiled_edit(blob, values):
    archive = plistlib.loads(blob)
    _assert(archive['$archiver'] == 'NSKeyedArchiver', 'unexpected archive type')
    objects = archive['$objects']
    root = _ref(objects, archive['$top']['root'])
    _assert(len(root['NS.keys']) == len(root['NS.objects']), 'incomplete compiled keys')
    hits = [v for k,v in zip(root['NS.keys'],root['NS.objects']) if _ref(objects,k) == KEY]
    _assert(len(hits) == 1, 'ambiguous compiled exclusion key')
    array = _ref(objects, hits[0])
    _assert('NSArray' in _ref(objects,array['$class'])['$classes'], 'compiled exclusions are not an array')
    members = array['NS.objects']
    _assert([_ref(objects,r) for r in members] == values, 'stored and compiled exclusions differ')
    # Refuse an unusual archive where this list object is shared by another setting.
    references = 0
    for obj in objects:
        if isinstance(obj,dict):
            for field in obj.values():
                if isinstance(field,list):
                    references += field.count(hits[0])
                elif field == hits[0]:
                    references += 1
    _assert(references == 1, 'shared compiled exclusion array')
    del members[values.index(TARGET)]
    return plistlib.dumps(archive, fmt=plistlib.FMT_BINARY, sort_keys=False)


def _edits(profile, compiled):
    sql1 = "SELECT docid,value FROM config WHERE section='general' AND name=?"
    with closing(_connect(profile, 'ro')) as db:
        rows = db.execute(sql1,(KEY,)).fetchall()
    _assert(len(rows) == 1, 'ambiguous profile exclusion row')
    docid, original = rows[0]
    chunks = original.split(',')
    values = [c.strip() for c in chunks]
    _assert(values.count(TARGET) == 1, 'expected exactly one loopback exclusion')
    del chunks[values.index(TARGET)]
    clause = " WHERE docid=? AND section='general' AND name=?"
    first = Edit(profile,'SELECT value FROM config'+clause,'UPDATE config SET value=?'+clause,
                 (docid,KEY),original,','.join(chunks))
    clause = " WHERE name=? AND key='general'"
    with closing(_connect(compiled,'ro')) as db:
        rows = db.execute('SELECT value FROM rule'+clause,(profile.name,)).fetchall()
    _assert(len(rows) == 1,'ambiguous compiled profile row')
    blob = rows[0][0]
    return first, Edit(compiled,'SELECT value FROM rule'+clause,'UPDATE rule SET value=?'+clause,
                       (profile.name,),blob,_compiled_edit(blob, values))


def _resolver_value(port):
    _assert(type(port) is int and (port == 53 or 1024 <= port <= 65535), 'invalid loopback resolver port')
    return '127.0.0.1' if port == 53 else '127.0.0.1:' + str(port)


@dataclass(frozen=True)
class SourceNodeDNS:
    db: Path
    original: object
    modified: tuple

    def read(self, db):
        rows = db.execute('SELECT ' + ROW_COLUMNS + ' FROM config WHERE '
                          'lower(section)=? AND lower(name)=?', ('general', NODE_DNS)).fetchall()
        _assert(len(rows) <= 1, 'duplicate source node resolver')
        return rows[0] if rows else None

    def write(self, db, restore):
        if restore:
            db.execute('DELETE FROM config WHERE docid=?', (self.modified[0],))
        else:
            db.execute('INSERT INTO config (' + ROW_COLUMNS + ') VALUES(?,?,?,?,?,?,?,?)', self.modified)


def _dns_archive(blob):
    archive = plistlib.loads(blob)
    _assert(archive.get('$archiver') == 'NSKeyedArchiver', 'unexpected compiled archive')
    objects = archive['$objects']
    root = _ref(objects, archive['$top']['root'])
    _assert('NSDictionary' in _ref(objects,root['$class'])['$classes'] and
            len(root['NS.keys']) == len(root['NS.objects']), 'invalid compiled settings')
    names = [_ref(objects, ref) for ref in root['NS.keys']]
    _assert(all(isinstance(key,str) and key==key.strip() for key in names) and
            len({key.casefold() for key in names})==len(names), 'duplicate compiled key')
    return archive,root,objects,names


def _dns_items(root,objects,idx):
    array = _ref(objects, root['NS.objects'][idx])
    _assert(isinstance(array,dict) and 'NSArray' in _ref(objects,array['$class'])['$classes'],
            'unexpected DNS server array')
    return array, tuple(_ref(objects,ref) for ref in array['NS.objects'])


@dataclass(frozen=True)
class CompiledNodeDNS:
    db: Path
    profile_name: str
    original: object
    modified: tuple
    old_blob: bytes
    trial_blob: bytes

    def blob(self, db):
        rows = db.execute("SELECT value FROM rule WHERE name=? AND key='general'",(self.profile_name,)).fetchall()
        _assert(len(rows)==1 and isinstance(rows[0][0],bytes), 'ambiguous compiled general profile')
        return rows[0][0]

    def read(self,db):
        _,root,objects,names = _dns_archive(self.blob(db))
        _assert(not any(k.casefold()==NODE_DNS and k!=NODE_DNS for k in names), 'mixed-case compiled node key')
        return _dns_items(root,objects,names.index(NODE_DNS))[1] if NODE_DNS in names else None

    def write(self,db,restore):
        now = self.blob(db)
        if not restore:
            _assert(now==self.old_blob,'compiled profile changed before trial')
            result=self.trial_blob
        elif now==self.trial_blob:
            result=self.old_blob
        else:
            # Another writer changed an unrelated setting. Remove only the
            # matching entry. Keeping unused archive UIDs preserves its references.
            archive,root,_,names = _dns_archive(now)
            index=names.index(NODE_DNS)
            del root['NS.keys'][index], root['NS.objects'][index]
            result=plistlib.dumps(archive,fmt=plistlib.FMT_BINARY,sort_keys=False)
        cur=db.execute("UPDATE rule SET value=? WHERE name=? AND key='general' AND value=?",
                       (result,self.profile_name,now))
        _assert(cur.rowcount==1,'compiled profile changed during update')


def _node_edits(profile, compiled, port):
    address = _resolver_value(port)
    with closing(_connect(profile,'ro')) as db:
        template=db.execute('SELECT option,ext,remarks,typeof(created) FROM config '
                            "WHERE section='general' AND name='dns-server'").fetchall()
        _assert(template==[('','','','integer')],'unexpected DNS profile schema')
        docid=db.execute('SELECT MAX(docid)+1 FROM config').fetchone()[0]
        source=SourceNodeDNS(profile,None,(docid,'general',NODE_DNS,address,'','','',int(time.time())))
        _assert(source.read(db) is None, 'existing node DNS belongs to user')
    with closing(_connect(compiled,'ro')) as db:
        rows=db.execute("SELECT value FROM rule WHERE name=? AND key='general'",(profile.name,)).fetchall()
    _assert(len(rows)==1,'ambiguous compiled general profile')
    before=rows[0][0]
    archive,root,objects,names=_dns_archive(before)
    _assert(NODE_DNS not in [k.casefold() for k in names],'existing compiled node DNS belongs to user')
    _assert(names.count('dns-server')==1,'missing DNS schema template')
    array,_ = _dns_items(root,objects,names.index('dns-server'))
    n=len(objects)
    objects.extend([NODE_DNS,{'NS.objects':[plistlib.UID(n+2)],'$class':array['$class']},address])
    root['NS.keys'].append(plistlib.UID(n))
    root['NS.objects'].append(plistlib.UID(n+1))
    after=plistlib.dumps(archive,fmt=plistlib.FMT_BINARY,sort_keys=False)
    return source,CompiledNodeDNS(compiled,profile.name,None,(address,),before,after)


def _value(db, edit):
    if isinstance(edit,(SourceNodeDNS,CompiledNodeDNS)):
        return edit.read(db)
    rows = db.execute(edit.query, edit.where).fetchall()
    _assert(len(rows) == 1,'profile row identity changed')
    return rows[0][0]


def _apply(edit, restore):
    old, new = (edit.modified, edit.original) if restore else (edit.original, edit.modified)
    with closing(_connect(edit.db, 'rw')) as db, db:
        db.execute('BEGIN IMMEDIATE')
        present = _value(db,edit)
        if restore and present == new:
            return
        _assert(present == old, 'profile changed concurrently; rollback conflict' if restore else 'profile changed concurrently')
        if isinstance(edit,(SourceNodeDNS,CompiledNodeDNS)):
            edit.write(db,restore)
        else:
            db.execute(edit.update+' AND value=?',(new, *edit.where, old))
        _assert(_value(db,edit) == new, 'profile readback mismatch')


def _backup(edit, dest):
    deadline = time.monotonic() + 10
    def progress(status, remaining, total):
        _assert(time.monotonic() < deadline, 'profile backup timed out')
    with closing(_connect(edit.db,'ro')) as source, closing(sqlite3.connect(dest)) as out:
        source.backup(out,pages=128,progress=progress,sleep=0.05)
        _assert(out.execute('PRAGMA quick_check').fetchone() == ('ok',),'profile backup integrity check failed')
        _assert(_value(out,edit) == edit.original,'profile changed during backup')


def _check_paths(project):
    _assert(os.geteuid() != 0 and Path(project).resolve() == PROJECT, 'run as logged-in user in the original project')
    for f in (PROFILE,COMPILED):
        _assert(f.is_file() and not f.is_symlink() and f.stat().st_uid == os.getuid(), 'profile path mismatch')


def preflight(project):
    _check_paths(project)
    _edits(PROFILE,COMPILED)
    return True


def preflight_node_dns(project, port):
    _check_paths(project)
    _node_edits(PROFILE,COMPILED,port)
    return True


def _line(stream, timeout):
    if not select.select([stream], [], [], max(0,timeout))[0]:
        return b''
    return stream.readline()


def _restore(touched):
    failures = []
    for edit in reversed(touched):
        deadline = time.monotonic()+12
        while True:
            try:
                _apply(edit, True)
                break
            except sqlite3.OperationalError:
                if time.monotonic() < deadline:
                    time.sleep(.2)
                    continue
                failures.append('db unavailable')
                break
            except Exception:
                failures.append('profile changed')
                break
    _assert(not failures, 'profile rollback incomplete; inspect private backups')


def _receipt_bytes(token):
    _assert(isinstance(token, str) and re.fullmatch(r'[a-f0-9]{32}', token), 'invalid trial token')
    payload = {'version': 1, 'trial': token, 'profile_restored': True, 'compiled_restored': True}
    return (json.dumps(payload, separators=(',', ':')) + '\n').encode('ascii')


def _publish_restored(folder, token, edits):
    # The PF rollback process is free to restart the original tunnel only after
    # this proof. Use fresh SQLite connections to observe both committed values.
    _assert(len(edits) == 2, 'incomplete profile rollback evidence')
    for edit in edits:
        with closing(_connect(edit.db, 'ro')) as db:
            _assert(_value(db, edit) == edit.original, 'original profile readback mismatch')
    fd, temporary = tempfile.mkstemp(prefix='.restored-', dir=folder)
    try:
        with os.fdopen(fd, 'wb') as proof:
            proof.write(_receipt_bytes(token))
            proof.flush()
            os.fsync(proof.fileno())
        os.replace(temporary, folder / 'restored.json')
    finally:
        Path(temporary).unlink(missing_ok=True)


def _receipt_present(folder, token):
    expected = _receipt_bytes(token)
    # Refuse streams or symlinks so a bounded wait remains bounded even if a
    # stale receipt directory was replaced. The helper always runs unprivileged.
    try:
        outer = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            proof = os.open('restored.json', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=outer)
            try:
                st = os.fstat(proof)
                return (stat.S_ISREG(st.st_mode) and st.st_size == len(expected)
                        and os.read(proof, len(expected) + 1) == expected)
            finally:
                os.close(proof)
        finally:
            os.close(outer)
    except OSError:
        return False


def _private_directory(path):
    st = path.lstat()
    _assert(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o700, 'private directory has unsafe permissions')


def _ensure_support_directory(path):
    _assert(os.geteuid() != 0 and path.parent == SUPPORT, 'run the receipt helper as the login user')
    for folder in (SUPPORT, path):
        folder.mkdir(mode=0o700, exist_ok=True)
        _private_directory(folder)
    return path


def receipt_dir():
    """Prepare the private, fixed handshake directory outside Documents."""
    return _ensure_support_directory(RECEIPTS)


def backup_dir():
    """Prepare the separate private, fixed directory for original SQLite copies."""
    return _ensure_support_directory(BACKUPS)


def _check_receipt_directory(receipt):
    _assert(receipt == RECEIPTS, 'use the fixed private receipt folder')
    _private_directory(SUPPORT)
    _private_directory(receipt)


def _worker(receipt, timeout, token, dns_port=None):
    _check_paths(PROJECT)
    _assert(15 <= timeout <= 300,'timeout out of range')
    _check_receipt_directory(receipt)
    os.umask(0o077)
    _receipt_bytes(token)
    folder = receipt / ('route-profile-' + token)
    folder.mkdir(mode=0o700)  # Never reuse an old run directory or receipt.
    original_copies = backup_dir() / folder.name
    original_copies.mkdir(mode=0o700)
    state = folder/'state.txt'
    touched = []
    edits = ()
    def interrupted(signum, frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGHUP,interrupted)
    try:
        edits = _edits(PROFILE, COMPILED) if dns_port is None else _node_edits(PROFILE,COMPILED,dns_port)
        for index,edit in enumerate(edits):
            _backup(edit,original_copies/('profile.sqlite' if index==0 else 'compiled.sqlite'))
        state.write_text('backed up\n')
        print('BACKED', flush=True)
        if _line(sys.stdin.buffer,10) != b'APPLY\n':
            return
        wall_deadline = time.time() + timeout
        monotonic_deadline = time.monotonic() + timeout
        for edit in edits:
            touched.append(edit)
            _apply(edit,False)
        state.write_text('temporary profile active\n')
        print('ACTIVE',flush=True)
        while True:
            remaining = min(wall_deadline - time.time(), monotonic_deadline - time.monotonic())
            if remaining <= 0:
                break
            if not select.select([sys.stdin.buffer], [], [], min(1, remaining))[0]:
                continue
            line = sys.stdin.buffer.readline()
            if line == b'CHECK\n':
                for edit in edits:
                    with closing(_connect(edit.db,'ro')) as db:
                        _assert(_value(db,edit) == edit.modified,'temporary profile no longer active')
                print('ACTIVE', flush=True)
                continue
            break  # RESTORE, EOF, or unknown command.
    finally:
        try:
            _restore(touched)
            if edits:
                _publish_restored(folder, token, edits)
        except BaseException:
            state.write_text('rollback conflict; inspect private backups\n')
            raise
        else:
            state.write_text('original profile restored\n' if touched else 'no profile change\n')


class TemporaryProfile:
    def __init__(self, project, receipt_dir, timeout=120, token=None, *, node_dns_port=None):
        self.project = Path(project)
        self.receipt = Path(receipt_dir)
        self.timeout = timeout
        self.token = secrets.token_hex(16) if token is None else token
        _receipt_bytes(self.token)
        self.folder = self.receipt / ('route-profile-' + self.token)
        self.restored_path = self.folder / 'restored.json'
        self.backup_dir = BACKUPS / self.folder.name
        self.proc = None
        self.active = False
        self.node_dns_port=node_dns_port
        if node_dns_port is not None:
            _resolver_value(node_dns_port)

    def __enter__(self):
        _check_paths(self.project)
        _assert(type(self.timeout) is int and 15 <= self.timeout <= 300,'timeout out of range')
        _check_receipt_directory(self.receipt)
        _assert(not os.path.lexists(self.folder), 'trial directory already exists')
        args=[sys.executable,'-I','-B',str(Path(__file__).resolve()),
              '--worker', str(self.receipt),str(self.timeout),self.token]
        if self.node_dns_port is not None:
            args.append(str(self.node_dns_port))
        self.proc = subprocess.Popen(args,
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                     start_new_session=True,bufsize=0)
        try:
            _assert(_line(self.proc.stdout,30)==b'BACKED\n','profile backup or preflight failed')
            self.proc.stdin.write(b'APPLY\n')
            _assert(_line(self.proc.stdout,10)==b'ACTIVE\n','temporary profile activation failed')
            self.active = True
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def check(self):
        _assert(self.proc and self.proc.poll() is None, 'temporary profile already closed')
        self.proc.stdin.write(b'CHECK\n')
        _assert(_line(self.proc.stdout,5)==b'ACTIVE\n','temporary profile is no longer active')
        return True

    def wait_restored(self, seconds):
        _assert(isinstance(seconds, (int, float)) and 0 <= seconds <= 360, 'timeout out of range')
        deadline = time.monotonic() + seconds
        while True:
            if _receipt_present(self.folder, self.token):
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(.1, remaining))

    def __exit__(self,*exc):
        proc = self.proc
        if proc is None:
            return
        self.proc=None
        proc.stdin.close()  # EOF immediately requests independent restoration.
        try:
            _assert(proc.wait(timeout=40)==0,'profile worker reported an error; inspect private receipt')
            if self.active:
                _assert(self.wait_restored(0), 'missing verified profile rollback receipt')
        finally:
            proc.stdout.close()


if __name__=='__main__':
    if len(sys.argv) not in (5,6) or sys.argv[1]!='--worker':
        sys.exit(2)
    try:
        _worker(Path(sys.argv[2]),int(sys.argv[3]),sys.argv[4],int(sys.argv[5]) if len(sys.argv)==6 else None)
    except BaseException:
        sys.exit(1)
