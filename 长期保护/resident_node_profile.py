"""Login-user ownership and rollback of one Shadowrocket proxy-dns-server key.

The network transaction must already own the independent watchdog. Only it may
commit this participant after accepting an actual protected reconnect.
"""
from contextlib import closing, contextmanager
from dataclasses import replace
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('local_profile_cas',HERE/'trial_loopback_profile.py')
t=importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
need=t._assert


def _base(create=True):
    directory=t.SUPPORT/'resident-node-profile'
    if create:
        return t._ensure_support_directory(directory)
    if os.path.lexists(directory):
        t._private_directory(directory)
        return directory
    return None


def _syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _regular(path):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid()
         and stat.S_IMODE(st.st_mode)==0o600,'unsafe private record')


def _digest(path):
    _regular(path)
    h=hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda:src.read(65536),b''):
            h.update(chunk)
    return h.hexdigest()


def _save(folder,record):
    fd,temporary=tempfile.mkstemp(prefix='.state-',dir=folder)
    try:
        with os.fdopen(fd,'w',encoding='utf8') as stream:
            json.dump(record,stream,separators=(',',':'),allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary,folder/'state.json')
        _syncdir(folder)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _load(folder):
    path=folder/'state.json'
    if not os.path.lexists(path):
        return None
    _regular(path)
    need(path.stat().st_size<4096,'bad profile state')
    state=json.loads(path.read_bytes())
    t._receipt_bytes(state['token'])
    t._resolver_value(state['port'])
    need(state['version']==1 and type(state['attempted']) is int and 0<=state['attempted']<=2 and state['phase'] in
         ('prepared','pending','enabled','restoring','restored'),'bad profile state')
    return state


@contextmanager
def _lock(folder):
    fd=os.open(folder/'lock',os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDWR|os.O_CREAT,0o600)
    try:
        _regular(folder/'lock')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('profile transaction busy') from None
        yield
    finally:
        os.close(fd)


def _copies(token):
    return t.BACKUPS/('resident-node-'+token)


def _receipt(token):
    return t.RECEIPTS/('route-profile-'+token)


def _edits(state):
    # Backups are immutable inputs. Recreate the two original compare-and-swap
    # operations, including the exact source docid/time and compiled blob.
    folder=_copies(state['token'])
    t._private_directory(folder)
    paths=(folder/t.PROFILE.name,folder/t.COMPILED.name)
    need([_digest(p) for p in paths]==state['sha256'],'profile backup changed')
    source,compiled=t._node_edits(*paths,state['port'])
    value=(state['docid'],*source.modified[1:-1],state['created'])
    return replace(source,db=t.PROFILE,modified=value),replace(compiled,db=t.COMPILED)


def _values(edits):
    kinds=[]
    for edit in edits:
        with closing(t._connect(edit.db,'ro')) as db:
            value=t._value(db,edit)
        kinds.append('managed' if value==edit.modified else 'original' if value==edit.original else 'conflict')
    return kinds


def _restore(folder,state):
    state['phase']='restoring'
    _save(folder,state)
    edits=_edits(state)
    t._restore(edits[:state['attempted']])
    receipt=_receipt(state['token'])
    t._private_directory(receipt)
    t._publish_restored(receipt,state['token'],edits)
    _syncdir(receipt)
    state['phase']='restored'
    _save(folder,state)


def _prepare(folder,port,token):
    previous=_load(folder)
    need(previous is None or previous['phase']=='restored','existing profile transaction; use status/recover')
    edits=t._node_edits(t.PROFILE,t.COMPILED,port)
    t.receipt_dir()
    t.backup_dir()
    receipt,backup=_receipt(token),_copies(token)
    receipt.mkdir(mode=0o700)
    backup.mkdir(mode=0o700)
    hashes=[]
    for edit in edits:
        dst=backup/edit.db.name
        t._backup(edit,dst)
        dst.chmod(0o600)
        with dst.open('rb') as db:
            os.fsync(db.fileno())
        hashes.append(_digest(dst))
    _syncdir(backup)
    _syncdir(backup.parent)
    _syncdir(receipt.parent)
    source,compiled=edits
    state=dict(version=1,token=token,port=port,phase='prepared',attempted=0,sha256=hashes,
               docid=source.modified[0],created=source.modified[-1])
    # The compiler blob in the backup must be the one used in both directions.
    saved=_edits(state)
    need(saved==(source,compiled),'profile changed during backup')
    _save(folder,state)
    return state,saved


def _readback(state):
    vals=_values(_edits(state))
    return dict(phase=state['phase'],token=state['token'],port=state['port'],
                source=vals[0],compiled=vals[1],effective=vals==['managed','managed'],
                restored_receipt=t._receipt_present(_receipt(state['token']),state['token']))


def status(project):
    t._check_paths(project)
    folder=_base(False)
    state=_load(folder) if folder else None
    return _readback(state) if state else dict(phase='absent',effective=False)


def _reconcile(project,token,disable):
    t._check_paths(project)
    folder=_base(False)
    if not folder:
        return dict(phase='absent',effective=False)
    with _lock(folder):
        state=_load(folder)
        if not state:
            return dict(phase='absent',effective=False)
        need(token in (None,state['token']),'profile transaction token changed')
        if state['phase'] in ('pending','prepared','restoring') or (disable and state['phase']=='enabled'):
            _restore(folder,state)
        return _readback(state)


def recover(project,token=None):
    """Recover an interrupted uncommitted write; a durable commit stays enabled."""
    return _reconcile(project,token,False)


def disable(project,token=None):
    """Restore the two original values and retain private backups and receipt."""
    return _reconcile(project,token,True)


def _worker(port,timeout,token):
    t._check_paths(t.PROJECT)
    t._resolver_value(port)
    t._receipt_bytes(token)
    need(15<=timeout<=600,'invalid profile deadline')
    os.umask(0o077)
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGHUP,interrupted)
    signal.signal(signal.SIGTERM,interrupted)
    folder=_base()
    with _lock(folder):
        state,edits=_prepare(folder,port,token)
        try:
            print('BACKED',flush=True)
            if t._line(sys.stdin.buffer,10)!=b'APPLY\n':
                return
            wall=time.time()+timeout
            mono=time.monotonic()+timeout
            for index,edit in enumerate(edits,1):
                state['attempted']=index
                _save(folder,state)
                t._apply(edit,False)
            state['phase']='pending'
            _save(folder,state)
            print('ACTIVE',flush=True)
            while True:
                left=min(wall-time.time(),mono-time.monotonic())
                if left<=0:
                    break
                if not select.select([sys.stdin.buffer],[],[],min(left,.5))[0]:
                    continue
                command=sys.stdin.buffer.readline()
                if command not in (b'CHECK\n',b'COMMIT\n'):
                    break
                need(_values(edits)==['managed','managed'],'profile changed while pending')
                if command==b'COMMIT\n':
                    need(time.time()<wall and time.monotonic()<mono,'profile deadline expired')
                    committed=dict(state,phase='enabled')
                    _save(folder,committed)
                    print('COMMITTED',flush=True)
                    break
                print('ACTIVE',flush=True)
        finally:
            # A controller death exactly at commit is decided by the persisted
            # journal, even if the answer never reached its pipe.
            disk=_load(folder)
            if disk['phase']!='enabled':
                _restore(folder,disk)


class ResidentProfile:
    def __init__(self,project,port,timeout=180,token=None):
        self.project=Path(project)
        self.port=port
        self.timeout=timeout
        self.token=token if token is not None else secrets.token_hex(16)
        t._resolver_value(port)
        t._receipt_bytes(self.token)
        self.restored_path=_receipt(self.token)/'restored.json'
        self.backup_dir=_copies(self.token)
        self.process=None

    def __enter__(self):
        t._check_paths(self.project)
        need(self.process is None and type(self.timeout) is int and 15<=self.timeout<=600,'invalid profile session')
        self.process=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker',
                                      str(self.port),str(self.timeout),self.token],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                     bufsize=0,start_new_session=True)
        try:
            need(t._line(self.process.stdout,30)==b'BACKED\n','unable to prepare private profile backups')
            self.process.stdin.write(b'APPLY\n')
            need(t._line(self.process.stdout,10)==b'ACTIVE\n','unable to stage persistent profile')
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def check(self):
        self.process.stdin.write(b'CHECK\n')
        need(t._line(self.process.stdout,6)==b'ACTIVE\n','pending profile check failed')
        return True

    def wait_restored(self,seconds):
        need(0<=seconds<=600,'invalid profile receipt deadline')
        end=time.monotonic()+seconds
        while not t._receipt_present(self.restored_path.parent,self.token):
            left=end-time.monotonic()
            if left<=0:
                return False
            time.sleep(min(.1,left))
        return True

    def commit(self):
        self.process.stdin.write(b'COMMIT\n')
        try:
            need(t._line(self.process.stdout,6)==b'COMMITTED\n','profile commit response lost')
        finally:
            self.process.stdin.close()
            self.process.wait(timeout=40)
        evidence=status(self.project)
        need(evidence['phase']=='enabled' and evidence['effective'] and evidence['token']==self.token,
             'profile commit readback failed')
        return evidence

    def __exit__(self,*_):
        proc,self.process=self.process,None
        if not proc:
            return
        try:
            if not proc.stdin.closed:
                proc.stdin.close()
            rc=proc.wait(timeout=40)
            if rc:
                current=status(self.project)
                if current.get('token')==self.token:
                    recover(self.project,self.token)
                raise RuntimeError('profile worker exited unexpectedly; check journal')
        finally:
            proc.stdout.close()


if __name__=='__main__' and len(sys.argv)==5 and sys.argv[1]=='--worker':
    try:
        _worker(int(sys.argv[2]),int(sys.argv[3]),sys.argv[4])
    except BaseException:
        sys.exit(1)
