"""Login-user lifecycle of the socket-activated node DNS service."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
LABEL = 'local.wifi-dns-guard.node-resolver'
PYTHON = '/usr/bin/python3'
LAUNCHCTL = '/bin/launchctl'
ASSETS = ('resident_node_resolver.py','node_dns.py','connectivity.py','endpoint.py')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


SEED_TIMEOUT = 50
PROOF_PHASES = {'starting','node-identity','network-binding','peer-before','tunnel-before','pinned-https',
                'tunnel-after','peer-after','commit','verified','committed','upstream-address-changed','proof-deadline'}


def safe_targets(rows):
    result=[]
    if isinstance(rows,list) and len(rows)==2 and all(isinstance(row,dict) for row in rows):
        for row in rows:
            fields={'ok':row.get('ok') is True}
            for key,limit in (('rc',999),('http',999),('verify_rc',999),('connect_ms',60000),
                              ('appconnect_ms',60000),('total_ms',60000)):
                value=row.get(key)
                fields[key]=value if type(value) is int and 0<=value<=limit else None
            result.append(fields)
    return result


def safe_proof_detail(raw):
    if not isinstance(raw,dict):
        raw={}
    phase=raw.get('phase')
    attempts=raw.get('rounds')
    rounds=[]
    if isinstance(attempts,list) and len(attempts)<=3 and all(isinstance(row,dict) for row in attempts):
        for item in attempts:
            rounds.append(dict(tls_targets=safe_targets(item.get('tls_targets')),
                               binding_verified=item.get('binding_verified') is True,
                               peer_verified=item.get('peer_verified') is True))
    return dict(phase=phase if isinstance(phase,str) and phase in PROOF_PHASES else 'unavailable',
                tls_targets=safe_targets(raw.get('tls_targets')),rounds=rounds)


class NodeProofError(RuntimeError):
    def __init__(self,prefix,raw):
        self.operation='seed' if prefix.startswith('node-seed-') else 'background'
        self.diagnostic=safe_proof_detail(raw)
        code=prefix+'-'+self.diagnostic['phase']
        for label,row in zip(('a','b'),self.diagnostic['tls_targets']):
            # Bounded ASCII survives existing participant/terminal redaction.
            code+='-'+label+''.join(key+str(row[field] if row[field] is not None else 'x')
                                    for key,field in (('r','rc'),('c','connect_ms'),('t','appconnect_ms'),('e','total_ms')))
        super().__init__(code)


def directory(path, private=False):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and
            (stat.S_IMODE(info.st_mode) == 0o700 if private else not info.st_mode & 0o022),
            'unsafe-node-directory')


def read_file(path, maximum=1024*1024):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as handle:
        info=os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and not info.st_mode & 0o022
                and info.st_size <= maximum,'unsafe-node-file')
        data=handle.read(maximum+1)
        require(len(data)==info.st_size,'node-file-changed')
        return data


def write_new(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run(args,timeout=10):
    return subprocess.run(args,cwd='/',env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C',
                         'HOME':str(Path.home())},stdin=subprocess.DEVNULL,capture_output=True,
                         text=True,errors='replace',timeout=timeout)


def vacant_port(port):
    # No SO_REUSE* and no packets. launchd takes over both bindings after these
    # ephemeral reservations close; the worker also validates its inherited fds.
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp, socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp:
            udp.bind(('127.0.0.1',port))
            tcp.bind(('127.0.0.1',port))
    except OSError:
        raise RuntimeError('node-loopback-port-in-use') from None


class NodeLaunch:
    def __init__(self,token,port,*,home=None,source=None):
        require(os.geteuid()==os.getuid()!=0,'run-node-management-as-login-user')
        require(isinstance(token,str) and re.fullmatch('[0-9a-f]{32}',token),'invalid-node-launch-token')
        require(type(port) is int and 1024 <= port <= 65535,'invalid-loopback-port')
        self.token,self.port=token,port
        self.home=Path(home) if home is not None else Path.home()
        self.source=Path(source) if source is not None else HERE
        self.library=self.home/'Library'
        self.support=self.library/'Application Support'/'Mac-DNS-断线验证'
        self.root=self.support/('node-launch-'+token)
        self.retired=self.support/('.node-retiring-'+token)
        self.code=self.root/'package'
        self.state=self.root/'state'
        self.plist=self.root/(LABEL+'.plist')
        self.owner=self.root/'owner.json'
        self.agents=self.library/'LaunchAgents'
        self.registered=self.agents/self.plist.name
        self.domain='gui/'+str(os.getuid())
        self.target=self.domain+'/'+LABEL

    def arguments(self,verb):
        result=[PYTHON,'-I','-B',str(self.code/ASSETS[0]),verb,'--state-dir',str(self.state),'--port',str(self.port)]
        return result+['--launchd-sockets'] if verb=='serve' else result

    def service_plist(self):
        socks={}
        for name,kind,proto in [('NodeUDP','dgram','UDP'),('NodeTCP','stream','TCP')]:
            socks[name]=dict(SockNodeName='127.0.0.1',SockFamily='IPv4',SockType=kind,SockProtocol=proto,
                             SockServiceName=self.port,SockPassive=True)
        return plistlib.dumps(dict(Label=LABEL,ProgramArguments=self.arguments('serve'),Sockets=socks,
            RunAtLoad=True,KeepAlive=True,ThrottleInterval=15,Umask=0o077,ProcessType='Background'))

    def check_base(self,create):
        directory(self.home)
        directory(self.library)
        directory(self.support.parent)
        if create:
            self.support.mkdir(mode=0o700,exist_ok=True)
        directory(self.support,private=True)

    @contextmanager
    def lock(self):
        self.check_base(True)
        fd=os.open(self.support,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
        try:
            end=time.monotonic()+25
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    require(time.monotonic()<end,'node-management-lock-timeout')
                    time.sleep(.1)
            yield
        finally:
            os.close(fd)

    def verify(self):
        self.check_base(False)
        for path in (self.root,self.code,self.state):
            directory(path,private=True)
        manifest=json.loads(read_file(self.owner,8192))
        require(set(manifest)=={'version','token','port','assets'} and manifest['version']==1 and
                (manifest['token'],manifest['port'])==(self.token,self.port),'foreign-node-package')
        require(set(manifest['assets'])==set(ASSETS) and {x.name for x in self.code.iterdir()}==set(ASSETS),
                'unknown-node-package-files')
        for name in ASSETS:
            require(hashlib.sha256(read_file(self.code/name)).hexdigest()==manifest['assets'][name],
                    'node-package-digest-mismatch')
        require(read_file(self.plist)==self.service_plist(),'node-plist-mismatch')

    def registration(self):
        if not os.path.lexists(self.agents):
            return False
        directory(self.agents)
        if not os.path.lexists(self.registered):
            return False
        require(os.path.lexists(self.root) and read_file(self.registered)==self.service_plist() and
                os.path.samestat(self.plist.lstat(),self.registered.lstat()),
                'foreign-node-login-item')
        return True

    def process(self):
        p=run([LAUNCHCTL,'print',self.target])
        if p.returncode==113:
            return None
        require(p.returncode==0 and len(p.stdout)<262144,'node-launch-status-unavailable')
        source=re.search(r'^\s*path = (.+)$',p.stdout,re.M)
        program=re.search(r'^\s*program = (.+)$',p.stdout,re.M)
        args=re.search(r'(?m)^\s*arguments = \{\s*\n(.*?)^\s*\}',p.stdout,re.S)
        require(source and source[1] in (str(self.plist),str(self.registered)) and
                program and program[1]==PYTHON and args and
                [row.strip() for row in args[1].splitlines() if row.strip()]==self.arguments('serve'),
                'foreign-node-launch-service')
        pid=re.search(r'^\s*pid = ([0-9]+)$',p.stdout,re.M)
        return {'pid':int(pid[1]) if pid else None}

    def stage(self):
        with self.lock():
            require(not os.path.lexists(self.retired),'unfinished-node-cleanup')
            if os.path.lexists(self.root):
                self.verify()
                return
            require(not self.registration() and self.process() is None,'node-service-already-present')
            files={}
            for name in ASSETS:
                base=self.source.parent if name=='endpoint.py' else self.source
                files[name]=read_file(base/name)
            self.remove_staging()
            temporary=Path(tempfile.mkdtemp(prefix='.node-package-'+self.token+'-',dir=self.support))
            try:
                (temporary/'package').mkdir(mode=0o700)
                (temporary/'state').mkdir(mode=0o700)
                for name,data in files.items():
                    write_new(temporary/'package'/name,data)
                owner={'version':1,'token':self.token,'port':self.port,
                       'assets':{k:hashlib.sha256(v).hexdigest() for k,v in files.items()}}
                write_new(temporary/self.owner.name,json.dumps(owner,sort_keys=True).encode())
                write_new(temporary/self.plist.name,self.service_plist())
                sync_dir(temporary/'package')
                sync_dir(temporary)
                temporary.rename(self.root)
                sync_dir(self.support)
            finally:
                if temporary.exists():
                    shutil.rmtree(temporary)
            self.verify()

    def worker(self,verb,timeout=12):
        require(verb in ('seed','status','ready'),'invalid-worker-action')
        started=time.time_ns()
        try:
            reply=run(self.arguments(verb),timeout)
        except subprocess.TimeoutExpired:
            if verb!='seed':
                raise
            try:
                marker=self.state/'seed-check.json'
                detail=json.loads(read_file(marker,4096)) if marker.lstat().st_mtime_ns>=started else {}
            except (OSError,ValueError,RuntimeError):
                detail={}
            raise NodeProofError('node-seed-deadline',detail) from None
        require(len(reply.stdout)<=32768,'node-worker-'+verb+'-failed')
        if reply.returncode!=0 and verb=='seed':
            try:
                err=json.loads(reply.stdout)
            except ValueError:
                err=None
            if isinstance(err,dict) and err.get('error')=='seed-proof-failed':
                raise NodeProofError('node-seed-failed',err.get('diagnostic'))
        require(reply.returncode==0,'node-worker-'+verb+'-failed')
        result=json.loads(reply.stdout)
        require(isinstance(result,dict),'invalid-node-worker-result')
        return result

    def seed(self):
        with self.lock():
            self.verify()
            require(self.process() is None,'node-seed-requires-stopped-service')
            return self.worker('seed',timeout=SEED_TIMEOUT)

    def start(self):
        with self.lock():
            self.verify()
            self.registration()
            if self.process() is None:
                vacant_port(self.port)
                p=run([LAUNCHCTL,'bootstrap',self.domain,str(self.plist)],timeout=18)
                require(p.returncode==0,'node-bootstrap-failed')
            require(self.process() is not None,'node-bootstrap-not-registered')

    def ready(self,timeout=15):
        require(0<timeout<=60,'invalid-node-readiness-timeout')
        self.verify()
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            proc=self.process()
            require(proc is not None,'node-service-not-loaded')
            if proc['pid']:
                try:
                    metrics=self.worker('ready',timeout=min(4,max(.1,end-time.monotonic())))
                except (RuntimeError,subprocess.TimeoutExpired,json.JSONDecodeError):
                    pass
                else:
                    if (metrics.get('pid')==proc['pid'] and metrics.get('port')==self.port
                            and metrics.get('ready') is True and metrics.get('alive') is True
                            and metrics.get('remaining_s',0)>0 and metrics.get('instance')
                            and self.process()==proc):
                        return metrics
            time.sleep(.2)
        raise RuntimeError('node-readiness-not-verified')

    def wait_for_fresh_proof(self,seed_generation,timeout=55):
        """Accept only this process's first renewal of this exact interactive seed."""
        require(isinstance(seed_generation,str) and re.fullmatch('[0-9a-f]{24}',seed_generation),
                'invalid-node-seed-generation')
        require(0<timeout<=60,'invalid-node-proof-timeout')
        end=time.monotonic()+timeout
        first=self.ready(timeout=timeout)
        process=(first['pid'],first['instance'])
        evidence=first.get('background_proof') or {}
        while time.monotonic()<end:
            row=self.ready(timeout=max(.001,end-time.monotonic()))
            require((row['pid'],row['instance'])==process,'node-background-instance-changed')
            evidence=row.get('background_proof') or {}
            last=row.get('last_refresh')
            if last=='verified':
                current=row.get('generation')
                require(isinstance(current,str) and re.fullmatch('[0-9a-f]{24}',current) and
                        row.get('alive') is True and row.get('ready') is True and
                        row.get('loopback_verified') is True and row.get('remaining_s',0)>0 and
                        type(evidence.get('attempt')) is int and evidence['attempt']>=1 and
                        evidence.get('phase')=='committed' and evidence.get('tls_ok')==2 and
                        evidence.get('same_endpoint') is True and
                        evidence.get('from_generation')==seed_generation and
                        evidence.get('to_generation')==current and current!=seed_generation,
                        'node-background-proof-evidence-mismatch')
                detail=safe_proof_detail(evidence)
                rounds=detail['rounds']
                require(bool(rounds) and all(r['peer_verified'] and r['binding_verified'] for r in rounds) and
                        len(detail['tls_targets'])==2 and rounds[-1]['tls_targets']==detail['tls_targets'] and
                        all(row['ok'] and row['rc']==0 and row['verify_rc']==0 and
                            row['http'] is not None and 200<=row['http']<400 for row in detail['tls_targets']),
                        'node-background-round-evidence-mismatch')
                return dict(verified=True,tls_ok=2,same_endpoint=True,renewed=True,same_instance=True,
                            loopback_verified=True,attempt=evidence['attempt'],
                            tls_targets=detail['tls_targets'],rounds=rounds)
            if last in ('no-new-proof','manual-reenrollment-required','no-valid-enrollment'):
                raise NodeProofError('node-background-proof-failed',evidence)
            time.sleep(min(.25,max(0,end-time.monotonic())))
        raise NodeProofError('node-background-proof-timeout',evidence)

    def status(self):
        self.check_base(False)
        staged=os.path.lexists(self.root)
        if staged:
            self.verify()
        registered=self.registration()
        proc=self.process()
        metrics=self.worker('status') if staged and proc and proc.get('pid') else None
        if metrics is not None:
            require(metrics.get('pid')==proc['pid'] and metrics.get('port')==self.port
                    and metrics.get('alive') is True and metrics.get('instance') and self.process()==proc,
                    'node-metrics-process-mismatch')
        return dict(staged=staged,registered=registered,loaded=proc is not None,pid=proc and proc['pid'],metrics=metrics)

    def commit(self):
        with self.lock():
            self.verify()
            self.ready()
            if not self.registration():
                self.agents.mkdir(mode=0o700,exist_ok=True)
                directory(self.agents)
                # An atomic no-replace hard link survives logout without reloading
                # either listening socket. It cannot replace a pre-existing job.
                os.link(self.plist,self.registered,follow_symlinks=False)
                sync_dir(self.agents)
            require(self.registration(),'node-login-registration-failed')

    def stop_unlocked(self):
        proc=self.process()
        registered=self.registration()
        require((not registered and proc is None) or os.path.lexists(self.root),'missing-owned-node-package')
        if registered:
            self.registered.unlink()
            sync_dir(self.agents)
        if proc is not None:
            p=run([LAUNCHCTL,'bootout',self.target],timeout=18)
            require(p.returncode in (0,113),'node-bootout-failed')
            end=time.monotonic()+10
            while self.process() is not None:
                require(time.monotonic()<end,'node-bootout-timeout')
                time.sleep(.1)

    def disable(self):
        with self.lock():
            if os.path.lexists(self.root):
                self.verify()
            self.stop_unlocked()

    def remove_staging(self):
        # A client can be killed between mkdir and publication. A staging
        # tree cannot run a service and its state directory is always empty.
        for path in self.support.glob('.node-package-'+self.token+'-*'):
            directory(path,private=True)
            for item in path.iterdir():
                if item.name in ('package','state'):
                    directory(item,private=True)
                    for asset in item.iterdir():
                        require(item.name=='package' and asset.name in ASSETS,'unknown-staged-node-asset')
                        read_file(asset)
                        asset.unlink()
                    item.rmdir()
                else:
                    require(item.name in (self.owner.name,self.plist.name),'unknown-staged-node-file')
                    read_file(item)
                    item.unlink()
            path.rmdir()

    def cleanup(self):
        with self.lock():
            exists=os.path.lexists(self.root)
            if exists:
                self.verify()
            self.stop_unlocked()
            self.remove_staging()
            if exists:
                require(not os.path.lexists(self.retired),'ambiguous-node-cleanup')
                require({p.name for p in self.root.iterdir()}=={'package','state',self.owner.name,self.plist.name},
                        'unknown-node-package-content')
                self.root.rename(self.retired)
                sync_dir(self.support)
            if not os.path.lexists(self.retired):
                return
            directory(self.retired,private=True)
            entries={p.name for p in self.retired.iterdir()}
            owner=self.retired/self.owner.name
            if entries:
                require(entries<={'package','state',owner.name,self.plist.name},'unknown-node-retirement-content')
                manifest=json.loads(read_file(owner))
                require(manifest.get('token')==self.token and manifest.get('port')==self.port and
                        set(manifest['assets'])==set(ASSETS),'foreign-node-retirement')
                state=self.retired/'state'
                package=self.retired/'package'
                if os.path.lexists(state):
                    directory(state,private=True)
                    statefiles=list(state.iterdir())
                    for entry in statefiles:
                        info=entry.lstat()
                        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
                                and not info.st_mode&0o077,'unsafe-node-state-content')
                    for entry in statefiles:
                        entry.unlink()
                    state.rmdir()
                if os.path.lexists(package):
                    directory(package,private=True)
                    for entry in package.iterdir():
                        require(entry.name in ASSETS and hashlib.sha256(read_file(entry)).hexdigest()==manifest['assets'][entry.name],
                                'foreign-node-retirement-file')
                        entry.unlink()
                    package.rmdir()
                plist=self.retired/self.plist.name
                if os.path.lexists(plist):
                    require(read_file(plist)==self.service_plist(),'foreign-node-retirement-plist')
                    plist.unlink()
                owner.unlink()
            self.retired.rmdir()
            sync_dir(self.support)
