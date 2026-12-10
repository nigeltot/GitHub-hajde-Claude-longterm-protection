"""Login-user DNS for one previously verified Shadowrocket node, without DNS forwarding."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import plistlib
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
MAX_AGE = 24 * 3600
ANSWER_TTL = 8
REFRESH = 600
ROAM_RETRY = 15
HEARTBEAT = 2
PROOF_WINDOW = 45
MIN_ROUND_BUDGET = 16
COUNTER_KEYS = ('udp_a_answer','tcp_a_answer','udp_aaaa_nodata','tcp_aaaa_nodata')


def module(name):
    path=HERE/(name+'.py')
    if name=='endpoint' and not path.exists():
        path=HERE.parent/'endpoint.py'
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


dns=module('node_dns')
endpoint=module('endpoint')
connect=module('connectivity')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_dir(path,create=False):
    require(path.is_absolute() and path.parent.resolve()==path.parent,'invalid-state-path')
    if create:
        path.mkdir(mode=0o700,exist_ok=True)
    s=path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,'unsafe-state-dir')


def private_file(fd):
    s=os.fstat(fd)
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid()
            and stat.S_IMODE(s.st_mode)==0o600,'unsafe-state-file')


def read_json(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        private_file(fd)
        data=f.read(16385)
        require(len(data)<=16384,'oversize-state-file')
        result=json.loads(data)
        require(isinstance(result,dict),'invalid-state')
        return result


def write_json(path,value):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.'+path.name+'-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(value,f,allow_nan=False,separators=(',',':'))
            f.flush()
            if path.name=='cache.json':
                os.fsync(f.fileno())
        os.replace(tmp,path)
        if path.name=='cache.json':
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextmanager
def exclusive(path):
    fd=os.open(path/'owner.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        private_file(fd)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class IdentityError(RuntimeError):
    pass


def read_identity_part(stage,reader,*args):
    try:
        return reader(*args)
    except OSError as exc:
        # Report the checked component and OS error number, never names or paths.
        raise IdentityError(f'identity-{stage}-errno-{exc.errno or 0}') from None
    except (ValueError,TypeError,KeyError,RuntimeError,plistlib.InvalidFileException):
        raise IdentityError('identity-'+stage+'-invalid') from None


def identity():
    prefs=read_identity_part('preferences',endpoint._prefs)
    if prefs[endpoint.INCLUDE_ALL] is not True:
        raise IdentityError('include-all-off')
    selected=endpoint._uuid(prefs[endpoint.SELECTED])
    host,port,uses=read_identity_part('server-archive',endpoint._outer_config,selected)
    host=host.rstrip('.').lower()
    require(len(host)<=253 and len(host.split('.'))>=2 and
            all(dns.LABEL.fullmatch(p.encode('ascii')) for p in host.split('.')) and uses==1,'invalid-node')
    raw=json.dumps([selected,host,port],separators=(',',':')).encode()
    return host,hashlib.sha256(raw).hexdigest(),port


def runtime_path():
    # scutil's enabled VPN service survives disconnect/start transitions. The
    # Wi-Fi signature uses local kernel inventory, including the router MAC.
    # Nothing here performs DNS or tries to reach the router.
    services=connect.command(['/usr/sbin/scutil','--nc','list']) or ''
    profile=r'^[ ]*[*][ ]+[(][^()]+[)][ ]+([0-9A-Fa-f-]{36})[ ]+VPN [(]com[.]liguangming[.]Shadowrocket[)] "Shadowrocket"[ ]+\[VPN:com[.]liguangming[.]Shadowrocket\][ ]*$'
    matches=re.findall(profile,services,re.M)
    require(len(matches)==1,'vpn-service-unavailable')
    service_id=endpoint._uuid(matches[0])
    summary=connect.command(['/usr/sbin/ipconfig','getsummary','en0']) or ''
    require(re.search(r'^\s*LinkStatusActive\s*:\s*TRUE\s*$',summary,re.M),'wifi-link-unavailable')
    routers=re.findall(r'^\s*Router\s*:\s*([0-9.]+)\s*$',summary,re.M)
    require(len(routers)==1,'wifi-router-unavailable')
    router=str(ipaddress.IPv4Address(routers[0]))
    arp=connect.command(['/usr/sbin/arp','-an','-i','en0']) or ''
    rows=re.findall(r'^[^\n]*?\('+re.escape(router)+r'\) at ((?:[a-fA-F0-9]{1,2}:){5}[a-fA-F0-9]{1,2}) on en0(?: |$)',arp,re.M)
    require(len(set(rows))==1,'wifi-router-identity-unavailable')
    mac=bytes(int(x,16) for x in rows[0].split(':'))
    require(any(mac) and not mac[0]&1,'wifi-router-identity-invalid')
    service=hashlib.sha256((service_id+'|en0').encode('ascii')).hexdigest()
    binding=hashlib.sha256((service_id+'|en0|'+router+'|'+mac.hex()).encode('ascii')).hexdigest()
    return service,binding


def runtime_binding():
    # Managers use the exact network signature to check a committed observation.
    return runtime_path()[1]


def same_service(proof,service,binding):
    # Historic proofs have no portable service key. Upgrade them only on the
    # very same network on which the old implementation verified the tunnel.
    if 'service_key' in proof:
        return proof['service_key']==service
    return proof.get('binding')==binding


def boot_id():
    result=subprocess.run(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],capture_output=True,
                          text=True,timeout=3,check=True)
    return endpoint._uuid(result.stdout.strip())


def boot_seconds():
    # Apple Python 3.9 time.monotonic() is process-relative. Darwin raw
    # monotonic time is comparable across processes on one boot, including sleep.
    return time.clock_gettime(time.CLOCK_MONOTONIC_RAW)


def peer_snapshot(outer_port=None):
    rows=endpoint.outer_peers() if outer_port is None else endpoint.established_outer_peers(outer_port)
    addrs={dst for _,dst,_ in rows}
    require(len(addrs)==1,'ambiguous-peer')
    value=addrs.pop()
    require(isinstance(value,ipaddress.IPv4Address) and value.is_global and
            not value.is_multicast and not value.is_reserved,'unsupported-peer')
    return str(value),frozenset(rows)


def peer(outer_port=None):
    return peer_snapshot(outer_port)[0]


class PeerChanged(RuntimeError):
    """A unique established upstream uses a different IP from this enrollment."""


class SeedProofFailure(RuntimeError):
    def __init__(self,evidence):
        super().__init__('seed-proof-failed')
        self.evidence=evidence


def probe_summary(row):
    # Timings are cumulative milliseconds from curl, never destination, headers or URL.
    def number(value,maximum):
        return value if type(value) is int and 0<=value<=maximum else None
    timings=row.get('timings_ms') or {}
    out={k:number(row.get(k),999) for k in ('rc','http','verify_rc')}
    out.update({k+'_ms':number(timings.get(k),60000) for k in ('connect','appconnect','total')})
    return dict(out,ok=row.get('ok') is True)


def one_retryable_https_failure(targets):
    failed=[row for row in targets if not row['ok']]
    if len(targets)!=2 or len(failed)!=1:
        return False
    failure=failed[0]
    # curl 28 is a timeout. curl 52 is an empty reply and only qualifies
    # after a completed, verified TLS handshake. Neither counts as success.
    if failure['rc'] not in (28,52) or failure['http']!=0:
        return False
    tcp,tls,total=(failure[key] for key in ('connect_ms','appconnect_ms','total_ms'))
    if None in (tcp,tls,total) or total<=0 or tcp>total:
        return False
    if tls==0:
        # With millisecond resolution curl can report zero for a fast relay
        # connection or an unfinished connection. Neither proves TLS. Only
        # a new complete pair can pass, on the same rechecked physical peer.
        return failure['rc']==28 and failure['verify_rc'] in (0,1)
    # A fast local tunnel can round the TCP time to zero. A completed,
    # verified handshake still proves progress while waiting for HTTP.
    return failure['verify_rc']==0 and tcp<=tls<=total


def verified(expected=None,expected_ip=None,enrolled=None,evidence=None,on_stage=None):
    checks=evidence if evidence is not None else {}
    checks['rounds']=[]
    mono_end=time.monotonic()+PROOF_WINDOW
    wall_end=time.time()+PROOF_WINDOW
    def left():
        return min(mono_end-time.monotonic(),wall_end-time.time())
    def stage(value):
        checks['phase']=value if left()>0 else 'proof-deadline'
        if on_stage:
            on_stage(checks)
        require(checks['phase']!='proof-deadline','proof-deadline')
    stage('network-binding')
    service,binding=runtime_path()
    if enrolled is None:
        stage('node-identity')
        host,fingerprint,outer_port=identity()
    else:
        require(same_service(enrolled,service,binding),'network-binding-changed')
        host,fingerprint,outer_port=(enrolled[k] for k in ('host','fingerprint','outer_port'))
    require(expected is None or fingerprint==expected,'node-changed')
    port=outer_port if enrolled is not None else None
    stage('peer-before')
    ip,sockets=peer_snapshot(port)
    if expected_ip is not None and ip!=expected_ip:
        raise PeerChanged('upstream-address-changed')
    stage('tunnel-before')
    before,proxy,error=connect.topology()
    require(not error and re.fullmatch(r'utun\d+',before.get('tunnel_if','')),'vpn-unavailable')

    def confirm_original(side,record=None):
        stage('tunnel-'+side)
        current,new_proxy,error=connect.topology()
        require(not error and current==before and new_proxy==proxy and runtime_path()==(service,binding) and
                (enrolled is not None or identity()==(host,fingerprint,outer_port)),'network-changed-during-proof')
        if record is not None:
            record['binding_verified']=True
        stage('peer-'+side)
        current_ip,current_sockets=peer_snapshot(port)
        if expected_ip is not None and current_ip!=expected_ip:
            raise PeerChanged('upstream-address-changed')
        require(current_ip==ip and current_sockets==sockets,'network-changed-during-proof')
        if record is not None:
            record['peer_verified']=True

    for attempt in range(3):
        if attempt:
            confirm_original('before')
        if left()<MIN_ROUND_BUDGET:
            stage('proof-deadline')
        stage('pinned-https')
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(connect.curl,name,before['tunnel_if'],pin=addr,healthy_control=True)
                  for name,addr in connect.TARGETS.items()]
            targets=[probe_summary(job.result()) for job in jobs]
        checks['tls_targets']=targets
        checks['tls_ok']=sum(row['ok'] for row in targets)
        record=dict(tls_targets=targets,binding_verified=False,peer_verified=False)
        checks['rounds'].append(record)
        confirm_original('after',record)
        stage('pinned-https')
        if len(targets)==2 and checks['tls_ok']==2:
            break
        require(attempt<2 and one_retryable_https_failure(targets),'tls-proof-failed')
    checks['same_endpoint']=expected_ip is not None and ip==expected_ip
    boot=boot_id()
    stage('peer-after')
    return dict(host=host,fingerprint=fingerprint,ip=ip,outer_port=outer_port,binding=binding,service_key=service,observed_at=time.time(),
                observed_mono=boot_seconds(),boot=boot,generation=secrets.token_hex(12))


def expiry(proof,now,mono,boot,high):
    if now < high or now < proof['observed_at']:
        return 0
    remain=MAX_AGE-(now-proof['observed_at'])
    if proof['boot']==boot:
        if mono<proof['observed_mono']:
            return 0
        remain=min(remain,MAX_AGE-(mono-proof['observed_mono']))
    return max(0,remain)


def valid_proof(proof):
    require(re.fullmatch('[a-f0-9]{64}',proof['fingerprint']) and
            re.fullmatch('[a-f0-9]{24}',proof['generation']) and
            all(isinstance(proof[key],(float,int)) and math.isfinite(proof[key]) and proof[key]>=0
                for key in ('observed_at','observed_mono')),'invalid-cache')
    endpoint._uuid(proof['boot'])
    if 'binding' in proof or 'outer_port' in proof:
        require(re.fullmatch('[a-f0-9]{64}',proof['binding']) and type(proof['outer_port']) is int and
                1024<=proof['outer_port']<=65535,'invalid-runtime-enrollment')
    if 'service_key' in proof:
        require('binding' in proof and 'outer_port' in proof and
                re.fullmatch('[a-f0-9]{64}',proof['service_key']),'invalid-service-enrollment')
    addr=ipaddress.IPv4Address(proof['ip'])
    require(addr.is_global and not addr.is_multicast and not addr.is_reserved,'invalid-peer')
    return proof


def seed(path,port):
    private_dir(path,True)
    with exclusive(path):
        write_json(path/'seed-check.json',{'phase':'starting'})
        try:
            old=read_json(path/'cache.json')
            require(old['port']==port,'enrollment-port-mismatch')
            previous=valid_proof(old['proof'])
            expected,expected_ip=previous['fingerprint'],previous['ip']
            require(not old.get('peer_changed',False),'manual-reenrollment-required')
            require(time.time()>=old['last_wall'],'clock-rolled-back')
        except FileNotFoundError:
            expected=expected_ip=previous=None
        evidence=dict(phase='starting',tls_ok=0,tls_targets=[])
        try:
            proof=verified(expected,expected_ip,evidence=evidence,on_stage=lambda row:write_json(path/'seed-check.json',row))
        except (ValueError,TypeError,KeyError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
            if isinstance(exc,PeerChanged):
                evidence['phase']='upstream-address-changed'
            raise SeedProofFailure(evidence) from None
        require(not previous or 'binding' not in previous or
                same_service(previous,proof.get('service_key'),proof['binding']),'manual-reenrollment-required')
        write_json(path/'cache.json',dict(port=port,proof=proof,last_wall=proof['observed_at']))
    return {'seeded':True,'port':port,'generation':proof['generation'],'max_age_s':MAX_AGE,
            'seed_proof':dict(evidence,phase='verified')}


def refused(packet,known,counts):
    if len(packet)<dns.DNS.size:
        return b''
    ident,flags,qd,an,ns,ar=dns.DNS.unpack_from(packet)
    if flags & 0x8000:
        return b''
    try:
        require((qd,an,ns)==(1,0,0) and ar<=1 and not flags&0x7e40,'invalid-dns')
        labels,_,_,question,_=dns.parse_question(packet,ar)
    except (ValueError,RuntimeError):
        counts('malformed')
        return dns.DNS.pack(ident,0x8001,0,0,0,0)
    match=not known or labels==tuple(known.encode('ascii').split(b'.'))
    counts('unavailable' if match else 'refused_other')
    return dns.DNS.pack(ident,0x8000|(flags&0x100)|(2 if match else 5),1,0,0,0)+question


class Resident(dns.NodeResolver):
    def __init__(self,path,port,prebound=None):
        self.path=path
        self.boot=boot_id()
        self.instance=secrets.token_hex(16)
        self.counts=Counter({k:0 for k in COUNTER_KEYS})
        self.mutex=threading.RLock()
        self.expected=None
        self.proof=None
        self.host=''
        self.answerer=None
        self.high=0
        self.poisoned=False
        self.peer_changed=False
        self.readiness_reason='no-valid-enrollment'
        self.persisted_wall=0
        self.last_refresh='waiting'
        self.refresh_evidence={'attempt':0,'phase':'waiting','tls_ok':0,'same_endpoint':False}
        self._init_listener(port,prebound)
        try:
            state=read_json(path/'cache.json')
            require(state['port']==port,'enrollment-port-mismatch')
            self.high=state['last_wall']
            require(type(self.high) in (float,int) and math.isfinite(self.high),'invalid-clock-watermark')
            self.persisted_wall=self.high
            self.poisoned=state.get('clock_fault') is True
            self.peer_changed=state.get('peer_changed') is True
            self.set_proof(valid_proof(state['proof']))
        except (FileNotFoundError,ValueError,TypeError,KeyError,RuntimeError):
            self.expected=None
            self.last_refresh='no-valid-enrollment'

    def set_proof(self,proof):
        self.proof=proof
        self.host=proof['host']
        self.expected=proof['fingerprint']
        # Each request also evaluates the original observation and the persisted
        # high watermark. Rebuilding this encoder cannot renew address validity.
        self.answerer=dns.NodeResolver(self.host,proof['ip'],max_age=MAX_AGE,ttl=ANSWER_TTL,
                                      observed_at=min(time.time(),proof['observed_at']))
        self.answerer.count=self.count

    def count(self,proto,event):
        with self.mutex:
            self.counts[proto+'_'+event]+=1

    def save(self):
        write_json(self.path/'cache.json',dict(port=self.port,proof=self.proof,last_wall=self.high,
                                                clock_fault=self.poisoned,peer_changed=self.peer_changed))
        self.persisted_wall=self.high

    def remaining(self):
        if not self.expected or not self.proof:
            return 0
        now=time.time()
        if now<self.high and not self.poisoned:
            self.poisoned=True
            self.save()
        self.high=max(self.high,now)
        if self.poisoned:
            self.readiness_reason='wall-clock-rolled-back'
            return 0
        if self.peer_changed:
            self.readiness_reason='manual-reenrollment-required'
            return 0
        if not self.proof.get('binding'):
            self.readiness_reason='legacy-enrollment-requires-reseed'
            return 0
        try:
            service,bound=runtime_path()
        except (OSError,ValueError,RuntimeError) as exc:
            reason=str(exc)
            self.readiness_reason=reason if reason in {
                'vpn-service-unavailable','wifi-link-unavailable','wifi-router-unavailable',
                'wifi-router-identity-unavailable','wifi-router-identity-invalid'} else 'network-binding-unavailable'
            return 0
        if not same_service(self.proof,service,bound):
            self.readiness_reason='enrolled-network-mismatch'
            return 0
        mono=boot_seconds()
        if self.proof['boot']==self.boot and mono<self.proof['observed_mono']:
            self.readiness_reason='monotonic-clock-rolled-back'
            return 0
        remaining=expiry(self.proof,now,mono,self.boot,self.high)
        if remaining<1:
            self.readiness_reason='proof-expired'
        elif bound!=self.proof['binding']:
            self.readiness_reason='roaming-bootstrap-only'
        else:
            self.readiness_reason='ready'
        return remaining

    def answer(self,packet,proto):
        with self.mutex:
            try:
                remaining=self.remaining()
            except (OSError,RuntimeError):
                remaining=0
            if remaining>=1:
                # This bound includes persisted time from the current boot. A
                # caller's DNS cache must not outlive our observation.
                self.answerer.ttl=min(ANSWER_TTL,int(remaining))
                return self.answerer.answer(packet,proto)
            return refused(packet,self.host,lambda outcome:self.count(proto,outcome))

    def refresh(self):
        with self.mutex:
            expected=self.expected
            if not expected or self.peer_changed:
                return
            enrolled=self.proof
            expected_ip=enrolled['ip']
            evidence=dict(attempt=self.refresh_evidence['attempt']+1,phase='starting',tls_ok=0,
                          same_endpoint=False,from_generation=enrolled['generation'],to_generation=None)
            self.refresh_evidence=evidence.copy()
            self.last_refresh='checking'
        def publish(checks):
            with self.mutex:
                self.refresh_evidence=dict(checks,rounds=[r.copy() for r in checks.get('rounds',())])
        try:
            new=verified(expected,expected_ip,enrolled=enrolled,evidence=evidence,on_stage=publish)
            with self.mutex:
                evidence['phase']='commit'
                if new['ip']!=expected_ip:
                    raise PeerChanged('upstream-address-changed')
                require(time.time()>=self.high and new['observed_at']>=self.proof['observed_at'] and
                        (not self.poisoned or new['observed_at']>=self.high) and
                        runtime_path()==(new['service_key'],new['binding']) and
                        same_service(enrolled,new['service_key'],new['binding']),
                        'refresh-no-longer-valid')
                high=max(self.high,new['observed_at'])
                write_json(self.path/'cache.json',dict(port=self.port,proof=new,last_wall=high,
                                                       clock_fault=False,peer_changed=False))
                self.set_proof(new)
                self.high=self.persisted_wall=high
                self.poisoned=False
                evidence.update(phase='committed',to_generation=new['generation'])
                self.refresh_evidence=evidence.copy()
                self.last_refresh='verified'
        except PeerChanged:
            with self.mutex:
                self.peer_changed=True
                self.refresh_evidence=evidence.copy()
                self.last_refresh='manual-reenrollment-required'
                self.save()
        except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError):
            with self.mutex:
                self.refresh_evidence=evidence.copy()
                self.last_refresh='no-new-proof'

    def record(self):
        with self.mutex:
            remaining=self.remaining()
            if self.proof and self.high-self.persisted_wall>=30:
                self.save()
            status=dict(pid=os.getpid(),port=self.port,instance=self.instance,alive=True,
                        ready=self.readiness_reason=='ready' and remaining>=1,
                        bootstrap_only=self.readiness_reason=='roaming-bootstrap-only',
                        remaining_s=int(remaining),updated_at=time.time(),
                        generation=self.proof['generation'] if self.proof else None,counters=dict(self.counts),
                        readiness_reason=self.readiness_reason,last_refresh=self.last_refresh,
                        background_proof=dict(self.refresh_evidence),clock_fault=self.poisoned,peer_changed=self.peer_changed,
                        max_age_s=MAX_AGE)
            write_json(self.path/'status.json',status)
            return status


@contextmanager
def activated(enabled):
    if not enabled:
        yield None
        return
    lib=ctypes.CDLL('/usr/lib/libSystem.B.dylib')
    integers=ctypes.POINTER(ctypes.c_int)
    lib.launch_activate_socket.argtypes=[ctypes.c_char_p,ctypes.POINTER(integers),ctypes.POINTER(ctypes.c_size_t)]
    lib.launch_activate_socket.restype=ctypes.c_int
    lib.free.argtypes=[ctypes.c_void_p]
    lib.free.restype=None
    with ExitStack() as stack:
        pair=[]
        for name in (b'NodeUDP',b'NodeTCP'):
            fds=integers()
            count=ctypes.c_size_t()
            rc=lib.launch_activate_socket(name,ctypes.byref(fds),ctypes.byref(count))
            require(rc==0,'launchd-socket-unavailable')
            try:
                if count.value!=1:
                    for i in range(count.value):
                        os.close(fds[i])
                    raise RuntimeError('unexpected-launchd-fd-count')
                fd=fds[0]
            finally:
                lib.free(fds)
            try:
                sock=socket.socket(fileno=fd)
            except BaseException:
                os.close(fd)
                raise
            stack.enter_context(sock)
            sock.set_inheritable(False)
            pair.append(sock)
        yield tuple(pair)


def serve(path,port,launchd=False):
    private_dir(path)
    stop=threading.Event()
    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,lambda *_:stop.set())
    with exclusive(path), activated(launchd) as pair, Resident(path,port,pair) as worker:
        thread=None
        last_attempt=None
        # Verify independently from the interactive seed on each new process.
        # A failed background attempt leaves the original cache deadline intact.
        while not stop.is_set():
            row=worker.record()
            now=time.monotonic()
            interval=ROAM_RETRY if row.get('bootstrap_only') is True else REFRESH
            if (last_attempt is None or now-last_attempt>=interval) and (thread is None or not thread.is_alive()):
                thread=threading.Thread(target=worker.refresh,daemon=True)
                thread.start()
                last_attempt=now
            stop.wait(HEARTBEAT)
        if thread is not None and thread.is_alive():
            thread.join(timeout=1)
        with worker.mutex:
            old=read_json(path/'status.json')
            old.update(alive=False,ready=False,updated_at=time.time(),counters=dict(worker.counts))
            write_json(path/'status.json',old)
    return {'stopped':True}


def control(port,proto):
    # A unique unrelated name gets REFUSED. The readiness check cannot produce
    # an A answer for the enrolled node or pollute the actual-use counters.
    label=secrets.token_hex(8).encode()
    ident=secrets.randbelow(65536)
    query=dns.DNS.pack(ident,256,1,0,0,0)+bytes([len(label)])+label+b'\x07invalid\x00\x00\x01\x00\x01'
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if proto=='udp' else socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        sock.connect(('127.0.0.1',port))
        if proto=='udp':
            sock.send(query)
            answer=sock.recv(512)
        else:
            sock.sendall(len(query).to_bytes(2,'big')+query)
            until=time.monotonic()+1
            size=int.from_bytes(dns.recv_exact(sock,2,until),'big')
            if not 12<=size<=512:
                return False
            answer=dns.recv_exact(sock,size,until)
    return (len(answer)>=12 and dns.DNS.unpack_from(answer)[0]==ident and
            dns.DNS.unpack_from(answer)[1]&0x800f==0x8005 and answer[12:]==query[12:])


def status(path,port,probe=False):
    private_dir(path)
    row=read_json(path/'status.json')
    now=time.time()
    last=row['updated_at']
    alive=(row['alive'] and row['port']==port and 0<=now-last<=15 and row['pid']>1)
    if alive:
        try:
            os.kill(row['pid'],0)
            with exclusive(path):
                alive=False
        except BlockingIOError:
            pass
        except (OSError,RuntimeError):
            alive=False
    row['alive']=bool(alive)
    row['ready']=bool(alive and row['ready'] and row['remaining_s']>now-last)
    if probe:
        row['loopback_verified']=bool(row['ready'] and control(port,'udp') and control(port,'tcp'))
        row['ready']=row['loopback_verified']
    return row


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=('seed','serve','ready','status'))
    parser.add_argument('--state-dir',type=Path,required=True)
    parser.add_argument('--port',type=int,required=True)
    parser.add_argument('--launchd-sockets',action='store_true')
    args=parser.parse_args()
    require(os.geteuid()!=0 and sys.platform=='darwin','ordinary-mac-user-required')
    require(1024<=args.port<=65535,'invalid-loopback-port')
    os.umask(0o077)
    if args.action=='seed':
        result=seed(args.state_dir,args.port)
    elif args.action=='serve':
        result=serve(args.state_dir,args.port,args.launchd_sockets)
    else:
        result=status(args.state_dir,args.port,args.action=='ready')
    print(json.dumps(result,separators=(',',':')))
    return 2 if args.action=='ready' and not result.get('ready') else 0


if __name__=='__main__':
    try:
        sys.exit(main())
    except SeedProofFailure as exc:
        print(json.dumps({'error':'seed-proof-failed','diagnostic':exc.evidence},separators=(',',':')))
        sys.exit(2)
    except Exception as exc:
        # Never print addresses, the selected name, account paths or exception data.
        print(json.dumps({'alive':False,'ready':False,'error':type(exc).__name__}))
        sys.exit(2)
