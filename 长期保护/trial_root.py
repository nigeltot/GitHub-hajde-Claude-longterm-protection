"""Root-only, launchd-owned, local test transaction. Installed from pinned bytes."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import signal
import stat
import subprocess
import sys
import time

LABEL = 'local.wifi-dns-guard.trial'
TARGET = 'system/' + LABEL
BASE = Path('/private/var/db') / LABEL
PLIST = Path('/Library/LaunchDaemons') / (LABEL + '.plist')
BIN = BASE / 'trial_root.py'
GUARD = 'local.wifi-dns-guard'
PF = '/sbin/pfctl'
LAUNCH = '/bin/launchctl'
PYTHON = '/usr/bin/python3'
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
FILES = {'trial_root.py', 'meta', 'state', 'request', 'reference', 'ref_pid', 'lock'}
ROUTE = 'route-repair-trial'
NETWORK_MODES = {'apply', 'trial', ROUTE}
MODES = NETWORK_MODES | {'canary-timeout', 'canary-owner', 'canary-worker'}


def cmd(args, *, check=True, data=None, timeout=3):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=ENV, cwd='/', timeout=timeout)
    if check and p.returncode:
        raise RuntimeError('local-command-failed:' + Path(args[0]).name)
    return p


def require(ok, error):
    if not ok:
        raise RuntimeError(error)


def secure(path, directory=False):
    s = path.lstat()
    return (s.st_uid == s.st_gid == 0 and s.st_mode & 0o022 == 0 and
            (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)))


def syncfile(fd):
    os.fsync(fd)
    if sys.platform=='darwin':
        # Request media-cache flush on regular transaction files (macOS F_FULLFSYNC).
        fcntl.fcntl(fd, getattr(fcntl,'F_FULLFSYNC',51))


def syncdirs(*paths):
    for path in set(paths):
        fd=os.open(str(path),os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def move(src,dst):
    src.rename(dst)
    syncdirs(src.parent,dst.parent)


def save(key, obj):
    path = BASE / key
    tmp = path.with_suffix('.next')
    # There is one writer per key. Root-private directory; all recipients read by atomic rename.
    with tmp.open('wb') as f:
        f.write(json.dumps(obj, separators=(',', ':')).encode())
        f.flush()
        syncfile(f.fileno())
    tmp.replace(path)
    syncdirs(BASE)


def read(key):
    path = BASE / key
    require(secure(path), 'unsafe-record')
    return json.loads(path.read_bytes())


def boot():
    return cmd(['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid']).stdout.strip().decode()


def owner_stamp(pid):
    return cmd(['/bin/ps','-p',str(pid),'-o','lstart='], check=False).stdout.strip().decode()


def plist():
    return plistlib.dumps(dict(Label=LABEL, ProgramArguments=[PYTHON,'-I','-B',str(BIN),'serve'],
        RunAtLoad=True, KeepAlive={'SuccessfulExit':False}, ThrottleInterval=2,
        UserName='root', GroupName='wheel', Umask=63))


def loaded(name):
    result = cmd([LAUNCH,'print',name], check=False)
    require(result.returncode in (0,113), 'launchctl-status-unknown')
    return result.returncode == 0


# The baseline and temporary production helpers live on the Mac's Data volume.
INSTALL = Path('/Library/PrivilegedHelperTools') / GUARD
RUNTIME = Path('/private/var/db') / GUARD
REGISTERED = Path('/Library/LaunchDaemons') / (GUARD+'.plist')
OLD = BASE/'original'
NEXT = BASE/'candidate'
LOCK = BASE.parent/('.'+GUARD+'.management-lock')
RESIDENT_ANCHOR='com.apple/000.000.wifi-dns-guard'
NAMES=('service.sh','rules.pf','launch.plist','connectivity.py','recovery.py')
LEGACY=('ef73d91f27e4ddb1778daf71ced4b2f50927766079478e59d4520bba310ee337','db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b','db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d')
CURRENT=('d51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d', 'be8c97c6ea459c790bdec2e252785a4dc928d919931dc8cfcd9e55ac993b4418', 'b4fa2ab33b26c952f82db66838ee24a8822177fff026c1f33d65491dc3a9747c')
TIMED_PROBE_RELEASE=('d51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d', 'be8c97c6ea459c790bdec2e252785a4dc928d919931dc8cfcd9e55ac993b4418', 'b3f80121a33a12f66bfafa2218d326bab7f2a74f05f58dcc2e2ad5ae35651356')
PREVIOUS=('d51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d', 'b0cf99ac008d2b19d00f09291cff1fbf2945e6491bcfe2f1e5ade5fe4e82ec15', 'b3f80121a33a12f66bfafa2218d326bab7f2a74f05f58dcc2e2ad5ae35651356')


def installed_versions():
    """Known complete manifests. Only CURRENT may become the candidate."""
    return {'candidate': CURRENT, 'timed-probe': TIMED_PROBE_RELEASE, 'previous': PREVIOUS, 'legacy': LEGACY}


def bundle(path):
    if not os.path.lexists(path):
        return 'absent'
    require(secure(path,True),'unsafe-helper-directory')
    files=list(path.iterdir())
    for version,sums in installed_versions().items():
        names=NAMES[:len(sums)]
        if {f.name for f in files}!=set(names):
            continue
        if all(secure(path/n) and (path/n).stat().st_size<150000 and
               hashlib.sha256((path/n).read_bytes()).hexdigest()==s for n,s in zip(names,sums)):
            return version
    raise RuntimeError('unrecognized-helper-bytes')


def candidate_payload():
    result={}
    for n,digest in zip(NAMES,CURRENT):
        packet_len=int.from_bytes(sys.stdin.buffer.read(4),'big')
        require(0<packet_len<150000,'invalid-asset-length')
        blob=sys.stdin.buffer.read(packet_len)
        require(len(blob)==packet_len and hashlib.sha256(blob).hexdigest()==digest,'unrecognized-candidate')
        result[n]=blob
    return result


def stage_candidate(payload):
    NEXT.mkdir(mode=0o700)
    for n,blob in payload.items():
        path=NEXT/n
        with path.open('xb') as f:
            f.write(blob);f.flush();syncfile(f.fileno())
        path.chmod(0o755 if n=='service.sh' else 0o644)
    NEXT.chmod(0o755)
    syncdirs(NEXT,BASE)
    require(bundle(NEXT)=='candidate','staging-check-failed')


def resident_job(allow_registered=False):
    p=cmd([LAUNCH,'print','system/'+GUARD],check=False)
    if p.returncode==113:
        return None
    require(p.returncode==0,'unknown-resident-job')
    s=p.stdout.decode()
    paths=[INSTALL/'launch.plist']+([REGISTERED] if allow_registered else [])
    require(any(re.search(r'^\s*path = '+re.escape(str(path))+r'\s*$',s,re.M) for path in paths)
        and re.search(r'^\s*program = '+re.escape(str(INSTALL/'service.sh'))+r'\s*$',s,re.M),
        'foreign-resident-job')
    m=re.search(r'^\s*pid = (\d+)\s*$',s,re.M)
    return int(m[1]) if m else 0


SAMPLE_FIELDS=('seq','start','end','state','reason','source','previous_state',
               'monitor_pid','generation','guard','wake_epoch')


def owned_monitor(service_pid, monitor_pid):
    if type(monitor_pid) is not int or monitor_pid<=1:
        return False
    result=cmd(['/bin/ps','-ww','-p',str(monitor_pid),'-o','uid=,ppid=,args='],check=False)
    fields=result.stdout.strip().split(None,2)
    return (not result.returncode and len(fields)==3 and fields[:2]==[b'0',str(service_pid).encode()]
            and fields[2].endswith(b' -I -B '+os.fsencode(INSTALL/'recovery.py')+b' --monitor'))


def public_sample(row):
    require(isinstance(row,dict),'invalid-monitor-sample')
    return {k:row.get(k) for k in SAMPLE_FIELDS}


def resident_status(published=False):
    pid=resident_job(published)
    if published:
        check_link(linked_identity())
    require(pid and bundle(INSTALL)=='candidate' and (published or not os.path.lexists(REGISTERED)),
            'temporary-candidate-not-running')
    require(b'active: en0 TCP/UDP 53' in cmd(['/bin/bash','-p',str(INSTALL/'service.sh'),'pf-only'],timeout=5).stdout,
            'candidate-scope-not-active')
    result={'pid':pid,'runtime_token':hashlib.sha256((RUNTIME/'owner').read_bytes()+
         (RUNTIME/'reference').read_bytes()+str(pid).encode()).hexdigest()}
    ledger=RUNTIME/'health.json'
    if ledger.exists() and secure(ledger) and ledger.stat().st_size<8192:
        health=json.loads(ledger.read_bytes())
        result['health']={k:health.get(k) for k in ('last_healthy','checked','outcome','generation','guard','last_refresh')}
        sample=health.get('sample',{})
        if 'history' not in health:
            result['sample']=public_sample(sample)
        elif owned_monitor(pid,sample.get('monitor_pid')):
            history=health['history']
            require(isinstance(history,list) and 1<=len(history)<=12,'invalid-monitor-history')
            result['sample']=public_sample(sample)
            result['history']=[public_sample(r) for r in history]
            require(result['history'][-1]==result['sample'],'monitor-history-head-mismatch')
    return result



def start_candidate(meta):
    require(not os.path.lexists(REGISTERED) and resident_job() is None and not os.path.lexists(RUNTIME),
            'original-resident-not-disabled')
    require(bundle(INSTALL)==meta['old_version'] and bundle(NEXT)=='candidate' and not OLD.exists(),
            'candidate-swap-preflight')
    if meta['old_version']!='absent':
        move(INSTALL,OLD)
    move(NEXT,INSTALL)
    cmd([LAUNCH,'bootstrap','system',str(INSTALL/'launch.plist')],timeout=9)


def restore_candidate(meta):
    require(not os.path.lexists(REGISTERED),'unexpected-persistent-registration')
    previous=meta['old_version']
    # Crash after either atomic rename, after bootstrap, or while removing the test bundle.
    retired=BASE/'retired'
    live=bundle(INSTALL)
    trial_installed=(live=='candidate' and not NEXT.exists() and
                     (OLD.exists() or previous=='absent') and not retired.exists())
    if trial_installed:
        if resident_job(meta.get('mode')=='apply') is not None:
            cmd([LAUNCH,'bootout','system/'+GUARD],timeout=25)
        require(resident_job(meta.get('mode')=='apply') is None,'candidate-still-running')
        cmd(['/bin/bash','-p',str(INSTALL/'service.sh'),'cleanup'],timeout=14)
        require(not os.path.lexists(RUNTIME) and
                not cmd([PF,'-a',RESIDENT_ANCHOR,'-sr']).stdout.strip(),'candidate-anchor-still-active')
        move(INSTALL,retired)
    if OLD.exists():
        require(bundle(OLD)==previous and not os.path.lexists(INSTALL),'original-helper-conflict')
        move(OLD,INSTALL)
    require(bundle(INSTALL)==previous and resident_job(meta.get('mode')=='apply') is None and not os.path.lexists(RUNTIME)
            and not cmd([PF,'-a',RESIDENT_ANCHOR,'-sr']).stdout.strip(),'candidate-rollback-unconfirmed')


def drop_staged(path,partial=False):
    if path.exists():
        if partial:
            require(secure(path,True) and all(f.name in NAMES and secure(f) for f in path.iterdir()),
                    'unknown-incomplete-staging-files')
        else:
            require(bundle(path)=='candidate','foreign-staged-helper')
        for f in path.iterdir():
            f.unlink()
        path.rmdir()
        syncdirs(path.parent)


def manage_lock():
    if os.path.lexists(LOCK):
        require(secure(LOCK),'unknown-management-lock')
    cmd(['/usr/bin/shlock','-p',str(os.getpid()),'-f',str(LOCK)])


def unlock():
    if LOCK.exists() and secure(LOCK) and LOCK.read_text().strip()==str(os.getpid()):
        LOCK.unlink()



def info():
    match = re.search(rb'^Status:\s*(Enabled|Disabled)\b',cmd([PF,'-s','info']).stdout,re.M)
    require(match, 'pf-state-unknown')
    return match.group(1).decode()


def anchor(meta, which):
    return RESIDENT_ANCHOR if which=='g' else 'com.apple/000.000.dns-trial-' + meta['nonce'] + '-' + which


def show(meta, which):
    return cmd([PF,'-a',anchor(meta,which),'-sr']).stdout.decode().strip()


def labels(meta, which):
    if which=='g':
        return ['cxwifi534u','cxwifi534t','cxwifi536u','cxwifi536t']
    prefix = 'wd' + meta['nonce'] + which
    count = 4 if which == 'g' else len(meta['peers'])
    return [prefix+str(i) for i in range(count)]


def rules(meta, which):
    names = labels(meta, which)
    require(which=='f','resident-rules-owned-by-service')
    return [f'block drop out quick on en0 {"inet6" if ":" in src else "inet"} proto tcp from {src} to {dst} port = {port} label "{n}"'
            for (src,dst,port),n in zip(meta['peers'],names)]


def status_counts(meta, which):
    raw = cmd([PF,'-a',anchor(meta,which),'-s','labels']).stdout.decode()
    rows = [s.split() for s in raw.splitlines() if s.strip()]
    require([r[0] for r in rows] == labels(meta,which), 'rule-label-mismatch')
    return sum(int(r[2]) for r in rows)


def set_rules(meta, which):
    require(not show(meta,which), 'unexpected-existing-anchor')
    data = ('\n'.join(rules(meta,which))+'\n').encode()
    args = [PF, '-R','-a',anchor(meta,which),'-f','-']
    cmd([PF,'-n',*args[1:]],data=data)
    cmd(args,data=data)
    status_counts(meta,which)


def clear(meta, which):
    require(which=='f','resident-rules-owned-by-service')
    raw = show(meta,which)
    if raw:
        found = re.findall(r'\blabel "([^"]+)"', raw)
        require(found == labels(meta,which) and
                all(s.startswith('block ') and ' on en0 ' in s for s in raw.splitlines()),
                'unowned-anchor-content')
        cmd([PF,'-a',anchor(meta,which),'-F','rules'])
    require(not show(meta,which), 'anchor-cleanup-unconfirmed')


def references():
    result = cmd([PF,'-s','References'],check=False)
    text = (result.stdout+result.stderr).decode()
    if re.search(r'No pf_enabled references|No pf starter references held',text):
        return {}
    require(result.returncode == 0 and 'TOKEN' in text and 'Process Name' in text,
            'pf-reference-list-unknown')
    refs = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0].isdigit():
            require(len(fields)>=6 and fields[-2]=='days' and fields[-4].isdigit(),'unknown-reference-row')
            refs[fields[-4]] = (int(fields[0]), ' '.join(fields[1:-4]))
    return refs


def check_default_hook(text):
    hooks={
        'scrub-anchor': {'', ' all', ' all fragment reassemble'},
        'dummynet-anchor': {'', ' all'},
        'anchor': {'', ' all'},
    }
    seen=set()
    for line in text.splitlines():
        if not line.strip():
            continue
        m=re.fullmatch(r'(scrub-anchor|dummynet-anchor|anchor) "com[.]apple/[*]"(.*)',line.strip())
        require(m and m[1] not in seen and m[2] in hooks[m[1]],'unrecognized-top-level-pf-filter')
        seen.add(m[1])
    require('anchor' in seen, 'default-apple-hook-missing')


def baseline(meta):
    require(not loaded('system/'+GUARD) and not os.path.lexists('/Library/LaunchDaemons/'+GUARD+'.plist')
            and not os.path.lexists('/private/var/db/'+GUARD), 'resident-not-fully-disabled')
    require(not cmd([PF,'-a','com.apple/000.000.wifi-dns-guard','-sr']).stdout.strip(),
            'resident-anchor-not-empty')
    require(info()=='Disabled' and not references(), 'pf-is-in-use-or-unknown')
    check_default_hook(cmd([PF,'-sr']).stdout.decode())
    require(not show(meta,'g') and not show(meta,'f'), 'trial-anchor-busy')


def enable_ref():
    # The child persists its PID before exec. If it dies between the PF ioctl and its printed
    # token, the supervisor can find exactly that process's reference. Never disable global PF.
    with (BASE/'reference').open('xb',buffering=0) as f:
        script = 'echo $$ > "$1" || exit 2; exec /sbin/pfctl -E'
        p = subprocess.run(['/bin/sh','-c',script,'enable-reference',str(BASE/'ref_pid')],
                           stdout=f,stderr=subprocess.STDOUT,env=ENV,cwd='/',timeout=3)
        syncfile(f.fileno())
    syncdirs(BASE)
    require(p.returncode==0 and own_token() and info()=='Enabled', 'reference-acquisition-unconfirmed')


def own_token():
    path = BASE/'reference'
    if not path.exists():
        return None
    require(secure(path), 'unsafe-reference')
    ref_pid = BASE/'ref_pid'
    refs = references()
    match = re.search(rb'\bToken\s*:\s*(\d+)',path.read_bytes())
    if match:
        token = match.group(1).decode()
        if token not in refs:
            return None
        # This exact kernel token was returned by our own pfctl into the root-only journal.
        return token
    if not ref_pid.exists():
        return None
    require(secure(ref_pid),'unsafe-reference-pid')
    pid = int(ref_pid.read_text())
    found = [k for k,(n,process) in refs.items() if n==pid and Path(process).name=='pfctl']
    require(len(found)<=1,'ambiguous-reference')
    return found[0] if found else None


def linked_identity():
    source=INSTALL/'launch.plist'
    require(bundle(INSTALL)=='candidate' and secure(source),'guard-plist-not-owned')
    st=source.stat()
    return [st.st_dev,st.st_ino]


def check_link(identity):
    require(len(identity)==2 and secure(REGISTERED) and
            linked_identity()==identity and REGISTERED.samefile(INSTALL/'launch.plist'),
            'unexpected-persistent-registration')


def revoke_intent(state):
    if os.path.lexists(REGISTERED):
        require('publish_intent' in state,'foreign-persistent-registration')
        check_link(state['publish_intent'])
        REGISTERED.unlink()
        syncdirs(REGISTERED.parent)


def check_sample(live, needed, predecessor=None, previous=None, since=0):
    sample=live.get('sample',{})
    now=time.time()
    require(sample.get('state')==needed and valid_sample(sample,now)
            and since<=sample['start'],'candidate-monitor-observation-missing')
    if previous:
        old=previous['sample']
        require(same_monitor(old,sample)
                and old['seq']<sample['seq'] and previous['pid']==live['pid']
                and previous['runtime_token']==live['runtime_token'],'candidate-monitor-replaced')
    if predecessor is not None and 'history' in live:
        require(previous and old['state']==predecessor,'missing-transition-anchor')
        sample=transition_sample(live['history'],old,sample,needed,since,now)
    else:
        require(predecessor is None or sample.get('previous_state')==predecessor,
                'candidate-monitor-observation-missing')
    return dict(pid=live['pid'],runtime_token=live['runtime_token'],sample=sample)


def valid_sample(row, now):
    return (isinstance(row,dict) and type(row.get('start')) in (int,float)
            and type(row.get('end')) in (int,float) and 0<row['start']<=row['end']<=now
            and type(row.get('seq')) is int and row['seq']>0
            and type(row.get('monitor_pid')) is int and row['monitor_pid']>1
            and all(isinstance(row.get(k),str) and re.fullmatch('[a-f0-9]{64}',row[k])
                    for k in ('guard','generation')))


def same_monitor(a,b):
    return all(a.get(k)==b.get(k) for k in ('monitor_pid','guard','generation','wake_epoch'))


def transition_sample(history, old, latest, needed, since, now):
    require(isinstance(history,list) and 1<=len(history)<=12 and history[-1]==latest,
            'monitor-history-head-mismatch')
    # Drop measurements preceding the root's own timestamped fault/recover decision.
    # The exact anchor must still be in the ring; an evicted interval proves nothing.
    matches=[index for index,row in enumerate(history) if row==old]
    require(len(matches)==1,'monitor-history-anchor-missing')
    before=old
    transition=None
    for row in history[matches[0]+1:]:
        require(valid_sample(row,now) and same_monitor(row,old)
                and row['seq']==before['seq']+1 and before['end']<=row['start']
                and row.get('previous_state')==before['state'],'monitor-history-discontinuous')
        if transition:
            require(row['state']==needed,'monitor-state-reversed')
        elif row['state']==needed:
            require(row['start']>=since,'monitor-transition-outside-window')
            transition=row
        else:
            require(row['state']==old['state'],'unexpected-monitor-state')
        before=row
    require(transition is not None,'candidate-monitor-observation-missing')
    return transition


def candidate_reference(trial_token):
    ref=RUNTIME/'reference'
    require(secure(ref) and ref.stat().st_size<4096,'unsafe-candidate-pf-reference')
    hit=re.search(rb'\bToken\s*:\s*(\d+)',ref.read_bytes())
    require(hit and hit[1].decode()!=trial_token and hit[1].decode() in references(),
            'candidate-has-no-independent-pf-reference')


# A redacted, root-owned ballot lets the independent login-user participant observe
# the same decision after controller loss. It contains no profile or network data.
DECISION = BASE.parent / (GUARD + '.node-decision')


def node_decision(meta, state):
    if not state.get('node_token') or not os.path.lexists(DECISION):
        return None
    require(secure(DECISION) and DECISION.stat().st_nlink == 1 and
            DECISION.stat().st_size < 512, 'unsafe-node-decision')
    row = json.loads(DECISION.read_bytes())
    return row.get('decision') if (row.get('nonce'), row.get('token')) == (
        meta['nonce'], state['node_token']) else None


def record_decision(meta,state,decision):
    require(decision in ('pending','abort','commit') and secure(DECISION.parent,True),'invalid-decision')
    prior=node_decision(meta,state)
    if prior==decision:
        return
    require(prior not in ('commit','abort') and (decision!='commit' or prior=='pending'),
            'incompatible-node-decision')
    tmp=BASE/'decision.next'
    with tmp.open('wb') as stream:
        os.fchmod(stream.fileno(),0o644)
        stream.write(json.dumps(dict(nonce=meta['nonce'],token=state['node_token'],decision=decision)).encode())
        stream.flush()
        syncfile(stream.fileno())
    tmp.replace(DECISION)
    syncdirs(BASE, DECISION.parent)


def committed_state(state):
    return dict(state,phase='committed',committed=True,persistent_guard_registered=True,
                reason='explicit-apply-accepted',restored=False)


def verify_registered_health(state):
    live=resident_status(True)
    current=check_sample(live,'healthy')['sample']
    recovered=state['recovery_sample']
    loss=state['loss']
    require(live['pid']==loss['pid'] and live['runtime_token']==loss['runtime_token']
            and same_monitor(current,recovered) and current['seq']>=recovered['seq'],
            'registered-guard-runtime-changed')
    if current['seq']==recovered['seq']:
        require(current==recovered,'registered-monitor-sample-changed')
    elif 'history' in live:
        transition_sample(live['history'],recovered,current,'healthy',recovered['end'],time.time())


def commit_registered(meta,state,proof,deadline):
    require(state.get('node_operation')=='keep' and state['phase']=='registered' and
            state.get('proof_sha256')==proof,'unverified-persistent-candidate')
    check_link(state['publish_intent'])
    trial_token=own_token()
    require(trial_token is not None,'missing-trial-reference-before-commit')
    candidate_reference(trial_token)
    require(not show(meta,'f'),'registered-fault-anchor-still-active')
    verify_registered_health(state)
    require(boot()==meta['boot'] and owner_stamp(meta['client'])==meta['stamp'] and
            time.time()<state['until'] and time.monotonic()<deadline,'apply-owner-or-deadline-expired')
    record_decision(meta,state,'commit')
    updated=committed_state(state)
    save('state',updated)
    return updated


def publish_candidate(meta,state,proof,deadline,*,tentative=False):
    require(meta['mode']=='apply' and state['phase']=='guard' and state.get('fault_hits',0)>0
            and not state.get('fault_expired') and not show(meta,'f')
            and re.fullmatch('[a-f0-9]{64}',proof), 'apply-requires-completed-outage')
    live=check_sample(resident_status(),'healthy','unreachable',state['loss'],state['recover_at'])
    require(status_counts(meta,'g')>state['guard_before_fault'], 'no-dns-guard-evidence')
    # Intent is durable before the hardlink; the inode is the ownership proof at any crash point.
    require(not os.path.lexists(REGISTERED),'persistent-entry-already-present')
    state.update(publish_intent=linked_identity(),proof_sha256=proof,
                 recovery_sample=live['sample'],candidate_sha256=list(CURRENT))
    save('state',state)
    os.link(INSTALL/'launch.plist', REGISTERED)
    syncdirs(REGISTERED.parent)
    check_link(state['publish_intent'])
    require(not show(meta,'f'),'candidate-changed-during-publication')
    verify_registered_health(state)
    trial_token=own_token()
    require(trial_token is not None,'missing-trial-reference-before-commit')
    candidate_reference(trial_token)
    require(boot()==meta['boot'] and owner_stamp(meta['client'])==meta['stamp']
            and time.time()<state['until'] and time.monotonic()<deadline,
            'apply-owner-or-deadline-expired')
    # Atomically persisting this flag is the commit point. Before it: restore old
    # bytes/disabled state. After it: never tear down the committed candidate.
    if tentative:
        require(state.get('node_token') and node_decision(meta,state)=='pending','unpaired-node-publication')
        updated=dict(state,phase='registered',persistent_guard_registered=True)
        save('state',updated)
        return updated
    require(not state.get('node_token'),'node-participants-require-registration')
    updated=committed_state(state)
    save('state',updated)
    return updated


def finish_committed(meta,state):
    require(meta['mode']=='apply' and state.get('committed') is True,'unexpected-commit')
    check_link(state['publish_intent'])
    if boot()==meta['boot']:
        require(not show(meta,'f'),'fault-anchor-active-on-commit')
        live=resident_status(True)
        # The durable commit was already made with the original live PID/token.
        # A subsequent launchd restart must not strand this transaction's transient reference.
        state['postcommit_runtime_changed']=(live['runtime_token']!=state['loss']['runtime_token'])
        token=own_token()
        if token:
            # The candidate owns a distinct PF reference. Never release a borrowed
            # or candidate reference even if the transaction journal is inconsistent.
            candidate_reference(token)
            cmd([PF,'-X',token])
            require(token not in references(),'trial-reference-still-active')
        require(info()=='Enabled','committed-pf-not-enabled')
    # First persist a terminal publication receipt. A reaped caller then removes
    # old installation bytes and the temporary watchdog, never touching the live candidate.
    if os.path.lexists(PLIST):
        require(secure(PLIST) and PLIST.read_bytes()==plist(),'foreign-watchdog-plist')
        PLIST.unlink()
        syncdirs(PLIST.parent)
    unlock()
    state.update(phase='applied',restored=False,persistent_guard_registered=True)
    save('state',state)


def drop_applied_backup(meta):
    if not os.path.lexists(OLD):
        return
    version=meta['old_version']
    versions=installed_versions()
    require(version in versions and secure(OLD,True),'foreign-apply-backup')
    keys=dict(zip(NAMES,versions[version]))
    # Idempotent after an interrupted reap. Refuse every unknown file and digest.
    for f in OLD.iterdir():
        require(f.name in keys and secure(f) and f.stat().st_size<150000 and
                hashlib.sha256(f.read_bytes()).hexdigest()==keys[f.name],'unrecognized-backup-file')
    for f in OLD.iterdir():
        f.unlink()
    OLD.rmdir()
    syncdirs(BASE)


def wifi_power():
    reply=cmd(['/usr/sbin/networksetup','-getairportpower','en0']).stdout.strip()
    require(reply in (b'Wi-Fi Power (en0): On',b'Wi-Fi Power (en0): Off'),'unknown-wifi-power')
    return reply.endswith(b': On')


def set_wifi(on):
    cmd(['/usr/sbin/networksetup','-setairportpower','en0','on' if on else 'off'],timeout=8)
    require(wifi_power()==on,'wifi-power-unconfirmed')


def vpn_status():
    result=cmd(['/usr/sbin/scutil','--nc','status','Shadowrocket'])
    return result.stdout.decode(errors='replace').partition('\n')[0]


def start_original_vpn():
    if vpn_status() not in ('Connected','Connecting'):
        cmd(['/usr/sbin/scutil','--nc','start','Shadowrocket'],timeout=8)


# The daemon never opens profile files as root. The user process reads one fixed
# return receipt; neither paths nor commands are accepted from the client.
RECEIPT_CHECK = r'''
import json, os, pwd, stat, sys
from pathlib import Path
token, operation = sys.argv[1:]
uid = os.geteuid()
folder = Path(pwd.getpwuid(uid).pw_dir) / 'Library/Application Support/Mac-DNS-断线验证/route-profile-receipts' / ('route-profile-' + token)
parent = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
st = os.fstat(parent)
if uid == 0 or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
    sys.exit(1)
try:
    fd = os.open('restored.json', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
except FileNotFoundError:
    sys.exit(0 if operation == 'ready' else 1)
with os.fdopen(fd,'rb') as f:
    st = os.fstat(f.fileno())
    if (operation != 'restored' or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 512):
        sys.exit(1)
    record = json.loads(f.read(513))
sys.exit(0 if record == {'version':1,'trial':token,'profile_restored':True,'compiled_restored':True} else 1)
'''


def route_user_check(meta, program, args=(), data=None, timeout=2, *, diagnostic=False):
    uid = meta['console_uid']
    require(type(uid) is int and uid >= 501, 'unexpected-route-probe-user')
    account = pwd.getpwuid(uid)
    # Keep the leader unreaped during group termination, so its PGID cannot be reused.
    with subprocess.Popen([PYTHON, '-I', '-B', '-c', program, *args], cwd='/', env=ENV,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE if diagnostic else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            user=uid, group=account.pw_gid, extra_groups=[], start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(data, timeout=timeout)
            return (proc.returncode,output) if diagnostic else proc.returncode == 0
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return (None,b'') if diagnostic else False


def route_receipt(meta, token, mode):
    require(re.fullmatch('[a-f0-9]{32}',token) and mode in ('ready','restored'), 'invalid-route-ticket')
    try:
        return route_user_check(meta, RECEIPT_CHECK, (token, mode))
    except (OSError, KeyError, RuntimeError):
        return False


def await_route_receipt(meta, state):
    deadline = time.monotonic() + min(35, max(0, state['route_receipt_deadline'] - time.time()))
    while True:
        if route_receipt(meta, state['route_reload_token'], 'restored'):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(.5)


def wait_vpn(expected, seconds):
    deadline = time.monotonic() + seconds
    while vpn_status() != expected:
        if time.monotonic() >= deadline:
            return False
        time.sleep(.25)
    return True


def reload_route_vpn(state, stage):
    key = 'route_' + stage + '_attempt'
    require(stage in ('guarded','baseline') and not state.get(key), 'repeat-route-reload')
    state[key] = True
    save('state',state)
    try:
        if vpn_status() != 'Disconnected':
            cmd(['/usr/sbin/scutil','--nc','stop','Shadowrocket'],timeout=4)
        require(wait_vpn('Disconnected',5), 'route-stop-timed-out')
        start_original_vpn()
        state['route_original_start_requested'] = True
        save('state',state)
        state['route_original_reloaded'] = wait_vpn('Connected',10)
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        state['route_original_reloaded'] = False
    save('state',state)


PINNED_ROUTE_HEALTH = """
import concurrent.futures, json, re, sys
ns = {'__name__':'route_health'}
exec(compile(sys.stdin.buffer.read(), '<pinned-connectivity>', 'exec'), ns)
before, proxy, error = ns['topology']()
if error or not re.fullmatch(r'utun[0-9]+',before.get('tunnel_if') or '') or len(ns['TARGETS']) != 2:
    sys.exit(10)
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    jobs=[pool.submit(ns['curl'],host,before['tunnel_if'],pin=address,healthy_control=True)
          for host,address in ns['TARGETS'].items()]
    checks=[job.result() for job in jobs]
rows=[]
for check in checks:
    times=check.get('timings_ms') or {}
    rows.append([check.get('rc'),check.get('http'),check.get('verify_rc'),
                 times.get('connect'),times.get('appconnect'),times.get('total')])
print(json.dumps(rows),flush=True)
after, proxy_after, error = ns['topology']()
if error or before != after or proxy != proxy_after:
    sys.exit(11)
sys.exit(0 if all(check['ok'] is True for check in checks) else 12)
"""


def original_https(meta,timeout):
    # The staged candidate is now retired. Read only its hash-pinned, root-owned
    # probe. Both HTTPS connections use its fixed IPv4 destinations, original TLS
    # names and tunnel binding. Topology queries only read local system state.
    source = BASE / 'retired' / 'connectivity.py'
    require(secure(source) and source.stat().st_size < 150000, 'route-health-probe-missing')
    payload = source.read_bytes()
    require(hashlib.sha256(payload).hexdigest()==CURRENT[3], 'route-health-probe-mismatch')
    rc,out=route_user_check(meta,PINNED_ROUTE_HEALTH,data=payload,timeout=timeout,diagnostic=True)
    result={'ok':False,'reason':{None:'deadline',10:'tunnel-unavailable',11:'topology-changed',
            12:'https-failed',0:'two-sites-passed'}.get(rc,'probe-error')}
    if rc in (0,11,12):
        keys=('curl_rc','http','verify_rc','tcp_ms','tls_ms','total_ms')
        try:
            rows=json.loads(out) if len(out)<512 else None
        except (ValueError,UnicodeError):
            rows=None
        if (not isinstance(rows,list) or len(rows)!=2 or any(not isinstance(row,list) or len(row)!=len(keys)
                or any(v is not None and (type(v) is not int or not 0<=v<=999999) for v in row) for row in rows)):
            return {'ok':False,'reason':'invalid-probe-output'}
        result['sites']=[dict(zip(keys,row)) for row in rows]
        result['ok']=bool(rc==0 and all(row[0]==0 and type(row[1]) is int and 200<=row[1]<400 and row[2]==0 for row in rows))
        if rc==0 and not result['ok']:
            result['reason']='invalid-success-evidence'
    return result


def finish_route_recovery(meta,state):
    state['route_https_probe'] = 'two-pinned-ipv4-tls-over-vpn'
    state['route_https_healthy'] = False
    attempts=state.setdefault('route_https_attempts',[])
    try:
        if not state.get('route_profile_restored'):
            state['route_profile_restored'] = route_receipt(meta, state['route_reload_token'], 'restored')
        if not state['route_profile_restored']:
            start_original_vpn()
            return
        started=state.get('route_original_reloaded') or state.get('route_original_start_requested')
        connected=bool(started and wait_vpn('Connected',3))
        if not connected:
            if not state.get('route_baseline_attempt'):
                reload_route_vpn(state, 'baseline')
            start_original_vpn()
            connected=wait_vpn('Connected',8) and bool(state.get('route_original_start_requested')
                                                        or state.get('route_original_reloaded'))
        state['route_original_reloaded']=connected
        if not connected:
            return
        # All rollback mutations precede this check. A slow site never causes
        # a healthy tunnel to be stopped. Persist the budget before each probe
        # so a killed/restarted helper cannot repeat attempts indefinitely.
        cutoff=state.setdefault('route_probe_deadline',time.time()+48)
        monotonic_end=time.monotonic()+max(0,min(48,cutoff-time.time()))
        while len(attempts)<2:
            remaining=min(monotonic_end-time.monotonic(),cutoff-time.time())
            if remaining<2:
                break
            attempts.append({'ok':False,'reason':'interrupted','started':time.time()})
            save('state',state)
            attempts[-1].update(original_https(meta,timeout=min(23,remaining)),ended=time.time())
            state['route_https_healthy']=attempts[-1]['ok']
            save('state',state)
            if state['route_https_healthy']:
                break
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        state['route_recovery_error'] = type(error).__name__
        state['route_https_healthy'] = False
    finally:
        save('state',state)


def bounce(state, action):
    require(wifi_power() and vpn_status()=='Connected','reconnect-baseline-not-ready')
    state['reconnect_intent']=action
    state['reconnect_at']=time.time()
    save('state',state)
    if action=='wifi-bounce':
        set_wifi(False)
        state['wifi_went_off']=True
        save('state',state)
        time.sleep(3)
        set_wifi(True)
    else:
        cmd(['/usr/sbin/scutil','--nc','stop','Shadowrocket'],timeout=8)
        for _ in range(12):
            if vpn_status()=='Disconnected':
                break
            time.sleep(.25)
        else:
            raise RuntimeError('vpn-did-not-disconnect')
        state['vpn_went_down']=True
        save('state',state)
        start_original_vpn()


def restore(meta, state, reason):
    if meta['mode']=='apply':
        # A commit writes a new state object; reload it even on an interrupted save.
        disk=read('state')
        if disk.get('committed') or node_decision(meta,disk)=='commit':
            finish_committed(meta,committed_state(disk))
            return
        if disk.get('publish_intent'):
            state=disk
        if disk.get('node_token'):
            state=disk
            record_decision(meta,state,'abort')
        revoke_intent(state)
    state.update(phase='rolling-back',reason=reason)
    save('state',state)
    route_reload = meta['mode'] in (ROUTE,'apply') and bool(state.get('route_reload_token'))
    if route_reload:
        state.setdefault('route_probe_deadline',time.time()+136)
        if not state.get('route_profile_restored'):
            state.setdefault('route_receipt_deadline', time.time() + 35)
            save('state',state)
            state['route_profile_restored'] = await_route_receipt(meta, state)
            save('state',state)
        # DNS interception remains active throughout the trial and this first reload.
        if (state['route_profile_restored'] and not state.get('route_guarded_attempt')
                and boot()==meta['boot'] and not state.get('pf_returned_disabled')
                and info()=='Enabled' and show(meta,'g')):
            reload_route_vpn(state, 'guarded')
    if meta['mode'] in NETWORK_MODES and state.get('mutated'):
        if boot()==meta['boot']:
            clear(meta,'f')
            if state.get('candidate_intent'):
                restore_candidate(meta)
            token = own_token()
            if token:
                cmd([PF,'-X',token])
                require(token not in references(), 'reference-not-released')
            require(info()=='Disabled', 'pf-baseline-changed')
            state['pf_returned_disabled']=True
        else:
            # Kernel references don't survive reboot. Never release a previous boot's token.
            if state.get('candidate_intent'):
                restore_candidate(meta)
            require(not show(meta,'g') and not show(meta,'f'), 'unexpected-rules-after-reboot')
        require(not loaded('system/'+GUARD) and not os.path.lexists('/Library/LaunchDaemons/'+GUARD+'.plist'),
                'resident-state-changed')
    if route_reload:
        # Includes a crash after journaling the obligation but before bounce().
        # The original disabled PF state has now been restored.
        finish_route_recovery(meta,state)
    elif state.get('reconnect_intent'):
        if not wifi_power():
            set_wifi(True)
        # Restore the original service after removing the trial guard. Avoid an
        # early start while Wi-Fi is still associating with the original AP.
        for _ in range(15):
            result=cmd(['/usr/sbin/ipconfig','getifaddr','en0'],check=False)
            if not result.returncode and result.stdout.strip():
                break
            time.sleep(.5)
        start_original_vpn()
    if meta['mode'] in NETWORK_MODES:
        require(bundle(INSTALL)==meta['old_version'] and not os.path.lexists(REGISTERED) and resident_job() is None,
                'original-disabled-state-not-restored')
        unlock()
    if meta['mode'] in NETWORK_MODES:
        state.update(baseline_version=meta['old_version'], persistent_guard_registered=False)
    if PLIST.exists():
        require(secure(PLIST) and PLIST.read_bytes()==plist(),'foreign-watchdog-plist')
        PLIST.unlink()
        syncdirs(PLIST.parent)
    route_ok = True
    if route_reload:
        state['rollback_configuration_restored']=bool(state.get('route_profile_restored') and state.get('pf_returned_disabled'))
        state['rollback_connectivity_verified']=bool(state.get('route_original_reloaded') and state.get('route_https_healthy'))
        route_ok=state['rollback_configuration_restored'] and state['rollback_connectivity_verified']
    state.update(phase='restored', restored=route_ok)
    save('state',state)


def daemon():
    meta,state = read('meta'),read('state')
    if state.get('committed'):
        manage_lock()
        finish_committed(meta,state)
        return
    if state['phase']=='restored':
        return
    if meta['mode'] in NETWORK_MODES:
        manage_lock()
    if state['phase']!='new' or boot()!=meta['boot']:
        restore(meta,state,'watchdog-restarted' if state['phase']!='rolling-back' else state['reason'])
        return
    start=time.monotonic()
    limit = 410 if meta['mode']=='apply' else 260 if meta['mode'] in NETWORK_MODES else (6 if meta['mode']=='canary-timeout' else 30)
    state.update(phase='armed',until=int(time.time())+limit)
    save('state',state)
    fault_wall=fault_mono=0
    try:
        while True:
            if time.time()>=state['until'] or time.monotonic()-start>=limit:
                reason='hard-timeout';break
            if owner_stamp(meta['client'])!=meta['stamp']:
                reason='owner-exited';break
            if fault_mono and (time.monotonic()>=fault_mono or time.time()>=fault_wall):
                clear(meta,'f')
                state.update(phase='guard',fault_expired=True)
                save('state',state);fault_mono=fault_wall=0
            if os.path.lexists(BASE/'cancel'):
                require(read('cancel')=={'nonce':meta['nonce']},'bad-finish-request')
                reason='requested-finish';break
            req=read('request')
            if req['seq']!=state['ack']:
                action=req['action']
                if action=='finish':
                    reason='requested-finish';break
                require(meta['mode'] in NETWORK_MODES, 'invalid-canary-operation')
                if (meta['mode']=='apply' and state['phase']=='armed' and not state.get('node_token')
                        and re.fullmatch(r'bind-(try|keep)-[a-f0-9]{32}',action)):
                    _, operation, token=action.split('-')
                    state.update(node_operation=operation,node_token=token)
                    save('state',state)
                    record_decision(meta,state,'pending')
                elif action=='pf-only' and state['phase']=='armed':
                    baseline(meta)
                    state['mutated']=True;save('state',state)
                    enable_ref();state['phase']='pf-only'
                elif action=='guard' and state['phase']=='pf-only':
                    state['candidate_intent']=True;save('state',state)
                    start_candidate(meta);state['phase']='guard'
                elif action=='fault' and state['phase']=='guard' and not state.get('fault_started'):
                    if meta['mode']=='apply':
                        state['before_loss']=check_sample(resident_status(),'healthy')
                        state['guard_before_fault']=status_counts(meta,'g')
                        state['fault_at']=time.time()
                    state['fault_started']=True;save('state',state)
                    fault_mono=time.monotonic()+30;fault_wall=time.time()+30
                    set_rules(meta,'f');state['phase']='fault'
                elif action=='recover' and state['phase']=='fault':
                    state['fault_hits']=status_counts(meta,'f')
                    if meta['mode']=='apply':
                        state['loss']=check_sample(resident_status(),'unreachable','healthy',
                                                   state['before_loss'],state['fault_at'])
                    clear(meta,'f');state['phase']='guard';fault_mono=fault_wall=0
                    state['recover_at']=time.time()
                elif (meta['mode'] in (ROUTE,'apply') and state['phase']=='guard' and not state.get('route_reload_token')
                      and re.fullmatch(r'route-bounce-[a-f0-9]{32}', action)):
                    token = action.removeprefix('route-bounce-')
                    require(meta['mode']==ROUTE or state.get('node_token')==token,'wrong-node-participant')
                    require(route_receipt(meta, token, 'ready'), 'profile-receipt-directory-unavailable')
                    require(info() == 'Enabled' and show(meta,'g') and status_counts(meta,'g') >= 0,
                            'route-trial-guard-missing')
                    state['route_reload_token'] = token
                    save('state',state)
                    bounce(state,'vpn-bounce')
                elif action in ('wifi-bounce','vpn-bounce') and meta['mode']=='trial' and state['phase']=='guard' and not state.get('reconnect_intent'):
                    bounce(state,action)
                elif action.startswith('register-') and meta['mode']=='apply' and state['phase']=='guard':
                    require(state.get('route_reload_token')==state.get('node_token') and state.get('node_token'),
                            'node-reconnect-not-tested')
                    state=publish_candidate(meta,state,action[9:],start+limit,tentative=True)
                elif action.startswith('commit-') and meta['mode']=='apply' and state['phase']=='registered':
                    state=commit_registered(meta,state,action[7:],start+limit)
                    finish_committed(meta,state)
                    return
                elif action.startswith('commit-') and meta['mode']=='apply' and state['phase']=='guard':
                    state=publish_candidate(meta,state,action[7:],start+limit)
                    finish_committed(meta,state)
                    return
                else:
                    raise RuntimeError('invalid-trial-transition')
                state['ack']=req['seq'];save('state',state)
            time.sleep(.22)
    except Exception as exc:
        reason='error:'+str(exc) if isinstance(exc, RuntimeError) else 'error:'+type(exc).__name__
    restore(meta,state,reason)


def prepare(args):
    mode,nonce,pidtext=args
    n=int.from_bytes(sys.stdin.buffer.read(4),'big')
    require(2<=n<=2000,'invalid-peer-input-size')
    peers_text=sys.stdin.buffer.read(n)
    require(mode in MODES and re.fullmatch('[0-9a-f]{12}',nonce),'invalid-mode-or-nonce')
    pid=int(pidtext)
    require(pid>1 and owner_stamp(pid),'invalid-client')
    peers=[]
    for source,destination,port in json.loads(peers_text):
        src,dst=ipaddress.ip_address(source),ipaddress.ip_address(destination)
        require(src.version==dst.version and not src.is_loopback and not src.is_unspecified
            and not src.is_multicast and dst.is_global and not dst.is_multicast
            and type(port) is int and 0<port<65536 and port not in (53,853), 'invalid-peer')
        peers.append([str(src),str(dst),port])
    require(1<=len(peers)<=6 if mode in NETWORK_MODES else not peers,'invalid-peer-count')
    require(secure(BASE.parent,True) and secure(PLIST.parent,True),'unsafe-system-parent')
    require(not os.path.lexists(BASE) and not os.path.lexists(PLIST) and not loaded(TARGET),
            'watchdog-already-present-use-status-or-reap')
    meta=dict(nonce=nonce,client=pid,stamp=owner_stamp(pid),mode=mode,boot=boot(),peers=peers)
    if mode in (ROUTE,'apply'):
        uid = os.stat('/dev/console').st_uid
        owner = cmd(['/bin/ps','-p',str(pid),'-o','uid=']).stdout.strip()
        require(uid >= 501 and owner == str(uid).encode(), 'route-trial-console-user-mismatch')
        meta['console_uid'] = uid
    if mode in NETWORK_MODES:
        baseline(meta)
        require(secure(INSTALL.parent,True) and INSTALL.parent.stat().st_dev==BASE.parent.stat().st_dev,
                'unsafe-or-cross-volume-helper-parent')
        meta['old_version']=bundle(INSTALL)
        candidate=candidate_payload()
    BASE.mkdir(mode=0o700)
    syncdirs(BASE.parent)
    # If bootstrap fails before launchd could take ownership, no PF mutations are possible.
    # Retain such a transaction for explicit inspection/reaping rather than deleting a live job.
    save('meta',meta);save('state',dict(phase='new',ack=0,mutated=False));save('request',dict(seq=0,action=''))
    with BIN.open('xb') as f:
        f.write(PAYLOAD);f.flush();syncfile(f.fileno())
    BIN.chmod(0o600);syncdirs(BASE)
    if mode in NETWORK_MODES:
        stage_candidate(candidate)
    with PLIST.open('xb') as f:
        f.write(plist());f.flush();syncfile(f.fileno())
    PLIST.chmod(0o644);syncdirs(PLIST.parent)
    cmd([LAUNCH,'bootstrap','system',str(PLIST)],timeout=10)


def control(args):
    action,nonce=args
    if action in ('status','reap') and nonce=='current' and not os.path.lexists(BASE):
        require(not os.path.lexists(PLIST) and not loaded(TARGET),'watchdog-state-missing')
        print(json.dumps({'phase':'absent'}));return
    require(secure(BASE,True),'unsafe-state-dir')
    meta=read('meta')
    require(meta['nonce']==nonce or (nonce=='current' and action in ('status','reap')), 'stale-run')
    with (BASE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state=read('state')
        if action=='status':
            print(json.dumps(state));return
        if action=='finish':
            save('cancel',{'nonce':meta['nonce']})
            print(json.dumps({'finish_requested':True}));return
        if action=='reap':
            if state['phase']=='rolling-back' and not loaded(TARGET) and not os.path.lexists(PLIST):
                if meta['mode'] in NETWORK_MODES:
                    manage_lock()
                restore(meta,state,state['reason'])
            if (state['phase']=='new' and not loaded(TARGET) and not state['mutated']):
                restore(meta,state,'bootstrap-never-started')
            if state.get('committed') and state['phase']=='committed' and not loaded(TARGET):
                manage_lock()
                finish_committed(meta,state)
            require(state['phase']=='restored' or (meta['mode']=='apply' and state['phase']=='applied' and
                    state.get('committed') is True),'transaction-outcome-unconfirmed')
            if loaded(TARGET):
                cmd([LAUNCH,'bootout',TARGET],timeout=15)
            require(not loaded(TARGET) and not os.path.lexists(PLIST),'watchdog-still-registered')
            if state.get('committed'):
                check_link(state['publish_intent'])
                drop_applied_backup(meta)
            drop_staged(NEXT,partial=not state['mutated']);drop_staged(BASE/'retired')
            files=list(BASE.iterdir())
            require(all(f.name in FILES|{'meta.next','state.next','request.next','decision.next','cancel','cancel.next'} and secure(f) for f in files),'unowned-state-files')
            for f in files: f.unlink()
            BASE.rmdir();syncdirs(BASE.parent)
            print(json.dumps(state));return
        if action=='kill-canary':
            require(meta['mode']=='canary-worker' and state['phase']=='armed','not-killable-canary')
            cmd([LAUNCH,'kill','SIGKILL',TARGET]);return
        if action=='poke':
            require(meta['mode'] in NETWORK_MODES and state['phase'] in ('guard','fault'),'no-temporary-candidate')
            live=resident_status(); h=live.get('health',{})
            require(h.get('checked') and h.get('outcome'),'candidate-monitor-not-ready')
            sample=live.get('sample',{})
            require(isinstance(sample.get('monitor_pid'),int) and sample['monitor_pid']>1 and
                    isinstance(sample.get('seq'),int),
                    'candidate-sample-missing')
            require(resident_job()==live['pid'],'monitor-changed')
            # launchd targets only the previously validated candidate job. The shell relays
            # the signal to its own active monitor, whose next signed-by-ownership ledger is read back.
            cmd([LAUNCH,'kill','SIGUSR1','system/'+GUARD])
            print(json.dumps({'monitor_pid':sample['monitor_pid'],'previous_seq':sample['seq']}));return
        if action=='runtime':
            require(meta['mode'] in NETWORK_MODES and state['phase'] in ('guard','fault'),'no-temporary-candidate')
            print(json.dumps(resident_status()));return
        if action=='counters':
            require(meta['mode'] in NETWORK_MODES and state['phase'] in ('guard','fault'),'rules-not-loaded')
            print(json.dumps({'guard_hits':status_counts(meta,'g'),'fault_hits':status_counts(meta,'f') if state['phase']=='fault' else 0}));return
        if action=='registered-runtime':
            require(meta['mode']=='apply' and state['phase']=='registered' and state.get('node_token'),
                    'guard-not-in-registration-window')
            check_link(state['publish_intent'])
            require(not show(meta,'f'),'registered-runtime-changed')
            verify_registered_health(state)
            print(json.dumps(dict(registered=True,effective=True,same_instance=True)));return
        bind=meta['mode']=='apply' and re.fullmatch(r'bind-(try|keep)-[a-f0-9]{32}',action) and state['phase']=='armed'
        expose=(meta['mode']=='apply' and re.fullmatch('(register|commit)-[a-f0-9]{64}',action)
                and state['phase'] in ('registered','guard'))
        reconnect=meta['mode']=='trial' and action in ('wifi-bounce','vpn-bounce')
        route_bounce = meta['mode'] in (ROUTE,'apply') and re.fullmatch(r'route-bounce-[a-f0-9]{32}',action)
        simple = action in (('finish','pf-only','guard') if meta['mode']==ROUTE else ('finish','pf-only','guard','fault','recover'))
        require((simple or expose or reconnect or route_bounce or bind) and
                state['phase'] not in ('rolling-back','restored','committed','applied'),'invalid-request')
        req=read('request')
        require(req['seq']==state['ack'],'request-busy')
        save('request',dict(seq=req['seq']+1,action=action))
        print(json.dumps({'seq':req['seq']+1}))


def main():
    require(os.geteuid()==0,'requires-root')
    os.umask(0o077)
    if sys.argv[1:]==['serve']:
        require(secure(BASE,True) and secure(BIN),'unsafe-runtime')
        # launchd re-enters cleanup after any abrupt exit. Rollback is idempotent.
        signal.signal(signal.SIGTERM, lambda *args: sys.exit(1))
        daemon()
    elif sys.argv[1:2]==['prepare'] and len(sys.argv)==5:
        prepare(sys.argv[2:])
    elif len(sys.argv)==3:
        control(sys.argv[1:])
    else:
        raise RuntimeError('invalid-command')


if __name__=='__main__':
    try:
        main()
    except Exception as err:
        sys.exit(str(err) if isinstance(err,RuntimeError) else type(err).__name__)
