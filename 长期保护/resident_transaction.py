"""Coordinate the login user's resolver/profile and the independently timed root PF window."""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


w = module('trial_watchdog')
profile = module('resident_node_profile')
node = module('resident_node_launch')
need = w.need
JOURNAL = profile.t.SUPPORT / 'resident-transaction'
DECISION = Path('/private/var/db/local.wifi-dns-guard.node-decision')


def save(row, phase):
    folder = profile.t._ensure_support_directory(JOURNAL)
    profile._save(folder, dict(row, phase=phase))


def identity():
    if not os.path.lexists(JOURNAL):
        return None
    profile.t._private_directory(JOURNAL)
    path = JOURNAL / 'state.json'
    if not os.path.lexists(path):
        return None
    profile._regular(path)
    need(path.stat().st_size < 2048, 'invalid-participant-state')
    row = json.loads(path.read_bytes())
    need({'version','token','nonce','phase','port'} <= set(row) <=
         {'version','token','nonce','phase','port','resume_vpn'} and
         ('resume_vpn' not in row or type(row['resume_vpn']) is bool) and row['version'] == 1
         and re.fullmatch('[a-f0-9]{32}',row['token']) and re.fullmatch('[a-f0-9]{12}',row['nonce'])
         and type(row['port']) is int and 49152 <= row['port'] <= 65535 and row['phase'] in
         ('armed','enabled','disabling','restored','recovery-needed'), 'invalid-participant-journal')
    return None if row['phase'] == 'restored' else row


def decision(row):
    try:
        fd = os.open(DECISION, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        attrs = os.fstat(fd)
        need(stat.S_ISREG(attrs.st_mode) and attrs.st_uid == attrs.st_gid == 0 and attrs.st_nlink == 1
             and attrs.st_mode & 0o022 == 0 and attrs.st_size < 512, 'unsafe-root-ballot')
        result = json.load(stream)
    if (result['nonce'],result['token']) != (row['nonce'],row['token']):
        return None
    need(result['decision'] in ('pending','abort','commit'), 'invalid-root-ballot')
    return result['decision']


def restore_profile(row, *, allow_untouched=False):
    current = profile.status(PROJECT)
    if current.get('token') != row['token']:
        need(allow_untouched and current.get('phase') in ('absent','restored'), 'unrelated-active-profile')
        return
    current = profile.disable(PROJECT, row['token'])
    need(current['phase']=='restored' and current['restored_receipt'] and
         current['source']==current['compiled']=='original','profile-did-not-restore')


def send_line(value):
    sys.stdout.buffer.write(json.dumps(value, separators=(',',':')).encode()+b'\n')
    sys.stdout.buffer.flush()


def user_worker(row):
    # This process has its own session, no terminal and no need for sudo or the
    # network to restore both databases and remove our exact LaunchAgent job.
    os.umask(0o077)
    need(os.getuid()==os.geteuid()!=0 and decision(row)=='pending', 'local-watchdog-not-paired')
    for sig in (signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, signal.SIG_IGN)
    job = node.NodeLaunch(row['token'],row['port'])
    change = None
    connected = True
    step = 'armed'
    # Root disallows a commit after its own earlier absolute and monotonic cutoff.
    limit,wall = time.monotonic()+465,time.time()+465
    save(row, 'armed')
    try:
        send_line({'armed':True})
        while True:
            result = decision(row)
            if result=='commit':
                need(step=='prepared','root-committed-before-ordinary-user-ready')
                save(row,'enabled')
                return 0
            if result=='abort' or time.monotonic()>=limit or time.time()>=wall:
                break
            if not connected:
                time.sleep(.2)
                continue
            if not select.select([sys.stdin.buffer],[],[],.25)[0]:
                continue
            request = sys.stdin.buffer.readline(100)
            if not request:
                connected = False
                continue
            if request==b'STAGE\n' and step=='armed':
                job.stage()
                seed=job.seed()
                job.start()
                proof=job.wait_for_fresh_proof(seed['generation'],timeout=55)
                need(proof.get('verified') is True and proof.get('tls_ok')==2 and
                     all(proof.get(k) is True for k in ('same_endpoint','renewed','same_instance','loopback_verified')),
                     'fresh-same-node-evidence-missing')
                job.ready()
                step='serving'
                send_line({'seed_proof':node.safe_proof_detail(seed.get('seed_proof')), 'background_proof':proof})
            elif request==b'PROFILE\n' and step=='serving':
                change=profile.ResidentProfile(PROJECT,row['port'],timeout=420,token=row['token'])
                change.__enter__()
                change.check()
                step='pending'
                send_line({'effective':True})
            elif request==b'PREPARE\n' and step=='pending':
                change.check()
                job.commit()
                change.commit()
                change.__exit__(None,None,None)
                change=None
                step='prepared'
                send_line({'prepared':True})
            else:
                raise RuntimeError('invalid-local-participant-transition')
    except Exception as exc:
        # Notify the controller promptly. Its finally sends FINISH; do not
        # retract a participant while a durable global COMMIT could be in flight.
        try:
            tag=str(exc)
            response={'error':tag if re.fullmatch(r'[A-Za-z0-9-]{1,100}',tag) else type(exc).__name__}
            if isinstance(exc,node.NodeProofError):
                response['node_proof_failure']=dict(node.safe_proof_detail(exc.diagnostic),operation=exc.operation)
            send_line(response)
        except OSError:
            pass
        while decision(row)=='pending' and time.monotonic()<limit and time.time()<wall:
            time.sleep(.2)
        if decision(row)=='commit' and step=='prepared':
            save(row,'enabled')
            return 0
    if change:
        try:
            change.__exit__(None,None,None)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            # Its worker may already have recovered both values before raising.
            # The canonical CAS readback below decides whether removal is safe.
            pass
    try:
        restore_profile(row,allow_untouched=step in ('armed','serving'))
        job.cleanup()
        save(row,'restored')
    except BaseException:
        save(row,'recovery-needed')
        raise
    return 0



class ParticipantProofError(RuntimeError):
    def __init__(self,tag,detail):
        super().__init__('local-participant: '+tag)
        self.diagnostic=dict(node.safe_proof_detail(detail),operation=detail['operation'])


def read_response(proc,timeout):
    stream=proc.stdout
    need(select.select([stream],[],[],timeout)[0],'local-participant-deadline')
    raw=stream.readline(4097)
    need(raw.endswith(b'\n') and len(raw)<4097,'local-participant-lost')
    data=json.loads(raw)
    if 'error' in data:
        tag=data['error']
        if not isinstance(tag,str) or not re.fullmatch('[A-Za-z0-9-]{1,100}',tag):
            tag='unavailable'
        detail=data.get('node_proof_failure')
        if isinstance(detail,dict) and detail.get('operation') in ('seed','background'):
            raise ParticipantProofError(tag,detail)
        raise RuntimeError('local-participant: '+tag)
    return data


class Participant:
    def __init__(self, row):
        self.child = subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--watch',
                                      row['nonce'],row['token'],str(row['port'])],cwd='/',
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     start_new_session=True,bufsize=0,close_fds=True)

    def reply(self,timeout):
        return read_response(self.child,timeout)

    def call(self,command,timeout):
        self.child.stdin.write(command.encode()+b'\n')
        return self.reply(timeout)

    def join(self):
        self.child.stdin.close()
        try:
            need(self.child.wait(timeout=72)==0,'user-restoration-not-confirmed')
        finally:
            self.child.stdout.close()


def record(nonce,token,port):
    return dict(version=1,nonce=nonce,token=token,port=port,phase='armed')


def same_profile(baseline, candidate):
    changed=dict(baseline,profile_digest=candidate['profile_digest'],profile_rows=baseline['profile_rows']+1)
    return candidate==changed and baseline['profile_digest']!=candidate['profile_digest']


def cold_probe(window,baseline,peers,ep,job,guard_token,started):
    candidate=ep.snapshot()
    need(same_profile(baseline,candidate), 'unexpected-profile-or-path-change')
    current=profile.status(PROJECT)
    need(current.get('token')==job.token and current.get('effective') and current['phase']=='pending',
         'unrecognized-pending-profile')
    window.evidence['protected_connectivity']={}
    before={}
    def before_stop():
        before.update(job.ready())
        need(before['remaining_s']>80 and window.runtime()['runtime_token']==guard_token,
             'guard-or-current-node-proof-changed')
    result=w.measure_vpn_trace(window,candidate,peers,started,ep,bounce='route-bounce-'+job.token,
        before_reconnect=before_stop,check_wifi_dns=True,repair_guard_token=guard_token)
    after=job.status()['metrics']
    counts=module('resident_node_trial').count_delta(before,after)
    window.evidence['node_resolver']={'counts':{'fault':counts}}
    checks=w.dns_reconnect_checks(window.evidence,'resident-node-trial')
    checks.pop('original_profile_restored')
    observed=window.evidence['outer_tcp'].get('after',{})
    checks['original_peer_data_after_reconnect']=all(observed.get(k,0)>0 for k in ('in-data','out-data'))
    checks['same_pending_profile']=profile.status(PROJECT)==current
    need(result.get('reconnect_passed') and all(checks.values()),'protected-cold-reconnect-failed')
    return candidate,checks


def login_generation():
    proc=subprocess.run([sys.executable,'-I','-B',str(HERE/'recovery.py'),'--user-context'],
                        capture_output=True,text=True,stdin=subprocess.DEVNULL,timeout=12)
    value=proc.stdout.strip()
    need(proc.returncode==0 and re.fullmatch('[a-f0-9]{64}',value),'login-network-generation-unavailable')
    return value


def fresh_sample(live, guard_token, generation, since, now):
    sample=live.get('sample',{})
    return bool(live.get('runtime_token')==guard_token and sample.get('state')=='healthy'
        and type(sample.get('seq')) is int and sample['seq']>0
        and type(sample.get('monitor_pid')) is int and sample['monitor_pid']>1
        and sample.get('generation')==generation and re.fullmatch('[a-f0-9]{64}',sample.get('guard') or '')
        and all(type(sample.get(k)) in (float,int) for k in ('start','end'))
        and since<=sample['start']<=sample['end']<=now and now-sample['end']<=35)


class CurrentMonitor:
    def __init__(self,window,guard_token,since):
        self.window,self.guard_token,self.since=window,guard_token,since
        self.first=None
        self.triggered=False

    def __call__(self,label):
        history=self.window.evidence.setdefault('warm_monitor_preflight',{}).setdefault(label,[])
        end=time.monotonic()+53
        last_poke=-100.
        # The root returns the actual installed daemon's observation, independent of its
        # historical last_healthy ledger. Reject pre-bounce samples and changed paths.
        while time.monotonic()<end:
            generation=login_generation()
            live=self.window.runtime()
            sample=live.get('sample',{})
            now=time.time()
            good=fresh_sample(live,self.guard_token,generation,self.since,now)
            row={k:sample.get(k) for k in ('seq','state','reason','source','start','end','monitor_pid')}
            row.update(runtime_matches=live.get('runtime_token')==self.guard_token,
                       generation_matches=sample.get('generation')==generation,
                       sampled_after_reconnect=(sample.get('start') or 0)>=self.since,eligible=good)
            if not history or history[-1]!=row:
                history.append(row)
            last=self.first
            if good and last:
                need(live['pid']==last['pid'] and all(sample[k]==last['sample'][k]
                     for k in ('monitor_pid','guard','generation')),'protected-path-changed-before-fault')
            # A read-only requested sample is rate limited in the monitor. Leave room
            # for the next loss probe to start immediately inside its 30-second window.
            settled=(label!='before_fault' or not self.triggered or (good and now-sample['end']>10.3))
            if good and settled and generation==login_generation():
                if self.first is None:
                    self.first=live
                return live
            if not good and time.monotonic()-last_poke>=13:
                self.window.poke()
                self.triggered=True
                last_poke=time.monotonic()
            time.sleep(.5)
        raise RuntimeError('后台未在重连后的当前网络路径给出新鲜健康样本，未启动热故障。')


def registered_proof(window,row,job,candidate,peers,ep,verify,output):
    manager=module('resident_manage')
    output.update(attempts=[],component_reads=[],verified=False)
    initial=window.status()
    wall=initial['until']
    mono=time.monotonic()+max(0,wall-time.time())

    def remaining():
        return min(wall-time.time(),mono-time.monotonic())

    def current():
        # Ordinary-user state is legitimately armed until the independent root
        # commit. Check its actual components with the production status predicate.
        checks={'at':time.time()}
        output['component_reads'].append(checks)
        owner=identity()
        checks['user_participant']=bool(owner and owner['phase']=='armed' and
            (owner['token'],owner['port'],owner['nonce'])==(row['token'],row['port'],row['nonce']) and
            decision(row)=='pending')
        if not checks['user_participant']:
            return None
        root_state=window.status()
        checks['root_registration_pending']=(root_state['phase']=='registered' and
            root_state.get('node_token')==row['token'] and root_state.get('persistent_guard_registered') is True
            and root_state.get('committed') is not True)
        if not checks['root_registration_pending']:
            return None
        pf=w.root('registered-runtime',window.nonce)
        checks['same_effective_root_guard']=(pf==dict(registered=True,effective=True,same_instance=True))
        if not checks['same_effective_root_guard']:
            return None
        info=job.status()
        ready=job.ready(timeout=5)
        metrics=info.get('metrics') or {}
        checks['profile_and_launch_agent']=manager.components_match(owner,('enabled',True),info)
        checks['same_local_resolver']=bool(metrics.get('ready') and metrics.get('remaining_s',0)>0 and
            metrics.get('instance') and info.get('pid')==ready.get('pid') and
            metrics['instance']==ready.get('instance'))
        if not all(checks[k] for k in ('profile_and_launch_agent','same_local_resolver')):
            return None
        config,actual_peers=verify.ready(ep)
        enrolled=manager.enrolled_path(job)
        network=manager.network_path()
        checks['expected_snapshot_and_peer']=config==candidate and set(actual_peers)==set(peers)
        checks['matches_real_enrollment']=bool(enrolled)
        checks['same_tunnel_proxy_verified']=bool(network)
        if not all(checks[k] for k in ('expected_snapshot_and_peer','matches_real_enrollment','same_tunnel_proxy_verified')):
            return None
        # registered-runtime has just verified that the root instance is still
        # exactly the one which proved loss and recovery. Only a digest is saved.
        stamp=manager.path_stamp(owner,info,root_state['loss']['runtime_token'],enrolled,network)
        checks['path_stamp']=stamp
        return stamp

    result=manager.confirm_live(current,output['attempts'],remaining=remaining)
    output.update(root={'registered':True,'effective':True,'same_instance':True},profile=True,
                  launch_agent=True,https=result,path_stamp=output['component_reads'][-1]['path_stamp'],
                  verified_at=time.time(),verified=True)
    return output


def run(report,commit):
    report['accepted']=False
    verify,ep=w.mod('verify'),w.mod('endpoint')
    baseline,peers=verify.ready(ep)
    need(identity() is None,'unfinished-local-participant')
    report['canaries']=w.canaries()
    w.verify_trace_rollback(report.setdefault('connectivity',{}),verify,ep,label='initial_control',expected_peers=peers)
    snapshot,latest=verify.ready(ep)
    need(snapshot==baseline and set(latest)==set(peers),'baseline-changed')
    window=w.Window('apply',os.getpid(),peers)
    row=record(window.nonce,secrets.token_hex(16),49152+secrets.randbelow(16384))
    operator=None
    registered=False
    job=node.NodeLaunch(row['token'],row['port'])
    try:
        window.command('bind-'+('keep' if commit else 'try')+'-'+row['token'])
        operator=Participant(row)
        need(operator.reply(10)=={'armed':True},'user-watchdog-not-armed')
        report['watchdogs_armed']=True
        # Arm both local rollback processes first. The login user now seeds and
        # proves its own LaunchAgent on the original path, before ANY PF change.
        armed=window.status()
        need(armed.get('phase')=='armed' and armed.get('mutated') is False,'registration-baseline-not-armed')
        report['node_registration_before_pf']={'entered':True,'proved':False}
        report.update(operator.call('STAGE',155))
        armed=window.status()
        current,current_peers=verify.ready(ep)
        need(armed.get('phase')=='armed' and armed.get('mutated') is False and
             current==baseline and set(current_peers)==set(peers),'原路径或 PF 状态在登记期间发生变化。')
        report['node_registration_before_pf'].update(proved=True,original_path_confirmed=True)
        window.command('pf-only')
        started=time.time()
        window.command('guard')
        guard_token=w.wait_for_guard_runtime(window)
        need(operator.call('PROFILE',50).get('effective'),'ordinary-user-profile-staging-failed')
        candidate,checks=cold_probe(window,baseline,peers,ep,job,guard_token,started)
        report['cold_checks']=checks
        report['cold_trace']=dict(window.evidence)
        window.evidence={'protected_connectivity':{}}
        current=CurrentMonitor(window,guard_token,time.time())
        try:
            hot=w.measure(window,candidate,peers,guarded_since=started,current_monitor=current)
        finally:
            # Include pre-fault snapshots and any measured fault/recovery even if
            # the kernel watchdog declines a transition or the window times out.
            report['warm_trace']=dict(window.evidence)
        report['warm_checks']=hot
        required=('protected_trial_passed','candidate_runtime_verified','monitor_observed_loss',
                  'monitor_observed_recovery','policy_verified')
        need(all(hot.get(k) is True for k in required) and hot.get('kernel_dropped')==0
             and hot.get('observed_plain_names')==0,'protected-hot-outage-failed')
        need(operator.call('PREPARE',30)=={'prepared':True},'ordinary-user-registration-failed')
        evidence=dict(nonce=window.nonce,cold=checks,hot=hot,background=report['background_proof'],
                      bundle=w.asset_hashes(),candidate=candidate)
        proof=hashlib.sha256(json.dumps(evidence,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
        window.command('register-'+proof)
        # Bind the evidence dict before any readback so failed rounds survive
        # rollback and can be diagnosed without disclosing network identifiers.
        registered_proof(window,row,job,candidate,peers,ep,verify,report.setdefault('registered_readback',{}))
        registered=True
        if commit:
            window.commit(evidence)
    except ParticipantProofError as exc:
        report['node_proof_failure']=exc.diagnostic
        raise
    finally:
        try:
            receipt=window.end()
            report['root_transaction']=receipt
        finally:
            if operator:
                operator.join()
    if commit:
        owner=identity()
        need(owner and owner['token']==row['token'] and owner['phase']=='enabled' and receipt.get('phase')=='applied'
             and receipt.get('committed') and decision(row)=='commit','persistent-commit-incomplete')
    else:
        need(receipt.get('phase')=='restored' and receipt.get('reason')=='requested-finish' and
             all(receipt.get(k) is True for k in ('restored','route_profile_restored','route_original_reloaded',
                                                  'route_https_healthy','pf_returned_disabled')),
             'rehearsal-root-rollback-unconfirmed')
        local=job.status()
        restored=profile.status(PROJECT)
        need(identity() is None and restored.get('token')==row['token'] and restored['phase']=='restored' and
             restored['source']==restored['compiled']=='original' and restored['restored_receipt'] and
             not any(local[k] for k in ('registered','staged','loaded')), 'rehearsal-user-rollback-unconfirmed')
        w.verify_trace_rollback(report['connectivity'],verify,ep,label='after_rehearsal',expected_peers=peers)
        need(ep.snapshot()==baseline,'rehearsal-baseline-mismatch')
    result=dict(accepted=registered,registered_verified=registered,restored_disabled=not commit,
                profile_restored=not commit,token=row['token'],port=row['port'])
    report.update(result)
    return result


def enable(report):
    return run(report,True)


def rehearsal(report):
    return run(report,False)


def vpn():
    reply=subprocess.run(['/usr/sbin/scutil','--nc','status','Shadowrocket'],capture_output=True,
                         timeout=4,text=True,check=True)
    value=reply.stdout.splitlines()[0]
    need(value in ('Connected','Connecting','Disconnected','Disconnecting','Invalid'),'unrecognized-vpn-state')
    return value


SYSTEM_LABEL = 'local.wifi-dns-guard'
SYSTEM_PLIST = Path('/Library/LaunchDaemons') / (SYSTEM_LABEL + '.plist')
SYSTEM_RUNTIME = Path('/private/var/db') / SYSTEM_LABEL
SYSTEM_LOCK = SYSTEM_RUNTIME.parent / ('.'+SYSTEM_LABEL+'.management-lock')


def root_stopped():
    # The shell retains its system lock through error rollback. The login user
    # never interprets an in-flight unlink or temporary bootout as success.
    if any(os.path.lexists(path) for path in (SYSTEM_LOCK,SYSTEM_PLIST,SYSTEM_RUNTIME)):
        return False
    check=subprocess.run(['/bin/launchctl','print','system/'+SYSTEM_LABEL],capture_output=True,timeout=4)
    return check.returncode==113 and not os.path.lexists(SYSTEM_LOCK)


def reap_owned_terminal(row):
    state=w.root('status','current')
    if state['phase']=='absent':
        return
    need(state['phase'] in ('restored','applied'),'本地看门狗仍在收尾，请稍后重试。')
    own=w.root('status',row['nonce'])  # root validates the nonce before exposing this record.
    need(own['phase']==state['phase'] and own.get('node_token')==row['token'],
         '拒绝清理其他保护事务。')
    w.root('reap',row['nonce'])


def vpn_action(verb):
    return subprocess.run(['/usr/sbin/scutil','--nc',verb,'Shadowrocket'],
                          capture_output=True,timeout=8,check=False).returncode==0


def stop_old_tunnel():
    current=vpn()
    if current in ('Connected','Connecting'):
        need(vpn_action('stop'),'停用原有隧道未获确认，已保留本机解析器供重试。')
    deadline=time.monotonic()+12
    while current not in ('Disconnected','Invalid') and time.monotonic()<deadline:
        time.sleep(.3)
        current=vpn()
    need(current in ('Disconnected','Invalid'),'未能确认旧隧道已停止，已保留本机解析器供重试。')


def complete_disable(row):
    job=node.NodeLaunch(row['token'],row['port'])
    restore_profile(row,allow_untouched=decision(row)=='abort')
    stop_old_tunnel()
    job.cleanup()
    result=job.status()
    need(not any(result[k] for k in ('registered','staged','loaded')),'local-resolver-removal-incomplete')
    save(row,'restored')
    # An expired subscription or an unavailable service must not prevent
    # the user from switching providers after disabling local filtering.
    waiting=False
    network='unknown'
    try:
        if row['resume_vpn']:
            waiting=not vpn_action('start')
        network=vpn()
        waiting=waiting or (row['resume_vpn'] and network not in ('Connected','Connecting'))
    except (OSError,RuntimeError,subprocess.SubprocessError):
        waiting=row['resume_vpn']
    return dict(disabled=True,profile_restored=True,network=network,reload_pending=waiting)


def disable_worker(row):
    # Non-networked child is armed before the management shell touches PF.
    # Parent loss only closes its control pipe. Existing root status then
    # decides if the exact login-user profile/job must be cleaned up.
    os.umask(0o077)
    for sig in (signal.SIGHUP,signal.SIGINT):
        signal.signal(sig,signal.SIG_IGN)
    lock=os.open(JOURNAL/'disable.lock',os.O_CREAT|os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW,0o600)
    try:
        profile._regular(JOURNAL/'disable.lock')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        previous=identity()
        need(previous and previous['token']==row['token'] and previous['nonce']==row['nonce'],
             'disable-participant-changed')
        # Explicitly preserve the first user's intent across retries. A down
        # VPN is left down, including a retry after a stopped original tunnel.
        row['resume_vpn']=previous.get('resume_vpn',True) and vpn() in ('Connected','Connecting')
        save(row,'disabling')
        try:
            send_line({'armed':True})
        except BrokenPipeError:
            pass
        end=time.monotonic()+170
        while not root_stopped():
            # A definitive PF failure leaves a committed root guard and its
            # live profile untouched. Parent death has no such status, so
            # keep watching until the privileged operation settles locally.
            if select.select([sys.stdin.buffer],[],[],.3)[0]:
                message=sys.stdin.buffer.readline(64)
                if message==b'PF-FAILED\n' and not os.path.lexists(SYSTEM_LOCK):
                    if not root_stopped():
                        save(previous,previous['phase'])
                        return 1
                if not message:
                    time.sleep(.2)
            if time.monotonic()>=end:
                save(row,'recovery-needed')
                return 1
        try:
            answer=complete_disable(row)
        except BaseException:
            save(row,'recovery-needed')
            raise
        try:
            send_line(answer)
        except BrokenPipeError:
            pass
        return 0
    finally:
        os.close(lock)


def disable(report,action='disable'):
    need(action in ('disable','uninstall'),'invalid-maintenance-operation')
    row=identity()
    need(row and row['phase'] in ('enabled','disabling','recovery-needed','armed'),'missing-owned-protection')
    reap_owned_terminal(row)
    if row['phase']=='armed':
        need(decision(row) in ('abort','commit'),'protected-transaction-still-running')
    proc=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--manual-stop',
                           row['nonce'],row['token'],str(row['port'])],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,start_new_session=True,bufsize=0,close_fds=True)
    try:
        need(read_response(proc,12)=={'armed':True},'停用看门狗尚未就绪。')
        try:
            module('manage').local_command(action,report)
        except BaseException:
            try:
                proc.stdin.write(b'PF-FAILED\n')
            except OSError:
                pass
            raise
        answer=read_response(proc,90)
        need(answer.get('disabled') and answer.get('profile_restored'),'local-disable-not-confirmed')
        report['原VPN重新连接待处理']=answer['reload_pending']
        report['停用后VPN状态']=answer['network']
        need(proc.wait(timeout=5)==0,'停用子进程未完成收尾。')
        return answer
    finally:
        proc.stdin.close()
        proc.stdout.close()

if __name__=='__main__' and len(sys.argv)==5 and sys.argv[1] in ('--watch','--manual-stop'):
    try:
        worker=user_worker if sys.argv[1]=='--watch' else disable_worker
        sys.exit(worker(record(sys.argv[2],sys.argv[3],int(sys.argv[4]))))
    except Exception:
        sys.exit(1)
