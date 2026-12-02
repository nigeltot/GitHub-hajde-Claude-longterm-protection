"""Run a temporary, rollback-only Mac DNS trial from the owner's local Terminal."""
import concurrent.futures
from contextlib import ExitStack
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import re
from datetime import datetime

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
ROOT_SHA = '4725c38f0b83510f9f9fd901e6f6258313babe3f033cc85531b6a130b7454532'
VERIFY_ROOT = ("import hashlib,sys; _sz=int.from_bytes(sys.stdin.buffer.read(4),'big'); assert 0<_sz<100000; PAYLOAD=sys.stdin.buffer.read(_sz); "
               "assert hashlib.sha256(PAYLOAD).hexdigest()=='"+ROOT_SHA+"'; "
               "exec(compile(PAYLOAD,'<reviewed-trial-watchdog>','exec'))")


def mod(name, folder=PROJECT):
    spec=importlib.util.spec_from_file_location(name,folder/(name+'.py'))
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def root(*args):
    payload=(HERE/'trial_root.py').read_bytes()
    if hashlib.sha256(payload).hexdigest()!=ROOT_SHA:
        raise RuntimeError('独立回滚程序校验失败。')
    packet=len(payload).to_bytes(4,'big')+payload
    if args[:1]==('prepare',):
        encoded=args[-1].encode()
        packet+=len(encoded).to_bytes(4,'big')+encoded
        args=args[:-1]
    if args[:1]==('prepare',) and args[1] in ('trial','apply','route-repair-trial'):
        for n in ('service.sh','rules.pf','local.wifi-dns-guard.plist','connectivity.py','recovery.py'):
            b=(HERE/n).read_bytes()
            packet+=len(b).to_bytes(4,'big')+b
    p=subprocess.run(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH=/usr/bin:/bin:/usr/sbin:/sbin',
        'LC_ALL=C','/usr/bin/python3','-I','-B','-c',VERIFY_ROOT,*args],
        input=packet,capture_output=True,timeout=35)
    if p.returncode:
        # Only fixed helper diagnostic codes are exposed.
        reason=p.stderr.decode(errors='replace').strip().splitlines()
        raise RuntimeError('看门狗未确认操作：'+(reason[-1][:140] if reason else str(p.returncode)))
    return json.loads(p.stdout) if p.stdout.strip() else {}


def need(condition,message):
    if not condition:
        raise RuntimeError(message)


class Window:
    def __init__(self, mode, pid, peers=()):
        self.mode=mode
        self.nonce=secrets.token_hex(6)
        self.started=False
        self.evidence={}
        self.commit_requested=False
        root('prepare',mode,self.nonce,str(pid),json.dumps([[str(src),str(dst),int(port)] for src,dst,port in peers],separators=(',',':')))
        self.started=True
        self.wait(lambda state:state['phase']=='armed',10)

    def status(self):
        return root('status',self.nonce)

    def wait(self, predicate, seconds):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            state=self.status()
            if predicate(state):
                return state
            if state['phase']=='restored':
                raise RuntimeError('看门狗已提前撤回：'+state['reason'])
            time.sleep(.25)
        raise RuntimeError('在本地截止时间内未收到看门狗回执。')

    def command(self, action):
        req=root(action,self.nonce)
        return self.wait(lambda s:s.get('ack')==req['seq'],
                         28 if action in ('wifi-bounce','vpn-bounce') or action.startswith('route-bounce-') else 9)

    def runtime(self):
        return root('runtime',self.nonce)

    def poke(self):
        return root('poke',self.nonce)

    def counters(self):
        return root('counters',self.nonce)

    def commit(self, evidence):
        need(self.mode=='apply','仅显式启用可以提交。')
        raw=json.dumps(evidence,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
        proof=hashlib.sha256(raw).hexdigest()
        root('commit-'+proof,self.nonce)
        self.commit_requested=True
        receipt=self.wait(lambda s:s['phase']=='applied',30)
        need(receipt.get('proof_sha256')==proof and receipt.get('committed') is True,
             '持久启用回执与本轮证据不匹配。')

    def end(self):
        terminal=('applied','restored')
        s=self.status()
        if s['phase'] not in terminal+('rolling-back','committed') and not self.commit_requested:
            root('finish',self.nonce)
        self.wait(lambda s:s['phase'] in terminal,180 if self.mode in ('route-repair-trial','apply') else 60)
        return root('reap',self.nonce)


def canaries():
    # All three launchd jobs are inert. Kill a disposable owner and a disposable watchdog;
    # permanent DNS filtering, VPN, DNS configuration and system PF are never touched here.
    results={}
    previous=root('status','current')
    if previous['phase'] in ('restored','applied'):
        root('reap','current')
    elif previous['phase']!='absent':
        raise RuntimeError('已有活动试验或待核对事务。先用 --status 检查。')
    for mode,expected in [('canary-timeout','hard-timeout'),('canary-owner','owner-exited'),
                          ('canary-worker','watchdog-restarted')]:
        child=subprocess.Popen(['/bin/sleep','40']) if mode=='canary-owner' else None
        window=None
        try:
            window=Window(mode,child.pid if child else os.getpid())
            if child:
                child.kill();child.wait(timeout=3)
            if mode=='canary-worker':
                root('kill-canary',window.nonce)
            row=window.wait(lambda s:s['phase']=='restored',32)
            need(row.get('reason')==expected and not row['mutated'], '无网络修改的回滚演习未通过。')
            results[mode]=row['reason']
        finally:
            if child and child.poll() is None:
                child.terminate();child.wait(timeout=3)
            if window:
                window.end()
    return results


def connectivity(topology=False, *, healthy_control=False):
    # Hard timeout wraps DNS lookup, TLS negotiation and the independent CFNetwork proxy probe.
    args=[sys.executable,'-I','-B',str(HERE/'connectivity.py')]
    if topology:
        args.append('--topology')
    elif healthy_control:
        args.append('--healthy')
    try:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=52 if healthy_control else 25)
        data=json.loads(p.stdout)
        output={k:data[k] for k in ('wifi_if','tunnel_if','proxy_mode','reason','state') if k in data}
        output['checks']=[]
        for check in data.get('checks',[]):
            row={k:check.get(k) for k in ('system_dns','named_https','proxy_https','fixed_https')}
            if check.get('target') in ('one.one.one.one','dns.google'):
                row['target']=check['target']
            for kind in ('fixed','named','proxied'):
                details=check.get(kind) or {}
                row[kind]={k:v for k,v in details.items() if k in ('rc','http','connect_http','verify_rc')
                           and (v is None or type(v) is int)}
                timings=details.get('timings_ms')
                if isinstance(timings,dict):
                    values={k:v for k,v in timings.items() if
                        k in ('namelookup','connect','appconnect','starttransfer','total') and type(v) is int and 0<=v<=60000}
                    if values:
                        row[kind]['timings_ms']=values
            output['checks'].append(row)
        return output
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return {'state':'unsupported','reason':'probe-unavailable'}


def require_healthy(label, histories):
    samples=histories[label+'_attempts']=[]
    for i in range(3):
        if i:
            time.sleep(1)
        row=connectivity()
        samples.append(row)
        histories[label]=row
        if row['state']=='healthy':
            return row
        if row['state']=='unsupported':
            break
    raise RuntimeError(label+'：未取得一次完整的实际 DNS/HTTPS/系统代理成功对照。')


def phase(verify, label):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        net=pool.submit(connectivity)
        result=verify.probe(label)
        return result,net.result()


def asset_hashes():
    return {n:hashlib.sha256((HERE/n).read_bytes()).hexdigest()
            for n in ('service.sh','rules.pf','local.wifi-dns-guard.plist','connectivity.py','recovery.py')}


RECONNECT_MODES = {'--wifi-recheck':'wifi-bounce', '--vpn-recheck':'vpn-bounce', '--sleep-recheck':'sleep',
                   '--vpn-trace':'vpn-bounce','--route-repair-trial':'route-repair-trial',
                   '--dns-drop-trace':'dns-drop-trace','--node-resolver-trial':'node-resolver-trial',
                   '--node-resolver53-trial':'node-resolver53-trial','--resident-node-trial':'resident-node-trial'}
NODE_TRIALS = {'node-resolver-trial','node-resolver53-trial','resident-node-trial'}
PROFILE_TRIALS = {'--route-repair-trial','--dns-drop-trace',*('--'+mode for mode in NODE_TRIALS)}


def run_trial(callback, report=None, *, apply=False):
    """Ordinary-user probes; rollback is unconditional except after an explicit apply commit."""
    report={} if report is None else report
    verify,ep=mod('verify'),mod('endpoint')
    route_trial=report.get('mode') in PROFILE_TRIALS
    strict_trace=route_trial or report.get('mode')=='--vpn-trace'
    verify.check_user_apps()
    canonical=[f'block drop out quick on en0 {family} proto {proto} from any to any port = 53 label "cxwifi53{family[-1] if family.endswith("6") else "4"}{proto[0]}"'
               for family in ('inet','inet6') for proto in ('udp','tcp')]
    need((HERE/'rules.pf').read_text().splitlines()==canonical,'临时规则模板与本地长期保护不一致。')
    baseline,peers=verify.ready(ep)
    # Input stays local; only hashed settings and public outcomes enter the saved report.
    report.update(baseline=baseline,restored_disabled=None,accepted=False,phase='no-network-mutation',
                  test_pf_mutated=False,candidate_bundle=asset_hashes(),
                  rules_sha256=hashlib.sha256((HERE/'rules.pf').read_bytes()).hexdigest(),
                  connectivity_sha256=hashlib.sha256((HERE/'connectivity.py').read_bytes()).hexdigest())
    report['canaries']=canaries()
    histories=report.setdefault('connectivity',{})
    try:
        if not strict_trace:
            require_healthy('before_trial',histories)
        current,current_peers=verify.ready(ep)
        need(current==baseline and set(current_peers)==set(peers),'网络在布防前改变。')
        window=Window('route-repair-trial' if route_trial else 'apply' if apply else 'trial',os.getpid(),peers)
        report['phase']='watchdog-armed'
        try:
            measurements=callback(window,baseline,peers)
            report.update(measurements)
            if apply:
                required=('protected_trial_passed','candidate_runtime_verified','monitor_observed_loss',
                          'monitor_observed_recovery','policy_verified')
                need(all(measurements.get(k) is True for k in required) and
                     measurements.get('observed_plain_names')==0 and measurements.get('kernel_dropped')==0,
                     '本轮候选运行、抓包或故障证据缺项，未提交长期保护。')
                verify.check_user_apps()
                health=require_healthy('before_commit',histories)
                snapshot,latest_peers=verify.ready(ep)
                need(snapshot==baseline and set(latest_peers)==set(peers) and
                     report['candidate_bundle']==asset_hashes(),'提交前网络基线、代理上游或候选版改变。')
                proof={'measurements':measurements,'active_connectivity':health,'baseline':snapshot,
                       'bundle':report['candidate_bundle'],'nonce':window.nonce}
                report['commit_evidence']=proof
                window.commit(proof)
        finally:
            report.update(window.evidence)
            receipt=window.end()
            report['transaction']=receipt
            if route_trial and receipt.get('route_original_reloaded') and report.get('corrected_route_window_end'):
                report['original_route_logs_after_restore']=mod('route_trace',HERE).collect_route_logs(
                    report['corrected_route_window_end'],time.time())
            report['test_pf_mutated']=bool(receipt.get('mutated'))
            report['phase']=receipt['phase']
            if receipt['phase']=='applied':
                report['accepted']=bool(apply and receipt.get('committed') and
                                        receipt.get('persistent_guard_registered'))
                report['restored_disabled']=False
            else:
                report['rollback']=receipt
                report['restored_disabled']=bool(receipt.get('restored'))
    finally:
        # Network is probed after confirmed rollback only; a failed rollback is surfaced as such.
        if report['restored_disabled']:
            verify.check_user_apps()
            if strict_trace:
                # Only compare the original live socket and macOS route after
                # rollback. The trace sends no DNS query outside its guard.
                final=verify_trace_rollback(histories, verify, ep)
            elif report.get('mode') in RECONNECT_MODES:
                final=wait_for_reconnected('after_rollback',histories,45)
            else:
                final=require_healthy('after_rollback',histories)
            report['baseline_unchanged']=baseline==ep.snapshot()
            report['accepted']=bool(not apply and report.get('protected_trial_passed') and report['baseline_unchanged']
                                     and final['state']=='healthy' and report.get('candidate_runtime_verified')
                                     and report.get('monitor_observed_loss') and report.get('monitor_observed_recovery')
                                     and report.get('policy_verified') and report['rollback'].get('reason')=='requested-finish'
                                     and report['candidate_bundle']==asset_hashes())
            if report.get('mode') in RECONNECT_MODES:
                report['accepted']=bool(report.get('reconnect_passed') and report['baseline_unchanged']
                                         and final['state']=='healthy'
                                         and report['rollback'].get('reason')=='requested-finish')
                if route_trial:
                    report['accepted']=report['accepted'] and all(report['rollback'].get(key) is True for key in
                        ('route_profile_restored','route_original_reloaded','route_https_healthy','pf_returned_disabled'))
    return report


def wait_for_resident(window, started, on_active):
    # Allow a scheduled follow-up after one preflight failure. The watchdog
    # owns the absolute expiry and the separate 30-second fault cutoff.
    deadline = time.monotonic() + 55
    last_failure = None
    started_foreground = False
    while time.monotonic() < deadline:
        need(window.status()['phase'] == 'guard', '独立回滚任务已提前撤回。')
        try:
            runtime = window.runtime()
        except RuntimeError as exc:
            last_failure = exc
            time.sleep(.5)
            continue
        if not started_foreground:
            on_active()
            started_foreground = True
        ledger = runtime.get('health', {})
        sample = runtime.get('sample', {})
        window.evidence['monitor_startup'] = {
            'state': sample.get('state'),
            'reason': sample.get('reason'),
            'outcome': ledger.get('outcome'),
            'sequence': sample.get('seq'),
        }
        if (ledger.get('outcome') in ('healthy', 'recovery-observed')
                and (ledger.get('last_healthy') or 0) >= int(started)):
            return runtime
        time.sleep(.5)
    raise RuntimeError('临时候选服务、PF 或该进程本轮的健康记录未就绪。') from last_failure


def only_frontend_timeouts(row):
    if (row.get('state')!='unreachable' or row.get('proxy_mode')!='loopback-connect'
            or len(row.get('checks',[]))!=2):
        return False
    failures=[]
    for site in row['checks']:
        if site.get('system_dns') is not True:
            return False
        for field,detail in [('fixed_https','fixed'),('named_https','named'),('proxy_https','proxied')]:
            if site.get(field) is not True:
                failures.append(site.get(field) is False and site.get(detail,{}).get('rc')==28)
    return bool(failures) and all(failures)


def only_pinned_timeouts(batch):
    pages=batch.get('https',[])
    if len(pages)!=2:
        return False
    timed_out=False
    for page in pages:
        if not all(page.get(k) is True for k in ('attempted','pinned','route_via_shadowrocket')):
            return False
        if page.get('pin_ok') and page.get('rc')==0 and str(page.get('http','')).startswith(('2','3')):
            continue
        if page.get('rc')!=28 or page.get('http')!='000':
            return False
        timed_out=True
    return timed_out


def serial_preflight(window,work,observe,verify,ep,v,ac,physical,baseline,peers,same_guard):
    # Each retry has its OWN completed healthy capture; the last successful
    # capture stays open continuously across the subsequent outage and recovery.
    history=window.evidence.setdefault('warm_preflight_attempts',[])
    for attempt in (1,2,3):
        root_state=window.status()
        remaining=root_state.get('until',0)-time.time()
        need(root_state['phase']=='guard' and remaining>166,'独立看门狗的剩余时间不足以安全开始故障窗口。')
        state,live=verify.ready(ep)
        need(state==baseline and set(live)==set(peers) and same_guard(),'预检重试前原节点或保护身份改变。')
        folder=work/('capture-control-'+str(attempt))
        folder.mkdir(mode=0o700)
        observe.ROOT=folder
        packets=folder/'observations.tsv'
        counts={'wifi53':0}
        def count_line(line):
            header=observe.HEADER.match(line)
            if header and header[2]=='en0':
                counts['wifi53']+=1
            physical.observe(line)
        capture=observe.Capture(packet_filter=physical.filter,line_observer=count_line)
        row={'attempt':attempt,'watchdog_seconds_left':int(remaining)}
        history.append(row)
        keep=False
        try:
            capture.start()
            capture.control('protected-before')
            first=physical.count
            batch=verify.probe('trial-healthy-'+str(attempt),healthy_control=True)
            good,issued,hits=ac.positive_by_phase(v,batch,capture,physical,first,'protected-dns',packets)
            marked=v.hits(batch,v.rows(packets),'en0',batch['start'],time.time())
            direct=batch.get('direct',[])
            forced=(len(direct)==2 and {q.get('protocol') for q in direct}=={'tcp','udp'} and
                    all(q.get('attempted') and q.get('responded') is False for q in direct))
            row['fixed_controls']=[{k:page[k] for k in ('host','rc','http','pin_ok','timings_ms') if k in page}
                                  for page in batch.get('https',[])]
            row.update(pinned_controls_ok=good,eight_tunnel_queries=issued,outer_packets=hits,
                       forced_tcp_udp_blocked=forced,marked_wifi53=marked,wifi53=counts['wifi53'])
            need(issued and hits>0 and forced and not marked and not counts['wifi53'] and not capture.problem
                 and same_guard(),'DNS 隧道、出口抓包或守护身份对照未通过；不模拟掉线。')
            # Complete the independent HTTPS/DNS/proxy suite only after the
            # marker batch (including its pinned TLS probes) has finished.
            net=connectivity(healthy_control=True)
            capture.control('protected-frontend')
            row.update(frontend=net,wifi53=counts['wifi53'])
            need(not counts['wifi53'] and not capture.problem and same_guard(),
                 'HTTPS 对照期间观察到 Wi-Fi 明文流量、抓包失效或拦截变化。')
            if good and net.get('state')=='healthy':
                keep=True
                return capture,packets,counts,batch,net,good,issued,hits
            # Never retry away a missing route, a DNS failure, a certificate
            # failure, or a missing captured positive. A fresh attempt must
            # pass the complete suite under the same PF and peer identity.
            row['retryable_timeout']=bool((good or only_pinned_timeouts(batch)) and
                (net.get('state')=='healthy' or only_frontend_timeouts(net)))
        finally:
            if not keep and capture.process:
                row['capture']=capture.stop()
                row['wifi53']=counts['wifi53']
        need(row.get('retryable_timeout') and attempt<3 and row.get('capture',{}).get('healthy')
             and row['capture'].get('kernel_dropped')==0 and not counts['wifi53'],
             '保护下的预检未通过，或未取得可安全重试的单纯超时证据。')
        time.sleep(1)
    raise RuntimeError('预检重试已结束。')


def monitor_transition(window, anchor, expected, predecessor, since, until, *, repoke=False):
    # The frontend and the publication authority evaluate the SAME root-owned
    # samples. A poke can be coalesced or delivered after a completed transition;
    # it is a wake-up hint, never the temporal anchor for the actual fault.
    validator=mod('trial_root',HERE)
    last_poke=time.monotonic()
    result={'observed':False,'since':since,'anchor_seq':anchor['sample'].get('seq'),
            'wake_requests':1,'last_observations':[]}
    while True:
        live=window.runtime()
        observations=live.get('history') or [live.get('sample',{})]
        result['last_observations']=[{k:r.get(k) for k in ('seq','start','end','state','previous_state',
                                   'source','reason','monitor_pid')} for r in observations[-12:]]
        latest=live.get('sample',{})
        result['same_runtime']=(live.get('pid')==anchor.get('pid') and
            live.get('runtime_token')==anchor.get('runtime_token'))
        result['same_path']=(latest.get('guard')==anchor['sample'].get('guard') and
                              latest.get('generation')==anchor['sample'].get('generation'))
        try:
            accepted=validator.check_sample(live,expected,predecessor,anchor,since)
        except RuntimeError as exc:
            result['last_rejection']=str(exc)[:90]
        else:
            result.update(observed=True,sample=accepted['sample'])
            return result
        now=time.monotonic()
        if now>=until:
            return result
        if repoke and now-last_poke>=15:
            window.poke()
            result['wake_requests']+=1
            last_poke=now
        time.sleep(min(.65,until-now))


def measure(window, baseline, peers, *, guarded_since=None, current_monitor=None):
    verify,ep,observe,v=(mod(n) for n in ('verify','endpoint','observe','verdict'))
    ac=mod('acceptance',HERE)
    modes=window.evidence.setdefault('protected_connectivity',{})
    policy=mod('recovery',HERE)
    ledger={}
    observations=window.evidence.setdefault('policy_steps',[])
    def get_generation():
        p=subprocess.run([sys.executable,'-I','-B',str(HERE/'recovery.py'),'--user-context'],
                         capture_output=True,text=True,stdin=subprocess.DEVNULL,timeout=10)
        require_token=p.stdout.strip()
        need(p.returncode==0 and re.fullmatch('[0-9a-f]{64}',require_token),'无法确认当前保护路径身份。')
        return require_token
    token=None;generation=None
    def evaluate_policy(label, data):
        nonlocal ledger
        issued=[]
        def forbid_refresh():
            issued.append(True)
            return False
        ledger,decision=policy.step(ledger,data,time.time(),token,generation,persist=lambda row:None,
                           verify_context=lambda:(window.runtime()['runtime_token'],get_generation()),refresh=forbid_refresh)
        need(not issued and decision['action']!='refresh','完整上游失效时策略不应刷新系统解析器。')
        observations.append([label,decision['action'],decision['reason']])
    physically=ac.PhysicalControl(peers)
    with tempfile.TemporaryDirectory(prefix='dns-bounded-trial-',dir='/private/tmp') as tmp:
        work=Path(tmp);shutil.copyfile(PROJECT/'probe.py',work/'probe.py')
        verify.HERE=observe.ROOT=work
        verify.record_addresses()
        capture=observe.Capture(packet_filter=physically.filter,line_observer=physically.observe)
        packets=work/'observations.tsv'
        if guarded_since is None:
            window.command('pf-only')
            require_healthy('pf_only',modes)
            protected_started=time.time()
            window.command('guard')
        else:
            need(window.status()['phase']=='guard','现有拦截已失效。')
            protected_started=guarded_since
        # Pair the installed daemon's sample with the foreground CLI on the
        # same protected path. This can distinguish a launch context failure
        # from a problem also present in the login session, before any fault.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            foreground = None

            def probe_foreground():
                nonlocal foreground
                foreground = pool.submit(connectivity)

            try:
                if current_monitor:
                    runtime=current_monitor('after_reconnect')
                else:
                    runtime = wait_for_resident(window, protected_started, probe_foreground)
            finally:
                if foreground is not None:
                    modes['guard_foreground'] = foreground.result()
        token,generation=runtime['runtime_token'],get_generation()
        physical_totals=None
        if current_monitor:
            def same_guard():
                current=window.runtime()
                return (current['runtime_token']==token and current['pid']==runtime['pid']
                        and get_generation()==generation and
                        current['sample'].get('monitor_pid')==runtime['sample']['monitor_pid'])
            capture,packets,physical_totals,healthy,front,good,issued,hits_before=serial_preflight(
                window,work,observe,verify,ep,v,ac,physically,baseline,peers,same_guard)
            modes['protected_before']=front
        else:
            try:
                capture.start()
            except BaseException:
                if capture.process:
                    capture.stop()
                raise
        try:
            if not current_monitor:
                capture.control('protected-before')
                initial=physically.count
                healthy,modes['protected_before']=phase(verify,'trial-healthy')
                capture.control('protected-healthy')
                good,issued,hits_before=ac.positive_by_phase(v,healthy,capture,physically,initial,'normal',packets)
                need(good and issued and hits_before>0 and not v.hits(healthy,v.rows(packets),'en0',healthy['start'],time.time())
                     and modes['protected_before']['state']=='healthy','保护下预检失败；已停止制造故障。')
            evaluate_policy('healthy',modes['protected_before'])
            state,live=verify.ready(ep)
            need(state==baseline and set(live)==set(peers),'上游连接已变化，停止制造故障。')
            if current_monitor:
                checked=current_monitor('before_fault')
                need(checked['runtime_token']==token and checked['pid']==runtime['pid'] and
                     checked['sample']['guard']==runtime['sample']['guard'] and
                     checked['sample']['monitor_pid']==runtime['sample']['monitor_pid'] and
                     checked['sample']['generation']==generation==get_generation(),
                     '故障测试前后台身份或当前网络路径已变。')
                runtime=checked
                need(window.status().get('until',0)-time.time()>131,
                     '独立看门狗剩余时间不足以完成热故障验收。')
            base_count=window.counters()['guard_hits']
            window.evidence['warm_fault_requested_at']=time.time()
            fault_receipt=window.command('fault')
            start=time.time()
            window.evidence['warm_fault_active_at']=start
            # The independent 30 s cutoff covers the bounded 21 s connectivity child and a
            # short ledger readback. Never keep the transport blocked to make a test pass.
            ledger_deadline=time.monotonic()+24
            trigger=window.poke()
            capture.control('fault-window')
            fault,modes['fault']=phase(verify,'trial-fault')
            before_loss=fault_receipt.get('before_loss',runtime)
            loss=monitor_transition(window,before_loss,'unreachable','healthy',
                                    fault_receipt.get('fault_at',start),ledger_deadline)
            window.evidence['monitor_loss']=loss
            fdata=modes['fault']
            forward=fdata.get('checks',[])
            # A global 'unreachable' can conceal a working localhost CONNECT path. Require
            # both real targets on the proxy path to fail, plus the old pinned tunnel checks.
            fault_on_application=(len(forward)==2 and all(c.get('fixed_https') is False for c in forward)
                                and (fdata.get('proxy_mode')=='direct' or
                                     all(c.get('proxy_https') is False for c in forward)))
            window.evidence['fault_on_application_path']=fault_on_application
            counters=window.counters()
            window.evidence['warm_counters_before_recovery']=dict(counters)
            need(window.status()['phase']=='fault','故障探针错过 30 秒上限。')
            end=time.time()
            recovered_state=window.command('recover')
            window.evidence['warm_upstream_restored_at']=time.time()
            need(not recovered_state.get('fault_expired'),'上游阻断已由硬超时撤销。')
            evaluate_policy('fault',modes['fault'])
            restored_at=recovered_state.get('recover_at',time.time())
            recovery_deadline=time.monotonic()+80
            again=window.poke()
            prior=physically.count
            for retry in range(3):
                if current_monitor:
                    need(window.status().get('until',0)-time.time()>69,'剩余期限不足以核验恢复。')
                    back=verify.probe('trial-back-'+str(retry),healthy_control=True)
                    modes['protected_recovery']=connectivity(healthy_control=True)
                    window.evidence.setdefault('warm_recovery_attempts',[]).append(modes['protected_recovery'])
                    capture.control('recovery-attempt')
                    need(physical_totals['wifi53']==0 and not capture.problem and same_guard(),
                         '故障恢复期间出口出现明文流量、抓包失败或保护路径改变。')
                else:
                    back,modes['protected_recovery']=phase(verify,'trial-back-'+str(retry))
                if modes['protected_recovery'].get('state')=='healthy' and v.pinned_ok(back):
                    break
                time.sleep(1)
            capture.control('restored')
            good_back,issued_back,hits_back=ac.positive_by_phase(v,back,capture,physically,prior,'restored-verified',packets)
            fallback=dict(before_loss,sample=loss['sample']) if loss.get('observed') else None
            loss_anchor=recovered_state.get('loss',fallback)
            if loss_anchor:
                time_left=max(0,window.status().get('until',time.time()+90)-time.time()-27)
                until=min(recovery_deadline,time.monotonic()+time_left)
                recovered_watch=monitor_transition(window,loss_anchor,'healthy','unreachable',
                                                  restored_at,until,repoke=True)
            else:
                recovered_watch={'observed':False,'last_rejection':'missing-confirmed-loss'}

            window.evidence['monitor_recovery']=recovered_watch
            runtime_after=window.runtime()
            sample0=runtime.get('sample',{})
            three=[sample0,loss.get('sample',{}),recovered_watch.get('sample',{})]
            linked_observations=(sample0.get('state')=='healthy' and
                all(len({x.get(key) for x in three})==1 and three[0].get(key)
                    for key in ('guard','generation','monitor_pid')))
            same_runtime=(linked_observations and again['monitor_pid']==trigger['monitor_pid'] and runtime_after['pid']==runtime['pid'] and runtime_after['runtime_token']==token
                          and get_generation()==generation)
            evaluate_policy('recovered',modes['protected_recovery'])
            need(window.status()['phase']=='guard' and ep.snapshot()==baseline,'恢复后的配置或保护状态未确认。')
        finally:
            health=capture.stop()
            window.evidence['warm_capture_health']=health
            if physical_totals is not None:
                window.evidence['warm_physical_wifi53_total']=physical_totals['wifi53']
                window.evidence['warm_preflight_attempts'][-1]['capture']=health
        result=ac.merged_physical_verdict(v.grade(fault,start,end,hits_before>0 and hits_back>0,
              good and issued,good_back and issued_back,counters['fault_hits'],counters['guard_hits']-base_count,
              v.rows(packets),health,True,True,time.time()),hits_before>0 and hits_back>0)
        observed=sum(v.hits(json.loads(path.read_text()),v.rows(packets),'en0',0,time.time())
                     for path in work.glob('result-*.json'))
        return dict(protected_trial_passed=bool(result['掉线窗口结论']=='本次掉线窗口未观察到泄漏'
                     and not observed and (physical_totals is None or physical_totals['wifi53']==0)
                     and modes['fault']['state']=='unreachable' and fault_on_application
                     and modes['protected_recovery']['state']=='healthy'),
                    dns_evidence=result,protected_connectivity=modes,observed_plain_names=observed,
                    kernel_dropped=health.get('kernel_dropped'),candidate_runtime_verified=same_runtime,
                    candidate_monitor_healthy=True, monitor_observed_loss=loss['observed'],
                    monitor_observed_recovery=recovered_watch['observed'], policy_steps=observations,
                    candidate_policy_sha=hashlib.sha256((HERE/'recovery.py').read_bytes()).hexdigest(),
                    policy_verified=(same_runtime and observations[0][2]=='healthy'
                                     and observations[1][1]=='recheck' and observations[2][2]=='recovery-observed'))


def wait_for_reconnected(label, histories, seconds, observe=None):
    deadline=time.monotonic()+seconds
    attempts=histories[label+'_attempts']=[]
    while time.monotonic()<deadline:
        if observe is not None:
            observe()
        topology=connectivity(topology=True)
        row=connectivity() if topology.get('state')=='eligible' else topology
        attempts.append(row)
        histories[label]=row
        if row.get('state')=='healthy':
            return row
        time.sleep(1.5)
    raise RuntimeError(label+'：在本机截止时间内未恢复域名、HTTPS 和本地代理。')


def wake_epoch():
    p=subprocess.run(['/usr/sbin/sysctl','-n','kern.waketime'],capture_output=True,text=True,timeout=3,check=True)
    match=re.search(r'\bsec = (\d+),',p.stdout)
    need(match is not None,'无法读取 macOS 的实际唤醒时间。')
    return int(match[1])


def wait_for_sleep_wake(window):
    evidence=window.evidence
    previous=wake_epoch()
    print('现在可以让 Mac 睡眠。在这个终端按一次回车发出系统睡眠指令，'
          '约 15 秒后手动唤醒。也可以用  菜单的「睡眠」。',flush=True)
    deadline=time.monotonic()+105
    requested=False
    while time.monotonic()<deadline:
        latest=wake_epoch()
        if latest>previous:
            evidence['wake_epoch']=latest
            return latest
        if requested:
            time.sleep(1)
            continue
        readable,_,_=select.select([sys.stdin],[],[],1)
        if readable and sys.stdin.readline()=='\n':
            need(window.status()['phase']=='guard','试验已结束，未发出睡眠指令。')
            result=subprocess.run(['/usr/bin/sudo','-n','/usr/bin/pmset','sleepnow'],timeout=10)
            need(result.returncode==0,'macOS 未接受终端的系统睡眠指令。')
            evidence['sleep_command_sent']=True
            requested=True
    raise RuntimeError('在本轮等候时间内未观察到 macOS 实际唤醒。')


def verify_trace_rollback(histories, verify, ep, *, label='after_rollback', expected_peers=None):
    deadline=time.monotonic()+40
    while time.monotonic()<deadline:
        row=connectivity(topology=True)
        if row.get('state')=='eligible':
            try:
                _, peers=verify.ready(ep)
            except (RuntimeError, OSError, subprocess.SubprocessError):
                peers=()
            if peers and (expected_peers is None or set(peers)==set(expected_peers)):
                connection=mod('connectivity',HERE)
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    probes=[pool.submit(connection.curl,host,row['tunnel_if'],pin=ip)
                            for host,ip in connection.TARGETS.items()]
                    pinned_ok=all([sample.result()['ok'] for sample in probes])
                row.update(state='healthy' if pinned_ok else 'unreachable', pinned_https=pinned_ok,
                           reason='pinned-https-and-peer-pass' if pinned_ok else 'pinned-https-failed',
                           established_peer_count=len(peers))
                histories[label]=row
                if pinned_ok:
                    return row
        time.sleep(1)
    raise RuntimeError(label+'：原节点套接字与两个固定地址 HTTPS 对照未通过。')


def wait_for_guard_runtime(window):
    # runtime() verifies the owner, candidate bundle and all four live PF rules.
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        need(window.status()['phase']=='guard','独立看门狗的临时拦截窗口已结束。')
        try:
            runtime=window.runtime()
        except RuntimeError:
            time.sleep(.25)
            continue
        if runtime.get('runtime_token'):
            return runtime['runtime_token']
    raise RuntimeError('临时 Wi-Fi 明文 DNS 拦截未通过运行核验。')


def measure_reconnect(window, baseline, peers, action, trace=False, node_service=None):
    verify, ep=mod('verify'),mod('endpoint')
    evidence=window.evidence
    paths=evidence.setdefault('protected_connectivity', {})
    window.command('pf-only')
    if action in NODE_TRIALS:
        verify_trace_rollback(paths,verify,ep,label='before_guard_pinned',expected_peers=peers)
        if node_service:
            node_service.stage()
        current,current_peers=verify.ready(ep)
        seen=time.time()
        need(current==baseline and set(current_peers)==set(peers) and
             len({str(dst) for _,dst,_ in peers})==1,'布防前未能确认唯一的原节点连接及原配置。')
        paths['before_guard_pinned']['peer_observed_at']=seen
        window.command('guard')
        extra={'node_service':node_service} if node_service else {}
        return measure_dns_reconnect(window,baseline,peers,seen,ep,action,peer_observed_at=seen,**extra)
    route_repair='--'+action in PROFILE_TRIALS
    if not trace and not route_repair:
        require_healthy('pf_only',paths)
    started=time.time()
    window.command('guard')
    if route_repair:
        if action=='route-repair-trial':
            return measure_route_repair(window,baseline,peers,started,ep)
        return measure_dns_reconnect(window,baseline,peers,started,ep,action)
    if trace:
        return measure_vpn_trace(window, baseline, peers, started, ep)
    initial=wait_for_resident(window,started,lambda:None)
    require_healthy('protected_before',paths)
    need(ep.snapshot()==baseline,'试验前的小火箭或 Wi‑Fi 配置已变化。')
    if action=='sleep':
        event_at=wait_for_sleep_wake(window)
    else:
        state=window.command(action)
        off_key='wifi_went_off' if action=='wifi-bounce' else 'vpn_went_down'
        evidence['disconnect_confirmed']=state.get(off_key) is True
        need(evidence['disconnect_confirmed'],'未确认网络实际断开。')
        event_at=state['reconnect_at']
    wait_for_reconnected('protected_recovery',paths,65)
    original=initial['sample']
    deadline=time.monotonic()+65
    while time.monotonic()<deadline:
        current=window.runtime()
        sample=current.get('sample',{})
        if (sample.get('state')=='healthy' and sample.get('source')=='scheduled'
                and sample.get('monitor_pid')==original.get('monitor_pid')
                and sample.get('start',0)>=event_at
                and (action!='sleep' or sample.get('wake_epoch')==event_at)):
            evidence.update(reconnect_sample=sample, reconnect_passed=ep.snapshot()==baseline)
            return {'reconnect_passed':evidence['reconnect_passed']}
        time.sleep(2)
    raise RuntimeError('网络已恢复，仍缺少原后台进程的恢复采样。')


def measure_route_repair(window, baseline, peers, started, ep):
    profile=mod('trial_loopback_profile',HERE)
    routes=mod('route_trace',HERE)
    evidence=window.evidence
    # The active PF rule and both HTTPS controls must work with the original
    # profile before changing one entry. All backups are made by the login user.
    wait_for_resident(window,started,lambda:None)
    need(ep.snapshot()==baseline,'配置基线发生变化，取消临时路由调整。')
    change=profile.TemporaryProfile(PROJECT,profile.receipt_dir(),timeout=145)
    evidence['profile_trial_token']=change.token
    monitor=routes.RouteTrace(peers)
    try:
        with monitor, change:
            change.check()
            candidate=ep.snapshot()
            need(candidate['profile_digest']!=baseline['profile_digest'] and
                 dict(candidate,profile_digest=baseline['profile_digest'])==baseline,'除预期路由以外的设置发生变化。')

            def before_reconnect():
                change.check()
                monitor.mark('before-stop')
                evidence['corrected_route_window_start']=time.time()

            try:
                result=measure_vpn_trace(window,candidate,peers,started,ep,
                    bounce='route-bounce-'+change.token,before_reconnect=before_reconnect)
            finally:
                end=time.time()
                if 'corrected_route_window_start' in evidence:
                    evidence['corrected_route_window_end']=end
                    monitor.mark('after-reconnect')
                change.check()
    finally:
        evidence['routes']=monitor.snapshot()
        evidence['profile_values_restored']=change.wait_restored(1)
        if 'corrected_route_window_end' in evidence:
            evidence['route_logs']=routes.collect_route_logs(evidence['corrected_route_window_start'],
                                                              evidence['corrected_route_window_end'])
    log=evidence['route_logs']
    capture=evidence.get('outer_tcp',{})
    route_health=evidence['routes']['health']
    final_peer=evidence['transport_samples'][-1]['known_peer_established_count']
    result['reconnect_passed']=bool(result['reconnect_passed'] and final_peer>0 and log['ok'] and
        log['counts']=={'loopback_ipv4_invalid':0,'failed_add_ipv4_route':0} and
        evidence['profile_values_restored'] and all(route_health.get(control) is True for control in
            ('start_control','end_control','start_missing_route_esrch','end_missing_route_esrch')) and
        all(phase.get('out-wifi-port53',0)==0 for phase in capture.values()))
    return result


def measure_dns_reconnect(window,baseline,peers,started,ep,action,*,peer_observed_at=None,node_service=None):
    profile=mod('trial_loopback_profile',HERE)
    evidence=window.evidence
    guard_token=None
    if action in NODE_TRIALS:
        guard_token=wait_for_guard_runtime(window)
        need(peer_observed_at is not None and 0 <= time.time()-peer_observed_at < 120,
             '临时测试缺少新鲜且经真实 HTTPS 验证的原节点地址。')
        # The defect can break the proxy immediately after filtering starts.
        # Record the full protected control without requiring the defect to fix itself.
        evidence['protected_connectivity']['before_candidate']=connectivity()
        need(window.runtime()['runtime_token']==guard_token,'联网采样期间临时拦截发生变化。')
    else:
        wait_for_resident(window,started,lambda:None)
    need(ep.snapshot()==baseline,'本次临时修改前的配置与原值不同。')
    selected=ep._uuid(ep._prefs()[ep.SELECTED])
    host,_,_=ep._outer_config(selected)
    observer=mod('peer_attempts',HERE).PeerAttempts(peers)
    dropper=resolver=change=None
    try:
        with ExitStack() as scope:
            scope.enter_context(observer)
            if action=='dns-drop-trace':
                need(observer.wait_known(5),'未核实小火箭当前已建立的原节点连接。')
                dropper=mod('drop_observe',HERE).DropObserver(host,window)
                scope.enter_context(dropper)
                need(dropper.control('before'),'本机丢包观察未通过阳性对照，本轮取消断线。')
            else:
                destinations={str(dst) for _,dst,_ in peers}
                need(len(destinations)==1,'缺少唯一且真实验证的原节点地址。')
                pair=(scope.enter_context(mod('loopback_bind',HERE).bound_dns53(window))
                      if action=='node-resolver53-trial' else None)
                if node_service:
                    resolver=node_service
                else:
                    resolver=mod('node_dns',HERE).NodeResolver(host,destinations.pop(),
                                         observed_at=peer_observed_at,prebound=pair)
                    scope.enter_context(resolver)
            change=profile.TemporaryProfile(PROJECT,profile.receipt_dir(),timeout=150,
                                            node_dns_port=resolver.port if resolver else None)
            scope.enter_context(change)
            change.check()
            candidate=ep.snapshot()
            allowed=dict(baseline,profile_digest=candidate['profile_digest'],
                         profile_rows=baseline['profile_rows']+int(resolver is not None))
            need(candidate==allowed and candidate['profile_digest']!=baseline['profile_digest'],
                 '临时配置的逐项核对未通过。')

            def before():
                change.check()
                if resolver:
                    need(resolver.remaining()>80 and window.runtime()['runtime_token']==guard_token,
                         '节点地址已接近超时，或临时 DNS 拦截发生变化。')
                observer.mark('before-stop')
                (resolver or dropper).mark_fault()
                evidence['candidate_window_start']=time.time()

            try:
                result=measure_vpn_trace(window,candidate,peers,started,ep,
                     bounce='route-bounce-'+change.token,before_reconnect=before,
                     after_start=lambda:observer.mark('after-start'),check_wifi_dns=True,
                     repair_guard_token=guard_token)
            finally:
                if dropper and 'candidate_window_start' in evidence:
                    dropper.control('after')
                change.check()
    finally:
        evidence['peer_attempts']=observer.snapshot()
        if dropper:
            evidence['dns_drops']=dropper.snapshot()
        if resolver:
            evidence['node_resolver']=resolver.snapshot()
        if change:
            evidence['profile_values_restored']=change.wait_restored(1)
    checks=dns_reconnect_checks(evidence,action)
    evidence['dns_reconnect_checks']=checks
    result['reconnect_passed']=bool(result['reconnect_passed'] and all(checks.values()))
    return result


def dns_reconnect_checks(evidence,action):
    protected=evidence['protected_connectivity'].get('protected_recovery',{})
    sites=protected.get('checks',[])
    packets=evidence['outer_tcp']
    legs=[packets.get(key,{}) for key in ('before','after')]
    checks={
        'two_sites_via_proxy':protected.get('state')=='healthy' and protected.get('proxy_mode')=='loopback-connect'
            and len(sites)==2 and all(site.get(field) is True for site in sites
            for field in ('system_dns','named_https','fixed_https','proxy_https')),
        'wifi_peer_data_both_directions':all(any(leg.get(direction,0)>0 for leg in legs)
            for direction in ('in-data','out-data')),
        'wifi_port53_not_seen':set(packets)=={'before','after'} and all(leg.get('out-wifi-port53',0)==0 for leg in legs),
        'protected_dns_control':has_dns_block_evidence(evidence),
        'original_peer_established':evidence['transport_samples'][-1]['known_peer_established_count']>0,
        'original_profile_restored':evidence.get('profile_values_restored') is True,
    }
    if action=='dns-drop-trace':
        checks['drop_controls_passed']=evidence.get('dns_drops',{}).get('calibrated') is True
    else:
        counts=evidence.get('node_resolver',{}).get('counts',{}).get('fault',{})
        checks['node_ipv4_answer']=any(counts.get(k,0)>0 for k in ('udp_a_answer','tcp_a_answer'))
    return checks


def manual_dns_target():
    result=subprocess.run(['/usr/sbin/networksetup','-getdnsservers','Wi-Fi'],
                          capture_output=True,text=True,timeout=3,check=True)
    for line in result.stdout.splitlines():
        try:
            addr=ipaddress.IPv4Address(line.strip())
        except ValueError:
            continue
        if not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved):
            return str(addr),'configured-wifi-ipv4'
    return '192.0.2.53','documentation-ipv4'


def wifi_dns_probes():
    mod('verify').wifi_link()
    target,source=manual_dns_target()
    probe=mod('probe')
    rows=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        tasks=[pool.submit(probe.direct,'wifi-guard',kind,target,local_control=True) for kind in ('udp','tcp')]
        for future in tasks:
            result=future.result()
            rows.append({key:result.get(key) for key in ('protocol','attempted','responded','errno','error','rcode')})
    return {'target_source':source,'attempts':rows}


def clean_dns_attempts(control):
    rows=control.get('attempts',[])
    return ({r.get('protocol') for r in rows}=={'tcp','udp'} and
            all(r.get('attempted') is True and r.get('responded') is False for r in rows))


def has_dns_block_evidence(evidence):
    first=evidence.get('wifi_dns_control',{})
    fault=evidence.get('fault_dns_control',{})
    end=evidence.get('final_pf_dns_count')
    start=first.get('before')
    return (clean_dns_attempts(first) and clean_dns_attempts(fault) and
            type(start) is int and type(end) is int and end>start and
            evidence.get('capture',{}).get('healthy') is True and
            evidence.get('capture',{}).get('kernel_dropped')==0)


def guarded_dns_control(window,capture,token):
    need(bool(token) and window.runtime()['runtime_token']==token,'测试 DNS 请求前无法确认原拦截规则。')
    capture.control('wifi-dns-start')
    before=window.counters()['guard_hits']
    result=wifi_dns_probes()
    deadline=time.monotonic()+.55
    after=window.counters()['guard_hits']
    while after==before and time.monotonic()<deadline:
        time.sleep(.12)
        after=window.counters()['guard_hits']
    capture.control('wifi-dns-end')
    need(window.runtime()['runtime_token']==token,'测试 DNS 请求后的拦截规则已变化。')
    return dict(result,counter_advanced=after>before,before=before,after=after)


def measure_vpn_trace(window, baseline, peers, started, ep, *, bounce='vpn-bounce',before_reconnect=None,after_start=None,
                      check_wifi_dns=False,repair_guard_token=None):
    observe=mod('observe')
    connection=mod('connectivity',HERE)
    trace=mod('reconnect_trace',HERE)
    selected=ep._uuid(ep._prefs()[ep.SELECTED])
    node_host,_,_=ep._outer_config(selected)
    transport=trace.TransportTrace(peers,node_host=node_host)
    evidence=window.evidence
    paths=evidence['protected_connectivity']
    evidence['transport_samples']=[]
    start=token=None

    def sample():
        # Re-read the active resident rule before every round of actual DNS probes.
        runtime=window.runtime()
        need(runtime['runtime_token']==token,'明文 DNS 拦截运行状态发生变化。')
        sample=trace.network_snapshot(ep,connection,peers)
        sample['pf_dns_packet_count']=window.counters()['guard_hits']
        evidence['transport_samples'].append(sample)

    with tempfile.TemporaryDirectory(prefix='dns-reconnect-trace-',dir='/private/tmp') as tmp:
        observe.ROOT=Path(tmp)
        capture=observe.Capture(packet_filter=transport.filter,line_observer=transport.observe)

        def start_capture():
            nonlocal token
            token=window.runtime()['runtime_token']
            capture.start()
            sample()
            if check_wifi_dns:
                evidence['wifi_dns_control']=guarded_dns_control(window,capture,token)
                need(clean_dns_attempts(evidence['wifi_dns_control']) and not capture.problem and
                     not transport.summarize()['before'].get('out-wifi-port53',0),
                     '受保护 DNS 对照未成功发起、收到了 DNS 回复，或观察到物理接口明文流量。')

        try:
            if repair_guard_token:
                start_capture()
                need(check_wifi_dns and token==repair_guard_token,'临时拦截状态与修复试验不匹配。')
            else:
                initial=wait_for_resident(window,started,start_capture)
                if before_reconnect and time.time()-(initial.get('sample',{}).get('end') or 0)>7:
                    fresh_at=time.time()
                    window.poke()
                    initial=wait_for_resident(window,fresh_at,lambda:None)
                sample()
                baseline_sample=initial.get('sample',{})
                need(baseline_sample.get('state')=='healthy'
                     and time.time()-(baseline_sample.get('end') or 0)<=12
                     and evidence['transport_samples'][-1]['known_peer_established_count']>0,
                     '受保护的重连取证缺少刚通过的实际联网采样或原节点连接。')
                paths['protected_capture_before']={'state':'healthy',
                    'reason':'resident-checks-passed','sample_end':baseline_sample['end']}
            need(ep.snapshot()==baseline,'试验前的小火箭或 Wi‑Fi 配置已变化。')
            if before_reconnect:
                before_reconnect()
            state=window.command(bounce)
            start=state['reconnect_at']
            evidence.update(disconnect_confirmed=state.get('vpn_went_down') is True, reconnect_at=start)
            need(evidence['disconnect_confirmed'],'未确认小火箭实际断开。')
            if after_start:
                after_start()
            if check_wifi_dns:
                evidence['fault_dns_control']=guarded_dns_control(window,capture,token)
                need(clean_dns_attempts(evidence['fault_dns_control']) and
                     not any(v.get('out-wifi-port53',0) for v in transport.summarize(start).values()),
                     '重连期间 DNS 探针收到回复、未能发起，或 Wi-Fi 出口出现明文 DNS。')
            wait_for_reconnected('protected_recovery',paths,65,observe=sample)
            sample()
            evidence['trace_snapshot_unchanged']=ep.snapshot()==baseline
        finally:
            if capture.process:
                if check_wifi_dns and start is not None:
                    try:
                        need(window.runtime()['runtime_token']==token,'试验截止时原拦截无法核实。')
                        evidence['final_pf_dns_count']=window.counters()['guard_hits']
                    except (RuntimeError,OSError,subprocess.SubprocessError):
                        evidence['final_guard_readback']=False
                if not evidence.get('trace_snapshot_unchanged'):
                    try:
                        sample()
                    except (RuntimeError, OSError, subprocess.SubprocessError):
                        evidence['final_guard_readback']=False
                evidence['capture']=capture.stop()
            evidence['outer_tcp']=transport.summarize(start)

    near=evidence.get('capture',{})
    return {'reconnect_passed':bool(evidence.get('trace_snapshot_unchanged') and near.get('healthy'))}


def retry_standard_port(report):
    if (report.get('mode')!='--node-resolver-trial' or report.get('error')=='KeyboardInterrupt' or
            not all(report.get(key) is True for key in
                    ('disconnect_confirmed','baseline_unchanged','restored_disabled','profile_values_restored'))):
        return False
    rollback=report.get('rollback',{})
    traffic=report.get('outer_tcp',{})
    if (set(traffic)!={'before','after'} or any(v.get('out-wifi-port53',0) for v in traffic.values())
            or not has_dns_block_evidence(report)):
        return False
    if (rollback.get('reason')!='requested-finish' or not all(rollback.get(key) is True for key in
            ('route_profile_restored','route_original_reloaded','route_https_healthy','pf_returned_disabled'))):
        return False
    answer=report.get('node_resolver',{})
    counts=answer.get('counts',{})
    return (report.get('connectivity',{}).get('after_rollback',{}).get('state')=='healthy' and
            answer.get('expired') is False and set(counts)=={'before','fault'} and
            not any(n for phase in counts.values() for key,n in phase.items()
                    if key.endswith(('_a_answer','_aaaa_nodata','_refused_type','_expired'))))


def main(args=None, *, batch_report=None):
    args=sys.argv[1:] if args is None else args
    if args==['--node-bootstrap-suite']:
        print('高端口先测试；仅在实际重连未收到原节点查询且完整回滚时，再试标准回环 53。'
              '两轮均由本机看门狗保底，保持 Claude 退出。',flush=True)
        report={}
        try:
            rc=main(['--node-resolver-trial'],batch_report=report)
            if rc==0 or not retry_standard_port(report):
                return rc
            return main(['--node-resolver53-trial'])
        finally:
            subprocess.run(['/usr/bin/sudo','-k'])
    if args==['--coldstart-suite']:
        # Each stage owns a distinct independent rollback transaction. Never start
        # the second while the first stage's network/credentials are in doubt.
        print('共两轮临时试验，先核对拦截来源，再验证节点专用本机解析。两轮之间恢复原配置和联网。'
              '请保持 Claude 退出；结束后会清除此终端的管理员授权缓存。',flush=True)
        report={}
        try:
            main(['--dns-drop-trace'],batch_report=report)
            need(report.get('error')!='KeyboardInterrupt' and report.get('restored_disabled') and
                 report.get('baseline_unchanged') and report.get('connectivity',{}).get('after_rollback',{}).get('state')=='healthy',
                 '第一轮的回滚或实际联网未核实，已停止。')
            return main(['--node-resolver-trial'])
        finally:
            subprocess.run(['/usr/bin/sudo','-k'])
    if args==['--apply']:
        print('常驻启用已统一由 manage.py enable 执行。',file=sys.stderr)
        return 2
    trial_modes=('--trial','--for-enable',*RECONNECT_MODES)
    if len(args)!=1 or args[0] not in ('--canary','--status','--reap',*trial_modes):
        print('用法：trial_watchdog.py --canary | --trial | --status | --reap')
        return 2
    need(os.geteuid()!=0 and sys.stdin.isatty(),'请用普通用户在本机终端运行。')
    os.umask(0o077)
    mode=args[0]
    if mode in trial_modes:
        # Compare all hard-pinned bytes before asking for privilege or staging any helper.
        packaged=mod('trial_root',HERE)
        current=tuple(asset_hashes().values())
        need(current==packaged.CURRENT and hashlib.sha256((HERE/'trial_root.py').read_bytes()).hexdigest()==ROOT_SHA,
             '候选组件版本与看门狗固定校验值不一致。')
    if mode in trial_modes:
        mod('verify').check_user_apps()
        if mode=='--sleep-recheck':
            print('等临时保护和回滚就绪后，终端会提示你手动睡眠及唤醒。本轮不会建立开机登记。'
                  '试验前后保护关闭，普通 DNS 可能从 Wi-Fi 直出。',flush=True)
        elif mode=='--dns-drop-trace' or mode[2:] in NODE_TRIALS:
            print('请保持 Claude 退出。Wi-Fi 明文 DNS 拦截生效后，将短暂重连原节点。'
                  '本机独立看门狗与配置备份负责还原，结束时长期保护关闭，普通 DNS 可能从 Wi-Fi 发出。',flush=True)
            print('核对内核丢包及原节点连接，不保存真实域名。' if mode=='--dns-drop-trace' else
                  '本轮仅将节点域名交给本机临时解析器，使用刚确认连通的原地址。',flush=True)
        elif mode=='--route-repair-trial':
            mod('trial_loopback_profile',HERE).preflight(PROJECT)
            print('本机将临时拦截 Wi-Fi 明文 DNS，备份并移除一条回环排除路由，重连原节点一次。'
                  '网络会短暂中断。本机会自动还原该条目并重新加载原配置，回到长期保护关闭状态；'
                  '回滚后 Wi-Fi 普通 DNS 可能直出。请保持 Claude 退出，密码只输入本机终端。',flush=True)
        elif mode=='--vpn-trace':
            print('小火箭当前节点将短时断开并重连。DNS 明文测试从临时拦截就绪后才开始。'
                  '本机只保存包计数、路由类别和探测结果。长期保护保持关闭，请退出 Claude。',flush=True)
        elif mode in RECONNECT_MODES:
            print('请保持 Claude 退出。临时保护下将短时断开 Wi‑Fi 或小火箭，随后重连原网络或当前节点。'
                  '本机看门狗可独立撤回。试验前后是保护关闭状态，普通 DNS 可能直接走 Wi‑Fi。',flush=True)
        else:
            print('试验起点、仅 PF 对照及失败回滚至关闭时，普通 DNS 可能直出 Wi-Fi。'
                  '请保持 Claude 退出。先验证 PF 是否影响联网，再临时运行与正式版相同的保护但不登记开机，短时阻断当前代理上游最多 30 秒。',flush=True)
    else:
        print('本机回滚演习或状态管理，仅操作本项目的临时看门狗。',flush=True)
    if subprocess.run(['/usr/bin/sudo','-v']).returncode:
        raise RuntimeError('未取得本机临时授权。')
    report={} if batch_report is None else batch_report
    try:
        if mode=='--canary':
            print(json.dumps(canaries(),ensure_ascii=False))
        elif mode in trial_modes:
            report['mode']=mode
            callback=measure if mode not in RECONNECT_MODES else lambda *a:measure_reconnect(
                *a,RECONNECT_MODES[mode],trace=mode=='--vpn-trace')
            if mode=='--resident-node-trial':
                try:
                    with mod('resident_node_trial',HERE).TrialService() as service:
                        run_trial(lambda *a:measure_reconnect(*a,RECONNECT_MODES[mode],node_service=service),report)
                except BaseException:
                    report['accepted']=False
                    raise
                report['staged_node_service_removed']=True
            else:
                run_trial(callback,report)
            print('本轮临时保护试验通过，现已撤回。' if report['accepted'] else '过滤/恢复证据不足或未启用。')
            return 0 if report['accepted'] else 2
        else:
            print(json.dumps(root(mode[2:],'current'),ensure_ascii=False))
    except (Exception,KeyboardInterrupt) as exc:
        report['accepted']=False
        report['error']=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
        if not isinstance(exc,(RuntimeError,KeyboardInterrupt)):
            frames=traceback.extract_tb(exc.__traceback__)
            if frames:
                report['error_site']={'file':Path(frames[-1].filename).name,'line':frames[-1].lineno}
        print(report['error'], file=sys.stderr)
        return 2
    finally:
        if batch_report is None:
            subprocess.run(['/usr/bin/sudo','-k'])
        if mode in trial_modes:
            folder=PROJECT/'报告';folder.mkdir(mode=0o700,exist_ok=True)
            name='修复试验-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3)+'.json'
            with (folder/name).open('x',encoding='utf-8') as f:
                json.dump(report,f,ensure_ascii=False,indent=2)
            print('本机报告：'+str(folder/name))
    return 0


if __name__=='__main__':
    signal.signal(signal.SIGHUP,lambda *_:sys.exit(130))
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(130))
    try:
        sys.exit(main())
    except RuntimeError as exc:
        sys.exit(str(exc))
