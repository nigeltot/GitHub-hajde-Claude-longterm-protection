"""Bounded recovery for a verified, already-guarded Wi-Fi path, without relaxing PF."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import syslog
import time
import threading


BASE = Path('/Library/PrivilegedHelperTools/local.wifi-dns-guard')
STATE = Path('/private/var/db/local.wifi-dns-guard')
HEALTH = STATE / 'health.json'
PYTHON = '/usr/bin/python3'
ENV = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': '/var/empty'}
LABELS = ('system/com.apple.mDNSResponder.reloaded', 'system/com.apple.mDNSResponder')
SELECTED = 'group.com.liguangming.SelectedServerUUID'
INCLUDE_ALL = 'group.com.liguangming.TunnelIncludeAllNetworksKey'
DEGRADED_INTERVAL = 600
HEALTHY_INTERVAL = 180
MAX_REFRESH_HOUR = 2


def digest(*values):
    return hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()


def token_ok(s):
    return isinstance(s, str) and re.fullmatch(r'[a-f0-9]{64}', s) is not None


def next_step(previous, report, now, guard_token, generation, *, changed=False):
    """Pure policy; now is epoch seconds. Persist the returned ledger BEFORE any refresh."""
    prev = previous or {}
    stamps = [t for t in prev.get('refresh_times', []) if t >= now - 3600]
    same = (token_ok(guard_token) and token_ok(generation) and guard_token == prev.get('guard')
            and generation == prev.get('generation') and not changed)
    count = min(20, int(prev.get('failures', 0)) + 1) if same else 1
    streak = int(prev.get('dns_streak', 0)) if same else 0
    used = bool(prev.get('reserved', False))
    state, cause = report.get('state'), report.get('reason')
    row = dict(guard=guard_token, generation=generation, checked=int(now),
               failures=count, dns_streak=0, reserved=used, refresh_times=stamps,
               last_healthy=prev.get('last_healthy'), last_refresh=prev.get('last_refresh'),
               last_refresh_reason=prev.get('last_refresh_reason'))
    action, why, delay = 'passive', 'path-not-verified', DEGRADED_INTERVAL
    if token_ok(guard_token) and token_ok(generation):
        if state == 'healthy':
            recovered = bool(prev.get('failures', 0))
            why = 'recovery-observed' if recovered else 'healthy'
            row.update(failures=0, reserved=False, last_healthy=int(now))
            delay = HEALTHY_INTERVAL
        elif state == 'unreachable':
            checks = report.get('checks') or []
            # A dead relay / cold bootstrap cannot be repaired by clearing the resolver.
            # Never evict working cached answers unless both independent fixed-IP TLS
            # paths work and both name-dependent paths exhibit the same DNS symptom.
            dns_only = (len(checks) == 2 and all(c.get('fixed_https') is True for c in checks)
                        and cause in ('system_dns-failed', 'named_https-failed') and
                        all(c.get('system_dns') is False for c in checks))
            row['dns_streak'] = streak + 1 if dns_only else 0
            delay = (12, 30, 90, 240, DEGRADED_INTERVAL)[min(count - 1, 4)]
            action = 'recheck' if count < 5 else 'passive'
            why = 'dns-path-failed' if dns_only else 'data-path-failed'
            if (dns_only and row['dns_streak'] >= 2 and not used and len(stamps) < MAX_REFRESH_HOUR
                    and row['last_healthy'] is not None and now >= row['last_healthy']):
                action, why, delay = 'refresh', 'verified-dns-only-failure', 8
                row.update(reserved=True, refresh_times=stamps + [int(now)])
        else:
            why = 'topology-or-probe-unsupported'
    row.update(action=action, outcome=why, next_check=int(now + delay))
    return row, {'action': action, 'reason': why, 'delay': delay}


def run(args, timeout, *, account=None):
    # All network access is confined to a process with the console user's uid/gid
    # and no inherited groups, credentials, descriptors, environment or sudo ticket.
    rights = {} if account is None else dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, cwd='/', env=ENV, close_fds=True,
                            start_new_session=True, **rights)
    try:
        try:
            out = proc.communicate(timeout=timeout)[0]
        except subprocess.TimeoutExpired:
            return 124, b''
        return proc.returncode, out if len(out) <= 65536 else b''
    finally:
        # A completed communicate() reaped the leader; never signal a recycled
        # PID. For interruption, give the public probe time to reap its inner group.
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            except ProcessLookupError:
                pass
            proc.wait(timeout=2)
        if proc.stdout:
            proc.stdout.close()


def console_user():
    uid = os.stat('/dev/console').st_uid
    if not 501 <= uid < 65534:
        raise ValueError('no active non-root console user')
    return pwd.getpwuid(uid)


def private_selection():
    """Optional, unprivileged TCC-protected evidence only for a pending DNS refresh."""
    if os.geteuid() == 0:
        raise ValueError('unprivileged context required')
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    prefs = home / 'Library/Group Containers/group.com.liguangming.Shadowrocket/Library/Preferences/group.com.liguangming.Shadowrocket.plist'
    meta = prefs.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_size > 4 * 1024 * 1024:
        raise ValueError('invalid preference size')
    settings = plistlib.loads(prefs.read_bytes())
    selection = settings.get(SELECTED)
    if settings.get(INCLUDE_ALL) is not True or not isinstance(selection, str) or not re.fullmatch(
            r'[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', selection):
        raise ValueError('selection or tunnel policy not verified')
    print(digest(os.getuid(), selection))


def user_context():
    """Unprivileged system data only. Every sampled route has an opaque public stamp."""
    if os.geteuid() == 0:
        raise ValueError('unprivileged context required')
    values = []
    for args in (['/usr/sbin/ipconfig', 'getifaddr', 'en0'],
                 ['/usr/sbin/scutil', '--proxy'], ['/usr/sbin/scutil', '--dns'],
                 ['/usr/sbin/scutil', '--nwi'], ['/usr/sbin/scutil', '--nc', 'status', 'Shadowrocket']):
        rc, out = run(args, 2)
        if rc or not out.strip():
            raise ValueError('network scope unknown')
        if args[-1] == 'Shadowrocket':
            lines = out.decode('utf8', 'replace').splitlines()
            if not lines or lines[0] != 'Connected':
                raise ValueError('tunnel disconnected')
            matches = [s.strip() for s in lines if re.match(r'^\s*InterfaceName\s*:\s*utun\d+\s*$', s)]
            if len(set(matches)) != 1:
                raise ValueError('tunnel ambiguous')
            out = matches[0].encode()
        values.append(hashlib.sha256(out.strip()).hexdigest())
    print(digest(os.getuid(), values))


def trusted_state(path):
    info = path.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_gid or
            stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('wrong state directory')
    if path.exists() or path.is_symlink():
        file_info = path.lstat()
        if (not stat.S_ISREG(file_info.st_mode) or file_info.st_uid or file_info.st_gid
                or stat.S_IMODE(file_info.st_mode) != 0o600 or file_info.st_nlink != 1
                or file_info.st_size > 8192):
            raise ValueError('wrong health ledger')


def save(path, data):
    trusted_state(path)
    tmp = path.with_suffix('.new')
    # Parent directory is root-only; no unprivileged process ever writes to it.
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, separators=(',', ':'))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read(path):
    trusted_state(path)
    if not path.exists():
        return {}
    obj = json.loads(path.read_bytes())
    if not isinstance(obj, dict):
        raise ValueError('invalid health ledger')
    return obj


def probe(account, topology=False, *, healthy_control=False):
    args=[PYTHON,'-I','-B',str(BASE/'connectivity.py')]
    if topology:
        args.append('--topology')
    elif healthy_control:
        args.append('--healthy')
    code,data=run(args,10 if topology else 52 if healthy_control else 24,account=account)
    try:
        r = json.loads(data) if code in (0, 1, 2) else {}
    except ValueError:
        r = {}
    expected = {'eligible': 0, 'healthy': 0, 'unreachable': 1, 'unsupported': 2}
    if not isinstance(r, dict) or r.get('state') not in expected or expected[r['state']] != code:
        return {'state': 'unsupported', 'reason': 'worker-timeout-or-failure'}
    return r


def context():
    # Path/selection are comparisons only, never interpolated into commands.
    rc, reply = run(['/bin/bash', '-p', str(BASE / 'service.sh'), 'pf-only'], 5)
    if rc or b'active: en0 TCP/UDP 53' not in reply:
        return None, None
    guard = digest((STATE / 'owner').read_text(), (STATE / 'reference').read_text())
    return guard, user_stamp('--user-context')


def user_stamp(mode):
    # A denied private witness must never suppress safe, read-only observation.
    try:
        rc, value = run([PYTHON, '-I', '-B', str(BASE / 'recovery.py'), mode],
                        9, account=console_user())
        stamp = value.decode('ascii').strip()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return None
    return stamp if not rc and token_ok(stamp) else None


def refresh_context():
    # Re-run all route, resolver and VPN ownership checks before a system action.
    before = context()
    if not all(before) or probe(console_user(), topology=True).get('state') != 'eligible':
        return None, None
    return before if context() == before else (None, None)


def refresh_resolver():
    # The OS binary on the tested system handles SIGHUP as "Purge cache". Signal
    # only the installed Apple launchd job; no PF, routes or VPN session changes.
    for label in LABELS:
        rc, meta = run(['/bin/launchctl', 'print', label], 3)
        if (rc == 0 and re.search(rb'^\s*program = /usr/sbin/mDNSResponder\s*$', meta, re.M)
                and re.search(rb'^\s*state = running\s*$', meta, re.M)):
            return run(['/bin/launchctl', 'kill', 'SIGHUP', label], 3)[0] == 0
    return False


def step(previous, report, now, guard_token, generation, *, persist, verify_context,
         refresh, changed=False, read_selection=None):
    ledger, decision = next_step(previous, report, now, guard_token, generation, changed=changed)
    # Read the optional private identity only when preparing a potential native
    # refresh. Bind two separate DNS-failure observations to the same selection.
    # Do not infer "same node" from a route/interface name or a stale login record.
    if (ledger['dns_streak'] == 1 and not ledger['reserved'] and
            ledger['last_healthy'] is not None and read_selection is not None):
        ledger['pending_selection'] = read_selection()
    # Reserve before the signal; daemon crash/timeout cannot reset the hourly budget.
    persist(ledger)
    if decision['action'] == 'refresh':
        witness = previous.get('pending_selection')
        why = 'selection-unverified'
        if token_ok(witness) and read_selection is not None:
            if verify_context() != (guard_token, generation):
                why = 'network-context-changed'
            else:
                current = read_selection()
                if token_ok(current) and current == witness:
                    why = 'signal-delivered' if refresh() else 'resolver-unavailable'
                elif token_ok(current):
                    why = 'selection-changed'
        ledger['last_refresh_reason'] = why
        ledger['last_refresh'] = 'issued' if why == 'signal-delivered' else 'not-issued'
        persist(ledger)
    return ledger, decision


def cancel_on_parent_exit():
    # A graceful bootout must cancel the active demoted probe before cleanup
    # removes PF. Its public CLI also supervises the inner probe via an EOF pipe.
    def terminate(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    parent = os.getppid()
    if parent <= 1:
        raise SystemExit(0)
    owner_exit = select.kqueue()
    owner_exit.control([select.kevent(parent, filter=select.KQ_FILTER_PROC,
                                      flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                      fflags=select.KQ_NOTE_EXIT)], 0, 0)
    def watch_owner():
        try:
            owner_exit.control(None, 1)
        finally:
            os.kill(os.getpid(), signal.SIGTERM)
    threading.Thread(target=watch_owner, daemon=True).start()
    return parent


class ProbeRequests:
    """Signals are a coalesced request for an observation, never privileged recovery."""
    def __init__(self):
        self.reader, self.writer = os.pipe()
        os.set_blocking(self.reader, False)
        os.set_blocking(self.writer, False)
        self.last = float('-inf')
        self.pending = False

    def request(self, *_):
        try:
            os.write(self.writer, b'x')
        except BlockingIOError:
            pass  # A pending byte already schedules exactly one observation.

    def take(self, now):
        while True:
            try:
                self.pending = bool(os.read(self.reader, 8192)) or self.pending
            except BlockingIOError:
                break
        if self.pending and now - self.last >= 10:
            self.last, self.pending = now, False
            return True
        return False

    def wait(self):
        timeout = max(0, min(10, self.last + 10 - time.monotonic())) if self.pending else 10
        select.select([self.reader], [], [], timeout)

    def close(self):
        os.close(self.reader)
        os.close(self.writer)


def sample_record(previous, result, start, end, path, source):
    prior = previous.get('sample', {})
    return dict(seq=int(prior.get('seq', 0)) + 1, start=start, end=end,
                state=result.get('state', 'unsupported'), reason=result.get('reason', 'unknown'),
                source=source, previous_state=prior.get('state'), monitor_pid=os.getpid(),
                generation=path[1], guard=path[0])


def sample_history(previous, observation):
    # Keep exactly the newest bounded sequence from this daemon. It includes
    # repeated states: removing duplicates would manufacture adjacency.
    history=previous.get('history') or ([previous['sample']] if previous.get('sample') else [])
    if (not history or history[-1].get('monitor_pid')!=observation['monitor_pid']
            or history[-1].get('seq')!=observation['seq']-1):
        history=[]
    return [*history[-11:], observation]


def partially_recovered(previous, result):
    # Extend a recovery observation only if transport is already demonstrably
    # back: at least one TLS path succeeded during the short test and all other
    # failures were timeouts. An actual complete outage always remains bounded
    # by the original fast path. No resolver or firewall action occurs here.
    rows=result.get('checks') or []
    if (previous.get('sample',{}).get('state')!='unreachable' or result.get('state')!='unreachable'
            or result.get('proxy_mode')!='loopback-connect' or len(rows)!=2):
        return False
    successes=failures=0
    for row in rows:
        if row.get('system_dns') is not True:
            return False
        for key,detail in [('fixed_https','fixed'),('named_https','named'),('proxy_https','proxied')]:
            if row.get(key) is True:
                successes+=1
            elif row.get(key) is False and row.get(detail,{}).get('rc')==28:
                failures+=1
            else:
                return False
    return successes>0 and failures>0


def system_wake_epoch():
    try:
        rc, output = run(['/usr/sbin/sysctl', '-n', 'kern.waketime'], 2)
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(rb'\bsec = (\d+),', output) if rc == 0 else None
    return int(match[1]) if match else None


def monitor():
    parent = cancel_on_parent_exit()
    requests = ProbeRequests()
    signal.signal(signal.SIGUSR1, requests.request)
    previous = read(HEALTH)
    deadline, last_clock, prior_context = 0, time.time(), None
    last_wake = system_wake_epoch()
    last_network_check, dirty = 0, False
    while os.getppid() == parent:
        now = time.time()
        wake = system_wake_epoch()
        woke = last_wake is not None and wake is not None and wake > last_wake
        if wake is not None:
            last_wake = wake
        path = context()
        dirty = dirty or woke or path != prior_context or abs(now - last_clock) > 35
        last_clock, prior_context = now, path
        scheduled = (woke or (dirty and (not all(path) or abs(now-last_network_check) >= 45))
                     or (not dirty and now >= deadline))
        requested = requests.take(time.monotonic())
        if scheduled or requested:
            # Use a fresh start timestamp AFTER collecting path information. A trial
            # observer can prove the whole sample lies within a measured interval.
            start = time.time()
            if all(path):
                account = console_user()
                route = probe(account, topology=True)
                result = probe(account) if route.get('state') == 'eligible' else route
                if partially_recovered(previous,result):
                    result=probe(account,healthy_control=True)
                    if result.get('state')=='healthy':
                        result['reason']='checks-passed-extended-recovery'
            else:
                result = {'state': 'unsupported', 'reason': 'path-not-verified'}
            verified = context() if all(path) else path
            if verified != path:
                path = (verified[0], None)
                result = {'state': 'unsupported', 'reason': 'path-changed-during-check'}
            end = time.time()
            observation = sample_record(previous, result, start, end, path,
                                        'scheduled' if scheduled else 'requested')
            observation['wake_epoch'] = last_wake
            history=sample_history(previous,observation)
            if scheduled:
                changed, dirty = dirty, False
                if all(path):
                    last_network_check = now
                old_state = previous.get('outcome')
                def persist(ledger):
                    ledger['sample'] = observation
                    ledger['history'] = history
                    save(HEALTH, ledger)
                previous, choice = step(previous, result, end, *path, changed=changed,
                                        persist=persist, verify_context=refresh_context, refresh=refresh_resolver,
                                        read_selection=lambda: user_stamp('--selection-witness'))
                if choice['reason'] != old_state or choice['action'] == 'refresh':
                    syslog.syslog(syslog.LOG_NOTICE, 'wifi-dns-guard: '+choice['reason']+
                                  '; resolver refresh='+str(previous.get('last_refresh'))+
                                  '; action detail='+str(previous.get('last_refresh_reason'))+
                                  '; next probe in '+str(choice['delay'])+'s')
                deadline = end + choice['delay']
            else:
                # Read-only trigger: do not advance retry counters, action budget,
                # DNS streak, resolver cache, or the scheduled monitor deadline.
                previous['sample'] = observation
                previous['history'] = history
                save(HEALTH, previous)
            last_clock = end
        requests.wait()


def main():
    if sys.argv[1:] == ['--user-context']:
        user_context()
        return
    if sys.argv[1:] == ['--selection-witness']:
        private_selection()
        return
    if os.geteuid() != 0:
        raise ValueError('requires installed service')
    if sys.argv[1:] == ['--status']:
        row = read(HEALTH)
        if not row:
            print('health: awaiting protected connectivity probe')
        else:
            print('health:', ('stale' if time.time() > row['next_check'] + 90 else row['outcome']),
                  'last_check_epoch:', row['checked'],
                  'last_refresh:', row.get('last_refresh') or 'none',
                  'action_detail:', row.get('last_refresh_reason') or 'none')
    elif sys.argv[1:] == ['--monitor']:
        monitor()
    else:
        raise ValueError('unknown operation')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        print('recovery monitor:', type(problem).__name__, file=sys.stderr)
        sys.exit(1)
