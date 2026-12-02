"""Manage this reviewed Mac Wi-Fi DNS guard from the user's local Terminal."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
ASSETS = ('service.sh', 'rules.pf', 'local.wifi-dns-guard.plist', 'connectivity.py', 'recovery.py')
# Pin exact release bytes in both the unprivileged reader and the local root worker.
V1_PINNED = ('ef73d91f27e4ddb1778daf71ced4b2f50927766079478e59d4520bba310ee337', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d')

TIMED_PROBE_PINNED = ('d51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d', 'be8c97c6ea459c790bdec2e252785a4dc928d919931dc8cfcd9e55ac993b4418', 'b3f80121a33a12f66bfafa2218d326bab7f2a74f05f58dcc2e2ad5ae35651356')
PREVIOUS_PINNED = ('d51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d', 'b0cf99ac008d2b19d00f09291cff1fbf2945e6491bcfe2f1e5ade5fe4e82ec15', 'b3f80121a33a12f66bfafa2218d326bab7f2a74f05f58dcc2e2ad5ae35651356')
PINNED = (
    'd51d9756a02161a804eaa7f5083c9a47a7bf698538579e24e8d1aa2d76cd0de1',
    'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b',
    'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d',
    'be8c97c6ea459c790bdec2e252785a4dc928d919931dc8cfcd9e55ac993b4418',
    'b4fa2ab33b26c952f82db66838ee24a8822177fff026c1f33d65491dc3a9747c',
)

ROOT_WORKER = r"""
set -u -o pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
cd / || exit 5
label=local.wifi-dns-guard
target="system/$label"
parent=/Library/PrivilegedHelperTools
base="$parent/$label"
daemons=/Library/LaunchDaemons
plist="$daemons/$label.plist"
runtime=/private/var/db/$label
lock=/private/var/db/.local.wifi-dns-guard.management-lock
anchor=com.apple/000.000.wifi-dns-guard
verb=$1
expected=('@SERVICE@' '@RULES@' '@PLIST@' '@CONNECTIVITY@' '@RECOVERY@')
timed=(@TIMED_PROBE_SUMS@)
previous=(@PREVIOUS_SUMS@)
legacy=('@LEGACY_SERVICE@' '@RULES@' '@PLIST@')
names=(service.sh rules.pf launch.plist connectivity.py recovery.py)
stage=''
locked=0
original=unknown
changed=0
removed_bundle=0
committed=0
answer() { /usr/bin/printf '%s\n' "$*"; }
die() { answer "ERROR $1"; exit 1; }
exists() { [[ -e "$1" || -L "$1" ]]; }
secure() {
    local mode
    [[ ! -L "$1" ]] && [[ $(/usr/bin/stat -f '%u:%g' "$1" 2>/dev/null) == 0:0 ]] || return 1
    mode=$(/usr/bin/stat -f '%Lp' "$1") || return 1
    (( !(8#$mode & 0022) ))
}
trusted_file() {
    [[ -f "$1" ]] && secure "$1" || return 1
    local sum
    sum=$(/usr/bin/shasum -a 256 "$1") || return 1
    [[ ${sum%% *} == "$2" ]]
}
matches_manifest() {
    local dir="$1" i=0 sum
    shift
    for sum in "$@"; do
        trusted_file "$dir/${names[$i]}" "$sum" || return 1
        i=$((i + 1))
    done
}
directory_ok() {
    local items
    [[ -d "$1" ]] && secure "$1" || return 1
    shopt -s dotglob nullglob
    items=("$1"/*)
    shopt -u dotglob nullglob
    if (( ${#items[@]} == 3 )); then
        matches_manifest "$1" "${legacy[@]}"
    else
        (( ${#items[@]} == ${#names[@]} )) || return 1
        matches_manifest "$1" "${expected[@]}" || matches_manifest "$1" "${timed[@]}" || matches_manifest "$1" "${previous[@]}"
    fi
}
# Inspect a loaded label's source; a different program occupying it is never managed.
loaded() {
    local out rc source
    out=$(/bin/launchctl print "$target" 2>/dev/null); rc=$?
    if (( rc == 113 )); then return 1; fi
    (( rc == 0 )) || return 2
    source=$(echo "$out" | /usr/bin/awk '$1=="path" && $2=="=" { print $3; exit }')
    [[ "$source" == "$plist" || "$source" == "$base/launch.plist" ]] || return 2
    return 0
}
guard() { /bin/bash --noprofile --norc "$base/service.sh" "$1"; }
guard_instance() {
    local pid file digest job
    job=$(/bin/launchctl print "$target" 2>/dev/null) || return 1
    pid=$(/usr/bin/awk '$1=="pid" && $2=="=" {print $3; exit}' <<< "$job") || return 1
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    for file in "$runtime/owner" "$runtime/reference"; do
        [[ -f "$file" ]] && secure "$file" || return 1
    done
    digest=$({ /bin/cat "$runtime/owner" "$runtime/reference" && /usr/bin/printf '%s' "$pid"; } | /usr/bin/shasum -a 256) || return 1
    answer "INSTANCE ${digest%% *}"
}
read_pf() {
    local out
    out=$(/sbin/pfctl -s info 2>/dev/null) || return 1
    case "$out" in (*'Status: Enabled'*) echo Enabled;; (*'Status: Disabled'*) echo Disabled;; (*) return 1;; esac
}
empty_anchor() {
    local out
    out=$(/sbin/pfctl -a "$anchor" -s rules 2>/dev/null) && [[ -z "$out" ]]
}
probe_state() {
    local live rc
    loaded; rc=$?; (( rc < 2 )) || return 1
    if ! exists "$base"; then
        ! exists "$plist" && ! exists "$runtime" && ((rc==1)) && empty_anchor || return 1
        echo absent; return 0
    fi
    directory_ok "$base" || return 1
    if exists "$plist"; then
        trusted_file "$plist" "${expected[2]}" || return 1
        if ((rc==0)); then echo enabled; else echo scheduled; fi
    else
        if ((rc==0)); then echo transient; else echo disabled; fi
    fi
}
stop_job() {
    local i rc
    loaded; rc=$?; ((rc<2)) || return 1
    if ((rc==0)); then
        /bin/launchctl bootout "$target" >/dev/null 2>&1 || return 1
        for ((i=0;i<30;i++)); do
            loaded; rc=$?
            ((rc==1)) && break
            ((rc==0)) || return 1
            /bin/sleep 1
        done
        ((rc==1)) || return 1
    fi
    guard cleanup >/dev/null && empty_anchor && ! exists "$runtime"
}
start_job() {
    local rc i
    loaded; rc=$?; ((rc<2)) || return 1
    if ((rc==1)); then
        /bin/launchctl bootstrap system "$base/launch.plist" >/dev/null 2>&1 || return 1
    fi
    for ((i=0;i<25;i++)); do
        if guard status >/dev/null 2>&1; then return 0; fi
        /bin/sleep 1
    done
    return 1
}
publish() {
    if exists "$plist"; then trusted_file "$plist" "${expected[2]}"; return; fi
    # Both root-owned locations reside on the writable Data volume. ln refuses replacement.
    /bin/ln "$base/launch.plist" "$plist" && trusted_file "$plist" "${expected[2]}"
}
unpublish() {
    if exists "$plist"; then trusted_file "$plist" "${expected[2]}" && /bin/rm "$plist"; else return 0; fi
}
remove_files() {
    local d="$1"
    local name
    directory_ok "$d" || return 1
    for name in "${names[@]}"; do
        if exists "$d/$name"; then /bin/rm "$d/$name" || return 1; fi
    done
    /bin/rmdir "$d"
}
undo() {
    local current
    if ((removed_bundle)); then
        if ! exists "$base" && directory_ok "$stage/retired"; then
            /bin/mv "$stage/retired" "$base" || return 1
        else return 1; fi
    fi
    directory_ok "$base" || return 1
    case "$original" in
        absent) unpublish && stop_job && remove_files "$base" ;;
        disabled) unpublish && stop_job ;;
        scheduled) publish && stop_job ;;
        transient) unpublish && start_job ;;
        enabled) publish && start_job ;;
        *) return 1 ;;
    esac
}
finish() {
    local rc=$? rolled
    trap - EXIT
    if ((changed && !committed)); then
        if undo && rolled=$(probe_state) && [[ "$rolled" == "$original" ]]; then
            answer "ROLLBACK $rolled $(read_pf || echo unknown)"
        else
            answer 'ROLLBACK_UNCONFIRMED'
            rc=4
        fi
    fi
    if [[ -n "$stage" ]]; then
        if [[ -d "$stage/retired" && $committed -eq 1 ]]; then remove_files "$stage/retired" || rc=4; fi
        /bin/rmdir "$stage" || rc=4
    fi
    if ((locked)); then /bin/rm "$lock" || rc=4; fi
    exit "$rc"
}
trap finish EXIT
trap '' HUP TERM INT PIPE
[[ "$(/usr/bin/id -u)" == 0 ]] || die root-required
case "$verb" in status|disable|uninstall) ;; *) die bad-operation;; esac
for dir in /Library "$parent" "$daemons" /private /private/var /private/var/db; do
    [[ -d "$dir" ]] && secure "$dir" || die unsafe-parent
done
if exists "$lock"; then [[ -f "$lock" ]] && secure "$lock" || die unsafe-lock; fi
/usr/bin/shlock -p "$$" -f "$lock" || die guard-management-busy
locked=1
if [[ "$verb" != status ]] && exists "/private/var/db/local.wifi-dns-guard.trial"; then die independent-watchdog-active; fi
original=$(probe_state) || die ownership-or-state-collision
before=$(read_pf) || die pf-status-unreadable
answer "BEFORE $original $before"
if [[ "$verb" == status ]]; then
    active=no
    if [[ "$original" =~ ^(enabled|transient)$ ]]; then
        check=status
        if [[ -f "$base/recovery.py" ]]; then check=pf-only; fi
        if guard "$check" >/dev/null 2>&1; then active=yes; fi
    elif [[ "$original" == disabled ]]; then
        empty_anchor && ! exists "$runtime" || die unconfirmed-disabled-runtime
    fi
    if [[ "$active" == yes && -f "$base/recovery.py" ]]; then
        guard_instance || die unconfirmed-running-instance
        health=$(/usr/bin/python3 -I -B "$base/recovery.py" --status) && answer "HEALTH $health" || answer 'HEALTH unavailable'
    fi
    answer "STATUS $original $active"; exit 0
fi
if [[ "$verb" == disable || "$verb" == uninstall ]]; then
    if [[ "$original" != absent ]]; then
        stage=$(/usr/bin/mktemp -d "$parent/.wifi-dns-guard.XXXXXXXX") || die staging-failed
        changed=1
        unpublish && stop_job || die deactivation-failed
        if [[ "$verb" == uninstall ]]; then
            directory_ok "$base" && /bin/mv "$base" "$stage/retired" || die removal-failed
            removed_bundle=1
        fi
    fi
    now=$(probe_state) || die deactivation-readback
    committed=1
    answer "DONE $now $(read_pf || echo unknown)"
    exit 0
fi
die bad-operation
"""


def package():
    data = [(HERE / name).read_bytes() for name in ASSETS]
    if tuple(hashlib.sha256(blob).hexdigest() for blob in data) != PINNED:
        raise RuntimeError('程序包校验失败，未安装。请先核对发布版本。')
    return data


def worker_source():
    source = ROOT_WORKER
    for marker, digest in zip(('@SERVICE@', '@RULES@', '@PLIST@', '@CONNECTIVITY@', '@RECOVERY@'), PINNED):
        source = source.replace(marker, digest)
    source = source.replace('@TIMED_PROBE_SUMS@', ' '.join(TIMED_PROBE_PINNED))
    source = source.replace('@PREVIOUS_SUMS@', ' '.join(PREVIOUS_PINNED))
    return source.replace('@LEGACY_SERVICE@', V1_PINNED[0])


def network_snapshot():
    spec = importlib.util.spec_from_file_location('endpoint', PROJECT / 'endpoint.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.snapshot()


def user_test(flag, timeout):
    return subprocess.run([sys.executable, '-I', '-B', str(HERE / 'acceptance.py'), flag],
                          timeout=timeout, check=False).returncode


def save_report(report):
    store = PROJECT / '报告'
    store.mkdir(mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.guard-receipt-', dir=store)
    path = store / ('常驻管理-' + time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3) + '.json')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write('\n')
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    print('管理及还原记录：' + str(path), flush=True)


def local_command(action, report):
    # Every operation that can activate new filtering uses the launchd transaction.
    if action not in ('status', 'disable', 'uninstall'):
        raise ValueError('Unsupported maintenance operation')
    result = subprocess.run(
        ['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL=C',
         '/bin/bash', '--noprofile', '--norc', '-c', worker_source(), 'manage-dns-guard', action],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=False)
    lines = result.stdout.splitlines()
    report['系统回执'] = lines
    for line in lines:
        if line.startswith('BEFORE '):
            _, report['原常驻状态'], report['原PF状态'] = line.split()
        elif line.startswith('HEALTH '):
            report['最近一次守护网络诊断'] = line[7:]
        elif line.startswith('INSTANCE '):
            report['防火墙运行实例摘要'] = line[9:]
        elif line.startswith('ERROR '):
            print('管理步骤已停止：' + line[6:], file=sys.stderr)
    done = next((line for line in reversed(lines) if line.startswith(('DONE ', 'STATUS ', 'ROLLBACK '))), None)
    if done:
        verb, state, value = done.split()
        report['最终常驻状态'] = state
        if verb == 'STATUS':
            report['运行中规则已验证'] = value == 'yes'
        else:
            report['最终PF状态'] = value
            report['已还原本次操作'] = verb == 'ROLLBACK'
    if result.returncode or done is None:
        raise RuntimeError('管理操作未获完整系统确认，请查看回执。')



def main():
    os.umask(0o077)
    cmds = ('install', 'enable', 'status', 'disable', 'stop', 'uninstall', '--check', '--trial', '--canary', '--rehearsal')
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit('用法：manage.py install|status|disable|enable|uninstall|--check|--canary|--trial|--rehearsal')
    if os.geteuid() == 0:
        sys.exit('请以当前登录用户运行本程序，由终端提示临时授权。')
    action = sys.argv[1]
    if action in ('--trial', '--canary'):
        return subprocess.call([sys.executable, '-I', '-B', str(HERE / 'trial_watchdog.py'), action])
    if action == 'stop':
        action = 'disable'
    if action in ('--check', 'install', 'enable', '--rehearsal'):
        package()
    if action == '--check':
        subprocess.run(['/bin/bash', '-n'], input=worker_source(), text=True, check=True)
        return user_test('--check', 15)
    if not sys.stdin.isatty():
        sys.exit('请直接在本机终端执行，管理员密码只输入在系统提示处。')
    def stop(sig, frame):
        raise KeyboardInterrupt
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop)
    report = {'操作': action, '开始时间': time.time()}
    try:
        try:
            report['网络设置初始快照'] = network_snapshot()
        except Exception as exc:
            report['网络初始快照不可读'] = type(exc).__name__
            if action in ('install','enable','--rehearsal'):
                raise RuntimeError('未取得网络基线，未启动安装。') from None
        report['请求临时授权'] = True
        if subprocess.run(['/usr/bin/sudo','-v']).returncode:
            raise RuntimeError('未取得本次终端临时授权。')
        spec = importlib.util.spec_from_file_location('resident_manage', HERE / 'resident_manage.py')
        resident = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(resident)
        resident.dispatch(action, report, local_command)
        report['结果'] = '完成'
        if action in ('enable', 'install') and not report.get('可使用Claude'):
            report['结果'] = '组合保护尚未通过当前联网检查，暂缓使用 Claude。'
    except (Exception, KeyboardInterrupt) as exc:
        report['可使用Claude'] = False
        report['结果'] = str(exc) if isinstance(exc, RuntimeError) else ('用户中止' if isinstance(exc, KeyboardInterrupt) else type(exc).__name__)
        print(report['结果'], file=sys.stderr)
    finally:
        if report.get('请求临时授权'):
            report['本终端临时授权已清除'] = subprocess.run(['/usr/bin/sudo','-k']).returncode == 0
        if '网络设置初始快照' in report:
            try:
                end = network_snapshot()
                report['原网络设置前后一致'] = {k:v == end.get(k) for k,v in report['网络设置初始快照'].items()}
            except Exception as exc:
                report['最终网络快照不可读'] = type(exc).__name__
        if action in ('enable', 'install', '--rehearsal'):
            same = report.get('原网络设置前后一致', {})
            # Only the two profile fields are expected to change on a fresh
            # enable. Rehearsal must return the entire original snapshot.
            required = set(same)
            if action != '--rehearsal':
                required.difference_update(('profile_digest', 'profile_rows'))
            if report.get('结果') == '完成' and not (required and all(same[k] for k in required)):
                report['结果'] = '操作结束时，原网络设置尚未完整核对。'
                print(report['结果'], file=sys.stderr)
            report['accepted'] = (report.get('结果') == '完成' and report.get('本终端临时授权已清除') is True
                                  and (action == '--rehearsal' or report.get('可使用Claude') is True))
            if not report['accepted']:
                report['可使用Claude'] = False
        report['结束时间'] = time.time()
        if action != 'status' or report.get('受保护联网实测各轮'):
            save_report(report)
        if '组合保护状态' in report:
            resident.display(report)
    return 0 if report.get('结果') == '完成' and report.get('本终端临时授权已清除') else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as exc:
        sys.exit(str(exc))
