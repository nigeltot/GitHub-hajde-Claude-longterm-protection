"""Manage this reviewed Mac Wi-Fi DNS guard from the user's local Terminal."""
import base64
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
ASSETS = ('service.sh', 'rules.pf', 'local.wifi-dns-guard.plist')
# Pin exact release bytes in both the unprivileged reader and the local root worker.
PINNED = ('ef73d91f27e4ddb1778daf71ced4b2f50927766079478e59d4520bba310ee337', 'db8277909ab30ec23e73bf9905f8345908ab61e67c6dcbf7a70ca4955bc3847b', 'db50077a18e249c6bf9f9985eaecd3eb5e2a9af93e8cbdfdbc6ff28c30a99c7d')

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
expected=('@SERVICE@' '@RULES@' '@PLIST@')
names=(service.sh rules.pf launch.plist)
stage=''
locked=0
original=unknown
changed=0
child_published=0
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
directory_ok() {
    local i items
    [[ -d "$1" ]] && secure "$1" || return 1
    shopt -s dotglob nullglob
    items=("$1"/*)
    shopt -u dotglob nullglob
    (( ${#items[@]} == 3 )) || return 1
    for i in 0 1 2; do trusted_file "$1/${names[$i]}" "${expected[$i]}" || return 1; done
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
    directory_ok "$d" && /bin/rm "$d/service.sh" "$d/rules.pf" "$d/launch.plist" && /bin/rmdir "$d"
}
undo() {
    local current
    if ((removed_bundle)); then
        if ! exists "$base" && directory_ok "$stage/retired"; then
            /bin/mv "$stage/retired" "$base" || return 1
        else return 1; fi
    fi
    if [[ "$original" == absent ]] && ((child_published==0)); then
        ! exists "$plist" && ! exists "$base" && return 0
        return 1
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
        if [[ -d "$stage/new" ]]; then
            for name in "${names[@]}"; do if exists "$stage/new/$name"; then /bin/rm "$stage/new/$name" || rc=4; fi; done
            /bin/rmdir "$stage/new" || rc=4
        fi
        /bin/rmdir "$stage" || rc=4
    fi
    if ((locked)); then /bin/rm "$lock" || rc=4; fi
    exit "$rc"
}
trap finish EXIT
trap '' HUP TERM INT PIPE
[[ "$(/usr/bin/id -u)" == 0 ]] || die root-required
case "$verb" in install|enable|status|disable|uninstall) ;; *) die bad-operation;; esac
for dir in /Library "$parent" "$daemons" /private /private/var /private/var/db; do
    [[ -d "$dir" ]] && secure "$dir" || die unsafe-parent
done
if exists "$lock"; then [[ -f "$lock" ]] && secure "$lock" || die unsafe-lock; fi
/usr/bin/shlock -p "$$" -f "$lock" || die guard-management-busy
locked=1
original=$(probe_state) || die ownership-or-state-collision
before=$(read_pf) || die pf-status-unreadable
answer "BEFORE $original $before"
if [[ "$verb" == status ]]; then
    active=no
    if [[ "$original" =~ ^(enabled|transient)$ ]] && guard status >/dev/null 2>&1; then active=yes; fi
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
overrides=$(/bin/launchctl print-disabled system 2>/dev/null) || die launch-policy-unreadable
if echo "$overrides" | /usr/bin/grep -Fq "\"$label\" => disabled"; then die label-disabled-externally; fi
if [[ "$original" == absent ]]; then
    stage=$(/usr/bin/mktemp -d "$parent/.wifi-dns-guard.XXXXXXXX") || die staging-failed
    /bin/mkdir "$stage/new" || die staging-failed
    for i in 0 1 2; do
        IFS= read -r -t 15 blob || die short-package
        [[ ${#blob} -lt 131072 && "$blob" =~ ^[A-Za-z0-9+/]+=*$ ]] || die invalid-package
        printf '%s' "$blob" | /usr/bin/base64 -D > "$stage/new/${names[$i]}" || die invalid-encoding
        trusted_file "$stage/new/${names[$i]}" "${expected[$i]}" || die asset-digest-failed
    done
    /bin/chmod 755 "$stage/new" "$stage/new/service.sh" && /bin/chmod 644 "$stage/new/rules.pf" "$stage/new/launch.plist" || die staging-mode
    /usr/bin/plutil -lint "$stage/new/launch.plist" >/dev/null && /bin/bash -n "$stage/new/service.sh" && /sbin/pfctl -n -a "$anchor" -f "$stage/new/rules.pf" >/dev/null 2>&1 || die package-preflight
    directory_ok "$stage/new" && ! exists "$base" || die concurrent-change
    changed=1
    /bin/mv "$stage/new" "$base" || die staging-commit
    child_published=1
else
    if [[ "$original" =~ ^(enabled|transient)$ ]]; then guard status >/dev/null 2>&1 || die existing-service-not-healthy; fi
fi
if [[ "$original" != enabled ]]; then changed=1; fi
start_job || die service-not-ready
answer 'READY'
# Acceptance runs as the ordinary user. EOF, terminal loss, failure or timeout rolls back
# newly activated service even if the sudo ticket expires or Codex loses the network.
IFS= read -r -t 220 decision && [[ "$decision" == COMMIT ]] || die acceptance-not-committed
guard status >/dev/null && publish || die persistence-commit-failed
now=$(probe_state) && [[ "$now" == enabled ]] || die final-readback
committed=1
answer "DONE $now $(read_pf || echo unknown)"
"""


def package():
    data = [(HERE / name).read_bytes() for name in ASSETS]
    if tuple(hashlib.sha256(blob).hexdigest() for blob in data) != PINNED:
        raise RuntimeError('程序包校验失败，未安装。请先核对发布版本。')
    return data


def worker_source():
    source = ROOT_WORKER
    for marker, digest in zip(('@SERVICE@', '@RULES@', '@PLIST@'), PINNED):
        source = source.replace(marker, digest)
    return source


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


def local_command(action, data, report):
    root = subprocess.Popen(
        ['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL=C',
         '/bin/bash', '--noprofile', '--norc', '-c', worker_source(), 'manage-dns-guard', action],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    lines = []
    started = False
    snapshot = report.get('网络设置初始快照')
    rc = None
    try:
        for raw in root.stdout:
            line = raw.decode('ascii', errors='replace').strip()
            lines.append(line)
            if line.startswith('BEFORE '):
                _, previous, pf = line.split()
                report.update(原常驻状态=previous, 原PF状态=pf)
                if previous == 'absent' and action in ('install', 'enable'):
                    for blob in data:
                        root.stdin.write(base64.b64encode(blob) + b'\n')
                continue
            if line == 'READY':
                if started:
                    raise RuntimeError('常驻服务返回了重复的验收请求。')
                started = True
                print('常驻规则已加载，正在验收实际常驻规则。通过后提交开机加载，失败时自动还原本次新启用的设置。', flush=True)
                rc = user_test('--managed', 170)
                report['实际常驻规则验收返回码'] = rc
                same = False
                if rc == 0:
                    same = network_snapshot() == snapshot
                    report['提交前原网络设置一致'] = same
                root.stdin.write(b'COMMIT\n' if rc == 0 and same else b'ABORT\n')
                root.stdin.close()
            elif line.startswith('ERROR '):
                print('管理步骤已停止：' + line[6:], flush=True)
            elif line == 'ROLLBACK_UNCONFIRMED':
                print('自动还原未获确认，请暂时保持 Claude 退出并查看本次管理记录。', flush=True)
        status = root.wait(timeout=10)
    finally:
        if not root.stdin.closed:
            try:
                root.stdin.close()
            except BrokenPipeError:
                pass
        # On interruption, EOF triggers independent local rollback in the root worker.
        if root.poll() is None:
            try:
                for raw in root.stdout:
                    lines.append(raw.decode('ascii', errors='replace').strip())
                root.wait(timeout=90)
            except (KeyboardInterrupt, subprocess.TimeoutExpired):
                report['管理进程退出待确认'] = True
        root.stdout.close()
        report['系统回执'] = lines
    done = next((x for x in reversed(lines) if x.startswith(('DONE ', 'STATUS ', 'ROLLBACK '))), None)
    if done:
        verb, state, value = done.split()
        report['最终常驻状态'] = state
        if verb == 'STATUS':
            report['运行中规则已验证'] = value == 'yes'
            print('常驻登记状态：' + state + '；实际规则有效：' + ('是' if value == 'yes' else '否'), flush=True)
        else:
            report['最终PF状态'] = value
            report['已还原本次操作'] = verb == 'ROLLBACK'
            print(('本次操作已还原，常驻状态：' if verb == 'ROLLBACK' else '完成，常驻状态：') + state, flush=True)
    if status or done is None or (action in ('install','enable') and (not started or rc != 0)):
        raise RuntimeError('常驻变更未通过确认，请查看本机回执。')
    if action in ('install','enable'):
        print('常驻保护已通过实际掉线验证，开机加载项已登记。实际重启未测试。', flush=True)


def main():
    os.umask(0o077)
    cmds = ('install', 'enable', 'status', 'disable', 'stop', 'uninstall', '--check')
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit('用法：manage.py install|status|disable|enable|uninstall|--check')
    if os.geteuid() == 0:
        sys.exit('请以当前登录用户运行本程序，由终端提示临时授权。')
    action = sys.argv[1]
    if action == 'stop':
        action = 'disable'
    assets = package() if action in ('--check','install','enable') else []
    if action == '--check':
        subprocess.run(['/bin/bash', '-n'], input=worker_source(), text=True, check=True)
        return user_test('--check', 15)
    if not sys.stdin.isatty():
        sys.exit('请直接在本机终端执行，管理员密码只输入在系统提示处。')
    if action in ('install','enable') and user_test('--check', 20):
        return 2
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
            if action in ('install','enable'):
                raise RuntimeError('未取得网络基线，未启动安装。') from None
        if action in ('install','enable'):
            print('保留当前节点及「包括所有网络」。将启用 Wi-Fi 明文 DNS 常驻保护，并在保护下短暂模拟一次代理掉线。保持终端打开。', flush=True)
        report['请求临时授权'] = True
        if subprocess.run(['/usr/bin/sudo','-v']).returncode:
            raise RuntimeError('未取得本次终端临时授权。')
        local_command(action, assets, report)
        report['结果'] = '完成'
    except (Exception, KeyboardInterrupt) as exc:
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
        report['结束时间'] = time.time()
        if action != 'status':
            save_report(report)
    return 0 if report.get('结果') == '完成' and report.get('本终端临时授权已清除') else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as exc:
        sys.exit(str(exc))
