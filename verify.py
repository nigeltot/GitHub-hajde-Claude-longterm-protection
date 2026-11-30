"""One-shot, local-only A/B Wi-Fi DNS verification for the current Mac."""
import importlib.util
import ipaddress
import json
import os
import re
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime

HERE = Path(__file__).resolve().parent
COMPONENTS = ('verify.py', 'endpoint.py', 'observe.py', 'probe.py', 'window.py', 'verdict.py')


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def check_user_apps():
    procs = subprocess.check_output(['/bin/ps', '-axo', 'comm='], text=True, timeout=5).splitlines()
    if any('/Claude.app/' in x and x.strip().endswith('/chrome-native-host') for x in procs):
        raise RuntimeError('Claude 浏览器助手还在运行。请先保存工作并用 ⌘Q 退出运行该助手的浏览器。')
    if any('/Claude.app/' in x or Path(x.strip()).name in ('Claude', 'claude') for x in procs):
        raise RuntimeError('请退出 Claude 及其后台进程后再运行。')


def ready(endpoint):
    check_user_apps()
    state = endpoint.snapshot()
    if (state['wifi'], state['vpn'], state['include_all']) != ('On', 'Connected', True):
        raise RuntimeError('需要 Wi-Fi 和小火箭均已连接，并保持当前「包括所有网络」开启。')
    peers = endpoint.outer_peers()
    return state, peers


def probe(phase):
    subprocess.run([sys.executable, '-I', '-B', str(HERE / 'probe.py'), phase],
                   stdin=subprocess.DEVNULL, check=True, timeout=14)
    return json.loads((HERE / ('result-' + phase + '.json')).read_text())


def wifi_link():
    link = subprocess.check_output(['/sbin/ifconfig','en0'], text=True, timeout=2)
    if not re.search(r'^\s*status:\s+active\s*$', link, re.M):
        raise RuntimeError('Wi-Fi 的物理连接未保持，无法区分代理失效与无线断线。')
    local = subprocess.check_output(['/usr/sbin/ipconfig','getifaddr','en0'], text=True, timeout=2)
    return ipaddress.IPv4Address(local.strip())


def record_addresses():
    text = subprocess.check_output(['/usr/sbin/networksetup', '-getdnsservers', 'Wi-Fi'],
                                   text=True, timeout=5)
    addrs = []
    for line in text.splitlines():
        try:
            addrs.append(str(ipaddress.IPv4Address(line.strip())))
        except ValueError:
            continue
    if not addrs:
        raise RuntimeError('当前配置没有可用于主动对照的 IPv4 Wi-Fi DNS。')
    (HERE / 'baseline.json').write_text(json.dumps({'wifi_dns': addrs}))


def restore_probe(label, verdict):
    for index in range(3):
        batch = probe(label + '-' + str(index))
        if verdict.pinned_ok(batch):
            return True
        time.sleep(1.5)
    return False


def run_phase(label, guarded, capture, endpoint, verdict, Window, state, phase_data):
    print('开始' + ('受保护测试，临时阻断 Wi-Fi 明文 DNS。' if guarded else '当前配置测试，保留当前 DNS 设置。'), flush=True)
    window = Window(dnsguard=guarded)
    phase_data.update(guarded=guarded, audit=window.audit)
    with window:
        healthy = probe(label + '-healthy')
        phase_data['normal_batch'] = healthy
        phase_data['healthy'] = verdict.pinned_ok(healthy)
        if not phase_data['healthy']:
            raise RuntimeError('固定地址 HTTPS 的联网对照未全部通过，已停止。')
        if guarded:
            capture.control('guard-preflight')
            checks = verdict.system_evidence(healthy, verdict.rows(HERE / 'observations.tsv'),
                                             healthy['start'], healthy['end'])
            phase_data['healthy_probe_checks'] = checks
            if len(checks) != 8 or not all(x['已受理'] and x['本隧道见到同一域名'] for x in checks):
                raise RuntimeError('联网预检未同时取得 8 次系统受理及对应隧道记录，已停止本轮。')
        snapshot, peers = ready(endpoint)
        if snapshot != state:
            raise RuntimeError('测试前设置已变化，已停止。')
        capture.control(label + '-before')
        print('将短时阻断已识别的小火箭上游，由本机自动恢复。', flush=True)
        window.check()
        wifi_before = wifi_link()
        count_before = window.guard_hits()
        window.fault(peers)
        phase_data['start'] = time.time()
        capture.control(label + '-fault')
        phase_data['batch'] = probe(label + '-fault')
        if wifi_link() != wifi_before:
            raise RuntimeError('Wi-Fi 的本机地址在故障窗口改变，本轮无法验收。')
        window.check()
        phase_data['hits'] = window.hits()
        phase_data['guard_hits'] = window.guard_hits() - count_before
        phase_data['end'] = time.time()
        window.recover()
        capture.control(label + '-recover')
        phase_data['recovered'] = restore_probe(label + '-return', verdict)
        window.check()
        phase_data['observed_until'] = time.time()
    if not phase_data['recovered']:
        raise RuntimeError('已撤回线路规则，两个 HTTPS 对照尚未全部恢复。')
    if not phase_data['hits'] or not verdict.tls_failed(phase_data['batch']):
        raise RuntimeError('上游中断证据不足，停止继续模拟。')


def save(path, report):
    pending = path.with_suffix('.tmp')
    with pending.open('x') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write('\n')
    pending.replace(path)


def worker(report_path, guard_only=False):
    endpoint, observe = module('endpoint'), module('observe')
    verdict, Window = module('verdict'), module('window').Window
    state = None
    capture = observe.Capture()
    phase_data = {}
    report = {'范围': '本次实际 Wi-Fi en0 上测试域名的明文 DNS（TCP/UDP 目的端口53）。',
              '阶段': {}, '状态': '尚未完成'}
    controls = {'healthy': False}
    fresh = None
    baseline, calibration = {}, {}
    cal_audit = {}
    restored = False
    authorised = False
    auth_requested = False
    try:
        state, peers = ready(endpoint)
        record_addresses()
        report['开始时'] = {'Wi-Fi': state['wifi'], '小火箭': state['vpn'], '包括所有网络': state['include_all'],
                            '本轮识别的上游连接目标数': len(peers)}
        phases = [('guard', True)] if guard_only else [('current', False), ('guard', True)]
        report['模式'] = '仅受保护掉线' if guard_only else '原配置和临时保护对照'
        print(('本轮只模拟一次受保护掉线。' if guard_only else '本轮模拟两次代理掉线。')
              + 'Wi-Fi 保持连接，Claude 请保持退出。其他使用代理的程序也可能短时断网。', flush=True)
        print('只在此终端输入一次 Mac 管理员密码。Ctrl+C 可中止。', flush=True)
        auth_requested = True
        if subprocess.run(['/usr/bin/sudo', '-v']).returncode:
            raise RuntimeError('未取得本次临时授权。')
        authorised = True
        capture.start()
        baseline = probe('initial')
        if not verdict.pinned_ok(baseline):
            raise RuntimeError('两个 HTTPS 固定地址对照未全部通过。')
        if guard_only:
            # Preserve both physical-interface positive controls from the A/B test.
            # Only the guard=True window below ever receives a fault command.
            cal = Window(dnsguard=False)
            cal_audit = cal.audit
            with cal:
                calibration = probe('online-control')
                capture.control('online-control')
                packets = verdict.rows(HERE / 'observations.tsv')
                if (not verdict.pinned_ok(calibration) or not all(
                        verdict.hits(b, packets, 'en0', b['start'], b['end'])
                        for b in (baseline, calibration))):
                    raise RuntimeError('正常联网时未取得全部抓包及连通性对照，已停止。')
        for label, guarded in phases:
            data = phase_data[label] = {}
            run_phase(label, guarded, capture, endpoint, verdict, Window, state, data)
        fresh = restore_probe('final-return', verdict)
    except (Exception, KeyboardInterrupt) as exc:
        report['中止原因'] = str(exc) if isinstance(exc, RuntimeError) else ('用户中止' if isinstance(exc, KeyboardInterrupt) else type(exc).__name__)
    finally:
        if (fresh is None and authorised and phase_data and (not cal_audit or cal_audit.get('cleaned'))
                and all(d.get('audit', {}).get('cleaned') for d in phase_data.values())
                and report.get('中止原因') != '用户中止'):
            try:
                fresh = restore_probe('cleanup-return', verdict)
            except (Exception, KeyboardInterrupt):
                pass
        if capture.process is not None:
            try:
                controls = capture.stop()
            except (Exception, KeyboardInterrupt) as exc:
                report['抓包结束异常'] = type(exc).__name__
        if auth_requested:
            report['终端临时授权已清除'] = subprocess.run(['/usr/bin/sudo', '-k']).returncode == 0
        if state:
            try:
                actual = endpoint.snapshot()
                report['设置前后一致'] = {k: (v == actual[k]) for k, v in state.items()}
                restored = actual == state
            except Exception:
                report['设置核对异常'] = True
        report['抓包'] = {k: controls.get(k) for k in ('healthy','kernel_dropped','start_control','end_control','periodic_sent','periodic_seen','reader_finished')}
        packets = verdict.rows(HERE / 'observations.tsv')
        pos = verdict.hits(baseline, packets, 'en0', 0, time.time())
        report['初始WiFi明文正控域名数'] = pos
        current_healthy = calibration if guard_only else phase_data.get('current', {}).get('normal_batch', {})
        physical_positive = verdict.hits(current_healthy, packets, 'en0', current_healthy.get('start', 0), current_healthy.get('end', 0))
        report['同次已启用PF且未加DNS规则时的WiFi明文正控域名数'] = physical_positive
        cleanup = not cal_audit or bool(cal_audit.get('cleaned'))
        if cal_audit:
            report['仅联网校准的防火墙还原记录'] = cal_audit
        guard_result = None
        for label, data in phase_data.items():
            audit = data.get('audit', {})
            cleanup = cleanup and bool(audit.get('cleaned'))
            entry = {'掉线窗口结论': '证据不足'}
            if 'healthy_probe_checks' in data:
                entry['联网预检的探针证据'] = data['healthy_probe_checks']
            if all(k in data for k in ('start','end','batch','recovered','hits','guard_hits','observed_until')):
                entry.update(verdict.grade(data['batch'],data['start'],data['end'],pos>0 and physical_positive>0,data['healthy'],
                    data['recovered'],data['hits'],data['guard_hits'],packets,controls,
                    restored and audit.get('cleaned'),data['guarded'],data['observed_until']))
            if label == 'guard' and 'observed_until' in data:
                healthy = json.loads((HERE / 'result-guard-healthy.json').read_text())
                begin, end = healthy['start'], data['observed_until']
                marked = {q['name'].split('.')[0].lower()
                          for file in HERE.glob('result-guard-*.json')
                          for group in ('system','direct')
                          for q in json.loads(file.read_text()).get(group, [])}
                # Include delayed retries of probes originally launched *before* the guard.
                retries = {tag for ts, iface, tag in packets if begin <= ts <= end
                           and iface == 'en0' and not tag.startswith('srfix-control-')}
                entry['保护期间WiFi可见测试域名数_含早先查询重试'] = len(retries)
                entry['保护期间本组WiFi可见测试域名数'] = len(retries & marked)
                if retries:
                    guard_result = '未通过：保护期间在 Wi-Fi 看见明文测试域名'
                elif entry['掉线窗口结论'] == '本次掉线窗口未观察到泄漏' and fresh and restored and cleanup:
                    guard_result = '通过：本轮观测范围内，保护及恢复符合标准'
            entry['防火墙还原记录'] = dict(audit)
            report['阶段']['临时DNS保护' if label=='guard' else '当前配置'] = entry
        report['独立IPv6传输验证'] = '未覆盖；查询 AAAA 记录不能代替通过 IPv6 传输的实测。'
        report['最终HTTPS恢复'] = fresh
        report['临时保护验收'] = guard_result or ('证据不足' if 'guard' in phase_data else '尚未执行')
        expected_phases = {'guard'} if guard_only else {'current','guard'}
        report['状态'] = ('试验完成' if set(phase_data) == expected_phases and fresh and cleanup and restored
                       and controls.get('healthy') and '中止原因' not in report
                       and report.get('终端临时授权已清除') else '未完整验收')
        if (report['临时保护验收'].startswith('通过') and report['状态'] != '试验完成'):
            report['临时保护验收'] = '证据不足：未完整验收'
        report['临时日志保留'] = not (cleanup and (capture.process is None or capture.process.poll() is not None))
        if report['临时日志保留']:
            report['本机排障目录'] = str(HERE)
        save(report_path, report)
        for title, data in report['阶段'].items():
            print(title + '：' + data['掉线窗口结论'])
        print('临时保护验收：' + report['临时保护验收'])
        if '中止原因' in report:
            print(report['中止原因'])
        print('验收报告已保存至 ' + str(report_path), flush=True)
        if not report['临时日志保留']:
            shutil.rmtree(HERE)
    if report['临时保护验收'].startswith('未通过'):
        return 1
    return 0 if (report['状态'] == '试验完成' and report['临时保护验收'].startswith('通过')
                 and all(x['掉线窗口结论'] != '证据不足' for x in report['阶段'].values())) else 2


def main():
    os.umask(0o077)
    if os.geteuid() == 0:
        sys.exit('请以普通用户启动，仅在终端的系统密码提示处授权。')
    if sys.argv[1:] == ['--check']:
        state, peers = ready(module('endpoint'))
        print('只读预检通过。Wi-Fi 开，小火箭已连接，包括所有网络开；候选上游数', len(peers))
        return 0
    if not sys.stdin.isatty():
        sys.exit('请在这台 Mac 的终端运行。')
    if len(sys.argv) == 3 and sys.argv[1] in ('--worker', '--guard-worker'):
        if HERE.parent != Path('/private/tmp') or not HERE.name.startswith('dns-wifi-run-') or HERE.stat().st_uid != os.getuid() or HERE.stat().st_mode & 0o077:
            sys.exit('临时目录校验失败。')
        def stop(signum, frame):
            raise KeyboardInterrupt()
        for sig in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, stop)
        return worker(Path(sys.argv[2]), guard_only=sys.argv[1] == '--guard-worker')
    if sys.argv[1:] not in ([], ['--guard-only']):
        sys.exit('使用 --check 做只读预检，--guard-only 做单次保护复验，或不加参数做完整对照。')
    work = Path(tempfile.mkdtemp(prefix='dns-wifi-run-', dir='/private/tmp'))
    try:
        for name in COMPONENTS:
            shutil.copyfile(HERE / name, work / name)
        results = HERE / '报告'
        results.mkdir(mode=0o700, exist_ok=True)
        report = results / ('验收-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + work.name[-5:] + '.json')
        flag = '--guard-worker' if sys.argv[1:] == ['--guard-only'] else '--worker'
        os.execv(sys.executable, [sys.executable, '-I', '-B', str(work/'verify.py'), flag, str(report)])
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as exc:
        sys.exit(str(exc))
