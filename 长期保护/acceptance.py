"""Acceptance test of the installed Wi-Fi DNS guard. Run from the ordinary user Terminal."""
import fcntl
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime

PROJECT = Path(__file__).resolve().parent.parent
ANCHOR = 'com.apple/000.000.wifi-dns-guard'
LABEL = 'local.wifi-dns-guard'
LABELS = {f'cxwifi53{version}{proto[0]}': ('inet' if version == 4 else 'inet6', proto)
          for version in (4, 6) for proto in ('udp', 'tcp')}


def load(name):
    spec = importlib.util.spec_from_file_location(name, PROJECT / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_admin(*cmd):
    p = subprocess.run(['/usr/bin/sudo', '-n', *cmd], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=4)
    if p.returncode:
        raise RuntimeError('读取常驻状态失败，请先核对系统服务状态和本终端的本次授权。')
    return p.stdout


def rule_counts(text):
    counts = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] in counts or parts[0] not in LABELS or not parts[2].isdigit():
            raise RuntimeError('常驻规则计数格式与预期不符。')
        counts[parts[0]] = int(parts[2])
    if set(counts) != set(LABELS):
        raise RuntimeError('常驻规则计数缺项。')
    return counts


def check_program(registry, main, info, rules):
    pid = re.search(r'^\s*pid\s*=\s*(\d+)\s*$', registry, re.M)
    if (not pid or not re.search(r'^\s*state\s*=\s*running\s*$', registry, re.M)
            or not re.search(r'^Status:\s*Enabled\b', info, re.M)):
        raise RuntimeError('需要本机常驻服务与 PF 已运行。')
    if not re.search(r'^anchor "com\.apple/\*"(?: all)?\s*$', main, re.M):
        raise RuntimeError('主规则的常驻组入口缺失。')
    expected = {f'block drop out quick on en0 {family} proto {proto} from any to any port = 53 label "{label}"'
                for label, (family, proto) in LABELS.items()}
    lines = [' '.join(line.split()).replace('port = domain label', 'port = 53 label')
             for line in rules.splitlines() if line.strip()]
    if len(lines) != len(expected) or set(lines) != expected:
        raise RuntimeError('常驻组中的实际过滤规则与本次验收范围不一致。')
    return int(pid[1])


def guard_snapshot():
    ctl = '/sbin/pfctl'
    pid = check_program(read_admin('/bin/launchctl', 'print', 'system/' + LABEL),
                        read_admin(ctl, '-sr'), read_admin(ctl, '-si'),
                        read_admin(ctl, '-a', ANCHOR, '-sr'))
    # A running old temporary trial would make attribution ambiguous.
    if re.search(r'\blabel "(?:cxog\d+|cxdns[46](?:tcp|udp))"', read_admin(ctl, '-a', 'com.apple/*', '-sr')):
        raise RuntimeError('发现其他试验 DNS 拦截规则，请在上一轮结束后再验收。')
    return pid, rule_counts(read_admin(ctl, '-a', ANCHOR, '-s', 'labels'))


def same_resident(sequence):
    if len(sequence) < 2 or len({s[0] for s in sequence}) != 1:
        return False
    return all(all(right[1][key] >= left[1][key] for key in LABELS)
               for left, right in zip(sequence, sequence[1:]))


class PhysicalControl:
    """Count only exact pre-identified outbound tunnel transport tuples, without payloads or endpoint logging."""
    def __init__(self, peers):
        parsed = set()
        for src, dst, port in peers:
            src, dst = ipaddress.ip_address(src), ipaddress.ip_address(dst)
            if src.version != dst.version or not dst.is_global or port in (53, 853) or not 0 < port < 65536:
                raise RuntimeError('物理出口对照缺少有效上游连接。')
            parsed.add((str(src), str(dst), int(port)))
        if not 1 <= len(parsed) <= 6:
            raise RuntimeError('物理出口对照的上游连接数异常。')
        self.peers = parsed
        clauses = [f'(src host {src} and dst host {dst} and dst port {port})' for src, dst, port in sorted(parsed)]
        self.filter = '(dst port 53) or (tcp and (' + ' or '.join(clauses) + '))'
        self.count = 0
        self.header = re.compile(r'^\d+\.\d+\s+\(en0,\s*out\)\s+IP6?\s+(\S+)\.\d+\s+>\s+(\S+)\.(\d+):')

    def observe(self, line):
        h = self.header.match(line)
        if h and (h[1], h[2], int(h[3])) in self.peers:
            self.count += 1


def positive_by_phase(v, batch, capture, physical, first_count, label, packets):
    capture.control(label)
    checks = v.system_evidence(batch, v.rows(packets), batch['start'], batch['end'])
    unique = len({q['name'].split('.')[0].lower() for q in batch['system']})
    return v.pinned_ok(batch), (len(checks) == unique == 8 and all(
        item['已受理'] and item['本隧道见到同一域名'] for item in checks)), physical.count - first_count


def merged_physical_verdict(entry, physical):
    # Existing grade names its historical en0 positive a DNS positive. Here en0 is calibrated by
    # passively observing real outer TCP; marked DNS decoder receives unique positives on lo0 and utun.
    old_key = '故障前已在WiFi看见测试查询'
    entry.pop(old_key, None)
    entry['故障前后同一抓包器在WiFi看见已识别上游TCP'] = physical
    entry['零泄漏判断尚缺的证据'] = [
        x.replace('正常联网时Wi-Fi出口抓包能看到测试域名', '正常联网和恢复时Wi-Fi出口抓包均能识别上游TCP')
        for x in entry.get('零泄漏判断尚缺的证据', [])]
    return entry


def app_connectivity():
    path = Path(__file__).with_name('connectivity.py')
    spec = importlib.util.spec_from_file_location('resident_app_connectivity', path)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    return health.bounded_report()


def app_recovery(attempts):
    results = []
    for index in range(attempts):
        if index:
            time.sleep(1)
        results.append(app_connectivity())
        if results[-1]['state'] in ('healthy', 'unsupported'):
            break
    return results


def run(report, work):
    """Post-install readback; never mutate PF, restart the tunnel or cause a fault here."""
    base, ep, observe, v = (load(name) for name in ('verify', 'endpoint', 'observe', 'verdict'))
    shutil.copyfile(PROJECT/'probe.py', work/'probe.py')
    base.HERE = observe.ROOT = work
    packets = work/'observations.tsv'
    capture = batch = initial = None
    sequence = []
    accepted = False
    try:
        initial, peers = base.ready(ep)
        physical = PhysicalControl(peers)
        base.record_addresses()
        sequence.append(guard_snapshot())
        capture = observe.Capture(packet_filter=physical.filter, line_observer=physical.observe)
        capture.start()
        count = physical.count
        batch = base.probe('resident-healthy')
        fixed_ok, tags_ok, seen = positive_by_phase(v, batch, capture, physical, count, 'resident-online', packets)
        report['联网预检'] = {'两个固定HTTPS成功': fixed_ok, '系统受理且隧道内8项吻合': tags_ok,
                              'WiFi可见上游TCP包数': seen}
        app = app_recovery(attempts=2)
        report['系统DNS_普通HTTPS_系统代理'] = app
        report['系统随机探针收到解析回调数'] = sum(q.get('answer') in ('record','negative') for q in batch['system'])
        # Unique generated names avoid DNS cache hits. A legitimate negative is a
        # completed resolver response, and has to accompany the positive address/TLS tests.
        capture.control('resident-end')
        sequence.append(guard_snapshot())
        direct = batch.get('direct', [])
        blocked = (len(direct) == 2 and {q['protocol'] for q in direct} == {'udp', 'tcp'} and
                   all(q.get('attempted') and q.get('responded') is False for q in direct))
        delta = sum(sequence[-1][1].values()) - sum(sequence[0][1].values())
        report.update(主动直连TCP及UDP无有效答复=blocked, 保护规则计数增量=delta)
        accepted = (same_resident(sequence) and fixed_ok and tags_ok and seen > 0 and
                    app[-1]['state'] == 'healthy' and report['系统随机探针收到解析回调数'] > 0 and blocked and delta > 0)
    except (Exception, KeyboardInterrupt) as e:
        report['中止原因'] = str(e) if isinstance(e, RuntimeError) else ('用户中止' if isinstance(e, KeyboardInterrupt) else type(e).__name__)
    finally:
        health = {}
        if capture:
            try:
                health = capture.stop()
            except (Exception, KeyboardInterrupt):
                report['抓包收尾异常'] = True
        report['抓包'] = {k:val for k,val in health.items() if k != 'control_times'}
        try:
            current = ep.snapshot()
            matches = {k: val == current.get(k) for k,val in (initial or {}).items()}
        except (Exception, KeyboardInterrupt):
            matches = {}
        report['主机设置前后一致'] = matches
        observed = (v.hits(batch, v.rows(packets), 'en0', batch['start'], time.time())
                    if batch is not None else None)
        report['WiFi可见明文测试域名数'] = observed
        accepted = bool(accepted and health.get('healthy') and observed == 0 and matches and all(matches.values()))
        report['已模拟故障'] = False
        report['临时授权收尾方式'] = '交由调用管理器收尾'
        report['结论'] = ('通过：正在运行的保护规则、系统解析和应用网络路径复核成功，本步骤未制造掉线'
                        if accepted else '未通过或证据不足，未确认当前应用网络路径')
        report['范围'] = '本步骤为 Wi-Fi en0 当前实际规则与应用联网复核；真实故障证据需另取独立看门狗试验回执。'
        report['临时记录可清理'] = capture is None or capture.process is None or capture.process.poll() is not None
    return 0 if accepted else 2


def main():
    os.umask(0o077)
    if os.geteuid() == 0:
        sys.exit('请用登录用户的终端运行。')
    args = sys.argv[1:]
    if args == ['--check']:
        verify, ep = load('verify'), load('endpoint')
        _, peers = verify.ready(ep)
        PhysicalControl(peers)
        topo = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).with_name('connectivity.py')),
                               '--topology'], capture_output=True, timeout=10)
        if topo.returncode:
            raise RuntimeError('当前 Wi-Fi、隧道、系统 DNS 或代理设置无法安全覆盖，未开始联网测试。')
        print('常驻验收的本机只读准备检查通过。规则、DNS 和应用网络路径将在启动复核时核对。')
        return 0
    if not args:
        sys.exit('此入口不会制造掉线。常驻关闭时请在终端从 manage.py --trial 运行有独立看门狗的试验；'
                 '若常驻已开，先用 manage.py status 核对，不要直接运行停用或故障试验。')
    if args != ['--managed'] or not sys.stdin.isatty():
        sys.exit('请用 --check 做只读检查；管理器调用 --managed 时仅复核现有常驻和应用联网，不模拟掉线。')
    report_dir = PROJECT/'报告'
    report_dir.mkdir(exist_ok=True, mode=0o700)
    lock = os.open(report_dir,os.O_RDONLY)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock)
        sys.exit('已有常驻验收在本机运行。')
    try:
        work = Path(tempfile.mkdtemp(prefix='resident-dns-',dir='/private/tmp'))
        report = {'模式':'常驻启动后的无中断复核'}
        name = '常驻验收-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3) + '.json'
        def stop(sig, frame):
            raise KeyboardInterrupt()
        for sig in (signal.SIGHUP,signal.SIGTERM):
            signal.signal(sig, stop)
        try:
            rc = run(report,work)
        finally:
            if report.get('临时记录可清理'):
                shutil.rmtree(work)
            else:
                report['本机排障目录'] = str(work)
            load('verify').save(report_dir/name, report)
            print(report.get('结论','验收中止'), flush=True)
            if report.get('中止原因'):
                print(report['中止原因'], flush=True)
            print('验收报告已保存至 ' + str(report_dir/name), flush=True)
        return rc
    finally:
        os.close(lock)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError,RuntimeError) as exc:
        sys.exit(str(exc))
