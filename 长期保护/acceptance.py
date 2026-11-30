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


def run(report, work, managed):
    base, ep, observe, v, window_mod = (load(n) for n in ('verify','endpoint','observe','verdict','window'))
    # Only probe.py gets executed in the helper subprocess and writes transient per-probe data.
    shutil.copyfile(PROJECT/'probe.py', work/'probe.py')
    base.HERE = observe.ROOT = work
    packets = work/'observations.tsv'
    state = capture = window = batch = start = end = None
    healthy = recovered = False
    fault_hits = delta = health_count = recovery_count = 0
    ticket = False
    sequence = []
    phases_complete = False
    cleanup = False
    try:
        state, peers = base.ready(ep)
        physical = PhysicalControl(peers)
        base.record_addresses()
        ticket = True
        auth = ['/usr/bin/sudo','-n','-v'] if managed else ['/usr/bin/sudo','-v']
        if subprocess.run(auth).returncode:
            raise RuntimeError('本次终端管理员授权不足。')
        sequence.append(guard_snapshot())
        capture = observe.Capture(packet_filter=physical.filter, line_observer=physical.observe)
        capture.start()
        control_start = physical.count
        online = base.probe('resident-healthy')
        healthy, all_issued, health_count = positive_by_phase(v, online, capture, physical, control_start,
                                                              'resident-online', packets)
        report['联网预检'] = {'两个固定HTTPS成功': healthy,'系统受理且隧道内8项吻合': all_issued,
                              'WiFi可见上游TCP包数': health_count}
        if not healthy or not all_issued or not health_count:
            raise RuntimeError('正常联网、系统探针或物理出口抓包对照不全，本轮未制造掉线。')
        if v.hits(online, v.rows(packets), 'en0', online['start'], time.time()):
            raise RuntimeError('常驻保护健康期内已有明文测试域名出现在 Wi-Fi，已停止掉线模拟。')
        current, current_peers = base.ready(ep)
        if current != state or not set(current_peers) <= set(peers):
            raise RuntimeError('测试前代理设置或识别到的上游已变化。')
        address = base.wifi_link()
        window = window_mod.Window(dnsguard=False)  # upstream fault only; no test DNS rules
        with window:
            window.check()
            sequence.append(guard_snapshot())
            if not same_resident(sequence):
                raise RuntimeError('常驻服务或计数在健康阶段发生变化。')
            print('常驻规则与联网对照正常，即将在本机短时模拟一次代理上游失效。', flush=True)
            window.fault(current_peers)
            start = time.time()
            before_counts = rule_counts(read_admin('/sbin/pfctl', '-a', ANCHOR, '-s', 'labels'))
            capture.control('resident-loss')
            batch = base.probe('resident-fault')
            window.check()
            if base.wifi_link() != address:
                raise RuntimeError('Wi-Fi 地址在掉线窗口改变。')
            fault_hits = window.hits()
            sequence.append(guard_snapshot())
            delta = sum(sequence[-1][1].values()) - sum(before_counts.values())
            end = time.time()
            window.recover()
        capture.control('resident-restored')
        control_start = physical.count
        recovered = base.restore_probe('resident-back', v)
        capture.control('restored-check')
        recovery_count = physical.count - control_start
        sequence.append(guard_snapshot())
        phases_complete = True
    except (Exception, KeyboardInterrupt) as exc:
        report['中止原因'] = str(exc) if isinstance(exc, RuntimeError) else (
            '用户中止' if isinstance(exc, KeyboardInterrupt) else type(exc).__name__)
    finally:
        if (not phases_complete and window is not None and window.audit.get('cleaned')
                and report.get('中止原因') != '用户中止'):
            try:
                recovered = base.restore_probe('resident-cleanup', v)
            except (Exception, KeyboardInterrupt):
                pass
        health = {}
        if capture is not None:
            try:
                health = capture.stop()
            except (Exception, KeyboardInterrupt):
                report['抓包收尾异常'] = True
        if ticket and sequence:
            try:
                sequence.append(guard_snapshot())
            except (Exception, KeyboardInterrupt):
                report['收尾时无法验证常驻规则'] = True
        matches = {}
        if state is not None:
            try:
                actual = ep.snapshot()
                matches = {k: val == actual.get(k) for k,val in state.items()}
            except (Exception, KeyboardInterrupt):
                report['未能核对网络设置'] = True
        if ticket and not managed:
            report['临时授权已清除'] = subprocess.run(['/usr/bin/sudo','-k']).returncode == 0
        report['临时授权收尾方式'] = '交由同一终端安装管理器收尾' if managed else '本程序在结束时清除'
        audit = window.audit if window else {}
        cleanup = (bool(audit.get('cleaned') and audit.get('pf_before') == audit.get('pf_after') == 'Enabled')
                   if window else True)
        report['模拟故障规则还原记录'] = {k:v for k,v in audit.items() if 'anchor' not in k}
        report['主机设置前后一致'] = matches
        report['最终HTTPS恢复'] = recovered
        report['抓包'] = {k:x for k,x in health.items() if k != 'control_times'}
        lines = v.rows(packets)
        # Private run folder contains only markers from this process group. Check exact fresh tags
        # from this batch to avoid other lingering timestamped test tags being misattributed.
        ours = set()
        for f in work.glob('result-resident-*.json'):
            r = json.loads(f.read_text())
            for group in ('system', 'direct'):
                ours.update(x['name'].split('.')[0].lower() for x in r[group])
        observed = len({tag for _,iface,tag in lines if iface == 'en0' and tag in ours})
        report['WiFi可见本次明文测试域名数_含健康和恢复重试'] = observed
        observed_until = time.time()
        stable = (phases_complete and len(sequence) == 5 and same_resident(sequence))
        report['常驻服务与已加载的四条规则复核通过'] = stable
        report['恢复时WiFi可见上游TCP包数'] = recovery_count
        restored = bool(cleanup and matches and all(matches.values()) and stable)
        physical_good = bool(health_count and recovery_count)
        if batch is not None and start and end:
            entry = v.grade(batch, start, end, physical_good, healthy, recovered, fault_hits, delta,
                            lines, health, restored, True, observed_until)
            report['本轮故障证据'] = merged_physical_verdict(entry, physical_good)
        accepted = (restored and report.get('本轮故障证据', {}).get('掉线窗口结论') == '本次掉线窗口未观察到泄漏'
                    and (managed or report.get('临时授权已清除')) and not report.get('中止原因'))
        report['结论'] = ('未通过：在 Wi-Fi 出口观察到明文测试域名' if observed else
                        '通过：常驻规则在本次普通 DNS 掉线与恢复测试中生效' if accepted else '证据不足或未执行')
        report['范围'] = '当前 Wi-Fi en0 的 TCP/UDP 目的端口 53，主动直连为 IPv4。未测试重启、其他网卡或加密 DNS。'
        report['临时记录可清理'] = cleanup and (capture is None or capture.process is None or capture.process.poll() is not None)
    return 1 if observed else (0 if accepted else 2)


def main():
    os.umask(0o077)
    if os.geteuid() == 0:
        sys.exit('请用登录用户的终端运行。')
    args = sys.argv[1:]
    if args == ['--check']:
        verify, ep = load('verify'), load('endpoint')
        _, peers = verify.ready(ep)
        PhysicalControl(peers)
        print('常驻验收的本机只读准备检查通过。实际规则状态将在验收时核对。')
        return 0
    if args not in ([], ['--managed']) or not sys.stdin.isatty():
        sys.exit('请在这台 Mac 的终端运行，或用 --check 做只读准备检查。')
    managed = args == ['--managed']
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
        report = {'模式':'仅常驻保护，单次上游故障'}
        name = '常驻验收-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3) + '.json'
        def stop(sig, frame):
            raise KeyboardInterrupt()
        for sig in (signal.SIGHUP,signal.SIGTERM):
            signal.signal(sig, stop)
        try:
            rc = run(report,work,managed)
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
