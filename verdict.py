"""Evaluate only the synthetic names recorded for one outage. Never inspect other domains."""
import re

NETWORK_ERRORS = {7, 28, 35, 52, 55, 56}


def pinned_ok(batch):
    pages = batch.get('https', [])
    return len(pages) == 2 and all(
        p.get('pinned') and p.get('attempted') and p.get('route_via_shadowrocket')
        and p.get('pin_ok') and p.get('rc') == 0
        and str(p.get('http', '')).startswith(('2', '3')) for p in pages)


def tls_failed(batch):
    pages = batch.get('https', [])
    return len(pages) == 2 and all(
        p.get('pinned') and p.get('attempted') and p.get('route_via_shadowrocket')
        and p.get('rc') in NETWORK_ERRORS and p.get('http') == '000' for p in pages)


def rows(path):
    if not path.exists():
        return []
    result = []
    for line in path.read_text().splitlines():
        fields = line.split('\t')
        if len(fields) == 3:
            ts, iface, tag = fields
            result.append((float(ts), iface, tag.lower()))
    return result


def hits(batch, packets, interface, start, end, which=('system', 'direct')):
    names = {q['name'].split('.')[0].lower() for k in which for q in batch.get(k, [])}
    return len({name for ts, iface, name in packets if
                start <= ts <= end and re.fullmatch(interface, iface) and name in names})


def system_evidence(batch, packets, start, end):
    routes = {p.get('route_if') for p in batch.get('https', [])}
    route = next(iter(routes)) if len(routes) == 1 else None
    tags = {tag for ts, iface, tag in packets if route and re.fullmatch(r'utun[0-9]+', route)
            and start <= ts <= end and iface == route}
    return [{'序号': i, '记录类型': q.get('record'), '系统受理返回码': q.get('submit_rc'),
             '系统受理时间': q.get('accepted_at'),
             '已受理': q.get('attempted') is True and q.get('submit_rc') == 0,
             '本隧道见到同一域名': q['name'].split('.')[0].lower() in tags}
            for i, q in enumerate(batch.get('system', []), 1)]


def grade(batch, start, end, physical_control, healthy, recovered, fault_hits,
          guard_hits, packets, capture, restored, guarded, observed_until):
    normal_early = hits(batch, packets, 'en0', start, end, ('system',))
    forced_early = hits(batch, packets, 'en0', start, end, ('direct',))
    late = hits(batch, packets, 'en0', end, observed_until)
    probes = system_evidence(batch, packets, start, end)
    unique_names = len({q['name'].split('.')[0].lower() for q in batch.get('system', [])})
    tunnel = len({q['name'].split('.')[0].lower() for q, info in zip(batch.get('system', []), probes)
                  if info['本隧道见到同一域名']})
    direct = batch.get('direct', [])
    all_issued = len(probes) == unique_names == 8 and all(p['已受理'] for p in probes)
    timeline = (start <= batch.get('start', 0) <= batch.get('end', 0) <= end)
    valid_fault = healthy and timeline and fault_hits > 0 and tls_failed(batch)
    capture_window = any(start <= t <= end for t in capture.get('control_times', []))
    forced_ok = (len(direct) == 2 and {q.get('protocol') for q in direct} == {'tcp','udp'} and
                 all(q.get('attempted') is True and q.get('responded') is False for q in direct))
    required = {
        '故障前两个固定地址HTTPS对照正常': healthy,
        '探针位于已确认的故障时段内': timeline,
        '上游阻断规则有命中': fault_hits > 0,
        '两个固定地址HTTPS在故障时均连接失败': tls_failed(batch),
        '正常联网时Wi-Fi出口抓包能看到测试域名': physical_control,
        '抓包全程健康且零丢包': capture.get('healthy'),
        '故障窗口内抓包回环对照可见': capture_window,
        '8个唯一系统查询均有受理回执': all_issued,
        '8个系统测试域名均在小火箭隧道内可见': tunnel == 8,
        'TCP和UDP主动直连均尝试且无有效DNS回复': forced_ok,
        '两个固定地址HTTPS在恢复时均成功': recovered,
        '本机设置和临时规则已还原': restored,
    }
    if guarded:
        required['故障窗口内普通DNS保护计数增加'] = guard_hits > 0
    missing = [name for name, ok in required.items() if not ok]
    verdict = '证据不足'
    if valid_fault and normal_early:
        verdict = '观察到系统明文DNS泄漏'
    elif valid_fault and forced_early:
        verdict = '主动直连DNS出现在WiFi出口'
    elif not missing:
        verdict = '本次掉线窗口未观察到泄漏'
    return {
        '掉线窗口结论': verdict,
        '零泄漏判断尚缺的证据': missing,
        '故障成立': bool(valid_fault),
        '健康时两个固定地址HTTPS成功': bool(healthy),
        '故障时两个固定地址HTTPS均失败': tls_failed(batch),
        '恢复时两个固定地址HTTPS成功': bool(recovered),
        '故障规则匹配包数': fault_hits,
        '故障前已在WiFi看见测试查询': bool(physical_control),
        'DNS抓包健康且零内核丢包': bool(capture.get('healthy')),
        '故障窗口抓包正控': capture_window,
        '8个系统探针均发起': bool(all_issued),
        '系统探针逐项证据': probes,
        '主动直连逐项证据': [{'协议': q.get('protocol'), '已尝试': q.get('attempted'),
                         '收到有效DNS回复': q.get('responded'), '终止信息': q.get('error')}
                        for q in direct],
        '主动直连TCP和UDP均已尝试且无有效回复': forced_ok,
        '隧道内可见的系统测试域名数': tunnel,
        '故障窗口WiFi可见的系统测试域名数': normal_early,
        '故障窗口WiFi可见的主动对照域名数': forced_early,
        '恢复观察期WiFi可见的故障测试域名数': late,
        '防护阶段端口53规则匹配包数': guard_hits if guarded else None,
        '临时状态已恢复': bool(restored),
    }
