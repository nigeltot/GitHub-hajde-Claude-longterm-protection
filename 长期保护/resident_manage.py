"""Public management of the Wi-Fi PF guard, selected-node profile and local resolver."""
from contextlib import contextmanager
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time


HERE = Path(__file__).resolve().parent
SUPPORT = Path.home() / 'Library' / 'Application Support' / 'Mac-DNS-断线验证'


def module(name, folder=HERE):
    spec = importlib.util.spec_from_file_location(name, folder / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


@contextmanager
def management_lock():
    # A separate inode avoids competing with the resolver's own directory lock.
    for directory in (Path.home(), SUPPORT.parent.parent, SUPPORT.parent):
        st = directory.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()
                or st.st_mode & 0o022):
            raise RuntimeError('管理目录的归属或权限异常。')
    SUPPORT.mkdir(mode=0o700, exist_ok=True)
    st = SUPPORT.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RuntimeError('保护管理目录权限异常。')
    fd = os.open(SUPPORT / 'management.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT, 0o600)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise RuntimeError('管理锁的归属或权限异常。')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('已有管理操作正在执行，请等待它完成。') from None
        yield
    finally:
        os.close(fd)


def profile_status():
    if not os.path.lexists(SUPPORT / 'resident-node-profile'):
        return {'phase': 'absent', 'effective': False}
    return module('resident_node_profile').status(HERE.parent)


def namespace_clear():
    """Require absence of both runtime and login registration before a legacy mutation."""
    node = module('resident_node_launch')
    login_item = Path.home() / 'Library' / 'LaunchAgents' / (node.LABEL + '.plist')
    if os.path.lexists(login_item) or any(
        next(SUPPORT.glob(pattern), None) for pattern in ('node-launch-*', '.node-retiring-*', '.node-package-*')
    ):
        raise RuntimeError('存在未归属的本机节点解析服务，已停止操作。')
    status = node.run([node.LAUNCHCTL, 'print', 'gui/' + str(os.getuid()) + '/' + node.LABEL])
    if status.returncode != 113:
        raise RuntimeError('未能确认本机节点服务已经卸载。')


def profile_clear():
    profile = profile_status()
    if profile['phase'] == 'absent':
        return
    if (profile['phase'] != 'restored' or not profile.get('restored_receipt')
            or (profile.get('source'), profile.get('compiled')) != ('original', 'original')):
        raise RuntimeError('原节点 DNS 配置未能核对还原，已停止操作。')


def pf_status(local_pf):
    result = {}
    local_pf('status', result)
    return result['最终常驻状态'], result['运行中规则已验证']


def clean_legacy_state(local_pf):
    profile_clear()
    namespace_clear()
    return pf_status(local_pf)


def node(token, port):
    return module('resident_node_launch').NodeLaunch(token, port)


def connectivity():
    return module('trial_watchdog').connectivity(healthy_control=True)


def enrolled_path(service):
    # The login user can read the selected node. The background resolver only
    # needs the previously enrolled address. Never copy either into a report.
    resolver = module('resident_node_resolver')
    try:
        saved = resolver.read_json(service.state / 'cache.json')
        proof = resolver.valid_proof(saved['proof'])
        if (saved['port'] == service.port and not saved.get('peer_changed')
                and resolver.identity() == (proof['host'], proof['fingerprint'], proof['outer_port'])
                and resolver.runtime_binding() == proof['binding']
                and resolver.peer(proof['outer_port']) == proof['ip']):
            return (proof['fingerprint'], proof['binding'], proof['outer_port'], proof['ip'])
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    return None


def matches_enrollment(service):
    return enrolled_path(service) is not None


def network_path():
    topology, proxy, error = module('connectivity').topology()
    tunnel = topology.get('tunnel_if', '')
    if (error or topology.get('wifi_if') != 'en0' or not re.fullmatch(r'utun\d+', tunnel or '')
            or topology.get('proxy_mode') != 'loopback-connect' or not proxy):
        return None
    snapshot = module('endpoint', HERE.parent).snapshot()
    if (snapshot['wifi'], snapshot['vpn'], snapshot['include_all']) != ('On', 'Connected', True):
        return None
    return (tunnel, tuple(proxy), snapshot['selected_digest'], snapshot['wifi_dns_digest'],
            snapshot['profile_digest'], snapshot['pf_conf_digest'])


def path_stamp(owner, job_status, pf_instance, enrolled, network):
    metrics = job_status.get('metrics') or {}
    if (not enrolled or not network or not re.fullmatch('[a-f0-9]{64}', pf_instance or '')
            or type(job_status.get('pid')) is not int or job_status['pid'] <= 1
            or not isinstance(metrics.get('instance'), str) or not metrics['instance']):
        raise LiveCheckError('identity-unconfirmed')
    values = (owner['token'], owner['port'], pf_instance, job_status['pid'], metrics['instance'], enrolled, network)
    return hashlib.sha256(json.dumps(values, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def check_apps():
    return module('verify', HERE.parent).check_user_apps()


def components_match(owner, state, job):
    if state != ('enabled', True):
        return False
    profile = profile_status()
    if not (profile.get('phase') == 'enabled' and profile.get('effective') is True
            and (profile.get('token'), profile.get('port')) == (owner['token'], owner['port'])):
        return False
    return all(job.get(field) is True for field in ('staged', 'registered', 'loaded'))


def configured(owner, state, job):
    return owner.get('phase') == 'enabled' and components_match(owner, state, job)


def target_pair(check):
    rows = check.get('checks', [])
    return len(rows) == 2 and {row.get('target') for row in rows} == {'one.one.one.one', 'dns.google'}


def healthy(check):
    rows = check.get('checks', [])
    return (check.get('state') == 'healthy' and check.get('proxy_mode') == 'loopback-connect'
            and target_pair(check) and all(row.get(field) is True for row in rows
                for field in ('fixed_https', 'named_https', 'proxy_https', 'system_dns')))


def verified_https(detail, connect_http):
    return (isinstance(detail, dict)
            and all(type(detail.get(k)) is int for k in ('rc', 'verify_rc', 'http', 'connect_http'))
            and detail['rc'] == detail['verify_rc'] == 0 and 200 <= detail['http'] < 400
            and detail['connect_http'] == connect_http)


def fixed_empty_reply(check):
    """One pinned request received no HTTP response after a verified TLS handshake."""
    if (check.get('state') != 'unreachable' or check.get('reason') != 'fixed_https-failed'
            or check.get('wifi_if') != 'en0' or not re.fullmatch(r'utun\d+', check.get('tunnel_if') or '')
            or check.get('proxy_mode') != 'loopback-connect' or not target_pair(check)):
        return False
    failures = 0
    for site in check['checks']:
        if site.get('system_dns') is not True:
            return False
        for field, kind in (('fixed_https', 'fixed'), ('named_https', 'named'), ('proxy_https', 'proxied')):
            detail = site.get(kind)
            if site.get(field) is True and verified_https(detail, 200 if kind == 'proxied' else 0):
                continue
            if kind != 'fixed' or site.get(field) is not False or not isinstance(detail, dict):
                return False
            if (not all(type(detail.get(k)) is int for k in ('rc', 'verify_rc', 'http', 'connect_http'))
                    or (detail['rc'], detail['verify_rc'], detail['http'], detail['connect_http']) != (52, 0, 0, 0)):
                return False
            times = detail.get('timings_ms')
            if (not isinstance(times, dict) or not all(type(times.get(k)) is int for k in
                    ('namelookup', 'connect', 'appconnect', 'starttransfer', 'total'))
                    or times['starttransfer'] != 0 or times['appconnect'] <= 0
                    or not 0 <= times['namelookup'] <= times['connect'] <= times['appconnect'] <= times['total'] <= 12000):
                return False
            failures += 1
    return failures == 1


class LiveCheckError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def confirm_live(check_identity, attempts, *, remaining=None):
    """Check both sites in one round. Identity values are never written to evidence."""
    def identity():
        try:
            value = check_identity()
        except (OSError, ValueError, KeyError, RuntimeError, TypeError, subprocess.SubprocessError):
            value = None
        if not value:
            raise LiveCheckError('identity-unconfirmed')
        return copy.deepcopy(value)

    def check_time():
        if remaining is not None and not remaining() > 72:
            raise LiveCheckError('insufficient-window')

    original = None
    saw_empty_reply = False
    for i in range(3):
        started = time.monotonic()
        record = {'attempt': i + 1, 'check': None}
        attempts.append(record)
        try:
            check_time()
            before = identity()
            if original is None:
                original = before
            if before != original:
                raise LiveCheckError('identity-changed')
            check_time()
            check = record['check'] = connectivity()
            if identity() != original:
                raise LiveCheckError('identity-changed')
            if remaining is not None and not remaining() > 20:
                raise LiveCheckError('insufficient-window')
            no_cert_error = all(site.get(field, {}).get('verify_rc') in (None, 0)
                for site in check.get('checks', []) for field in ('fixed','named','proxied'))
            if no_cert_error and healthy(check):
                if saw_empty_reply and not all(verified_https(site.get(kind), 200 if kind == 'proxied' else 0)
                        for site in check['checks'] for kind in ('fixed', 'named', 'proxied')):
                    raise LiveCheckError('full-check-failed')
                record['outcome'] = 'passed'
                return check
            if fixed_empty_reply(check):
                if i == 2:
                    raise LiveCheckError('full-check-empty-reply')
                saw_empty_reply = True
                record['outcome'] = 'empty-reply-retry'
            elif target_pair(check) and no_cert_error and module('trial_watchdog').only_frontend_timeouts(check):
                if i == 2:
                    raise LiveCheckError('full-check-timed-out')
                record['outcome'] = 'timeout-retry'
            else:
                raise LiveCheckError('full-check-failed')
        except LiveCheckError as exc:
            record['outcome'] = exc.code
            raise
        finally:
            record['elapsed_ms'] = int(1000 * (time.monotonic() - started))


def describe_active(transaction, owner, local_pf, report):
    report.update(组合保护状态='配置待核对', 可使用Claude=False)
    service = node(owner['token'], owner['port'])

    def identity():
        pf = {}
        local_pf('status', pf)
        state = (pf['最终常驻状态'], pf['运行中规则已验证'])
        report['Wi-Fi防火墙登记'], report['实际明文DNS拦截已核对'] = state
        job = service.status()
        if transaction.identity() != owner or not configured(owner, state, job):
            report['组合保护状态'] = '配置待核对'
            return None
        report['组合保护状态'] = 'enabled'
        enrolled = enrolled_path(service)
        report['当前节点与本机登记一致'] = bool(enrolled)
        if not enrolled:
            return None
        report['本机节点缓存可用'] = False
        ready = service.ready(timeout=5)
        metrics = job.get('metrics') or {}
        if not (job['pid'] == ready['pid'] and metrics.get('instance') == ready['instance']
                and metrics.get('ready') is True and metrics.get('remaining_s', 0) > 0):
            return None
        report['本机节点缓存可用'] = True
        path = network_path()
        instance = pf.get('防火墙运行实例摘要')
        stamp = path_stamp(owner, job, instance, enrolled, path)
        registered = report.get('registered_readback', {}).get('path_stamp')
        if registered and registered != stamp:
            report['登记路径一致'] = False
            return None
        if registered:
            report['登记路径一致'] = True
        return stamp

    attempts = report['受保护联网实测各轮'] = []
    try:
        report['受保护联网实测'] = confirm_live(identity, attempts)
        report['可使用Claude'] = True
    except LiveCheckError as exc:
        report['联网检查未通过原因'] = exc.code
        checks = [attempt['check'] for attempt in attempts if attempt['check']]
        if checks:
            report['受保护联网实测'] = checks[-1]


def display(report):
    print('组合保护状态：' + report['组合保护状态'], flush=True)
    if '实际明文DNS拦截已核对' in report:
        print('Wi-Fi 明文 DNS 拦截：' + ('已核对生效' if report['实际明文DNS拦截已核对'] else '未核对生效'))
    if report['组合保护状态'] == 'enabled' and not report['可使用Claude']:
        print('保护已登记；本次缓存或联网检查未通过。请保持 Claude 退出。')
    if report.get('VPN需要手动重连'):
        print('保护已停用，原节点配置已还原。当前 VPN 仍需手动重连或更换线路。')
    print('本次检查可打开 Claude。' if report['可使用Claude'] else
          '尚未满足打开 Claude 的条件。', flush=True)


def dispatch(action, report, local_pf):
    with management_lock():
        return manage_locked(action, report, local_pf, module('resident_transaction'))


def manage_locked(action, report, local_pf, transaction):
    if action not in ('enable', 'install', 'status', 'disable', 'uninstall', '--rehearsal'):
        raise ValueError('Unsupported resident management operation')
    owner = transaction.identity()
    report['可使用Claude'] = False
    if owner and action in ('enable', 'install', 'status'):
        describe_active(transaction, owner, local_pf, report)
        return
    if not owner:
        state, active = clean_legacy_state(local_pf)
        if action == 'status':
            report['Wi-Fi防火墙登记'], report['实际明文DNS拦截已核对'] = state, active
            report['组合保护状态'] = ('disabled' if state in ('disabled', 'absent') and not active
                                  else '仅有旧版或过渡状态的防火墙')
            return
    if action in ('disable', 'uninstall'):
        # Do not require the VPN to be up. This command is also the recovery entry.
        check_apps()
        if owner:
            result = transaction.disable(report, action=action)
            if not result.get('disabled') or not result.get('profile_restored'):
                raise RuntimeError('停用尚未收到配置还原回执。')
            report['停用后VPN状态'] = result.get('network')
            report['VPN需要手动重连'] = result.get('reload_pending') is True
        else:
            local_pf(action, report)
        stopped_states = [('absent', False)]
        if action == 'disable':
            stopped_states.append(('disabled', False))
        if transaction.identity() or clean_legacy_state(local_pf) not in stopped_states:
            raise RuntimeError('停用后检查未通过，请查看本次回执。')
        report['组合保护状态'] = 'disabled'
        return
    if owner or state not in ('absent', 'disabled') or active:
        raise RuntimeError('存在已登记或正在运行的保护。请先核对状态并使用对应入口停用。')
    check_apps()
    if action == '--rehearsal':
        result = transaction.rehearsal(report)
        if (not all(result.get(key) is True for key in
                    ('accepted', 'registered_verified', 'restored_disabled', 'profile_restored')) or transaction.identity()
                or clean_legacy_state(local_pf) != (state, False)):
            raise RuntimeError('预演未能确认验收和原状恢复，请查看本次回执。')
        report['组合保护状态'] = 'disabled'
        return
    result = transaction.enable(report)
    owner = transaction.identity()
    if (not result.get('accepted') or not result.get('registered_verified') or not owner or owner.get('phase') != 'enabled'
            or (owner['token'], owner['port']) != (result.get('token'), result.get('port'))):
        raise RuntimeError('正式保护缺少完整提交回执，请先核对状态。')
    describe_active(transaction, owner, local_pf, report)
