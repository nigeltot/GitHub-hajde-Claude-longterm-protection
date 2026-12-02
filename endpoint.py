"""Read-only preflight for Shadowrocket on the current Mac. Do not log peers or settings."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import sqlite3
import subprocess
import uuid


GROUP = Path.home() / 'Library/Group Containers/group.com.liguangming.Shadowrocket'
PREFS = GROUP / 'Library/Preferences/group.com.liguangming.Shadowrocket.plist'
PROFILE = Path.home() / 'Library/Containers/com.liguangming.Shadowrocket/Data/Documents/Databases/default.db'
SELECTED = 'group.com.liguangming.SelectedServerUUID'
INCLUDE_ALL = 'group.com.liguangming.TunnelIncludeAllNetworksKey'


def _read(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('Local read-only check did not finish') from None
    if result.returncode:
        raise RuntimeError('Local read-only check failed: ' + Path(args[0]).name)
    return result.stdout


def _prefs():
    prefs = plistlib.loads(PREFS.read_bytes())
    if not isinstance(prefs, dict) or not isinstance(prefs.get(SELECTED), str):
        raise RuntimeError('Missing selected node preference')
    if not isinstance(prefs.get(INCLUDE_ALL), bool):
        raise RuntimeError('Missing Include All Networks preference')
    return prefs


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _uuid(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise RuntimeError('Invalid node identifier') from None


def snapshot():
    """Return JSON-safe before/after values. Identifiers, DNS and rule contents are hashed."""
    prefs = _prefs()
    dns = _read(['/usr/sbin/networksetup', '-getdnsservers', 'Wi-Fi']).strip()
    wifi = _read(['/usr/sbin/networksetup', '-getairportpower', 'en0']).strip().rsplit(': ', 1)[-1]
    vpn = _read(['/usr/sbin/scutil', '--nc', 'status', 'Shadowrocket']).splitlines()
    if wifi not in ('On', 'Off') or not vpn or not dns:
        raise RuntimeError('Unknown Wi-Fi, VPN, or DNS state')
    # immutable=1 never creates WAL/SHM sidecars. If there is a nonempty hot journal,
    # the immutable view could omit recent edits, so do not rely on that snapshot.
    journals = [Path(str(PROFILE) + suffix) for suffix in ('-wal', '-journal')]
    def profile_token():
        if any(f.exists() and f.stat().st_size for f in journals):
            raise RuntimeError('Active profile journal makes the read-only snapshot ambiguous')
        info = PROFILE.stat()
        return info.st_ino, info.st_mtime_ns, info.st_size
    before = profile_token()
    con = sqlite3.connect(PROFILE.as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        rows = list(con.execute('SELECT docid,section,name,value,option,ext,remarks,created FROM config ORDER BY docid'))
    finally:
        con.close()
    if before != profile_token() or not rows:
        raise RuntimeError('Active profile changed during readback')
    profile = _digest(json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode())
    return dict(wifi=wifi, vpn=vpn[0], wifi_dns_digest=_digest(dns.encode()), include_all=prefs[INCLUDE_ALL],
                selected_digest=_digest(_uuid(prefs[SELECTED]).encode()), profile_digest=profile,
                profile_rows=len(rows), pf_conf_digest=_digest(Path('/etc/pf.conf').read_bytes()))


def _archive_scalar(value, objects):
    for _ in range(8):
        if isinstance(value, plistlib.UID):
            if not 0 <= value.data < len(objects):
                break
            value = objects[value.data]
        elif isinstance(value, dict) and 'NS.string' in value:
            value = value['NS.string']
        elif value is None or isinstance(value, str):
            return None if value == '$null' else value
        else:
            break
    raise RuntimeError('Unsupported server archive field')


def _outer_config(selected):
    archive = plistlib.loads((GROUP / 'ServerManager').read_bytes())
    if archive.get('$archiver') != 'NSKeyedArchiver' or not isinstance(archive.get('$objects'), list):
        raise RuntimeError('Unknown server archive format')
    objects = archive['$objects']
    nodes = {}
    port_counts = {}
    for row in objects:
        if not isinstance(row, dict) or not isinstance(row.get('$class'), plistlib.UID):
            continue
        ref = row['$class'].data
        if not 0 <= ref < len(objects) or not isinstance(objects[ref], dict):
            raise RuntimeError('Unexpected archived class')
        if objects[ref].get('$classname') != 'DLWServer':
            continue
        node = _uuid(_archive_scalar(row.get('uuid'), objects))
        if node in nodes:
            raise RuntimeError('Duplicate server identifier')
        host = _archive_scalar(row.get('host'), objects)
        port = _archive_scalar(row.get('port'), objects)
        if not host or not isinstance(port, str) or not port.isascii() or not port.isdigit() or not 0 <= int(port) <= 65535:
            raise RuntimeError('Incomplete archived server details')
        chain = _archive_scalar(row.get('chain'), objects)
        nodes[node] = (host, int(port), _uuid(chain) if chain else None)
        port_counts[int(port)] = port_counts.get(int(port), 0) + 1
    visited = set()
    while selected in nodes and selected not in visited:
        visited.add(selected)
        host, port, selected = nodes[selected]
        if not port:
            raise RuntimeError('Selected chain contains a placeholder port')
        if not selected:
            return host, port, port_counts[port]
    raise RuntimeError('Selected chain is missing or cyclic')


def _uncommon(port):
    if port <= 1023 or port in {1080, 3128, 5353, 5355, 8000, 8080, 8443, 8888, 9090, 10808, 18080}:
        return False
    return not re.search(r'^\S+\s+' + str(port) + r'/tcp\b', Path('/etc/services').read_text(), re.M)


def _socket(value):
    host, delim, port = value.rpartition(':')
    if not delim or not port.isdigit():
        raise ValueError()
    return ipaddress.ip_address(host.strip('[]').split('%', 1)[0]), int(port)


def outer_peers():
    """Return [(physical source IP, public remote IP, numeric port)] without performing DNS resolution."""
    selected = _uuid(_prefs()[SELECTED])
    host, port, uses = _outer_config(selected)
    if port in (53, 853):
        raise RuntimeError('DNS destination port is ineligible for outage simulation')
    try:
        literal = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        literal = None
    if literal is None:
        labels = host.rstrip('.').split('.')
        if (len(labels) < 2 or len(host) > 254 or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', lbl) for lbl in labels)
                or uses != 1 or not _uncommon(port)):
            raise RuntimeError('Hostname cannot be associated with a unique uncommon outer port')
    elif not literal.is_global or literal.is_multicast:
        raise RuntimeError('Outer endpoint is not a public unicast address')
    candidates = established_outer_peers(port, literal)
    if selected != _uuid(_prefs()[SELECTED]) or (host, port, uses) != _outer_config(selected):
        raise RuntimeError('Selected upstream changed during preflight')
    return candidates


def established_outer_peers(port, literal=None):
    """Inspect only kernel socket/route inventory for a previously enrolled outer port."""
    if type(port) is not int or not 1 <= port <= 65535 or port in (53, 853):
        raise RuntimeError('Ineligible upstream port')
    addrs = set()
    for value in re.findall(r'^\s*inet6?\s+(\S+)', _read(['/sbin/ifconfig', 'en0']), re.M):
        addrs.add(ipaddress.ip_address(value.split('%', 1)[0]))
    resolvers = set()
    for value in re.findall(r'nameserver\[\d+\]\s*:\s*(\S+)', _read(['/usr/sbin/scutil', '--dns'])):
        try:
            resolvers.add(ipaddress.ip_address(value.split('%', 1)[0]))
        except ValueError:
            raise RuntimeError('Unknown system resolver address') from None
    pids = _read(['/usr/bin/pgrep', '-x', 'MacPacketTunnel']).split()
    if len(pids) != 1 or not pids[0].isdigit():
        raise RuntimeError('No unique active packet tunnel process')
    identity = _read(['/bin/ps', '-p', pids[0], '-o', 'uid=,comm=']).strip().split(None, 1)
    if (len(identity) != 2 or identity[0] != str(os.getuid()) or '/Shadowrocket.app/' not in identity[1]
            or not identity[1].endswith('/MacPacketTunnel')):
        raise RuntimeError('Unexpected tunnel executable or owner')
    listing = _read(['/usr/sbin/lsof', '-nP', '-a', '-p', pids[0], '-iTCP', '-sTCP:ESTABLISHED', '-Fn'])
    candidates = set()
    for line in listing.splitlines():
        if not line.startswith('n') or '->' not in line:
            continue
        local, remote = line[1:].split()[0].split('->', 1)
        try:
            src, _ = _socket(local)
            dst, sock_port = _socket(remote)
        except ValueError:
            raise RuntimeError('Unknown established socket format') from None
        if sock_port != port or src not in addrs or (literal is not None and dst != literal):
            continue
        if not dst.is_global or dst.is_multicast or dst in resolvers or dst == src or dst.version != src.version:
            raise RuntimeError('An apparent outer peer has an ineligible address')
        candidates.add((src, dst, port))
    if not 1 <= len(candidates) <= 6:
        raise RuntimeError('No bounded set of established outer connections')
    return sorted(candidates, key=lambda x: (x[0].version, int(x[0]), int(x[1]), x[2]))


if __name__ == '__main__':
    if os.geteuid() == 0:
        raise SystemExit('Use the logged-in user for read-only checks')
    current = snapshot()
    print('Wi-Fi', current['wifi'], 'VPN', current['vpn'], 'include all', current['include_all'],
          'profile rows', current['profile_rows'], 'eligible tuples', len(outer_peers()))
