"""Borrow exclusive loopback DNS sockets for a guarded, rollback-only trial."""
import array
from contextlib import contextmanager, ExitStack
import hashlib
import ipaddress
import os
import re
import socket
import subprocess
import sys


# The privileged process only receives an inherited connected Unix socket on
# stdin. It accepts no commands, paths, addresses, ports, DNS names or payload.
# Neither the controller nor the DNS server is imported with root privileges.
BINDER = """import array,os,socket
if os.geteuid() != 0:
    raise SystemExit(2)
with socket.socket(fileno=0) as channel:
    if channel.family != socket.AF_UNIX or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE) != socket.SOCK_STREAM:
        raise SystemExit(3)
    channel.getpeername()
    channel.settimeout(2)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp, socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp:
        port = 53
        udp.bind(('127.0.0.1',port))
        tcp.bind(udp.getsockname())
        tcp.listen(8)
        fds = array.array('i',[udp.fileno(),tcp.fileno()])
        channel.sendmsg([b'B'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,fds)])
"""
BINDER_SHA = '9834c2a4278d9bb1f5598296a8e303de9cf48ac816bd977d86c366c21f969bb9'
CLEAN = {'LC_ALL':'C','PATH':'/usr/bin:/usr/sbin:/bin:/sbin'}


def resolver_conflict(text):
    """Check every active resolver, including scoped and supplemental entries."""
    keys = re.findall(r'^\s*nameserver\[\d+\]\s*:\s*(\S+)\s*$', text, re.M)
    if 'DNS configuration' not in text or not keys:
        raise RuntimeError('system-resolvers-unavailable')
    for name in keys:
        addr = ipaddress.ip_address(name.split('%',1)[0])
        if str(addr) == '127.0.0.1' or str(getattr(addr,'ipv4_mapped',None)) == '127.0.0.1':
            return True
    return False


def existing_listener(text, proto):
    if 'Local Address' not in text or 'Foreign Address' not in text:
        raise RuntimeError('local-port-inventory-unavailable')
    for line in text.splitlines():
        cols = line.split()
        if not cols or not cols[0].startswith(proto):
            continue
        if len(cols) < 5:
            raise RuntimeError('unrecognized-local-port-inventory')
        if cols[3].endswith('.53') and (proto=='udp' or cols[-1]=='LISTEN'):
            return True
    return False


def inventory(args):
    row = subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,
                         errors='replace',env=CLEAN,cwd='/',timeout=4,check=True)
    return row.stdout


def check_dns():
    if resolver_conflict(inventory(['/usr/sbin/scutil','--dns'])):
        raise RuntimeError('loopback-is-already-a-system-resolver')


def receive_pair(channel, port):
    width = array.array('i').itemsize
    packet, metadata, flags, _ = channel.recvmsg(8, socket.CMSG_SPACE(8*width))
    descriptors = []
    sockets = []
    try:
        unexpected = False
        for level, kind, payload in metadata:
            if (level,kind)!=(socket.SOL_SOCKET,socket.SCM_RIGHTS):
                unexpected = True
                continue
            values = array.array('i')
            values.frombytes(payload[:len(payload)//width*width])
            descriptors.extend(values)
            unexpected |= len(payload)%width!=0
        if unexpected or packet!=b'B' or flags & socket.MSG_CTRUNC or len(descriptors)!=2:
            raise RuntimeError('privileged-loopback-sockets-not-received')
        for expected_type in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
            fd = descriptors[0]
            sock = socket.socket(fileno=fd)
            descriptors.pop(0)
            sockets.append(sock)
            sock.set_inheritable(False)
            ip, actual = sock.getsockname()
            if (sock.family!=socket.AF_INET or ip!='127.0.0.1' or (port and actual!=port)
                    or sock.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=expected_type
                    or any(sock.getsockopt(socket.SOL_SOCKET,k) for k in (socket.SO_REUSEADDR,socket.SO_REUSEPORT))):
                raise RuntimeError('invalid-loopback-socket-receipt')
            if expected_type==socket.SOCK_STREAM:
                sock.listen(8)
            port = actual
        return tuple(sockets)
    except BaseException:
        for sock in sockets:
            sock.close()
        raise
    finally:
        for fd in descriptors:
            os.close(fd)


@contextmanager
def _handoff(command, port):
    with ExitStack() as resources:
        local, child = socket.socketpair()
        resources.enter_context(local)
        resources.enter_context(child)
        local.settimeout(6)
        proc = subprocess.Popen(command,stdin=child,stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,cwd='/',env=CLEAN)
        child.close()
        try:
            pair = receive_pair(local,port)
            for sock in pair:
                resources.enter_context(sock)
            if proc.wait(timeout=4):
                raise RuntimeError('privileged-loopback-binder-failed')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=4)
        yield pair


@contextmanager
def bound_dns53(window):
    """Yield UDP and listening TCP in this login user's process. No DNS is sent."""
    if os.geteuid()==0 or sys.platform!='darwin':
        raise RuntimeError('use-login-user-on-mac')
    token = window.runtime().get('runtime_token')
    if not token or window.status().get('phase')!='guard':
        raise RuntimeError('guard-is-not-active')
    check_dns()
    for proto in ('udp','tcp'):
        if existing_listener(inventory(['/usr/sbin/netstat','-an','-p',proto]),proto):
            raise RuntimeError('port-53-already-in-use')
    if hashlib.sha256(BINDER.encode('ascii')).hexdigest()!=BINDER_SHA:
        raise RuntimeError('unreviewed-loopback-binder')
    args = ['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH=/usr/bin:/bin:/usr/sbin:/sbin',
            'LC_ALL=C','/usr/bin/python3','-I','-B','-c',BINDER]
    with _handoff(args,53) as pair:
        check_dns()
        if window.runtime().get('runtime_token')!=token or window.status().get('phase')!='guard':
            raise RuntimeError('guard-changed-during-loopback-bind')
        yield pair
