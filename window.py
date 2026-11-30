"""Timed local PF trial. Only the fixed, packaged system-shell program runs as root."""
import ipaddress
import os
import secrets
import select
import subprocess
import time


# One already-authorised local worker owns the anchors and PF reference from setup
# through rollback. A closed control pipe or timeout causes local cleanup. It does
# not depend on another sudo invocation, parent process, network or chat connection.
WORKER = r'''
export LC_ALL=C
# Keep replies away from bash 3.2's stdio buffer. On EPIPE the builtin printf
# can leave bytes buffered that subsequent command substitutions inherit.
exec 3>&1
exec >/dev/null
say() { /usr/bin/printf "$@" >&3; }
set -u
set -f
pf=/sbin/pfctl
case "$1" in (*[!0-9a-f]*|'') exit 2;; esac
[[ ${#1} == 12 && ( "$2" == 0 || "$2" == 1 ) ]] || exit 2
guard="com.apple/000.000.cxog-$1"
fault="com.apple/000.000.cxof-$1"
use_guard=$2
before=Unknown
token=''
ref=0
own_guard=0
own_fault=0
fault_until=0
full_until=0
expired=0
fault_count=0
# fields for cleanup reporting: a rule not installed is already absent.
fclear=1
gclear=1
released=1
err() { say 'ERROR %s\n' "$1"; exit 1; }
info() {
  local out
  out=$("$pf" -s info 2>/dev/null) || return 1
  case "$out" in (*'Status: Enabled'*) echo Enabled;; (*'Status: Disabled'*) echo Disabled;; (*) return 1;; esac
}
ruleset() { "$pf" -a "$1" -s rules 2>/dev/null; }
belongs() {
  local out="$1" prefix="$2" line
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ "$line" == 'block '* && "$line" == *' on en0 '* && "$line" =~ label\ \"(${prefix}[0-9]+)\" ]] || return 1
  done <<< "$out"
}
clear_own() {
  local a="$1" prefix="$2" rules trial
  for trial in 1 2 3; do
    if rules=$(ruleset "$a") && belongs "$rules" "$prefix"; then
      [[ -z "$rules" ]] && return 0
      if "$pf" -a "$a" -F rules >/dev/null 2>&1 && rules=$(ruleset "$a") && [[ -z "$rules" ]]; then return 0; fi
    fi
  done
  return 1
}
clear_fault() {
  if ((own_fault)); then
    clear_own "$fault" cxof || return 1
    own_fault=0
    fclear=1
  fi
  fault_until=0
}
cleanup() {
  trap - EXIT
  clear_fault || :
  if ((own_guard)) && clear_own "$guard" cxog; then own_guard=0; gclear=1; fi
  if ((ref)) && [[ "$token" =~ ^[0-9]+$ ]] && "$pf" -X "$token" >/dev/null 2>&1; then released=1; ref=0; fi
  local after
  after=$(info) || after=Unknown
  say 'AUDIT %s %s %s %s %s\n' "$before" "$after" "$fclear" "$gclear" "$released"
}
trap cleanup EXIT
trap '' HUP INT TERM PIPE
before=$(info) || err pf-status
master=$("$pf" -s rules 2>/dev/null) || err main-rules
printf '%s\n' "$master" | /usr/bin/grep -Eq '^anchor "com\.apple/\*"( all)?[[:space:]]*$' || err anchor-hook
for a in "$fault" "$guard"; do
  old=$(ruleset "$a") || err list-anchor
  [[ -z "$old" ]] || err occupied-anchor
done
# Take only our own reference. Existing PF users keep theirs. Token is retained
# inside the root worker (it does not depend on a future sudo ticket).
enable_output=$("$pf" -E 2>&1) || err pf-reference
ref=1
released=0
if [[ "$enable_output" =~ Token[[:space:]]*:[[:space:]]*([0-9]+) ]]; then
  token=${BASH_REMATCH[1]}
else
  err unknown-pf-token
fi
[[ $(info) == Enabled ]] || err enable-pf
load() {
  local a="$1" text="$2"
  printf '%s\n' "$text" | "$pf" -n -a "$a" -f - >/dev/null 2>&1 || return 1
  printf '%s\n' "$text" | "$pf" -a "$a" -f - >/dev/null 2>&1
}
sum_labels() {
  local a="$1" prefix="$2" count="$3" rows
  rows=$("$pf" -a "$a" -s labels 2>/dev/null) || return 1
  printf '%s\n' "$rows" | /usr/bin/awk -v p="$prefix" -v n="$count" '
    NF { if ($1 !~ ("^" p "[0-9]+$") || $3 !~ /^[0-9]+$/ || seen[$1]++) exit 1; total += $3; k++ }
    END { if (k != n) exit 1; for(i=0;i<n;i++) if (!(p i in seen)) exit 1; printf "%.0f\n", total }
  '
}
check_anchor() {
  local a="$1" p="$2" n="$3" current
  current=$(ruleset "$a") && belongs "$current" "$p" && sum_labels "$a" "$p" "$n" >/dev/null
}
if ((use_guard)); then
  i=0; lines=''
  for family in inet inet6; do
    for proto in udp tcp; do
      lines+="block drop out quick on en0 $family proto $proto from any to any port = 53 label \"cxog$i\""$'\n'
      ((i++))
    done
  done
  own_guard=1; gclear=0
  load "$guard" "$lines" && check_anchor "$guard" cxog 4 || err install-guard
fi
full_until=$((SECONDS+120))
say 'READY %s\n' "$before"
while :; do
  ((SECONDS < full_until)) || exit 0
  if ((fault_until && SECONDS >= fault_until)); then
    clear_fault || err fault-rollback
    expired=1
  fi
  remaining=$((full_until-SECONDS))
  if ((fault_until && fault_until-SECONDS < remaining)); then remaining=$((fault_until-SECONDS)); fi
  ((remaining > 0)) || continue
  IFS= read -r -t "$remaining" line
  rc=$?
  if ((rc != 0)); then
    # Some bash builds report 1 for both timeout and EOF. If a scheduled
    # deadline has arrived, process it at the top, otherwise EOF means rollback.
    if ((rc > 128 || SECONDS >= full_until || (fault_until && SECONDS >= fault_until))); then continue; fi
    exit 0
  fi
  if ((fault_until && SECONDS >= fault_until)); then clear_fault || err fault-rollback; expired=1; fi
  ((SECONDS < full_until)) || exit 0
  case "$line" in
    (CHECK)
      [[ $(info) == Enabled ]] || err pf-disabled
      if ((use_guard)); then check_anchor "$guard" cxog 4 || err guard-changed; fi
      ((expired == 0)) || err fault-expired
      if ((own_fault)); then check_anchor "$fault" cxof "$fault_count" || err fault-changed; fi
      say 'OK\n';;
    ('FAULT '*)
      ((fault_count == 0 && own_fault == 0 && expired == 0 && full_until-SECONDS > 19)) || err fault-window
      IFS=' ' read -r -a parts <<< "${line#FAULT }"
      count=${#parts[@]}; ((count >= 1 && count <= 6)) || err peer-count
      lines=''; i=0
      for record in "${parts[@]}"; do
        IFS=, read -r src dst port extra <<< "$record"
        [[ -z "$extra" && "$src" =~ ^[a-fA-F0-9:.]+$ && "$dst" =~ ^[a-fA-F0-9:.]+$ && "$port" =~ ^[1-9][0-9]{0,4}$ ]] || err peer-format
        ((port <= 65535 && port != 53 && port != 853)) || err peer-port
        family=inet
        if [[ "$src" == *:* && "$dst" == *:* ]]; then family=inet6; elif [[ "$src$dst" == *:* ]]; then err peer-family; fi
        lines+="block drop out quick on en0 $family proto tcp from $src to $dst port = $port label \"cxof$i\""$'\n'
        ((i++))
      done
      own_fault=1; fclear=0; fault_count=$count; fault_until=$((SECONDS+16))
      load "$fault" "$lines" && check_anchor "$fault" cxof "$fault_count" || err install-fault
      say 'OK\n';;
    (HITS)
      ((own_fault && !expired)) || err inactive-fault
      n=$(sum_labels "$fault" cxof "$fault_count") || err fault-counters
      say 'COUNT %s\n' "$n";;
    (GUARDHITS)
      n=0
      if ((use_guard)); then n=$(sum_labels "$guard" cxog 4) || err guard-counters; fi
      say 'COUNT %s\n' "$n";;
    (RECOVER)
      ((own_fault && !expired)) || err inactive-fault
      clear_fault || err fault-rollback
      say 'OK\n';;
    (DONE) exit 0;;
    (*) err invalid-operation;;
  esac
done
'''


class Window:
    def __init__(self, dnsguard=False):
        if type(dnsguard) is not bool:
            raise ValueError('Expected boolean DNS protection setting')
        self.dnsguard = dnsguard
        self.worker = None
        self.buffer = bytearray()
        self.fault_active = False
        self.audit = dict(cleaned=False)
        self._closing = False

    def _line(self, timeout=8):
        deadline = time.monotonic() + timeout
        fd = self.worker.stdout.fileno()
        while b'\n' not in self.buffer:
            span = deadline - time.monotonic()
            if span <= 0 or not select.select([fd], [], [], max(0, span))[0]:
                raise RuntimeError('Local PF worker did not reply before its deadline')
            chunk = os.read(fd, 8192)
            if not chunk:
                raise RuntimeError('Local PF worker exited without its expected reply')
            self.buffer.extend(chunk)
        line, _, tail = self.buffer.partition(b'\n')
        self.buffer = bytearray(tail)
        return line.decode('ascii').strip()

    def _read_audit(self, line):
        fields = line.split()
        if len(fields) != 6 or fields[0] != 'AUDIT':
            return False
        _, before, after, f, g, t = fields
        self.audit.update(pf_before=before, pf_after=after, fault_removed=f == '1',
                          guard_removed=g == '1', token_released=t == '1',
                          cleaned=f == g == t == '1' and before == after and after in ('Disabled','Enabled'))
        return True

    def _expect(self, prefix):
        reply = self._line()
        if self._read_audit(reply):
            raise RuntimeError('Local PF worker already rolled back; phase cannot be accepted')
        if reply.startswith('ERROR '):
            raise RuntimeError('Local PF trial stopped: ' + reply[6:])
        if (prefix == 'OK' and reply != 'OK') or (prefix != 'OK' and not reply.startswith(prefix + ' ')):
            raise RuntimeError('Unexpected local PF worker reply')
        return reply

    def _send(self, command, prefix):
        self.worker.stdin.write((command + '\n').encode('ascii'))
        self.worker.stdin.flush()
        return self._expect(prefix)

    def __enter__(self):
        if os.geteuid() == 0:
            raise RuntimeError('Start the trial as the ordinary logged-in user')
        key = secrets.token_hex(6)
        self.audit.update(fault_anchor='com.apple/000.000.cxof-' + key,
                          guard_anchor='com.apple/000.000.cxog-' + key)
        argv = ['/usr/bin/sudo', '-n', '/usr/bin/env', '-i','PATH=/usr/bin:/bin:/usr/sbin:/sbin',
                'LC_ALL=C', '/bin/bash','--noprofile','--norc','-c',WORKER,'dns-local-window',
                key,str(int(self.dnsguard))]
        self.worker = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, bufsize=0, close_fds=True)
        try:
            ready = self._expect('READY')
            self.audit['pf_before'] = ready.split()[1]
            return self
        except BaseException:
            self.close()
            raise

    def check(self):
        self._send('CHECK', 'OK')

    def fault(self, peers):
        records = set()
        for source, destination, raw_port in peers:
            src, dst, port = ipaddress.ip_address(source), ipaddress.ip_address(destination), int(raw_port)
            if (src.version != dst.version or not dst.is_global or not 0 < port <= 65535 or port in (53,853)
                    or src.is_unspecified or src.is_loopback or src.is_multicast or dst.is_multicast):
                raise RuntimeError('Unexpected upstream endpoint; no interruption')
            records.add(f'{src},{dst},{port}')
        if not 1 <= len(records) <= 6:
            raise RuntimeError('Unexpected number of upstream endpoints; no interruption')
        self._send('FAULT ' + ' '.join(sorted(records)), 'OK')
        self.fault_active = True

    def hits(self):
        count = int(self._send('HITS', 'COUNT').split()[1])
        self.audit['fault_hit_packets'] = count
        return count

    def guard_hits(self):
        return int(self._send('GUARDHITS', 'COUNT').split()[1])

    def recover(self):
        self._send('RECOVER', 'OK')
        self.fault_active = False

    def close(self):
        if self.worker is None or self._closing:
            return
        self._closing = True
        try:
            try:
                self.worker.stdin.close()  # EOF requests immediate cleanup regardless of terminal or sudo ticket.
            except (OSError, ValueError):
                pass
            deadline = time.monotonic() + 10
            while 'pf_after' not in self.audit and time.monotonic() < deadline:
                try:
                    line = self._line(max(.1, deadline - time.monotonic()))
                except (RuntimeError, OSError):
                    break
                self._read_audit(line)
            try:
                self.worker.wait(timeout=4)
            except subprocess.TimeoutExpired:
                # The independent root worker still has its own deadlines.
                self.audit['worker_exit_unconfirmed'] = True
        finally:
            self.worker.stdout.close()

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        if not self.audit['cleaned']:
            raise RuntimeError('Temporary PF rollback or initial PF status could not be independently confirmed')
        return False
