#!/bin/bash -p
# Installed root-owned helper. Only the dedicated filter anchor and our enable
# reference may be changed. The on-disk main ruleset is never loaded or edited.
set -u
set -f
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH BASH_ENV ENV
PF=/sbin/pfctl
RULES=/Library/PrivilegedHelperTools/local.wifi-dns-guard/rules.pf
STATE=/private/var/db/local.wifi-dns-guard
ANCHOR=com.apple/000.000.wifi-dns-guard
IDENTIFIER=local.wifi-dns-guard-v1
REASON=''

problem() { REASON=$1; return 1; }
valid_dir() { [[ -d $STATE && ! -L $STATE && $(/usr/bin/stat -f '%u:%g:%Lp' "$STATE") == 0:0:700 ]]; }
read_boot() { /usr/sbin/sysctl -n kern.bootsessionuuid; }
read_rules() { "$PF" -a "$ANCHOR" -s rules 2>/dev/null; }
has_hook() {
  local main
  main=$("$PF" -s rules 2>/dev/null) || return 1
  /usr/bin/grep -Eq '^anchor "com\.apple/\*"( all)?[[:space:]]*$' <<< "$main"
}
info() {
  local output
  output=$("$PF" -s info 2>/dev/null) || return 1
  if [[ "$output" =~ (^|$'\n')Status:[[:space:]]+(Enabled|Disabled)[[:space:]] ]]; then
    printf '%s\n' "${BASH_REMATCH[2]}"
  else
    return 1
  fi
}
rules_match() {
  local canonical
  canonical=$(/usr/bin/sed 's/port = domain /port = 53 /' <<< "$1")
  [[ -n $canonical && $canonical == "$(< "$RULES")" ]]
}
lock_state() {
  exec 9>> "$STATE/lock" || return 1
  /usr/bin/lockf -s -t "$1" 9
}
owner_valid() {
  [[ -f $STATE/owner && ! -L $STATE/owner && $(< "$STATE/owner") == "$IDENTIFIER $BOOT" ]]
}
set_owner() {
  printf '%s %s\n' "$IDENTIFIER" "$BOOT" > "$STATE/owner.new" &&
    /bin/mv -f "$STATE/owner.new" "$STATE/owner"
}
prepare_owner() {
  local old current
  if owner_valid; then return 0; fi
  current=$(read_rules) || return 1
  if [[ -e $STATE/owner ]]; then
    old=$(< "$STATE/owner")
    [[ $old =~ ^local\.wifi-dns-guard-v1\ [A-Fa-f0-9-]{36}$ ]] || return 1
    [[ -z $current ]] || rules_match "$current" || return 1
    # Kernel references from a previous boot must never be released or reused.
    /bin/rm -f "$STATE/reference" "$STATE/pending" "$STATE/health.json" "$STATE/health.new" || return 1
  else
    [[ -z $current && ! -e $STATE/reference && ! -e $STATE/pending ]] || return 1
  fi
  set_owner
}
# Apple prints PID/process/token/age. Compare tokens as strings, since
# awk's double precision cannot distinguish all uint64_t token values.
refs() {
  local raw
  if ! raw=$("$PF" -s References 2>&1); then
    /usr/bin/grep -Eq '^(pfctl: )?No pf_enabled references$' <<< "$raw" || return 1
  fi
  /usr/bin/awk '
    /No pf_enabled references|No pf starter references held/ { empty=1; next }
    /Process Name/ && /TOKEN/ { header=1; next }
    $1 ~ /^[0-9]+$/ {
      # Timestamp is "N days HH:MM:SS"; process names may contain spaces.
      if (NF < 6 || $(NF-1) != "days" || $(NF-3) !~ /^[0-9]+$/) { invalid=1; next }
      print $(NF-3); n++
    }
    END { if (invalid || !(header || empty || n)) exit 1 }
  ' <<< "$raw"
}
has_token() { /usr/bin/grep -Fqx -- "$2" <<< "$1"; }
token_from_file() {
  local payload
  payload=$(< "$1") || return 1
  if [[ "$payload" =~ (^|$'\n')Token[[:space:]]*:[[:space:]]*([0-9]+)($|$'\n') ]]; then
    printf '%s\n' "${BASH_REMATCH[2]}"
  else
    return 1
  fi
}
finish_pending() {
  # Redirect pfctl into a private journal before the ioctl. A daemon death
  # between pfctl returning and recording the token is then recoverable.
  if [[ -e $STATE/pending ]]; then
    token_from_file "$STATE/pending" >/dev/null || return 1
    /bin/mv -f "$STATE/pending" "$STATE/reference" || return 1
  fi
}
ensure_reference() {
  local settings known token
  finish_pending || { problem 'unreadable PF acquisition journal'; return 1; }
  settings=$(info) && known=$(refs) || { problem 'PF status or references unavailable'; return 1; }
  if [[ -f $STATE/reference ]]; then
    if [[ $(< "$STATE/reference") == borrowed ]]; then
      [[ $settings == Enabled ]] && return 0
    else
      token=$(token_from_file "$STATE/reference") || { problem 'unreadable saved PF reference'; return 1; }
      if has_token "$known" "$token"; then
        if [[ $settings != Enabled ]]; then
          "$PF" -e >/dev/null 2>&1 || { problem 'PF enabled reference is inactive'; return 1; }
        fi
        return 0
      fi
    fi
    /bin/rm -f "$STATE/reference" || return 1
  fi
  if [[ $settings == Enabled && -z $known ]]; then
    # A PF that another tool enabled without -E must stay on after uninstall.
    printf 'borrowed\n' > "$STATE/reference"
    return
  fi
  "$PF" -E > "$STATE/pending" 2>&1 || { problem 'PF reference acquisition failed'; return 1; }
  finish_pending || { problem 'cannot record new PF reference'; return 1; }
  token=$(token_from_file "$STATE/reference") && known=$(refs) && has_token "$known" "$token" ||
    { problem 'new PF reference not confirmed'; return 1; }
}
reconcile() {
  local current
  has_hook || { problem 'waiting for default Apple filter anchor'; return 1; }
  current=$(read_rules) || { problem 'cannot read DNS anchor'; return 1; }
  if [[ -z $current ]]; then
    "$PF" -n -R -a "$ANCHOR" -f "$RULES" >/dev/null 2>&1 &&
      "$PF" -R -a "$ANCHOR" -f "$RULES" >/dev/null 2>&1 &&
      current=$(read_rules) || { problem 'cannot load dedicated filter rules'; return 1; }
  fi
  rules_match "$current" || { problem 'unexpected rules in dedicated anchor'; return 1; }
  ensure_reference
}
status() {
  local token known current mode
  valid_dir && owner_valid || { echo 'inactive: no state for this boot'; return 1; }
  has_hook && [[ $(info) == Enabled ]] && current=$(read_rules) && rules_match "$current" ||
    { echo 'inactive: PF, rule hook or four scoped rules are not ready'; return 1; }
  [[ -s $STATE/reference && ! -e $STATE/pending ]] || { echo 'inactive: no confirmed reference'; return 1; }
  mode=borrowed
  if [[ $(< "$STATE/reference") != borrowed ]]; then
    token=$(token_from_file "$STATE/reference") && known=$(refs) && has_token "$known" "$token" ||
      { echo 'inactive: PF reference unavailable'; return 1; }
    mode=owned
  fi
  printf 'active: en0 TCP/UDP 53 IPv4+IPv6; PF %s\n' "$mode"
}
cleanup() {
  local current token known old
  if [[ ! -e $STATE && ! -L $STATE ]]; then
    current=$(read_rules) && [[ -z $current ]] || { echo 'unexpected anchor without owner' >&2; return 1; }
    return 0
  fi
  valid_dir && lock_state 10 || { echo 'state is unsafe or daemon is still running' >&2; return 1; }
  current=$(read_rules) || return 1
  if [[ -e $STATE/owner ]]; then
    old=$(< "$STATE/owner")
    [[ $old =~ ^local\.wifi-dns-guard-v1\ [A-Fa-f0-9-]{36}$ ]] || return 1
  else
    [[ -z $current && ! -e $STATE/reference && ! -e $STATE/pending ]] || return 1
  fi
  if [[ -n $current ]]; then
    rules_match "$current" || { echo 'unexpected dedicated-anchor contents; cleanup stopped' >&2; return 1; }
    "$PF" -a "$ANCHOR" -F rules >/dev/null 2>&1 &&
      current=$(read_rules) && [[ -z $current ]] || return 1
  fi
  if owner_valid; then
    finish_pending || return 1
    if [[ -e $STATE/reference && $(< "$STATE/reference") != borrowed ]]; then
      token=$(token_from_file "$STATE/reference") && known=$(refs) || return 1
      if has_token "$known" "$token"; then
        "$PF" -X "$token" >/dev/null 2>&1 || return 1
        known=$(refs) && ! has_token "$known" "$token" || return 1
      fi
    fi
  fi
  /bin/rm -f "$STATE/health.json" "$STATE/health.new" "$STATE/owner" "$STATE/owner.new" "$STATE/pending" "$STATE/reference" "$STATE/lock" &&
    /bin/rmdir "$STATE"
}
run() {
  local last='' nap stop=0 monitor='' restart_at=0
  if [[ ! -e $STATE && ! -L $STATE ]]; then /bin/mkdir -m 700 "$STATE" || return 1; fi
  valid_dir && lock_state 0 && prepare_owner || { echo 'unable to claim private DNS guard state' >&2; return 1; }
  # SIGTERM may mean relaunch or shutdown. Preserve the owned anchor and
  # reference; only the explicit bootout+cleanup sequence uninstalls them.
  trap 'stop=1' TERM INT HUP
  trap 'if [[ -n $monitor ]] && ((!stop)); then kill -USR1 "$monitor" 2>/dev/null || :; fi' USR1
  while (( !stop )); do
    REASON=''
    if reconcile; then REASON=ready; fi
    [[ -n $REASON ]] || REASON='cannot reconcile DNS guard'
    if [[ $last != "$REASON" ]]; then
      /usr/bin/logger -t local.wifi-dns-guard "$REASON"
      last=$REASON
    fi
    # Internet checks have a separate bounded worker and never delay PF reconciliation.
    if [[ -n $monitor ]] && ! kill -0 "$monitor" 2>/dev/null; then
      wait "$monitor" 2>/dev/null || :
      monitor=''
      /usr/bin/logger -t local.wifi-dns-guard 'connectivity monitor exited; retry delayed'
      restart_at=$((SECONDS + 120))
    fi
    if [[ $REASON == ready && -z $monitor ]] && ((SECONDS >= restart_at && !stop)); then
      ( trap '' USR1; exec /usr/bin/python3 -I -B /Library/PrivilegedHelperTools/local.wifi-dns-guard/recovery.py --monitor ) 9>&- &
      monitor=$!
    fi
    if [[ $REASON != ready && -n $monitor ]]; then
      kill -TERM "$monitor" 2>/dev/null || :
      wait "$monitor" 2>/dev/null || :
      monitor=''
    fi
    (( stop )) && break
    /bin/sleep 10 9>&- & nap=$!
    while ((!stop)) && kill -0 "$nap" 2>/dev/null; do wait "$nap" 2>/dev/null || :; done
    if (( stop )); then kill "$nap" 2>/dev/null || :; wait "$nap" 2>/dev/null || :; fi
  done
  if [[ -n $monitor ]]; then
    kill -TERM "$monitor" 2>/dev/null || :
    wait "$monitor" 2>/dev/null || :
  fi
}

[[ $EUID == 0 ]] || { echo 'This service operation requires administrator authorization.' >&2; exit 1; }
BOOT=$(read_boot) && [[ $BOOT =~ ^[A-Fa-f0-9-]{36}$ ]] || { echo 'Cannot identify OS boot session.' >&2; exit 1; }
case "${1:-}" in
  run) run ;;
  pf-only) status ;;
  status) status || exit 1; /usr/bin/python3 -I -B /Library/PrivilegedHelperTools/local.wifi-dns-guard/recovery.py --status || echo "health: monitor state unavailable" ;;
  cleanup) cleanup ;;
  *) echo 'Usage: service.sh run|status|cleanup' >&2; exit 2 ;;
esac
