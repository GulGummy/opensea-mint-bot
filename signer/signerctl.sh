#!/usr/bin/env bash
# Supervisor signer WalletConnect: start/stop/status/restart/logs.
# Watchdog me-restart daemon kalau proses mati atau heartbeat basi >90s.
# Key/project ID tidak pernah dicetak. Tidak ada auto-approve SIWE/login:
# approval login selalu dari operator (approve-sign.json sekali pakai).
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
STATE="${AGENT_WALLET_STATE:-$HOME/.agent-wallet}"
PIDFILE="$STATE/wc-signer.pid"
WPIDFILE="$STATE/wc-signer-watchdog.pid"
LOG="$STATE/wc-signer.log"
HEARTBEAT="$STATE/wc-signer.heartbeat.json"
PROJECT_ID_FILE="$STATE/wc-project-id.txt"
mkdir -p "$STATE"; chmod 700 "$STATE" 2>/dev/null || true
touch "$LOG"; chmod 600 "$LOG" 2>/dev/null || true

readpid() { [ -f "$1" ] && cat "$1" 2>/dev/null || true; }
# PID safety: a pidfile alone proves nothing (PIDs get reused). Only
# treat a PID as ours when the process is owned by this user AND its
# command line is this signer/watchdog. Never kill an unverified PID.
proc_cmd() { # pid -> command line, empty if gone/unreadable
  if [ -r "/proc/$1/cmdline" ]; then tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null
  else ps -p "$1" -o args= 2>/dev/null; fi
}
proc_uid() {
  if [ -r "/proc/$1/status" ]; then awk '/^Uid:/{print $2}' "/proc/$1/status" 2>/dev/null
  else ps -p "$1" -o uid= 2>/dev/null | tr -d ' '; fi
}
is_ours() { # pid kind(daemon|watchdog)
  local pid="${1:-}" kind="${2:-}" cmd
  case "$pid" in ''|*[!0-9]*) return 1;; esac
  kill -0 "$pid" 2>/dev/null || return 1
  [ "$(proc_uid "$pid")" = "$(id -u)" ] || return 1
  cmd="$(proc_cmd "$pid")"
  case "$kind" in
    daemon)   case "$cmd" in *"node"*"wc-signer.js"*"--daemon"*) return 0;; esac ;;
    watchdog) case "$cmd" in *"signerctl.sh"*" _watchdog"*) return 0;; esac ;;
  esac
  return 1
}
kill_ours() { # pidfile kind: kill only a verified process, drop stale pidfile
  local pid; pid="$(readpid "$1")"
  if is_ours "$pid" "$2"; then kill "$pid" 2>/dev/null; fi
  rm -f "$1"
}
# Secret files must be regular, non-symlink, owner-owned, mode
# exactly 0600 and non-empty (same rule as secure-file.js).
# Values are never printed.
check_secret_file() { # path label
  local f="$1" label="$2" mode owner
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    echo "STOP $label tidak ada / bukan file asli: $f" >&2; return 1; fi
  owner="$(stat -c '%u' "$f" 2>/dev/null || stat -f '%u' "$f" 2>/dev/null)"
  if [ "$owner" != "$(id -u)" ]; then
    echo "STOP $label bukan milik user ini: $f" >&2; return 1; fi
  mode="$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f" 2>/dev/null)"
  case "$mode" in ''|*[!0-9]*) echo "STOP izin $label tidak bisa dicek: $f" >&2; return 1;; esac
  if [ "$mode" != "600" ]; then
    echo "STOP $label harus chmod 600 persis: $f" >&2; return 1; fi
  if [ ! -s "$f" ]; then echo "STOP $label kosong: $f" >&2; return 1; fi
}
hb_age() {
  python3 - "$HEARTBEAT" <<'PY' 2>/dev/null || echo 999999
import json,sys,time
try:
    hb=json.load(open(sys.argv[1])); ts=hb.get("ts") or 0
    if isinstance(ts,str):
        from datetime import datetime
        ts=datetime.fromisoformat(ts.replace("Z","+00:00")).timestamp()
    if ts>10**12: ts/=1000.0
    print(int(time.time()-ts))
except Exception:
    print(999999)
PY
}
start_daemon() {
  check_secret_file "$PROJECT_ID_FILE" "file project ID" || return 1
  # Generic default key location inside the private state dir;
  # override with AGENT_WALLET_KEY_FILE. No workspace-specific path.
  export AGENT_WALLET_KEY_FILE="${AGENT_WALLET_KEY_FILE:-$STATE/evm.key}"
  check_secret_file "$AGENT_WALLET_KEY_FILE" "file key" || return 1
  export WALLETCONNECT_PROJECT_ID="$(cat "$PROJECT_ID_FILE")"
  unset AGENT_WALLET_SIWE_ORIGIN
  (cd "$DIR" && exec node wc-signer.js --daemon) >>"$LOG" 2>&1 &
  echo $! > "$PIDFILE"; chmod 600 "$PIDFILE"
}
watchdog() {
  while true; do
    pid="$(readpid "$PIDFILE")"
    if ! is_ours "$pid" daemon || [ "$(hb_age)" -gt 90 ]; then
      # Kill only if verified ours; a stale/reused PID is left alone.
      if is_ours "$pid" daemon; then kill "$pid" 2>/dev/null; sleep 1; fi
      echo "$(date -Is) watchdog: restart signer" >>"$LOG"
      start_daemon || echo "$(date -Is) watchdog: start gagal (cek file project ID/key)" >>"$LOG"
      sleep 20
    fi
    sleep 15
  done
}
case "${1:-status}" in
  start)
    if is_ours "$(readpid "$WPIDFILE")" watchdog; then echo "signer watchdog sudah jalan"; exit 0; fi
    rm -f "$WPIDFILE"
    start_daemon || exit 1
    nohup "$0" _watchdog >>"$LOG" 2>&1 &
    echo $! > "$WPIDFILE"; chmod 600 "$WPIDFILE"
    echo "signer daemon + watchdog jalan (log: $LOG)" ;;
  _watchdog) watchdog ;;
  stop)
    kill_ours "$WPIDFILE" watchdog
    kill_ours "$PIDFILE" daemon
    echo "signer berhenti" ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  status)
    pid="$(readpid "$PIDFILE")"; wpid="$(readpid "$WPIDFILE")"
    if is_ours "$pid" daemon; then echo "signer: jalan (pid $pid), heartbeat umur $(hb_age)s"; else echo "signer: mati"; fi
    if is_ours "$wpid" watchdog; then echo "watchdog: jalan (pid $wpid)"; else echo "watchdog: mati"; fi
    [ -f "$HEARTBEAT" ] && cat "$HEARTBEAT" ;;
  logs) tail -n "${2:-50}" "$LOG" ;;
  *) echo "pakai: $0 start|stop|status|restart|logs [n]"; exit 2 ;;
esac
