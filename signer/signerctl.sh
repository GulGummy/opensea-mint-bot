#!/usr/bin/env bash
# Supervisor signer WalletConnect: start/stop/status/restart/logs.
# Watchdog me-restart daemon kalau proses mati atau heartbeat basi >90s.
# Key/project ID tidak pernah dicetak.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
STATE="${AGENT_WALLET_STATE:-$HOME/.agent-wallet}"
PIDFILE="$STATE/wc-signer.pid"
WPIDFILE="$STATE/wc-signer-watchdog.pid"
LOG="$STATE/wc-signer.log"
HEARTBEAT="$STATE/wc-signer.heartbeat.json"
mkdir -p "$STATE"; chmod 700 "$STATE" 2>/dev/null || true
touch "$LOG"; chmod 600 "$LOG" 2>/dev/null || true

alive() { [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null; }
readpid() { [ -f "$1" ] && cat "$1" 2>/dev/null || true; }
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
  export WALLETCONNECT_PROJECT_ID="$(cat "$STATE/wc-project-id.txt" 2>/dev/null)"
  export AGENT_WALLET_KEY_FILE="${AGENT_WALLET_KEY_FILE:-$HOME/workspace/agent-wallets/private/evm.key}"
  export AGENT_WALLET_SIWE_ORIGIN="${AGENT_WALLET_SIWE_ORIGIN:-https://opensea.io}"
  (cd "$DIR" && exec node wc-signer.js --daemon) >>"$LOG" 2>&1 &
  echo $! > "$PIDFILE"; chmod 600 "$PIDFILE"
}
watchdog() {
  while true; do
    pid="$(readpid "$PIDFILE")"
    if ! alive "$pid" || [ "$(hb_age)" -gt 90 ]; then
      alive "$pid" && kill "$pid" 2>/dev/null
      sleep 1
      echo "$(date -Is) watchdog: restart signer" >>"$LOG"
      start_daemon
      sleep 20
    fi
    sleep 15
  done
}
case "${1:-status}" in
  start)
    if alive "$(readpid "$WPIDFILE")"; then echo "signer watchdog sudah jalan"; exit 0; fi
    start_daemon
    nohup "$0" _watchdog >>"$LOG" 2>&1 &
    echo $! > "$WPIDFILE"; chmod 600 "$WPIDFILE"
    echo "signer daemon + watchdog jalan (log: $LOG)" ;;
  _watchdog) watchdog ;;
  stop)
    for f in "$WPIDFILE" "$PIDFILE"; do
      pid="$(readpid "$f")"; alive "$pid" && kill "$pid" 2>/dev/null; rm -f "$f"
    done
    echo "signer berhenti" ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  status)
    pid="$(readpid "$PIDFILE")"; wpid="$(readpid "$WPIDFILE")"
    if alive "$pid"; then echo "signer: jalan (pid $pid), heartbeat umur $(hb_age)s"; else echo "signer: mati"; fi
    if alive "$wpid"; then echo "watchdog: jalan (pid $wpid)"; else echo "watchdog: mati"; fi
    [ -f "$HEARTBEAT" ] && cat "$HEARTBEAT" ;;
  logs) tail -n "${2:-50}" "$LOG" ;;
  *) echo "pakai: $0 start|stop|status|restart|logs [n]"; exit 2 ;;
esac
