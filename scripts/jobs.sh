#!/usr/bin/env bash
# Background jobs behind the "Shirudo - CVE exposure" dashboard. Pid files and logs live in ../logs.
#   jobs.sh start          exposure.py --loop 300 for the real hosts (namespace default)
#   jobs.sh start --sim    ... and the simulated fleet: sim_fleet.py --loop 120 --exposure (needs the test collector on 4319)
#   jobs.sh stop           stop both
#   jobs.sh status
cd "$(dirname "$0")"
LOGS=../logs; mkdir -p "$LOGS"
running() { [ -f "$LOGS/$1.pid" ] && kill -0 "$(cat "$LOGS/$1.pid")" 2>/dev/null; }
start() {   # name, command...
  local n="$1"; shift
  if running "$n"; then echo "$n already running (pid $(cat "$LOGS/$n.pid"))"; return; fi
  nohup "$@" >>"$LOGS/$n.log" 2>&1 &
  echo $! >"$LOGS/$n.pid"; echo "started $n (pid $!)"
}
case "${1:-status}" in
  start) start exposure python3 -u exposure.py --loop 300
         if [ "${2:-}" = "--sim" ]; then start sim-fleet python3 -u sim_fleet.py --loop 120 --exposure; fi ;;
  stop)  for n in exposure sim-fleet; do
           if running "$n"; then kill "$(cat "$LOGS/$n.pid")" && echo "stopped $n"; fi; rm -f "$LOGS/$n.pid"
         done ;;
  status) for n in exposure sim-fleet; do running "$n" && echo "$n running (pid $(cat "$LOGS/$n.pid"))" || echo "$n stopped"; done ;;
  *) sed -n 2,7p "$0" ;;
esac
