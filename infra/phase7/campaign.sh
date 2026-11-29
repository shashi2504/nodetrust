#!/usr/bin/env bash
# The 10-run campaign in the background, resuming by itself.
#
#   ./campaign.sh start    start it detached (survives closing the terminal)
#   ./campaign.sh stop     stop it (the run in progress is lost, nothing else)
#   ./status.sh            what it is doing; paste this output
#
# evaluate.py stops (exit 2) when this machine loses its network to AWS or the
# AWS session expires. This loop then waits until AWS answers again (after an
# `aws login` if the session expired) and carries on with --upto, so no run is
# repeated and nothing has to be restarted by hand. The machine is kept awake
# with systemd-inhibit while it runs.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
SCEN="A1 A2 A4 A7 A8 A9 A10 A12 A13 A14 A15 A16 A17 A11"
UPTO="${UPTO:-10}"
PIDF="$HERE/campaign.pid"

case "${1:-}" in
start)
  if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
    echo "already running (pid $(cat "$PIDF")); ./status.sh shows it"; exit 0
  fi
  if pgrep -f "evaluate.py run" >/dev/null; then
    echo "an evaluate.py run is already going (not started by this script); stop it first"; exit 1
  fi
  setsid nohup systemd-inhibit --what=sleep:idle --why=nodetrust-campaign \
    "$0" loop >>"$HERE/campaign.log" 2>&1 < /dev/null &
  echo $! >"$PIDF"
  echo "started (pid $!); log: $HERE/campaign.log; check with ./status.sh"
  ;;
stop)
  if [ -f "$PIDF" ]; then
    kill -- -"$(cat "$PIDF")" 2>/dev/null || kill "$(cat "$PIDF")" 2>/dev/null
    pkill -f "evaluate.py run" 2>/dev/null
    rm -f "$PIDF"; echo "stopped"
  else
    echo "not running"
  fi
  ;;
loop)
  tries=0
  while :; do
    python3 -u ./evaluate.py run $SCEN --upto "$UPTO"
    rc=$?
    if [ $rc -eq 0 ]; then
      echo "==> $(date -u +%H:%M:%S) campaign finished: every scenario has $UPTO counted runs"
      break
    fi
    tries=$((tries + 1))
    if [ $tries -gt 50 ]; then
      echo "==> $(date -u +%H:%M:%S) giving up after 50 stops; see the errors above"; break
    fi
    echo "==> $(date -u +%H:%M:%S) evaluate.py stopped (exit $rc); waiting for AWS (run aws login if the session expired)"
    until aws sts get-caller-identity >/dev/null 2>&1; do sleep 300; done
    echo "==> $(date -u +%H:%M:%S) AWS answers again; resuming"
    sleep 30
  done
  rm -f "$PIDF"
  ;;
*)
  sed -n '2,13p' "$0"; exit 1
  ;;
esac
