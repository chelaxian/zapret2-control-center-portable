#!/bin/bash
set -u
QFILE=/proc/net/netfilter/nfnetlink_queue
NETNS=${ZAPRET_NETNS:-zapretns}
SERVICE=${ZAPRET_ENGINE_SERVICE:-zapret2-nfqws-ns.service}
THRESH=100
STRIKES=0
while true; do
  sleep 15
  TOTAL=$(ip netns exec "$NETNS" awk '{print $3}' "$QFILE" 2>/dev/null | head -1)
  [[ -z "$TOTAL" ]] && continue
  if (( TOTAL > THRESH )); then
    STRIKES=$((STRIKES + 1))
  else
    STRIKES=0
    continue
  fi
  if (( STRIKES >= 2 )); then
    PID=$(systemctl show -p MainPID --value "$SERVICE")
    logger -t nfqws2-watchdog "queue stuck at $TOTAL packets ($STRIKES checks), killing $PID and restarting"
    kill -9 "$PID" 2>/dev/null || true
    systemctl restart "$SERVICE" 2>/dev/null || systemctl start "$SERVICE"
    STRIKES=0
    sleep 10
  fi
done
