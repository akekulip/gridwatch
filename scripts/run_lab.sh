#!/usr/bin/env bash
# GridWatch LIVE lab: run the real simulator + HMI + attacks and capture the traffic.
# This exercises the actual pymodbus PLC (not the crafted pcap). Packet capture on the
# loopback needs root, so the capture step uses sudo.
#
# Usage:  sudo scripts/run_lab.sh
# Then:   scripts/run_detection.sh   (analyze the captured pcap)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PY="$REPO/.venv/bin/python"
PCAP="$REPO/capture/gridwatch-live.pcap"
PORT=5020

[[ -x "$PY" ]] || { echo "run 'uv sync' in $REPO first"; exit 1; }

cleanup() {
  [[ -n "${CAP_PID:-}" ]] && kill "$CAP_PID" 2>/dev/null || true
  [[ -n "${PLC_PID:-}" ]] && kill "$PLC_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo ">> starting PLC (Modbus TCP 127.0.0.1:$PORT)"
"$PY" "$REPO/plc/tank_plc.py" --port "$PORT" >"$REPO/capture/plc.log" 2>&1 &
PLC_PID=$!
sleep 2

echo ">> starting capture -> $PCAP  (needs root)"
tcpdump -i lo -w "$PCAP" "tcp port $PORT" >/dev/null 2>&1 &
CAP_PID=$!
sleep 1

echo ">> HMI baseline traffic (12s)"
"$PY" "$REPO/hmi/hmi_poller.py" --port "$PORT" --seconds 12 &
HMI_PID=$!
sleep 4

echo ">> attack 1: unauthorized write"
( cd "$REPO/attacker" && "$PY" attack_unauthorized_write.py --port "$PORT" )
echo ">> attack 2: recon scan"
( cd "$REPO/attacker" && "$PY" attack_scan.py --port "$PORT" )
echo ">> attack 3: replay flood"
( cd "$REPO/attacker" && "$PY" attack_replay.py --port "$PORT" )

wait "$HMI_PID" 2>/dev/null || true
sleep 1
echo ">> done. analyze with:  scripts/run_detection.sh $PCAP"
