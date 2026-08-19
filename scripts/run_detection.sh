#!/usr/bin/env bash
# Run Suricata over a GridWatch pcap and summarize the alerts by signature.
# Usage: scripts/run_detection.sh [path/to.pcap]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PCAP="${1:-$REPO/capture/gridwatch.pcap}"
CFGDIR="$REPO/detection/suricata"
OUT="$CFGDIR/output"

if [[ ! -f "$PCAP" ]]; then
  echo "pcap not found: $PCAP"
  echo "generate it first:  python scripts/make_pcap.py $PCAP"
  exit 1
fi
# Absolute path: run_detection cds into the Suricata config dir before invoking it.
PCAP="$(cd "$(dirname "$PCAP")" && pwd)/$(basename "$PCAP")"

mkdir -p "$OUT"
rm -f "$OUT/fast.log" "$OUT/eve.json"

echo ">> Running Suricata over $(basename "$PCAP")"
( cd "$CFGDIR" && suricata -c suricata.yaml -r "$PCAP" -l output >/dev/null 2>&1 )

echo
echo "==================== GRIDWATCH DETECTION SUMMARY ===================="
if [[ ! -s "$OUT/fast.log" ]]; then
  echo "No alerts. (Check that the pcap contains attack traffic.)"
  exit 0
fi

# Count alerts per signature id + message.
awk -F'\\[\\*\\*\\]' '{print $2}' "$OUT/fast.log" \
  | sed -E 's/^ *\[[0-9]+:([0-9]+):[0-9]+\] */sid \1  /' \
  | sort | uniq -c | sort -rn \
  | awk '{ n=$1; $1=""; sub(/^ +/,""); printf "  %5d x  %s\n", n, $0 }'

echo
echo "-- Source attribution (alerts must come only from the attacker 127.0.0.2) --"
grep -oE '127\.0\.0\.[0-9]+:[0-9]+ ->' "$OUT/fast.log" | awk '{print $1}' | cut -d: -f1 | sort | uniq -c
echo "===================================================================="
echo "Full alert log: $OUT/fast.log   |   Structured events: $OUT/eve.json"
