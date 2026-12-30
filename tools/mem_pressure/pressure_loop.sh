#!/bin/bash
# pressure_loop.sh v3 — 稳定烤机（前台 launch 立即返回 + runid 新鲜度校验）
set -uo pipefail
DEV="<DEVICE_UUID>"
BUNDLE="<PINNED_BUNDLE_ID>"
ROOT="<LOCAL_ROOT>"
CYCLES="${1:-5}"
STAMP=$(date +%H%M%S)
EVID="$ROOT/evidence/pressure_loop_$STAMP"
mkdir -p "$EVID"
echo "pressure_loop v3 cycles=$CYCLES" | tee "$EVID/summary.log"
for cyc in $(seq 1 "$CYCLES"); do
  T0=$(date +%s)
  xcrun devicectl device process launch --device "$DEV" --terminate-existing "$BUNDLE" > "$EVID/launch_$cyc.log" 2>&1
  reached=0; lvl=""; fm=""; elapsed=0
  for t in $(seq 1 40); do
    sleep 3
    xcrun devicectl device copy from --device "$DEV" --source "Documents/mem_pressure.log" \
      --domain-type appDataContainer --domain-identifier "$BUNDLE" \
      --destination "$EVID/p_$cyc.log" >/dev/null 2>&1
    rid=$(grep -oE "runid=[0-9]+" "$EVID/p_$cyc.log" 2>/dev/null | head -1 | cut -d= -f2)
    if [ -n "$rid" ] && [ "$rid" -ge $((T0-5)) ] 2>/dev/null; then
      if grep -q "PRESSURE REACHED" "$EVID/p_$cyc.log" 2>/dev/null; then
        reached=1; elapsed=$(( $(date +%s) - T0 ))
        lvl=$(grep "PRESSURE REACHED" "$EVID/p_$cyc.log" | tail -1 | grep -oE "lvl=[0-9]+" | cut -d= -f2)
        fm=$(grep "PRESSURE REACHED" "$EVID/p_$cyc.log" | tail -1 | grep -oE "free=[0-9]+MB" | cut -d= -f2)
        break
      fi
    fi
  done
  echo "cycle $cyc reached=$reached lvl=$lvl free=$fm t=${elapsed}s" | tee -a "$EVID/summary.log"
  sleep 2
done
echo "=== done ===" | tee -a "$EVID/summary.log"
