#!/bin/bash
# orchestrate.sh — 压力 + 竞态编排
# 1. 后台启动 mem_pressure（非 console，让它跑）
# 2. 轮询设备 Documents/mem_pressure.log 等 "PRESSURE REACHED"
# 3. 启动 upt_race 竞态探针（console）
# 4. 压力 app 被杀后重启，循环 N 轮
# Usage: orchestrate.sh [cycles=3]
set -uo pipefail
DEV="<DEVICE_UUID>"
PRESSURE_BUNDLE="<PINNED_BUNDLE_ID>"
RACE_BUNDLE="com.adam.devprobe"
ROOT="<LOCAL_ROOT>"
CYCLES="${1:-3}"
STAMP=$(date +%H%M%S)
EVID="$ROOT/evidence/orchestrate_$STAMP"
mkdir -p "$EVID"

pull_pressure_log() {
  xcrun devicectl device copy from --device "$DEV" \
    --source "Documents/mem_pressure.log" \
    --domain-type appDataContainer --domain-identifier "$PRESSURE_BUNDLE" \
    --destination "$EVID/pressure_$1.log" >/dev/null 2>&1
}

for cyc in $(seq 1 "$CYCLES"); do
  echo "=== cycle $cyc $(date +%H:%M:%S) ===" | tee -a "$EVID/orchestrate.log"
  # launch pressure app in background (no --console, no --terminate-existing wait)
  xcrun devicectl device process launch --device "$DEV" --terminate-existing "$PRESSURE_BUNDLE" > "$EVID/pressure_launch_$cyc.log" 2>&1 &
  LAUNCH_PID=$!
  # poll for PRESSURE REACHED (up to 90s)
  reached=0
  for t in $(seq 1 45); do
    sleep 2
    pull_pressure_log "$cyc"
    if grep -q "PRESSURE REACHED" "$EVID/pressure_$cyc.log" 2>/dev/null; then
      reached=1
      echo "cycle $cyc PRESSURE REACHED at t=$((t*2))s" | tee -a "$EVID/orchestrate.log"
      grep -E "REACHED|RAMP-final" "$EVID/pressure_$cyc.log" | tee -a "$EVID/orchestrate.log"
      break
    fi
  done
  wait $LAUNCH_PID 2>/dev/null
  if [ "$reached" = "1" ]; then
    # launch race probe
    echo "cycle $cyc launching upt_race..." | tee -a "$EVID/orchestrate.log"
    timeout 120 xcrun devicectl device process launch --device "$DEV" --console --terminate-existing "$RACE_BUNDLE" > "$EVID/race_$cyc.log" 2>&1
    echo "cycle $cyc race rc=$?" | tee -a "$EVID/orchestrate.log"
    tail -5 "$EVID/race_$cyc.log" | tee -a "$EVID/orchestrate.log"
  else
    echo "cycle $cyc pressure NOT reached" | tee -a "$EVID/orchestrate.log"
    tail -3 "$EVID/pressure_$cyc.log" 2>/dev/null | tee -a "$EVID/orchestrate.log"
  fi
  sleep 3
done
echo "=== orchestrate done ===" | tee -a "$EVID/orchestrate.log"
