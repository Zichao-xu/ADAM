#!/bin/bash
# Run an on-device DevProbe and archive console + syslog evidence.
# Usage: run_probe.sh <probe_dir_name> [timeout_sec=60] [label] [extra_doc_log_to_pull ...]
# Env: BUILD=1 rebuild via build_probe.sh; BUILD=0 install existing app.
set -uo pipefail
DEV="<DEVICE_UUID>"
ROOT="<LOCAL_ROOT>"
NAME="${1:?probe dir name required}"
TMO="${2:-60}"
LABEL="${3:-$NAME}"
BUILD="${BUILD:-1}"
shift 3 2>/dev/null || true
EXTRA_LOGS=("$@")
DIR="$ROOT/tools/$NAME"
STAMP="$(date +%H%M%S)"
EVID="$ROOT/evidence/${LABEL}_${STAMP}"
LOCK="/tmp/iphone_test.lock"

if [ -e "$LOCK" ]; then echo "LOCK BUSY: $LOCK"; cat "$LOCK/session" 2>/dev/null; exit 2; fi
mkdir -p "$LOCK"; echo "lead run_probe $NAME $STAMP" > "$LOCK/session"
cleanup() { rm -rf "$LOCK"; }
trap cleanup EXIT

mkdir -p "$EVID"
cd "$ROOT"

if [ "$BUILD" = "1" ]; then
  echo "=== build $NAME ==="
  ./tools/build_probe.sh "tools/$NAME" "$STAMP" 2>&1 | tee "$EVID/build.log" | tail -5
  [ -f "$DIR/SegProbe.app/DevProbe" ] || { echo "BUILD FAILED"; exit 3; }
fi

echo "=== install ==="
xcrun devicectl device install app --device "$DEV" "$DIR/SegProbe.app" > "$EVID/install.log" 2>&1
if ! grep -q "databaseUUID\|App installed\|application" "$EVID/install.log"; then
  echo "INSTALL FAILED:"; tail -10 "$EVID/install.log"; exit 4
fi

# capture syslog for the duration of the launch
( timeout $((TMO+8)) idevicesyslog > "$EVID/syslog.log" 2>&1 & echo $! > "$EVID/syslog.pid" )
sleep 1
echo "=== launch (timeout ${TMO}s) ==="
timeout "$TMO" xcrun devicectl device process launch --device "$DEV" --console --terminate-existing com.example.devprobe > "$EVID/console.log" 2>&1
LRC=$?
sleep 2
if [ -f "$EVID/syslog.pid" ]; then kill "$(cat "$EVID/syslog.pid")" 2>/dev/null || true; fi
# wait a moment then make sure syslog process is gone
sleep 0.5
pkill -f "idevicesyslog" 2>/dev/null || true

echo "=== pull document logs ==="
for lg in "${EXTRA_LOGS[@]}"; do
  [ -z "$lg" ] && continue
  out="$EVID/$(basename "$lg")"
  xcrun devicectl device copy from --device "$DEV" --source "Documents/$lg" --domain-type appDataContainer --domain-identifier com.example.devprobe --destination "$out" >/dev/null 2>&1 && echo "pulled $lg -> $out" || echo "WARN: could not pull $lg"
done

# GPU fault timeline
grep -E 'IOGPUFamily\)\[0\] <Fault>|kIOGPUCommandBufferCallbackError|GPURestart' "$EVID/syslog.log" > "$EVID/gpu_faults.txt" 2>/dev/null || true
FAULT_LINES=$(wc -l < "$EVID/gpu_faults.txt" | tr -d ' ')

echo "=== RESULT label=$LABEL launch_rc=$LRC evidence=$EVID ==="
echo "--- console tail ---"
tail -25 "$EVID/console.log"
echo "--- GPU fault lines: $FAULT_LINES ---"
head -30 "$EVID/gpu_faults.txt"
echo "=== EVID=$EVID ==="
