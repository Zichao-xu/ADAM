import os, subprocess, time, signal

DEV = "6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB"
BID = "com.example.cyanide"
WORK = "/private/tmp/cy_p1_sb_run"
os.makedirs(WORK, exist_ok=True)

def run(args, timeout=60):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except Exception as e:
        return -1, str(e)

def sh(*args, timeout=60):
    return run(["xcrun", "devicectl"] + list(args), timeout=timeout)

def get_pids(name):
    rc, out = sh("device", "info", "processes", "--device", DEV, timeout=30)
    pids = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and name in parts[1]:
            pids.append(int(parts[0]))
    return pids

def pull(src_rel, dst_path):
    if os.path.exists(dst_path):
        os.remove(dst_path)
    try:
        rc, out = sh("device", "copy", "from", "--device", DEV,
                     "--domain-type", "appDataContainer", "--domain-identifier", BID,
                     "--source", src_rel, "--destination", dst_path, timeout=25)
        return rc == 0 and os.path.exists(dst_path)
    except Exception:
        return False

def kill_wechat():
    for wpid in get_pids("/WeChat.app/WeChat"):
        sh("device", "process", "terminate", "--device", DEV, "--pid", str(wpid), "--kill")
        print(f"Killed WeChat pid={wpid}", flush=True)

print("lockState:", sh("device", "info", "lockState", "--device", DEV)[1].strip().replace("\n"," | "), flush=True)
for p in get_pids("/Cyanide.app/Cyanide"):
    sh("device", "process", "terminate", "--device", DEV, "--pid", str(p))
    print(f"SIGTERM existing Cyanide pid={p}", flush=True)
for _ in range(12):
    time.sleep(1)
    if not get_pids("/Cyanide.app/Cyanide"): break
kill_wechat()
print("Settling 50s...", flush=True)
time.sleep(50)
kill_wechat()

live_old = os.path.join(WORK, "live_before.log")
old_len = 0
if pull("Documents/live.log", live_old):
    old_len = os.path.getsize(live_old)
print("Existing live.log bytes:", old_len, flush=True)

for p in get_pids("/Cyanide.app/Cyanide"):
    sh("device", "process", "terminate", "--device", DEV, "--pid", str(p))
    time.sleep(2)

console_log = os.path.join(WORK, "console.log")
cf = open(console_log, "wb")
launch_cmd = [
    "xcrun", "devicectl", "device", "process", "launch",
    "--device", DEV, "--console", BID,
    "--", "-TerminusSelfTest", "YES",
         "-TerminusNoBulk", "YES",
         "-TerminusProcWalkSelfTest", "YES"
]
print("LAUNCH CMD:", " ".join(launch_cmd), flush=True)
lp = subprocess.Popen(launch_cmd, stdout=cf, stderr=subprocess.STDOUT)
cy_pid = None
for _ in range(20):
    time.sleep(1)
    ps = get_pids("/Cyanide.app/Cyanide")
    if ps:
        cy_pid = ps[0]
        break
print(f"Cyanide launched pid={cy_pid}", flush=True)

t0 = time.time()
last_slice = ""
last_printed_milestone = 0
while time.time() - t0 < 470:
    time.sleep(8)
    cur = os.path.join(WORK, "live_poll.log")
    ok = pull("Documents/live.log", cur)
    if not ok:
        print(f"[{int(time.time()-t0)}s] pull failed (device connection may be down)", flush=True)
        if cy_pid and cy_pid not in get_pids("/Cyanide.app/Cyanide"):
            break
        continue
    data = open(cur, "rb").read()
    last_slice = (data[old_len:] if len(data) >= old_len else data).decode("utf-8", errors="replace")
    # Milestone log lines for operator visibility
    ms = [l for l in last_slice.splitlines() if any(k in l for k in [
        "self-test:", "PROCWALK", "proc_find", "self proc via", "Terminus self-test", "bulk session skipped"])]
    if len(ms) > last_printed_milestone:
        for l in ms[last_printed_milestone:]:
            print("  MS:", l, flush=True)
        last_printed_milestone = len(ms)
    if "PROCWALK_RESULT" in last_slice or "Terminus self-test failed." in last_slice or "refusing to start:" in last_slice:
        time.sleep(10)
        if pull("Documents/live.log", cur):
            data = open(cur, "rb").read()
            last_slice = (data[old_len:] if len(data) >= old_len else data).decode("utf-8", errors="replace")
        break
    if cy_pid and cy_pid not in get_pids("/Cyanide.app/Cyanide"):
        print("Cyanide exited during test", flush=True)
        break

open(os.path.join(WORK, "session_slice.log"), "w").write(last_slice)
print("=== PROCWALK / SELFTEST SUMMARY ===", flush=True)
for l in last_slice.splitlines():
    if any(k in l for k in ["self-test", "PROCWALK", "bulk session skipped", "bulk read session opened", "KBULK", "ready base=", "[DONE]", "passed.", "failed.", "proc_find", "self proc", "kread64 PASS"]):
        print(l[:230], flush=True)

for p in get_pids("/Cyanide.app/Cyanide"):
    print(f"Sending graceful SIGTERM to Cyanide pid={p}", flush=True)
    rc, out = sh("device", "process", "terminate", "--device", DEV, "--pid", str(p))
    print("terminate rc=", rc, out.strip()[:200], flush=True)
for _ in range(20):
    time.sleep(1)
    if not get_pids("/Cyanide.app/Cyanide"):
        print("Cyanide exited cleanly after SIGTERM", flush=True)
        break

time.sleep(2)
final_live = os.path.join(WORK, "live_final.log")
if pull("Documents/live.log", final_live):
    data = open(final_live, "rb").read()
    flog = (data[old_len:] if len(data) >= old_len else data).decode("utf-8", errors="replace")
    open(os.path.join(WORK, "final_slice.log"), "w").write(flog)
    print("=== FINAL SLICE TAIL (non-noisy lines) ===", flush=True)
    clean = [l for l in flog.splitlines() if not any(n in l for n in ["CLEAN_READ PROGRESS", "KREAD RESTORE current", "zero64 ", "write64_max "])]
    print("\n".join(clean[-50:]), flush=True)

if lp and lp.poll() is None:
    lp.send_signal(signal.SIGTERM)
    try: lp.wait(timeout=10)
    except Exception: pass

print("=== POST CHECK ===", flush=True)
print("Cyanide still running pids:", get_pids("/Cyanide.app/Cyanide"), flush=True)
rc, out = sh("device", "info", "lockState", "--device", DEV)
print(out.strip(), flush=True)
rc, mout = sh("device", "info", "files", "--device", DEV,
              "--domain-type", "appDataContainer", "--domain-identifier", BID,
              "--subdirectory", "Documents", "--no-recurse")
print("\n".join([l for l in mout.splitlines() if "bulk_session" in l or "krw-probe" in l]), flush=True)
