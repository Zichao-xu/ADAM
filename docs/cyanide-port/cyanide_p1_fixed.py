import os, subprocess, time, signal, sys

DEV = "6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB"
BID = "com.example.cyanide"
WORK = "/private/tmp/cy_p1_fixed"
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
    rc, out = sh("device", "copy", "from", "--device", DEV,
                 "--domain-type", "appDataContainer", "--domain-identifier", BID,
                 "--source", src_rel, "--destination", dst_path, timeout=30)
    return rc == 0 and os.path.exists(dst_path)

def kill_wechat(tag):
    for wpid in get_pids("/WeChat.app/WeChat"):
        sh("device", "process", "terminate", "--device", DEV, "--pid", str(wpid), "--kill")
        print(f"[{tag}] Killed WeChat pid={wpid}", flush=True)

print("=== 1. Clean reboot ===", flush=True)
t_reboot = time.time()
rc, out = sh("device", "reboot", "--device", DEV, "--style", "full", "--timeout", "120", timeout=150)
print(f"reboot rc={rc} {out.strip()}", flush=True)
t0 = time.time()
unlocked = False
while time.time() - t0 < 240:
    time.sleep(4)
    rc, out = sh("device", "info", "lockState", "--device", DEV, timeout=20)
    if "unlockedSinceBoot: true" in out and "passcodeRequired: false" in out:
        unlocked = True
        print(f"Unlocked after {int(time.time()-t0)}s (reboot started at epoch {int(t_reboot)})", flush=True)
        break
if not unlocked:
    print("ABORT: not unlocked after reboot", flush=True)
    sys.exit(2)

print("dtdeviceinfod pids after reboot:", get_pids("dtdeviceinfod"), flush=True)
kill_wechat("post-unlock")
print("Settling 50s...", flush=True)
time.sleep(50)
kill_wechat("pre-launch")

# Record old live.log size so we slice only this run's output.
live_old = os.path.join(WORK, "live_before.log")
old_len = 0
if pull("Documents/live.log", live_old):
    old_len = os.path.getsize(live_old)
print("Existing live.log bytes:", old_len, flush=True)
if get_pids("/Cyanide.app/Cyanide"):
    print("ABORT: Cyanide already running before launch", flush=True)
    sys.exit(3)

print("=== 2. Launch Cyanide with explicit CLI args ===", flush=True)
console_log = os.path.join(WORK, "console.log")
cf = open(console_log, "wb")
launch_cmd = [
    "xcrun", "devicectl", "device", "process", "launch",
    "--device", DEV, "--console", BID,
    "--", "-TerminusSelfTest", "YES",
         "-TerminusNoBulk", "YES",
         "-TerminusProcWalkSelfTest", "YES"
]
print("CMD:", " ".join(launch_cmd), flush=True)
lp = subprocess.Popen(launch_cmd, stdout=cf, stderr=subprocess.STDOUT)

t_launch = time.time()
cy_pid = None
for _ in range(25):
    time.sleep(1)
    ps = get_pids("/Cyanide.app/Cyanide")
    if ps:
        cy_pid = ps[0]
        break
print(f"Cyanide pid={cy_pid}, console client pid={lp.pid}", flush=True)

t0 = time.time()
last_slice = ""
saw_result = False
while time.time() - t0 < 160:
    time.sleep(4)
    cur = os.path.join(WORK, "live_poll.log")
    if pull("Documents/live.log", cur):
        data = open(cur, "rb").read()
        newdata = data[old_len:] if len(data) >= old_len else data
        last_slice = newdata.decode("utf-8", errors="replace")
    if "PROCWALK_RESULT" in last_slice:
        if not saw_result:
            saw_result = True
            print("Observed PROCWALK_RESULT, waiting 8s for completion message...", flush=True)
            time.sleep(8)
            pull("Documents/live.log", cur)
            data = open(cur, "rb").read()
            last_slice = (data[old_len:] if len(data) >= old_len else data).decode("utf-8", errors="replace")
            break
    if ("Terminus self-test passed." in last_slice or
        "Terminus self-test failed." in last_slice or
        "refusing to start:" in last_slice):
        time.sleep(3)
        pull("Documents/live.log", cur)
        data = open(cur, "rb").read()
        last_slice = (data[old_len:] if len(data) >= old_len else data).decode("utf-8", errors="replace")
        break
    if cy_pid and cy_pid not in get_pids("/Cyanide.app/Cyanide"):
        print("Cyanide process exited during self-test", flush=True)
        break

open(os.path.join(WORK, "session_slice.log"), "w").write(last_slice)
print("=== SESSION SLICE (live.log) ===", flush=True)
print(last_slice, flush=True)

# Graceful SIGTERM only (never --kill / kill -9).
ps_now = get_pids("/Cyanide.app/Cyanide")
if ps_now:
    for p in ps_now:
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
    print("=== FINAL SLICE TAIL ===", flush=True)
    print("\n".join(flog.splitlines()[-60:]), flush=True)

pull("Documents/krw-probe.txt", os.path.join(WORK, "krw-probe.txt"))

if lp.poll() is None:
    lp.send_signal(signal.SIGTERM)
    try:
        lp.wait(timeout=10)
    except Exception:
        pass

print("=== POST CHECK ===", flush=True)
print("Cyanide still running pids:", get_pids("/Cyanide.app/Cyanide"), flush=True)
print("WeChat running pids:", get_pids("/WeChat.app/WeChat"), flush=True)
rc, out = sh("device", "info", "lockState", "--device", DEV)
print(out.strip(), flush=True)
rc, mout = sh("device", "info", "files", "--device", DEV,
              "--domain-type", "appDataContainer", "--domain-identifier", BID,
              "--subdirectory", "Documents", "--no-recurse")
print("bulk_session.open present:", "bulk_session.open" in mout, flush=True)
