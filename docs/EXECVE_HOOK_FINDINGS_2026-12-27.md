# Update 2026-12-27: Why Installed Development-Signed Apps Die on Spawn (Sandbox `hook..execve` Gate, Not AMFI)

- **Language:** English · [简体中文](EXECVE_HOOK_FINDINGS_2026-12-27.zh-CN.md)
- **Previous report:** [PROGRESS_A19_IOS27.md](PROGRESS_A19_IOS27.md)
- **Device:** iPhone Air (`iPhone18,4`, A19 Pro `T8150`, arm64e), iOS 27.0 (`24A437`), Darwin 27.0.0 (`xnu-13432.2.10~2/RELEASE_ARM64_T8150`)
- **Status:** Research update. **Not** a jailbreak. **No** working rootless bootstrap or Sileo yet.

---

## 1. TL;DR

On 2026-12-27 we isolated why an Apple Development–signed app main binary, **normally installed via `installd` (`devicectl install`)**, fails when spawned from our borrowed-root daemon context:

1. **`posix_spawn` itself returns `rc = 0`** with pure parameters (`attrp = NULL`, `file_actions = NULL`) from `dtdeviceinfod` (`uid = 0`).
2. **The child enters `execve` with `uid = 0` and is immediately killed by kernel Sandbox with `SIGKILL (9)`**, before its `main()` job logic runs. `waitpid` status is `0x0009` (term signal 9), **not** an `EPERM (1)` or `EACCES (13)` spawn return.
3. The kernel log gives the exact policy in one line:
   ```
   kernel(Sandbox)[0] <Error>: Sandbox: hook..execve() killing <unsigned>[pid=644, uid=0]: only launchd is allowed to spawn untrusted binaries
   ```
4. **AMFI is not the gate here.** AMFI logs for the same window show provisioning-profile validation succeeding (`AMFI: profile validated the code signature`), and no AMFI denial for `DevProbe`. The profile had already been explicitly trusted by the user in Settings (launching the app normally via SpringBoard works).
5. Control test in the same batch: `/sbin/mount` spawned from the exact same `dtdeviceinfod` context with identical NULL `attrp`/`file_actions` returned `rc = 0`, child PID 643, and exited cleanly with status `0x0000` (`exit = 0`), printing the full mount table. The Sandbox execve hook only kills *untrusted* binaries when the spawning parent is not `launchd`.

**Conclusion:** the earlier simplified description "custom third-party binaries are blocked by AMFI with EPERM" is incomplete. There are **two distinct gates**:
- **AMFI code-signature / profile validation** (can return `EPERM` at `posix_spawn` for invalid signatures), and
- **Sandbox `hook..execve()` launch policy**: for an `<unsigned>` binary (not carrying static/dynamic trustcache or platform trust), non-`launchd` parents trigger an immediate **SIGKILL of the spawned child after `posix_spawn` has already returned 0**.

The literal rule in the kernel log points directly at the next experiment: perform `posix_spawn` from the **`launchd` (PID 1)** context. That test has **not** been run yet at the time of writing.

---

## 2. Test Setup and Reproducible Batch

Target app: `DevProbe`, bundle id `com.example.devprobe`, Apple Development Team `XXXXXXXXXX`, `get-task-allow = true`, installed normally with `devicectl device install app` and its developer certificate explicitly trusted on the device.

- Binary path (known exact path used in this run):
  `/private/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000001/DevProbe.app/DevProbe`
- `argv = [ "<DevProbe path>", "--job", "/private/var/mobile/Containers/Data/Application/00000000-0000-0000-0000-000000000002/tmp/devprobe_jobs.json", NULL ]`
- `envp = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL }`
- `posix_spawn(&pid, path, NULL /*file_actions*/, NULL /*attrp*/, argv, envp)`

Measured results (evidence: [`devprobe_spawn_excerpt.log`](evidence/2026-12-27/devprobe_spawn_excerpt.log) and [`amfi_and_sandbox_execve_excerpt.log`](evidence/2026-12-27/amfi_and_sandbox_execve_excerpt.log)):

| Item | Control `/sbin/mount` | `DevProbe --job ...` |
| --- | --- | --- |
| `posix_spawn` return `rc` | `0` | `0` |
| Child PID (`waitpid` reap return) | `643` | `644` (`uid=0`) |
| `waitpid` status word | `0x0000` (`exit=0`) | `0x0009` (**`term_signal = 9`, SIGKILL**) |
| Output file produced | Mount table (written by mount) | `/tmp/devprobe_result.json` never created |

RemoteCall target thread recovery at the end of the batch:
- `RC DUO RESTORE verified=1 repeat_exception=0`
- `remote getpid passed=1 remotePID=399` (`dtdeviceinfod` PID 399)

Note: `handler=retained` still appears in cleanup (`target_handler_retained`), so a subsequent injection run should reboot or target a freshly spawned process.

---

## 3. RO Zone Submap & ANE Write Provenance (Why Credential/Label Patching Panics)

We also proved experimentally (three kernel panics) that patching MAC labels / `ucred` / `proc_ro` with the current KRW is a dead end:

- Kernel Zone Map layout on this build splits zone virtual address space into submaps, including a **read-only submap** `. RO` spanning `0xfffffe17e2000000 – 0xfffffe1a7c000000`.
- MAC Labels, `ucred`, `proc_ro` (including the `p_ucred` slot) and Sandbox structs all live inside `. RO`.
- The ANE write primitive is not an MMU-bypassing DMA write: kernel panic backtraces show `aned` (`AppleH16ANEInterface`) performing **CPU store instructions** to write the payload.
- Consequently, any KRW write to a label or `p_ucred` slot faults on page write protection: `esr = 0x9600004f` (write permission fault), e.g. `far = 0xfffffe17e419b290` in `Zone: MAC Labels`, causing an immediate kernel panic and auto-reboot.

Do **not** run experimental flags `--jb-self-root-exec`, `--rc-clear-sbx`, or `--rc-swap-ucred` in `jb_probe.m`; they attempt these RO writes and panic the device. They are retained in source only as documented negative-result probes.

---

## 4. RemoteCall Engineering Lessons (Root Causes of Earlier Failures)

1. **iOS arm64 variadic ABI uses the stack, not registers, for `...` arguments.** Cross-compiling with `clang -arch arm64 -S` confirms variadic arguments are stored on `[sp]`. Calling variadic `snprintf`/`dprintf` through RemoteCall argument registers made the target read garbage stack pointers and jump to wild addresses (`0x80111100e6464230`). **Use only non-variadic libc functions in RemoteCall.**
2. **Cross-process reads of target user-space heap via `RCRead` are unreliable.** Reading `pid` slots or `dirent*` strings through `RCDuoWorkerIORead` silently failed and returned zeros. Working alternative: pass strings/arrays to target memory with `setjmp`-based clean writes (`RCDuoWriteClean80`, 80-byte steps over `x19..x28`, fixed strings spaced ≥ `0x200` bytes apart), compute paths in target memory with non-variadic `memcpy`, write results to `/private/var/jb/*.txt` / `.bin` via non-variadic `write`, and obtain the reaped child PID directly from `waitpid` return values.
3. **Non-blocking child reaping.** Polling `waitpid(-1, status, WNOHANG=1)` after short `usleep` intervals avoids hanging the RemoteCall script indefinitely if a child stalls, and its return value directly yields the exact reaped child PID.
4. **Target thread index and lookup stability matter.**
   - `dtdeviceinfod` `--rc-thread-index 1` repeatedly triggered a **kernel tag check fault** (`esr = 0x96000011`) during the ARM `post_wake_command` wake phase, followed by kernel panic and auto-reboot. Logs showed the thread's stack `saved-tro` differing from the script's `target_tro` (evidence: [`panic_tag_check_excerpt.txt`](evidence/2026-12-27/panic_tag_check_excerpt.txt)).
   - Switching to `--rc-thread-index 2` and resolving the target via explicit `--rc-target-pid <pid>` (avoiding intermittent `allproc` walk read glitches that reported `absent from allproc`) produced a clean run with verified thread restoration.
   - `dtdeviceinfod` is an on-demand daemon; if absent from process listings, any DDI device-info query (`devicectl device info processes`) relaunches it.

---

## 5. Known-Good Command for Reproducing This Test

After building/signing Demo and installing `DevProbe` with its profile trusted:

```
devicectl device process launch --device <CoreDevice-UUID> --terminate-existing --console \
  YYYYYYYYYY.app.coconut3627.rainbow5883 \
  --jb-probe --jb-remote-probe \
  --rc-target-name dtdeviceinfod --rc-target-pid <DTDEVICEINFOD_PID> \
  --rc-thread-index 2 --rc-root-ops --rc-dp2
```

- Poke `devicectl device info processes --device <UUID>` once per second after `RC DUO INJECT ast=` until `remote getpid passed=` appears.
- Run lightweight filtered syslog only (`/tmp/amfi_watch.py` using `idevicesyslog`, matching `DevProbe` and `amfi`). Never dump multi-GB unfiltered syslogs into `/tmp`.
- Do not pass `--rc-mini-jb` (returns `NO` early and skips thread restoration) together with this batch.

---

## 6. Progress Assessment and Next Step

- Estimated completion toward **independently deploying and running non-trustcache third-party native code**: **~50%**.
  - Achieved: KRW, borrowed unsandboxed root execution context, reliable libc RemoteCall with verified thread restoration, `posix_spawn` of Apple platform binaries as `uid = 0`, and exact identification of the Sandbox `hook..execve` launch-parent gate.
  - Still open: executing an arbitrary third-party signed binary without `SIGKILL`, then deploying a rootless bootstrap into `/private/var/jb`, daemons, and Sileo.
- **Next proposed experiment (untested):** run the same pure `posix_spawn` of `DevProbe` from **`launchd` (PID 1)** via RemoteCall. This directly satisfies the literal `only launchd is allowed to spawn untrusted binaries` condition without touching SPTM trustcaches or RO-zone labels. If `launchd`-parented spawn still fails, capture the next AMFI / Sandbox / launch-constraint log line to identify the remaining gate.
