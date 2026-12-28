# ANALYSIS: Context-Pool Theft — Does Session 12 Reach the Steal Path, and a Decisive Non-Resubmission Oracle (T2)

Date: 2026-12-28 (offline analysis only; no phone access, no existing files modified)
Scope: T2 — determine whether a 64-connection raw-compA run actually reaches the `pool_alloc` slow-path steal, whether the faulted/incomplete command drops the pool refcount to 0, and design a decisive user-observable oracle that never resubmits a victim GART.
Binary: `binaries/kernelcache.iphone18,4-24A437.macho` (VA = 0xfffffe0000000000 + offset). Tools: `tools/vd.py`, `tools/fixup.py`, `tools/cls.py`.
Inputs read: `reports/HANDOFF_FOR_RESUMED_SESSION_2026-12-28.md`, `notes/PATH_B_CLOSURE.md`, `notes/COORD_BOARD.md`, Session 12 report (`adam-wip-check/docs/SPTM_ONDEVICE_SESSION12_2026-12-28.zh-CN.md`), Session 12 probes/logs (`pool_64/main.mm`, `steal_tlb/main.mm`, `pool64_console.log`, `steal_tlb_v3_console.log`), plus lead's 3-connection syslog diagnostic (raw compA replay ⇒ BIF0 fault + `IOGPUFamily signalHardwareError(eRestartRequest)` + global GPU restart type=1, ~300 ms later).

---

## 0. Executive summary

1. **Session 12 `status=0` is not evidence of prepare, execution, or theft.** `sel25` returns the IOGPU queue's parse/submit status (`queue+0x520`), while descriptor `prepare` (and therefore `pool_alloc`) runs later on the ring/worker path. A CL prepare failure due to `pool_alloc` returning `-1` (kIOReturnNoResources = `0xe00002be`) is logged and aborts the descriptor, but is **not** written back into `sel25`'s status.
2. **All 64 raw compA submissions almost certainly invoked `pool_alloc` at least once each** (lead's 3-connection diagnostic proves raw compA replays pass prepare and reach GPU hardware; `pool_alloc` is called synchronously inside CL prepare before the hardware ring submit). The first 63 distinct GARTs pop `free_stack` slots 1..63; the 64th takes the steal scan.
3. **The 64th steal succeeds iff at least one ctx in 1..63 has `refcount==0` at the exact moment of the 64th `pool_alloc`.** This is the entire theft predicate. `pool_alloc` never retries retroactively: if no zero refcount exists, it sets `full_flag=1`, returns `-1`, and no GART gets `m_contextID=-1`.
4. **Refcount release for a prepared descriptor happens in descriptor cleanup `vt+0x98` (inlined decrement of `pool->refcount[desc+0x154]`, not via `pool_release`) or via `pool_release` from completion/cleanup objects.** Prepare-failure after a successful `pool_alloc` does call `vt+0x98` and decrements. For a **BIF0-faulted command that is aborted by GPU restart**, the static chain from the restart workqueue through per-item abort to descriptor `vt+0x98` was **not fully closed offline**. Therefore the faulted-command refcount outcome is **unresolved**: if restart/abort tears down pending descriptors, refcounts reach 0 and the 64th steal is likely; if faulted descriptors are only reclaimed at connection close/timeout, all 63 remain refcount 1 and the 64th steal fails.
5. **No persistent stolen state exists from Session 12:** `pool_64` ended with `POOL64 closed_all` and process exit; `steal_tlb` v3 also closed all connections and exited. Any slot stolen during those runs was cleaned up (the thief's GART teardown returned the slot; a victim with `m_contextID==-1` skips pool teardown). The oracle must be built into a new controlled run.
6. **Top recommended oracle (O1): attribute BIF0-fault/GPU-restart events per submission with syslog and a serialized 64-connection run.** A submission reaches hardware iff its `pool_alloc` succeeded, and for the 64th connection success is possible **only via steal**. 
   - 64 fault/restart events (or restart counter +64) ⇒ 64th prepare succeeded ⇒ **steal definitely occurred** (given first 63 all produced faults).
   - only 63 (or fewer) events, with the 64th producing none ⇒ 64th `pool_alloc` failed (`-1`) ⇒ **no steal occurred**.
   - Safer variant once T1's non-faulting self-contained command exists: fill 63 slots with non-faulting completed commands, then make only the 64th submission faulting; only one GPU restart is needed to decide.
7. Directly named-victim variant (O2): if first 63 submissions are known to complete/abort with refcount 0 before the 64th, then the 64th steals **ctx=1** (lowest refcount-zero slot), making **connection 0 the victim**. Then `sel9`/unmap on conn0 tests the `m_contextID==-1` path without resubmitting it; stale-TLB + physical reclaim (T3) is the decisive state readout.

---

## 1. `pool_alloc` exact semantics and steal predicate

Function `0x8507d38` (called from CL prepare at `0x84f2cac`, 3D prepare at `0x84cc450`, IOSE prepare `0x8583514`, TA prepare `0x858f1b8`, PerfCtr `0x856fbe8`, and another descriptor prepare at `0x8578074`).

- Inputs: `x0 = pool (accel+0x13838)`, `x1 = gart`, `x2 = kind (w21; 0x80 means "do not write slot-map") `, `x3 = out owner pointer`.
- Lock: `[pool+8]`.
- Reads `w23 = [gart+0x230]` (m_contextID).
- **Reuse branch** (`0x8507d78`, m_contextID != -1): `refcount[ctx]++` (`pool+0x38`), optional `slot_map[kind]=ctx` (`pool+0x20`), loads `owner[ctx]` into `*x3`, returns `ctx`. No free_stack touch.
- **Slow branch** (`0x8507df4`, m_contextID == -1):
  - if `[pool+0x48] = free_top >= 0`: pop `ctx = free_stack[free_top--]`; refcount[ctx] 0→1; `registerContextID(ctx)` via `gart->vt+0x128`; `owner[ctx]=gart`; optional slot_map; `full_flag(pool+0x1c)=0`; returns ctx.
  - if `free_top < 0` (**steal branch**, `0x8507f8c`): iterate `ctx = [pool+0x14]=1` up to `[pool+0x10]=N(64)`; first `refcount[ctx]==0`:
    1. `old = owner[ctx] (pool+0x30)`; lock `old+0x1d0`;
    2. call `old->vt+0x128(old, -1)` (`setContextID` `0x857e948`, see §3.2);
    3. unlock old; then normal assign: lock new gart+0x1d0, refcount[ctx] 0→1, `new->vt+0x128(ctx)`, `owner[ctx]=new`, optional slot_map, `full_flag=0`;
    4. return ctx.
  - if none has refcount 0: set `full_flag(pool+0x1c)=1`, return `-1` (`0x8508088-0x8508090`).
- **Fast-path reuse increments refcount for every descriptor prepare on an already-bound GART**; a raw connection with one submission calls `pool_alloc` once (CL 0x10000 subtype-3 path). Any extra prepare on the same GART only raises refcount.
- **Refcount decrement is separate** and does not push `free_stack`:
  - Descriptor CL cleanup `vt+0x98 = 0x84f24d4` inlines at `0x84f2808-0x84f287c`: `ctx=[desc+0x154]`; if ctx != -1: lock `pool+8`, `refcount[ctx]--` (pool+0x38); if it reaches 0 and `full_flag(pool+0x1c) bit0`, calls `[pool]->vt+0x158` notification. Does **not** push free_stack, does **not** clear owner/m_contextID.
  - 3D descriptor cleanup inlines the same decrement at `0x84cbefc-0x84cbf70`.
  - `pool_release 0x85080c4` itself is only called from three places: `0x8594678` (inside completion object handler `0x8594518`, object ctx at +0x38, sets it to -1 after release), `0x8596d4c` (in ctx purge function `0x8596928` iterating completion objects then releasing ctx), and `0x8596f04` (in destructor/list-cleanup `0x8596df8` releasing each object's ctx). `pool_release` decrements `refcount[ctx]` (pool+0x38) and when full_flag==1 && refcount→0 invokes the same `pool->vt+0x158` notification.
- **Steal predicate (must be quoted in any claim):** after 63 distinct GARTs have each allocated a pool slot (free_top = -1), the 64th `pool_alloc` on a fresh GART enters the scan; it steals **iff some `refcount[i]==0` for i in 1..63 at that instant**, and it takes the **lowest** such i. If all 63 are >0, `full_flag=1`, returns -1, and nothing is stolen.

---

## 2. `sel25` status=0 vs prepare / `pool_alloc` / theft

Call path (IOGPUFamily):
- `sel25` → worker `0xa0ab3b4`:
  - clears `queue+0x520` at `0xa0ab450`;
  - calls `0xa0ab620` (mapping/state update; errors set `queue+0x520=6`);
  - for each record, `0xa0ab6c8(queue, rec)`:
    - checks `queue+0x520 == 0`; allocates `queue+0x518` fence/command object; calls its `vt+0x90(..., rec+0x18, ...)` at `0xa0ab758`;
    - calls `queue->vt+0x118(queue, rec)` at `0xa0ab7c8` → AGX `0x84f9b74` → base `0xa0ae008` parses rec shmem → type 0 → `0xa0abe8c` / AGX override `0x84fc064`, `0x84fc080`; the 0x10000 subtype-3 block creates AGXCL state, but **does not call CL prepare here**;
  - after loop, writes `queue+0x520` to user `out0` (`0xa0ab5d4-0xa0ab5d8`).
- Descriptor `prepare` is invoked asynchronously:
  - ring backend/worker `0xa091564` calls `desc->vt+0x90` at `0xa091660` (PAC disc 0xbed3); caller `0xa095498` inside `0xa0951f8`;
  - pending/command-stream path `0xa0a3cac` calls `desc->vt+0x90` at `0xa0a3d5c` (callers `0xa09cc84`, `0xa0ad7b4`).
- CL prepare `0x84f2a60`:
  - calls `GART->vt+0x158` to select main/sub GART; then `pool_alloc(pool, gart, kind=[desc+0x62c], out=desc+0x158)` at `0x84f2cac`, stores returned ctx at `[desc+0x154]`.
  - if `pool_alloc` returns `-1`: jumps to `0x84f2ccc`, calls descriptor `vt+0x98` (cleanup), returns `0xe00002be` (kIOReturnNoResources) at `0x84f3138`. This aborts the descriptor; nothing is put on the hardware ring.
  - if returned `-1` is seen in the async prepare call sites: `0xa0a3d64` (or `0xa091668`) logs it and skips submission; it does **not** update `queue+0x520`.
- Therefore:
  - `status=0` proves only that the record was parsed/accepted; it does **not** prove `prepare` ran, `pool_alloc` succeeded, or theft happened.
  - The lead's 3-connection syslog diagnostic (each raw compA replay returns status=0 then asynchronously causes BIF0 fault + `signalHardwareError(eRestartRequest)` + global restart type=1) **does** prove raw compA replays reach descriptor prepare, `pool_alloc`, and hardware execution.
  - On the 64th connection, a **hardware fault/restart event implies `pool_alloc` succeeded**, and once 63 distinct GARTs already hold slots, that success is only possible through the steal branch. Conversely, **no fault/restart for the 64th submission implies prepare was rejected (`pool_alloc == -1`)**, hence no steal by that call.

---

## 3. What happens when `m_contextID == -1` (enumerated user-observable differences)

### 3.1 `AGXSecureGart::unmapFromThisGart` (`0x857d6ec`)
- `0x857d764`: if `m_contextID == -1`, skips GART bitmap `ldsetal` on `accel+0x1cd70`.
- `0x857d7c4-0x857d7f4`: if `m_contextID != -1`, increments `pool->refcount[ctx]` during unmap; if -1, skips.
- `0x857d808-0x857d81c`: if -1, sets `w28=-1, w25=1` and skips locking `global_locks[ctx]`; if valid, locks `accel+0x13470`/`+0x13468`.
- Tail `0x857dd08`: if -1, skips refcount decrement.
- **No return-status difference observed**: both paths proceed to `IOUAT::unmap` `0xb425bc8` → `commitUnmaps` `0xb424554` (SPTM ep8/ep9) and return success. The observable difference is **only indirect**:
  - with `m_contextID == -1`, SPTM side is already `context_id=0xffff`, so ep9 `issue_tlbi_by_addr` early-returns (**0 CPU TLBI**), whereas valid ctx executes normal CPU TLBI; private GMMU invalidation instructions `0x20132b`/`0x201401` are still emitted. Hence only a stale-TLB/physical-reclaim oracle (O2/T3) can read this out.
- The `m_contextID==-1` path is explicitly supported (no panic/error), so `sel9` returning `kr=0` is **not** a theft oracle (Session 12 v1/v3 already showed kr=0 and VA/rid cache reuse).

### 3.2 `setContextID` / SPTM ep10/ep11 (`0x857e948`)
- If `[accel+0x13460] != 0`: assertion panic path `0x857ea6c` (shared precondition for all calls).
- If old ctx != -1: calls remove (`0x85a0c4c` → PPL ioctl 0xbee1 → SPTM **ep11 REMOVE_CTX_ID**, sets SPTM context_id=0xffff, flushes TLB, preserves PTEs) and clears accel bitmap via `vt+0xeb0`.
- Writes new `m_contextID`; if new != -1: calls SPTM **ep10 SET_CTX_ID**.
- On steal, old ctx valid → ep11 executes (one TLB flush, PTEs kept, SPTM ctx=0xffff); new is -1 so ep10 skipped. Later unmap on victim goes through ep8/ep9 with ctx=0xffff.
- **Using ep10/ep11 as an oracle is rejected**: the only ways to re-enter ep10/ep11 are to resubmit a descriptor on the victim (which calls `pool_alloc`/setContextID and would re-attach a valid ctx, destroying the stolen state and violating the no-resubmit rule) or to force invalid state (panic risk). There is no safe user-facing selector that calls SPTM with the GART ctx.

### 3.3 GART teardown (`0x856557c`, called from `0x857fe40`)
- Reads `w21=[gart+0x230]`.
- If `== -1`: branches at `0x85655b8` straight to `0x856570c`, skipping all pool bookkeeping. It does **not** push a slot, does not clear owner, does not call `registerContextID(-1)`.
- If valid ctx: locks pool, bumps handle generation, clears `slot_map` entries equal ctx, `owner[ctx]=0`, calls `gart->vt+0x128(-1)` (`setContextID(-1)` → ep11), and pushes ctx back onto `free_stack` with `free_top++`.
- **Consequence / oracle value:** closing a stolen victim returns **0** pool slots; closing any valid-context GART returns **1** slot. This is a true state difference, but turning it into a user-observable readout requires measuring pool free capacity (see O3/O4) and is confounded by other refcount-zero slots enabling steal.
- Not user-visible as a return code: `IOServiceClose` succeeds in both cases; no panic observed.

### 3.4 GART map / resource creation (`sel8`, `0x857cb40`)
- The map function `0x857cb40` does not read `gart+0x230` directly (grep found no `#0x230` in its body); mapping uses GART/UAT state (`gart+0x310` etc.) independent of `m_contextID`. `sel8` outputs VA/CPU/rid are unrelated to ctx. So `sel8` on a stolen victim is not expected to differ and is not a useful oracle.

### 3.5 Selectors / user outputs
- No selector was found that returns `m_contextID`, owner, or pool state. Pool/context fields are only touched by pool_alloc/release, setContextID, teardown, unmap, and firmware-payload builders (e.g., `0x84f1824`, `0x84f1494`, `0x84cbefc`, `0x84f2808`). `sel2/sel4/sel8` outputs are VA/window/CPU/rid only.
- Existing Session 12 outputs (`sel8` VA `0x10000000000`/`0x10000088000`, `rid=1/24`, `gpuVA` constant) are resource-cache artifacts, not ctx leaks.

### 3.6 Events / fences / resource deletion
- `rec+0x10`/`rec+0x18` are completion/event handles, not command pointers (handoff §3.2). In Session 12 they were zero, so no event was registered.
- In `0xa0ab6c8`, the fence/command object's `vt+0x90` (with `rec+0x18`) runs **before** `queue->vt+0x118` submits the rec; completion/error notification behavior exists on both success and failure paths, so an event alone is not a clean theft indicator.
- `sel9` resource deletion returns `kr=0` in both states; Session 12's observed VA/rid reuse is the IOGPU resource cache, not ctx or TLB evidence.

---

## 4. GPU-restart / abort path and the faulted-command refcount verdict

What is known from code (IOGPUFamily):
- GPU fault/error raises `IOGPUScheduler::signalHardwareError` (string at `0x799a42a`, code around `0xa097120`, sets per-slot restart type bit, enqueues work via `[sched+0x100]->vt+0xf8`), and `hardware_error_interrupt` / restart dispatcher `0xa094120` logs `GPURestartSignaled/Dequeued/Begin`, sets global/channel restart type, calls per-stamp handler `x25->vt+0x98` if a registered queue exists else calls global restart `[sched+0x1a8]->vt+0x688`, and logs `GPURestartEnd`. Lead's syslog saw `signalHardwareError(eRestartRequest)` + global restart type=1.
- `IOGPUWorkQueue::restart` around `0xa091fbc` logs `Trying to restart GPU (%s)...`, walks work-queue entries, and for matching pending entries calls the entry's `vt+0x88` (`0xa09221c-0xa092248`) — an abort/complete callback on the in-flight work item — then calls `queue->vt+0xb8` and clears state. This shows the restart path **does** iterate pending work items and invoke per-item abort/completion, which is what would let their descriptors be torn down.
- AGX firmware recovery path includes `AGXFirmware::handleChannelErrorEvent` (string `0x712ceb7`; code region `0x85103xx`), `processFirmwareInitiatedRecovery` returning `const IOGPUCommandQueue*` (string `0x712cf3c`), `AGXRestartReport`, and "GPU Hang - Channel Restart" strings (`0x84d21ec`, `0x84d4064`).

What is known about refcount on teardown/abort:
- CL descriptor cleanup `vt+0x98 = 0x84f24d4` **does** decrement `pool->refcount[ctx]` at `0x84f2808` (and 3D cleanup does the same at `0x84cbefc`). Prepare failure paths call `vt+0x98` (`0x84f2ccc`, `0x84f3120`), so even a prepare that fails **after** a successful `pool_alloc` releases its refcount.
- Completion object handler `0x8594518` calls `pool_release` at `0x8594678`; context purge `0x8596928` calls it at `0x8596d4c`; object/queue destructor `0x8596df8` calls it for each object at `0x8596f04`. `0x84f1364` (ring/channel submission-reclaim) does **not** call `pool_release` directly.
- **Unresolved link:** no direct static BL/branch or data pointer to `0x8594518` was found (its vtable/function-pointer is constructed indirectly; 0x8594518 was not present in any vtable/word scan, including BTI address `0x8594514`). Similarly, the exact per-item `vt+0x88` target reached from `IOGPUWorkQueue::restart` was not identified. We can say abort/restart likely invokes object teardown (given pending work-item abort loop and context purge helpers), but we cannot claim with certainty that every faulted descriptor's `vt+0x98` runs before the 64th allocation (~5 s after start).

**Verdict requested by lead:**
- On **normal completion**, descriptor cleanup/pool ref release definitely happens (refcount→0; otherwise the 63-candidate model could not exist).
- On **prepare failure after pool_alloc**, `vt+0x98` runs and releases the ref.
- On **BIF0 fault / GPU restart**, whether refcount drops to 0 before the 64th `pool_alloc` is **not proven statically**. Structurally likely (restart aborts pending work items; cleanup exists), but the call chain from restart to descriptor `vt+0x98`/completion is not closed. Session 12's 80 ms-per-connection timing overlaps ~300 ms restart latency, so some earlier commands may not have been cleaned yet at the 64th allocation even if restart cleanup eventually releases them. This is exactly why the oracle must measure the 64th prepare outcome rather than assume.

---

## 5. What Session 12 actually establishes

`pool_64` (log `pool64_console.log`):
- 64 `IOServiceOpen(type=1)` connections, each sel6/14/24/12/12 then one sel25 with a type-0 segment replaying `compA` (0x10000 AGXCL block with foreign GPU VAs). `opened=64 submitted=64 status0=64 nonzero=0 submitFail=0`; hold 500 ms; `POOL64 closed_all`; app exit 0.
- Given lead's 3-connection diagnostic, each raw compA replay reaches prepare/hardware and faults asynchronously; therefore Session 12's 64 connects very likely each called `pool_alloc` once (first 63 pop slots 1..63; 64th enters steal scan).
- Whether 64th found a `refcount==0` slot depends on restart/abort cleanup and timing; **not proven**. `status=0` says nothing about it. The run had no syslog/restart attribution in its evidence, and all connections were closed at the end.

`steal_tlb` v3 (log `steal_tlb_v3_console.log`):
- Built Metal device first, created victim resource via sel8 on Metal conn (`VA=0x10000088000`, rid=24), CPU-wrote `A1B20000`, did a raw-store "warm" via Metal queue, then 64 raw connections + compA replays, then `sel9` delete on Metal conn, then 4 raw-store variants to old VAs from Metal queue, then allocated 8 MTLBuffers as reclaim and scanned for magics → `PHYS_READBACK hits=0 0 0 0`, old-VA loads 0.
- Why the miss cannot be read as "no theft": (a) Metal GART victim identity/slot number is unverified — Metal may already hold a slot (it had `rid=24` and VA `0x10000088000`, showing prior allocations), so with 63 free slots the first steal could happen at the **63rd** raw connection, not the 64th; (b) warm store was an undeclared raw store under Metal 4, which may not have landed at all (CPU prefill and GPU store used same `0xA1B20000`, so `cpu0=a1b20000` after warm does not prove GPU wrote); (c) each raw compA fault triggers GPU restart, likely flushing/clearing TLB state; (d) no post-theft TLB warm. Thus v3 is not a valid refutation of steal or stale TLB.

---

## 6. Ranked oracle designs for theft (no resubmission of any victim GART)

Notation for a controlled 64-connection run (fresh app, all connections held open, no resubmission):
- **H1 (stolen):** the 64th slow-path `pool_alloc` found ≥1 `refcount==0` slot, stole the lowest one, called victim `registerContextID(-1)` (SPTM ctx=0xffff, m_contextID=-1), bound new GART; 64th prepare succeeds and its command reaches hardware.
- **H0 (not stolen):** at the 64th `pool_alloc` all 63 slot refcounts were >0; `full_flag=1`, returned -1; 64th prepare aborts with 0xe00002be; no GART has m_contextID=-1; 64th GART remains unbound.

### O1 (TOP RECOMMENDED) — Per-submission BIF0/GPU-restart attribution in syslog
**Idea:** `pool_alloc` success is the gating condition for CL prepare and hardware submission; a raw compA replay produces a distinct GPU-side event (BIF0 fault / `signalHardwareError(eRestartRequest)` / global restart type=1, ~300 ms after sel25 returns). Use that as a binary "pool_alloc succeeded" sensor for the 64th connection.

**Protocol:**
1. Fresh process; wait for GPU idle (no restarts for ≥1 s). Capture baseline: syslog stream, and if available IORegistry GPU restart counters/properties (`GPU Restart Count` / `Last GPU Restart`, strings `0x799afee`/`0x799b000`; AGX `AGXRestartReport`).
2. For i = 0..63: open raw connection, set up queue/nq/sel12 shmem; record `t0`; submit compA once via sel25; record `status`, `t1`. **Do not resubmit any connection.** Wait for either the corresponding BIF0/restart event (expected ~300 ms) or timeout ~1.5–2 s, so restarts are attributed per submission and not coalesced. Record event timestamps.
3. Validate run: all i=0..62 must show a fault/restart event for their submission (proving each consumed a pool slot). Only then interpret i=63.
4. Decision:
   - **H1:** i=63 also produces BIF0/restart event (or restart counter increases on the 64th submission) ⇒ 64th prepare succeeded ⇒ **steal occurred** (free slots were all consumed by first 63; only steal path can return a ctx).
   - **H0:** i=63 produces no fault/restart within timeout while i=0..62 all did ⇒ 64th `pool_alloc` returned -1 ⇒ **no steal occurred**.
   - If any i=0..62 has no event, that submission failed before/at prepare; run is invalid (retry with fresh app/device state; don't infer theft).
5. Cross-check: read GPU restart counter before/after (delta = 64 for H1, ≤63 for H0), and/or capture `IOGPUFamily` os_log `GPURestartSignaled/…/global restart. type=1`.

**Expected outcomes:**

| Observable | H1 stolen | H0 not stolen |
|---|---|---|
| Restart/fault events for submissions 0..62 | 63 | 63 |
| 64th submission BIF0/restart | **yes** (≈300 ms after sel25) | **no** within timeout |
| Restart counter delta | 64 | ≤63 |
| 64th prepare result | success | 0xe00002be (logged, not in sel25 out) |
| GPU state after run | conn0 (ctx1) victim m_contextID=-1, SPTM ctx=0xffff | no victim; 64th GART m_contextID=-1 unused |

**Decisiveness:** highest. A 64th hardware fault is impossible unless the 64th `pool_alloc` returned a valid ctx, and with 63 distinct prior GARTs already holding all 63 slots, a valid ctx can only come from the steal scan. No resubmission of any GART is needed; only the day-0 probe pattern (one sel25 per fresh connection) is used.
**Safety:** moderate (up to 64 GPU restarts; Session 12 already did 64 replays without panic; device stayed 24A437). Can serialize with wait per submission to reduce overlap.
**Caveat:** needs syslog/restart counters, which Session 12's runs did not save; so a new controlled run is required. **Safer variant after T1:** fill the first 63 slots with self-contained **non-faulting** commands that complete normally (no GPU restart), verify completion via side effect/event, then only the 64th submission is a faulting compA; its single fault/restart iff H1. This avoids 63 restarts and makes 64th attribution trivially clean.

### O2 (RECOMMENDED FOLLOW-UP / STATE READOUT) — Named-victim unmap + stale-TLB physical reclaim
**Idea:** If O1 returns H1 and the first 63 submissions' commands have completed/aborted with refcount 0 before the 64th, the steal scan stops at the **lowest ctx zero slot = ctx 1**, which is held by the **first GART allocated** (connection 0 if it was first to submit, or the Metal GART if it allocated first). That yields a **named victim**. On that victim, perform only non-pool-alloc operations: `sel9` resource delete / unmap triggers `unmapFromThisGart` with `m_contextID==-1` (skips refcount++/locks, SPTM ep9 skips CPU TLBI, PTE removed) → stale GMMU TLB survives if it was warm. Physical reclaim readback then reflects H1 vs H0.
**Protocol:**
1. Arrange victim to be ctx1: make the designated GART the very first to call `pool_alloc` (e.g., Metal warm/completion or connection 0 non-faulting command) and ensure no earlier GART took ctx1. Validate via O1 that its submission completed and via ordering that it owns ctx1. (With T1 non-faulting commands this is clean: conn0 completes normally → refcount[ctx1]=0; conns1..62 allocate ctx2..63; conn63 is the 64th allocation and steals ctx1 from conn0.)
2. Wait for victim command completion/cleanup (so `refcount[1]==0` at the 64th allocation) — if O1 shows the 64th did steal, theft happened; if not, stop.
3. On victim, unmap a pre-mapped resource through its own connection/queue using `sel9` (no sel25, no descriptor prepare, no pool_alloc). This enters `unmapFromThisGart` with ctx=-1 under H1 vs valid ctx under H0.
4. Warm the victim VA's translation **after** theft using a legal mechanism that does not call `pool_alloc` (T3 deliverable: mapping/queue operations or a pre-existing queue command that avoids prepare; must respect Metal 4's useResidency rules). Then write a unique magic to the old VA from a GPU command and scan physically reclaimed pages (the 53 oracle / T3 protocol) for hits; also compare with a non-victim control GART.
**Expected outcomes:**
- H1: SPTM ctx=0xffff → ep9 skips CPU TLBI; if warm path works and private GMMU invalidate does not cover them, stale translation → magic appears in reclaimed physical pages (or old-VA read returns stale warm value); `unmapFromThisGart` also skips pool refcount/locks (not user-visible directly).
- H0: ctx valid → unmap flushes TLB normally (or no ctx=-1 branch) → old VA reads 0/faults; no magic in reclaimed pages.
**Decisiveness:** high for actual theft state (direct consequence of `m_contextID=-1` + SPTM 0xffff), but conditional on (i) victim identity/ordering, (ii) successful post-theft TLB warm, (iii) private GMMU invalidate not making it always-stale-free. T3 task owns the TLB warm mechanism. **Safety:** medium; unmap-only is safe (no resubmission), but GPU raw writes need careful canary/readback discipline.

### O3 (CONDITIONAL, SAFE) — Close-the-64th slot accounting + fresh fault probe
**Protocol:** after a held-open 64-run, close only connection 63 (the 64th GART), keep 0..62 open, then open a fresh probe connection P and submit a faulting compA; watch for P's BIF0/restart.
- H1: conn63 holds the stolen ctx (valid m_contextID) → teardown `0x856557c` pushes that ctx back to `free_stack` → P's `pool_alloc` succeeds via fast path → P faults/restarts.
- H0: conn63 never got a slot (m_contextID=-1) → teardown takes the `-1` skip branch → free_stack remains empty. P succeeds only by stealing from an earlier refcount-0 slot; if all first-63 refcounts are still >0 at P time, P fails → no fault.
**Decisiveness:** conditional. If first-63 refcounts are guaranteed >0 at probe time, it is decisive (fault=H1, no-fault=H0). If any first-63 refcount already dropped to 0 (likely after restart cleanup), H0 also produces a P fault via stealing → false positive. Use only as a supporting check; not first choice.

### O4 (INFORMATIVE ONLY) — 65th connection behavior
- H1: free_stack empty; 65th slow-path scan finds refcount-0 slots (e.g., conn63 slot if its command completed/aborted) and steals one → faults/restarts if any zero exists; fails (no fault) if none zero.
- H0: 65th behaves identically conditional on whether any slot became zero after the 64th time (e.g., restart cleanup of first 63). So 65th fault/no-fault is ambiguous between H1 and H0; it cannot by itself prove theft. It becomes informative only paired with O1 attribution (e.g., 64th no-fault, 65th fault ⇒ refcounts only became zero after 64th, proving 64th missed the window).
- Expected: H1 65th faults if ≥1 zero slot at that moment; H0 65th may also fault if refcounts later hit 0. **Not decisive standalone.**

### O5 (WEAK) — GART mapping / sel8 / sel9 / resource cache differences
- `sel8` map path does not branch on `m_contextID`; `sel9` returns kr=0 in both; VA/rid reuse is resource cache. No user-visible output difference found. Not an oracle.

### O6 (REJECTED / UNSAFE) — SPTM ep10/ep11 error or panic triggering
- Would require resubmitting the victim (pool_alloc→setContextID) or forcing invalid context state; risks re-binding victim (destroying theft), kernel panic, and violates no-resubmit constraint. Rejected.

### O7 (REJECTED) — Selector/IOKit property returning m_contextID/owner
- None found in AGX/IOGPU vtables/selectors; only internal/firmware paths read `gart+0x230`. Not available without KRW.

### O8 (LOW-VALUE SUPPLEMENT) — Event/fence handles and GPU firmware logs
- `rec+0x10/+0x18` in Session 12 were null; setting a final completion event on the 64th submission may or may not distinguish prepare failure from success (completion path signals on failure too per handoff). GPU firmware logs ("BIF0 page fault", bug_type=284) are already the signal used in O1; use them as event attribution, not as separate oracle.

---

## 7. Concrete recommendation / protocol (prioritized)

**Phase 0 (before any new run):** If syslog from Session 12 is still retrievable, count GPU BIF0/restart events around the `pool_64` run timestamp (or use GPU Restart Count property if it persisted). 64 events ⇒ Session 12 likely stole; 63 ⇒ likely missed. Session 12 did not save syslog in its evidence, so otherwise proceed to Phase 1.

**Phase 1 — O1 run (decisive, minimal changes):**
- Fresh app; record baseline syslog + GPU restart count. Open 64 raw connections one-by-one, hold all open.
- For each i: one sel25 compA replay; record status/timestamps; wait up to ~1.5 s for syslog BIF0/restart event or restart counter increment; never resubmit. Serialize with inter-submission waits to avoid coalescing.
- Require i=0..62 all show fault events; then read i=63 outcome:
  - 64th fault/restart ⇒ H1 (theft proven).
  - 64th no fault/restart ⇒ H0 (no theft; 64th pool_alloc returned -1; refcounts did not reach 0 in time or restart cleanup does not release).
- This single run resolves the lead's question "did Session 12 reach slow-path steal / does refcount drop to 0 on fault/restart" empirically.
- Safer variant if T1 is ready: use T1's non-faulting self-contained compA patch for connections 0..62 (verify each completes normally, no GPU restarts), then only connection 63 uses the faulting foreign-VA block; the 64th's single fault/restart is the oracle.

**Phase 2 — victim identification and state readout (if H1):**
- If Phase 1 uses completed non-faulting commands for first 63 and steals ctx1, victim = connection 0 (or whichever GART was first allocated). Confirm/identify victim via teardown accounting: close a candidate and observe whether a fresh probe gets a fast-path slot (O3) only if you need confirmation; preferably use ordering to name it upfront.
- Run Phase 3 of T3: on named victim, `sel9` unmap (no resubmission), post-theft TLB warm, GPU writes to old VA + physical reclaim scan (O2). Expected H1: stale translation hit or warm stale read; H0: none.

**Risk notes:**
- Do not resubmit any connection that might be the victim; only one sel25 per raw connection as in Session 12.
- Do not close/reopen in a way that returns victim's slot or triggers pool_alloc on victim.
- Up to 64 GPU restarts in O1; each is firmware-recovered in Session 12 (no panic), but serialize and monitor device health/version 24A437. Keep total lock hold under 3 minutes per COORD_BOARD rules.
- If using non-faulting fill commands (post-T1), GPU restart noise drops to 1 and TLB warm conditions become controllable.

---

## 8. Remaining gaps / open questions (honest)

1. **Exact restart→descriptor cleanup link is not statically closed.** We verified pending work-item abort loop in `IOGPUWorkQueue::restart` (`0xa0921f4-0xa092248`), descriptor cleanup releasing refcount in `0x84f24d4`/`0x84cbef0`, and context purge/release helpers (`0x8596928`, `0x8596df8`), but did not identify the per-item `vt+0x88` target or the object behind the unlocated `0x8594518` completion handler (no direct branch/data pointer found; likely registered dynamically). O1 resolves this empirically.
2. **Victim identity in general** depends on which ctx slot has refcount 0 first at the 64th allocation. If all prior slots are 0, it is ctx1 holder; if some are still >0, lowest zero slot may be a different earlier connection. We can force determinism only by ensuring prior command cleanup completes (or via ordering + waiting) before the 64th. Session 12's steal_tlb v3 did not ensure this.
3. **spTM ep9 private GMMU invalidate (`0x20132b`/`0x201401`) may still remove stale translation** even with CPU TLBI skipped; O2 is decisive only if physical readback actually observes stale mapping. T3 owns that.
4. **Session 12 evidence cannot be retroactively interpreted from status logs**; without syslog/restart counter, "whether 64th stole" remains unknown for that specific run, though the run ended with closed_all so nothing persists.
5. `0x8578074` is an additional `pool_alloc` caller with its own prepare object (`+0x154/0x158`); not relevant to the CL 0x10000 path used by compA, but worth remembering if other segment types are used.

---

## 9. Key address index (kernelcache VAs are 0xfffffe0000000000 + offset)

| What | Address |
|---|---|
| pool_alloc | 0x8507d38 |
| pool_release | 0x85080c4 |
| pool struct | accel+0x13838; N +0x10, min_limit +0x14, full_flag +0x1c, slot_map +0x20, handles +0x28, owner +0x30, refcount +0x38, free_stack +0x40, free_top +0x48 |
| GART m_contextID | gart+0x230 |
| GART lock | gart+0x1d0 |
| setContextID / GART vt+0x128 | 0x857e948 |
| unmapFromThisGart / GART vt+0x198 wrapper | 0x857d6ec / 0x857d47c |
| AGXSecureMemoryMap vt+0xe8 | 0x857cb40 |
| GART teardown | 0x856557c; caller 0x857fe40 |
| registerContextID(-1) → PPL ioctl 0xbee1 → SPTM ep11 | 0x857e948 → 0xb425580 → 0xadc8e48 → 0xb47d7b0 (x16=0x70000000b) |
| SPTM ep9 issue_tlbi_by_addr | 0x70b7ed0 (early return if ctx==0xffff) |
| CL descriptor vtable | 0x7f23900; prepare vt+0x90=0x84f2a60; abort/cleanup vt+0x98=0x84f24d4 (refcount dec at 0x84f2808) |
| 3D descriptor prepare / cleanup | 0x84cc1f8 / cleanup refcount dec at 0x84cbefc |
| Other pool_alloc callers | 0x84cc450, 0x84f2cac, 0x856fbe8, 0x8578074, 0x8583514, 0x858f1b8 |
| ring submission/type0 dispatch | 0x84fc080 (AGX queue vt+0xa0); AGX queue vt 0x7f23c98 |
| descriptor prepare call sites | 0xa0a3d5c (ring prepared desc), 0xa091660 (ring backend) |
| sel25 submit/status | 0xa0ab3b4; status queue+0x520 written at 0xa0ab450, 0xa0ab5d4; rec fence object vt+0x90 at 0xa0ab758 |
| IOGPUScheduler signalHardwareError / restart dispatcher | 0xa097120 (string 0x799a42a); 0xa094120 (global restart type=1 at 0xa094354) |
| IOGPUWorkQueue::restart | 0xa091fbc; pending item abort loop 0xa0921f4-0xa092248 |
| pool_release call sites | 0x8594678 (handler 0x8594518), 0x8596d4c (ctx purge 0x8596928), 0x8596f04 (destructor 0x8596df8) |
| Session 12 logs | adam-wip-check/docs/evidence/2026-12-28/{pool64_console.log,steal_tlb_v3_console.log} |

---

*Prepared offline by teammate steal-oracle for T2. No phone interaction, no existing files modified.*
