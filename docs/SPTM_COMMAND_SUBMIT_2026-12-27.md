# 2026-12-27 Update: Raw AGX Command Submission Chain Working & Context-Pool Steal Mechanics

Target: iPhone Air (`iPhone18,4`, A19 Pro / T8150), iOS 27.0 (`24A437`). This note records the physical-device results from the afternoon of 2026-12-27 on driving AGX `clientType=1` command submission end-to-end, plus the reverse-engineered context-ID pool mechanics behind Path B (context-pool stealing). **The device never panicked or rebooted during these tests and remained on `24A437`.**

## 1. Working command-submission sequence on a raw `clientType=1` connection

With `IOServiceOpen(AGXAcceleratorG18P, ..., clientType=1, &conn)`, calling `IOConnectCallMethod` synchronously in this order works on-device:

| Step | Selector | Input | Result |
| --- | --- | --- | --- |
| Create command queue | `sel 6` | `stInSz=0x410` (zero-filled), `stOutSz=16` (must be exactly 16) | `kr=0`, `qid` in `stOut[0..7]` |
| Create notification queue | `sel 14` | `sIn={0x100, 0x28}`, `stOutSz=16` | `stOut+0` handle, `stOut+8` (u32) `nqId` |
| Bind queue to notification queue | `sel 24` | `sIn={qid, nqId}` | `kr=0`, initializes `queue+0x428` (safe to repeat) |
| Create submit-visible resource | `sel 12` | `sIn={0x10000, 0x10000}` (`sIn[0] < 0x10000001`) | `kr=0`, GPU VA at `stOut+0`, length at `+8`, **resource `rid` (u32) at `+0xc`** |
| Submit command records | `sel 25` | `sIn={qid, 0, count, 0x40}`, `sOutCnt=1` (scalar), `stInSz=count*0x40` | 64-byte records with `u32[0]=u32[1]=rid` return **`kr=0, status(out0)=0`** |

### Pitfalls resolved
- `sel 6` returning `0x2c2` was caused by passing `stOutSz=64` instead of the required `16` (rejected by table argument validation).
- Without `sel 24` (`queue+0x428 == 0`), `sel 25` returns `0x2bc` immediately and skips the processing loop.
- `rec+0` and `rec+4` (u32) must reference resource IDs in the **`+0x78` namespace** of `AGXShared`. Resources created with `sel 8` land in the `+0x10` namespace and cause `status=9` (lookup failure in `0xa0ae008`); `sel 12` inserts into `+0x78`.
- `sel 55` enters a deferred-worker sleep loop and hangs the caller; do not use it to trigger allocation.

Device log excerpt: `evidence/2026-12-27/agx_sel25_submit_run12.log`.

## 2. Context-ID pool and stealing mechanics (offline reverse engineering)

- Each `clientType=1` connection creates its own `AGXShared` and a dedicated GART with initial `m_contextID = -1`. The pool holds 64 context IDs (`ctx=0` belongs to the default GART; usable slots are `1..63`).
- Submission workers allocate command descriptors and invoke descriptor `prepare` (`vt+0x90`, e.g. `0x84cc1f8`, which calls `pool_alloc` `0x8507d38` at `0x84cc450`).
- `pool_alloc` increments `refcount[ctx]` if the GART already has a valid `m_contextID`; otherwise it pops a `ctx` from the free stack and calls `GART->registerContextID(ctx)`. When the free stack is empty (`free_top < 0`), it scans for a slot with `refcount[ctx] == 0`, calls `registerContextID(-1)` on the previous owner GART (leaving its SPTM context_id as `0xffff` while keeping its PTEs), and assigns the slot to the new GART.
- `pool_release` (`0x85080c4`) decrements `refcount[ctx]`, but **only reclaims a zero-refcount slot if `pool->full_flag` (`pool+0x1c`) is 1**. While the pool is not full, GARTs keep their `m_contextID` with `refcount == 0` — creating candidate slots for stealing once the pool fills.

## 3. Open questions and next safe-validation steps

1. Confirm whether `status=0` on the minimal 64-byte record actually enters descriptor `prepare` and `pool_alloc` on every call (vs. an empty command-buffer fast path).
2. Verify the exact GART `vt+0x128` slot and build a **kernel-memory-read-free** user-space observable to detect when a victim GART's `m_contextID` flips to `-1`.
3. Validate slot occupancy and stealing on a small scale (2–3 connections) first — **do not blindly open 64 connections and hammer submissions**, which risks an uncontrolled GPU/SPTM panic.
4. Keep the device pinned to `27.0 (24A437)`; never intentionally reboot or update.

## 4. Archived artifacts

See `research/sptm_context_pool_2026-12-27/` for `stale_tlb_oracle` (read-only-first, residency-set-bound, 32-bit atomic Metal stale-mapping/TLB probe with timeouts), the test harness `ios_submit_probe_test_main.mm`, and offline disassembly helper scripts.
