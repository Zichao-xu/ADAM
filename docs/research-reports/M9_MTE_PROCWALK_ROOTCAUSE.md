# MTE Tag Fault Panic Root Cause (11:10:59 / 12:11 host) — T8150 24A437

## Conclusion (100% verified against panic ips, console_0.log, krw-probe.txt and T8150 kernelcache)
- Fault was NOT `xpaci` stripping `0xfa -> 0xff`, and NOT ANE DMA hardware tag error.
- It was an **EL1 CPU load inside `aned` (pid 340) in `AppleH16ANEInterface`** doing `[x8 + 0x40]` where `x8 = envelope`:
  - `x8 = 0xf4fffe2ca6afad30` (envelope, pointer tag = **0x4**)
  - `far = x8 + 0x40 = 0xf4fffe2ca6afad70` (= `target` qword address)
  - `expected tagged address: 0xf7fffe2ca6afad70` → target granule's allocation tag = **0x7**
  - `esr = 0x96000011` (EL1 synchronous data abort, tag check fault, read).
- `READ_SETUP PLAN` shows our primitive plants `envelope = target - 0x40` into kernel ctx fields, and ANE driver dereferences `envelope + 0x40` with a CPU load carrying `envelope`'s MTE tag (bits 59:56). Any mismatch between `envelope` pointer tag and `target` granule tag panics synchronously — **Objective-C try/catch and tag-stripping CANNOT save it** (stripping tag to 0 still mismatches 7).

## Exact chain of events (from krw-probe.txt timestamps)
1. `allproc` static `0xfffffe000b7f8840` (runtime `0xfffffe003d2e8840`, kc_slide `0x31af0000`) verified correct via 12 xrefs in T8150 kernelcache (`LIST_INSERT_HEAD` at `0xfffffe000b156894`).
2. Walk read `allproc` TWICE (wasted ~13s).
3. `node[0] = 0xf3fffe20fdd18700` (tag 3, GEN1): read `+0x60` → `0x0000000200000260` (pid = low32 = 608); read `+0x56d` size 8 → **4 unaligned qword reads** (`0x...8c68/8c70/8c78/8c80`), each `cleanRead` takes **9.6–14.2s** (`pre/post_restore_ms=900` usleeps + 6 bootstrapWrite64 restores + carrier_ms ~1.1–2.8s) → **~48s just for `IMDMessageServicesAgent` name**, ~70s for node 0.
4. Then read `node0 + 0` (`le_next`) → `next = 0xf4fffe2ca6afa808` (tag **4**, GEN3).
5. Read `next + 0x60` → succeeded (granule `0x...afa860` tag = 4) but returned `0x0000000002000000` — **low32 = `0x02000000` = 33,554,432, NOT a valid pid** (node already stale / slot freed & partially reallocated after the ~70s window).
6. **Walk ignored the impossible pid and blindly read `next + 0x56d` (`0xf4fffe2ca6afad75`)** → qword `0x...ad70` lies in a granule now tagged **7** → MTE tag fault in `aned` → panic.

## Concrete rules for Kimi's proc walk (no kernel patch needed)
1. **Validate pid BEFORE reading name or following next**: after reading `pidWord = kread64(next + 0x60)`, compute `pid = (uint32_t)pidWord`; if `pid > 65536` (or `pidWord == 0`), STOP/break immediately — do NOT read `next+0x56d` and do NOT chase further pointers from a dead node. (This single gate prevents THIS panic.)
2. **Never read unaligned `p_name` size 8/24**: for `"SpringBoard"` (11 chars) read just TWO aligned qwords at `(proc + 0x56d & ~7)` and `+8` (`0x568`, `0x570`) and check `memcmp(buf + (0x56d - 0x568), "SpringBoard", 11) == 0`. Never scan 4–6 qwords of name on non-matching nodes.
3. **Skip `name` entirely on non-target nodes**: walk with ONLY `le_next` (`cur+0`) and `pid` (`cur+0x60`) = 2 qwords/node (~12s) instead of 7 qwords (~80s). Even better: resolve target pid from userspace (`kill(pid, 0)` != ESRCH over small pid range, or pidhash `proc_find`) so you only read a handful of nodes.
4. **Read `allproc` once**, not twice; verify `le_next` canonical + 8-byte aligned + `next != cur` + `next != allproc` before dereferencing.
5. **Do NOT strip MTE tag and expect safety**: bits 59:56 of address passed to `cleanRead` become the CPU load tag in `aned`. Only read fields inside a still-live allocation whose tag matches.
6. **ANE `no ANE resources` in `sb_test`**: `createProgramInstanceForModel ... Program load failed — no ANE resources` was followed by `HOST_VM_INFO64 cache freeze failed`, `write64_max` missing expected post-store failure, and `PROCWALK_RESULT nodes=1 ... FAIL`. Root trigger is ANE model/program instance exhaustion or contention after repeated `loadModelData` without clean release. Release model instance on failure, add backoff (not tight retry) between ANE loads, and run proc-walk selftest on a clean boot (45–60s settle, WeChat killed), NOT after prior KRW runs in the same boot.
7. Note `-TerminusNoBulk YES` + read-only profile disables `bulkReadAtAddress` (`beginBulkReadSession` requires `KRWCapabilityArbitraryMappedWrite`) and socket carrier is only implemented for exact 24B156 (`SocketTargetForProfile` returns NULL on 24A437). So slow `cleanRead` is the only read path right now — hence minimize qword count per node.

## Verified T8150 24A437 offsets
- `allproc` unslid fileset VA: `0xfffffe000b7f8840` (NOT `0xfffffe000b7c8840` from `offsets_24a94425.h` — that header is for iPhone19,4/19,2, and its `proc_pid_hash_link = 0xa0` is WRONG on T8150: T8150 uses `0x78` per `0xb156878`!). Verified OK on T8150: `proc_list_next = 0x0`, `proc_le_prev = 0x8`, `proc_pid = 0x60` (low32), `proc_name = 0x56d`, `p_flag`-ish bitfield at `0x454`.
