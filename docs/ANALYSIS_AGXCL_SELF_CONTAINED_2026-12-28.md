# T1 — Self-contained 0x10000 / subtype-3 AGXCL command block for a raw IOGPU connection

**Date:** 2026-12-28  
**Scope:** Offline RE only. No phone was touched; no existing probe or report was modified. New artifacts:
- this report;
- `tools/agxcl_block.py` (offline parser / validator / VA patcher, self-test on compA + blitA).
**Inputs:** `binaries/kernelcache.iphone18,4-24A437.macho`; captured `compA.bin` / `blitA.bin`; `tools/{vd.py,fixup.py,cls.py}`; handoff report; Session 8–11 reports.

---

## 0. Summary (one page)

### 0.1 What is proven offline

1. **The 0x10000 subtype-3 block is fully decoded.** It is an 0x8-byte command header + 0xc0-byte AGXCL descriptor header + 0x268-byte CL body + an optional resource/VA table region. Every GPU VA field, header field, and resource-reference mechanism is mapped in §2.
2. **All foreign GPU VAs in the captured stream are identified** (8 fields):
   - **body (block-relative)**: `+0xc8`, `+0x120`, `+0x128`, `+0x138`, `+0x140`, `+0x148`, `+0x150`;
   - **extra 24-byte VA descriptor**: `+0x340`.
   In compA these are `0x100000b0000`, `0x100000e0000`, `0x100000b002c`, `0x100000e1480/1488/1490/1498`, and `0x1000001cd00`.
3. **Why compA faults on a raw connection:** all eight addresses belong to the Metal connection's GART (`0x10000000000+` region with Metal-internal allocations). A fresh raw connection's GART does not map them, so when the descriptor prepare runs and the GPU reads the first VA (`0x100000b0000`) the BIF0 page fault occurs. The observed fault address `0x100000b0000` is exactly `block+0xc8`. The sel25 `status=0` only says parse+build succeeded; hardware faults are asynchronous.
4. **The resource-reference mechanism is decoded**, including why `n_extra=4` Metal rids produced `status=9` and why our recipe must keep `n_extra=0` and `count_2byte=0`.
5. **Subtype 6 does not call `pool_alloc`** (it is a shared-event/fence wait path). Subtypes 1 and 7 go through a much heavier generic path and are not simpler than subtype 3.
6. **Offline parser/patcher** `tools/agxcl_block.py` validates compA and blitA against the kernel's checks and retargets all 8 VAs to a chosen own-resource base. Self-test passes.

### 0.2 Concrete recommendation

Use the **captured compA subtype-3 block, patched so all 8 GPU VAs point into one raw sel-8 resource on the same connection**, on a raw type-1 connection, with `n_extra=0`, `count_2byte=0`, and a **fresh SignalEvent block appended** for a side effect that does not depend on GPU compute completion. Exact offsets and recipe are in §4. For the captured compA stream this prepare path reaches `pool_alloc` at **0x84f2cac** (AGXCL) after descriptor build and before the GPU execution can fault (proven by the fact that compA reached hardware execution and BIF0 on-device with status=0).

### 0.3 Confidence and what is *not* proven offline

| Claim | Confidence | Basis |
|---|---|---|
| Field map of the 0x10000 subtype-3 block and all VA offsets | **High** | Direct disassembly of 0x84fc080, 0x855bf94, 0x8507ad0, 0x84fdc90, 0x84fe480, 0x85003ec, 0x854e8a0 etc. |
| compA faults because of foreign Metal GART VAs | **High** | 8 VA fields found; first one equals observed fault addr 0x100000b0000; all point to Metal-only allocations. |
| Patching all 8 VAs + SignalEvent yields `status=0`, `pool_alloc`, and event signal | **High** for prepare/pool_alloc/event; **not tested on device** |
| Patched stream completes on GPU *without* any further fault | **Medium** | The mapping fault is removed, but the GPU will read our resource contents at the internal offsets (0xb0000/0xe0000/0xe1480..). Those offsets are Metal-internal buffers in the capture; their expected contents are not captured. Zero-filled pages may be benign (state/fence buffers) or may cause a later fault/hang. Requires a controlled on-device test. |
| An all-zero "minimal" body reaches pool_alloc | **Low–Medium** | It parses cleanly, but 0x84f7bc0/0x84fe480 may reject it before enqueue; not verifiable offline. See §5. |
| Subtype 1/7 are not simpler; subtype 6 has no pool_alloc | **High** (code paths verified) | See §6. |

---

## 1. Call chain and evidence addresses

```text
sel 25(rec)
 -> 0xa0ab3b4 / 0xa0ab6c8
 -> queue->vt+0x118 -> AGX queue 0x84f9b74
    -> base 0xa0ae008 (outer segment directory; type-1 and type-0 dispatch)
       -> type 0 (ctrl bit30=0): queue->vt+0xa8 -> 0x84fc064 -> 0xa0abe8c
          - resolves rec+0 (shA), rec+4 (shB), rec+8 (sideband/kc shmem, optional)
          - parses shB segment descriptors; for each segment:
              vt+0xc0 (0x84fbad0) -> segment object 0x84e94b8 -> 0x84e94f4 -> 0x84e8e00
              (n_extra 64-byte entries parsed here; 0x8580a58 reads 0x20-byte seg desc)
              vt+0x90 (0xa0abe4c -> 0xa0abcdc): walk [shA+start, shA+end) blocks {u32 op,u32 size}
                 vt+0xa0 = 0x84fc080 (AGX queue override)
                    op=0x10000:
                      0x855f1f4 consumes first 8 bytes (op,size)
                      0x855bf94 parses 0xc0-byte header -> 0x178 parsed_obj
                      subtype = parsed_obj+0xb0 = block+0xa8
                       3 -> 0x84fc3f0 -> 0x84fdc90 -> AGXCLCommandDescriptor (0x8c0)
                            -> 0x84fe480 fills descriptor from body + parsed_obj
                            -> descriptor enqueued; later dispatch calls vt+0x90 prepare
                            -> 0x84f2a60 -> 0x84f2cac bl 0x8507d38 (pool_alloc)
                       2 -> 0x84fc2f8 -> 0x84fd8f4 (AGX3D; pool_alloc at 0x84cc450)
                       1 -> 0x84fc518 -> 0x8578784 + 0x84fca8c (heavy generic path)
                       6 -> 0x84fc4cc -> 0x8583bf4 + 0x84fe3b8 (event/fence path, no pool_alloc)
                       7 -> 0x84fc270 -> 0x84fde94 (heavy wrapper, 0x84fca8c)
```

Relevant pool_alloc call sites in AGXG18P (only six):
- `0x84cc450` (AGX3D prepare 0x84cc1f8)
- `0x84f2cac` (AGXCL prepare 0x84f2a60)
- `0x856fbe8` (prepare 0x856fad8)
- `0x8578074` (prepare 0x8578000, class global 0xb9040f8)
- `0x8583514` (prepare 0x8583430, class global 0xb9046e0)
- `0x858f1b8` (prepare 0x858ef00, class global 0xb9060f0, 0x1640-byte descriptor)

All call `pool_alloc(accel+0x13838, GART, key, &handle)` in the same way.

---

## 2. Exact layout of the 0x10000 subtype-3 AGXCL block

All offsets below are **relative to the start of the 0x10000 block**. In the captured `compA.bin`/`blitA.bin` the block starts at shA+`0xac`; the earlier 0xac bytes in shA are a separate `op=0xf, size=0xac` block that is not part of our submitted segment. If you copy the 0x358-byte block to shA+0 (fresh self-contained shA), all block-relative offsets stay the same and the segment becomes `start=0, end=0x358` (or `0x370` if you append the 24-byte SignalEvent).

### 2.1 Outer command header (8 bytes)

| Block off | Size | Meaning | compA | blitA |
|---|---|---|---|---|
| +0x00 | u32 | opcode = **0x10000** (checked by 0x855f1f4/0x84fc168) | 0x10000 | 0x10000 |
| +0x04 | u32 | block size; must be >=8, 4-aligned, and block_start+size<=segment end (0xa0abd34..0xa0abd60). This is the descriptor block size, **not** the whole shA. | 0x358 | 0x358 |

### 2.2 AGXCL 0xc0-byte header at block+0x08..block+0xc7 (copied to parsed_obj+0x10)

The parser 0x855bf94 copies exactly 0xc0 bytes starting at block+0x08 into the 0x178-byte `parsed_obj`. `parsed_obj+0x10` corresponds to `block+0x08`; i.e. `parsed_obj_off = block_off - 0x08 + 0x10 = block_off + 0x08` for fields inside the copied header. The fields actually consumed on the AGXCL path:

| Block off | Parsed obj off | Meaning | compA | blitA | Evidence |
|---|---|---|---|---|---|
| +0x08 | +0x10 | first header byte; if nonzero, pointer passed to descriptor init (resource-group / context object) | 0 | 0 | 0x84fdc90/0x84fdcdc: `x28 = [obj+0x10]? obj+0x10 : 0` |
| +0x88 | +0x90 | general header word (4 in both captures); not directly used by AGXCL build except copied | 4 | 4 | copied only |
| +0x90 | +0x98 | sideband/indirect-resource block length (consumed from sideband shmem rec+8) | 0 | 0 | 0x855c144; 0x84f6e64 checks obj+0x98 |
| +0x94 | +0x9c | sideband/kc length | 0 | 0 | 0x855bf94 branch |
| +0x98 | +0xa0 | **table-area size A** = bytes available for VA/rid tables after the 16-byte extra header. If 0, the extra region is absent and 0x85003ec is skipped. | **0x18** | **0x18** | 0x855c07c..0x855c140; 0x84fef08 gate |
| +0x9c | +0xa4 | count/size of a second optional region; if nonzero 0x84ffd44 is called with fields parsed_obj+0x150/0x154/0x160 (not present in compA) | 0 | 0 | 0x84fed44 |
| +0xa0 | +0xa8 | second optional region auxiliary | 0 | 0 | 0x855c144 fallthrough |
| +0xa4 | +0xac | **L = CL body length** (0x8507ad0 consumes 0x268 bytes from body start; L>=0x268 required) | **0x268** | **0x268** | 0x855c048..0x855c074; 0x8507ad0 |
| +0xa8 | +0xb0 | **subtype = 3 (AGXCL)**; 2=AGX3D | **3** | **3** | 0x84fc24c..0x84fc264 |
| +0xac | +0xb4 | bitmask #0 (<=0x3ff) | 0 | 0 | 0x855c000..0x855c028; 0x84fe504 |
| +0xb0 | +0xb8 | bitmask #1 (<=0x3ff) | 0 | 0 | 0x84fe504 |
| +0xb4 | +0xbc | bitmask #2 (<=0x3ff) | 0 | 0 | validated |
| +0xb8 | +0xc0 | bitmask #3 (<=0x3ff) | 0 | 0 | validated |
| +0xbc | +0xc4 | bitmask #4 (<=0x3ff); **compute=1, blit=2** in captures | **1** | **2** | 0x84fe51c (mask0x84f59e4) |
| +0xc0 | +0xc8 | bitmask #5 (<=0x3ff) | 0 | 0 | 0x84fe504/0x84ff000 |
| +0xc4 | +0xcc | bit0 stored to desc+0x508; also read in 0x84ff000 feature path | 0 | 0 | 0x84febe8 |

The six masks are ORed together and must be <=0x3ff (each mask bit selects a 64-byte cached state entry in 0x84f5834/0x84f59e4/0x84f5ba8). compA uses only mask bit0 (value 1) in mask +0xbc; blitA uses bit1 (value 2). This is the compute-vs-blit state difference.

### 2.3 CL body at block+0xc8, length L=0x268

The body is one 0x268-byte structure. It is parsed in two complementary ways:

1. **Fixed tail** (body+0xd8 .. body+0x267 = block+0x1a0..block+0x32f) is copied by **0x8507ad0** into the 0xf0-byte "CL cmd object" (object+0x20..), then **0x84fe480** copies selected fields into descriptor offsets and passes them to the hardware packet builder 0x84edf68.
2. **VA/scalar front** (body+0x00 .. body+0xd7 = block+0xc8..block+0x19f) is read directly from `[CLobject+0x18] = body_base` by **0x84fe480 at 0x84feb30..0x84fecac** and stored into descriptor fields.

Field map of the front (block offsets, with compA values):

| Block off | body off | desc dest | compA | blitA | Emitted GPU state / role |
|---|---|---|---|---|---|
| **+0xc8** | +0x00 | desc+0x480 | **0x100000b0000** | **0x100000e0000** | **GPU VA #1**; emitted by 0x854eb98.. at `w27-0x20 = 0x1a420`. **This is the first faulting address (BIF0 at 0x100000b0000).** |
| +0xd0 | +0x08 | desc+0x488 | 0 | 0 | scalar / size / flags |
| +0xd8 | +0x10 | desc+0x490 | 0 | 0 | scalar |
| +0xe0 | +0x18 | desc+0x498 (16B) | 0 | 0 | scalar pair |
| +0xf0 | +0x28 | desc+0x4a8 | 0 | 0 | scalar |
| +0xf8 | +0x30 | desc+0x4b0 | 0 | 0 | scalar |
| +0x100 | +0x38 | desc+0x4b8 | 0 | 0 | scalar |
| +0x108 | +0x40 | desc+0x4c0 | 0 | 0 | scalar |
| +0x110 | +0x48 | desc+0x4c8 | 0 | 0 | scalar |
| +0x118 | +0x50 | desc+0x4d0 | 0 | 0 | scalar |
| **+0x120** | +0x58 | desc+0x4d8 | **0x100000e0000** | **0x100000f0000** | **GPU VA #2**; emitted at `w27+0xd0 = 0x1a510` |
| **+0x128** | +0x60 | desc+0x4e0 | **0x100000b002c** | **0x100000e0054** | **GPU VA #3** (second qword of 16B at 0x58) |
| +0x130 | +0x68 | (not copied; gap) | 0 | 0 | - |
| **+0x138** | +0x70 | desc+0x4e8 | **0x100000e1480** | **0x100000f1480** | **GPU VA #4**; emitted at `w27+0x90 = 0x1a4d0` |
| **+0x140** | +0x78 | desc+0x4f0 | **0x100000e1488** | **0x100000f1488** | **GPU VA #5**; emitted at `w27+0x98 = 0x1a4d8` |
| **+0x148** | +0x80 | desc+0x4f8 | **0x100000e1490** | **0x100000f1490** | **GPU VA #6**; emitted at `w27+0xa0 = 0x1a4e0` |
| **+0x150** | +0x88 | desc+0x500 | **0x100000e1498** | **0x100000f1498** | **GPU VA #7**; emitted at `w27+0xa8 = 0x1a4e8` |
| +0x158 | +0x90 | desc+0x548 | 0 | 0 | scalar |
| +0x160 | +0x98 | desc+0x560 | 0 | 0 | scalar |
| +0x168 | +0xa0 | desc+0x568 | 0 | 0 | scalar |
| +0x170 | +0xa8 | desc+0x774 (field) | 0 | 0 | scalar |
| +0x178 | +0xb0 | desc+0x88c | 0 | 0 | scalar |
| +0x180 | +0xb8 | desc+0x890 | 0 | 0 | scalar |
| +0x188 | +0xc0 | desc+0x50c | 0 | 0 | scalar |
| +0x18c | +0xc4 | desc+0x508 (bit0) | 0 | 0 | flag |
| +0x190 | +0xc8 | desc+0x510 (8B) | 0 | 0 | scalar pair |

The rest of the body (block+0x1a0..block+0x32f, body+0xd8..0x267) is mostly zeros plus state scalars:
- compA nonzeros: body+0x218=0x00428000, +0x220=0x00a38000, +0x228=0x1ea, +0x240=0x54b, +0x258=0x42; also later tail fields copied by 0x8507ad0.
- 0x8507ad0 maps the tail into the 0xf0 object (object+0x20..0xd8), and 0x84fe480 copies it into desc+0x518..0x8d1 (a large state block). The AGXCL emitter reads those state fields when building the GPU command packet.
- A full scalar field map of the tail is in 0x8507ad0 and 0x84feb30..0x84fecac. It is not needed for VA patching.

**Important**: body+0x00 (VA #1) is emitted at state register 0x1a420 and is the address the GPU reads first; the BIF0 fault address 0x100000b0000 seen earlier is exactly this field. Body+0x58/+0x60 and +0x70..+0x88 are additional GPU state VAs emitted at 0x1a510 and 0x1a4d0..0x1a4e8.

### 2.4 Extra VA/resource table region at block+0x330 (body_end)

In both captures: `body_end = block+0xc8+0x268 = block+0x330`. The 16-byte header plus A=0x18 bytes of tables occupy block+0x330..block+0x357 (end = block+0x358).

Header (16 bytes at body_end):

| Off | Size | Meaning | compA/blitA |
|---|---|---|---|
| +0x00 | u32 | **count_2byte**: number of u16 resource-ID entries in table 1 | 0 |
| +0x04 | u32 | **count_24byte**: number of 24-byte VA descriptors in table 2 | 1 |
| +0x08 | u32 | reserved/observed flag 1 (kernel does not read it) | 1 |
| +0x0c | u32 | reserved/observed 0 | 0 |

Table 1 (starts at body_end+0x10): `count_2byte` × **u16 resource IDs**. Consumed in the second loop of 0x85003ec (0x85009dc..0x8500b40): each u16 (<=0xff) is looked up as a resource reference; used for residency/usage bitmaps. **These IDs are looked up in the queue's resource namespace (queue+0x488), the same +0x78 namespace populated by sel 12 shmem — NOT sel 8 resources.** Keep `count_2byte=0` for a raw sel-8 recipe.

Table 2 (starts at body_end+0x10+2*count_2byte): `count_24byte` × **24-byte VA descriptor entries**:

| Entry off | Size | Meaning | compA | blitA |
|---|---|---|---|---|
| +0x00 | u64 | GPU VA (masked with `0x7ffffffffff` by 0x85003ec) | **0x1000001cd00** | **0x1000001ce00** |
| +0x08 | u32 | rid_or_pad: resource id for non-`0x100` entries; **not looked up when u16@+0x16 == 0x100** | 0x14 | 0x15 |
| +0x0c | u32 | size/stride index (w26; stored in desc+0x638 table) | 2 | 2 |
| +0x10 | u32 | flags; bit1 (0x2) must be set (caller passes w3=2) | 0x3 | 0x3 |
| +0x14 | u16 | nonzero scalar used in the VA range calculation 0x8500810..0x8500870 (100 in both captures) | 0x64 | 0x64 |
| +0x16 | u16 | kind: **0x100 = direct GPU VA** (skip namespace rid lookup; validate VA & append to VA table) | 0x100 | 0x100 |

In the direct-VA case (`u16@+0x16 == 0x100`), 0x85003ec at 0x85007e4..0x85008f4:
- masks the VA with `0x7ffffffffff`;
- checks queue/accelerator permission bits (w14/w15 from [queue+0x530] config);
- when checks pass, appends a 16-byte entry `{u64 va, u32 idx, u8 flags, u16 ...}` into a table rooted at `desc+0x638` (count at +0x100 of that table). This is the VA list that is passed with the command to GPU/firmware.
So the **user-buffer binding VA lives in this 24-byte table, not in the body**. That is why patching only `shA+0x3ec` (as done in blit_raw) is necessary but not sufficient on a raw connection: the 7 body VAs must also be fixed.

### 2.5 Why `n_extra` and `count_2byte` matter (resource-reference namespaces)

The outer segment parser (0xa0abe8c) + segment object (0x84e8e00) supports **n_extra** 64-byte entries per segment (segment descriptor is 0x20 + n_extra*64 bytes). Each 64-byte n_extra entry layout (from 0x85809dc + 0x84e8e00):
- +0x00..+0x2b: up to 6 u32 **resource IDs**;
- +0x30..+0x3b: u16 **flags** per ID (validated against allowed masks; e.g. bits 0x415/0x82a/0xc3f);
- +0x3e: u16 **count** (must be <7; `>=7` fails, `0` is accepted as an empty entry);
- +0x3c: reserved; +0x3f: pad.
The IDs are resolved through the queue resource namespace (queue+0x488 -> +0x78), which is the namespace of **sel 12 shmem resources**; **sel 8 `IOGPUResourceCreate` resources live in a different namespace (+0x10)** and are not resolvable there. This matches the handoff finding that copying Metal's shB with `n_extra=4` gave `status=9`, and blit_raw's n_extra tests failed. In our recipe **n_extra=0**, **count_2byte=0**, and the only VA reference uses the **type 0x100** direct-VA path (no rid lookup), so a sel-8 resource can be used.

The 2-byte table in the block is *inside shA*, separate from the outer n_extra list; it is likewise looked up in the queue namespace and should stay empty (count=0).

### 2.6 Outer type-0 segment directory (shB) used by the probes

For completeness (0xa0ae008 / 0xa0abe8c / 0xa0abcdc):
- shB+0x00 u64 tag;
- shB+0x08 u32 segment count (>=1);
- shB+0x0c u32 ctrl: bit31 = last, bit30=0 for type 0, `0x80000000` for single last type-0 segment (bit30=1 selects type-1 list; not used here);
- segment descriptors start at shB+0x10, stride `0x20 + n_extra*64`:
  - +0x00 u64 tag (log only);
  - +0x08 u32 start (relative to shA); +0x0c u32 end;
  - +0x10 u32 kc_off (offset into sideband shmem rec+8; must be 0 when rec+8=0);
  - +0x1c u32 n_extra (upper 6 bits must be 0);
  - +0x20.. n_extra*64 extra entries.
- `0xa0abcdc` walks block commands `{u32 op,u32 size}` in [shA+start, shA+end), requiring size>=8, size%4==0, block+size<=end, and dispatches op=0x10000 to 0x84fc080.

---

## 3. Why the captured compA stream BIF0-faults on a raw connection

On a Metal connection, the Metal GART maps the Metal driver's internal allocations and the user MTLBuffer in the `0x10000000000+` VA window. The captured 0x10000 block contains absolute GPU VAs into that Metal GART:
- Internal Metal allocations (not user-visible): `0x100000b0000`, `0x100000e0000`, `0x100000b002c`, `0x100000e1480/1488/1490/1498` (blit capture analogously uses `0x100000e0000`, `0x100000f0000`, `0x100000e0054`, `0x100000f1480..1498`).
- User buffer binding: `0x1000001cd00` (compA, the 256-byte MTLBuffer from compute_main.mm) / `0x1000001ce00` (blitA).

A fresh `IOServiceOpen(type=1)` connection gets its own IOGPUDevice + own main GART. That GART has no mappings for those Metal GART VAs. The descriptor still passes parse (status 0), descriptor build, enqueue, and prepare (which includes `pool_alloc` at 0x84f2cac), and the hardware command is submitted. When the GPU/firmware dereferences the first state VA `0x100000b0000`, it raises BIF0 (fault address 0x100000b0000, matching the previously observed fault). Because the fault is asynchronous, sel25 status=0 does not mean the block executed cleanly; the GPU then globally restarts (syslog IOGPUScheduler::signalHardwareError(eRestartRequest), restart type 1).

There is **no rid/namespace problem in compA's block itself** (`n_extra=0`, `count_2byte=0`; extra 24B entry uses the direct-VA `0x100` type). The fault is purely unmapped foreign GPU VAs. (The foreign Metal rid issue affects only the captured `compB`/shB with n_extra=4, not the pool_64 single-segment submission.)

---

## 4. Concrete patch recipe (raw connection, own resource, observable side effect)

### 4.1 Goal

- One raw connection `IOServiceOpen(type=1)`;
- allocate one own **sel 8** `IOGPUResourceCreate` resource of size >= `0xE149C` (use **0x100000**, 1 MiB);
- patch all 8 foreign VAs in the captured compA block to point into that resource;
- have the CL descriptor pass build/prepare and call **pool_alloc(0x8507d38)**;
- append a fresh SignalEvent (op=3) so there is an observable side effect independent of GPU compute completion;
- verify: sel25 status=0, event signaled, no BIF0/global restart in syslog (or, if a fault occurs, note the next faulting VA and iterate).

### 4.2 Own resource creation (sel 8)

```c
uint8_t rIn[0x68] = {0};
const uint8_t baseBytes[] = {0x00,0,0,0,0,0,0,0, 1,0,1,0,1,0,0,0, 1,1,0,1,0x30,0x04};
memcpy(rIn, baseBytes, sizeof(baseBytes));      // 22 bytes (same template as steal_tlb makeResource)
*(uint64_t*)(rIn + 0x38) = size;                // 0x100000
*(uint64_t*)(rIn + 0x40) = size;
*(uint64_t*)(rIn + 0x48) = size;
uint8_t rOut[0x200] = {0}; size_t rOutSz = 0x200;
kr = IOConnectCallMethod(conn, 8, NULL, 0, rIn, 0x68, NULL, NULL, rOut, &rOutSz);
ownBase = *(uint64_t*)rOut;                     // GPU VA; observe actual value (raw fresh conn has been 0x10000000000)
ownCPU  = *(uint64_t*)(rOut + 0x08);            // CPU writable pointer
ownRid  = *(uint32_t*)(rOut + 0x24);            // for sel 9 at teardown
```
Keep the resource alive during submission and completion. Do **not** call sel 9 before submitting. `sel 8` stInSz must be 0x68; length fields at +0x38/+0x40/+0x48. (sel 8 must be called on the same raw connection that will submit sel 25.)

### 4.3 ShA/shB setup

- Allocate two shA/shB shmems via sel 12 `{1,0x10000}` (or reuse one 16 KiB shmem each). Note CPU-visible mapping of sel 12 has been measured as only 0x4000 bytes; only touch within 0x4000 (the block + headers + signal fit in 0x4000).
- Copy the 0x358-byte block (from compA.bin at file offset 0xac) into shA at **block_off** (e.g. 0xac to match capture, or 0 to make a fresh compact shA).
- Set shB for one type-0 segment (n_extra=0):
  - `*(u32*)(shB+0x08)=1`; `*(u32*)(shB+0x0c)=0x80000000`;
  - `*(u32*)(shB+0x18)=block_off` (start); `*(u32*)(shB+0x1c)=block_off+0x358` (end of the 0x10000 block only) — or `block_off+0x370` if appending the 24-byte SignalEvent to the same segment;
  - `*(u32*)(shB+0x2c)=0` (n_extra at descriptor+0x1c; shB+0x10+0x1c = shB+0x2c);
  - everything else zero.
- (Optional sideband shmem rec+8 is not needed; keep rec+8=0 and kc_off=0.)

### 4.4 Patch all 8 GPU VA fields

All offsets below are **block-relative**. For each, `new = ownBase + (orig - 0x10000000000)`. Write the 64-bit value little-endian at the listed offset.

| # | Block off | Field | compA orig | blitA orig | Notes |
|---|---|---|---|---|---|
| 1 | **+0xc8** | body+0x00 → desc+0x480 | 0x100000b0000 | 0x100000e0000 | u64; first faulting VA, emitted at state reg 0x1a420 |
| 2 | **+0x120** | body+0x58 → desc+0x4d8 | 0x100000e0000 | 0x100000f0000 | u64; emitted at 0x1a510 |
| 3 | **+0x128** | body+0x60 → desc+0x4e0 | 0x100000b002c | 0x100000e0054 | u64 |
| 4 | **+0x138** | body+0x70 → desc+0x4e8 | 0x100000e1480 | 0x100000f1480 | u64; emitted at 0x1a4d0 |
| 5 | **+0x140** | body+0x78 → desc+0x4f0 | 0x100000e1488 | 0x100000f1488 | u64; emitted at 0x1a4d8 |
| 6 | **+0x148** | body+0x80 → desc+0x4f8 | 0x100000e1490 | 0x100000f1490 | u64; emitted at 0x1a4e0 |
| 7 | **+0x150** | body+0x88 → desc+0x500 | 0x100000e1498 | 0x100000f1498 | u64; emitted at 0x1a4e8 |
| 8 | **+0x340** | extra24[0]+0x00 → 24-byte VA descriptor | 0x1000001cd00 | 0x1000001ce00 | u64; user buffer binding; keep u16@+0x356 (entry+0x16)=0x100 and u32@+0x350 (entry+0x10) flags=3. |

For captured compA in shA (block at 0xac), absolute shA offsets are shA+0x174, +0x1cc, +0x1d4, +0x1e4, +0x1ec, +0x1f4, +0x1fc, +0x3ec. **If you copy the block to a fresh shA at offset 0, use the block-relative values directly.**

Do **not** alter:
- `block+0x04` = 0x358 (descriptor block size);
- `block+0xa4` = 0x268 (body length);
- `block+0xa8` = 3 (subtype);
- `block+0x98` = 0x18 (A, table area length); `block+0x9c`=0;
- mask `block+0xbc` = 1 (compute) or 2 (blit);
- extra header `block+0x330..0x33f` = {0,1,1,0};
- 24-byte entry fields at `block+0x348..0x357` = {0x14/0x15, 0x2, 0x3, 0x64, 0x100}.

### 4.5 Observable side effect: fresh SignalEvent (op=3)

The captured compA has a SignalEvent at shA+0x404 (block+0x358): `{u32 op=3, u32 size=0x18, u32 event_id=0x2703, u32 0, u64 value=555}` from the old Metal event. To get a side effect on our own MTLSharedEvent:
- create `MTLSharedEvent *ev` on Metal default device (works cross-connection; verified in Session 8/9);
- read `event_id = *(u32*)((char*)ev + 8)` (kernel event id; verified in prior sessions);
- write at shA+block_off+0x358: `{3, 0x18, event_id, 0, value}`;
- set segment end = block_off+0x370 (0x358+0x18), so the same type-0 segment includes both the 0x10000 block and the SignalEvent command. The block walker will process op=0x10000 then op=3; op=3 is dispatched to the AGX queue opcode handler (0x84fae38 -> 0xa0ac62c case 3) which signals the shared event.
- Check `ev.signaledValue == value` after ~100–500 ms. This side effect is kernel-side event signaling and does not require the GPU compute to complete, so it gives a deterministic signal that the block was consumed even if the GPU later faults.
- Alternative: keep two segments ([block_off, block_off+0x358) and [block_off+0x358, block_off+0x370)) in shB; either works.

### 4.6 Submit

- Fresh conn: sel 6 (qIn 0x410 zeros, stOutSz 16 -> qid), sel 14 ({0x100,0x28} -> nqId at out+8), sel 24 ({qid,nqId}), sel 12 twice (shA, shB), sel 8 once (1 MiB resource).
- Build rec[0x40] = {ridA, ridB, 0, 0, 0, ...} (rec+0x10/+0x18 can be zero).
- `IOConnectCallMethod(conn, 25, {qid,0,1,0x40}, 4, rec, 0x40, &status, 1, NULL, 0)`.
- Wait ~100–500 ms; read status, event, and (optional) the resource CPU bytes at offsets 0x1cd00/0x1ce00 or wherever the captured kernel would write; watch syslog/GPU fault counters.

### 4.7 Expected results and interpretation

- **Best case:** status=0, event signaled, no BIF0/restart, resource content at the target offset changes (if the compute/blit program runs). pool_alloc was definitely called because AGXCL prepare 0x84f2a60 executes it before hardware execution (0x84f2cac) for every descriptor that reaches prepare.
- **If event signals but a BIF0/global restart still occurs:** the foreign mapping issue for mapped VAs is fixed, but the GPU is faulting on the *content* at one of the internal offsets (0xb0000, 0xe0000, 0xe1480..) or another address. Capture the new fault address from syslog and map it through the table in §2 to the corresponding field. In that case the next step is to either (a) obtain the original Metal internal buffer contents (e.g., dump the Metal GART allocations at those VAs on the Metal connection) and copy them into our resource, or (b) try the zero-VA/minimal-block variant in §5.
- **If event signals and no fault:** you have a self-contained, non-faulting, completable 0x10000 subtype-3 block that triggers pool_alloc. This is the gate needed before scaling to 63+1 connections.

### 4.8 Filling the own resource

The captured block expects data at:
- `ownBase+0x0b0000` (VA #1; compA) / `ownBase+0x0e0000` (blitA);
- `ownBase+0x0e0000` (VA #2, compA) / `ownBase+0x0f0000` (blitA);
- `ownBase+0x0b002c` / `0x0e0054`;
- `ownBase+0x0e1480..0x0e1498` / `0x0f1480..0x0f1498`;
- target buffer `ownBase+0x1cd00` (compA) / `0x1ce00` (blitA).
If you cannot capture the Metal-internal contents, fill those pages with zeros (or a known pattern) and use the target buffer offset to watch for writes. Use the same 1 MiB resource; those offsets are all < 0xE149C. To be safe with CPU mapping limits, touch only the needed pages (0x1c000, 0xb0000/0xe1000, 0xf0000/0xf1000) rather than blindly `memset`ing past what `vm_region` says is mapped.

### 4.9 Offline validation

`tools/agxcl_block.py` implements:
- shB type-0 segment parsing (`parse_type0_shb`), including `n_extra` entries, flags and counts;
- 0x10000 block parsing with kernel-equivalent checks (`parse_agxcl_block`): op/size, six-mask OR<=0x3ff, subtype, L, A, extra header, 2-byte table bounds, 24-byte entries, all 8 VA fields, and unknown VA-like literal scan;
- VA retargeting (`patch_block`): retargets the 7 body VAs + 24-byte entry VA to `ownBase + (old - 0x10000000000)`, preserving entry type fields;
- self-test on compA and blitA.

Run:
```bash
cd /Users/redacted/Research/ADAM-SPTM-2026-12-27
python3 tools/agxcl_block.py selftest
# or
python3 tools/agxcl_block.py verify /path/to/compA.bin
python3 tools/agxcl_block.py patch  /path/to/compA.bin /tmp/compA.patched.bin --own-base 0x10000000000 --own-size 0x100000
```
Self-test result: both compA and blitA parse with no errors; 8 VA fields found each; patched blocks re-parse status 0. (Note: the scanner reports one VA-like 8-byte literal at block+0x228/0x224 for both captures (0x1ea00000000) which is a false positive from the scalar `u32 0x1ea` at block+0x228; it is not in the emitter's VA list and has no 0x100000xxxxx Metal allocation shape.)

---

## 5. Minimal / no-op CL block variant (candidate — not verified offline)

If you want a block that does not depend on any captured Metal internal buffers, a minimal subtype-3 shell is:

- total block size = `8 + 0xc0 + 0x268 = 0x330` (no extra table region; A=0 at block+0x98);
- `block+0x00 = 0x10000`, `block+0x04 = 0x330`;
- `block+0xa4 = 0x268` (body length), `block+0xa8 = 3` (AGXCL), all six masks (block+0xac..0xc0) = 0, block+0x90/0x94/0x98/0x9c/0xa0 = 0;
- body block+0xc8..0x32f = all zeros (or, better, with `body+0x00/+0x58/+0x60/+0x70..+0x88` pointing at our own small resource, to avoid a zero-VA GPU read).
- Submit as the single type-0 segment [block_off, block_off+0x330), n_extra=0.

Why it may work: parse (0x855f1f4/0x855bf94) accepts it; 0x8507ad0 sees body non-null, copies zero fields; 0x85003ec is skipped (block+0x98=0); 0x84f7bc0 (choose command buffer) is driven by queue state and may create a fresh command buffer; if 0x84fe480 returns non-null, the descriptor is enqueued and prepare 0x84f2a60 calls pool_alloc at 0x84f2cac regardless of the zeroed state. The zero state may make the GPU execute a trivial/no-op CL task (or may fault at address 0). This is **not** offline-verifiable. Test it only after the patched-capture experiment, with syslog monitoring; if it faults at 0, zero-VA is not safe and the VA-patched capture remains the primary recipe.

Reason to keep a minimal own resource even in the shell: set the body VAs to `ownBase+0x0` (or distinct page offsets) and keep 24B table absent; then even if hardware dereferences them, they hit our mapped resource instead of 0.

---

## 6. Subtype 1 / 6 / 7 and other pool_alloc descriptors (lead's question)

- **Subtype 6** (0x84fc4cc): stack object vtable 0x7f319a0; init 0x8583bf4 reads one 0x20-byte record from the body cursor; then 0x84fe3b8 -> 0x84fb908 / 0x84fb790. These are shared-event/fence wait helpers built on 0x85a116c/0x85a008c/0x84f5fb0/0x84f90a4/0x85a12cc. **No pool_alloc call site is on this path** (none of the four prepare functions is invoked), so subtype 6 cannot trigger pool_alloc. It is useful only as a shared-event/synchronization command, not as a pool trigger.
- **Subtype 1** (0x84fc518): allocates 0x288-byte wrapper (vtable 0x7f30b68, init 0x8578784 which parses a **0x9d0-byte** body, much larger than CL's 0x268), then calls generic 0x84fca8c -> 0x8502260. The generic path allocates descriptors via class globals (0xb9060f0 etc.) — among them the 0x1640-byte class with prepare 0x858ef00 and pool_alloc 0x858f1b8 — and has more required state. Not simpler than CL.
- **Subtype 7** (0x84fc270 -> 0x84fde94): allocates a 0x698-byte wrapper (vtable 0x7f33738, init 0x859bd68) that embeds two 0x288 objects (same class as subtype 1) plus a 0x178 parsed object; also calls 0x84fca8c. Even heavier than subtype 1.
- The other two 0x440-byte descriptor classes: class A (vtable 0x7f309b8, prepare 0x8578000, pool_alloc 0x8578074, class global 0xb9040f8, instantiated in 0x84f5fb0) and class B (vtable 0x7f317b0, prepare 0x8583430, pool_alloc 0x8583514, class global 0xb9046e0, instantiated in 0x84f8c5c/0x84f90a4). They are created from the generic descriptor pipeline (0x84fca8c/0x84f61c0 etc.) and still need multi-hundred-byte state bodies. No evidence they are simpler or more self-contained than subtype 3; and they are harder to construct from scratch because their builders depend on wrapper objects.
- **Recommendation:** stay with subtype 3; it is the smallest, fully-mapped descriptor type and its prepare path (0x84f2a60) reaches pool_alloc at 0x84f2cac after build for the captured compA-class descriptor.

---

## 7. Open questions / next steps (in priority order)

1. **Device test the patched-capture recipe** (§4) on 1 raw connection with syslog capture:
   - record sel8 ownBase, patch all 8 VAs, submit with appended SignalEvent, check event value + sel25 status + syslog.
   - If BIF0 occurs, map the new fault addr to a field; if it is an internal-buffer content issue (not unmapped), dump the original Metal buffer contents at those VAs (e.g., via a Metal-side readback or Metal command-buffer capture) and populate our resource.
2. If content issue persists, try the **minimal shell** (§5) and/or reduce which VAs are nonzero one at a time (each variant on a fresh connection/queue; never reuse a queue with a sticky queue+0x520 error).
3. Once a non-faulting block is confirmed, use it as the per-connection payload for the 63+1 connection protocol. Do not resubmit the victim GART; do not close the resource before completion; use fresh conn per variant.
4. Consider capturing the Metal internal buffers at 0xb0000/0xe0000/0xf0000 etc. during a Metal compute/blit capture (e.g., by patching a probe to retain the command buffer's internal resources or by reading through an in-GART shadow mapping) so the patched own resource can be filled with exactly the bytes the GPU expects. That would turn the "medium confidence" completion into high confidence.

---

## 8. Evidence index (function → purpose)

| Address | Purpose |
|---|---|
| 0xa0ae008 | outer segment directory parser (type-1/type-0 dispatch) |
| 0xa0abe8c | type-0 segment handler: shA/shB/kc resolution, segment bounds, vt+0xc0/vt+0x90 |
| 0xa0abcdc | block walker {op,size} -> queue->vt+0xa0 (0x84fc080) or opcode dispatch |
| 0x84fc080 | AGX queue command parser; op=0x10000 path; subtype dispatch |
| 0x855f1f4 | reads first 8 bytes (op=0x10000,size) |
| 0x855bf94 | parses 0xc0 header; validates masks, A, L, extra tables; builds parsed_obj |
| 0x84fc24c..0x84fc3f0 | subtype dispatch: 3 -> 0x84fdcdc/0x84fdc90; 2 -> 0x84fd8f4; 1/6/7 branches |
| 0x84fdc90 | AGXCL descriptor create/init from parsed_obj + 0xf0 CL object |
| 0x84fe480 | AGXCL fill: body front (VAs) -> desc+0x480.., tail via 0x84edf68, 24B table consumer 0x85003ec, masks |
| 0x8507ad0 | parses body+0xd8..0x267 into 0xf0 CL object |
| 0x85003ec | 24-byte VA/resource descriptor table + 2-byte rid table consumer |
| 0x84f5834 / 0x84f59e4 / 0x84f5ba8 | six <=0x3ff bitmask handlers (compute/blit state selections) |
| 0x84edf68 | builds GPU command packet from CL state + desc+0x638 VA list |
| 0x84f2a60 | AGXCL prepare (vt+0x90); calls 0x8598b18, 0x84f5578, 0x85a230, pool_alloc |
| 0x84f2cac | AGXCL **pool_alloc** call (0x8507d38) |
| 0x84e94b8 / 0x84e94f4 / 0x84e8e00 | segment object init; n_extra 64-byte entries parsing (0x85809dc/0x8580a58) |
| 0x84fbad0 | segment object factory (vt+0xc0) |
| 0x854e8a0 | generic descriptor emitter; reads desc+0x480/0x4d8/0x4e8..0x500 into GPU state regs (w27=0x1a440) |
| 0x84f22dc / 0x84f3260 | AGXCL base init / AGXCL class constructor (0x8c0 object, class 0xb902158) |
| 0x84fdc90..0x84fde90 | AGXCL build; calls 0x84fe480, enqueue 0x84ff66c |
| 0x84ff66c | descriptor enqueue into ring/completion lists |
| 0x8507d38 | pool_alloc (call sites: 0x84cc450, 0x84f2cac, 0x856fbe8, 0x8578074, 0x8583514, 0x858f1b8) |
| 0x84fe3b8 / 0x84fb908 / 0x84fb790 | subtype 6 event/fence path (no pool_alloc) |
| 0x84fde94 / 0x84fca8c / 0x8502260 | subtype 7 wrapper / generic descriptor pipeline |
