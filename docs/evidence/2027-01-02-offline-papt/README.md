# 2027-01-02 — 离线只读：T8150 24A437 papt ranges 定位 + `kern.sptm.event_counters` sysctl 可用性

设备：iPhone Air / iPhone18,4 / T8150 / iOS 27.0 `24A437`
输入二进制：`/Users/adams/Research/ADAM-SPTM-2026-12-27/binaries/kernelcache.iphone18,4-24A437.macho`（78,528,512 B，301 个 fileset kext）
本次为纯离线分析（无真机 run、无写入）。地址均为 **unslid**，运行时加 slide（最近 boot `0x49c24000`）。

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| XNU papt ranges 区间表 | **定位完成**：`count_ptr` 全局 `0xfffffe0007efd2d8`，`table_ptr` 全局 `0xfffffe0007efd2e0`（与 Terminus `iPhone18,4 24A446` 行 `socketApertureCountPointer=0xfffffe0007efd2d8` 同址；`+8` 即 table） |
| 24B 表项格式 | `{u64 paddr_start; u64 papt_start; u32 num_mappings; u32 pad}`，页大小 0x4000 |
| `phystokv`（PA→VA） | `0xfffffe000b47ab4c`（与既有 `phystokv_caller_chain.md` 一致） |
| `kvtophys`（VA→PA） | `0xfffffe000b49c020`（papt 表命中即算，未命中 fallback `at s1e1r` @ `0xfffffe000b47ab18`） |
| 门控字节 | `0xfffffe0007efd2d0`（u8，bit0=0 时 phystokv/kvtophys 直接返回 1） |
| `kernel_pmap` | `0xfffffe000b7d0f50`（pmap_enter_options_internal 0xad8facc 直接 `cmp x19, 0xb7d0f50`） |
| `kern.sptm.event_counters.*` sysctl | **24A437 未注册**：6 个字符串只存在于 `com.apple.AGXG18P`，唯一引用是 AGX 的 telemetry 读取函数（0xfffffe00084e2384）；XNU kernel 与 SPTM 二进制中均无注册点/无字符串 |

## 2. papt ranges（XNU 物理孔径区间表）

### 2.1 全局与函数

- `0xfffffe0007efd2d0`：u8 门控（`ldrb w8,[x8,#0x2d0]; tbz w8,#0`）。
- `0xfffffe0007efd2d8`：`u32 *count_ptr` 全局（双层间接：`ldr x8,[0x7efd2d8]; ldr w8,[x8]` 得到段数 N）。
- `0xfffffe0007efd2e0`：`entry *table_ptr` 全局（`ldr x10,[0x7efd2e0]` 直接当 24B 表基址）。
- `0xfffffe0007efd2e8/0x2f0`、`0x7efd2f8/0x300`：同页的其它边界/计数全局（本函数族用来判范围；未逐一定性）。
- `phystokv`：`0xfffffe000b47ab4c`
- `kvtophys`：`0xfffffe000b49c020`
- fallback `at s1e1r`：`0xfffffe000b47ab18`
- `kernel_pmap`：`0xfffffe000b7d0f50`（`pmap_enter_options_internal` @ `0xad8fa1c`，`0xad8facc: adrp/add #0xf50; cmp x19, x8`）

> 文件里 `0x7efd2d0..0x7efd300` 全为 0（运行时初始化，__DATA_CONST）；必须真机读。

### 2.2 24B 表项与换算公式（反汇编实证）

`phystokv(pa, out_va)`（`0xb47ab4c`）关键指令：

```
0xb47ab50: ldrb w8,[0x7efd2d0] / tbz -> return 1
0xb47ab64: ldr x8,[0x7efd2d8] ; ldr w8,[x8]        ; N = *count_ptr
0xb47ab78: ldr x10,[0x7efd2e0]                     ; table
0xb47ab94: add x12,x9,x9,lsl#1 ; add x14,x10,x12,lsl#3  ; entry = table + i*24
0xb47abac: ldr x13,[x14]                            ; paddr_start
0xb47abb0: subs x12,x0,x13 ; b.lo next
0xb47abb8: ldr w14,[x14,#0x10]                      ; num_mappings
0xb47abbc: add x13,x13,x14,lsl#14                   ; pa_end = paddr_start + num*0x4000
0xb47abc0: cmp x0,x13 ; b.hs next
0xb47abc8: ldur x8,[x11,#-8]                        ; papt_start (entry+8)
0xb47abcc: adds x8,x8,x12                           ; va = papt_start + (pa - paddr_start)
```

`kvtophys(va, out_pa)`（`0xb49c020`）关键指令：

```
0xb49c070: ldr x8,[0x7efd2d8] ; ldr w8,[x8]
0xb49c080: ldr x10,[0x7efd2e0]
0xb49c09c: ldr x13,[x11,#8]        ; papt_start
0xb49c0a0: subs x12,x20,x13 ; b.lo next
0xb49c0a8: ldr w14,[x11,#0x10]     ; num_mappings
0xb49c0ac: add x13,x13,x14,lsl#14
0xb49c0b0: cmp x20,x13 ; b.lo hit
0xb49c320: ldr x8,[x11] ; add x8,x12,x8   ; pa = paddr_start + (va - papt_start)
```

结论公式：

- **PA→VA**：若 `paddr_start <= pa < paddr_start + num_mappings*0x4000`，则 `va = papt_start + (pa - paddr_start)`。
- **VA→PA**：若 `papt_start <= va < papt_start + num_mappings*0x4000`，则 `pa = paddr_start + (va - papt_start)`；否则 fallback 到硬件 `AT S1E1R`（页表 walk）。
- 与 opa334 POC2026 幻灯片、上游 Terminus `krw_socket.m` `socket_map_physical_page`、rowan §6.1（A15 `0xfffffff007c5f530/38`）三方一致。

### 2.3 对 TTBAT PA 的含义（下一步真机只读计划）

- TTBAT 页（run628：`0xfffffecc6842c000`）是 IOUAT 用 `IOMemoryDescriptor::withPhysicalAddress` + `IOMemoryMap` 映射出的 kernel_map 动态 VA（IOUAT init `0xfffffe000b4231a0` → 辅助函数 `0xfffffe000b423764`：读 DT 8B 物理地址 → `0xb3adb0c(pa,size,3)` → map → `getVirtualAddress` 存到 `0xb80ec38/40/48/50`）。
- 因此它**大概率不在 papt 物理孔径区间内**，papt 表不能直接给出它的 PA；需要 kernel 页表 walk（`kernel_pmap = 0xfffffe000b7d0f50`）。
- 下一次只读探针按顺序做（零写）：
  1. 读 `[0x7efd2d8]`→count 指针→N（期望 N≤64），读 `[0x7efd2e0]`→表指针，dump N 个 24B 条目（校验 pa/va 对齐、count 合理）。
  2. 对 TTBAT VA 用上述 VA→PA 公式匹配；命中则得真实 PA。
  3. 未命中则走 kernel 页表 walk（需先核对 `kernel_pmap+?` 根表字段；本文件已定位 `kernel_pmap` 结构地址，字段偏移未真机验证）。
  4. 得到 PA 后读 FTE：`FTE(fpn) = 0xfffffdf000000000 + (fpn - 0x4001293)*16`，`fpn = PA>>14`；`type=(w0>>16)&0xff`（替代 run628 的假 delta 读数）。

## 3. `kern.sptm.event_counters.*` sysctl（24A437 不可用）

- 6 个字符串全部在 `com.apple.AGXG18P` 的 `__TEXT`（unslid）：
  - `0xfffffe0007129945` `kern.sptm.event_counters.RETYPES`
  - `0xfffffe0007129966` `...SWWA_TLBI_ASID`
  - `0xfffffe000712998e` `...SWWA_TLBI_ALL`
  - `0xfffffe00071299b5` `...UAT_UNMAP_PROCESSED`
  - `0xfffffe00071299e2` `...UAT_UNMAP_MARKED`
  - `0xfffffe0007129a0c` `...UAT_UNMAP_UNMARKED`
- 全 kernelcache 中对这些字符串的引用只有一处函数：`com.apple.AGXG18P __TEXT_EXEC` `0xfffffe00084e2384`（telemetry）：
  - 依次以 `(name, buf, &size=8, 0, 0)` 调 GOT stub `0xfffffe00085a16ac`（GOT 槽 `0xfffffe0007f395e8`，auth-GOT `braa`，目标为 XNU 侧按名读 sysctl 的导出函数）。
  - 读到的 6 个 u64 放进栈缓冲 `sp+0x10..0x38`；任一返回非 0 则 `cbnz w8, 0x84e2844` 跳过整段统计（即 24A437 上读不到就直接跳过，不会崩）。
- 整个 kernelcache（含 XNU kernel `com.apple.kernel` 与全部 301 个 kext）没有任何 `kern.sptm` / `event_counters` / `RETYPES` 的其它出现；`sptm.t8150.24A437.bin` 中也没有这些字符串。
- **结论**：`kern.sptm.event_counters.*` 在 24A437 上**没有注册点**（AGX 只是读取方）→ 该 build 上不可用，**W4（MARKED−PROCESSED−UNMARKED 漂移）不能用 sysctl 做**。24A446/27.0.1 上是否存在需另行确认（本机无该 kernelcache）。
