# CTX-RACE 实验证据链 — 2026-12-30

设备：iPhone Air / iPhone18,4 / T8150 / iOS 27.0 `24A437`（A19 Pro GPU，实测 `MTLDevice.name`）
KRW slide 本次会话：`0x42260000`（早前 `0x2cfc4000`）
探针：`demo/app/jb_probe.m`，constructor 103–113，env 触发（`CTX_RACE3`…`CTX_RACE11`）

## 关键地址（本机 24A437 kernelcache 独立反汇编，非移植）

IOUAT 初始化函数 `0xfffffe000b4231a0`，四条连续 STR 在 `0xb42339c/a0/a4/ac`：

| glob (unslid) | DT 字符串对 | 内容 | 实测值（slide=0x42260000） |
|---|---|---|---|
| `0xb80ec38` | `0x7e8`/`0x7fc` | ASC carveout region | `0xfffffe4d303a8000` |
| `0xb80ec40` | `0x82a`/`0x840` (size 0x4000) | TTBR1 shared L2 | `0xfffffe4d30428000` |
| **`0xb80ec48`** | `0x85a`/`0x860` (size 0x4000) | **TTBAT** | **`0xfffffe4d3042c000`** |
| `0xb80ec50` | `0x870`/`0x883` (size 0x4000) | GPU handoff region | `0xfffffe4d30430000` |

**四个 glob 存的就是页地址**（页对齐、连续），不是 IOMemoryMap 对象。
ep10 SET / ep11 REMOVE 写 `TTBAT[ctx*16]` 描述符对。

IOUAT 方法（与 slop27 在 24A446 上的分析地址吻合）：
- `setClientContextID` `0xfffffe000b425440`（ioctl `0xBEE0`）
- `removeClientContextID` `0xfffffe000b425580`（ioctl `0xBEE1`，`w1=0xBEE1`，x2–x5=0）
- `taskDied` `0xfffffe000b42438c`（ioctl `0xBEE2` FREE_ALL_PAGE_TABLES，**从不走 REMOVE**）
- vtable：set idx 253 / remove idx 254（vt 起 `0x7f388c8`）

## 判决表

| 实验 | 判决 | 证据文件 |
|---|---|---|
| race3 | sel61 → `0xe00002bf` = **IPCError**（曾被误读为 unsupported） | `ctx_race3.log` |
| race4 | AGXAccelerator ct=1，sel 0–95：`ok=0 badArg=56 unsupported=40`。sel 0–55 全部存在 | `ctx_race4b.log` |
| race5 | ABI 扫描（修正前有 2 个假阳性，见下） | `ctx_race5.log` |
| race6 | positive control PASS（sel6 struct 0x410 → kr=0, qid=1）；**killer = sel55 scalars=0**；55 个中仅 4 个可执行（6/32/33/41） | `ctx_race6.log`, `cr6_cp.txt` |
| race7 | 真实 GPU 工作全程，handoff 页 0x200 字节**逐字节不变**，`enabled(+0x80)=0`、`slots(+0x78)=0` → 该页非活跃 UAT state | 见日志叙述 |
| race8 | 四 glob 实为页地址 → 定位真 TTBAT | — |
| **race9** | **ep10 SET 现场**：shader commit → 我们 slot valid 0→1 | `ctx_race9.log`, `r9_last.log` |
| **跨代** | **ep11 REMOVE 签名**：帧号保留、ctx 字段+valid 清零；触发面 = **进程退出** | `gen1–6.log` |
| race10 | fork + Metal 失败（Mach port 继承），父进程发 GO 后消失 ×2 | `ctx_race10.log` |
| race11 | `posix_spawn` **rc=1 EPERM**（iOS 沙盒禁止 spawn 应用二进制） | — |
| 6 代 | 每代 SET 拿**不同**物理帧 → 无同帧别名（**结论待定性**，见下） | `gen1–6.log` |

## ep10 SET / ep11 REMOVE 实测签名

跨运行对照（ctx[8]，早期会话）：

| 时点 | d0 | d1 | valid |
|---|---|---|---|
| race9 in-flight | `00080100c8648001` | `000801019af4c001` | 1/1 |
| race9 进程退出后 | — | — | 0 |
| 重跑 STAGE0 | `00000000c8648000` | `000000009af4c000` | **0/0** |
| 重跑新 SET | `00080102ab2dc001` | `00080102b33e0001` | 1/1 |

REMOVE：物理帧号原样保留，ctx 字段（bit48 的 `0008`）清零，valid 位清零。
ARC teardown（buffer/queue/device 释放）240ms 内**不触发** REMOVE。

## 6 代物理帧对照（slot 已漂移到 ctx[10]）

| gen | STAGE0 残值 (valid=0) | STAGE2 新值 (valid=1) | 同帧重用 |
|---|---|---|---|
| 1 | `0x52b8c000` | `0x10294804000` | no |
| 2 | `0x94804000` | `0x101b4efc000` | no |
| 3 | `0xb4efc000` | `0x101bea98000` | no |
| 4 | `0xbea98000` | `0x101a1804000` | no |
| 5 | `0xa1804000` | `0x1016ab74000` | no |
| 6 | `0x6ab74000` | `0x102b11d0000` | no |

gen(N+1) 残值与 gen(N) 新帧低位吻合 → REMOVE 保留帧、SET 换新帧。

## 已知不确定性（不得当结论用）

1. **描述符 bit40+ 字段未定性**。掩码 `0x3FFFFFFC000` 仅覆盖 bit14–37，实测 d0 含更高位
   （`000a010252b8c001` 的 `0102` 段）。slop27 documented 格式在 T8150/24A437 上不完全吻合。
   **6 代「无帧重用」判决建立在此掩码上，可能翻转。** 待离线反汇编 ep10 写入路径定性。
2. **设备状态污染**：此前崩溃残留使 ctx8/ctx9 常驻 valid=1，我们的 slot 漂到 ctx10。
   后续实验必须先枚举当前 valid slot，不得硬编码 ctx8。

## 方法论纠正记录

- **观测地址错一页**：v1/race2–6 全部采样 handoff 而非 TTBAT，所有「H 页不变」结论无效。
  发现方式：race7 扩大 dump 到 0x200 字节后看见 `enabled=0`。
- **IOKit 返回码**：`0xe00002c7`=Unsupported，`0xe00002bf`=**IPCError**，`0xe00002c2`=BadArgument。
  误读导致 race3「用户态路线关闭」的错误判决。
- **race5 两个假阳性**：①把 IPCError 当「参数被接受」→ 假报 56/56；
  ②传 scalar 输出（outCnt=8）导致连已知成功的 sel6 都被拒 → 假报 0/56。
  v1 proven shape：`IOConnectCallMethod(conn,6,NULL,0,qIn,0x410,NULL,NULL,qOut,&outSz=16)`，**不传 scalar 输出**。
- **新实验必须先跑 positive control**，否则整轮数据无效。

## 外部一手情报（同期）

- `slop27_ep10_01d2f755.md` — OkemoVail/slop27 `01d2f755`（2026-12-30T04:52:55Z）§6a：
  CTXID ioctl 对、taskDied 不对称、ctx 释放仅走显式 REMOVE。
- `poc_sptm_poc.h` / `analysis_kernel_path_offsets.md` / `agx_excerpt.txt` —
  dunkeyyfong/ios27-sptm-agx-uat-race `19dd3f5a`（2026-12-29T17:08:56Z），T8140/A17 Pro/24A446。
  其 `IOGPUDevice + ct=0` 入口在 T8150 **实测不适用**（IOGPUDevice 服务不存在，仅 ct=1 可开）。
  其 `__rtk_mmu_uat_flush_request` 摘录显示 GPU 侧 flush = `__rtk_cache_clean_invalidate` + `dmb sy`，按 ctx 索引（`w21*0x18`）。
## 离线反汇编定性（2026-12-30，24A437 SPTM-820.0.22）

对本地 `sptm.t8150.24A437.bin`（SPTM-820.0.22|2026-08-08）做指令级反汇编，闭合上面第 1 条不确定性：

- **ep10 `sptm_uat_set_ctx_id`** 入口 `0xfffffff0270b80e4`：
  - `0xfffffff0270b81bc  and x12, x14, #0x3ffffffc000` → phys 掩码 **bit14–41（28 位）**，不是 bit14–37
  - `0xfffffff0270b81c4  bfi x12, x9, #0x30, #0xf` → ctx 写入 **bit48–62**
  - `0xfffffff0270b81c8  orr x12, x12, #1` → valid = bit0
  - `0xfffffff0270b81dc/e4  str x12,[x11] / str x13,[x9,#8]` → 两个槽同一公式
  - 写入后仅 `dmb osh`（`0xfffffff0270b81e8`），无 TLBI、无 Dekker、无 +0x81 门控读
- **描述符公式**：`(phys & 0x3FFFFFFC000) | ((ctx & 0x7FFF) << 48) | 1`。
  实测 14 个描述符（race9 ctx8 2 个 + 6 代 ctx10 12 个）按此公式**逐位精确重建**，
  bits 42–47 全 0。`000a010252b8c001` 的 `0102` 段是 phys 的 bit32–41（物理帧号 0x10252b8c000），
  不是额外字段。→ **6 代「无帧重用」判决成立**：6 代 STAGE2 phys 帧号
  `0x10294804000 / 0x101b4efc000 / 0x101bea98000 / 0x101a1804000 / 0x1016ab74000 / 0x102b11d0000` 互不相同。
- **ep11 `sptm_uat_remove_ctx_id`** 入口 `0xfffffff0270b7ab0`：
  - `0xfffffff0270b7b74–7b7c  mov w10,#-2; dup v1.2d,x10; and v0.16b,v0.16b,v1.16b` → **只清 d0/d1 的 bit0（valid）**，phys 与 ctx 位保留
  - `0xfffffff0270b7b9c–7bac` refcount 表 `state+0x138`（每项 24B，`+0x20` 数组）按 ctx 递增；`0xfffffff0270b7c50–54` 把 `state->context_id` 置 0xffff
  - TLBI：`0xfffffff0270b7c08  sys #0,c9,c1,#2, x8`（by-ASID，仅当 `state` 标志位不跳过时），后接 `dsb oshnxs`
  - 与 slop27 `01d2f755` 的 27.0.1 反汇编一致
- **仍未解释**：下一代 STAGE0 残值只保留低 32 位（如 `0x94804000` = gen1 phys 的 `& 0xFFFFFFFF`），
  ctx 位与 bit32–41 消失，ep11 本身不产生这个形态（它只清 bit0）。残值形态留待其他路径解释，
  不影响 SET/REMOVE 签名判决。

## CTX_RACE12 跨代 GMMU TLB 判决（2026-12-30 22:50，3 代真机）

探针：`demo/app/jb_probe.m` 末尾 `CtxRace12Entry`（constructor 114，env `CTX_RACE12=1`，pinned 签名 `app.coconut3627.rainbow5883`）。
设计：同一进程 = 一代。Gen N：Metal 提交 GPU 读自己的 buffer（GPU VA `0x1000001cd00`）→ 填 GMMU TLB（ASID=ctx 槽）；进程退出 → ep11 REMOVE（**零 GMMU TLBI**）。Gen N+1：新进程分配 Metal buffer，`gpuAddress` 与上一代完全相同，CPU 填新 canary 后 GPU 读，看是否读到上一代旧物理页（stale GMMU 翻译）。

| gen | slot | TTBAT d0（解码：ctx/phys/valid） | 上一代 VA 是否复用 | GPU 读结果 |
|---|---|---|---|---|
| 1 | 16 | `001001021608c001` → ctx 16, phys `0x1021608c000`, valid=1 | — | 64/64 新 canary（基线） |
| 2 | 16 | `0010010264f60001` → ctx 16, phys `0x10264f60000`, valid=1 | **VA 完全相同** (`0x1000001cd00`) | **oldHit=0 newHit=64 other=0** |
| 3 | 16 | `00100101aa15c001` → ctx 16, phys `0x101aa15c000`, valid=1 | **VA 完全相同** | **oldHit=0 newHit=64 other=0** |

**判决：跨代 ctx 槽复用（slot 16）且 GPU VA 相同、每代 TTBAT root PA 不同（`0x1021608c000 / 0x10264f60000 / 0x101aa15c000`）的情况下，GPU 读到的 100% 是新进程的新 canary，旧代 canary 命中 0。**
→ ep11 REMOVE 的 by-ASID CPU TLBI（`sys #0,c9,c1,#2`）已足以让 GPU 的翻译缓存失效（或 GPU 侧在 ctx 重绑时按 ASID 失效），**「同一 ctx 槽换 root PA 后 GPU 仍用上一代翻译」的 stale GMMU TLB 场景不成立**。ctx-pool 路线到此完整封口（SET/REMOVE 签名 + 无同帧重用 + 跨代 TLB 失效三重判决）。

**边界**：该实验测的是"完整 unmap/exit 后跨代复用"；不覆盖 REMOVE 与 SET 之间的毫秒级并发窗口（需要两个存活进程同时竞争，而 iOS 沙盒禁止 fork/spawn 本 app 二进制，race10/11 已封）。

## 23:00 晚：KRW 版 GPU 页表侦察（GMMU_WALK13）+ PMAP_DUMP14 MTE panic

**GMMU_WALK13（只读，成功拿到关键数字）**
- 探针：`jb_probe.m` 末尾 `GmmuWalk13Entry`（constructor 115，env `GMMU_WALK13=1`），pinned 签名 `app.coconut3627.rainbow5883`。
- 读数（slide `0x42260000`）：
  - `proc` chain：`procRO=0xfffffe187fecd520`，`task=0xfefffe19857c8e68`，`map=0xf9fffe111c121e20`，`pmap=0xfbfffe1f4e03d980`
  - `pmap` 偏移 0/8：`rootVA=0xfffffdf1916cc800`（raw 含 MTE tag 0xf；low42 `0x1f1916cc800`，bit41=0，**不是 0xfffffe… 窗口**），`rootPA=0x1019fe28800`（页对齐 0x800 一致）
  - `vm_pages` 全局：`firstPnum=0x40059f1`，`pagesPtr=0xfffffe006f48ac80`，`pagesEnd=0xfffffe0072144080`，count=732752（`firstPnum` 在 `0xfffffe0007e80000+slide` 读出的 u32；`pagesPtr/pagesEnd` 在 `+0x10/+0x8`）
  - Metal buffer：`userVA=0x10cff0000`，`gpuVA=0x10000080000`；用户页表 walk 失败（rootVA 规范化后不是 42 位 kernel VA，说明 T8150 的 pmap 首字段不是 VA/PA 对，或需按 MTE tag 保留方式解读）
  - TTBAT=0xfffffe4d3042c000；提交一次 compute 后新 ctx 槽=**17**，`d0=001101026c748001`（解码 ctx=17, phys=`0x1026c748000`, valid=1），`d1=00110100b904c001`（phys=`0x100b904c000`）
  - 用 `alias = gpuRootPA + (rootVA-rootPA)` 读 GPU 页表根失败（0xfffffdf25dfec000 不在有效窗口）。

**PMAP_DUMP14（崩溃，教训）**
- 探针尝试 `KRead(pmap, buf, 32*8)` 直接 dump pmap 结构，但 `pmap` 指针来自 `KReadPtr`（XPACD 剥掉 PAC 后 tag nibble 变为 0xa），读内核堆对象时 MTE 校验失败：
  - `panic(cpu 4): Kernel tag check fault (expected tagged address: 0xf8fffe1f4e03e270) at pc 0xfffffe004d6ff178, esr=0x96000011, far=0xfafffe1f4e03e270`
  - 设备自动重启回 **27.0 / 24A437**（重启后核验未升级），SpringBoard 与 Cyanide 正常。
- **教训（再次印证）**：KRW 读内核堆结构必须保留对象自身的 MTE tag（`0xf…` 不是 match-all）；`KReadPtr` 的 XPACD 剥 PAC 会把 tag 改坏，之后对同一地址的堆读取必炸。后续 pmap 结构 dump 必须用**原始未剥 tag 的指针**（直接 `KRead(ptr)` 不经过 Strip）或从 `proc` 链逐字段带 tag 读。

**状态**：设备仍 24A437 在线；GMMU_WALK13 读数已归档（`panic_pmap14_excerpt.txt`）；pmap rootVA 的真实布局与 GPU root 页表走查是下一步。

## 23:30–23:40 GMMU 页表 walk 闭环（GMMU_WALK22 真机）

前置修正（见前节）：pmap rootVA 直接用（不 page-align）；`delta = rootVA - rootPA` 只对**同段** PA 有效，alias 读取必须先用**同 boot** 的 `vm_pages` 范围 `[firstPnum<<14, (firstPnum+count)<<14)` 守卫（walk18 的 panic 就是没做同 boot 校验，踩到跨段 PA → `Unexpected fault in kernel physical aperture`）。

**GMMU_WALK22 读数（2026-12-30 22:37，slide 见日志）**
- `rootVA=0xfffffdf01ad08800` `rootPA=0x10028d90800` `delta=0xfffffceff1f78000`
- `vm_pages`：`firstPnum=0x4005832 count=733199 range=[0x100160c8000,0x102e2104000)`，`rootPA inVM=1`
- Metal buffer：`userVA=0x10b554000` `gpuVA=0x10000080000`，GPU compute touch 后 canary `0xcafe22222222beee`
- TTBAT 新 ctx 槽 **7**：`d0=00070100f1750001` → `gpuRootPA=0x100f1750000`
- GPU 页表三层 walk（16KB 粒度，索引 `gva>>36 / >>25 / >>14` = `16 / 0 / 32`）：
  - `L0 groot[16]=0x00000100e5768003` → L1 表 PA `0x100e5768000`
  - `L1 l1[0]=0x00000101eb26c003` → L2 表 PA `0x101eb26c000`（L1 仅 1 项）
  - `L2 nz=39 l2[32]=0x00c00100f858cc8b` → **leaf PA `0x100f858c000`**
  - 物理别名读回 `word=0xcafe22222222beee` == CPU canary → **`match=1`**
- **判决：GPU 侧页表 walk 闭环成立**（用户页表 walk 见 GMMU_WALK19：`e2=0x60010207a80e43` → PA `0x10207a80000`，alias 读回 canary match=1）。GPU leaf 的 `e2` 带高 16 位 ctx 字段 `0x00c0`（ctx 槽 7 的编码），低 12 位 `0xc8b` 为权限/属性位；PA 掩码 `0x3ffffffc000` 有效。
- 附件：`gmmu_walk19_run1.log` … `gmmu_walk22_run1.log`。

**至此 KRW 侧观察能力齐备**：用户页表 walk ✓、GPU 页表 walk ✓、vm_pages 元数据地址 ✓、physmap alias 换算（同段守卫）✓。下一步 = 用 `vm_pages` 元数据（`pagesPtr + idx*0x40`，qs/wire 字段）做 retype 版 PT_LANDED 判定。

## 23:42–23:45 vm_page 元数据读通（VMPAGE_TRACK23）

- `userPA == gpuPA`：用户页表 walk 与 GPU 页表 walk 落到**同一物理页** `0x100bdabc000`（`same=1`）→ 两条 walk 互为交叉验证，确认 GPU leaf 的 PA 字段与用户 PTE 的 PA 一致。
- `vm_page` 元数据（`pagesPtr + (pnum-firstPnum)*0x40`）读通：
  - `pnum=0x402f6af`，`idx=171645`，`meta=0xfffffe0067f04140`，`ok=1`
  - `qs=14`（sp=0, lop=0, canon=1）、`wire=1`、`fl=0x8`、`busy=0x1000d100`、`objp=0x406ba93c`
  - raw: `0000000000000000 0000000000000000 406ba93c01a68994 406ba93c01a46100 0000000000000000 1000d100088e0001 db3ffdf22ee82a8f 01a32809333330c0`
- 判读：`qs=14` = **vmp_iopl_wired**（IOPL/GPU 侧 wire 状态），`wire=1` → 与 16e 的 "retained GPU MTLBuffer pages qs=14 vmp_iopl_wired" 一致；`canon=1` 位在 qs 的 bit7（0x80）→ `0x8e` 高位即 canon/launder 标志。
- 字段偏移：`+0x28` u16 wire、`+0x2a` u8 qs、`+0x2b` u8 flags、`+0x2c` u32 busy、`+0x1c` u32 objp（raw[3] 高 32 位 `406ba93c`）、`+0x20` u64 offset（raw[4]=0）。
- **下一步**：在这套元数据读法上做 retype 版 PT_LANDED 判定（压力下观察 `qs 14→1/2/3/4`、被 GPU 映射页被回收成页表页时的 qs 变化与 leaf 内容变化）。

---

## 附录 A：physmap 物理孔径实测与 RETYPE27 判决（2026-12-31 01:00–01:35）

### A.1 RETYPE24 panic 根因（已结案）
- panic：`Unexpected fault in kernel physical aperture`，`far=0xfffffdf2bc528400` = PA `0x102ca5b0400`（1035.16 GiB）。
- 触发点：用户 pmap 的 **L1 表页** `0x102ca5b0000` 经单次 `delta` 别名读越出孔径。
- 反汇编 kernelcache `0xfffffe000adb3a5c`–`0xadb3e1c`：孔径检查对比三个全局（`0x7e817a0` / `0x7e80e18` / `0x7ec0c70`），命中未填充空洞即 panic。
- 结论：**`vm_pages` 范围 [firstPnum<<14, (firstPnum+count)<<14) ≠ 内核物理孔径**。VMGuardAlias（RETYPE23/24 用的）不是充分条件。

### A.2 APERTURE_BOUNDS25 实测（rc=0，零别名读）
`aperture_bounds25_run1.log`，本 boot KASLR slide `0x3b4e4000`：

| 全局 | 值 |
|---|---|
| `0xfffffe0007e817a0`（首检查） | `0xfffffdf000000000` |
| `0xfffffe0007e80e10` | `0xfffffe0066e04000` |
| `0xfffffe0007e80e18` | `0xfffffe001aa4c000` |
| `0xfffffe0007ec0c70` | `0xfffffe0066e04000` |
| `0xfffffe0007e81780/88` | `0xfffffdf2bc618000` / `0xfffffdf2bc61c000` |

vm_pages：`firstPnum=0x40056b3 count=733582 range=[0x10015acc000, 0x102e2104000)`。

**跨 boot 经验边界**：成功别名读最高 PA `0x1023cf08000`（+8.95 GiB）；panic 最低 PA `0x102ca5b0400`（+11.16 GiB）；本 boot 用户 L1 表页 `0x10278a44000`（+9.61 GiB）**在边界上**。⇒ **安全别名读限 +9 GiB**（`0x10240000000`）。

### A.3 RETYPE26：孔径守卫生效但转嫁失败（rc=6，零 panic）
- 48 次 fresh 16KB buffer，**全部**落在同一 L1 表页 `0x10278a44000`（9.61 GiB，>9 GiB 守卫），无一通过。
- 原因：用户 VA 分配器把进程的 L1 表已固定在 9.61 GiB 位置；换 buffer 只变 L2 项，L1 表页不变。**用户页表 walk 在本 boot 结构性不可用。**

### A.4 RETYPE27：GPU 页表 walk 版 PT_LANDED 检测器（rc=0，本 boot 首次成功）
- `TTBAT preValid=7`，创建 Metal device+提交后新槽 **slot 4**（`d0=0004010038744001`）。
- GPU walk：root `0x10038744000` → L1 `0x10031ce0000` → L2 `0x10031ce4000`，**全部在 3.5 GiB 内生，孔径内**。
- leaf `PA=0x100d7400000`（3.4 GiB），`LEAFCHECK word=0xcafe27272727beee match=1`。
- 压力：`kern.memorystatus_level` 58→24（16MB×278 块 = 4448MB held），**victim 页 `qs=10`、`wire=0` 全程不变，20 次 hold 采样同值**。

### A.5 判决
1. **PT_LANDED 在 24A437 本 boot 下为阴性**：4.4GB 压力压到 lvl=24，GPU 映射页 `qs` 无任何变化（10→10）。
2. **与 TRACK23 的差异（重要）**：本 boot victim `qs=10 / wire=0`，TRACK23 是 `qs=14(vmp_iopl_wired) / wire=1`。同一 16KB Shared buffer + GPU touch，两次 boot 落到不同 `qs`，说明 **qs 依赖 boot 状态与分配路径，不是 Metal Shared buffer 的稳定属性**。
3. 查询入口 `pagesPtr + (pnum-firstPnum)*0x40` 是内核 VA，**零别名读、零 panic 风险**，后续所有页级追踪基线可用。
4. 孔径约束下的可走页表：**GPU 页表（低区）+ pagesPtr 元数据** 是本 boot 唯一可用组合；用户 pmap 页表本 boot 不可用。

### A.6 下一步（需改设计）
- **GPU 侧 PTE 内容直接判 PT_LANDED**：若页被 retype 成 `XNU_PAGE_TABLE`，XNU 会重写该页内容为页表项。当前只采 `qs/wire`（元数据），未采**页内容**。下版：压力中周期地经 **GPU leaf 别名（守 9 GiB）** 读 victim 页首 qword，分类 `magic / zero / PTE-like`（16e Run 193 判据）。
- 或换载体：Shared→Private 或 IOSurface，观察 `qs` 是否进入 14/wired。

---

## 附录 B：PT_LANDED 页内容分类实验（RETYPE27–29，2026-12-31 00:30–01:05）

### B.1 RETYPE27：GPU 页表 walk 打通，qs 元数据阴性
首次成功路径（非别名读驱动）：
- `TTBAT preValid=7` → 创建 device+提交后新槽 slot 4，`d0=0004010038744001`。
- GPU walk root `0x10038744000` → L1 `0x10031ce0000` → L2 `0x10031ce4000`（全在 3.5GiB 内）。
- leaf `PA=0x100d7400000`，`LEAFCHECK match=1`。
- 压力 `lvl 58→24`（4448MB held）：**victim `qs=10 wire=0` 全程不变**（20 次 hold 采样同值）。
- 判读：`qs/wire` 元数据在压力下不动；**且与 TRACK23（qs=14 wire=1）相反**，证明 `qs` 依赖 boot 状态而非 Metal Shared buffer 固有属性。

### B.2 孔径约束的实测边界（跨 boot 修正）
- 安全别名读最高 PA：`0x1023cf08000`（+8.95 GiB，RETYPE23/TRACK23 实测）。
- panic 最低 PA：`0x102ca5b0400`（+11.16 GiB）。
- 本 boot 多次观测到 GPU 表页落在 +9.1 ~ +11.0 GiB：**APT 未覆盖**，`delta` 翻译不成立（读到垃圾 `7b4b38d1a79e4cd6` / `ffffa626ffffa526`）。
- 结论：**别名读限 +9 GiB（`0x10240000000`）**；GPU root/L1/L2 必须全部落在此线内，否则实验不可做。`delta` 只在同段内有效，跨段读到的内容不可信。

### B.3 RETYPE29 第 6 轮：页复用实证（★ 重要中间观测）
- ATT0 一次锚定：root `0x1011bb38000`，L1 `0x100d2f30000`，L2 `0x100d2f34000`，leaf `0x100d1f28000`。
- t0：`qs=11 wire=0`，`CLS=MAGIC`（`q0=cafe29292929beee`）。
- ramp 前 66 次采样全 `MAGIC`；**第 67 次起翻转为 `OTHER`**，内容 `0x5a5a5a5a5a5a5a5a`（压力源填充值）。
- 同时 META 变为 `qs=14 wire=1 fl=0x8`。
- 判读：**压力 mid-ramp 时 victim 页确实被内核回收并重分配给了一个 16MB 压力块**——这是页回收的硬实证（`vm_page` 被重新 wire 给别的对象）。但重分配目标是**我自己的压力 buffer**，不是页表，所以不是 PT_LANDED。
- 该轮以 `signal 9`（jetsam）结束：压力推到 lvl=20 以下触发进程被杀。

### B.4 RETYPE29 第 7 轮：干净全程（★ 主结果）
（已加「内容翻转即停 ramp」保护，阈值放宽到 lvl<28）
- ATT0 一次锚定：root `0x100a65b8000`（+0.16 GiB），L1 `0x101d421c000`，L2 `0x101d4220000`，leaf `0x1009b188000`。
- `t0`：**`qs=14 wire=1 fl=0x8`**，`CLS=MAGIC`（与 TRACK23 的 wired 状态一致）。
- 压力：`lvl 59→27`，held 3712MB（16MB×232），**全程无 FLIP**。
- `post`（释放后）：`qs` **14→11**，`wire` **1→0**，内容仍 `MAGIC`。
- 判读：**压力不足以致页回收**。`qs 14→11 / wire 1→0` 是压力解除后的正常 unwire 回落，不是 retype。全程零 fault、零 panic、rc=0。

### B.5 判决
1. **PT_LANDED 仍未观测到**。四轮（27/28/29×2）压力上限 3.7–4.4 GB、lvl 降到 24–27，**不足以让 GPU 映射页被回收成页表页**。
2. **但页回收本身已被实证**（B.3）：同一页在 mid-ramp 被回收重分配给压力块。缺口变成：**重分配目标必须是页表，而非另一个普通对象**。
3. **孔径是硬约束**：GPU 表页必须全在 +9 GiB 内，否则整个检测链断（读到垃圾、不可信）。重启可把分配拉回低区，但只有刚重启的一段时间窗口可用。
4. **方法学修正**：`qs` 不是 Metal Shared buffer 的稳定属性（同 buffer 三种 boot：14/11/10）。后续判据必须以**页内容分类**为主、`qs` 为辅。

### B.6 下一步
- 增大压力到系统级（多 app 背景负载 / 接近 jetsam 边界），把 lvl 压到 <15，让页进入 free-list 被页表分配器取走；
- 或在翻转窗口内**立刻分配大量页表**（mmap+touch 密集），抢在压力块复用之前把该 PA 变成 PT；
- 或改判据：追踪该 PA 在 `pagesPtr` 中的 `objp` 是否变更为页表对象。

---

## 附录 C：翻转窗口抢占实验（RETYPE30/31，2026-12-31 01:05–01:25）

### C.1 RETYPE30：决定性判决——先 unmap，后回收
设计：常驻页表喷发线程（2GB 匿名映射，每 2MB touch 一页 → 强制内核分配 L3 页表页）+ 双轨检测（旧 PA 内容 + 重走 GPU 页表取当前 leaf PA）。

run r1 关键数据：
- ATT0 一次锚定：leaf `PA=0x100e5790000`，`L2=0x101a06c8000[54]`。
- `t0`：`qs=14 wire=1 fl=0x8`，`CLS=MAGIC`（`q0=cafe30303030beee`）。
- **FLIP r=51，held 仅 832MB，lvl=28**，`q0→0x5a5a5a5a`，**`NOWPA=0`**。
- 翻转后 40 次密集采样（3ms 间隔）：`CLS win-old` 全部为 `OTHER`（0x5a），**零 PT**。

**判决（settles 附录 B.3 的歧义）**：`NOWPA=0` 说明翻转时 GPU 页表的 leaf 项已被清空——**顺序是 UNMAP FIRST，然后 RECLAIM**。即普通 MTLBuffer 永远不呈现「GMMU 翻译仍存活而 PA 已被 retype」的窗口。这与 16e 记录的失败原因（IOGPU 在 TLBI 后把 backing refault 到新页）是同一机制，但这次是**正向证明**而非推测。

**推论**：`qs 11→14` 的跳变不是 retype，而是**该 PA 被释放后重新 wire 给压力块**。页表喷发即使同时在跑，也抢不到这个 PA——因为它是在 unmap 之后才进入 free-list 的，而进入时压力块已经先一步拿到。

### C.2 RETYPE31：改用 detachBacking 异步窗口后遇到的阻塞
动机：Session 29 §13 已实测 `-[IOGPUMetalBuffer detachBacking]` 的异步拆除窗口（+0..+100ms 映射存活，+250ms 消失）。这个窗口的顺序是反的——**内核已释放 backing，GMMU 翻译仍活着**，正是需要的形态。

实现：4 × 16KB `newBufferWithBytesNoCopy`（mmap 自有页，CPU VA 与 GPU 映射同 PA）+ 1GB 页表喷发线程 + 40 轮 detach 竞态 + 每轮密集采样。

阻塞点（run3，`vmpage_retype31_run3_blocked.log`）：
- `detachBacking responds=1` ✓（私有 API 可用）
- `GPU touch status=4`（Completed）✓
- ctx 槽定位 `slot=7 root=0x1022955c000` ✓
- **`WALKDBG V0 e0=000001028c8c8003` → L1 表页 `0x1028c8c8000`（+10.21 GiB）超孔径守卫**，4 个 victim 全在此处断开。

**新发现**：`bytesNoCopy` 的 GPU 页表分配位置与普通 Shared buffer 不同（Shared 常落低区，bytesNoCopy 这次落 +10.2 GiB）。孔径硬约束再次成为阻塞。

### C.3 判决与方法学
1. **PT_LANDED 的正确载体只能是 detachBacking 系（异步拆除）+ 某种能让 GPU 页表落低区的分配方式**。
2. 孔径（+9 GiB）是当前所有别名读类实验的**绝对前置条件**，每次实验前必须先确认 GPU root/L1/L2 全在守卫内，否则立即退出，不消耗设备。
3. 页表喷发在本进程内有效（`sprayRounds` 持续增长），但**抢到 PA 的前提是该 PA 先进入 free-list**——unmap-first 载体不满足。

### C.4 下一步
- 让 bytesNoCopy 的页表落低区：重启后首跑、或先创建普通 Shared buffer 建立低区 ctx 再换成 bytesNoCopy；
- 或放弃 bytesNoCopy，改用普通 Shared buffer + `detachBacking`（Session 29 已验证 detach 对普通 buffer 同样有效），这样页表留在低区，同时获得异步窗口。
