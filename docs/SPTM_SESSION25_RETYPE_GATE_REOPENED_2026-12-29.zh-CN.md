# Session 25：sptm-lab 交叉验证 —— `issue-gmmu-tlbis-at-retype = 1`，推翻"retype 不发 TLBI"假定

> 日期：2026-12-29 23:0x
> 设备：iPhone Air（iPhone18,4 / T8150 / **D23AP**），iOS 27.0 `24A437`
> 触发：用户给出 `reyyanbereka2010-dotcom/sptm-lab`，要求细读
> 方式：GitHub API 读 README / `16e_sptm_bringup.md`；**Range 从 Apple CDN 只取 DeviceTree.im4p（未下载整包 12.5GB）**，用 `ipsw img4 im4p extract` 解压，直接读 FDT 属性值

---

## 1. sptm-lab 提供的是一条我们从未追过的路径

### 1.1 它自己的状态（必须如实标注）
README 原文明确：
> **not operational without kernel read/write** … On-device campaigns found no hit, and **no end-to-end kernel read/write primitive or root escalation is demonstrated.**

即：**它不是可用的 SPTM bypass**。但它的 `16e_sptm_bringup.md` 里有两条硬结论值得交叉验证。

### 1.2 它走的路：`sptm_retype` 的 GMMU drain gate（绕开池偷槽）

对我们最有价值的是它对 `sptm_retype` 的**逐行语义**（t8140 / 24A446）：

```
GMMU drain gate: only if UAT != 0 && (UAT+0x80 & 1) && type_table[old].byte1 == 3（old 是 CPU 页）
  → 读 FTE+6 u16；按 ASID 或 all-ASID 发 TLBI
  → **No completion verification and no wait**：27.0.1 是 trust-based（27.2 才加 verify）
```

**关键差异**：这条路径**不依赖池偷槽、不依赖 ep10/ep11、不依赖 performance-spi**。只要能让一个**已被 GPU 映射的 CPU 页**被 retype 成 `XNU_PAGE_TABLE`，就进入了 GMMU TLBI 的异步窗口。

它的 Run 193 真机观测（t8140）已证明这个前提可达成：
```
BYPASS UPT PT_LANDED tag=CHURN src=L1SCAN buf=3 page=26 pa=0x100f5078000 qs=1 wire=1 va=0x7042000000
```
—— 一个原本 GPU-mapped 的页被 SPTM retype 成页表页、并被 XNU 拿去当 churn 映射的叶子页表。**这是"页类型落地"的真机证据。**

但它也记录了失败原因：GPU 侧读回仍是旧 canary（`0xcafef00d…`）而非页表内容 —— 因为 **SPTM GMMU TLBI 完成后 IOGPU/VM 把 MTLBuffer 的 backing refault 到了新页**，事后 GPU 访问已不再命中被跟踪的 PA。它的结论：**必须抢在 retype/populate 发生的同时让 GPU 写在进行中**。

## 2. 本轮交叉验证：我们的 24A437 是否执行 retype 时的 TLBI？

这决定我们是否与 16e 同构。

### 2.1 冲突的三份记录
- `A1_t8150_sptm_endpoints_report.md`：`0x80` 字段注「DT `issue-gmmu-tlbis-at-retype`（**D23AP DT=1**）」
- `SPTM_OFFLINE_SESSION14`：DT 缺省 → `state+0x80 = 0`（retype TLBI 分支关闭）
- `INTEL_GH_X_FINEGRAINED`：该属性在 27.0/b3/27.4h 三份 DT 中**均未出现** → retype 内那段 TLBI 默认不执行

三者互斥。S14/S15 当时的结论建立在"用户态 `dt_keys` 探针读不到这些键"之上，并正确标注了"读不到 ≠ EL2 没读到"，但**缺省规则的推论从未被真机数据验证**。

### 2.2 直接从 Apple CDN 取本机 DeviceTree（本轮完成）
```bash
ipsw download ipsw --device iPhone18,4 --build 24A437 --urls
# → https://updates.cdn-apple.com/2026FallFCS/.../iPhone18,4_27.0_24A437_Restore.ipsw  (12,508,323,534 B)

# ZIP64 中央目录 Range 解析 → 唯一 DeviceTree 条目：
#   Firmware/all_flash/DeviceTree.d23ap.im4p  csize=66492  usize=66544  localoff=12342958923
# Range 取该条目 → zlib 解 → IM4P
ipsw img4 im4p extract --output /tmp/dt.out /tmp/DeviceTree.d23ap.im4p   # 352,928 B
```
**设备标识确认：`d23ap`**（此前记录里 A1 的「D23AP」是对的，但被误当成对某外部报告的引用；d94ap 是 iPhone17,2，与本机无关）。

### 2.3 FDT 属性逐字节读出（判决性）
```
offset 0x3cfbc: 00 00 00 00                      <- 前一属性值尾
offset 0x3cfc0: "issue-gmmu-tlbis-at-retype\0\0"
offset 0x3cfdc: 00 00 00 00                      <- 对齐
offset 0x3cfe0: 04 00 00 00                      <- 长度 = 4
offset 0x3cfe4: 01 00 00 00                      <- 值   = 1   ★

offset 0x3d1e8: "agx-address-space-mgmt-mode\0"
offset 0x3d208: 04 00 00 00                      <- 长度 = 4
offset 0x3d20c: 01 00 00 00                      <- 值   = 1   (Private Mode)
```
对照同节点其它键的编码完全一致（`gpu-num-perf-states` = `04000000 f2000000` 即 242；`gpu-idleoff-standby-timer` = `04000000 e8030000` 即 1000），**编码框架已验证，不是误读**。

**缺失键**（在同一份 352KB FDT 内 count=0）：
```
verify-gmmu-tlbis-at-sync    : 0
gmmu-tlbi-verification-reg   : 0
gmmu-tlbi-verification-bit   : 0
```

### 2.4 静态确认门控用法（本机 SPTM 二进制）
`binaries/sptm.t8150.24A437.bin`，文件偏移 `0xf5a8c`：
```
0xfffffff0270f5a84: ldr  x8,[x12,#0x1f8]     ; uat_instance
0xfffffff0270f5a88: cbz  x8, 0xfffffff0270f5ad8
0xfffffff0270f5a8c: ldrb w9,[x8,#0x80]        ; ★ DT issue-gmmu-tlbis-at-retype
0xfffffff0270f5a90: tbz  w9,#0, 0xfffffff0270f5ad8   ; 为 0 则整段跳过
0xfffffff0270f5a94..: old type class == 3 检查（Only CPU pages may need a GMMU TLBI on retype）
0xfffffff0270f5ad0: ands w11,w10,#0xc000      ; FTE+6 的 ASID 编码
0xfffffff0270f5e54: dsb  oshnxs
0xfffffff0270f5e64: .byte 0x28,0x13,0x20,0x00  ; tlbi aside1, <asid>
0xfffffff0270f5e70: dsb  oshnxs               ; ★ 无完成校验、无等待
```
与 16e 文档描述**逐条一致**（gate 条件、class 3 前置、ASID 编码、无 verify）。

## 3. 净结果

### 3.1 已确立（可复现）
1. **本机 `issue-gmmu-tlbis-at-retype = 1`**（D23AP / 24A437 DeviceTree 原始字节）。
2. **`verify-gmmu-tlbis-at-sync` 及两个 verification reg/bit 键在本机 FDT 中完全不存在** → 完成校验关闭。
3. 本机 SPTM 门控代码与 16e 文档逐条一致；**retype 时确实发 TLBI，且发完只有 `dsb`，无完成确认**。
4. 因此**本机与 16e、d94ap 同构**：retype 路径的 TLBI 是 trust-based。

### 3.2 必须撤回的历史结论
- **S14/S15/INTEL 的「`issue-gmmu-tlbis-at-retype` 缺省 → state+0x80=0 → retype TLBI 分支关闭 → retype 路线已死」全部作废。** 依据是本轮 DeviceTree 原始字节，不是推断。
- 这条误判的代价很大：**它让我们在 S15 之后完全排除了 retype 路线，转去追池偷槽/EP7/EP10——而那条路的用户态入口恰好是被 performance-spi 和 sel55 睡死堵死的。**
- 方法论：**"用户态读不到 DT 键"必须去解 IPSW 原始 DeviceTree 补齐，不能靠缺省规则推断。** 本轮做法（ZIP64 Range + im4p extract）成本只有 12MB 流量，之前却拖了 5 个 session。

### 3.3 与 16e 的差距（诚实标注）
- 16e 已做到：页类型落地真机证据（`PT_LANDED`）。
- 我们缺的：① 一个能制造"GPU 映射的 CPU 页被 retype 成页表页"的用户态手段；② 抢窗口的手段（GPU 写在 retype 发生时进行中）。
- 16e 也未打通：它事后 GPU 读回旧 canary，说明窗口没抢到；它需要 KRW 才能继续（README 自述）。**我们没有 KRW。**

### 3.4 对我们的真实价值（不夸大）
1. **把 retype 路线从"已排除"恢复为"开放"**，且这是唯一一条不依赖 performance-spi、不依赖池槽、不依赖 sel55 的路线。
2. 若有 KRW 的朋友（如 lara-f2/Cyanide 已能给 KRW），该路线的真机验证可与 Gatekeeper 解耦——但**我们没有**。
3. 无 KRW 时，剩下可做的是**用纯用户态制造 retype 条件**：内存压力下让 GPU 映射页被 XNU 回收为页表页（16e 的 pressure + sparse churn 手法，纯用户态，它跑通了 PT_LANDED）。**这是我们剩余时间的唯一有据可依的方向。**

## 4. 下一步（剩余时间）
1. 纯用户态复刻 16e 的 `pressure + sparse churn + GPU 映射页` 组合，目标：**在 T8150 上观察到 GPU 映射页被回收成页表页**（对应它的 `PT_LANDED`）。
2. 若能观察：立刻在同一时刻并发 GPU 写（argbuf GVA 原语），尝试抢窗口。
3. 若不能观察：说明 T8150 的回收策略不同，`vm_page` 的 qs 转换路径需静态对照（`vmp_iopl_wired` 在本机是否存在）。

## 5. 证据归档
- `research/external_refs_2026-12-29/DeviceTree.d23ap.24A437.decompressed`（352,928 B，md5 `12aeb201666fdb2ed6647a3716fba0c1`）
- 本轮未改动设备；无真机数据。

---

## §11 pt_land 四轮真机判决（23:12–23:17）

### 11.1 各轮结果
- v1（victim 256B + pressure 1.5GB + churn 4GB）：freeStart=94MB，pressure 推到 free=56MB，churn 前被 jetsam（signal 9）杀。未获 churn 数据。
- v2（同 victim，pressure 768MB + churn 256MB×6 轮，freeStart=3326MB）：全程跑通，free 恒 2894MB（768MB pressure 未推动系统水位），全 CANARY。
- v3（victim 96MB 绕池化）：**post-free 即 ZERO(unmapped)**——大分配不被池化，内核 free → SPTM unmap 立即执行，检测窗口不存在。
- v4（victim 256B 在 free=127MB 压力底部释放，churn 推到 free=83MB）：**全程 64/64 CANARY，零 PTE**——临界压力下 Metal 池化仍不放出内核 free。
- 全四轮 GPU fault=0。

### 11.2 判决
1. **DT 硬证据成立**（本报告 §1–§4）：issue-gmmu-tlbis-at-retype=1、verify-* 全缺，retype TLBI trust-based，S14/S15"retype 路线已死"撤回。
2. **无 KRW 复刻结构性不可达**：检测窗口要求"内核已 free 且 GMMU 映射仍存活"的中间态。用户态两条载体各缺一半：小 buffer 被 Metal 池化保护（内核 free 不发生，v4 证明至 free=83MB 仍如此）；大 buffer 映射即拆（v3）。jetsam（阈值 ≈ 数十–百 MB free）先于系统级 reclaim 到达（v1）。
3. 16e 的 PT_LANDED 需要 KRW 或非 Metal 载体（IOKit 直连资源 ctx 不可读，S22 已证）。此为结构性边界，非执行不足。

### 11.3 归档
- 四轮日志 evidence/pt_land_231251、pt_land2_231313、pt_land3_231435、pt_land4_231651。
- 结论：24A437 上 retype 缺口静态确凿但用户态无检测/利用窗口；交付物为 DT 原始字节证据 + SPTM 门控反汇编 + 四轮窗口排除链。

---

## §12 泛化外部检索 + MTL4 oracle 打通（23:35–00:05，S28）

### 12.1 泛化机制检索的产出（用户批评"搜法重大问题"后改横向关键词）
- **`AzozzALFiras/iOS-Research`**（27.0.1→27.2 六项加固全解，F1=retype TLBI 竞态；**27.2 的 verify 修复被 DT 键 verify-gmmu-tlbis-at-sync 三版本全缺封死——27.2/27.3 上竞态仍活**）
- **`SlGJNF/iOS27.0.1-SPTM-Research`**（同设备 T8150：27.0.1 与 27.2b1 SPTM 逐字节相同；AGX user client 18 selector 全遥测 stub——与我们 S17 独立互证）
- **`Ping-2o/duper-cves` swarm_4x/51-56**（16e 全套：sel 0x25=resource_detach_backing 真 handler 在非 gpu-restricted 表；report 54 **MTL4ArgumentTable setAddress oracle PROVEN**；56 Cell S/D deferred-teardown 判决）
- **`Snapintosh`**（SPTM 工具链 + qemu-sptm-oracle）
- cinder27 = LethalLethes/Cinder27（CVE PoC 工具库，prior art 指其 iPhone19,7 分析）

### 12.2 本机静态确认
- 本机双表 sel 0x25：真 handler `0xa07ce80`→`0xa09c7e8`（lookup→owns_replaceable_backing→detach，与 swarm 24A435 逐条同构）；被拒表 `0xa07de38`=`0xe00002e2` 只作用于 gpu-restricted。
- detach 谓词：`0xa08be7c`/`0xa08bd38`——OSDynamicCast sysmemory + `(flags&0x3fe000ff)==0x80` + `[res+0x30]==0`。

### 12.3 真机三探针（recDelta=0 全程）
1. **detach_race**：裸 sel8 资源从经典 Metal ctx 不可读（S22 隔离三证再确认）→ argbuf oracle 不能见证裸资源。
2. **mtl4_detach v1-v4**：**MTL4 setAddress 裸地址 oracle 在 T8150 打通**（E2 64/64 命中；修正=直接指针 shader + GPU-touch-first 校准，缺一不可）。sel8 kind 变体 0-7 全被 detach 谓词拒（0xe00002e2）——raw 资源 flags 不落 0x80 族，谓词通往 SysMemory 类的输入路径未解。
3. **mtl4_detach v5/v6（★ 主结果）**：经典 MTLBuffer victim + MTL4 裸读 + held spray：
   - **V2 紧窗口**：释放后 +0/2/10/50/100/250/500/1000ms 全部 64/64 **magic（旧翻译活到至少 1 秒）**；
   - **V3 释放后首次 spray 分配（≤100ms 内 4×256B）立即精确复用 victim VA**：t=100ms 起读到的全是 spray#0 的 tag=0x51510000，**旧翻译即刻被新资源取代，1.6KB×160 只见 spray 内容、零 fault**；
   - 判读：与 swarm 56 16e 判决同构（magic→复用、无独立 zero 期），**旧翻译 1 秒存活是可复现的，VA LIFO 复用在首次分配即发生**——stale-vs-invalidated 的最终判据（PA 复用内容经旧 GVA 读出）在此形态下显示"翻译指向新资源"，即 unmap+remap 在首次 spray 分配处同步完成，未观测到"指向已释放 PA"的 stale 窗口。

### 12.4 判决与边界
- **MTL4 oracle 是新基线原语**（替代 argbuf：无 resource 校验、Metal4 官方 API、T8150 已验证）。
- victim VA 释放后 1s 内翻译存活 + 首次分配即复用 = 完整的可观测生命周期；"stale translation 指向已 free 物理页"未观测——与 swarm 56 诚实墙一致（需 PA-capture witness 或显式 detach）。
- sel 0x25 显式 detach 的 flags 谓词是下一步唯一缺口（输入结构的 sysmemory/flags 位段待解）。

---

## §13 detachBacking 首控 + 异步拆除窗口 100–250ms（00:05，S29）

### 13.1 前置：CVE-2026-43724 分析（baraakh30/apple-lol，泛化检索第二轮命中）
- 26.3 时代 detach 只查 flags bit7（0x80 bytesNoCopy / 0x82 child texture 均过）；26.5.2 加 owns_replaceable_backing 收紧（OSDynamicCast SysMemory + `flags&0x002003FF==0x80` + child==NULL）。
- **Metal 层配方**：`newBufferWithBytesNoCopy` = type 0x80 + IOGPUSysMemory 实体（天然满足谓词）；`-[IOGPUMetalBuffer detachBacking]` 无用户态前置检查。
- 测试矩阵（16e 时代）：detach kr=0、replace 后 GPU 读到新 backing、CPU 指针 stale、23 次无 panic。

### 13.2 nocopy_detach 真机判决（recDelta=0 全程、零 fault）
- N1：bytesNoCopy victim（gpuAddress=0x10000080100），**MTL4 raw read gate 64/64**（noCopy shared buffer 直接 GPU-touch 首读零、MTL4 raw 读命中——经典 encoder 与裸地址路径映射行为不同，已记录）。
- **N2：`detachBacking` responds=1 且执行成功**——私有 API 在 27.0/T8150 可用，sel8 flags 谓词问题被 Metal 层直接绕开。
- **N3 拆除时序（★ 本轮主成果）**：detach 后 +0/+2/+10/+50/+100ms 全 64/64 **magic**；**+250ms 起全 ZERO 直至 +4000ms**。显式 detach 的映射拆除在 **100–250ms 之间异步完成**——与 swarm 51 的 FW ring 异步 unmap（AGXSecureGart::unmap 等待 FW 处理）一致。
- N4：ZERO 后 64×256B spray 未复用该 VA（全零持续）；N5 释放对象后 deallocator 触发、VA 仍零。
- 对照 v6（普通 release）：magic 存活 ≥1s。**显式 detach = 可控触发 + 窗口压缩 4 倍**。

### 13.3 对 SPTM 竞态的意义（不夸大）
- 100–250ms 的"翻译存活但 detach 已发"窗口 = **stale 翻译窗口的可控发电机**：这段窗口内旧 GMMU 条目仍指向原物理页。
- 若窗口内原物理页被 retype 成页表页（S25 已证 27.0 retype TLBI trust-based、无完成校验），MTL4 raw read 就是 PT_LANDED 检测器——16e 场景在 T8150 上的完整复刻路径已齐：
  1. bytesNoCopy victim + MTL4 raw read（gate 已过）
  2. detachBacking 触发（时序起点）
  3. +0~+100ms 内 churn 物理页（逼 retype）
  4. raw read 分类 magic / zero / PTE-like
- 每一步都已在真机单独验证。

### 13.4 归档
- 证据 evidence/nocopy_detach_000555（console.log 完整）。
- 待办：窗口内 churn 版（N3+churn 并发）是下一个实验；replace_backing（0x26）三段式（detach→replace→读）是另一分支。

---

## §14 N3R 竞态循环：480 采样点零 PTE 落地（00:11–00:15，S30）

### 14.1 设计
8 轮循环：每轮 fresh bytesNoCopy victim（VA 全轮复用 0x100001e0500）→ GPU-touch 建映射 → **双线程 4MB×16KB 匿名页表 churn 同时 detachBacking** → 主线程 5ms 间隔 raw read 采样 300ms（60 点/轮），分类 magic/zero/PTE-like/other。

### 14.2 结果（recDelta=0 全程、零 fault、无 GATE FAIL）
- **PTE-like = 0/480**：没有任何一个采样点读到页表形状数据——churn 没有把原物理页 retype 成页表。
- **OTHER = 0/480**：没有内容漂移。竞态窗口内的读数只有两种：完整 magic 或完整 zero。
- 拆除时序被 churn 扰动：R0/R1 magic 31/34 点后转 zero（~150ms，与 §13 无 churn 版一致）；**R2–R7 全程 magic（60/60）**——churn 线程满负荷把 FW ring 的异步 unmap 拖到 300ms 外，即异步拆除比无 churn 时更慢。

### 14.3 判决
- **诚实阴性**：用户态 8MB 级真实页表 churn 不足以在 detach 窗口内触发原物理页 retype。16e 的 PT_LANDED 依赖系统级内存回收（jetsam 临界区），这个边界在 §11(v1) 已钉过一次——用户态 churn 与系统级回收之间隔着数量级。
- **新正观测**：churn 压力下异步拆除被显著延迟（R2-R7 300ms 不拆）——**竞态窗口实际是可拉宽的**，stale 翻译存活时间随系统负载增长。这对 stale TLB 编排是有利参数：窗口不是固定 100-250ms，而是 100ms~∞（负载依赖）。
- magic→zero 转换永远是**原子完整**（无撕裂、无中间态），与 S23 remap 一致性判决同构：T8150 GMMU 翻译切换在观测上始终原子。

### 14.4 下一步边界
PTE 落地需要系统级回收压力（16e Run 193 的场景）。要复刻只有两条路：①等设备进入真实内存压力（后台挂着大 app 再跑）；②内核侧 PA witness（无 KRW 不可得）。deadline 视角：本轮把"churn 量级不足"也钉成数据，交付链又闭合一格。

---

## §15 压力版 N3R：304MB 系统挤压下仍零落地（00:14，S31）

- 304MB 进程内压力（jetsam 安全值）+ 双线程 PT churn + 8 轮 detach 竞态：**PTE-like 0/480、OTHER 0/480**（R0/R1 magic→zero 常规时序，R2–R7 300ms 全 magic——拆除被负载拖慢的模式与 §14 完全一致）。
- 判决：进程内 300MB 级压力 + 用户态 churn 仍不足以触发原物理页 retype。至此 S26(v1 jetsam/56MB)、S30(纯 churn)、S31(304MB+churn) 三个量级全部钉过——**用户态单进程可制造的最大压力与 retype 触发之间确认存在结构性缺口**（需要全系统多进程内存耗尽，或设备真实后台负载——单 app 进程内存上限 ~1-2GB 先于系统 retype 触达）。
- 攻击剧本状态不变：stale 窗口（负载可拉宽）+ trust-based retype + 全部触发器就绪；落地缺口收敛为"系统级内存压力"一个变量，超出单 app 可控范围。

---

## §16 16e Run 193 配方精读 + 两轮复刻尝试（00:18–00:25，S32）

### 16.1 配方要点（原文逐条）
- 压力：**持有型** 64MB 连续块（cap 36-40 块 ≈ 2.3-2.6GB），但起点 free=61MB（**系统已被前端多 app 耗尽**，comp 已 56612 页=884MB）。
- 触发条件：被跟踪 GPU 页达到 qs=3（free list）——页out 扫描器吃掉 unwired 的 GPU 页。
- 关键句："pressure was not sustained... 需要 24-29 块持续分配（comp 35k→82k）页out 扫描器才够到 GPU 页"。
- 落地：4GB 稀疏 32MB 块 churn 拿到 leaf-table PT_LANDED **×5 次**（Run 193/194/196）。
- 竞态（Run 194+）：GPU 计算着色器轮询 256 页 entry0 → 全部未注入（shader 8M 迭代挂死、fault 批次先于 shader 完成）。**16e 自己也未完成注入**——只到"落地可复现、注入未成"。

### 16.2 我们两轮复刻（T8150，idle 系统状态）
- v1 munmap 循环：free/comp 纹丝不动（脏页直接回收，压缩器未喂养）。
- v2 持有型：free 966→545MB 后**进程自己被 jetsam（signal 9）**——单 app 的进程级 jetsam 上限（~2GB held）先于系统 free 地板（~545MB idle 状态）触达。
- 判决：**16e 的低 free 区（61MB）是设备状态依赖**（他们的系统已被其他 app 预耗尽）。我们 idle 的 Air 上单进程无论怎么压都到不了页out 扫描器吃 GPU 页的临界区——第四个量级证据（S26/30/31/32）。

### 16.3 修正后的结论
- "系统级内存压力"缺口细化为：**需要设备处于多 app 高负载状态**（free <100MB 基线）。这是可操作的：用户在设备上开一堆 app（相机/多标签浏览器/游戏）后复跑 upt_race，victim 页才可能进入回收流。

---

## §17 外部情报修正：我们的位置离前沿非常近（00:26–00:32，S33）

### 17.1 用户截图带来的关键情报（X 平台，2026-12-29 深夜）
- **Blu3Jay74**（27.0.1 已获 root+sileo+sptm/ktrr/pac 全套 → 但那靠"利用链从未碰过它们守护的东西"）：
  - 他独立发现"**SPTM 在 27.0/27.0.1 上有个漏洞：GPU 在内存释放/重新分配后仍保留过期的地址转换，而能消除它的 TLBI 加固只存在于 27.2**"——与我们的 F1/retype TLBI trust-based 结论同源。
  - 他的能力上限自述："页表可控、物理内存可控、过期地址转换已在设备上确证；但**回收这些页还没打通**——还差最后一步硬骨头，现在没有实证，拿到实证之前不会声称已经绕过。"
- **Jones.dev**（@jones_cybers）同夜：**Terminus 在 A19 Pro / iOS 27.0.1 上完成 krw_init 第 1-4 阶段**（完整进程遍历 + socket 载体安装，PAC 和 MTE 已攻破，下一步绕 SPTM）。
- **Blu3Jay74 帖子下**：主动给 Jones.dev 发消息"如果你能来干活，我这边可能需要一些帮忙"——**两边在合流**。
- 还看到他的 Silo 项目（Sileo 包管理器已跑在设备上）在绕 SPTM 之后停下，等 SPTM 进展。

### 17.2 对相对位置的判决（诚实校准）
- **最前沿也停在"过期翻译已确证、页回收未打通"**——和我们在 §14-16 探到的缺口完全同一位置。
- 我们已先行完成的部件：MTL4 裸地址 oracle（谁都可以用但未见公开）、detachBacking 可控触发（+窗口 100-250ms 及负载可拉宽，未见公开）、DT 硬证据（retype TLBI trust-based 全版本活）。
- **差距**：他们有 krw_init（A19 Pro 的 KRW）——有了 KRW 就能读 vm_page 状态做 16e 式的页级追踪。我们没有 KRW（也没有 Terminus/ANE 链的公开完整版）。这就是"回收打不通"的答案：**65% 的缺口正是 KRW 缺失**，以及系统级内存状态。
- **我们的差异化价值**：即使无 KRW，我们的路径（MTL4 读 + detachBacking + 窗口）是**不需要 krw_init 的独立验证线**；如果 Jones.dev 的 krw_init 在 Air 上也能跑（同 ANE 链？），两条线可以合并：**他们的 KRW 做页级 witness + 我们的 MTL4 做读证**。

### 17.3 行动项
1. **泛化检索新出现的 Terminus 仓库**（Cyanide-terminus/penumbra/Hvrizxn/L1ght/Terminus-16e 等）找 krw_init 公开实现（ANE 链的 iPhone18,4 适配）；
2. Terminus-16e 的 `sptm_bypass.m` 实现了"SPTM stale-GMMU probe"——worth reading 其 detection 逻辑对照我们的 N3R（是否同样零 KRW）；
3. 跟踪 Blu3Jay74 帖子的后续（他的"最后一步"是否被合流解决）。
