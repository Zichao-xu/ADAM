# SPTM Session 35 — type=20 锁存原语、24A437 保护边界地图与 stale-GVA / 数据面判决

- **日期**：2027-01-02 03:00 – 04:20 JST
- **设备**：iPhone Air（`iPhone18,4` / D23AP / T8150），iOS 27.0 `24A437`（SPTM-820.0.22），未升级
- **探针实现**：`demo/app/jb_probe.m` 尾部自包含探针（不依赖旧 F86 后半段注入）
  - `V122Entry`（`constructor(141)`，`F86V122=1`）：victim 生命周期 + argbuf writer + type=20 锁表采样 + MTL4 并行 GVA 扫描（`V122_GROUPS` 分组：`-1` 纯基线、`0` prime 无 writer、`1` purge 后短 cb writer、`2` purge 前长 cb 流水线、`3` 不启 writer + MTL4 扫描）
  - `UCredSpawnEntry`（`constructor(142)`，`UCRED_SPAWN=1`）：`ucred` / `cr_label` 数据面写测试
  - `MacPolicyOffEntry`（`constructor(143)`，`MAC_OFF=1`）：MACF `policy_list` 数组槽位测试
- **证据目录**：`docs/evidence/2027-01-02-gpu-writer/`（本报告对应 `v122_*.log`、`v123_*.log`、`v124_scan.log`、`v125_pool.log`、`v126_poolkeep.log`、`ucred_spawn*.log`、`panic_ucred*.ips`、`macoff1.log`、`panic_macoff.ips`）
- **对应 git 提交**：`95353ca`（v122–v126 + HANDOFF 更新）、`48d32f1`（非 GPU DMA / MACF 侦察 + HANDOFF 更新）

---

## 1. 本轮结论速览（TL;DR）

1. **拿到了可复用的"已知精确物理地址 `vpa0` 的活 `type=20` L3 表页"稳定制造与锁存原语**：驱动完成自动 unwire（`wire` 1→0）后 purge+release，type=20 命中率接近 100%（多组 4/4）；锁表后页长期稳定保持 `type=20`。
2. **闭环否定了"stale-GVA 在 retype 后写同一物理页"**：在锁存的 `type=20` 页上，旧 GVA 的 GMMU L3 叶子 `ne2=0`、MTL4 裸读全 0；往旧 GVA 持续写（短 cb 及跨窗口在飞长 cb）marker 全为 `0/2048`；扫描 `gva0` ±256MB（32,768 个 16KB 页槽）没有任何 GVA 映射到该页。
3. **SPTM 在 24A437 上把关键安全状态全部放进只读区（实测写即 panic `ESR 0x9600004f`）**：
   - `ucred` 与 MAC `label` 位于 zone map **`.RO`**（本 boot 区间每次随机，实测如 `0xfffffe15d0000000–0xfffffe186a000000`），写原值也触发写权限 fault。
   - MACF 的 `policy_list` 指针数组位于 **`__DATA_CONST` 只读段**（boot 完成后 SPTM 锁 RO），槽位写原值同样 `ESR 0x9600004f` panic。
4. **常规 DMA（含非 GPU 主控）同样写不进 `type=20` 页**：SPTM 字符串证明所有 IOMMU（SART/SHART/NVMe/UAT/DART T8110 等）均向 SPTM 注册 dispatch table；T8110 DART 映射有 SPTM `VIOLATION_T8110_DART_INVALID_FTE_TYPE` 检查。
5. **Exclaves / `phystokv` 外部可达性核实（含子代理离线报告）**：
   - `phystokv`（24A437 底层 `0xfffffe000b47ab4c`）共 164 个 BL、90 个函数全在 `com.apple.kernel` 内，PA 全来自内核 TTE/`vm_page`/DT，0 个映射给用户态 → 无外部可控 PA 入口。
   - 用户态 Exclaves 接口（Mach trap #88 `exclaves_ctl`、conclave spawn）普遍要求 PAC 签名 `task->exclaves_ctx`（`task+0x688`，disc `0x762d`）或 `com.apple.private.exclaves.*` entitlement（在 RO cred 区改不了）。

---

## 2. 可复用资产与原语（后续实验直接照用）

### 2.1 稳定制造并锁存已知 PA 的 `type=20` L3 表页

**关键机制事实**（纠正此前多处错误归因）：

- Metal Shared 16KB buffer 分配初始状态：`vm_page.q5` 的 `qs=14`、`wire=1`，FTE `wx=2`（CPU 映射 + GPU GMMU 写映射两个写映射）。
- **驱动在 purge 之前就会异步自动 unwire**：`qs` 从 14 变为 10（active）或 11（inactive），`wire` 1→0，FTE `wx` 2→1（GMMU 写映射拆除）。该过程耗时 **约 1～15 秒**（波动大，非固定 5s）。
- **失败的 `pre q14 w1` 不是永久卡死就是等得不够久**；若在 `wire=1` 时提前 purge+release，页因仍被 GPU wire 而长期停留 `q14`（采样 `qs` 永远不变）。
- **正确流程**（`V122RunAll` 实现）：
  1. 分配 16KB Shared buffer ×4（GVA 按 16KB 对齐），经典 `psoK` 做一次 GPU-touch；
  2. 预跑 `argb`（8B pointer 槽）对 `vics[0]` 写正控制（可选，已证 `useResource` 非必需）后 `memset` 清零；
  3. **死等 `qs != 14`（`RawRead(pgAddr+40, &q5, 8)` 每 ~8ms 一次，上限 ~20s）**，确认 `wire=0`（`FTE wx` 此时已为 1）；
  4. 启动 6 个 `V122FaultThread`（`span=4GB`、`stride=32MB`（一个 L3 表覆盖 32MB VA），`usleep(20ms)` 保留最后一轮 mapping，见下）；
  5. `setPurgeableState:MTLPurgeableStateEmpty` + `vics[0]=nil`；
  6. 轻量采样循环：**只 `RawRead(fteAddr, fw, 16)` 读 FTE**（不在循环内 PLog！单次 `RawRead` ~1.5ms，`PLog` 每次要 ~20ms 会拖垮采样粒度）；
  7. **一旦读到 FTE `type==20`，第一行立刻 `g_v122frun = 0` 并 `pthread_join` 全部 fault 线程**。

**为什么"第一行停 fault"是生死线**：
`V122FaultThread` 只有在 `g_v122frun==0` 时才不 `munmap` 最后一轮 `p`（保留 mapping 使该轮 L3 表不被释放）。v122d 曾先 `usleep(30ms)` 再停 fault，导致刚变成 L3 表的 `vpa0` 被 fault 线程 `munmap` 释放、又被下一轮 fault 当匿名数据页重新分配（清零后首字节写 `0x41+tid`）：日志表现为 HIT 时读到 `type=20`，30ms 后 `finType=11`、`pte0=0x46`（假未命中）。修正后 `fTypeAtHit=20 → fTypeStopped=20 → finType=20`，页稳定锁存。

**典型成功日志**（`v122_r6.log` / `v123_g1final.log`）：

```text
V122 HIT G1 R2 pa=0x10173908000 gva=0x10000040000 it=14 bok=1 marker=0 nonZero=1
  fTypeAtHit=0x1000300140000 finType=20 gmmu=(0x1001b300003,0x102ac604003,0) rec=0->0
  pte=0060010021e04e43 wcnt=1311
```

注意锁存后的 `type=20` 页里只有 1 个非零槽（`pte0`，fault 刚写入的首个 PTE），其余槽为 0。

### 2.2 `argbuf .pointer` 裸 GVA 写原语（已校准的事实与坑）

- **不需要 `useResource`**：在独立函数+独立 `MTLCommandQueue` 中 prime，不带 `useResource` 直接写 16KB victim，严格单独统计结果 **全部轮 `cA=2048/2048`**。
- **kernel 必须用结构体间接指针**：

```metal
struct Args { device ulong* p; };
kernel void wrD(device Args& a [[buffer(0)]], uint g[[thread_position_in_grid]]) {
    a.p[g] = 0xDEADBEEFCAFEBABEULL;
}
```

  若写成 `kernel void wrP(device ulong* o[[buffer(0)]], uint g) { o[g]=...; }` 并 `setBuffer:argb`，写的是 **`argb` 自己的内存**，目标 victim 完全收不到（v122b 曾因此得到 `cA=0`）。
- **argbuf 编码只描述 Pointer 槽时 `encodedLength=8`**：不要假设 `struct` 里额外的 `ulong val` 会被 `MTLArgumentEncoder` 编码进布局（曾因此 `len0=8`），换 marker 值直接编译多个常量 kernel。
- **生命周期**：prime 的 `cb`/`en`/`pq` 必须在独立子 `@autoreleasepool` 释放、函数返回后再 purge；`MTLArgumentEncoder` 用 dummy buffer 找槽偏移，之后把槽改写为裸 GVA，**绝不用 `ae setBuffer:victim` 引用 victim**。
- 对**当前在 GMMU 中有效且可写的 GVA**，此写原语 100% 生效；对 GMMU 叶子 PTE 已为 0 的旧 GVA，写入被丢弃（见 §3）。

### 2.3 MTL4 裸读并行 GVA 扫描器（页/映射定位利器）

- MTL4 `setAddress` **裸读**对 `0x100...` 大 GVA 有效（Session 25 已证 `64/64`）；**裸写**只对小 arena（≤12KB 且非 16KB 对齐的 GVA，如 `0x1000001cd00`）有效，16KB victim 的 `0x100...8000` 大 GVA 裸写不到。
- **输出 buffer `outB` 必须是小 arena（≤12KB）**，保证 MTL4 kernel 把结果写回 CPU 可读（本实验用 `8192` 字节，`gva` 落在 `0x1000001ce00` 小 arena 内）。
- `MTL4CommandBuffer` **没有 `waitUntilCompleted` 方法**（调用编译报错），只能 `[m4q commit:&cb count:1 options:nil]` 后 CPU `usleep(12000)` 再直读 `outB.contents`（GPU 执行仅微秒级）。
- 并行扫描 kernel（按 16KB 步长跳读每页前 4 个 qword）：

```metal
kernel void scanG(device const ulong* b[[buffer(0)]], device ulong* o[[buffer(1)]], uint g[[thread_position_in_grid]]) {
    device const ulong* pg = (device const ulong*)((uint64_t)b + (uint64_t)g * 16384ULL);
    o[g*4+0] = pg[0]; o[g*4+1] = pg[1]; o[g*4+2] = pg[2]; o[g*4+3] = pg[3];
}
```

`setAddress(baseG, 0)` + `setAddress(outG, 1)`，dispatch 256 线程，每批覆盖 `256 × 16KB = 4MB` GVA 空间，256 批覆盖 1GB（实测跑完 ±256MB 仅 ~4s）。

### 2.4 KRW 使用纪律（血泪教训，每条都引发过 panic）

- **读带 tag 的内核指针必须用 `KReadPtr`（内部 `XPACD Strip`）**：`proc`/`pmap` 等指针带 MTE/PAC 高位（如 `0xf6fffe...`、`0xfefffe...`）。`Canon47` 只保留 bits59:56 会留下非零 tag 位，把这种地址传给 `RawRead`（KRW 内部走物理窗口换算）导致物理地址算错、读未映射物理窗口 panic（`Unexpected fault in kernel physical aperture`，见 `panic_ucred1.ips`）。`selfProc` 等局部变量在后续计算偏移读字段前也应 `Strip`。
- **`krw_kwrite64_exact` 是"先清零再写值"的原语**：`route=h18_zero_max transient_target_zero=1 total_ms≈4584ms`（单次 ~4.6 秒，先写 0、settle ~1.2s 再写目标值）。即使写"原值"，也会瞬间把目标 qword 清成 0；若目标是引用计数或锁字段，先 zero 可能触发并发异常。
- **写 RO 内存一定 panic**：KRW 写底层是内核代码执行 CPU store（ANE 重定向 + `copyout`/`h18` store），不是硬件物理 DMA。目标 CPU 页表项为 RO 时（页表页、FTE、RO zone、`__DATA_CONST`），写即触发 `ESR 0x9600004f` 写权限 data abort，无法绕过。
- **`F86` 后半段（`S+0x8f8` 注入）严禁在锁表验证时跑**：`V122` 探针跑完独立 `exit(0)` 彻底避开。

---

## 3. stale-GVA GPU 写入 type=20 的闭环否定证据

实验条件（`V122_GROUPS=1` 与 `2`、`3`）：
- victim 满足 `pre wire=0`（`q10` 或 `q11`），purge 后多次命中 `type=20`（G1 在 `v122_r5.log` 前 5 轮全部触发 `type=20`，`v122_r6.log` 锁表后 R0/R1/R5 `finType=20`）。
- 在 `type=20` 稳定锁存后做 4 种独立验证：

| 验证手段 | 实测结果 | 物理含义 |
|---|---|---|
| GMMU 三级 walk 旧 GVA（`TTBAT` root → `e0` → `e1` → `e2`） | `ne0`、`ne1` 非 0（L0/L1 页表还在），**`ne2=0`** | 内存里 GMMU L3 叶子 PTE 已清 0，与 `FTE wx=0` 一致 |
| `MTL4 rd4` 裸读旧 `gva0` 前 4 个 qword | **全 0**（`0/0/0/0`） | 旧 GVA 在 GPU 侧不再映射到 `vpa0`（指向无效/PTE=0） |
| argbuf writer 持续写旧 `gva0`（短 cb 100µs 间隔 + 锁表后再写 20～30ms；`wcnt=553～1311`） | **marker=0/2048**，`nonZero=1`（仅 `pte0`） | 写全部被丢弃，没有到达 `vpa0` 物理页 |
| G2：purge 前启动 `wrLong`（单 cb ~88ms volatile 循环 store）× 最多 4 个在飞 cb 积压跨窗口 | 命中锁表后 **marker=0/2048**，`finType=20` | 跨窗口在飞 store 同样未能在 TLB/PTE 失效后落到 `vpa0` |
| **MTL4 `scanG` 扫描 `gva0` ±256MB（256 批 × 256 线程，共 32,768 个 16KB 页槽）** | **`foundGva=0`**（仅 9 个页有非零内容，无一匹配 `vpa0` 特征） | `vpa0` 此刻在扫描范围内没有任何 GVA 别名映射 |

- `AGXAcceleratorG18P` 的 `PerformanceStatistics.recoveryCount` 全程为 **0**（未发生 GPU reset 级 recovery；普通 GMMU 无效地址写被丢弃或单命令拒绝，不触发整机重启）。
- **结论**：`setPurgeableState:Empty` 路径中，IOGPU 在物理页回收/retype **之前**已完成 GMMU 页表项清零和 TLB 失效。retype 成 `type=20` 后，既无残留 TLB 命中指向 `vpa0`，也无任何 GMMU 映射或邻近 GVA 别名指向它。**"释放后靠 stale GVA 写进 L3 表页"在 24A437 不是时序调参问题，而是被硬件/驱动 unmap 顺序与 SPTM retype 共同物理封死。**

---

## 4. SPTM 在 24A437 上的只读保护边界地图（真机写验证）

| 目标对象 | 所在内存区域 | 实测/反汇编结果 | 证据 |
|---|---|---|---|
| `type=20` L3 表页（physmap `PA+delta`） | 内核 physmap 直映射 | RO，CPU 写触发 `ESR 0x9600004f` | run549/550、v86/v104 |
| `type=24` XNU_IOMMU 页（`PA+delta`） | 内核 physmap 直映射 | RO | run577_6 |
| FTE 表自身的页（`FTE_BASE` 页） | FTE 账本 | 自身 FTE `type=2`（SPTM_DEFAULT），RO | v106 `v106-fte-table-selftype-sptm-default.log` |
| `ucred`（`proc_ro + layout.procROCredOffset(=0x30)`） | **zone map `.RO`**（本 boot 如 `0xfffffe15d...–0xfffffe186a...`） | `krw_kwrite64_exact` 写 `cred+0x18`（`cr_uid`）**写原值也 panic** `ESR 0x9600004f`，`far=cred+0x18` | `ucred_spawn2.log`、`panic_ucred2.ips` |
| MAC `label`（`ucred + credLabelOffset(=0x78)`） | **zone map `.RO`**（`label=0xfffffe17...` 落在 `.RO`） | 未写即由区间确认 RO；`label` 的 `+0x10` 为 sandbox slot（launchd 该值为 `0xffffffffffffffff`） | `ucred_spawn2.log` |
| `sandbox` 对象本体（`label + labelSandboxOffset(=0x10)`） | **不在 `.RO`**（本 boot 如 `0xfffffe19...` 在 `.GEN0`） | 地址落在可写 `.GEN` 区；`sandbox_token.m` 曾读写其 extension set | `ucred_spawn2.log` |
| `proc` 本体 | `.GEN` 可写 zone（如 `0xfffffe25...`） | KRW 可写（v107 写 proc 字段 `rc=0` 回读成功） | `v107-ppid-spawn-negative.log` |
| MACF `policy_list` 全局指针数组 | **`__DATA_CONST` 只读段**（运行时 `arrPtr` 如 `0xfffffe003e1a08a0`） | 槽位 `arrPtr+0x18`（Sandbox 槽）写原值 panic：`ESR 0x9600004f`，`far=slotAddr` | `macoff1.log`、`panic_macoff.ips` |

**MACF `policy_list` 结构细节**（离线从 `mac_policy_register` unslid `0xfffffe000b450d2c` 逆出）：

- 全局变量：`[0xfffffe0007efced0 + slide]` = `arrPtr`（8 字节指针数组基址）；计数相关字段在 `+0x7efcebc`（`ebc`）、`+0x7efcec0`（`ec0`，最大索引/上限）、`+0x7efcec4`（`ec4`）。
- 数组元素 `entry`（深拷贝后的 policy 结构）：`+0x00` 名称字符串指针（`mp_name`）、`+0x20` `mp_ops` 函数表指针、`+0x38` flags（bit0 = active，注销时 `&= ~1`）。
- 实测当前 4 项：`[0]AppleImage4`、`[1]AKSAnalytics`、`[2]AMFI`、`[3]Sandbox`。MACF 各 hook 循环读 `entry` 后有 `cbz` NULL 跳过检查，但数组本身在 `__DATA_CONST` 只读段改不了。

**SPTM 对 IOMMU / DMA 的统一接管（离线字符串证据）**：

- 24A437 SPTM 二进制（`sptm.t8150.24A437.bin`）含：
  - `IOMMU_ID_SHART`、`IOMMU_ID_SART`、`IOMMU_ID_NVME`、`IOMMU_ID_UAT`、`IOMMU_ID_DART_T8020`、`IOMMU_ID_DART_T8110`、`IOMMU_ID_DART_T6000`、`IOMMU_ID_CPUTRACE`、`IOMMU_ID_DART_GEN3`；
  - `register_sptm_iommu_dispatch_table`、`iommu_init_driver`、`iommu_register_mapping`。
- T8110 DART 的 SPTM 违规字符串包含 **`VIOLATION_T8110_DART_INVALID_FTE_TYPE`**、**`VIOLATION_T8110_DART_SID_TRANSLATION_DISABLED`**、**`VIOLATION_T8110_DART_INVALID_MAP_OPTION`** 等 → 所有经 IOMMU 页表翻译的 DMA 映射都受 SPTM FTE 账本与目标页类型检查。
- USB XDCI（`AppleUSBXDCI`）的 TRB 地址来自 `IODMACommand` 生成的 IOVM segments（字符串 `failed to generate IOVM segments`、`Failed to allocate (or prepare) _trbMemDescDmaCommand`），即 DART IOVA 而非裸物理地址；改 TRB 为物理地址会被 DART 当 IOVA 拦截。
- DART `bypass` 属性（DT 中 `dart-ane` 的 `bypass-10`/`bypass-13` 等）的空值语义与硬件行为尚在由离线子代理做最后核实（见 §7）。

---

## 5. Exclaves / `phystokv`（CVE-2026-145396/145402 族）离线核实结论

### 5.1 `phystokv`（`phystokv` 报告 `/tmp/rep_phystokv.md`，子代理离线完成）

- 24A437 底层 `phystokv` = **`0xfffffe000b47ab4c`**：遍历物理段表（24 字节/项，段数/表指针全局 `0x7efd2d8`/`0x7efd2e0`），`pa` 在段内即返回 `base_kv + (pa - base_pa)`，**自身不查 FTE type**。
- 调用面：共 **164 个 BL**（0 个尾 B），分属 **90 个函数，全部在 `com.apple.kernel`**；kext 无直接调用或 GOT 指针（两个包装 `0xadaa994`、`0xadb94ac` 的调用方 PA 来自 DT `/chosen/memory-map/SEPFW` 或内部 IOMD）。
- 与 27.3 `phystokv_reason`（`0xfffffe000ae394c8`）的 142 个调用点（77 个函数，LC_FUNCTION_STARTS 精确核对）交叉：主体均为 pmap/DART/UAT 页表操作；**27.3 的 `phystokv_reason` 所有正常返回路径仍调底层 `phystokv`**（新增检查为内部断言/遥测性质）。
- **判决：无 app 可达路径把任意指定 `PA_target` 传入 `phystokv` 得到用户可写映射**。90 个调用者中 0 个调用 `pmap_enter` / `IOMemoryDescriptor` map；`kv` 是内核直映射地址（写它仍受 CPU 页表权限约束）。Exclaves 相关路径另有 `sptm_get_frame_type` type==`0x40`/`0x41` 硬门禁（`0xabf8ec0`/`0xabf8f40`）。

### 5.2 用户态 Exclaves 入口（`/tmp/rep_entry_map.md`）与 `scid` 变化

- **IOKit**：`IOExclaveProxy`（`IOService` 子类）与 `AppleExclaveExampleKext` 未重写 `newUserClient`（槽 `+0x468` 默认返回 unsupported）；Example UserClient 实例化需私有 entitlement `com.apple.private.apple-exclave-example-kext-user-client`（`io_service_open_extended` 返 `0xe00002c1`），且其 `externalMethod` 仅支持 selector 0 固定信号。
- **Mach / MIG**：`com.apple.service.LogServer_xnuproxy` 是内核 Tightbeam 服务哈希表名（`0xabfaf3c`），非 `launchd` bootstrap 全局服务。
- **Mach trap #88 `exclaves_ctl`**（入口 `0xfffffe000abeeb38`，munge `0xade3654`，`x16 = -88`）：
  - 普通 app 能进函数，但跳转表前（`0xabeeb94..0xabeed28`）按 `op` 分流检查：`task->exclaves_ctx`（`task+0x688`，**PAC 签名 `autda` disc `0x762d`**，KRW 无法伪造有效签名指针）或 `com.apple.private.exclaves.*` 私有 entitlement（在 RO `ucred` 区改不了）。普通沙盒 app 全被挡在跳转表前（`KERN_DENIED` / `KERN_NO_ACCESS`）。
  - `posix_spawn`/`execve` 的 conclave ctx 创建钩子要求 `com.apple.private.exclaves.conclave-spawn` / `conclave-host`。
- **27.3 `scid` 变化实质**：对比 `exclaves_xnuproxy.c` 核心函数（24A437 `0xac03d78` vs 27.3 `0xac8cce8`），27.3 把 `ldr x1`（64 位读 `[x22]` 的 `scid`）改为 `ldrh w1`（16 位读），同时结构体字段偏移从 `+0x8` 后移到 `+0x18`。说明 **27.3 把 `scid` 字段类型收窄为 `uint16_t` 并在 bootinfo/ctx 边界补 `<= UINT16_MAX` / `ctx->scid == scid` 断言**（对应 CVE-2026-145396 整数截断族），但 `scid` 来自 Exclaves 内部上下文结构，非普通 app 直接可控参数。

### 5.3 KRW 底层机制边界说明（源码 `sources/krw/krw.m` 复核）

- 日志中的 `H18_ZERO_REDIRECT READY procedure=...` 的 `procedure` 是 **scratch 内存里的 fake ANE procedure 描述结构**（`kExactFakeProcedureOffset`），不是可跳转的内核代码地址；KRW 读写是通过 ANE 执行流重定向借用内核 `HostVMInfo64Copy` / `copyout` / 特定 store gadget 实现的**内存搬运**，不具备自由控制 PC 调用任意内核函数的能力。

---

## 6. 本轮纠错记录（防止后续会话被旧摘要误导）

| 旧记录/中间结论 | 本轮核实真相 | 证据 |
|---|---|---|
| v110/v113 期间 WeChat/cloudd/PosterBoard panic 是"GPU stale 写打到别的进程的页" | 实际是 F86 命中 type=20 后仍继续跑后半段 v88 `S+0x8f8` 注入污染了 per-CPU 页缓存链，延迟在其他进程 pop 时触发 UAF。pc unslid 在 `0xada60dc`（pop 函数 `ldr x9,[x8,#8]`，`x8=[S+0x8f8]`）与 `0xada6ff0`，`far=0xffffff59696969...` | 对 4 份 `.ips` 的精确 `__TEXT_EXEC` unslid 反汇编 |
| v121 证明"argbuf 写不用 `useResource` 也写得到，且经典写设权限不 pin" | v121 `c13` 统计前跑了经典写 `cb121` 把整页写成 marker，是控制污染；且 `cb13`/`ae13` 未出作用域仍持有 victim。重做严格正控制后证实：**无 `useResource` 的 argbuf 写本身有效（`cA=2048`）** | `v122_r1.log`（`cA=2048`）、`jb_probe.m` `V122PrimePerm` |
| `cA=0`（v122b）说明无 useResource 写不到 | v122b 把 kernel 误写成 `o[g]` 直接写 `argb` 自身（非 `a.p[g]` 间接指针） | `v122_r2.log` vs `v122_r3.log` |
| v121/v122 很多轮"未命中 type=20"说明写过的页进不了 free / 页被卡 inactive | 大量轮是①等 unwire 时间不够（只等 1.2~4.5s，而驱动 unwire 在 1~15s）②HIT 后先睡 30ms 再停 fault，导致 type=20 表被 munmap 后重新分配成数据页 | `v122_r2/r5/r6.log` 的 `trans` 与 `fTypeAtHit/finType` 对比 |
| 卡 `q14` 是 Metal 池 LIFO 复用旧 backing 导致 | 分配 128 个抽干池并全局永久持有（只出不进）后，后续轮仍卡 `q14 wx2`，池复用假设被证伪 | `v125_pool.log`、`v126_poolkeep.log` |
| 27.3 `phystokv_reason` 无 app 可达入口（旧结论未经调用链验证） | 现经 164 BL / 90 函数全量反推确认**确实无外部可控 PA 入口**，且 27.3 新函数正常路径仍调底层 `phystokv` | `/tmp/rep_phystokv.md` |

---

## 6.5 DART bypass 硬件语义与 ANE Full-Bypass SID 10/13（离线子代理报告 `/tmp/rep_dart.md`）

- **Bypass 硬件语义**：bypass SID 在 DART `SID_CONFIG`（MMIO `0x1000 + 4*sid`）写 `bit1(bypass)=1, bit0(translation_enable)=0`，**完全不遍历 DART 页表**（写 PTE 对它无效）。SPTM 在 `powerup_instance` 把 `TTBR[sid]`（MMIO `0x1400 + 4*sid`）写成 `((ttbr_shadow>>8)&0x3ffffffc)|(shadow&1)`：
  - **Full bypass**（DT `bypass-N` 空值，`+0x18=0`）：`TTBR=0`（valid=0），**DMA 地址直接作为物理地址 `PA` 透传**（前序"空值 bypass 不是直通"的怀疑被硬件级反汇编否定：空值正表示 full bypass，硬件支持 full bypass 时不会报 panic；本机已正常 boot 说明硬件支持）。`TTBR` 有硬件锁保护，SPTM 对 bypass SID 的软件 `map`/`enable_translation` 会抛 `SID_TRANSLATION_DISABLED`。
  - **Legacy bypass**（`bypass-N` 8 字节物理基址 `A`）：`TTBR=(A>>14)<<2`，硬件以 `A` 为 bypass 窗口物理基址做基址映射。
- **普通 DMA 路径（非 bypass）**：
  - USB / 模型 buffer 等经 `IODMACommand` 走各自 mapper 的 DART 页表。SPTM 对 `type=20`（`XNU_PAGE_TABLE`）在其 `type_ops` 的 **`allowed_iommu_mask`（`0xfffffff02709e240` 表 `+0x28`）为 `0`**，任何 IOMMU 尝试映射 `type=20` 物理帧都会被 SPTM 抛 `VIOLATION_FRAME_TYPE` / `VIOLATION_ILLEGAL_MAPPING_TYPE` 拒绝（比 `INVALID_FTE_TYPE` 更上游的硬禁令）。
  - `AppleT6020PCIePIODMA` 走 `mapper-apcie0-piodma`（SID 17，非 bypass），用 `IODMACommand` 映射出 DART 地址给卸载引擎，非直通。
- **ANE Full-Bypass SID（最大新发现）**：`dart-ane` 的 `sid` 属性 = `(0, 10, 11, 13, 15)`，`exclave-sid` = `(1..7)`，其中 **`bypass-10`、`bypass-13` 均为 full bypass**（SID 10/13 无软件 mapper 节点，是 ANE 内部硬连线、由固件/内部通道直接用物理地址的 DMA Stream ID）。普通 `.hwx` 模型执行走 `mapper-ane`（SID 0）不经 10/13。
- **结论**：CPU 页表、SPTM 软件映射 API、普通 DART 映射全都攻不进去，但 **ANE 内部硬件通道若在 SID 10/13 上以裸物理地址发 DMA，可在硬件层绕过 DART 页表与 SPTM 映射检查**。当前唯一待解问题收敛为：**SID 10/13/15 对应哪条 ANE 内部 DMA 通道、如何触发、地址字段在何处、DAPF 是否过滤物理范围**（已派离线子代理专项分析，报告目标 `/tmp/rep_ane_sid.md`）。

---

## 7. ANE Full-Bypass SID 10/13 最终离线判定（`/tmp/rep_ane_sid.md`）与项目现状总结

### 7.1 ANE bypass SID 结论（详见 `docs/research-reports/2027-01-02-offline-diffs/ane_bypass_sid10_13_dsis.md`）

- **硬件侧 half-true（成立）**：`dart-ane` 的 **SID 10 与 SID 13 确实被配置为 Full Bypass**（`SID_CONFIG=0x2`、`TTBR=0`），DMA 地址会被硬件直接当物理地址透传，SPTM 的 `type=20` 映射禁令管不到已配置好的 bypass 硬件通道。DART 有 3 个 TRAD 块（`DARTLLT` = 主低延迟翻译路径、`DARTBRD` = 内部读旁路、`DARTBWR` = 内部写旁路；物理 MMIO 基址 `0x481800000`、`0x481820000`、`0x481840000`）与 1 个 DAPF（`0x481810000`）。DAPF 的 4 个 slice 的 SID 位图全为 `0x1`（仅作用 SID 0）且只覆盖 4 个小 MMIO 窗口，**不限制 SID 10/13 也不限制 DRAM 物理范围**。
- **软件触发侧 half-false（决定性阻塞）**：仅拥有 KRW 与 `.hwx` 加载执行能力，**无法驱动 SID 10/13 发起 DMA**：
  1. 所有用户态可触达的模型权重/IO/命令包/共享内存 DMA 全部绑定 **`mapper-ane`（SID 0）或 `mapper-ane-mpm`（SID 11）**（`ANEHWDevice +0x920/+0x928`，`dartMapMemoryDescriptor` `0x8cd3508`），地址字段在硬件上按 **SID 0/11 的 DVA** 解释。
  2. **`DSID`（`CSNE_CMD_DSID_SET` opcode `0x25`）是 MCache/SLC 缓存流标签，不是 DART Stream ID**（由 `AppleMemCacheController`/`MCDataStream` 分配，编码进 BAR 的缓存属性位域）。改 DSID 不会改 AXI 事务携带的 DART SID。
  3. 96 个 CSNE 固件命令与 UserClient 方法均不提供"选择硬件发起 Stream ID"或向内部 bypass 端口投递任意物理地址描述符的接口；通道表/ring 指针有 `aneAddressToHostAddress` 白名单。
  4. SID 10/13 对应硬件固连发起者端口（`DARTBRD`/`DARTBWR`），其 DMA 地址来源在 ANE 内部固件/引擎（CTRR 保护区）内部，不在 KRW 可安全伪造的主机命令格式中。

### 7.2 项目现状总结（Session 35 终态）

1. **已闭环否定（有铁证，不再重复调参）**：
   - CPU 直写 `type=20`/`type=24` 页表页与 FTE 表（SPTM physmap RO）；
   - F86 `S+0x8f8` 缓存 pop 与 `+0x38` 槽注入（不 retype / 不变量与重填墙）；
   - 数据面 `ucred`/`label`（zone map `.RO`）与 MACF `policy_list`（`__DATA_CONST` 只读段）——真机写原值均 `ESR 0x9600004f` panic；
   - GPU stale-GVA retype 后写入（GMMU L3 叶子 `ne2=0`、MTL4 读 0、±256MB 32,768 页槽扫描无别名 `foundGva=0`、长短 cb writer 写旧 GVA marker 全 0）；
   - 常规 IOMMU/DART 映射 `type=20`（SPTM `allowed_iommu_mask=0`）；
   - ANE Full-Bypass SID 10/13 通过主机命令/描述符/DSSID 触发（DSID 非 SID，SID 硬件固连内部端口）；
   - `phystokv` 外部可控 PA（164 BL / 90 函数全在内核内部，无外部 PA 入口）；
   - 普通沙盒 app 直接调 Exclaves `exclaves_ctl` / conclave spawn（需 PAC 签名 `task->exclaves_ctx` 或 RO cred 区中的私有 entitlement）。
2. **已沉淀的高价值资产**：
   - **已知精确 PA 的活 `type=20` L3 表页制造与锁存原语**（`wire=0` 前提 → purge/release → 读到 `type=20` 第一行停 fault 保留 mapping），命中率接近 100%，可作为任何新写原语的标准靶页验证器；
   - **argbuf `.pointer` 无需 `useResource` 裸 GVA 写原语**（2048/2048）与 **MTL4 并行 GVA 扫描器**；
   - 完整的 24A437 SPTM 只读边界图、DART bypass 硬件语义、Exclaves/phystokv 离线函数地图。
3. **现实判断**：当前 ANE 链 KRW（内存搬运，无任意内核代码 PC 执行）在 24A437 的 SPTM 与数据面只读边界面前，**单点原语不足以构成 7.4 可控 PTE 写入**。要继续向完整越狱推进，需要一个新增量之一：
   - 一个新内存破坏/逻辑漏洞（XNU 可写内核数据区新攻击面、未审计的 kext IOKit 方法、或外设固件通道本身）；
   - 或逆向 **ANE 固件二进制（ANECPU，CTRR 内）** 是否存在固件命令把载荷中的原始值直接编程为内部 DMA 引擎（挂在 `DARTBRD`/`DARTBWR` 端口上）的物理地址——这是 bypass SID 10/13 唯一剩下的理论窗口，但前提是要能触及固件内部处理分支（固件在 CTRR 内，KRW 直接读 CTRR 受保护页可能受限）。
