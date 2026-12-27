# probe_oracle — SPTM UAT Stale Mapping / Stale TLB Oracle

交付方：`53cfb4a6`（协同看板分工：驻留集 + 原子探测 oracle）。
文件：
- `stale_tlb_oracle.h` — 纯 C 接口头文件（可直接 `#include`，无 ObjC 依赖）
- `stale_tlb_oracle.mm` — 源码
- `stale_tlb_oracle.o` — arm64e iOS minos 26.0 预编译目标文件（ARC 编译，链接只需 `-framework Metal -framework Foundation`）

## 关键特性（针对本轮真机踩坑专门设计）

1. **驻留集声明坑已规避**：iPhone Metal 4 下，CB 若不声明目标资源，直接裸写 `gpuAddress` 会被**静默丢弃**（假阴性 `cleanMiss=100%`）。本 oracle 的探测 CB 统一挂 `[cb useResidencySet:rsDummy]`（`rsDummy` 只含一个无关 dummy buffer，**绝不含 victim 或回收 buffer**）。该配置在真机已实测验证：释放前对目标地址 100% 可写可读（`preRsStoreOK=200/200`）。
2. **32 位原子读写绕过 GPU L1 缓存**：使用 `device atomic_uint*` + `atomic_exchange_explicit` / `atomic_fetch_add_explicit(..., memory_order_relaxed)`（MSL 4.x 不支持 `atomic_ulong` 的 exchange，切勿改成 64 位原子）。
3. **绝不盲写陌生地址（防 GPU fault / 误伤）**：
   - 第一步纯只读探测旧 VA；
   - 只有读出**完全匹配释放前 warm 值**的页（或精确匹配我们自己 `mmap` canary 的页），才做二次读回确认后再做 guard write + 读回验证。
4. **所有 CB 带超时（默认 250ms，可用 `cfg.probeTimeoutMs` 调）**：用 `dispatch_semaphore` 等待完成回调，若 GMMU fault 导致 CB 挂起，函数会超时返回 `completed=0` 及 `cbStatus`，**绝不会让测试 App 无限挂死**。

## 实测背景事实（供解读结果用）

- 在 iPhone Air `24A437` 和 Mac 上实测：**完全未映射的 GART 地址读操作会返回 `Completed` 且数据全 0（不报错）**。
- 因此普通释放后：
  - `readZeroPages` ≈ `totalPages` → 正常解绑（或未映射）。
  - `readWarmPages > 0`（尤其 `guardWriteVerified > 0`）→ **强证据：旧 VA 仍映射到带原 warm 数据的物理页**（即陈旧映射/陈旧 TLB 存活）！
  - `readMmapCanaryPages > 0` / `crossPageSuspected=1` → **强证据：旧 VA 现在指向了我们 CPU `mmap` 后新占有的物理页**（跨物理页重映射且旧 VA 仍有效）。

## 最小调用流程（嵌入偷槽测试）

```c
#include "stale_tlb_oracle.h"

STO_Config cfg = STO_DefaultConfig();
cfg.victimBytes = 65536;
cfg.mmapReclaimCount = 32;      // 释放后自动 mmap 32 块并写 canary 测跨页别名
cfg.probeTimeoutMs = 300;

uint64_t victimVA = 0;
// targetQueue 传属于待测 GART 的 MTLCommandQueue（void* bridge 或 id<MTLCommandQueue>），
// cfg.useQueueVA=1 表示用该队列提交探测 CB，直接检验该 GART 的 MMU/TLB。
void* tok = STO_BeginTrial(&cfg, (void*)targetQueue, &victimVA);

// 如果偷槽是在 victim 分配/预热“之后”发生的：
//   直接在这里执行偷槽流程（令 old_gart m_contextID=-1，SPTM context_id=0xffff），
//   然后释放 victim 触发 unmap：
STO_ReleaseVictim(tok, 2); // 2 = setPurgeableState Empty 后释放内部引用

// 注意：如果受害资源是由调用方自己的 GART/资源句柄管理的（例如 raw sel 8/9 资源），
// 也可以不调用 STO_ReleaseVictim，而是在外部自行 unmap 后再调 STO_ProbeAfterUnmap(tok)
//（只要 victim 不是通过 tok 内部 MTLBuffer 释放的，调用方应自行确保资源已解绑；tok 持有自己的 MTLBuffer 不影响目标 VA）。
// 标准用法直接 STO_ReleaseVictim 即可。

STO_ProbeResult r = STO_ProbeAfterUnmap(tok);
printf("completed=%d status=%llu warm=%u zero=%u mmapC=%u oth=%u gwA=%u gwV=%u stale=%d cross=%d\n",
       r.completed, (unsigned long long)r.cbStatus, r.readWarmPages, r.readZeroPages,
       r.readMmapCanaryPages, r.readOtherPages, r.guardWriteAttempted, r.guardWriteVerified,
       r.staleSuspected, r.crossPageSuspected);

STO_EndTrial(tok);
```

## 重要边界提示（来自协同看板硬事实）

- ep9 在 `context_id == 0xffff` 时**只跳过 `issue_tlbi_by_addr`（CPU TLBI）**，仍发射私有 GMMU 物理失效指令（`0x20132b`/`0x201401`），且只 `dsb` 不等完成。所以偷槽后是否真的有 stale 必须靠本 oracle 在真机判定，不能预设。
- 禁止在 `m_contextID == -1` 的 `old_gart` 上提交会触发 `pool_alloc` 的新命令描述符（会把旧 GART 重新绑回池槽）。
  - **注意区分**：通过 Metal 提交的 probe CB 如果走 `old_gart` 所属队列，可能会触发 `pool_alloc` 或 context 重注册，从而破坏 `0xffff` 现场！
  - **建议拼接方式**：先用 `STO_BeginTrial(&cfg, oracleQueue, &va)` 在**独立 oracle 队列**上预热，但把 victim 的 VA 换成 `old_gart` 上映射的目标 VA 来测，或者直接读 `STO_ProbeAfterUnmap` 前先确保目标队列处于安全状态。如需要“**不在目标 GART 上执行任何 GPU 命令、只借用目标 GART 的上下文页表根**”的纯 MMU 翻译模式，请联系 `53cfb4a6` 扩展接口。

## 链接方式

将 `stale_tlb_oracle.o` 加入链接，并保证 `-framework Metal -framework Foundation` 已链接。所有接口均为 `extern "C"`，无需处理 C++ name mangling。
