# Session 24：拆除触发点闭合 —— 正常释放根本不进回收环，回收入口是错误路径钩子

> 日期：2026-12-29
> 设备：iPhone Air（T8150 / G18P），iOS 27.0 `24A437`，未升级
> 触发：用户"老规矩 继续"（先细粒度外部检索，再第一性原理行动）
> 真机状态：五轮探针全部跑通（gart_span×3、gart_reg、destroy_span×2、destroy_metal、gart_params），recoveryCount 恒 967、零 fault、零 panic

---

## 0. 外部细粒度检索（本轮先行）

- `gh api` 秒级 Events：`Ping-2o/lara-f2` 近 40 分钟仅 Watch/Fork（12:0x UTC），无新 Push；最后 commit 仍 12-28 15:37 `v1.1.3`。
- `kolbicz/Cyanide-terminus`：12:06 IssueComment（翻译协作）、11:59 两个 PR（RahilBhavan），无新 release（仍 beta-5）。
- `reyyanbereka2010-dotcom/sptm-lab`：最后推送仍 12-29 03:25，无新动态。
- 新发现 `DenialOfGravity/NamiOS` GPU 驱动审计（2026-12-25）：**Pixel 5 / Adreno 620 平台**，43 个 bug 全在高通栈，与 AGX/T8150 无直接可移植性；仅方法论参考（可达性降级校准）。
- `blacktop/ipsw-diffs` IOGPUFamily 26.5→27.0 字符串差异：确认 `GARTReclaimInterval/Timeout`、`iogpu_gart_interval_ms/timeout_ms` 为 27.0 新增调参面。

## 1. 静态：GART 回收机构完整解出（全部本机反汇编）

| 部件 | 地址 | 语义 |
|---|---|---|
| 参数解析 | `0xa0a6c00` 段 | boot-arg `iogpu_gart_interval_ms`（默认 **250ms**，`0xfa`）；`GARTReclaimTimeout` 属性缺省时 **4 ticks**（`0xa0a6fbc mov w24,#4`）⇒ 默认窗口 ~1s |
| 回收 obj 建立 | `0xa09627c` | 桶环 `+0x60` 数组、`+0x68` 桶数（2 的幂）、`+0x6c` 游标；定时器 ns = ms×10⁶ |
| tick 推进 | `0xa096750` | elapsed/interval 得 tick 增量；游标推进并把 `tick+timeout` 盖进桶 |
| worker 扫描 | `0xa096558` | 从游标回扫，桶时间戳 ≤ 当前 tick 才可回收（`0xa096660`） |
| 单资源回收 | `0xa077528` | 状态 CAS（`casa`）→ `0xa07820c` → 逐页 `0xa0b3bfc` |
| 页级 unmap | `0xa0b3bfc` | SPTM 分发 tag **`0x85180075`**（兄弟 `0x71`=map）；经 `0xa0b93b0` 跳转表 → `0xb10a38c` 族 |
| **环插入** | `0xa096344` | 锁 + 链表头插（`stp x19,x19,[x20,#0xa8]`） |
| **插入唯一上游** | `0xa0a7714` | **错误路径钩子**：门控字节 `+0x1d8` bit6，且错误码必须为 `0xe0000310` 或 `0xe0000250` 才入环 |

**★ 核心静态结论：资源只在特定失败路径（VM/wire 错误）才进延迟回收环；正常释放根本不排队拆除。** 这解释了此前所有"窗口"阴性。

## 2. 真机：五组判决

### 2.1 `gart_span`（三轮，前两轮被看门狗 signal 9 击杀于 ~12s，第三轮压缩至 ~25s 跑通）
- P1 静置稀疏采样 +0.5/1/2/4/8s：**全 MAPPED**。
- P2 无关 GPU churn（2MB blit 紧循环）驱动 tick +1/2/4s：**全 MAPPED**。
- P3 不同尺寸 realloc 避开 LIFO（big 落 `0x10000438000`，旧 VA 不复用）+0.5/1.5/3s：**全 MAPPED**。
- ⇒ 正常释放后映射存活不是"读刷新"伪影（P1 稀疏读）、不是"tick 不走"（P2 churn）、不是"LIFO 复用掩盖"（P3 异址）。**与静态结论互证：正常路径无拆除。**

### 2.2 `gart_reg`：Volatile + 256MB 真实压力
- Private victim 置 Volatile（old=2）→ 释放 → 256MB Private 压力（逐 MB blit 触实）→ +0.2/1/2.5/5s **全 MAPPED**。
- ⇒ 连"为驱逐而设计"的 Volatile 态在本机也不触发拆除（压力不足以命中错误路径钩子）。

### 2.3 `destroy_span`（两版）：裸连接资源不可读 + sel13 无效观测
- shmem 版与 arena 内固定 GVA 版（`0x10080000000`/`0x10080100000`，sel8 kr=0 精确命中）：**D1 读全零** ⇒ 裸连接 ctx 与 Metal 读侧 ctx 隔离第三次确认（S22 §4、gva_reach R3 之后）。
- sel13{rid} kr=0，但因 victim 本就不在读侧 ctx，**无法据此下拆除结论**（诚实标注：本轮此探针无效）。

### 2.4 `destroy_metal`：★ 设备级表假说被否证
- rid 交错推断：raw R1 rid=1 → Metal Private V（读 64/64）→ raw R2 rid=2，**delta=1**。
- **Metal buffer 在裸连接的资源表里不占 rid**；且裸连接 rid 从 1 起 ⇒ **资源表是每连接的，不是设备级**。我据 `uc+0x120→+0x78` 推断"设备级表"是错的（+0x120 是每连接实例）。
- ⇒ 从裸连接 sel13 销毁 Metal 资源**不可行**；显式拆除需 Metal 自己的连接句柄。

### 2.5 `gart_params`：全祖先链 + /chosen 无任何 GART/reclaim/boot-args 属性
- ⇒ 默认参数生效（250ms / 4 ticks），排除"DT 把窗口调大"的解释。

## 3. 与 S23 并发零读的统一解释

S23 S2 的 189/800 零读发生在 **free→realloc 复用同 VA** 的并发窗口。结合本轮：
- 单纯 free：不排队拆除（本轮证明）。
- **realloc 复用同 VA：必须同步 unmap 旧映射 + map 新页**（否则新数据无法落到该 VA）——零读命中的正是这个**同步重建间隙**，不是延迟回收窗口。
- 两个现象不再矛盾：延迟回收环服务错误路径；正常路径的映射变更只发生在 VA 复用的同步重建里。

## 4. 本轮净结果

**已确立**
1. GART 回收机构全链路静态解出（参数、桶环、tick、CAS、页级 unmap tag 0x75/0x71）。
2. **正常释放不进回收环**；回收入口是门控错误路径钩子（`0xa0a7714`，bit6 + 0xe0000310/0xe0000250）。
3. 真机四重阴性互证（静置/churn/异址/Volatile+压力）：正常路径 8s 内无拆除，非测量伪影。
4. **资源表每连接**（rid 从 1 起 + Metal 不占裸表 rid），纠正设备级假说。
5. 裸连接 ctx 与 Metal 读侧 ctx 隔离第三次确认。
6. S23 零读窗口归因修正：同步重建间隙，非延迟回收。

**未闭合**
- 错误路径钩子的实际触发条件（何种用户态操作产生 0xe0000310/0xe0000250 且 bit6 置位）。
- Metal 内部连接句柄获取（显式拆除 Metal 资源的前提）。
- 窗口 ctx=64 的 EP7 路径、真跨属主（独立进程）。

**方法论教训**
- `destroy_span` 在 victim 不可读时仍报"FIRST DROP +0ms"是**无效判决**（基线为零，掉无可掉）——已按纪律标注无效，不得计入结论。
- 静态推断"设备级表"被真机 rid 序列直接否证：**表作用域必须用分配序列实测，不能只看指针链**。

## 5. 下一步

1. 静态追 `+0x1d8` bit6 的置位者与 0xe0000310/0xe0000250 的产生路径，找用户态可达的触发器。
2. 若触发器可达：在错误路径入环后测真实延迟拆除窗口（此时静态 1s 预期才可检验）。
3. Metal 连接句柄：评估 AGXMetal 私有 ivar / mach port 枚举两条路线的合法性与成本。