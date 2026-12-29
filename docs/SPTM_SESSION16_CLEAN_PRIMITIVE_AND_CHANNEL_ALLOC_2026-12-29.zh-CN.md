# Session 16 — 用户态 GPU fault oracle + 干净执行原语 + AGXChannel 独立占槽路径（T8150 / 24A437）

日期：2026-12-29（GMT+9，17:00–17:45）
目标：iPhone Air `iPhone18,4` / T8150，iOS 27.0 `24A437`（全程未升级，实验后复核 `BuildVersion: 24A437`）
方法：纯用户态探针 + 离线反汇编，**全程无 KRW**，未重提交任何受害 GART

---

## 0. 三条结论先行

1. **新工具：用户态 GPU fault oracle 打通**（`recoveryCount`）——不再依赖 `idevicesyslog`，网络配对下也能判决 GPU 是否重启。
2. **新原语：裸连接上可干净执行的 GPU 命令确认**（type 1 SignalEvent，63/63 signaled、零重启）——但**它不占 context 槽**（`AGXBlockFence` prepare 不调 `pool_alloc`），故不能直接当"干净占槽"用。
3. **新路径（本轮最有价值）：`AGXChannel` 家族存在一个独立占槽函数 `0xfffffe000856fb94`，只要 `obj+0x4c == -1` 就调 `pool_alloc`，完全不依赖命令块内容。** 这是"占槽但不执行脏命令"的正解方向。

---

## 1. 用户态 GPU fault oracle（工具突破）

### 1.1 发现路径
AGX 注册了一组 SPTM 事件计数器（`com.apple.AGXG18P` `__cstring`）：

```
kern.sptm.event_counters.RETYPES
kern.sptm.event_counters.SWWA_TLBI_ASID
kern.sptm.event_counters.SWWA_TLBI_ALL
kern.sptm.event_counters.UAT_UNMAP_PROCESSED
kern.sptm.event_counters.UAT_UNMAP_MARKED
kern.sptm.event_counters.UAT_UNMAP_UNMARKED
```

注册点 `0x84e23d4..0x84e2490`（`AGXSPTMTelemetryWorkLoop` action = `0x84e2384`），把计数器 delta 分桶进 `accel+0x19a50` 起 6 组延迟直方图（每组 0x48 字节），再由 `0x850849c` 批量导出、`0x858745c` 以 `setProperty("GPU Stats", "Context Switch Latencies")` 发布。

### 1.2 实测：直方图不可读，但 `recoveryCount` 可读
`gpu_stats` 探针（`evidence`：`gpu_stats.log`）枚举 `AGXAcceleratorG18P`：

- **可读**：`PerformanceStatistics`（11 键），含 `recoveryCount`、`lastRecoveryTime`
- **不可读**：`GPU Stats`、`Context Switch Latencies`、`AGXStatistics`、`IOReportLegend` 直读全部 `<null>`；24 个子 `AGXDeviceUserClient` 的 `ENUM count=0`

→ SPTM UAT 直方图这条观测面**当前不通**（发布在别的 service 或被沙盒过滤）。

### 1.3 但 `recoveryCount` 是有效 oracle
`sc_fullflat v16` 在提交前后各读一次：

| 变体 | recoveryBefore | recoveryAfter | delta | target 变化 |
|---|---|---|---|---|
| blit | 965 | 966 | **1** | 无 |
| comp | 966 | 967 | **1** | 无 |

**意义**：
- 严格 1:1 对应 GPU 重启，**无需 syslog**（USB 断开、走网络配对时 `idevicesyslog` 报 `No device found`，v15 因此得到假阴性 `fault=0`）。
- 它**推翻了 v15 的"精确 ridfix 消除了 fault"结论**——精确 ridfix 后仍每次 fault。

**注意边界**：`recoveryCount` 是**全局累计**，`lastRecoveryTime` 实测为 2024 年历史值，说明该字典部分是缓存快照；用作 oracle 时必须取**同一进程内前后差值**，不能用绝对值。

---

## 2. 精确 ridfix（v15/v16）：否定

块 `+0x120` / `+0x128` 是指向 GPU 内存中 u16 rid 表的指针：

| 表 | VA | 前 4 项 |
|---|---|---|
| tbl0 | `0x100000f0000` | `0, 0, 0, 0`（干净） |
| tbl1 | `0x100000e0028` | **`0x160`, `0x6000`, `0`, `0x4000`** |

v10 曾大范围盲扫零 u16（误伤合法数据）。v15 改为**只改块真正指向的表、只改块声明的条目数**（`nIB = block+0x88 = 4`）：

- blit 修 3 槽（`0x160`/`0x6000`/`0x4000` → 0）
- comp 修 1 槽（`0x4000` → 0）

结果：`status=0`，但 **oracle delta=1，target 仍 `0x11111111`**。

→ **精确 ridfix 也不足以让 Metal AGXCL 块干净执行。Metal 块重放路线维持否定。**

---

## 3. 干净执行原语：type 1 SignalEvent（成立，但不占槽）

### 3.1 配方（Session 8/9 已验证，本轮复用）
```
shA: {u32 op=3, u32 size=0x18, u32 eventPort, pad, u64 value}
shB: {+8 count=1, +0xc ctrl=0xc0000001, +0x10 start=0, +0x14 end=0x18}
rec: {u32 ridA, u32 ridB}
sel 25: sIn={qid,0,1,0x40}
```
`eventPort = *(uint32_t*)((char*)ev + 8)`，`ev` 为 `MTLSharedEvent`。

### 3.2 `signal_steal` 真机结果（`signal_steal.log`）

| 阶段 | 结果 |
|---|---|
| P1 控制（1 连接） | `status=0`、**signaled=1**、value=4242、recovery 967→967 **delta=0** |
| P2 63 连接 | **status0=63、signaled=63**、recovery 967→967 **delta=0** |
| P2 thief（第 64） | `status=0`、**signaled=1**、value=646464、**delta=0** |
| P2 victim-after | `status=0`、**signaled=1**、value=777777 |
| 全程 | recovery 967→967，**总 delta=0** |

**这是首次实现"裸连接上 GPU 命令真正执行且零故障"**，且成功与否可直接从用户态 `signaledValue` 观测，不依赖 syslog / KRW / fault 计数。

### 3.3 但必须如实修正解读：它不占 context 槽

反汇编 `AGXBlockFence::prepare`（`0x84e9ac4`，全函数 `0x84e9ac4..0x84e9f60`）：**所有 `bl` 目标中不含 `pool_alloc`（`0x8507d38`）**，只调 `0x859fccc`/`0x859fd0c`（锁）。

→ 与 Session 3 的结论一致：**SignalEvent 走 `AGXBlockFence`，全程不调用 `pool_alloc`**。
→ 因此"63/63 干净完成、零重启"**不是"干净占槽"**，而是**根本没占槽**。不能据此声称偷槽发生。

**这条必须写清楚，避免把工具突破误报成机制突破。**

---

## 4. ★ 新路径：`AGXChannel` 独立占槽函数（本轮最有价值）

枚举 `pool_alloc`（`0x8507d38`）的全部 6 个调用点：

| caller | 上下文 |
|---|---|
| `0x84cc450` | 命令描述符 prepare（`w2 = [x19+0x984]`） |
| `0x84f2cac` | AGXCL prepare（`w2 = [x19+0x62c]`） |
| **`0x856fbe8`** | **独立占槽，`w2 = 0x80` 固定，不读命令块** |
| `0x8578074` | prepare（`w2 = [x19+0x41c]`） |
| `0x8583514` | prepare（`w2 = [x19+0x420]`） |
| `0x858f1b8` | prepare（`w2 = [x19+0xe40]`） |

### 4.1 `0x856fb94` 完整语义（极小、自包含）

```
0x856fb98: cbz x1, -> return 0            ; 无参数直接返回
0x856fb9c: ldr w8, [x0, #0x4c]            ; 读 obj+0x4c（已分配的 ctx）
0x856fba0: cmn w8, #1
0x856fba4: b.eq 0x856fbb0                 ; 仅当 == -1（未分配）才继续
0x856fba8: mov w0, #0 ; ret               ; 已分配 -> 直接返回 0

0x856fbb0: pacibsp
0x856fbc4: ldr x19, [x0, #0x10]           ; device
0x856fbcc: mov x0, x1
0x856fbd0: bl 0x85a0fbc                   ; 解引用参数对象
0x856fbd8: add x8, x19, #0x13, lsl #12
0x856fbdc: add x0, x8, #0x838             ; pool = device+0x13838
0x856fbe0: add x3, sp, #8
0x856fbe4: mov w2, #0x80                  ; 固定 limit，不来自命令块
0x856fbe8: bl 0x8507d38                   ; pool_alloc
0x856fbec: str w0, [x20, #0x4c]            ; 写回 ctx
0x856fbf0: cmn w0, #1 ; cset w0, ne        ; 返回是否成功
```

**关键性质：占槽与命令块内容完全解耦。** 这正是"占槽但不执行脏命令"所需。

### 4.2 归属：`AGXChannel` 家族
vtable 命中两处：`0x7f30370`、`0x7f30538`，邻近槽位指向 `0x8572c74`/`0x856e368`/`0x856feac` 等。同族类名（`__cstring`）：

```
AGXChannel / AGX3DChannel / AGXCLChannel / AGXTAChannel
AGX3DChannelSKSMG18P / AGXCLChannelSKSMG18P / AGXTAChannelSKSMG18P
```

`obj+0x4c` 即 channel 的 ctx 字段（区别于命令描述符的 `+0x154`）。

### 4.3 下一步（尚未验证）
需要找到**用户态可达的 channel 创建/绑定入口**，使 `0x856fb94` 被调用而不下发任何 Metal 命令块。候选：
- `sel 6`（create queue）之外是否存在 channel 相关 selector
- `queue+0x548` 子 GART 选择（Session 11 已证 opcode 9 可控写 `{0,1,3,7}`）是否连带触发 channel 分配
- `AGXChannel` 的 `vt` 调用链上游

若打通，则可实现：**63 个 channel 干净占槽（无 GPU fault、无重启）→ 第 64 个偷槽 → GMMU/TLB 状态完整保留**，这正是 stale 翻译假说所需的前置条件，且彻底绕开"必须让 Metal 块干净执行"这个已证否的前提。

---

## 5. unmap_race 三变体（方向 ③，真机）

`unmap_race` 探针（A/B/C 三变体，编译期 `-DUNMAP_MODE_CHAR` 选择）：

| 变体 | 设计 | 结果 |
|---|---|---|
| A | 偷槽**前** unmap（对照） | `sel 9 kr=0`，耗时 **0.072ms** |
| B | 63 占槽 + thief 偷槽**后** unmap | 64 次 restart；`sel 9 kr=0` 耗时 **0.076ms**；`PHYS_JUDGE hits=0/64` |
| C | unmap 与 thief 提交**并发** | 64 次 restart；`ORDER: unmap_start − thief_submit = −1.067ms`（unmap 先）；`hits=0/64` |

**观察**：`sel 9` 仅 0.07ms 返回，远快于一次真实 UAT unmap 往返 → 强烈提示 **unmap 是入队延迟提交**（AGX 侧存在 `AGXUAT::queueUnmap`，assertion 串 `0xfffffe0007137b57`）。因此"并发窗口"不能靠 `sel 9` 的返回时刻对齐，必须找到 commit 点（`commitUnmaps` → ep8/ep9）。

三变体均无 panic，设备保持 `24A437`。

---

## 6. 本轮已否定 / 已修正清单

| 项 | 状态 |
|---|---|
| 精确 ridfix 让 Metal 块干净执行 | **否定**（oracle delta=1） |
| v15 报告的 "fault=0" | **假阴性**（USB 断开导致 syslog 空，已由 oracle 推翻） |
| SPTM UAT 直方图用户态可读 | **当前否定**（`GPU Stats` / `Context Switch Latencies` 直读 null） |
| SignalEvent 可作"干净占槽" | **否定**（`AGXBlockFence` prepare 不调 `pool_alloc`） |
| SignalEvent 可作"干净可执行 GPU 原语" | **成立**（63/63 signaled，零重启） |
| `recoveryCount` 差值作 fault oracle | **成立**（严格 1:1，不依赖 syslog） |
| `sel 9` 返回时刻代表 unmap 完成 | **否定**（0.07ms，入队延迟） |

---

## 7. 复现要点

```objc
// 用户态 GPU fault oracle
static uint64_t readRecoveryCount(void) {
    io_service_t acc = IOServiceGetMatchingService(kIOMainPortDefault,
                          IOServiceMatching("AGXAcceleratorG18P"));
    CFTypeRef v = IORegistryEntryCreateCFProperty(acc,
                      CFSTR("PerformanceStatistics"), kCFAllocatorDefault, 0);
    NSDictionary* d = (__bridge_transfer NSDictionary*)v;
    return [d[@"recoveryCount"] unsignedLongLongValue];
}
// 取提交前后差值；delta>0 => GPU 重启
```

```python
# 判断某 prepare 是否占槽：列出函数内全部 bl 目标，检查是否含 pool_alloc
POOL_ALLOC = 0xfffffe0008507d38
# AGXBlockFence prepare 0x84e9ac4..0x84e9f60 -> 不含
# AGXChannel 独立占槽 0x856fb94..0x856fc08   -> 含（0x856fbe8）
```

探针：`research/sptm_probes_2026-12-29/{signal_steal,gpu_stats,unmap_race,sc_fullflat}`
证据：`docs/evidence/2026-12-29/{signal_steal.log,gpu_stats.log,sc_fullflat_v16_fault_oracle.log,unmap_race_{A,B,C}.log}`

---

## 8. 与 Session 15 机制链的衔接

Session 15 已离线坐实：偷槽路径 `ep11 REMOVE_CTX_ID` → `ep10 SET_CTX_ID` **零 GMMU TLB 失效**，且 `perform_gmmu_tlbi_if_needed` 的存在证明 TLB 命中不重验 SAPT（权限绕过面）。

本轮把"缺一个能真正执行的 GPU 访问"这个缺口**拆成两半并各自推进**：
- **观测半**：`recoveryCount` oracle + `signaledValue` 直接观测 → 已解决（不再需要 syslog）
- **占槽半**：`AGXChannel` 独立占槽路径 → 已定位，待找用户态入口

一旦占槽半打通，Session 15 的机制链即可在**保留 GMMU/TLB 状态**的前提下真机验证，而不是像 O1 那样被 63 次全局 GPU 重启破坏现场。