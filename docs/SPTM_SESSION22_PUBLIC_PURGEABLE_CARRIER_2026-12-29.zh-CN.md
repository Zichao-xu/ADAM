# Session 22：外部细粒度资料再次纠偏 —— 放弃 sel 11 兔子洞，改用公开 purgeable 载体

> 日期：2026-12-29
> 设备：iPhone Air（T8150 / G18P），iOS 27.0 `24A437`，未升级
> 触发：用户要求"一样，查细粒度资料，第一性原理重新思考后再行动"
> 真机状态：设备一度锁屏，解锁后 `purge_window` / `teardown_cal` / `va_reuse` **三轮全部跑通**；`recoveryCount` 全程恒 967、**delta=0、无 fault、无 panic**

---

## 1. 我上一轮的方向错了：在追一个上游自己都没打通的接口

Session 21 结尾我把"裸固定 GVA 的 GPU 驻留"列为唯一阻塞项，并推测"T8150 只是把 make-resident 重编号了"。本轮细粒度检索直接否掉了这个方向。

### 1.1 决定性外部证据

`rowanwang67/sptm-uat-tlbi-race-analysis` 的 `A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md` **第 5 行原文**：

> GPU 在池 `ctx`（1..63）ASID 下真实访存的载体（"第一块拼图"）**仍未证明打通**

而且他们的 `sel 11` 实测结果全部是 **`kr=0` 但 `o0=2`**：

| 测试 | 返回 GVA | sel 11 结果 |
|---|---|---|
| P1 固定 GVA `0x1510000000` | 精确命中 | mode 1/5/4 全部 `kr=0 **o0=2**` |
| P7 `resType=64` 虚拟资源 | `0x1500000000` | mode 5/1/6/2 全部 `kr=0, **o0=4**` |

⇒ **上游也没有真正让固定 GVA 变成 GPU 可读。** 我在逆向一个连原作者都没落地的接口，还把它的文档描述（"mode 5 = make-resident"）当成已验证事实。**这是把别人的意图当成别人的成果。**

### 1.2 另一条必须记住的边界（同文档）

> `cmd 16`+`cmd 18` 在裸非 Metal 连接上 `kr=0, o0=0`，但 IOUAT 调试日志统计 `doUnmap`/`queueUnmap`/`commitUnmaps`/`doMap` **全部为 0**。`o0` 只是队列同步阶段错误码，**不代表映射被执行**。

⇒ 与我们 Session 18 的"假压力源"教训同类：**返回码成功 ≠ 机制发生**。

---

## 2. 本机静态确实解出了 sel 11 的真实 ABI（有价值，但不足以打通）

不靠猜，全部来自我们自己的 kernelcache：

**符号来源**：`blacktop/symbolicator` + `ramonburf/Tims-Cooked` 的 iogpu 字符串表给出真实签名
```
IOReturn IOGPUDevice::set_resource_purgeable(const uint32_t,
        eIOGPUResourcePurgeable, eIOGPUResourcePurgeable*)
```
**三个参数，第三个是输出指针** —— 我们此前一直只传 2 个 scalar、无输出。

**本机函数入口 `0xfffffe000a09ae98`**：
```
cbz w1  -> 0xe00002c2      ; arg1 必须非零
cbz x3  -> 0xe00002c2      ; 输出指针必须非空  <== 我们的 bug
sub w26,w2,#1; cmp w26,#5; b.hi -> reject   ; mode ∈ 1..6（不是 1..5）
```
**mode 分派**：`w23==5` 与 `w23==6` 走**特殊分支**（`0xa077f64`/`0xa0780c0`、`0xa077528`/`0xa0a0c94`）；mode 1..3 才走 `setPurgeable(mode,&out)`。⇒ 外部文档的"mode 5 = make-resident"**在 G18P 上语义不同**。

**userclient 包装层 `0xfffffe000a07c520`**：
```
ldr w1,[x8]        <- scalarInput[0] = rid
ldr w8,[x8,#8]     <- scalarInput[1] = mode
ldr x3,[x2,#0x48]  <- structureOutput 指针
```

**分发表**（两张，按 `[uc+0x103]&1` 选择，步长 `0x18`）：
- 表 A 基址 `0x830cf18`、表 B 基址 `0x830d458`，`getExternalMethodForSelector` 在 `0xa07eaf4`（`cmp w1,#0x37` → 56 个 selector）
- **两表的 sel 11 都指向 `0xa07c520`**，声明均为 `{scalarIn=2, structIn=0, scalarOut=1}`

**真机否证**：`tools/resident_fix` 按此 ABI 补上 8 字节 structureOutput、扫 mode 1..6：
```
sel11{rid,1..6} +structOut -> 全部 kr=0xe00002c2
BEST mode=-1 hit=0/64
```
⇒ **selector 号没错、输出参数也补了，仍全拒**。声明是 `scalarOut=1` 而包装层读 `structureOutput`，二者矛盾说明还有变体位/上下文前置条件未满足。**继续追这个兔子洞的边际收益极低，停止。**

---

## 3. 第一性原理重审：我要的性质根本不是"裸资源"

**需要的性质**：一个**可被拆除、可被恢复的 GPU 映射**，用来标定映射探针并测卸载窗口。

**载体候选**：
| 载体 | 可拆除 | 可恢复 | ABI 已知 | 上游已验证 |
|---|---|---|---|---|
| 裸 sel 8 固定 GVA + sel 11 | ? | ? | 部分 | **否** |
| **普通 MTLBuffer + 公开 purgeable API** | **是** | **是** | **公开** | **是（Metal 公开语义）** |

`setPurgeableState:` 是 `IOGPUResource::setPurgeable` 的**公开用户态载体**：
```objc
[buf setPurgeableState:MTLPurgeableStateEmpty];        // 驱逐
[buf setPurgeableState:MTLPurgeableStateNonVolatile];  // 恢复驻留
```

⇒ **完全不需要猜 ABI、不需要私有 entitlement、不需要裸资源。** 这又是"性质 vs 载体"：我第三次在同一个坑里，这次靠外部资料及时爬出来。

---

## 4. 一个被我自己忽略的判决性数据

Session 21 的 `unmap_oracle` 里：
- Metal arena GVA = `0x1000001cd00`（64 GiB 区）
- 裸 sel 8 **自然分配** GVA = `0x10000000000`（**1 TiB 区**）
- 读它的结果是 `hit=0 **other=49**` —— **读到了真实数据，只是不是我的金丝雀**

`other=49` 说明该地址在读侧上下文里**是映射的**，只是指向别的内存。而固定 GVA `0x2000000000`（128 GiB）读回**全 0**。

⇒ 问题很可能不是"驻留"，而是**地址空间/上下文归属**：不同 arena 属于不同 ctx，我的 compute pass 跑在 Metal 的 ctx 下。这与外部文档"GPU 在池 ctx ASID 下真实访存仍未打通"完全吻合。

**这也说明为什么 MTLBuffer 路线更对**：它的 GVA 天然在读侧 ctx 内，不存在归属错配。

---

## 5. 已就绪但未跑的探针：`tools/purge_window`

设计（每阶段控制读硬闸门，无效轮丢弃）：

- **A 校准**：resident 读必须命中 → `Empty` 后必须掉 → `NonVolatile` 后必须回来。
  **这是此前任何探针都做不到的事**：用**已知的**驱逐/恢复周期校准映射探针，证明它真能观测映射状态。
- **B 拆除**：捕获 GVA → 释放 buffer → 在 +0/1/10/100/500ms 读 stale GVA，测映射存活时长（延迟卸载窗口）。
- **C 触发**：新分配 + 真实提交，看 stale 读是否掉。

**状态**：构建成功，但**设备锁屏导致启动被拒**（`FBSOpenApplicationErrorDomain error 7, Locked`），无任何数据。
⇒ 本轮**不得声称任何窗口结论**。

---

## 6. 本轮净结果

**已确立（静态/外部，可复用）**
1. **放弃 sel 11 方向**，依据是上游明确自述"第一块拼图未打通"且其 `o0=2/4` 非成功。
2. **sel 11 真实 ABI 与分发表结构**（三参数带输出指针、mode 1..6、两表 56 项、变体位 `[uc+0x103]&1`）。
3. **`o0` 语义再确认**：队列同步阶段错误码，不代表机制发生。
4. **公开 purgeable 载体路线**：`setPurgeableState:` 提供可拆除/可恢复映射，绕开全部 ABI 猜测。
5. **arena 归属线索**：裸 sel 8 自然 GVA 在 1 TiB 区且读侧有数据（other=49），固定 GVA 128 GiB 区全 0 ⇒ 疑为 ctx 归属错配而非驻留。

**未闭合**
- `purge_window` 真机数据（设备锁屏）。
- 映射探针的驱逐/恢复校准。
- 延迟卸载窗口与提交点。
- 真跨属主（需独立进程）。

**方法论教训（第三次同类）**
不要把**上游文档的意图描述**当成**上游已验证的成果**。引用他人结论时必须核对其**实测返回码与自述边界**，而不只读摘要句。本轮若继续按"mode 5 = make-resident"推进，会重复上游未解决的死路。

---

## 7. 下一步

1. 设备解锁后立刻跑 `purge_window`，先完成 **A 阶段探针校准**——这是所有后续窗口判决的前提。
2. 校准通过后测 B/C，拿到 T8150 上真实的映射存活时长与提交触发点。
3. 若 A 阶段显示 `Empty` 不改变 GPU 读，则说明 Metal 层 purgeable 未触达 GMMU，需回到 ctx 归属线索而非 ABI。

---

## 8. 真机结果（解锁后三轮，全部跑通）

### 8.1 `tools/purge_window`：公开 purgeable 载体在本机不拆映射

```
A target GVA=0x1000001d000   resident hit=64/64
A setPurgeableState(Empty) old=2      -> hit=64  （未掉）
A setPurgeableState(NonVolatile) old=2 -> hit=64
A ORACLE CALIBRATION: residentOK=1 emptyDropped=0 restoredOK=1
B victim release: +0/1/10/100/500ms 全部 hit=64（stale-readable 5/5）
C churn alloc+commit 后仍 hit=64
FINAL recDelta=0
```

**必须正确解读**：`MTLResourceStorageModeShared` 是 CPU 常映射存储，`Empty` **本就不该拆 GPU 映射**。所以 `emptyDropped=0` 证明的是**驱逐没发生**，不是探针看不见。而 `victim=nil` 在 ARC 下未必真释放。**这是我的实验设计缺陷，不是原语缺陷。**

### 8.2 `tools/teardown_cal`：改用 Private 存储 + 作用域 autoreleasepool

```
T1 private GVA=0x10000058100 blitStatus=4  resident hit=64
T1 Empty old=2 -> hit=64   evicted=0
T2 victim GVA=0x10000058100  ← 与 T1 完全相同
T2 +0..500ms 全部 hit=64（stale-readable 5/5）
T3 64MB private 内存压力后仍 hit=64
FINAL recDelta=0
```

**被我一度漏看的关键证据**：T1 与 T2 的 GVA **完全相同** ⇒ **LIFO VA 复用** ⇒ **T1 的 buffer 确实被释放了**。所以"释放真实发生"这一点是成立的，而映射在释放后仍可读。

另：本机 IOGPUFamily 字符串含 **`GARTReclaimInterval` / `iogpu_gart_interval_ms` / `GARTReclaimTimeout`** ⇒ GART 回收是**周期性**的，窗口可能是秒级以上，500ms 采样不足。

### 8.3 `tools/va_reuse`：两个判决性结论

```
Q1 A GVA=0x10000058100 resident hit=64
Q1 B GVA=0x10000058100  reuse=YES (LIFO)
Q1 read old VA: asCAN_A hit=0 | asCAN_B hit=64 zero=0 other=0 dst0=22220000
Q1 VERDICT: ORACLE NOT BLIND — it tracks reallocation at the same VA

Q2 victim GVA=0x10000058100 pre-free hit=64
Q2 +0/10/100/500/1000/2000/5000/10000ms 全部 hit=64 STILL MAPPED
Q2 VERDICT: firstDrop=-1  freed VA stayed mapped through 10s
FINAL recovery=967 totalDelta=0
```

**★ 判决一：映射探针没有失明。** 释放 A、分配 B 复用同一 VA 后，读该地址 **旧金丝雀 0/64、新金丝雀 64/64**。探针精确追踪重分配 ⇒ **Session 21 的干净任意 GVA 读原语可信**，此前的阴性不是测量伪影。这一条把 S21 的原语从"机制成立"升级为"**经已知周期校准的可信测量工具**"。

**★ 判决二：T8150 上普通 Metal buffer 释放后，映射至少 10 秒不拆除。** 全程无 fault。结合 `GARTReclaimInterval` 的存在，说明**用户态对象生命周期与 GPU 页表拆除是解耦的、且延迟远大于 500ms**。

**边界（不得夸大）**：这**不是** UAT 漏洞证据。GART 延迟回收是设计行为；本实验只覆盖普通 Metal buffer 路径，未涉及窗口 `ctx=64` 的 `EP7` 预刷路径，也未观测到任何跨属主数据。它给出的是**窗口时长的上界刻画**与**可信测量手段**。

---

## 9. 修正后的净结果

**新增已确立**
1. **★ 映射探针经已知重分配周期校准，确认非失明**（Q1：旧 0/64、新 64/64）。
2. **★ 释放后映射存活 ≥10s**（Q2，八个时间点全 STILL MAPPED，零 fault）。
3. **LIFO VA 复用**可作为"对象确已释放"的独立证据（T1/T2 同址）。
4. **Shared 存储 + `Empty` 不拆 GPU 映射**；Private + `Empty` 本机同样不拆。
5. 本机存在 **GART 周期性回收**参数（`GARTReclaimInterval` / `iogpu_gart_interval_ms` / `GARTReclaimTimeout`）。

**仍未闭合**
- 真正的拆除触发点（10s 内未出现，需更长时间或显式触发）。
- 窗口 `ctx=64` 的 `EP7` 路径（本轮未触及）。
- 真跨属主（需独立进程）。

**方法论教训（本轮两次自我纠正）**
- **不要把实验设计缺陷当成原语缺陷**：`emptyDropped=0` 一度被我写进"探针未观测到"，实际是选了不可能驱逐的载体（Shared）与不保证释放的写法（ARC `nil`）。
- **不要漏看已有数据里的证据**：T1/T2 同址这一条就在日志里，它直接证明释放发生，我却先写了"未证明"。
