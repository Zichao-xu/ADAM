# Session 23：第一性原理重构 —— 从"死映射活多久"转向"同 VA 重映射的翻译一致性"

> 日期：2026-12-29
> 设备：iPhone Air（T8150 / G18P），iOS 27.0 `24A437`，未升级
> 触发：用户再次要求"不移植具体、不移植思路，第一性原理重新思考"
> 真机状态：**本轮零真机数据**。20:43 后设备网络配对通道断开（`devicectl unavailable`，error 4016 powerAssertion），USB 未枚举。探针已构建签名完成，等设备回线即跑。

---

## 1. 对上一轮结论的第一性原理重审

Session 22 拿到了两个硬事实：
- 释放后映射存活 ≥10s（va_reuse Q2，八点全 STILL MAPPED）；
- 同 VA LIFO 重分配可被探针精确追踪（Q1 旧 0/64 新 64/64）。

我此前的表述把它们当成"窗口时长刻画"。**这是把测量结果当成了问题本身。** 重新问：

> 安全研究真正需要的性质是什么？

不是"死映射存活多久"（那是 GART 延迟回收的设计行为，S22 已如实标注非漏洞）。真正的性质是：

> **同一 GPU VA 被重映射到不同物理页时，在途/并发的读命令看到的是旧翻译、新翻译，还是一次 dispatch 内混合（撕裂）？**

这才是 UAT/TLBI 竞态的可观测本质——**翻译一致性跨重映射是否被破坏**。窗口时长只是它的一个参数。

## 2. 为什么这不是移植

上游（rowanwang67 等）的路线是：占池 ctx 槽 → 偷换 ctx 绑定 → 期待旧 workitem 用新属主翻译。其卡点（epoch token、第一块拼图未打通）全部在**"如何制造非法状态"**上。

本探针完全绕开"制造非法状态"：
- **载体全合法**：普通 MTLBuffer 的 free→realloc（LIFO 复用已被 Q1 证明）就是"同 VA 重映射"的天然合法发生器；
- **读原语已验证**：argbuf `.pointer` 槽任意 GVA 读（S21，256/256 零 fault，S22 校准非失明）；
- **观测目标是涌现性质**：如果 T8150 的 TLBI/重映射路径存在一致性缺口，合法载体的并发读写就该暴露它；如果全部一致，也是有价值的可信阴性（且这次阴性不再受驻留驱逐/ARC 释放污染——两个已知污染源都已在 S20/S22 排除）。

即：**不移植任何上游配方、selector、ABI、思路，只复用本机已实证的三条事实，问一个上游没问过的问题。**

## 3. 探针设计 `tools/remap_span`

复用 va_reuse 已验证基础设施（setupMetal/argRead/gvaOf/fillPriv 原样），新增三段：

- **S1 顺序重映射扫描**（K=40 轮）：每轮 Private buffer free→realloc 同 VA→blit 填新金丝雀→立即 64 线程 dispatch 读该 VA。分类：全新/全旧/**TORN（一次 dispatch 同时含新旧金丝雀 = 线程级 TLB 分歧）**/全零。每 10 轮控制读 + recoveryCount 硬闸门，污染即中止。
- **S2 并发撕裂**（R=200）：写线程在独立 MTLCommandQueue 上做 free→realloc→fill 紧循环；读侧在主队列对同一 VA 连发 800 次 dispatch。统计撕裂/单旧/单新/零。recoveryCount 非零即中止。
- **判决口径**：TORN>0 = 翻译一致性缺口直接观测（需复跑排除偶然）；全 coherent = 合法路径下重映射一致的可信阴性；staleAll>0 = 顺序路径也存在延迟翻译（与 Q2 的 ≥10s 窗口衔接）。

**硬约束不变**：纯用户态、无 KRW、无 entitlement 越权、全程 recoveryCount 闸门、设备保持 24A437。

## 4. 本轮状态与边界（诚实口径）

- 探针 `tools/remap_span/main.mm`（435 行）构建、签名、打包完成。
- **安装被拒**：`CoreDeviceError 4016`，设备 20:43 起 `unavailable`（网络配对断，USB 无枚举）。等待 45s/90s 两轮均未恢复。
- **本轮没有任何真机测量结果，不得声称任何一致性/撕裂结论。**
- 待设备回线（解锁+同网/插线）后：`./tools/run_probe.sh remap_span 150 remap_span remap_span.log`。

## 5. 下一步

1. 设备回线即跑 remap_span，先过 GATE 控制读。
2. S1 若全 coherent：加长 free→read 间隔（GPU 工作在中间）扫时序边界。
3. S2 若 TORN>0：复跑三轮确认可重复性，再静态对照 EP7/EP10 路径解释。
4. 无论结果，按纪律归档推送双分支。