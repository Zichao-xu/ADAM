# Session 17：AGX external method 表完整解出 —— "干净占槽"路线被私有 entitlement 封死（判决性负面结果）

- 日期：2026-12-29
- 设备：iPhone Air（T8150），iOS 27 / 24A437，全程未升级、无 panic
- 分析对象：`kernelcache.iphone18,4-24A437.macho` 内 `com.apple.AGXG18P`
- 结论性质：**负面判决**。Session 16 提出的"占槽但不执行脏命令"方向，本轮查明其用户态入口存在但被权限门封闭。

---

## 1. 本轮最重要的工具成果：AGX external method 分发表完整解出

Session 16 定位到独立占槽函数 `0xfffffe000856fb94`，但不知道用户态入口。本轮把它一路追到了 selector。

### 1.1 分发表定位

`0xfffffe0008508a54` 是 `getExternalMethodForSelector` 实现：

```
fffffe0008508a54: bti c
fffffe0008508a58: str x0, [x1]
fffffe0008508a5c: sub w8, w2, #0x100      ; selector 基址 0x100
fffffe0008508a60: cmp w8, #0x12           ; 共 0x13 = 19 项
fffffe0008508a64: b.hi  ...               ; 越界则退回父类
fffffe0008508a68: mov w9, #0x30           ; 每项步长 0x30
fffffe0008508a6c: adrp x10, #0xfffffe0007f24000
fffffe0008508a70: add  x10, x10, #0x938   ; 表基址 0xfffffe0007f24938
fffffe0008508a74: umull x9, w8, w9
fffffe0008508a8c: ldr x9, [x8, #8]        ; handler 在项内 +8
fffffe0008508a90: cbz x9, ...             ; 为 0 则不支持
```

**表项结构（0x30 字节）**：`{+0: 0, +8: handler(PAC 签名), +0x10: 0, +0x18: scalar 输入个数, +0x20: 结构输入大小, +0x28: 结构输出大小}`。

注意 handler 带 PAC 签名，必须用 PAC-aware 读取（`vd.ptr`）解，直接按 u64 读会得到 `0x8060...` 之类的错误高位。本轮曾因此误判两次，已修正。

### 1.2 完整表（selector 256–274）

| sel | handler | scalar 数 | 结构入 | 结构出 | entitlement 门 |
|---|---|---|---|---|---|
| 256 | `0x8509de0` | 3 | 0x98 | 0 | 无 |
| 257 | `0x8509dac` | 3 | 0xa0 | 0 | 无 |
| 258 | `0x8509d78` | 3 | 0x1c8 | 0 | 无 |
| 259 | `0x8509d44` | 3 | 0x20 | 0 | 无 |
| 260 | `0x8509d10` | 3 | 0x10 | 0 | 无 |
| 261 | `0x85094d4` | 3 | 0x48 | 0x48 | **performance-spi**（见 §2.5） |
| 262 | `0x85094a0` | 3 | 0x8 | 0 | 无 |
| 263 | — | — | — | — | 空项 |
| 264 | — | — | — | — | 空项 |
| **265** | **`0x8508ff0`** | 3 | 0x8 | 0x8 | **performance-spi** |
| 266 | `0x8508fbc` | 3 | 0x10 | 0 | **performance-spi** |
| 267 | `0x8508fac` | 3 | 0x10 | 0x10 | 无（但是桩） |
| 268 | `0x8508f9c` | 3 | 0 | 0x10 | 无（但是桩） |
| 269 | `0x8508b54` | 3 | 0x8 | 0x8 | **performance-spi** |
| 270 | — | — | — | — | 空项 |
| 271 | `0x8508b20` | 3 | 0x20 | 0 | **performance-spi** |
| 272 | `0x8508aec` | 3 | 0 | 0x8 | **performance-spi** |
| 273 | — | — | — | — | 空项 |
| 274 | `0x8508ab8` | 3 | 0x1b0 | 0 | **performance-spi** |

---

## 2. 判决：唯一"干净占槽"入口 = selector 265，被私有 entitlement 封死

### 2.1 归属链完整闭合

Session 16 只确定 `0x856fb94` 属 `AGXPerfCtrSampler` 家族。本轮把整条链走通：

1. **`0x856fb94`（PerfCtrSampler vt+0xb0）**：`x1` 非空且 `obj+0x4c == -1` 时，取 `obj+0x10` 作 device，调 `pool_alloc(device+0x13838, arg, 0x80, &out)`，结果写回 `obj+0x4c`。**完全不读命令块**——确认是"干净占槽"。
2. **`0x84d03dc`（AGXAccelerator vt+0x938，vtable 基址 `0x7f294c0`）**：持锁后遍历 `accel+0x3a0` 起的 sampler 链表（`+0x208` 为 next），对每个 sampler 调 `vt+0xb0`，即上面的占槽函数。这是"批量给所有 sampler 占槽"的 enable 路径。
3. **`0x8508ff0`（= selector 265）**：写 `accel+0x3a0`，即挂入/摘除 sampler。`w22 = byte1`（enable 布尔），`csel x8, x21, xzr, ne` 后 `str x8, [x20, #0x3a0]`。
4. sampler 实例本身在加速器初始化时创建（`0x84f4c6c`：工厂对象 `vt+0x98` 创建，随后 `0x2400` 大小分配），存于 `accel+0x3a0`。

**所以用户态触发路径是：sel 265 挂 sampler → enable 路径遍历链表 → 每个 sampler 调 `0x856fb94` 占槽，全程不下发渲染命令。** 这正是 Session 16 设想的原语。

### 2.2 但权限门封闭了它

`0x8508ff0` 开头即检查：

```
fffffe000850902c: adrp x1, #0xfffffe0007135000
fffffe0008509030: add  x1, x1, #0xbdb      ; "com.apple.private.agx.performance-spi"
fffffe0008509034: mov  x0, x21
fffffe0008509038: bl   #0xfffffe000859ff2c ; entitlement 查询
fffffe0008509040: cbz  w0, ...             ; 失败 → 返回错误
```

门实现 `0xfffffe000a099668` 是标准 entitlement 查询（取 client task 的 entitlements 字典后按名查）。**这是私有权限，普通开发者签名无法获得。**

我们探针的签名 entitlements 仅含 `application-identifier` / `team-identifier` / `get-task-allow` / `keychain-access-groups`，**不含该权限**。

### 2.3 权限边界是系统性的，不是单点

逐一扫全部 handler 的门控后发现：**所有 PerfCtrSampler 相关 method（265 / 266 / 269 / 271 / 272 / 274）无一例外都要 `com.apple.private.agx.performance-spi`**。这不是漏了一个口子，而是 Apple 把整个性能采样子系统统一置于私有权限之后。

无门控的 267 / 268 经反汇编确认是**桩函数**，直接 `mov w0, #0xe00002c7; ret`（unsupported），没有实际功能。

### 2.4 入参语义（备查，若将来有权限）

sel 265 结构入 8 字节：`{byte0 = op, byte1 = enable/param}`，`op ∈ {0,1,2,3}`；`op == 1` 时要求 `byte1 - 1 < 3`（即 1..3，对应 3D / CL / TA 三类 sampler）。另有 `accel+0x1bc` 的一次性标志位检查（`tbnz` 已置位则拒绝）。

### 2.5 补判决：sel 261 同样被门控（调用图可达性分析）

为确认"是否还有别的占槽入口"，本轮做了**带间接边的调用图可达性分析**：

- 函数边界取 `bti c`（不是 `pacibsp`，后者比真实入口晚 4 字节——曾因取错导致 vtable 匹配全空，已修正）；
- 直接边取 `bl`/`b` 立即数目标；
- **间接边**：`blraa`/`braa` 前回溯 `ldr x8,[x16,#OFF]!` 或 `add x16,x16,#OFF` 取槽偏移，再对全部 245 个 vptr 基址（由 `adrp+add+add #0x10` 模式识别）解析该偏移上的函数，作过近似合并。

结果（起点为各 handler，终点 `pool_alloc`）：

| sel | 可达 pool_alloc | 深度 |
|---|---|---|
| 256 / 257 / 258 / 259 / 260 / 262 | 否 | — |
| **261** | **是** | 2 |
| **265** | **是** | 3 |

sel 265 可达，与手工追踪一致，**验证了该分析方法有效**。

sel 261 的路径为 `0x85094d4 → 0x8578000 → pool_alloc`。`0x8578000` 写回 `+0x154`（命令描述符 ctx 槽），`w2` 取自 `obj+0x41c`，属**命令 prepare 路径**，本身不是干净占槽。

**更关键的是：sel 261 也有权限门。** 初次门控扫描只查了每个 handler 的前 80 条指令，漏掉了它中段的检查。改为全函数范围扫描后发现，`0x8509674` 与 `0x85096d4` 两处均引用 `com.apple.private.agx.performance-spi`。

**因此最终判决：所有能到达占槽的 external method（261 / 265 / 266 / 269 / 271 / 272 / 274）无一例外被同一私有 entitlement 封闭；无门控的 256–260 / 262 均不可达占槽，267 / 268 是 unsupported 桩。**

---

## 3. 六个占槽点的完整可达性判决

重新枚举 `pool_alloc`（`0x8507d38`）的全部 caller 并逐个核实写字段：

| caller | 所属函数 | vtable 项 | 写回字段 | 性质 |
|---|---|---|---|---|
| `0x84cc450` | `0x84cc1f8` | `0x7f322c8` | `+0x154` | 命令描述符占槽，`w2` 取自 `obj+0x984`（命令类型） |
| `0x84f2cac` | `0x84f2a60` | `0x7f23990` | — | 初始化路径 |
| **`0x856fbe8`** | **`0x856fb94`** | `0x7f30370` / `0x7f30538` | **`+0x4c`** | **唯一不读命令块；但入口需私有权限** |
| `0x8578074` | `0x8578000` | `0x7f30a48` | — | sampler 相关 |
| `0x8583514` | `0x8583430` | `0x7f31840` | `+0x154` | 命令占槽，`w2` 取自 `obj+0x420` |
| `0x858f1b8` | `0x858ef00` | `0x7f320c8` | `+0x12a4` | 提交路径占槽，`w2` 取自 `obj+0xe40` |

**判决：六个占槽点中，五个位于命令 / 提交 / 初始化路径（占槽必然伴随命令执行或不可由用户态单独触发），唯一"干净占槽"的 `0x856fb94` 其用户态入口被私有 entitlement 封闭。**

`pool_alloc` 签名已核实为 `pool_alloc(pool, obj, type, out)`：读 `obj+0x230` 作已有槽索引（`-1` 则新分配），`type == 0x80` 走特殊分支，否则按 type 索引池内数组并增引用计数。

---

## 4. 对主线的意义

Session 16 把"干净占槽"列为最有价值方向。本轮的结论是：**该方向在纯用户态、普通签名条件下不可达**。这是一个明确的负面判决，排除了一整条路线，避免后续继续投入。

结合此前结果，当前对"63 干净占槽 + 第 64 偷槽"的约束是：

- 占槽必须经命令 / 提交路径 → 必然执行命令内容；
- 已验证可干净执行的命令只有 type 1 SignalEvent，但它经 `AGXBlockFence::prepare`（`0x84e9ac4`）**不占槽**（Session 16 已反汇编确认）；
- 占槽的命令（Metal AGXCL 块重放）则每次 fault（Session 16 用 `recoveryCount` oracle 判决，v16 实测 delta=1）。

**即"占槽"与"干净"这两个条件，在目前已知路径上互斥。** 这是主线的核心矛盾，本轮把它的边界钉死了。

---

## 5. 仍然开放的方向

1. **无门控的 sel 256–262 已排除**：本轮调用图分析确认它们均不可达 `pool_alloc`（261 可达但有门控）。这条方向已关闭，不必再查。
2. **commitUnmaps 对齐**：Session 16 确认 `sel 9` 仅 0.07ms 返回（unmap 入队延迟提交），并发窗口须对齐 `AGXUAT::queueUnmap` → `commitUnmaps` → ep8/ep9 的真实 commit 点，而非 sel9 返回时刻。这条与占槽无关，是独立的竞态观测方向，**目前最值得推进**。
3. **接受"占槽必带命令"的前提**，转而寻找**能占槽且命令内容本身无害**的组合（而非要求命令完全不执行）。

---

## 6. 资产与方法学备注

- 本轮纯离线反汇编，未新增真机探针，设备状态未变（24A437，无 panic，无 KRW）。
- **方法学教训（三处，均已在结论中修正）**：
  1. 解 kernelcache 内的函数指针表必须用 **PAC-aware 读取**。本轮曾因直接按 u64 解而两次误判 handler 地址（得到 `0x8060...` / `0xfffffe5d...` 之类），差点误判整张表为空。已确认 `vd.ptr` 是正确读法。
  2. 建调用图时函数入口须取 **`bti c`**，不是 `pacibsp`（后者晚 4 字节）。取错会导致与 vtable 项完全匹配不上，一度得出"六个占槽函数都不在 vtable 中"的错误结论。
  3. 门控扫描必须覆盖**整个函数体**，不能只看开头若干条指令。sel 261 的 entitlement 检查在中段，只扫前 80 条会漏判为"无门控"，从而错误地把它当成开放入口。
- **另一处修正**：Session 16 曾把 `0x856fb94` 归给 `AGXChannel` 家族，本轮确认实为 `AGXPerfCtrSampler`（Gen11 / Gen15 派生），并进一步查明其用户态入口与权限门。归属错误已在 Session 16 报告中修正过，此处再次确认。
- **可复用工具**：本轮的"带间接边调用图可达性分析"已落盘为 `tools/reach.py`，用 sel 265 交叉验证有效，可用于后续任意"用户态 selector → 内核目标函数"的可达性判定。用法：
  ```
  python3 tools/reach.py com.apple.AGXG18P 0x8507d38 --ext-table 0x7f24938
  ```
  **已知局限**：间接边对全部 245 个 vptr 基址做过近似合并，因此报出的路径可能包含实际不会发生的中间跳（例如 sel 265 报经 `0x859d824`，而手工追踪的真实路径是经 sampler 链表遍历）。**结论"可达/不可达"可信，具体路径需手工复核**。此外 entitlement 扫描边界须取下一个 `bti c`，否则固定窗口会越界读到相邻函数造成误报（已修正）。