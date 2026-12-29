# Session 20：消除两大测量污染，把"不可信阴性"升级为"可信阴性"

- 日期：2026-12-29 18:47–19:05 JST
- 设备：iPhone Air（iPhone18,4 / T8150），iOS 27.0 `24A437`
- 全程 `recoveryCount` 恒 **967**，delta=0，无 fault、无 panic、无 KRW、未升级
- 决策依据：用户明确"只要是第一性原理，不需要我来做选择" ⇒ 自主判定路线

---

## 1. 第一性原理定路线

**占槽是手段，跨属主竞态才是目标。** 在继续证明手段之前，必须先确认**测量本身可信**——否则无论手段成不成，结论都是废的。

审计自己的代码后发现两个**已知污染源，且从未被防护过**：

| 污染 | 证据 | 后果 |
|---|---|---|
| **驻留驱逐** | 全项目所有探针**零 `sel 11` 调用**；裸 GVA 读绕过 Metal 驻留追踪 | AGX 后台驱逐器数秒内卸载空闲固定 GVA → GPU 读变 0，CPU backing 完好 ⇒ 冒充"越权失败" |
| **GPU fault** | `tlb_oracle` / `unmap_race` 用 Metal AGXCL 块重放，Session 16 oracle 实测每次 delta=1 | 每次 fault 摧毁 GMMU/TLB 状态，竞态窗口无法保持 |

⇒ **此前 `PHYS_JUDGE hits=0/64` 属于"不可信阴性"**：既可能是真隔离，也可能是驱逐或 fault 造成的假象，二者无法区分。

**本轮任务：同时消除这两个污染，重测。**

---

## 2. 解法：用性质而非载体

- **保持驻留**：不必依赖 `sel 11`，**用普通 Metal buffer + 真实 Metal 提交**即可——Metal 自己追踪驻留。
- **干净施压**：用 Session 19 已验证的 **N 队列 × SignalEvent** 原语（512/512 干净、零重启），替代块重放。

### `tools/resident_race` 设计

- victim / dst 均为普通 `MTLBuffer`（`StorageModeShared`），victim 填 `0xAAAA0000|i`
- 真实 Metal compute kernel（`out[gid]=in[gid]`）做读回，**驻留由 Metal 保证**
- 32 个外部连接，各持自己的金丝雀 buffer（`0xB0000000|j*0x100`），各跑真实 Metal copy 保持活跃 + 每轮新建队列发干净 SignalEvent
- **每轮前置基线校验**：先读自己的 victim，全 N 项逐一比对；**基线不合格的轮次直接丢弃，绝不计为阴性**
- 分离统计 `crossOwnerHits` / `zeroReads` / `otherReads`，使"真隔离"与"驱逐假象"可区分

### 实测结果

```
WARMUP metalCopy=0 baselineValid=1 dst[0]=aaaa0000 dst[last]=aaaa03ff
external pressure conns=32 (each with own canary buffer)
RESULT validRounds=40/40 cleanSubmits=1280 badSubmits=0
RESULT crossOwnerHits=0 zeroReads=0 otherReads=0 pressureRecDelta=0
RESULT externalCanariesIntact=32/32
FINAL recovery=967 totalDelta=0
```

**关键读数解读**：

- **`validRounds=40/40`** —— 每一轮基线都有效，这是此前从未做到的
- **`zeroReads=0`** —— **没有任何一次读到 0**，证明驻留全程保持，驱逐污染被彻底消除
- **`cleanSubmits=1280, badSubmits=0, recDelta=0`** —— 施压全程干净，fault 污染被消除
- `crossOwnerHits=0` + `externalCanariesIntact=32/32` —— 双向都无串台

⇒ **这是一个可信的阴性结果。此前的假阴性嫌疑被排除：在 Metal 正规路径 + 干净队列施压下，跨属主隔离确实有效。**

这与之前"hits=0/64"数字相同，但**证据强度完全不同**——之前无法排除测量坏了，现在可以。

---

## 3. 顺带判决：`sel 11` 在 G18P 上不是 purgeable 接口

为对齐 `commitUnmaps`（Session 16 遗留方向），尝试上游给的杠杆"单发 `sel 11 {rid,5}` 引爆统一提交"。

### `tools/unmap_align`

```
sel8 kr=0 gva=0x10000000000 cpu=0x100f98000 rid=1
CPU alias wrote marker c1c1c1c1 c2c2c2c2
sel11 {rid,1} kr=0xe00002c2   (modes 1..5 全部同错)
round0 sel9 kr=0 lat=65.0us | sel11{5} kr=0xe00002c2
round1 sel9 kr=0xe00002c2   | sel11{5} kr=0xe00002c2
sel9  latency: min=4.0 max=109.0 avg=20.9us
```

`0xe00002c2` 是**参数计数/尺寸不匹配**，不是功能不支持。故不能直接断言不支持。

### `tools/sel11_abi`：穷举 ABI

10 个全新资源 × scalarCount 0..4 × structSize {0,8,0x10,0x18,0x20,0x40} = **300 种组合，全部不被接受**（无一 `kr=0`）。

⇒ **`sel 11` 在 G18P 上不是 `set_resource_purgeable`**。这是与 65540 同类的 A15/T8150 接口差异。

**但按第一性原理，这不阻塞目标**：我需要的是"保持驻留"这个**性质**，而 §2 已证明**真实 Metal 提交**就能提供该性质（40/40 基线有效、zeroReads=0）。**载体缺失 ≠ 性质缺失**——这正是 Session 19 学到的教训，本轮直接应用，没有再犯机械结论的错。

另注：`sel 9` 首次 `kr=0` 后再调即 `0xe00002c2`，符合"资源已删除"语义，与 Session 16 的"延迟入队卸载"一致。

---

## 4. 本轮结论

**已确立**：
1. **两大测量污染被消除**，方法可复用：普通 Metal buffer + 真实 Metal 提交保持驻留；N 队列 SignalEvent 干净施压。
2. **可信阴性**：40/40 有效轮、1280 次干净提交、zeroReads=0、双向零串台 ⇒ Metal 正规路径下跨属主隔离有效。**此前 hits=0/64 的假阴性嫌疑排除。**
3. **每轮前置基线校验 + 丢弃无效轮**是必需的实验纪律，应固化进所有后续判决探针。
4. **`sel 11` 在 G18P 非 purgeable 接口**（300 组 ABI 穷举否定），但不阻塞目标，因为性质可由 Metal 提交替代。
5. `sel 9` 删后不可重复调用，与延迟入队卸载语义一致。

**未确立**：
- 裸 GVA / 固定 GVA 路径下的隔离性（本轮只覆盖 Metal 正规路径）。上游的驱逐假阳性正是发生在那条路径上，**该路径仍未被可信测量过**。
- `commitUnmaps` 的真实提交点仍未标定（`sel 11` 杠杆在 G18P 不可用，需另找）。
- 占槽问题仍未证明（Session 19 遗留），但**已确认它不阻塞竞态观测**。

---

## 5. 下一步（自主判定）

1. **把可信测量推广到裸 GVA 路径**：这是唯一还没被可信测量的路径，也是上游报告驱逐假阳性的地方。做法：固定 GVA 资源 + **每轮用真实 Metal 提交"锚定"驻留**，再读裸 GVA，同时保留基线校验与丢弃纪律。
2. **另找 commitUnmaps 触发杠杆**：既然 `sel 11` 不可用，改从"大量 unmap 入队后紧接一次真实 Metal 提交"入手，观察是否出现延迟阶跃（提交被 pending unmap 阻塞的信号）。
3. 占槽证明降级为次要——它是手段，且已确认不阻塞目标。

---

## 6. 方法论沉淀

本轮是 Session 19 教训的**直接应用**：遇到 `sel 11` 全错时，没有像 Session 18 那样下"不可移植"的机械结论，而是追问"我要的是什么性质、有无其他载体"，随即用 Metal 提交替代并**当轮就拿到了可信结果**。

**固化纪律**：
- 任何阴性结果，必须先证明**测量本身有效**（基线校验 + 污染分离统计），否则不得作为结论。
- 接口不可用时，先问**性质**能否由其他载体提供，再决定是否关闭方向。
---

## 7. 补充：裸 GVA 路径尝试（`tools/rawgva_trust`）—— 部分完成，局限明确

按 §5 第 1 项推进，实测：

```
anchor warmup OK b[0]=aaaa0000
sel8 kr=0 gva=0x10000000000 cpu=0x10cdd0000 rid=1 size=0x40000
raw canary written rp[0]=c1c1c1c1 rp[63]=c1c1c200
pressure conns=32
RESULT rounds=60 canaryIntactRounds=60 backingZero=0 backingOther=0 anchorFail=0
RESULT firstBackingZeroRound=-1 pressureRecDelta=0
FINAL recovery=967 totalDelta=0
```

**已证明**：60 轮真实 Metal 锚定 + 32 连接干净施压下，**裸资源的 CPU backing 全程完好**（60/60），无清零、无外来数据、锚定零失败、零重启。⇒ **干净施压不损坏裸 backing**。

**必须诚实标注的局限（探针内已写明）**：**CPU backing 不会被 GVA 驱逐清零**——驱逐拆的是 GPU 侧映射，backing 内容不变。因此本轮**没有观测到驱逐本身，也没有测到裸 GVA 的 GPU 侧隔离性**。

⇒ §5 第 1 项**只完成了一半**。要真正测裸 GVA 的 GPU 侧读，需要一个**能在裸连接上执行、且不 fault 的 memory-read 命令**。当前已知：
- SignalEvent（op=3）干净但**不读内存**；
- Metal AGXCL 块重放能读但**每次 fault**；
- G18P 只接受命令 id 2/3/4（Session 18 实测），id=2 是固定超时阻塞、id=4 返回 `o0=2`。

**这是当前真正的瓶颈**：缺一个"干净且能读内存"的 GPU 命令。它比占槽问题更关键——**没有它，裸 GVA 路径的竞态根本无法可信测量**。

**修正后的下一步优先级**：
1. **查清 G18P 命令 id=4 的语义与参数布局**（`o0=2` 说明它被识别但参数不对，不是不支持）。若它是某种 copy/read 命令，就是缺失的那块拼图。
2. 其次才是 commitUnmaps 杠杆与占槽证明。

---

## 8. 重大修正：id=2 的字段布局与 Session 18 结论的错误

`tools/id4_abi` 扫描（id=4 尺寸/载荷 + id=2 handle 偏移）给出决定性数据：

```
id=4 size=0x10..0x40 zero      -> o0=10（全拒）
id=4 size=0x20 port@payload+0  -> kr=0 o0=0   8µs  <== 接受
id=4 size=0x20 port@+4/+8/+12/+16 -> o0=10

id=2 size=0x18 handle@payload+0  (cmd+8)  -> o0=0  10,756,081µs  ← 阻塞
id=2 size=0x18 handle@payload+4  (cmd+12) -> o0=0         33µs
id=2 size=0x18 handle@payload+8  (cmd+16) -> o0=0         31µs
id=2 size=0x18 handle@payload+12 (cmd+20) -> o0=0         24µs
id=2 size=0x18 handle@payload+16 (cmd+24) -> o0=0         21µs
```

**修正 Session 18**：我曾断言"id=2 不是阈值等待"。**该断言错在没验证字段布局**——把 handle 照抄 SignalEvent 放在 `cmd+8`，那是个无效句柄，所以阻塞到超时。换到 `cmd+12` 及之后就快速返回。**"阻塞 10.76s"确实是无效句柄的表现，不是"非等待"的证据**，这正是我在 Session 19 已指出、但直到本轮才实证的逻辑漏洞。

**同时解出 id=4**：`size=0x20`、handle 在 payload `+0`（`cmd+8`），`o0=0`。

### 但进一步验证否定了"干净占槽载体"的解读

`tools/wait_clean` 用 `cmd+12=handle` / `cmd+16=u64 threshold` 布局测三种阈值：

```
PRESAT (threshold=0, current=0)  -> 58µs 首次，之后 7–8µs
STEPPING (T=k*0x1000, 提交后即时信号) -> ok=40/40, min=5 max=15 avg=7.8µs, fast=40 slow=0, recDelta=0
UNSAT (threshold=-1)             -> kr=0 o0=0 仅 8µs, recDelta=0
```

**判决性反证**：**阈值 `-1` 只花 8µs 就返回**。真正的事件等待在阈值永不可满足时**必须阻塞到超时**（对照 `handle@cmd+8` 那次确实阻塞 10.756s）。且步进 40 次**全部落在快簇（5–15µs）、无慢簇**，与上游 A15 报告的双峰（8–17µs vs 50–180µs）**不符**。

⇒ **该布局下 id=2 并不读取阈值字段，快返回是早退/空转，不是"等待被满足"。因此它不是已验证的干净占槽载体。** 不能把它当成配方移植成功。

**诚实结论**：id=2 的**真实参数布局仍未解出**。已知的是"handle 不在 cmd+8"，以及"cmd+12 布局下不产生等待语义"。要闭合还需定位真正的 threshold 字段位置（可能在 `cmd+8` 与 handle 组合的其他排列，或 size 需大于 0x18）。

---

## 9. 本轮最终净结果

**确证（可复用）**：
1. **可信阴性建立**：Metal 正规路径 + 干净施压，40/40 有效基线、1280 次零失败提交、zeroReads=0、双向零串台 ⇒ 隔离有效，此前假阴性嫌疑排除。
2. **两大污染的消除方法**：普通 Metal buffer + 真实提交保持驻留；N 队列 SignalEvent 干净施压。
3. **每轮基线校验 + 丢弃无效轮**的实验纪律。
4. **裸 backing 在干净施压下 60/60 完好**。
5. **`sel 11` 非 G18P purgeable 接口**（300 组 ABI 否定）。
6. **G18P 命令布局部分解码**：id=4 接受 `size=0x20`+handle@cmd+8；id=2 的 handle **不在** cmd+8。
7. **修正 Session 18 的错误断言**（"id=2 非等待"依据不足）。

**未闭合**：
- id=2 真实 threshold 字段位置 → 干净占槽载体仍缺。
- 裸 GVA 的 **GPU 侧**隔离性（缺"干净且读内存"的命令）。
- commitUnmaps 提交点标定。
- 占槽证明。

**当前唯一真正瓶颈**：**缺一个"干净且能读内存"的 GPU 命令**。它同时卡住裸 GVA 竞态测量与占槽确证。下一步应集中解 id=2/id=4 的完整参数布局，而非再放量或换皮重跑。
