# Session 21：外部细粒度资料驱动 —— "干净且能读内存"的 GPU 命令瓶颈已解决

> 日期：2026-12-29
> 设备：iPhone Air（T8150 / G18P），iOS 27.0 `24A437`，全程未升级
> 触发：用户指出"不要闭门造车，去查细粒度资料，用第一性原理重新思考"
> 状态：`recoveryCount` 全程恒 967，**delta=0，无 fault、无 Channel error、无 panic**

---

## 1. 第一性原理重审：瓶颈的表述本身是错的

Session 20 我把瓶颈写成"**缺一个既干净又能读内存的 GPU 命令**"。这个表述把两个正交属性塞进了同一个载体，正是 Session 19 已被纠正过的"载体 vs 性质"错误的复发。

正确拆解：

| 属性 | 由什么决定 | 满足手段 |
|---|---|---|
| **干净**（能执行、不 fault） | **命令流的来源** | 用 AGXMetal 合法编码器生成 |
| **读内存**（读我指定的地址） | **数据指针的来源** | 改写 argument buffer 的指针槽 |

**两者正交，可分别用不同手段满足。** 不需要存在某个"同时满足两者"的命令 ID。我一直在同一维度上穷举 ID/布局，方向本身就错了。

---

## 2. 外部细粒度资料（本轮判决性输入）

不是笼统搜索，而是 GitHub 代码级检索 + 精确文档定位：

### 2.1 `Kurt-228/ios27-research` — `docs/agx_queue_execution.md` §8.6（终审）

> 执行需要 userland 构建 device command stream，这一层只存在于 AGXMetal 编码器 + libIOGPU；kext 的 `parseAndValidate` **只校验边界与计数，不解析语义**。

**判决：裸 sel 25 手工命令流永远无法执行。** ⇒ Session 18/20 继续解 id=2/id=4 参数布局是**死路，应立即停止**。这解释了我们所有 `o0=10 / o0=2 / 固定 10.756s` 现象的根因。

### 2.2 `docs/agx_blit_stream.md`

Metal 的 blit **copy 本身就是 CDM compute dispatch**，跑内建 MSL kernel `copy_buffer`，src/dst GPUVA 走 driver table。⇒ "能读内存的 GPU 命令"在架构上**就是 compute pass**，不存在独立的 blit 命令包。

### 2.3 `kevinisgoated24-spec/KernelResearch` — `metal_fuzz.swift`

明确写出：**Metal argument buffer 编码的就是 GPU 资源句柄 = 裸 64 位 buffer GPU VA**；shader 通过 argument buffer 读取时，GPU 会**真实解引用**这些 VA。

### 2.4 `rowanwang67` — `UAT_DEKKER_SINGLE_SIDED_MEASUREMENT`

- `sel 8` 的 `inb+32`（请求 GVA）+ `inb+40`（长度）非零 → `IOGPUResource::mapAtAddressLength` **固定地址映射**
- 固定 GVA 接受窗口 `[0x1600000000, 0x8000000000)`，高对齐（4GB 整数倍通过）
- 他们用 **GPU compute 实读**这些固定 GVA
- `sel 9` 只是延迟入队卸载；单发 `sel 11` 模式 5 或 `sel 6/7` 队列对可引爆 `commitUnmaps`

---

## 3. 实现与真机判决：`tools/argbuf_gva`

```
recovery baseline=967 argBufTier=1
P0 encodedLength=8
P0   argBuf[+0]=0x1000001cd00
P0 pointer slot offset=0
P1 baseline: cb=0 status=4 hitA=256/256 dst0=aaaa0000 recDelta=0
P2 bufB encoded VA=0x1000001d100 (delta vs A=1024)
P2 REWRITTEN->B: cb=0 status=4 hitB=256 hitA=0 dst0=bbbb0000 recDelta=0
P2 VERDICT: GPU dereferences the encoded pointer -> ARBITRARY-GVA READ CONFIRMED
FINAL recovery=967 totalDelta=0
```

**机制**：`.pointer` 类型的 argument descriptor 编码后 `encodedLength=8`，那 8 字节**就是裸 GPU VA**。用合法编码器生成命令流（干净），提交前把这 8 字节改成目标 GVA（读任意地址）。

**P2 是判决性的**：只改 8 字节 → 256/256 读到 **另一个 buffer** 的数据、`hitA=0`、`status=4` 完成、`recDelta=0`。证明 GPU 真的解引用槽位值，不是缓存绑定。

⇒ **Session 20 记录的"唯一真瓶颈"已解决。** 不需要新命令 ID、不需要私有 entitlement、不需要 KRW、不需要块重放。

---

## 4. 新原语的关键性质：`tools/gva_reach`

```
R1 control: st=4 hit=64/64
R2 arena+0x100000    -> zero=64 other=0  st=4 recDelta=0  post-control intact=1
R2 arena+0x10000000  -> zero=64 other=0  st=4 recDelta=0  post-control intact=1
R3 rawfixed 0x2000000000 -> zero=64      st=4 recDelta=0  post-control intact=1
R4 unalloc 0x3000000000  -> zero=64      st=4 recDelta=0  post-control intact=1
R4 unalloc 0x1000000000  -> zero=60 other=4 st=4 recDelta=0 post-control intact=1
FINAL recovery=967 totalDelta=0
```

**未映射地址返回 0 且不 fault，每次事后对照读全部完好。**

⇒ 这是一个**非破坏性的 GPU 侧映射探针（mapping oracle）**。它正好补上 Session 20 明确记下的缺口：*"CPU backing 不被驱逐清零，要观测驱逐必须有 GPU 侧读"*。此前我们只能用 CPU backing（测不到驱逐）或块重放（每次 fault）。

---

## 5. 必须纠正的一处误判（不得当突破）

`tools/xowner_arg` 报 `foreignHits=184320`、`ownerCanariesIntact=24/24`，探针内 INTERPRET 标签写的是"cross-owner READ primitive"。**这个标签是错的。**

地址证据：
```
myGVA=0x1000001cd00
external GVA[0]=0x1000001d600  GVA[last]=0x10000024900
```

24 个"外部连接"全在**同一进程、同一 MTLDevice**，GVA 落在**同一连续 arena**。同进程内多开 IOGPU 连接**不产生独立 GPU 地址空间**。所以那是**同属主内的正常访问**，预期行为，**不是越权**。

**跨属主仍未实现。** 真正的跨属主需要独立进程的地址空间，本轮未做。

---

## 6. 仍未闭合：裸固定 GVA 的驻留

`tools/unmap_oracle` 的 A 阶段基线失败（`hit=0 other=49`）⇒ 按纪律**窗口判决作废**。
`tools/unmap_win2` 系统尝试三条驻留路径：

```
route1 sel8 fixed GVA 0x2000000000 -> kr=0 EXACT（地址精确）
route3 sel11 所有 ABI 形式        -> 全拒
route2 sel52 group_add sc=1/2     -> 0xe00002c2
readability trial0..3             -> hit=0 zero=64（四次全零）
VERDICT: raw fixed-GVA target NOT GPU-readable by any route tried
```

⇒ **窗口测量仍卡在"让裸资源驻留"，不是卡在读原语。** 两者必须分清：读原语已解决，驻留未解决。

---

## 7. 本轮净结果

**已确立（可复用）**
1. **干净任意 GVA GPU 读原语**：合法 Metal 编码器 + argument buffer `.pointer` 槽改写。P2 判决 256/256、`recDelta=0`。
2. **非破坏性 GPU 侧映射探针**：未映射读 0 且不 fault，事后可验证设备健康。填补 Session 20 的观测缺口。
3. **`.pointer` argument buffer 布局**：`encodedLength=8`，槽内即裸 GPU VA，偏移 0。
4. **固定 GVA 分配在 T8150 可用**：`sel 8` `inb+32/+40`，`0x2000000000` 精确命中。
5. **停止解 id=2/id=4 布局**（外部终审：裸流永不执行）。

**已纠正**
- Session 20 的瓶颈表述（正交属性被塞进单一载体）。
- `xowner_arg` 的 cross-owner 误标（同进程同 arena）。

**未闭合**
- 裸固定 GVA 的 GPU 驻留（sel 11 / sel 52 在 G18P 全拒）。
- 真跨属主（需独立进程）。
- 延迟卸载窗口的提交点标定（依赖驻留）。

---

## 8. 下一步（第一性原理排序）

1. **驻留是当前唯一阻塞项**，且它同样是"性质 vs 载体"问题：需要的是"目标页在 GPU 页表里"，不是 `sel 11` 这个接口。可试：让 raw 资源与一个**真实 Metal 提交**产生关联（如把 raw GVA 写进 argument buffer 后**同时** `useResource` 一个覆盖同物理页的 Metal buffer），或查 G18P 上 make-resident 的**实际 selector 号**（A15 是 11，T8150 已重编号——与命令 ID 2/3/4 同类差异）。
2. 驻留一旦打通，映射探针可直接标定 `commitUnmaps` 提交点，进而做真在飞重叠。
3. 跨属主须换独立进程，不能靠同进程多连接。