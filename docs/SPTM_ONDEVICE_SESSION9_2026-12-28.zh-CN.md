# SPTM Path B 第九轮报告（type 0 segment 通道打通 + Metal 命令流拦截重放 oracle，2026-12-28）

## 0. 设备状态与硬约束核对
- 设备：iPhone Air（`iPhone18,4` / T8150），全程保持 **iOS 27.0 `24A437`**，手机在线、未 panic、未重启，无残留测试进程。
- 全程未用 Codex，未跑 64/70/72 连接盲测，未对 `m_contextID==-1` 受害 GART 重提交；本轮用户态测试全部不依赖 KRW。

## 1. 打通外层类型 0 segment 路径（`0xa0ae008` type 0 → `queue->vt+0xa8`）
### 离线解析（IOGPUFamily `0xa0abe8c` / `0xa0abcdc` / AGXG18P `0x84fc080`）
- 外层段目录 `0xa0ae008` 的 `ctrl` 字段（位于外层条目 `+0xc`）：
  - bit31 = last，bit30 = 1 时为 type 1（`count` 对 `(start,end)` 走 `queue->vt+0xc8` → `0xa0adee0` 按 `{op,size}` 切块调 `vt+0xd0`）；
  - bit30 = 0 时为 **type 0**：`w27 = ctrl & 0x3fffffff`。当 `w27 >= 0x10` 或首次循环 `w27 == 0` 时，调用 `queue->vt+0xa8(rec)`（在 AGX 队列 vtable `0x7f23c98` 上 `vt+0xa8 = 0x84fc064` → `0xa0abe8c`）。
- `0xa0abe8c` 的 segment 描述符列表读取自 `rec+4` 对应的 shmem（segmentListShmem）基址 `x25`：
  - `shB+8` u32 = segment 数量（须 ≥1）；
  - 第一个 segment 描述符从 `shB+0x10`（`x28 = x25+0x10`）开始：
    - `[x28+0]` u64：tag/字段（`0x8580a58` 读作字段0）；
    - `[x28+8]` u32 = `start`（相对 `shA`（`rec+0` 对应 shmem）基址的偏移，记作 `w24`）；
    - `[x28+12]` u32 = `end`（记作 `w25`；要求 `start <= end` 且 `end <= shA size`）；
    - `[x28+16]` u32 = `kc_off`（若 `rec+8 == 0` 则 kc shmem 为 NULL，要求 `kc_off == 0`）；
    - `[x28+28]` u32 = `n_extra`（高 6 位须为 0；描述符步长 = `0x20 + n_extra*64`）。取 0 时只需 0x20 字节。
  - 校验通过后 `vt+0xc0`（AGX `0x84fbad0`）创建 segment 对象（`n_extra=0` 时正常返回非 NULL），随后调用 **`queue->vt+0x90`**（thunk → **`vt+0x98` `0xa0abcdc`** `processSegmentKernelCommands`）处理区间 **`shA[start:end]`**，按 `{u32 op, u32 size}` 切块调用 **`queue->vt+0xa0` = `0x84fc080`**！

### 真机验证结果（每个变体独立连接+队列+shmem）
- 对照组 type 1 SignalEvent：`status=0`，`sigEv` 变为 1001。
- 测试组 `shB+12 = 0x80000000`（type 0 last）、`shB+8 = 1`、segment0 `{start=0, end=8, kc_off=0, n_extra=0}`，`shA[0:8] = {op=0x10000, size=8}`：
  - **`status = 256 (0x100)`**！
  - 精确命中 `0x855bf94`（3D 头解析器）因剩余不足 0xc0 字节失败写 `0x100` 到 `[obj+0xc]`、由 `0x84fc8f0` 写入 `queue+0x520` 的分支。
  - **证明 type 0 segment 路径已把 `shA` 数据送入 `0x84fc080` 内部 3D/CL 命令描述符解析器。**
- 将官方 Metal 抓包的 `0x10000` 块（大小 0x358，subtype=3，来自 `official_seglist.bin` 偏移 `0xac`）用上述 type 0 单段布局（`start=0xac, end=0x404`）提交到裸连接，返回 **`status=0`**（完整走完解析与 prepare）。

## 2. 关键进展：Metal 命令流拦截 + 原连接 `sel 25` 重放（GPU 真实执行副作用 oracle）
### 方法（源码归档 `official_intercept_replay.mm`）
1. 在 App 内用 ObjC runtime 替换 `IOGPUMetalCommandQueue` 上的 `_submitCommandBuffers:count:` IMP（AGX 队列实际类名为 `AGXG18PFamilyCommandQueue`，继承自 `IOGPUMetalCommandQueue`）。
2. 拦截到提交时（注意 Metal 的 `_submitAvailableCommandBuffers` 是异步派发到 dispatch queue 的，需循环等待 hook 触发而非固定 sleep 后立刻关闭 flag）：
   - 调用 `-[cb fillCommandBufferArgs:commandQueue:]` 填充 `args`（Metal 自己完成编码，`shA`/`shB` 留在其内部 shmem 中且**未被消费**）；
   - 不调用原 `_submitCommandBuffers:count:`。
3. 从 `_commandQueue` ivar（`self+384`）读 `ioQueue`：
   - `conn` = `*(*(uint32_t**)((char*)ioQueue + 0x10) + 0x14)`（`__IOGPUDevice+0x14`）；
   - `qid` = `*(uint64_t*)((char*)ioQueue + 0x18)`。
4. 用 `IOConnectCallMethod(conn, 25, si={qid,0,1,0x40}, rec=args, ...)` 手动提交。

### 真机实测（完全成功、零 panic、零 fault）
```
T1 (encodeSignalEvent value=777)  manual sel25 kr=0 status=0 ev1=777
T2 (fillBuffer 256B 0x42 + sig 888) manual sel25 kr=0 status=0 cnt42=256/256 ev2=888
```
- 结论：**用户态可以在 Metal 原连接上用 `sel 25` 重放 Metal 刚编码的命令缓冲，GPU 真实执行所有硬件命令（写内存 + 事件 signal），且 `pool` 命令流的 descriptor prepare 路径同步执行。**

## 3. `pool_alloc` 与命令流的精确对应关系（离线已闭合）
- `0x84fc080`（`queue->vt+0xa0`）按块首 u32 区分：`0x10000` 进入描述符解析 `0x855bf94`。
- 子类型字段位于描述符拷贝对象 `+0xb0`（源块偏移 `+0xa8`）：
  - `2` → `0x84fd8f4` → 创建 **`AGX3DCommandDescriptor`**（metaclass `0xb906118`，大小 `0xcc0`）→ `prepare`（`vt+0x90 = 0x84cc1f8`）→ `pool_alloc`（`0x84cc450`）。前置条件：`[desc+0x1d9] bit0 != 0` 且 `[[desc+0x58] vt+0x158(desc->+0x170)]` 非空。
  - `3` → `0x84fdcdc`（`0x84fdc90`）→ 创建 **`AGXCLCommandDescriptor`**（metaclass `0xb902158`，大小 `0x8c0`）→ `prepare`（`vt+0x90 = 0x84f2a60`）→ `pool_alloc`（`0x84f2cac`）。**该路径无 `+0x1d9` 门控**，只要 `[[desc+0x58] vt+0x158(...)]` 非空即调 `pool_alloc`。
- `pool_alloc` 参数：
  - `x0` = `pool = accel + 0x13838`；
  - `x1` = GART = `desc->+0x58`（来自 `queue->+0x480`，即 `owner = [queue+0x488]` 的 `+0x58` 字段）或 `[x19+0x170]`（由 `queue+0x548` 指定）经 `vt+0x158` 选择后的 GART；
  - `w2` = key（`!= 0x80` 时写 `pool->map32[key] = ctx_id`）；
  - `x3` = 输出槽存 `handle`（generation+ctx 编码 u64）。
- `pool_alloc` 慢路径（`GART->+0x230 (m_contextID) == -1`）细节：
  - 弹出 `free_stack` 槽 `ctx` 后，`refcount[ctx]++`，调 `GART->vt+0x128(GART, ctx)`（`0x857e948` `setContextID`）：
    - `GART+0x230 = ctx`，底层 context 对象 `+0xb0 = ctx`（经 `0x8592d3c`），并调用底层 SPTM/UAT `set_ctx_id`（`0x85a0c3c` / `0x8592d3c`）。
    - handle 编码：`(old_handle & ~(N_mask))` 低 N 位 +1 作为 generation，高位置入 `ctx << shift`（N=64 时 shift=58）。
  - 偷槽分支（`free_top < 0`）扫 `refcount[i] == 0`（从 `min_limit=1` 起）的槽 `i`：对 `owner[i]` 锁其 `+0x1d0` 锁，调 `owner[i]->vt+0x128(owner[i], -1)`（即把受害 GART 的 `m_contextID` 置 `-1` 并同步清理底层 context 绑定），随后跳到正常分配分支 `0x8507e30` 把槽分给当前 GART。
  - `pool_release`（`0x85080c4`）：`refcount` 减到 0 时不推回 `free_stack`，保留 `owner[i]` 不变——**偷槽目标槽的形成机制再次确认**。

## 4. 当前核心问题与下一步
- 剩余关键问题：GART（`[queue+0x480]`）在用户态各资源间的分配粒度（多少独立的 `IOServiceOpen` / `MTLDevice` / `IOGPUDevice` / 特定 context 参数对应独立 `m_contextID == -1` 的 GART），决定了耗尽 63 个 `free_stack` 槽的代价。
- 下一步：
  1. 离线读 `owner->vt+0xe0`（`0xa09bbf8`）调用的 provider `vt+0x5e8` 实现，确认 GART 是按 userClient、按 task 还是全局共享；重点检查 `[x20]`（init 参数 `x2`）对 GART 选择的影响（是否存在用户可控的 VM/context 参数让同一连接获得多个 GART）。
  2. 若存在低成本多 GART 手段，设计 <64 并发安全、且不违反 64/70/72 禁令的分阶段验证（利用 `pool_alloc` 慢路径将 `m_contextID` 写为非 -1 后的可观测副作用，或用官方 Metal 层查询 GART context 的行为差异），验证 `refcount=0` 熟槽被偷与 `owner` 的 `m_contextID` 被改回 `-1`。
