# SPTM 路径 B 离线逆向 Session 5（2026-12-28）：`sel 25` 真实提交路径打通与 Stage 2F `status=0` 根因闭环

> 全程纯离线（kernelcache `24A437` SHA256 `55e83b2d...`，未连接真机、未持有 `/tmp/iphone_test.lock`、未运行 Codex）。

## 0. 一句话结论（对前序 Task #1 的重要补充/修正）

前序结论“`sel 25` 只走 `AGXBlockFence`、不可能触发 `pool_alloc`”**只对了一半**：
- `0xa0ab6c8` 确实先用 `provider->vt+0x5c0` 分配 `AGXBlockFence` 并做 fence prepare；
- **但它随后调用的 `queue->vt+0x118`（AGX 为 `0x84f9b74`，尾跳父类 `IOGPUCommandQueue` 的 `0xa0ae008`）内部，在 `rec+0` / `rec+4` 指向合法资源且命令段内容有效时，会解析命令段并调用 `queue->vt+0xc8` / `vt+0xa8` → `vt+0xd0` → `0xa0a3cac` → `desc->vt+0x90`（命令描述符 prepare，PAC disc `0xbed3`）→ `pool_alloc`！**

**Stage 2F 真机 72/72 `status=0` 却没有占池的根因已完全解释**：Stage 2F 把 `rec+0` 和 `rec+4` 都填成了 `1`（`sel 12` 注册的 id 1 资源），但传给 `sel 25` 的 64B `rec` 除 `+0/+4=1` 外全零（`rec+8=0`），且 `id 1` 指向的资源内部没有合法的命令段数据（`vt+0x80()`/`vt+0xa8()` 返回的长度或指针不满足循环条件），所以 `0xa0ae008` 在检查阶段直接跳过了命令段循环（未报错，`queue+0x520` 保持 0，最终 `st=0, kr=0`），**根本没走到 `pool_alloc`**。

---

## 1. 关键虚函数槽位与 PAC discriminator 精确勘误

之前多轮反查虚函数调用方困难，是因为 PAC discriminator 搞混了（不同签名对应不同 disc）。本轮用原始字节穷举校准如下：

### `IOGPUCommandQueue` / `AGXCommandQueue` 实例 vtable 槽位
- `AGXCommandQueue` 实例 vptr = `0xfffffe0007f23c98`（alloc `0x8505d78` 写入）。
- 父类 `IOGPUCommandQueue` 的 **vtable header 在 `0x8311b38`，实例 vptr = `0x8311b48`**（之前多次把 `0x8311b38` 当 vptr 导致槽位偏移算偏 0x10）。
- 两边槽位对照：
  - `+0x90`：
    - `AGXCommandQueue`：`0x0?`（实测表值见脚本）；
    - 父类：`0x8311bd8 = 0xa0abe4c`（纯尾跳桥：调 `this->vt+0x98`，disc `0xd32a`，地址多样性调制）。
  - `+0x98`：两边都是 **`0xa0abcdc` = `IOGPUCommandQueue::processSegmentKernelCommands`**（源码日志字符串 `0x799be76` 实锤函数名）。内部循环解析 `sIOGPUKernelCommand` 流（每项头部 `+4` 是 `command_size`，要求 >=8 且 4 字节对齐、不越界），对每个块调 `this->vt+0xa0`（disc **`0x967b`**，7 参数）。
  - `+0xa0`：AGX = `0x84fc080`，父类 = `0xa0abe4c`?（实测 AGX `vp+0xa0 = 0x84fc080`，AGX 此方法按参数块 `+0xb0` 命令类型分发：type 2 走 AGX3D factory `0x84fd8f4`，非 1/3/6/7 走 AGXCL factory `0x84fdc90`，并会调 `0x84f90a4` 创建 `IOSurfaceSharedEvent`）。
  - `+0xa8`：AGX = `0x84fc064`（super 调用 `0x8311b38` 表的 `+0xb8` = **`0xa0abe8c`**）。`0xa0abe8c` 是真正把 `x21` 数据交给 `this->vt+0x90`（调用 disc = **`0xf69`**，签名 `(this, x1=segList, x2=cur, x3=end, x4, x5, x6)`）并随后调 `this->vt+0x108`（`0xa0ac450`）的提交编排器。
  - `+0xc8`：`0xa0adee0`（两边相同）。循环包装器：对 `[x1, x2)` 区间按 16B 头（`+4` 为 `command_size`）逐段调用 **`this->vt+0xd0`**（PAC disc = **`0xfa0f`**）。
  - `+0xd0`：AGX = `0x84fae38`，父类 = `0xa0ac62c`（命令流/segment 处理主函数，内部在 `0xa0ad7b4` 调用 `0xa0a3cac`）。
  - `+0x118`：AGX = `0x84f9b74`（`sel 25` 的 `0xa0ab7c8` 以 disc `0x9dcc` 调用它），内部先调 `this->vt+0x158`（`0x84f5d24` 初始化 `[queue+0x618]`）再尾跳父类 **`0xa0ae008`**（调用 disc `0x9dcc`）。

### 命令描述符 prepare（`desc->vt+0x90`）
- 各命令描述符实例 vptr 与 `+0x90`（均已用 vptr 直读确认）：
  - `AGX3DCommandDescriptor`：`vp=0x7f32238`，`vt+0x90 = 0x84cc1f8`（`pool_alloc` 在 `0x84cc450`）；
  - `AGXCLCommandDescriptor`：`vp=0x7f23900`，`vt+0x90 = 0x84f2a60`；
  - `AGXTACommandDescriptor`：`vp=0x7f32038`，`vt+0x90 = 0x858ef00`；
  - `IOSurfaceSharedEvent`：`vp=0x7f317b0`，`vt+0x90 = 0x8583430`（`pool_alloc` 在 `0x8583514`）；
  - `RemoteNode`：`vp=0x7f309b8`，`vt+0x90 = 0x8578000`；
  - 对照 `AGXBlockFence`：`vp=0x7f23458`，`vt+0x90 = 0x84e9ac4`（disc `0x5c71` 调用，签名 5 参数）。
- **命令描述符 `vt+0x90` 的 PAC disc 是 `0xbed3`（`x1` = context/queue 序号）**，全内核只有 **2 个调用点**：
  1. `0xa091664`（在函数 `0xa091564` 内，被 `0xa0951f8` 的 `0xa095498` 调用，ring 提交路径）；
  2. `0xa0a3d5c`（在函数 `0xa0a3cac` 内，单描述符提交器）。

---

## 2. `sel 25` 完整路径与 Stage 2F `status=0` 的精确解释

### 2.1 `sel 25` wrapper（`0xa07c6fc`）与 `0xa0ab3b4`
- `sIn` 布局（`sIn` 为 `structureInput` 指针 `[args+0x20]`）：
  - `+0x00` u32：`qid`（队列 ID，经 `0xa09a5d8` 从 `[AGXShared+0x88]` namespace 查队列）；
  - `+0x10` u64：`count`（记录数）；
  - `+0x18` u64：`stride`（记录步长，必须等于队列 provider 的 `+0x260` 预期值，Stage 2F 传 `0x40`）；
  - 校验 `count * stride == structureInputSize`。
- `0xa0ab3b4(queue, sIn+0x20=rec_base, count=x22, stride=x21, status_out=x20)` 循环逻辑（`0xa0ab4bc..0xa0ab580`）：
  - 每条记录 `x24 = rec_base + i*stride`；
  - 若 **`rec+0x20`（u32，注意是字节偏移 `+0x20`，不是第 8 字节）非零**：查 namespace 并调 `queue->vt+0x80`；
  - 调 `0xa0ab6c8(queue, rec)`；
  - 循环结束后 `*status_out = [queue+0x520]`，函数返回值 `w24 = 0`（`kr=0`）。

### 2.2 `0xa0ab6c8(queue, rec)`（`0xa0ab6c8..0xa0ab990`）
1. 若 `[queue+0x520] != 0` 直接跳到尾部（返回，不改 status）。
2. `provider = [queue+0x530]`；`desc = provider->vt+0x5c0(provider)`（disc `0x419a`）→ **`AGXBlockFence`**，存 `[queue+0x518]`。
3. 调 `desc->vt+0x90(desc, x1=provider, x2=queue, x3=[queue+0x428], x4=[rec+0x18], x5=0)`（disc `0x5c71`）——即 AGXBlockFence prepare `0x84e9ac4`（不碰 `pool_alloc`）。失败（bit0=0）置 `queue+0x520 = 8`。
4. 成功后调 **`queue->vt+0x118(queue, rec)`**（disc `0x9dcc`）→ `0x84f9b74` → 尾调 **`0xa0ae008(queue, rec)`**。
5. 之后执行 fence 链表插入与收尾（`0xa080f9c`、`0xa084f04`、`queue->vt+0xb8(queue, 0)` 等），最后释放临时对象并清 `[queue+0x518]`，**不再往 `[queue+0x520]` 写非零值**（除非子调用内部写入）。

### 2.3 `0xa0ae008(queue, rec)` —— 真正的资源/命令缓冲提交核心
逐字段行为（`rec` = `x23`，`queue` = `x22`）：
- `x20 = lookup([queue+0x488], w1=[rec+0])`（`[queue+0x488]` = `AGXShared` 资源命名空间，内部查 `[AGXShared+0x78]`，`0xa079958` 按 u32 ID 索引查表）。
- `x19 = [rec+8] != 0 ? lookup([queue+0x488], w1=[rec+8]) : NULL`。
- `x21 = lookup([queue+0x488], w1=[rec+4])`。
- 若 `x20 == 0` 或 `x21 == 0`：日志、`[queue+0x520] = 9`，跳到清理返回。
- 否则对 `x20, x21, x19` retain（`0xa086a10`），然后：
  - `x26 = x21->vt+0xa8(x21)`（disc `0x469d`）→ 对 shmem 类对象即**数据长度**；若为负（bit63 置位）→ `[queue+0x520] = 9` 并退出。
  - `x28 = x21->vt+0xa0(x21)`（disc `0x4f86`）→ 数据指针；若 `x28 == 0` → `[queue+0x520] = 8` 退出。
  - `[sp+0x58] = x20->vt+0x80(x20)`（disc `0x8807`）→ 基地址；若返回 0 → `[queue+0x520] = 8` 退出。
  - 若 `x19 != 0` 且 `x19->vt+0x80()` 返回 0 → 同样置 8 退出。
- 通过后进入 `0xa0ae2b8` 循环（`x26` 剩余长度须 `>= 0x10` 才处理第一个段）：
  - 读段头控制字 `w8 = [x24+0xc]`：
    - `w13 = w8 >> 31`（bit31）；`w10 = w8 & 0x3fffffff`；`w27 = (w8 bit30 == 0) ? w10 : 0`；类型判断值 `w8' = w10 & (w8<<1)>>31`（综合 bit31/bit30 编码的类型）：
    - **类型 0**（`w8' == 0`）：
      - 若 `w27 == 0` 且这是非首段或长度检查通过，走 `0xa0ae424`（`x1=0, x27=0`）；
      - 若 `w27 >= 0x10` 且 `w27 <= x26`：走 `0xa0ae330` → 调 `0xa086908(x21, x1=偏移, x2=长度)` 更新游标后，在 **`0xa0ae454` 调 `queue->vt+0xa8(queue, [sp+0x18]=rec)`（disc `0x33b8`）** → `0x84fc064` → **`0xa0abe8c`** → 内部以 disc **`0xf69`** 调 **`queue->vt+0x90`**（`processSegmentKernelCommands` 相关提交入口）！
    - **类型 1**（`w8' == 1`，`0xa0ae340`）：
      - `w28 = [seg+8]`（子区间数量），`seg_size = w28*8 + 0x10`，从剩余长度 `x26` 中扣除；
      - 遍历 `seg+0x10` 起的 `w28` 对 `(w_start, w_end)` u32：若区间落在 `x21` 对象范围内，调 **`queue->vt+0xc8(queue, base+w_start, base+w_end)`**（disc `0x6d`，`0x84f9c..`/`0xa0adee0`）→ 逐条 `command_size` 块调 **`queue->vt+0xd0`（disc `0xfa0f`）** → `0x84fae38`/`0xa0ac62c` → 特定 opcode 走 `0xa0ad7b4` → `0xa0a3cac` → **`desc->vt+0x90`（disc `0xbed3`）→ `pool_alloc`**！
  - 每次迭代末尾检查 `x21`/`x20`/`x19` 的 `[obj+0x38]` 引用计数（<=0 则跳出），以及段长边界。
- 循环正常结束时**不写 `queue+0x520`**（保持 0），所以外层 `kr=0, st=0`。

**Stage 2F 根因定论**：Stage 2F 的 `rec` 令 `rec+0=rec+4=1`、`rec+8=0`、`rec+0x18=0`、`rec+0x20=0`。`id=1` 来自每连接 `sel 12` 创建的资源，其 `vt+0xa8()`（长度）或 `vt+0xa0()`（数据指针）/段头控制字 `[data+0xc]` 使循环第一遍就在 `0xa0ae1dc`（长度/基址检查）或 `0xa0ae2b8`（`x26 < 0x10`）或 `0xa0ae4a8` 跳出，未发出任何 segment 命令，因此 `status=0` 但 0 槽位占用、0 偷槽。

---

## 3. `sel 12` 的真实 ABI 与可用资源类型（重要勘误）

A2 报告/前序笔记把 `sel 12` 当 structureInput 接口描述是不准确的。按 `0xa07c540` 实测：
- Table A 项：`sInCnt = 2, stInSz = 0x0, sOutCnt = 0, stOutSz = 0x10`。
  注意：IOConnect 调用里 `scalarInput`（`sInCnt=2` → 2 个 u64 = 16 字节）提供参数；`scalarOutput`（`stOut` 结构体输出 `0x10` 字节？wrapper 读 `[x2+0x58]` 并写 3 个 u32 到 `+0, +8, +0xc`——**要求 `structureOutput` 至少 16 字节非空**，它写 `+0/+8/+0xc` 共 16B 中的 3 个 u32，其中 `+8` 与 `+0xc` 间隔 4B 未动，需分配 16B buffer 接收）。
- 参数映射（`0xa07c540` → `0xa09a1e4(AGXShared, w1, x2, x3, x4, x5)`）：
  - `w1 = *(u32*)scalarInput`（`sIn[0]` 低 32 位）；
  - `x2 = *(u32*)(scalarInput+8)`（`sIn[1]` 低 32 位）；
  - `x3 = structureOutput`（写 `u32` 到 `out+0`），`x4 = out+8`（写 `u32`），`x5 = out+12`（写 `u32`）。
- `0xa09a1e4` 内部：
  - `w1 >= 0x10000001` → 拒绝（`kr = 0xe00002be`）；
  - 调 `AGXShared->vt+0xa8`（`0x8581378`）：
    - 参数为 `(AGXShared, x1=[AGXShared+0x50], w2=w1(sIn0), x3=x2(sIn1))`（`0xa09a238: mov x3, x2` 与 `0xa09a244: mov w2, w1` 核实：`w2 = sIn0_lo32`，`x3 = sIn1`）；
    - `x3`（即 `sIn1_lo32`）== `2` 时创建 **`AGXDebugBufferShmem`**（meta `0xb9023d0`）；
    - 否则走 super `0xa09a324` → **`0xa086660` 创建 `IOGPUDeviceShmem`**（实例大小 `0x68`，实例 vptr `0x830f030`），其 init `0xa08672c` 创建 `IOMemoryDescriptor`（`0xb399148`）并做 `map`（`0xa0b8da0`/`0xa0b8e00`）。
  - 成功后调 `0xa0798c8([AGXShared+0x78], obj)` 分配整数 ID 存 `*out_u32_0`（`out+0`）；调 `0xa086970(obj)` 写 `*out_u32_1`（`out+8`）；调对象 `vt+0x88` 写 `*out_u32_2`（`out+12`）。
- **返回的整数 ID 就是 `sel 25` 的 `rec` 中 `+0`/`+4`/`+8` 应该填的句柄**（与 `rec` 在同一个 `AGXShared` 的 `[+0x78]` namespace 中查找）。

> 待离线继续细化（上机前完成）：
> 1. `IOGPUDeviceShmem`（`sel 12` type!=2 创建）的 `init 0xa08672c` 中 `IOMemoryDescriptor` 创建函数 `0xb399148` 的确切类型（`withCapacity` 内核分配还是 `withAddressRange` 映射用户地址）以及用户态把这块 shmem 映射到本地可写地址的接口（`IOConnectMapMemory64` 对应 memoryType 或 `sel 14/15/16` 等 shmem map 选择子）；
> 2. 构造 `AGX3D`/`AGXCL` 描述符的精确 kernel command opcode（在 `0xa0ac62c` 跳表 `0x18` 个分支，opcode 范围 `2..0x12`）与 `0x84fae38` 的类型分支条件（`w8 = [seg+0xc]` 的 `3/4/0xb/0xe/0x10004/0x10002` 等值）。注意区分 **`0xa0ac62c`（父类 `vt+0xd0`）与 `0x84fae38`（AGX `vt+0xd0`）**：AGX 队列实际走 `0x84fae38`，其分支 opcode 为 `3, 4, 0xb, 0xe, 0x10004, 0x10002`（见 `0x84faec8..0x84faf94`）！
> 3. `0x84fae38` 中 opcode `0x10002`（`0x84faf9c`）分支：它创建临时对象并处理资源绑定，而 opcode `0xb`/`3` 分支走 `0x8583b44` 构造器（与 `0x7f31960` 表相关对象）。

## 4. `sel 9` / `sel 26` 结论复核与补充

- `sel 9` 已从代码确认：`0xa09a184` 在 `[AGXShared+0x10]` namespace 删除资源 ID（`0xa079a6c` 查表 + `vt+0xb0` 删除），与 PATH_B_CLOSURE 中“释放资源触发 `AGXSecureMemoryMap::vt+0xe8` unmap”一致；此前担心的“cache pool 地址复用假象”需在实际 oracle（Terminus 读 PTE / TLB）下区分。
- `sel 26` 再次核实 wrapper `0xa07c98c`：`w1 = scalarInput[0]` 作为资源 ID 经 `0xa09a5d8`（注意：查的是 `[AGXShared+0x88]`！`0xa09a5d8` 是队列 ID 查询而非资源查询，所以 `sel 26` 的第一个 u32 其实是 **qid**）查队列后调 `0xa0ab9c0(queue, w1=stIn[0], w2=stIn[1], ...)`，纯属队列状态/abort 设置（`stInSz=0xc`），与 PTE unmap 无关，彻底排除。

## 5. 下一步离线任务（继续纯离线）
1. 读 `0x84fae38`（AGX `queue->vt+0xd0`）所有 opcode 分支（`3, 4, 0xb, 0xe, 0x10004, 0x10002`），找出哪个分支会最终调 `0xa0ad7b4 → 0xa0a3cac`（或直接 prepare 描述符）以及它构造的描述符类型（AGX3D 还是 IOSurfaceSharedEvent）。
2. 查清 `sel 12` 创建 `IOGPUDeviceShmem` 的参数（`sIn0`/`sIn1` 分别对应 size / address / flags）与用户态可写映射方式，给出最小用户态序列：`sel 6` 建队 → `sel 12` 建命令 shmem → 写入 segment header + command → `sel 25` 提交触发 `pool_alloc`。
