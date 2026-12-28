# SPTM 路径 B 离线逆向 Session 6（2026-12-28）：官方 `rec` 记录布局、shmem 创建 ABI 与段头格式闭环

> 纯离线完成：kernelcache 24A437 反汇编 + 本地历史真机日志 `poc53/run*.log` 交叉印证 + 本机 macOS 27.0 `IOGPU.framework`（从 dyld shared cache 提取，与 iOS 同源用户态库）格式还原。全程未连真机、未持锁、未运行 Codex。

## 1. `sel 25` 提交记录（64B `rec`）的官方字段定义（用户态 `fillCommandBufferArgs` 还原）

从本机 macOS 27.0 `IOGPU.framework` 的 `-[IOGPUMetalCommandBuffer fillCommandBufferArgs:commandQueue:]` 与 `IOGPUMetalCommandQueue _submitCommandBuffers:count:` 确认，Metal 提交时传给 `IOGPUCommandQueueSubmitCommandBuffers` 的每条记录（`stride` = 队列预期的 `cmdBufArgSize`，实测为 **`0x40`**）字段如下：

| `rec` 偏移 | 类型 | 写入内容 | 内核侧消费位置 |
|---|---|---|---|
| `+0x00` | u32 | **segment list shmem 的 `shmemID`** | `0xa0ae008` 用 `w1=[rec+0]` 在 `[queue+0x488]` 查 `x20`，随后 `x20->vt+0x80()` 取基地址存 `[sp+0x58]` |
| `+0x04` | u32 | **kernel command shmem 的 `shmemID`** | `0xa0ae008` 用 `w1=[rec+4]` 查 `x21`，`x21->vt+0xa8()` 取长度、`vt+0xa0()` 取数据指针、`vt+0x98()` 取上界 |
| `+0x08` | u32 | 第三个 shmem（sideband/debug）的 `shmemID`（无则 0） | `rec+8` 非 0 才查 `x19` 并调 `x19->vt+0x80()` |
| `+0x10` | u64 | completion callback block 指针 | `0xa0ab804`/`0xa0ab90c` 传给 `0xa083a70`（signal fence 完成回调） |
| `+0x18` | u64 | 第二个 block 指针 | `0xa0ab734` 传给 fence prepare `x4=[rec+0x18]` 及 `0xa0ab930` |
| `+0x20` | u32 | 可选 residency/资源组对象 ID（非 0 时触发） | `0xa0ab4d4: ldr w1,[x24,#0x20]; cbz` → 非 0 时查 namespace 并调 `queue->vt+0x80`（disc `0x4664`） |

**纠正前序偏差**：`rec` 中 `+0x20` 的字段确实存在特殊作用（非 0 会触发额外 `queue->vt+0x80` 调用）；而内核 `0xa0ab3b4` 从 `sIn` 读 `qid`（`+0`）、`count`（`+0x10`）、`stride`（`+0x18`），并从 `sIn+0x20` 指向的记录缓冲开始按 `stride` 遍历记录。

## 2. `sel 12` 创建 shmem 的真实参数与返回（真机 `poc53` 日志实锤）

- Table A `sel 12`：`sInCnt = 2`（2 个 u64 `scalarInput`）、`stInSz = 0`、`sOutCnt = 0`、`stOutSz = 0x10`（16 字节结构输出）。
- 真机 `poc53/run5.log` 实测：对每个新打开的 `clientType=1` 连接：
  - `sel 12` `sIn = {1, 0x10000}` → **`rc = 0`**，`out+8` 处 u32（代码记作 `id8`）= **1**，`out+12` 处 u32（`id12`）= **1**；
  - `poc53/run3.log` 打印 `stOut` 前 8 字节为 **`f0 = 0x10b99c000`**（即用户态可直接读写的内存指针！每个连接各自的 `f0` 不同：`0x10b99c000`、`0x10b9ac000`、`0x10b9bc000`，页对齐）！
- 内核侧核对（`0xa09a1e4`）：
  - `out+0`（u64）：调 `0xa086970(shmem)` 写入 → 取 `shmem+0x48`（mapping）的 `vt+0x78` 返回值，**就是映射到本进程的用户态虚拟地址**（因此创建后无需再调 map selector，直接写指针即可！）。
  - `out+0xc`（u32）：调 `0xa0798c8([AGXShared+0x78], shmem)` 把 shmem 注册进 **`[AGXShared+0x78]` namespace** 得到的整数 key——**这正是 `sel 25` 的 `0xa0ae008`（通过 `[queue+0x488]` 查 `[AGXShared+0x78]`）查找 `rec+0`/`rec+4` 时用的 ID**！
  - 参数 `sIn = {1, 0x10000}` 走的是 `AGXShared::vt+0xa8` 的非 2 分支（`x3 = sIn1` 不为 2），创建 **`IOGPUDeviceShmem`**（实例大小 `0x68`，实例 vptr `0x830f030`），其长度 `vt+0xa8` 为 `IOMemoryDescriptor` 长度。

## 3. Stage 2F 失败的直接原因与触发 `pool_alloc` 的条件

- Stage 2F（`steal_gart.mm`）在 `sel 12 {1, 0x10000}` 成功后，**没有往 `0x10b99c000` 这块可写内存里写任何数据**（内存为全 0 或驱动默认内容），只把 `rec+0=rec+4=1` 提交给 `sel 25`。
- 内核 `0xa0ae008` 确实查到了 `id=1` 对应的 `IOGPUDeviceShmem`（没报 `status=9`），并尝试解析它的段头；由于 shmem 内容全零（`[seg+0xc]` 控制字为 0、且内部游标/引用计数状态导致在 `0xa0ae480`/`0xa0ae2b8` 直接退出循环），**没有调用 `queue->vt+0xa8` 或 `queue->vt+0xc8` 去提交命令描述符**，所以最后 `queue+0x520` 保持 0，`status=0`。
- **推论**：要让 `sel 25` 真正触发 `pool_alloc`，不需要换 selector，也不需要 70 个连接盲试，只需：
  1. 在**单个连接**上 `sel 6` 建队列 + `sel 12 {1, size}` 创建一块 shmem，记下返回的用户态指针 `p = *(uint64_t*)out` 和 `id12 = *(uint32_t*)(out+12)`；
  2. 在指针 `p` 指向的内存里写入合法的两层格式：
     - **第一层：外层 segment 描述头（供 `0xa0ae2ec` 循环解析，`rec+4` 对应的 `x21` 的数据流）**
       - 控制字在 `+0xc`（u32）：
         - bit31（`1<<31`）：是否最后一段（**置 1** 使处理完本段后退出外层循环，见 `0xa0ae4a8` `eor w8, w13, #1` → `tbnz` 不跳回循环）；
         - bit30（`1<<30`）：**必须保持 0**（为 0 时进入 `w8' == 0` 的类型 0 分支；若 bit30=1 则 `w10 & (lsl w9 asr #31)` 会变成非 0 走其它类型）；
         - 低 30 位（`ctrl & 0x3fffffff`）：**段总长度 `L`（含 16B 头）**，要求 `0x10 <= L <= shmem剩余长度`（否则会置 `status = 10`）。
       - 推荐测试值：若 shmem 内只放一个段，`ctrl = 0x80000000 | L`。
     - **第二层：段内的命令流**（当外层走类型 0 时由 `0xa0abe8c` → `queue->vt+0x90` → `0xa0abcdc` `processSegmentKernelCommands` 解析）
       - 每条命令 8 字节头：`+0` u32 = **opcode**，`+4` u32 = **`command_size`**（必须 `>= 8` 且 4 字节对齐 `&3 == 0`，且 `cur + command_size <= end`；源码字符串已确认 `sIOGPUKernelCommand` 的 `command_size` 字段在 `+4`）；
       - 已确认的普通小命令 opcode（用户态官方编码器 + 父类 `0xa0abb38` 核对）：
         - opcode `3`（SignalSharedEvent）、`4`（WaitSharedEvent）等由 AGX 特判；
         - opcode `0x10000`（外层 8B 头值为 `0x10000`）：在 `0x84fc080`（`queue->vt+0xa0`）中进入**大命令/子类型分发**分支，按子结构 `[x19+0xb0]` 的 `type` 值分发：
           - `type == 2` → 调 **AGX3D factory `0x84fd8f4`**（创建 AGX3DCommandDescriptor，其 prepare 会调 `pool_alloc`）；
           - `type ∈ {1, 3, 6, 7}` 各有专门分支（如 `3` 走 `0x84fc3f0`，`7` 走 `0x84fde94`）；
           - 其他 `type`（`!=1,2,3,6,7`）走 `0x84fc670` → **AGXCL factory `0x84fdc90`**（创建 AGXCLCommandDescriptor，其 prepare 也调 `pool_alloc`）。

## 4. 两条可上机前离线准备好的最小验证思路（小规模 2–3 连接）

- **路线 A（直接续用 `sel 12` shmem + `sel 25`）**：构造上述外层段头 + 内层命令（优先试能创建 descriptor 的 `0x10000` 大命令块，或直接用 Metal 正常 `MTLCommandBuffer.commit` 产生的 shmem ID 做对照实验）。
  - 注意：`0x84fc080` 入口要求 **`[queue+0x548]` ∈ {0, 1, 3, 7}**（否则进 `0x84fc2dc` 置 status=0x10）以及 `[queue+0x44c] != 5`；建队时 `sIn`（`newCommandQueueArgs`）可能决定这些字段，需离线核对 `sel 6` init `0x84fa588` 对 `[queue+0x44c]`、`[queue+0x548]` 的写入来源（`[queue+0x44c]` 在 `0xa0ab66c` 处由 `0xa09ccd8` 返回状态更新）。
- **路线 B（纯 Metal API 对照）**：直接用 Metal 创建 `MTLCommandQueue`（它通过 Apple 私有客户端通道而非我们打开的普通 `clientType=1` 连接？需要核对 Metal queue 的 `IOGPUCommandQueue` 是否在同一个 `AGXDeviceUserClient` 连接下——若是，Metal 正常提交一次 compute command buffer 就会在它的 shmem 里填好完整的 segment + `0x10000` 命令块，我们可以**只读查看该 shmem 的字节内容**，直接抄它的真实二进制命令模板！这是最快拿到 100% 正确 `0x10000` 命令块字节的方法）。

## 5. 立即可做的下一步离线动作（不需要真机）
1. 反汇编 iOS kernelcache 中 `sel 6` 队列 init 链（`0x84fa588` / `0xa0aac98`）对 `[queue+0x44c]` 和 `[queue+0x548]` 的设置值，确认默认 `clientType=1` 建队是否满足 `0x84fc080` 的前置条件；
2. 解析 `0x84fd8f4`（AGX3D factory）和 `0x84fc670` 的 AGXCL factory 入参要求（`x3` 结构体里必填字段），看能否直接手搓最小 `0x10000` 命令块；
3. 查 `AGXPerfCtrSamplerGen15`（`0x856fb94` acquire / `0x856fad8` release）的用户态入口（vtable `0x7f302c0` / `0x7f303c0` 对象从哪个 selector 创建），如果它可以直接按句柄 acquire/release，将是比命令流提交简单 10 倍的占槽 + `refcount` 归零（steal 准备）工具。
