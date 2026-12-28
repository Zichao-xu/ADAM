# SPTM 离线逆向第七轮报告（2026-12-28）

- 全程纯离线：未连接 iPhone Air、未持有 `/tmp/iphone_test.lock`、未运行 Codex。
- 本地 Mac 实验：仅在 macOS 本机用 Metal 提交一次普通 blit + signalEvent，并用 ObjC method swizzle 读取用户态 `IOGPUMetalCommandBuffer` 的私有 shmem 缓冲区（只读用户态内存），不涉及 iPhone。

---

## 1. `0xa0ae008`（`sel 25` 尾跳父类提交）的外层循环逐条精确语义

完整反汇编 `0xa0ae100..0xa0ae654` 核实，外层从 `x21`（`rec+4` 资源 ID 在 `[AGXShared+0x78]` namespace 查到的 `IOGPUDeviceShmem` 对象）的 `vt+0xa0`（内核映射基址）读取数据，从 `x20`（`rec+0` 资源 ID 查到的 shmem）的 `vt+0x80`（`getKernelAddress + [shmem+0x50]`）读取基址存 `[sp+0x58]`。

### 前置条件（任一失败都会写 `queue+0x520 = status`）
1. `x21->vt+0xa8()`（shmem 长度 `x26`）：若为负（bit63=1）→ `status = 9`。
2. `x21->vt+0xa0()`（命令数据基址 `x28`）、`x20->vt+0x80()`（基址 `[sp+0x58]`）必须非零；若 `rec+8 != 0` 则 `x19 = lookup(rec+8)` 的 `vt+0x80()` 也必须非零，否则 `status = 8`。
3. 长度 `x26` 必须 `>= 0x10`，进入循环（`x23 = 0` 记录已消费偏移，`x24 = x28` 当前指针）。

### 16 字节块头结构（已由官方真实字节流模拟验证）
每块头在 `cur` 处：
```
+0x00: u64 tag
+0x08: u32 pair_count (w28)
+0x0c: u32 ctrl
```
`ctrl` 解码：
- `w13 = ctrl >> 31`（bit31：是否为最后一块，`last`）；
- `bit30`：类型选择位；
- `w10 = ctrl & 0x3fffffff`；
- 若 `bit30 == 0`：`type = 0`，`w27 = w10`（块总字节长，要求 `>= 0x10` 且 `<= x26`）；
- 若 `bit30 == 1`：`type = w10`（1 或 2；`0` 时走 `0xa0ae414` 分支）。

#### `type == 1`（官方主要使用的分支）
- 块字节大小 = `0x10 + pair_count * 8`（从 `x26` 剩余长度中扣除，不够则 `status = 10`）。
- `x20->vt+0x98()`（`IOGPUDeviceShmem` 返回 `[shmem+0x58]` 长度）作为区间上界 `x27`。
- 从 `cur + 0x10` 起遍历 `pair_count` 对 `(u32 start, u32 end)`：
  - 要求 `start <= end && end <= x27`（不满足跳过该对，不报错）；
  - 调用 `queue->vt+0xc8(queue, base_x20 + start, base_x20 + end)`（disc `0x6d`）。
- 游标前进 `0x10 + pair_count * 8`，`last == 0` 且剩余 `>= 0x10` 时继续下一块。

#### 官方真实样本验证（本机 Mac Metal 抓取）
`kc` shmem 模拟结果：
```
off=0x000  tag=0x5e2f8862  cnt=1  ctrl=0x40000001 -> type=1 last=0 pairs=[(0x0, 0xac)]
off=0x018  tag=0x5e2f8862  cnt=1  ctrl=0x000000f0 -> type=0 w27=0xf0 (非 last，前进 0xf0 到 0x108)
off=0x108  tag=0x5e2f8862  cnt=1  ctrl=0xc0000001 -> type=1 last=1 pairs=[(0x404, 0x41c)]
```
循环推进与官方内存 100% 吻合，证明对游标公式（type 0 前进 `w27`，type 1 前进 `0x10+8*count`）的理解完全正确。

---

## 2. `queue->vt+0xc8`（`0xa0adee0`）与 `vt+0xd0` 命令块格式

`0xa0adee0(queue, x1=start, x2=end)`：
- 循环检查 `queue+0x520 == 0`；
- 要求剩余 `>= 8`；
- `size = *(u32*)(cur + 4)`，要求 `size >= 8`、`(size & 3) == 0`、`cur + size <= end`（溢出 `carry` 检查）；
- 调用 `queue->vt+0xd0(queue, cur, cur+size)`（disc `0xfa0f`）；
- `cur += size`，直到 `cur >= end`。

`IOGPUCommandQueue` 父类的 `vt+0xd0` 实现为 `0xa0ac62c`（AGX 覆写为 `0x84fae38`，特殊 opcode 转交父类）：
- 读 `+0` u32 `opcode`（`w24`）并前进 8 字节，`x21 = (end - (cur+8))` 为 payload 长度；
- 跳转表（`0xa0adba0`）处理 `opcode ∈ [2, 18]`：
  - `opcode = 0x11`（17）：payload `>= 0xc`（块总长 `>= 0x14`）→ 跳 `0xa0ad58c`，若 `queue+0x578 == NULL` 则调 `0xa0a3948` 创建 **`IOGPUMappingCommandDescriptor`**（metaclass `0xb9d33c0`，实例大小 `0x180`，实例 vptr `0x8310770`），存入 `queue+0x578`。
  - `opcode = 0x12`（18）：全局标志 `[0xfffffe000b9d34f0]`（当前为 `0`）为 0 且 payload `>= 0x10`（块总长 `>= 0x18`）→ 跳 `0xa0ad33c`，要求 `queue+0x578 != NULL`，执行映射命令并调 `0xa0a3cac(queue+0x578)` → `desc->vt+0x90`（`IOGPUMappingCommandDescriptor` prepare `0xa0a24f0`）→ `queue->vt+0x138` 收尾。
  - `opcode = 3 / 0xb / 0xc / 0xd`：处理资源映射列表更新（`UpdateMappings`，在 `0xa0acbc8..` 处也引用/使用 `queue+0x578`）。

### 关于 `pool_alloc` 触发路径的边界（诚实结论）
- `IOGPUMappingCommandDescriptor::prepare`（`0xa0a24f0`）本身**不直接调用 `pool_alloc`**；它遍历内部子描述符数组 `[desc+0x28]`，对每个子描述符调用 **`child->vt+0x108`** 做参数/句柄打包。
- 真正调用 `pool_alloc` 的 **AGX3D（`0x84cc1f8`）/ AGXCL（`0x84f2a60`）/ IOSE（`0x8583430`）prepare（`vt+0x90`，PAC disc `0xbed3`）** 只有两个内核调用点：
  1. `0xa0a3cac`（通过 `desc->vt+0x90` disc `0xbed3` 调用，输入来自 `sel 55` 的 `AGXShared+0xe8` 链表或 `queue+0x578` 提交流）；
  2. `0xa091564`（位于 GPU 硬件命令 ring 后端提交流，由 `0xa0951f8` 在 ring doorbell 处理中调用，最终由 ring 虚方法 `0xa091e58`（vtable 槽 `0x7f38c78`）触发）。
- **结论**：在 `sel 25` 的 `rec` 中伪造复杂 `AGX3D` 大命令块并非唯一可行路径；更直接的方式是让正常 Metal `MTLCommandQueue` 提交包含 **compute / render（AGX3D）或 CL（AGXCL）工作负载**的 CommandBuffer，使驱动通过正常 ring 提交去 prepare 这些 descriptor（prepare 时 `gart` 取 `[desc+0x10]→+0x158`，对应 GART 的 `m_contextID` 首次为 `-1` 时分配池槽）。

---

## 3. Context Pool 完整结构汇总（供只读 KRW oracle 直接读取）

`pool` 基址 = `AGXAcceleratorG18P * accel + 0x13838`（或 `pool+0x00` 存 accel 指针）：
| 偏移 | 类型 | 含义 | 初始值 |
|---|---|---|---|
| `+0x00` | ptr | accel 对象指针（`[pool+0]->vt+0x158` 用于满池通知） | `accel` |
| `+0x08` | lock ptr | 互斥锁 | 分配的锁 |
| `+0x10` | u32 | `N`（总槽数） | `accel->vt+0x780()`（预期 64，以真机读数为准） |
| `+0x14` | u32 | `min_limit` | `1` |
| `+0x1c` | u8 | `full_flag` | `0` |
| `+0x20` | u32* | `req_idx → ctx` 映射数组（长度 N） | 全 `-1` |
| `+0x28` | u64* | 句柄数组（带 generation 位域，`N=64` 时 `shift=58`） | 代次编码初值 |
| `+0x30` | ptr* | `owner GART` 数组（长度 N） | 全 `NULL`，`owner[0]=default_gart` |
| `+0x38` | u32* | `refcount` 数组（长度 N） | 全 `0`，`refcount[0]=1` |
| `+0x40` | u32* | `free_stack`（LIFO 栈，长度 N-min_limit） | 底→顶为 `63, 62, ..., 1` |
| `+0x48` | u32 | `free_top`（栈顶索引，-1 表示空） | `62`（`N-min_limit-1`） |

**GART 对象（`AGXGartG18P`）**：
- `m_contextID` 在 **`gart + 0x230`**（u32，`-1` = 未绑定/被偷走）。
- GART setter `vt+0x128`（`0x857e948`）负责写 `m_contextID` 并同步 accel。

**回收与偷槽不变量（已离线验证）**：
1. `pool_release` 只减 `refcount`，**不把槽推回 `free_stack`** → 提交完成后槽位呈 `owner != NULL` 且 `refcount == 0`。
2. 唯一运行期入栈点 `0x856557c` 在 GART 销毁/解绑路径（`0x857fe40`），会清 `owner[ctx]=NULL`、`m_contextID=-1`、代次+1、清 `pool+0x20` 中等于该 ctx 的项，再 `free_top++` 压栈。
3. `pool_alloc` 优先弹 `free_stack`（`LIFO`，先弹 `1`）；栈空后扫 `ctx = min_limit(1) .. N-1` 找 `refcount == 0` 的槽偷走：先对被偷 GART 调 `vt+0x128(old_gart, -1)`（把受害 `m_contextID` 写成 `-1`），再绑给新 GART。`ctx = 0` 永不被偷。
4. 偷不到任何 `refcount == 0` 槽时置 `full_flag = 1` 并返回 `-1`；之后有槽 `refcount` 减到 0 会触发 `[accel+0x158]` 通知回调。

---

## 4. 后续上机最小验证方案（设计稿，未经用户批准绝不上机）

- 使用 Terminus `krw_kreadbuf()`（只读接口，不改内核内存）实现 pool oracle：
  1. 定位 `accel`（`pool+0x00 == accel`，可通过 pool 字段自校验不变量确认：`[pool+0x14]==1`、`N` 合理、`owner[0]` 非空且 `*(uint32_t*)(owner[0]+0x230) == 0`、`refcount[0] >= 1`）；
  2. 每次测试前后只读 dump `N`、`full_flag`、`free_top`、`owner[0..N-1]`、`refcount[0..N-1]`，并对每个非空 `owner[i]` 只读读取 `m_contextID`。
- 小规模步进（2–3 个独立 GART/连接，**严禁 64/70/72**）：
  - Step A：验证正常 Metal compute/render 提交是否使新 GART 分配到池槽（`owner` 数组新增非空项且对应 `m_contextID` 从 `-1` 变为槽号，提交完成后 `refcount` 回落到 0 而 `owner` 保留）；
  - Step B：验证栈弹出顺序（新分配先拿 `free_top` 处槽位）与 `pool_release` 的 `refcount--` 行为；
  - Step C：只有在只读 oracle 确认存在 `refcount==0` 槽位后，才用 1 个新 GART 触发一次分配观察是否偷槽；**对 `m_contextID` 已变 `-1` 的受害 GART 绝不重提交**。
