# SPTM Path B 第十一轮报告（`queue+0x548` 命令可控实证、跨连接 GART 隔离验证与子 GART 门控排除，2026-12-28）

## 0. 约束与设备状态
- 全程未跑 64/70/72 连接，未用 KRW 盲读，未用 Codex；未对 `m_contextID=-1` 受害 GART 重提交。
- 测试期间有一次用户态 GPU 命令跨地址空间重放在 GPU 固件层触发 `BIF0 page fault`（`bug_type=284`），GPU 固件自动恢复，**手机未发生系统重启/内核 panic**，系统版本保持 **iOS 27.0 `24A437`**，设备在线可用，测试进程均已退出。

## 1. 队列类型字段 `queue+0x548` 可通过内核命令从用户态修改（已真机实证）
### 离线定位（PAC discriminator 全库校准）
- 虚函数表偏移统一标定：基类 `IOGPUCommandQueue` vptr = `0x8311b48`（`vt+0xd0` = `0xa0ac62c`，PAC disc `0xfa0f`）；AGX 队列子类 `AGXCommandQueue`（metaclass `0xb902238`，大小 0x8b0）实例 vptr = `0x7f23c98`。
- `0xa0ac62c(queue, block_start, block_end)` 是按 `{u32 opcode, u32 size}` 解析的 segment command 分派器（opcode `2..0x12` jump table 位于 `0xa0adba0`）。
- 在 AGX 队列 `0x84fae38`（`vt+0xd0` override）中，**opcode `9`**（不在 3/4/11/14/0x10004/0x10002 内）跳到 `0x84fb740`（跳过 `0x84fb73c` 的 `ldp`），此时 `x21/x20` 保持入口保存的块区间 `[x1, x2)`，因此**直接尾调 `0xa0ac62c(queue, block, block+size)`**。
- `0xa0ac62c` 的 case `9`（表项 index 7 → `0xa0ac7c8`）：要求 `size - 8 >= 8`（`size >= 16`）且 `*(uint64_t*)(block+8) < 0x10`（否则 `0xa0ad534` 置 `status=10`），然后调用 `queue->vt+0xb8(queue, val)`（AGX 为 `0x84fbbdc` → 基类 `0xa0ab990`）。
- 基类 `0xa0ab990` 调映射函数 `0xa39bb18`（`x8=((x>>1)&2)|x; x0=((x8>>1)&1)|x8`），该位运算将所有 `0..15` 输入映射到集合 `{0, 1, 3, 7}`（`0→0, 1→1, 2/3→3, 4..15 均映射到 3 或 7`），结果写入 `queue+0x548`。

### 真机验证
在同一连接分别建独立队列，用外层 type 1（`ctrl=0xc0000001`）提交 `{op=9, size=16, payload_u64=val}`：
- `val = 0..15`：全部返回 **`status = 0`**；
- `val = 16, 32, 100`（≥0x10 触发越界检查）：精确返回 **`status = 0xa`（10）**！
这证明 `op=9` 的 segment 命令确实被 `0xa0ac62c` 消费，并将 `queue+0x548` 改写为我们指定的映射值（`0` 或 `1` 或 `3` 或 `7`）。

## 2. 子 GART（`GART+0x318/320/328`）门控分析：默认配置下不启用
- `queue+0x548` 的作用链已完全核实：descriptor init 时 `desc+0x170 = [queue+0x548]`；`pool_alloc` 前调 `GART->vt+0x158(GART, desc->+0x170)` = `0x8564004`。
- `0x8564004`：仅当 `[accel + 0x10bb4]` bit0 = **1** 时调 `GART->vt+0x150`（`0x855b340`：type 0 → 主 GART，`1` → `[GART+0x318]`，`3` → `[GART+0x320]`，`7` → `[GART+0x328]`）；否则回落返回主 GART。
- 子 GART 的创建（`0x85801cc` → 三次调 `provider->vt+0x5e8`（`0x84d8140`）新建 `AGXGartG18P` 实例）同样要求 `[accel+0x10bb4]` bit0 = 1 且 `[GART+0x40]` bit1 = 1。
- 全库扫描 `accel+0x10bb4` 字节：代码中只有 7 处 `ldrb` 读取（全是门控检查），**没有任何 `strb` 或立即数写入点将其设为 1**（设备树/配置拷贝未打开该特性）。因此真机上 `GART+0x318/320/328` 为 NULL，即使 `queue+0x548` 被设为 1/3/7，`pool_alloc` 仍使用主 GART（一个 `IOServiceOpen` 连接只有 1 个参与 context pool 的 GART）。真机实测 `queue+0x548 = 0/1/3/7` 下提交 compute 命令流均正常返回 `status=0`（无异常）。

## 3. 跨连接 GART 隔离真机实证（含一次 GPU 固件自恢复事件）
- 方法：拦截 Metal compute pass（写 `0x77770000|i` 到 `MTLBuffer`），在 Metal 原连接上手动 `sel 25` 重放成功（`MTLBuffer` 被写入预期魔数）；随后将同一份 `shA/shB` 字节拷入**另一个全新 `IOServiceOpen` 裸连接**的 `sel 12` shmem 并在裸队列重放。
- 结果：触发固件 **`BIF0 page fault`（`bug_type=284`）**（故障读地址落在 Metal GART 的 `MTLBuffer` GPU VA 范围），GPU 固件自动重启恢复，`status` 写入前日志中断，手机本身未重启。
- 结论：
  1. **不同 `IOServiceOpen` 连接的 GART 页表/地址空间严格隔离**（Metal 的 GPU VA 在裸连接的 GART 中未映射）；
  2. **裸连接上的 `0x10000` compute descriptor 提交确实穿透了内核 prepare（含 `pool_alloc`）并下发到了 GPU 硬件执行**。

## 4. 完整池触发链确认与剩余唯一路径
- 描述符 `prepare`（`vt+0x90`，含 `pool_alloc`）并非在 `0x84fc080` 解析阶段调用，而是在命令分发到硬件 ring 时由 `0xa0a3d5c`（`0xa0a3cac` 函数内）和 `0xa091660`（`0xa091564` 路径）虚调用（PAC disc `0xbed3`）。
- 因此：**裸连接通过 type 0 segment 提交完整 `0x10000` 命令块、使其下发硬件执行，就是触发 `pool_alloc` 的确定性通道**。
- 由于子 GART 默认关闭、每个连接仅 1 个主 GART 参与池分配，且 `m_contextID` 一旦分配只有「被偷」或「GART teardown（会压回 `free_stack`）」两种途径变回 `-1`，触发偷槽在数学上依然需要 **63 个同时持有槽的 GART + 第 64 个慢路径触发**。
