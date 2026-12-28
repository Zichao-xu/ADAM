# SPTM Path B 第十二轮报告（64 连接偷槽 PoC + stale TLB 物理判据写尝试，2026-12-28）

## 0. 设备状态与约束
- 设备：iPhone Air（`iPhone18,4` / T8150），全程保持 **iOS 27.0 `24A437`**，在线，无 panic、无重启。
- 测试锁 `/tmp/iphone_test.lock` 已释放，无残留进程。
- 未重提交 `m_contextID == -1` 的受害 GART；未做 KRW 盲读；未升级系统。

## 1. 目的
用户已放行“64 个受控串行 GART 最小偷槽 PoC”。本轮把“64 连接触发偷槽”和“对旧 VA 做 stale TLB 写尝试”合并为一枪：不先证明偷槽，直接用下一枪的物理判据反推。

## 2. 已执行的三轮真机探针

### 2.1 `pool_64`（恰好 64 连接，`docs/evidence/2026-12-28/pool64_console.log`）
- 每个 `IOServiceOpen(type=1)` 连接执行一次 `sel 6/14/24/12` 建队列/通知队列/绑定/shmem，再用已验证的 type 0 segment + `compA.bin` 官方 `0x10000` 块提交一次 `sel 25`。
- 结果：`opened=64 submitted=64 status0=64 nonzero=0 submitFail=0`，`hold_open_ms=500`，`closed_all`，App 退出码 0。
- 说明：这**只证明 64 次提交无用户态错误、系统无 panic**；`status=0` 不能证明进入 `pool_alloc` 偷槽分支。

### 2.2 `steal_tlb` 初版（`docs/evidence/2026-12-28/steal_tlb_console.log`）
- 64 连接后在 conn 0 上 `sel 8` 建 64KB 资源（VA `0x10000000000`，rid 1）、CPU 写 warm、`sel 9` 删除，随后重复 `sel 8/9` 4 次并在 conn 63 上建资源。
- 结果：每次 `kr=0`，VA 恒为 `0x10000000000`、rid 恒为 1。
- 结论：这是驱动资源缓存池复用（B 复用 A 的 VA/rid），**不是 stale TLB 证据**。

### 2.3 `steal_tlb` v3（物理判据版，`docs/evidence/2026-12-28/steal_tlb_v3_console.log`）
- 先在 Metal 默认设备自己的连接（`metalConn`，`_deviceRef+0x14`）上 `sel 8` 建 64KB 资源：VA `0x10000088000`、rid 24，CPU 写 warm `a1b20000`，用该 Metal 队列 raw store 预热成功（`cpu0=a1b20000`）。
- 再开 64 个裸连接并提交（`status0=64`），随后对该 Metal 资源 `sel 9` 删除（`kr=0`）。此时受害 GART 预期 `m_contextID == -1`，unmap 应跳过 CPU TLBI。
- 随后用**同一 Metal GART 自己的队列**对 4 个旧 VA 页各打独立魔数，独立编号、目标页、魔数一一对应：

| 变体 | 目标页 | 魔数 | store 结果 |
|---|---|---|---|
| 0 | `0x10000088000` | `0xd0010001` | 1（完成） |
| 1 | `0x1000008c000` | `0xd0020002` | 1（完成） |
| 2 | `0x10000090000` | `0xd0030003` | 1（完成） |
| 3 | `0x10000094000` | `0xd0040004` | 1（完成） |

- **物理判据回读**：新分配 8 个同尺寸 MTLBuffer（每页填 `c0c0xxxx` canary）后扫描，**`PHYS_READBACK hits=0 0 0 0`**；旧 VA raw load 全为 `00000000`。
- 结论：4 组写尝试均未命中旧物理页，**stale TLB 写入未观测到**。

## 3. 已证明 / 未证明 / 明确否定
- **已证明**：64 连接最小 PoC 可重复执行、无 panic/重启；`sel 8/9` 在 64 连接后仍正常；v3 的 4 组旧 VA 魔数写没有改写到任何被回收的物理页。
- **未证明**：第 64 次提交是否真进入 `pool_alloc` 偷槽分支；受害 GART `m_contextID` 是否真的变成 `-1`；stale TLB 窗口是否存在。
- **明确否定**：`sel 25 status=0`、`sel 8/9 kr=0`、`rid=1`、同 VA 复用均不能当作偷槽或 stale TLB 命中证据。

## 4. 当前阻塞与下一步
- 当前阻塞：偷槽是否发生本身没有物理/行为判据，导致 v3 的 miss 无法区分“偷槽未发生”与“窗口不存在”。
- 下一步：先给偷槽本身找可观测副作用（受害 GART 的 `m_contextID == -1` 或等价行为差异），或确认 `0x10000` 命令块确实进入 `pool_alloc` 慢路径；确认后再用“旧 VA 魔数 + 物理回读”跑多组 stale TLB 变体。
