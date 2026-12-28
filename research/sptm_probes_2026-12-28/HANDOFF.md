# SPTM Path B — 未完探针交接（2026-12-28 17:05 更新）

> 状态：Session 11 已归档提交 `b0bb83e` / 定时归档 `e53b9fa`；其后启动的探针因模型限流中断，未产出最终报告。本目录仅归档**去敏后的源码**（不含 `ent.plist`、`.mobileprovision`、`.app` 及设备 UDID / Team ID），供恢复后的会话直接接续，不代表任何未证实结论。

## 已坐实（Session 8–11）
- `sel 25` 可真机执行用户态写入 shmem 的 type 0 / type 1 段目录与命令流；Metal 真实编码可被 hook 后在原连接重放，GPU 真执行（写内存 + 事件 signal）。
- `op=9` segment 命令可控改写 `queue+0x548`（`val 0..15 → status=0`，`>=0x10 → status=10`）。
- 跨连接 GART 严格隔离；`0x10000` compute 块穿透内核 prepare（含 `pool_alloc`）到硬件。
- 每 `IOServiceOpen(type=1)` 连接 = 1 个独立 `IOGPUDevice` + 1 个主 GART；子 GART 门控 `accel+0x10bb4` bit0 无写入点，真机默认关闭。
- 偷槽数学：`free_stack` 63 槽（1..63），第 64 次慢路径 `free_top=-1` 触发偷槽扫描；`pool_release` 只减 `refcount` 不回栈。
- 用户已明确放行「64 个受控串行 GART 的最小偷槽 PoC」（非盲测）。

## 未完探针（按目录，均为已编译、结果未归档）
| 目录 | 用途 | 已知状态 |
| --- | --- | --- |
| `multi_inst` | 同一 `io_service_t` 多次 `initWithAcceleratorPort:` 创建多个 `MTLDevice` / GART | dev[0] 独立 Metal 设备完整跑通（GPU 写 `0xaabb0000..0xaabb000f` 成功）；dev[1] 段错误 Signal 11，原因疑为同一个 `io_service_t` 复用参数不当，待查 `IOGPUMetalDevice::initWithAcceleratorPort:` |
| `pool_verify` | 同一服务下多次建 `MTLDevice` 的干净多实例验证 | 输出目标 `clean_multi.log`，无结果归档 |
| `mtl_priv` | 直接调 `IOGPUDeviceCreate` / `IOGPUCommandQueueCreate` 建多 dref | 输出 `devs3.log`，无结果归档 |
| `res_create` | `IOGPUDeviceCreate` + `IOGPUResourceCreate` + GPU VA 查询 | 输出 `res.log`，无结果归档 |
| `blit_raw` | 私有 IOGPU API 建资源并做 raw blit | 输出 `blit_raw.log`，无结果归档 |
| `blit_cap` | 捕获官方 Metal `blitA.bin` / `blitB.bin` 命令 shmem 内容 | 输出 `blitA.bin` / `blitB.bin`，无结果归档 |
| `shmem_addr` | 核对 `sel 12` 返回的用户态指针与 `MTLBuffer.gpuAddress` | 输出 `shaddr.log`，无结果归档 |
| `raw_compute` | 裸连接 `sel 6/14/24/12` + compute 提交 | 源码归档，无结果归档 |
| `pool_70` | 多连接池耗尽 / 偷槽验证骨架 | 输出 `pool70.log`，**未运行**，注意 64/70/72 连接红线 |
| `pool_64` | 恰好 64 连接受控偷槽 PoC（Session 12） | 已跑：64/64 `status=0`、无 panic；**不能证明偷槽** |
| `steal_tlb` | 64 连接后受害 GART stale TLB 写尝试（Session 12，3 版） | 已跑：4 组旧 VA 魔数写后物理回读 `hits=0 0 0 0`，未命中 |
| `gart_vis` | GART 状态可视化探针 | 输出 `gart_vis.log`，无结果归档 |
| `props_check` | 读取 `AGXAcceleratorG18P` 属性并检查 `clientType=1..6` | 输出 `props2.log`，无结果归档 |
| `qin_scan` | `sel 6` `qIn` 参数扫描 | 源码归档，无结果归档 |
| `sel25_intercept` | Metal `_submitCommandBuffers:count:` hook + 原连接 `sel 25` 重放 | 含 `compute_main.mm` / `dump_main.mm` / `empty_kernel_main.mm` 等变体 |

## Session 12 真机结果（2026-12-28 16:35–17:00）
- 设备保持 iOS 27.0 `24A437`，在线，无 panic、无重启；测试锁已释放。
- `pool_64`：64 个全新 `IOServiceOpen(type=1)` 连接，每个一次 type 0 segment 提交，`opened=64 submitted=64 status0=64 nonzero=0`，正常退出。**仅证明提交无用户态错误，不证明偷槽。**
- `steal_tlb` 初版：64 连接后 `sel 8/9` 在 conn 0 上 `kr=0`，连续 4 次复用同一 VA `0x10000000000` / rid 1，属驱动资源缓存池复用，非 stale TLB。
- `steal_tlb` v3（物理判据）：先在 Metal 默认设备自己的连接上 `sel 8` 建 64KB 资源（VA `0x10000088000`，rid 24）、CPU warm `a1b20000`、Metal 队列 raw store 预热成功；64 连接提交后 `sel 9` 删除（`kr=0`）；再用同一 Metal GART 自己的队列对 4 个旧 VA 页各打独立魔数（`0xd0010001..0xd0040004`），命令缓冲均 `store_result=1`；**物理回读 8 个新分配 MTLBuffer 的 canary，`PHYS_READBACK hits=0 0 0 0`**，旧 VA raw load 全 0。**未命中，不能宣称偷槽或绕过 SPTM。**

## 恢复后的优先顺序（Session 12 后更新）
1. **先让“偷槽发生”具备物理/行为判据**：64 连接已跑完、无 panic，但 `status=0`、`sel 8/9 kr=0`、`rid=1` 都不算证据。下一步要证明受害 GART 的 `m_contextID == -1`（或等价可观测差异），或确认 `0x10000` 命令块确实进入 `pool_alloc` 慢路径。`multi_inst` 原生多 `MTLDevice` 路线已因用户态 SIGSEGV 降级，不再优先。
2. **再做 stale TLB 窗口验证**：在偷槽可确认的前提下，用“旧 VA 打魔数 + 物理页回读”判据跑多组变体（每组独立编号、目标页、魔数）。
3. 始终不重提交 `m_contextID == -1` 的受害 GART；不用 KRW 盲读未知 tag 内核堆；死守 `24A437`。

## 硬约束
- 设备保持 iOS 27.0 `24A437`，不升级。
- 不碰 `/tmp/iphone_test.lock` 以外的并发真机会话。
- 复现实验前先备份；所有日志按现有 `docs/evidence/` 约定归档。
