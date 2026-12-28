# SPTM Path B — 未完探针交接（2026-12-28 14:40）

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
| `gart_vis` | GART 状态可视化探针 | 输出 `gart_vis.log`，无结果归档 |
| `props_check` | 读取 `AGXAcceleratorG18P` 属性并检查 `clientType=1..6` | 输出 `props2.log`，无结果归档 |
| `qin_scan` | `sel 6` `qIn` 参数扫描 | 源码归档，无结果归档 |
| `sel25_intercept` | Metal `_submitCommandBuffers:count:` hook + 原连接 `sel 25` 重放 | 含 `compute_main.mm` / `dump_main.mm` / `empty_kernel_main.mm` 等变体 |

## 恢复后的优先顺序
1. 先查 `multi_inst` 的 dev[1] SIGSEGV：离线从 macOS dyld shared cache 提取 `IOGPU` / `Metal` 符号（`/tmp/dyld_ext/` 已提取过），确认 `initWithAcceleratorPort:` 的正确 port 参数；若单进程能拿到多个独立 GART，可用远小于 64 的连接数凑满池，避免红线。
2. 若多实例路线 30 分钟内无结论，直接执行用户已放行的 **64 个受控串行 GART 最小偷槽 PoC**（`pool_70` 骨架需按 64 而非 70 调整），观察受害 `m_contextID` 是否变 `-1`。
3. 无论哪条路，均不得对 `m_contextID == -1` 的受害 GART 重提交；不得用 KRW 盲读未知 tag 内核堆。

## 硬约束
- 设备保持 iOS 27.0 `24A437`，不升级。
- 不用 Codex；不碰 `/tmp/iphone_test.lock` 以外的并发真机会话。
- 复现实验前先备份；所有日志按现有 `docs/evidence/` 约定归档。
