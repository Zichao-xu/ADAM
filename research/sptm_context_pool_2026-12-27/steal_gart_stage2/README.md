# `steal_gart` Stage 2 并行线产物归档（`de081bdc` 已完成部分）

> 归档时间：2026-12-27 18:14（GMT+9）
> 来源：并行会话 `de081bdc` 在 `/tmp/sptm_parallel/steal_gart/` 的已完成测试产物。
> **注意**：`de081bdc` 会话在归档时仍被协调员通过后台进程 `de_v3`（`/tmp/sptm_coord/out_de_v3.log`）resume 运行中，后续新产出不在本次归档内。

## 文件说明

- `steal_gart.mm`：Stage 1 / Stage 2 全套测试实现（iOS `clientType=1` 裸连接队列/资源/`sel 25` 提交、多 `MTLDevice` 实例池测试、`fillCommandBufferArgs` swizzle 抓包、命名空间 rid 矩阵、72 连接占池与重提交）。
- `sg_main.mm`：App 侧入口，通过环境变量 / 参数选择 `stage` 与 `mode`（如默认 `stage=2` 跑 `run_stage2f`，`s2c=1`、`s2d=1` 切换子测试）。
- `logs/`：真机运行原始日志（`com.example.devprobe`）。

## 各阶段真机结论摘要

| 日志 | 测试内容 | 结果 |
| --- | --- | --- |
| `stage2a_run2.log` | 66 个原生 `MTLDevice` 多实例（`MTLMG_CreateDevices`）+ Metal compute CB 提交占池 | 66/66 实例创建成功，各自有独立 conn；**首个实例原生 CB 提交后 App 收到 `signal 11`（SIGSEGV，用户态 `AGXMetalG18P` 崩溃）**。非内核 panic，该路线放弃。 |
| `stage2b_run1.log` | 68 个裸 `type=1` 连接 + `sel 8` 资源（rid 属于 `+0x10` 命名空间）做 `sel 25` | 68/68 打开成功，但 `sel 25` 全部返回 **`out0=9`（status=9）**：`sel 8` 的资源 rid 不在提交查找的 `+0x78` 命名空间。 |
| `stage2c_run1.log` | 首次尝试拦截 Metal 命令缓冲参数抓 golden `cbEntry` | 抓包未命中（`capDone=0 cbSz=0`），中止于占池循环前，无异常。 |
| `stage2d_run1.log` | swizzle `AGXG18PFamilyCommandBuffer` 的 `fillCommandBufferArgs` 抓取 64B `cbEntry` | **成功抓到真实 64B 记录**：前 8 字节 `u32=4, u32=3`，`+0x10/+0x18` 为两个递增的用户态指针（间隔 `0x60`），其余为 0，提交 `status=4`（Completed）。 |
| `stage2e_run1.log` | 单连接 `sel 8` vs `sel 12` 资源命名空间矩阵 | `sel 8` rid=1..6；`sel 12` 在另一命名空间分配递增 rid（`sIn={1,0}`/`{1,1}`/`{1,2}`/`{2,1}` 均 `kr=0`，`{0,1}` 报 `0xe00002bd`），直接证实两个命名空间相互独立。 |
| `stage2f_run1.log` | 72 个 `type=1` 连接（各自 `sel 6`+`sel 14`+`sel 24`+`sel 12`）跑 `sel 25` 占池 + 偷槽尝试 + 老连接重提交 | **Phase1 前 63 个连接 `status0=63, other=0`；第 64..70 个新连接 7/7 `status=0`；随后对老连接 `conn[0..]` 重新提交也全部 `status=0`**。所有 72 个连接保持打开直至 App 正常退出（`rc=0`），无 panic。 |

## 关键解读与局限

1. `stage2f` 证明在 `sel 12` 命名空间配方下，70+ 个独立 GART 提交均返回 `status=0` 且老连接重提交未报用户态错误；但**不能仅凭 `status=0` 断定内核真的执行了 `pool_alloc` 偷槽**（见主文档对描述符 prepare 是否进入的分析）。
2. 若 `pool_alloc` 确实在 `m_contextID==-1` 的老 GART 上被重提交触发，按静态逻辑它会重新分配槽位、把 `m_contextID` 从 `-1` 改回有效 ctx——`stage2f` 末尾的 `resubmit` 可能正好覆盖/破坏了偷槽后的状态。后续实验设计应避免在偷槽验证前对受害连接做“重提交”。
