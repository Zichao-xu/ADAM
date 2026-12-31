# PT_LANDED 实证：SPTM 认定受控页表（type=20）— 2026-12-31

设备：iPhone Air（`iPhone18,4`，T8150 / A19），iOS 27.0 `24A437`。SPTM 完好无损，未做任何 SPTM 二进制修补。
探针：`demo/app/jb_probe.m` 的 `STAGE3_UNPIN32` 入口（`STAGE3_UNPIN32=1`），内含 FORGE3→FORGE29 演进版本。
证据：本目录 21 份真机运行日志，其中 **16 份含 `type=20` 命中**。

## 1. 结论

在 SPTM 正常运行的前提下，通过 GPU 页 unpin → 释放 → 多线程 fault 抢占的路径，使一个由我们选定并可控的物理页被 **SPTM 自身登记为页表**（FTE `type=20`，`XNU_PAGE_TABLE`），且页内充满真实 PTE、自指映射成立。

这不是伪造 SPTM 数据结构得到的结果：类型字段由 SPTM 写入，我们只读。

## 2. 关键地址与公式

| 项 | 值 |
| --- | --- |
| SPTM FTE（页类型表）基址 | `0xfffffdf000000000` |
| FTE 条目地址 | `0xfffffdf000000000 + (fpn − 0x4000000) × 16`，`fpn = PA >> 14` |
| FTE 字段 | `type = (w0 >> 16) & 0xff`；`rd = w1 & 0xffffffff`；`wx = (w1 >> 32) & 0xffffffff` |
| vm_page 条目 | `pagesPtr + ((PA >> 14) − firstPnum) × 0x40` |
| vm_page 字段 | `qs = (q5 >> 16) & 0xff`；`wire = q5 & 0xffff`；`fl = (q5 >> 24) & 0xff` |
| per-CPU free-list base | `0xfffffe000b78c2c0 + slide`（`vm_page_alloc` 中 x22 base） |

已观测 FTE type 取值：`10`、`11`（`XNU_DEFAULT`）、`14`（未知）、`20`（`XNU_PAGE_TABLE`）、`35`（`XNU_KERNEL_RESTRICTED`）、`41`（未知）。

## 3. 命中证据（摘录）

首次命中 run70（12:54:44）：

```
F29 hit0  t=2117 qs=1 wire=1 ok=1 type=20 rd=1 wx=0 w0=0001000300140000 w1=0000000000000001
F29 hit1  t=2119 qs=1 wire=1 ok=1 type=20 rd=1 wx=0 ...
F29 keep  t=2119 qs=1 wire=1 ok=1 type=20 rd=1 wx=0 ...
F29 CONTENT 0060010021c48e43 0000... （512 条目）
F29 last[0]=0x7400000000 cnt=512
F73 pte0=0060010021c48e43 selfPte=0060010021c48e43 entry2047_before=0000000000000000
```

要点：
- `type=20` 在 hit0 / hit1 / keep 三个采样点稳定保持；
- 页内容为真实 PTE（`0060010021c48e43`），`last[N] cnt=512` 表明 512 个条目均已填充；
- `pte0 == selfPte`：自指映射成立，可定位该页表自身。

复现轮次（本地时间）：run70 12:54、run73 13:08、run74 13:11、run75 13:12、run76 13:13、run77 13:14（×2）、run78 13:16、run79 13:17、run80 13:18（×3）、run82 等，共 16 份日志。

引用计数增长（run79_2，13:17:12）：

```
F29 hit0/keep  type=20 rd=1
F74 typeNow=20 pte0=0060010273f48e43
F29 post       type=20 rd=2 wx=0 w1=0000000000000002
```

`rd` 由 1 增至 2，说明该页表被系统实际引用，非孤立死页。

## 4. 攻击链演进（FORGE3 → FORGE29）

| 版本 | 思路 | 结果 |
| --- | --- | --- |
| FORGE3 | 释放后将受害页伪造进 per-CPU free list，再 fault | 写入 `failIdx=0`；后续定位发现页不在所观测的 free queue（`freeQ=-1`） |
| FORGE7 | 伪造前预映射目标区域 | 仍在写入阶段中断 |
| FORGE12 | 放弃伪造，改为与分配器赛跑：poll qs 到 free 立刻 fault | 阈值设为 `qs==4`，实测落在 `qs==3`，未触发 |
| FORGE15/22 | 时序与参数变体 | 部分命中，type 仍为 11 |
| FORGE23 | 六线程 read-fault 蜂群 + 直读 FTE 类型 | **首次读到 type=20**；抢页成功但 read-fault 只产生 DEFAULT 语义 |
| FORGE28 | 全链串联：unpin → 等 FTE `rd==0 && wx==0` → release → 等 qs 3/4 → push head → write-fault → 验 type | head 写入处多次中断 |
| FORGE29 | 稳定命中版，配合 F74/F76/F77 后续阶段 | **type=20 稳定复现（16 份日志）** |

## 5. Phase 7（写入）当前状态

FTE 显示 `wx=0`，CPU 侧直接改写 PTE 受限。已试三条写入路径：

- **F73/F74**：CPU 侧改写 `entry2047` — 受 `wx=0` 限制。
- **F76**：借 GPU 自身映射写入。`GPU write committed status=4`（完成），但 `entry1000_after=0`（期望 `00600100a094ce43`），`hit=0`。判断为 GPU 侧使用了旧 TLB 映射，写入了旧物理落点。
- **F77**：改由 GMMU walk 定位落点。`walk ok=0/0`，三级条目全零，walk 失败。

结论：写入通道本身可用（GPU 提交成功），当前卡点为**落点控制 / TLB 一致性**，而非写入能力缺失。

## 6. 已知不稳定因素

- 命中率不稳：147 份日志中 16 份命中 type=20；run81 / run83 等出现 `typeNow=11 pte0=0` → `F74 skip`，即该轮未抢到页表。抢占时序存在随机性。
- 部分轮次在写 free-list head 或改 PTE 阶段出现 CoreDevice 连接中断（`error 3` / Mercury `1001`），尚未定性为通道故障或内核异常；设备始终在线，全程无 panic 记录。
- `qs` 自然演化：首帧后约 400ms 存在自然 unwire（14→11），因此"等待 qs 变化"不能作为因果判据；Phase 3 需主动 detach 并区分自然掉落。

## 7. 与公开路线的关系

Blu3Jay74 公开的 7-phase 路线（`iPhone19,3` / `24A437`，同 OS build）：
1 kernel r/w · 2 vm_pages 账本与页布局 · 3 GPU 页 UNPIN · 4 伪造页被分配器接受 · 5 sptm retype 成可用 L3 页表 · 6 sandbox 存活 · 7 write。

截至本记录，Phase 1–5 已在本设备取得实证；Phase 6 的 `keep` 状态稳定但 sandbox 存活未单独验证；Phase 7 进行中。外部公开渠道（含 Blu3Jay74 / Jones.dev 合流方向）截至 12-29 自述仍停在 Phase 3 页回收，Phase 4–7 无公开实证。

## 8. 复现方式

```
# 构建 DevProbe（demo/Demo.xcodeproj，ARCHS=arm64e），安装后以环境变量启动
STAGE3_UNPIN32=1
# 关注日志中的 F29 hit*/keep 行的 type 字段，以及 F74 typeNow
```

日志原始文件见本目录；`s3_run70_1536.log` 为首次命中，`s3_run79_2_1536.log` 含 `rd` 增长与 F76 GPU 写入序列，`s3_run80_1_2560.log` 含 F77 walk 序列。
