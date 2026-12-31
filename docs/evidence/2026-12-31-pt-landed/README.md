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
| FTE 条目地址 | `0xfffffdf000000000 + (fpn − 0x4001293) × 16`，`fpn = PA >> 14`（**校准后**，见 §2.1） |
| FTE 字段 | `type = (w0 >> 16) & 0xff`；`rd = w1 & 0xffffffff`；`wx = (w1 >> 32) & 0xffffffff` |
| vm_page 条目 | `pagesPtr + ((PA >> 14) − firstPnum) × 0x40` |
| vm_page 字段 | `qs = (q5 >> 16) & 0xff`；`wire = q5 & 0xffff`；`fl = (q5 >> 24) & 0xff` |
| per-CPU free-list base | `0xfffffe000b78c2c0 + slide`（`vm_page_alloc` 中 x22 base） |

已观测 FTE type 取值：`10`、`11`（`XNU_DEFAULT`）、`14`（未知）、`20`（`XNU_PAGE_TABLE`）、`35`（`XNU_KERNEL_RESTRICTED`）、`41`（未知）。

### 2.1 公式校准说明（重要）

早期轮次（含 run70 首现）使用的基址偏移为 `0x4000000`；后续校准为 **`0x4001293`**，现行源码三处（受害页 FTE、rootPA 校准 FTE、L3 页 FTE）统一使用该值。

- 本校准不影响 §3 的 `type=20` 结论：命中行的 `w0=0001000300140000` 中 `0x14` 即 type 字段，与 `XNU_PAGE_TABLE` 一致，且 `pte0 == selfPte` 独立佐证该页确为页表。
- 但**早期用 `0x4000000` 读到的非 20 值（如 `14`、`41`）可能对应错位的条目**，不应作为类型枚举结论引用，需以校准后公式重测。
- 新增 `F29 CAL` 自检：读取 `rootPA` 自身的 FTE 作为已知页表基准（pmap 根必然是页表），用于验证公式正确性。

### 2.2 pmap 指针带 MTE tag（walk 失败病根）

`F90` 实测 `pmap=0xf2fffe1e3a8e6530` —— 高位含 MTE tag，直接用于地址换算会读到零页，这是 `F77`/`F80` 三级 walk 全零的原因。去 tag 方式：

```
pmapReal = 0xffff000000000000 | (pmap & 0x0000ffffffffffff)
rootVA   = read(pmapReal)
ptf      = read(pmapReal + 0x1b0)
```

相关全局：`0xfffffe0007eb8e70 / +0x78`（+slide）读出 `000000002178c000 / 00000000217b3fff`（vm_pages 区间）。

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
| FORGE28 | 全链串联：unpin → 等 FTE `rd==0 && wx==0` → release → 等 qs 3/4 → push head → write-fault → 验 type | **放弃 push head**：`qs=3` 属 laundry（待清洗）队列，向其 push 会破坏队列结构 —— 此前多次中断的定性结论 |
| FORGE29 | 稳定命中版：**不做 head push**，仅 unpin → 等 FTE 清零 → release → write-fault 抢页；配合 F74/F76/F77/F80/F90/F91 后续阶段 | **type=20 稳定复现（16 份日志）** |

### 4.1 已定性负面结论

- **`qs=3` 是 laundry 队列，不是可直接 push 的 free list。** 向 `0x30` head 推送 qs=3 的页会破坏 laundry 结构，表现为写入失败或运行中断。FORGE29 起彻底移除该步骤，改为纯抢占。
- **`freeQ=-1`**：release 后的页不在所观测的单条 free queue 上；XNU free list 按 qs/颜色分队列，单一 head 不足以定位。
- **`qs` 自然 unwire**：首帧后约 400ms 出现 14→11 的自然掉落，因此"等待 qs 变化"不构成因果判据。

## 5. Phase 7（写入）当前状态

FTE 显示 `wx=0`，CPU 侧直接改写 PTE 受限。已试三条写入路径：

- **F73/F74**：CPU 侧改写 `entry2047` — 受 `wx=0` 限制。
- **F76**：借 GPU 自身映射写入。`GPU write committed status=4`（完成），但 `entry1000_after=0`（期望 `00600100a094ce43`），`hit=0`。判断为 GPU 侧使用了旧 TLB 映射，写入了旧物理落点。
- **F77**：改由 GMMU walk 定位落点。`walk ok=0/0`，三级条目全零 —— **病根已定位**：`pmap` 指针带 MTE tag（见 §2.2），换算前未去 tag。同一轮 `F77 root[1]` 直接索引可读到有效值（`000001009e5cc003`），证明页表非空，是换算错误。
- **F80**：改写 TTBAT slot 的 root 描述符，令整个 GPU 地址空间指向受控页表树。run87 / 91 / 92 三轮均为 `newRoot == oldRoot`（写入未生效）且 `newwalk` 三级全零，同受 §2.2 影响。

结论：写入通道本身可用（GPU 提交成功），当前卡点为**地址换算（MTE tag）与落点控制 / TLB 一致性**，而非写入能力缺失。F90/F91 已实现去 tag 与 pmap 真实根定位，待跑出结果。

## 6. 已知不稳定因素

- 命中率随调参波动：首现阶段（run70–82）16 份日志命中 type=20，其中 run85/86/87 连续三轮 `F29 post type=20` 稳定复现；run88 之后转入公式校准与 pmap 定位修改期，run89–92 未命中（`typeNow=11 pte0=0` → `F74 skip`，run92_1536 以 exit 7 早退）。**命中能力已证实，但时序参数敏感，非无条件稳定。**
- 部分轮次在写 free-list head 或改 PTE 阶段出现 CoreDevice 连接中断（`error 3` / Mercury `1001`）。其中 push head 一路已定性为 laundry 队列破坏（§4.1）；其余中断尚未定性为通道故障或内核异常。设备始终在线，全程无 panic 记录。
- `qs` 自然演化：首帧后约 400ms 存在自然 unwire（14→11），因此"等待 qs 变化"不能作为因果判据；Phase 3 需主动 detach 并区分自然掉落。

### 6.1 旁支：sel 11 ABI 测绘（run88_sel11）

`scalarIn{rid, N}`（N=1..6）全部 `kr=0x0` ACCEPTED，`scalarOut1` 返回 2/3/0；`structIn8{rid,5}` 返回 `kr=0xe00002c2`（不支持）。修正此前"sel 11 非本接口"的模糊判断，给出其可用调用形态。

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

日志原始文件见本目录（27 份）：

| 日志 | 价值 |
| --- | --- |
| `s3_run70_1536.log` | **首次 type=20 命中**，512 条 PTE、`pte0 == selfPte` |
| `s3_run79_2_1536.log` | `rd` 1→2 增长 + F76 GPU 写入序列（`status=4` / `hit=0`） |
| `s3_run80_1_2560.log` | F77 walk 序列 |
| `s3_run85_2048.log` / `s3_run86_1536.log` | 连续命中 + `F77 dbg` 自证 walk 换算错误（直接索引有值、换算读零） |
| `s3_run87_1536.log` | F80 改 root 首试（`newRoot == oldRoot`） |
| `s3_run88_sel11.log` | sel 11 ABI 测绘 |
| `s3_run91_1536.log` / `s3_run92_2048.log` | 校准期未命中样本 + `F90` MTE tag 脏指针实测 |
| `s3_run30_2048.log` / `s3_run40_1536.log` | FORGE3 写入失败与 `freeQ=-1` 诊断 |
| `s3_run44_1536.log` / `s3_run56_1536.log` / `s3_run63_1024.log` | qs=3 首现 / 首读 FTE / 全链串联 |
