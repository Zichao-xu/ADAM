# v16→v19 攻坚与 q0 编码破译 — 2027-01-01

设备：iPhone Air（`iPhone18,4`，T8150/A19），iOS 27.0 `24A437`。SPTM 完好。
承接 `2026-12-31-pt-landed/`（Phase 1-5 实证）。本目录覆盖 FORGE v15→v19 全部攻坚与 **vm_page q0 编码破译**。

## 1. 核心结论

### 1.1 q0 编码破译（run300，00:47 — 本日最大突破）

同一物理页 unpin 前后的 vm_page q0 对比：

```
t0 (wired):     q0 = 0000000000000000
unpin (freed):  q0 = 019df905 01a40ac0     ← 两段 32 位压缩指针
```

四页互相咬合（V0 左半 = V3 右半关联、V2 右半 = V0 左半关联）：

```
V0: …01a40ac0 | 019df905
V1: …01a7cd2e | 01a2d606
V2: …019df905 | 01a56107
V3: …01a2d606 | 01a41992
```

**定性：vm_page q0 = 两个 32 位压缩指针（前向/后向，疑似 addr>>6 打包），不是 64 位指针。**

**这解开了 v3→v19 全部失败的总根因**：FORGE3 的 `failIdx=0`、FORGE28 的破坏队列、run282 的 `ldg x21` panic、cons=1 却 match=0 —— 全部因为我们向 32 位压缩链表写入了 64 位指针。

### 1.2 SPTM tag-storage 校验层（新防线，run287）

v19 头槽直写首次进入内核分配路径后触发：

```
[SPTM] VIOLATION_INVALID_TAG_STORAGE_FRAME: tag_frame_acquire(sptm_types.c:2856)
  - tag_storage_fte->type(XNU_DEFAULT)
```

含义：**分配器消费了伪造页（cons=1），但 SPTM 的 tag-storage 层以 FTE 类型不符拒绝**。这是 cons=1 却 match=0 的缺口所在——之前所有轮次都没能真正打到这道闸（因为队列格式就没写对）。

### 1.3 Phase 7 重大修正：7.1-7.3 已打通

HANDOFF（23:55）确认：**run73_2_1536 已走内核缺页路径写成 entry2047 PTE**。Phase 7 的写入本身已通，当前唯一目标收窄为 **7.4/7.5：可控 PTE 写入 → 任意物理映射 → 持久化原语**。两条歧路封死：GPU 写页表页（type=24 保护 + unpin 清 root[16]）；pmap struct 跨 granule 读（MTE tag per-granule）。

## 2. v15→v19 演进

| 版本 | 思路 | 结果 |
| --- | --- | --- |
| FORGE15/22 | 时序变体 | 部分命中，type=11 |
| FORGE23 | 6 线程 read-fault 蜂群 + 直读 FTE | 首读 type=20 |
| FORGE28 | 全链串联 + push head | **qs=3 push 破坏 laundry 队列**（定性） |
| FORGE29 | 移除 push，纯抢占 | type=20 稳定复现 |
| v15/v16 | 不再 splice q0，改写 per-CPU 头槽 | run274 cons=0 → **run278 cons=1**（分配器开始消费伪造页） |
| v17 | per-CPU 队头全景测绘（8 slot hA/hB/cA/cB） | 拓扑首次完整；serveL=-1 证实消费≠选中 |
| v18 | 直接写 per-CPU 队头槽 | 8 核基线全测；**fault 管道逐帧工作**（f=1100+ 递增读回真实 PTE，仅 pa≠want） |
| v19 | vm_pages 账本直扫 | 触发 **tag-storage VIOLATION**（新防线现身）；run287 后按 q0 破译修正 |

## 3. 当前进度

- 7-phase：**6.5/7**。Phase 1-6 ✅；7.1/7.2/7.3 ✅；7.4/7.5（可控 PTE → 任意映射 → 持久化）为唯一剩余目标。
- 未解清单（更新后）：
  1. ~~q0 编码~~ → **已破译**（本目录 run300）
  2. **tag-storage 放行条件**（sptm_types.c:2856 校验逻辑离线反汇编）
  3. per-CPU 块归属反推（fault 后哪个槽 head 变）
  4. 换 X 为 type=20 页 / 让 fault 真分配 L3 页表页
- 外部格局：Blu3Jay74 五人组（+jaf5174/jones_cbers/kirby_swiftios/shitloaddrugs）公开 **Neonyx** bootstrap 演示（2027-01-01），细节未公开；Calif 全链私有。

## 4. 日志索引

| 日志 | 价值 |
| --- | --- |
| `s3_run300.log` | **q0 双 32 位编码实锤**（四页互链证据） |
| `s3_run274.log` / `s3_run278.log` | cons 0→1 质变对（v16 时序突破） |
| `s3_run283.log` | v17 per-CPU 拓扑全景 + serveL=-1 |
| `s3_run284.log` | v18 fault 逐帧读 PTE（f=1100+） |
| `s3_run287.log` | **tag-storage VIOLATION 首证** |
| `s3_run291.log` | 跨年后首跑（type=20 保持） |
| 其余 20 份 | type=20 命中存证 |

## 5. 复现

```
STAGE3_UNPIN32=1   # FORGE29 主链（v15+ 内联于 jb_probe.m :7500-7970）
```

q0 校验命令：unpin 前后各 dump 一次 vm_page q0，检查相邻页左/右半互相咬合。
