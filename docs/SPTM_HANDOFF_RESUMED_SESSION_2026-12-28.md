# SPTM Path B 会话交接文档（2026-12-28 17:05 更新）

> 用途：**直接复制全文发给恢复后的攻坚会话**，使其在不读历史聊天的情况下接上进度。
> 中断原因：上一会话因模型限流停止，未产出最终报告；真机实验无半截残留，测试锁已释放。

---

## 1. 一句话背景与硬约束

- **项目**：ADAM / Terminus iPhone Air 内核安全研究（`Zichao-xu/ADAM`）。
- **目标设备**：iPhone Air（`iPhone18,4` / T8150），**iOS 27.0 `24A437`**；机器必须死守该版本，不升级，已升级不可降级。
- **主线目标**：SPTM Path B —— 通过 AGX IOGPU context pool 偷槽，把受害 GART 的 `m_contextID` 改成 `-1`，制造 UAT/GMMU TLBI 异步完成窗口（stale TLB），进而绕过 SPTM 对页表的保护；后续才是 AMFI / 原生 dylib / Sileo。
- **硬约束（必须遵守）**：
  1. 不碰 `/tmp/iphone_test.lock` 以外的并发真机会话；上机前先备份。
  2. **不用 KRW 盲读未知 tag 的内核堆**（Session 8 已因此 2 次 `esr=0x96000011` tag panic + 1 次 watchdog 复位；`0xF` 不是 match-all）。
  3. **绝不重提交 `m_contextID == -1` 的受害 GART**。
  4. 用户已明确放行「**64 个受控串行 GART 的最小偷槽 PoC**」（已推导证实，不是 64/70/72 连接盲测）。
  5. 所有日志按 `docs/evidence/` 约定归档；设备版本每次重启后复核仍为 `24A437`。

---

## 2. 已坐实的事实（Session 8–11，按时间）

### Session 8（11:46，真机）
- **纯用户态黑盒执行 oracle 打通**：`sel 12 {1, 0x10000}` 返回用户态可直接写指针（`out+0`）与 `[AGXShared+0x78]` 命名空间 ID（`out+0xc`）。
- 外层 type 1 段目录（`ctrl=0xc0000001`，`count=1`，一对 `(start, end)`）+ 内层 24B `SignalEvent` 命令（`opcode=3, size=0x18, event_id=MTLSharedEvent+8, value=42`）经 `sel 25` 提交 → **`kr=0, status=0`，`MTLSharedEvent.signaledValue=42`**（50ms 内）。证明 `sel 25` 真实执行手搓命令流，不再只看 `status=0`。
- **KRW 只读 oracle 被 MTE 挡回**：跨 granule tag 不匹配触发 tag check fault；强制 tag `0xF` 同样触发（`expected tagged address` tag=7）；非持久慢读 3–7s/qword 且 restore 卡死超 91s 触发硬件看门狗。结论：放弃 KRW 读池指针链，改用用户态副作用 oracle。

### Session 9（12:32，真机）
- **type 0 段通道打通**：`ctrl=0x80000000`（type 0 last）→ `queue->vt+0xa8` → `0xa0abe8c` → `vt+0x90` → `0xa0abcdc` `processSegmentKernelCommands` → `vt+0xa0 = 0x84fc080`。
  - 提交 `{op=0x10000, size=8}` → **`status=256 (0x100)`**，精确命中 `0x855bf94` 3D 头解析器（要求剩余 ≥0xc0），证明数据真进入 3D/CL 解析器。
  - 提交 Mac 抓包的官方 `0x10000` 块（0x358B，subtype=3，`start=0xac, end=0x404`）→ **`status=0`**。
- **Metal 拦截 + 原连接 `sel 25` 重放成功**：hook `-[IOGPUMetalCommandQueue _submitCommandBuffers:count:]`（实际类 `AGXG18PFamilyCommandQueue`），调 `fillCommandBufferArgs:` 后不调原提交，从 `ioQueue` 取 `conn = *(*(uint32_t**)((char*)ioQueue + 0x10) + 0x14)`、`qid = *(uint64_t*)((char*)ioQueue + 0x18)`，手动 `IOConnectCallMethod(conn, 25, si={qid,0,1,0x40}, rec=args, ...)`。
  - 实测 `fillBuffer 256B 0x42 + signalEvent=777/888` 全部 `kr=0, status=0`，GPU 写满 `cnt42=256/256` + 事件 signal，零 panic。

### Session 10（12:56，离线 + 极少量真机）
- **GART 粒度闭环**：每次 `IOServiceOpen(type=1)` → 新 `IOGPUDevice`（`provider->vt+0x588 = 0xa0a8b0c` 分配）→ 新主 GART（`provider->vt+0x5e8 = 0x84d8140` 分配），`m_contextID` 初值 `-1`。
- **子 GART 模型**：主 GART 可带 3 个子 GART（`+0x318/+0x320/+0x328`，type 1/3/7），经 `GART->vt+0x158 = 0x8564004` → `vt+0x150 = 0x855b340` 选择；`queue+0x548` 取 `{0,1,3,7}`（`0x84fc080` 准入掩码 `0x8b` 一致）。
- **偷槽数学**：`free_stack` 初始 63 槽（1..63），`free_top=62`；第 63 次慢路径弹槽 63 后 `free_top=-1`，**第 64 次慢路径**才进入偷槽扫描 `0x8507f8c`（从 `min_limit=1` 起找 `refcount[i]==0`）。全库 `setContextID(-1)` 仅两处：偷槽分支 `0x850805c` 与 GART 析构 `0x856557c`（后者会把槽压回 `free_stack`）。`pool_release` 只减 `refcount`，不回栈、不改 `m_contextID`。
- SPTM `ep10 SET_CTX_ID`（`0xfffffff0270b80e4`）与 `ep11 REMOVE_CTX_ID`（`0xfffffff0270b7ab0`）的槽位检查已核。

### Session 11（13:33，真机）
- **`queue+0x548` 用户态可控**：AGX `queue->vt+0xd0 = 0x84fae38` 对 opcode `9` 尾调父类 `0xa0ac62c`；case 9 要求 `size>=16` 且 `*(u64*)(block+8) < 0x10`，调 `queue->vt+0xb8`（AGX `0x84fbbdc` → 基类 `0xa0ab990`）→ 位映射函数 `0xa39bb18` 把 `0..15` 映射到 `{0,1,3,7}` 写入 `queue+0x548`。真机 `val=0..15` 全 `status=0`，`val=16,32,100` 精确 `status=0xa`。
- **子 GART 捷径被否**：`accel+0x10bb4` bit0 控制子 GART 创建与选择，全库仅 7 处 `ldrb` 读取、**无任何写入点**，真机子 GART 为 NULL；每连接仍只有 1 个主 GART 参与池分配。
- **跨连接 GART 严格隔离**：把 Metal 原连接的 `shA/shB` 拷到另一个裸连接重放触发 `BIF0 page fault`（`bug_type=284`），GPU 固件自动恢复，**手机未重启/未 panic**；反证裸连接 `0x10000` compute 提交确实穿透内核 prepare（含 `pool_alloc`）下发硬件。
- **prepare 调用点**：`vt+0x90`（disc `0xbed3`）在硬件 ring 分发时由 `0xa0a3d5c`（`0xa0a3cac` 内）与 `0xa091660`（`0xa091564` 路径）虚调用，不在 `0x84fc080` 解析阶段。

### Session 12（16:35–17:00，真机：64 连接偷槽 + stale TLB 写入尝试）

**设备状态**：全程 iOS 27.0 `24A437`，在线，无 panic、无重启；测试锁已释放，无残留进程。未重提交 `m_contextID == -1` 的受害 GART，未做 KRW 盲读。

**已执行的三轮探针**（日志在 `docs/evidence/2026-12-28/`）：

| 轮次 | 探针 | 关键结果 |
|---|---|---|
| 1 | `research/sptm_probes_2026-12-28/pool_64/`（`pool64_console.log`） | 恰好 64 个全新 `IOServiceOpen(type=1)` 连接，每个 1 次 type 0 segment 提交：`opened=64 submitted=64 status0=64 nonzero=0 submitFail=0`，App 正常退出。仅证明 64 次提交均无用户态错误，**不证明偷槽**。 |
| 2 | `steal_tlb/` 初版（`steal_tlb_console.log`） | 64 连接后在 conn 0 上 `sel 8` 建 64KB 资源、CPU warm、`sel 9` 删除，随后重复 `sel 8/9` 4 次 + conn 63 建资源：每次 `kr=0`，VA 均为 `0x10000000000`、rid 均为 1。**这是驱动资源缓存池复用，不是 stale TLB 证据。** |
| 3 | `steal_tlb/` 物理判据版（`steal_tlb_v3_console.log`） | 先在 Metal 默认设备自己的连接（`metalConn`）上 `sel 8` 建 64KB 资源（VA `0x10000088000`，rid 24），CPU 写 warm `a1b20000` 并用 Metal 队列 raw store 预热成功；再开 64 个裸连接提交（`status0=64`）；随后对该资源 `sel 9` 删除（`kr=0`，unmap 时 `m_contextID` 预期为 `-1`）；最后用**同一 Metal GART 自己的队列**对 4 个旧 VA 页各打独立魔数（目标页 `0x10000088000/+0x4000/+0x8000/+0xc000`，魔数 `0xd0010001/0xd0020002/0xd0030003/0xd0040004`），4 组命令缓冲均 `store_result=1`；**物理回读 8 个新分配同尺寸 MTLBuffer 的 canary，`PHYS_READBACK hits=0 0 0 0`**，旧 VA raw load 全 0。 |

**结论（区分已证明与推测）**：
- 已证明：64 连接最小 PoC 可重复执行且不触发 panic/重启；`sel 8/9` 资源路径在 64 连接后仍正常；Session 12 第 3 轮中 4 组带独立编号/目标页/魔数的旧 VA 写尝试**没有改写到任何被回收的物理页**。
- 未证明：第 64 次提交是否真的进入 `pool_alloc` 偷槽分支、受害 GART 的 `m_contextID` 是否真的变成 `-1`、stale TLB 窗口是否存在。
- 明确否定：`sel 8/9 kr=0`、`rid=1`、同 VA 复用、`sel 25 status=0` 都不能当作偷槽或 stale TLB 命中证据。
- 当前阻塞：需要先让“偷槽发生”本身具备物理/行为判据，才能把后续 miss 解释为“窗口不存在”而不是“偷槽未发生”。

**下一步（按优先级）**：
1. 给偷槽本身找可观测副作用：在偷槽前让受害 GART 持有池槽并建立可验证映射，偷槽后观察其行为变化（而不是只看 `status=0`/`kr=0`）。
2. 或先用受控方式确认 `pool_alloc` 慢路径确由 `0x10000` 命令块触发（例如用只读 oracle 或内核可观测计数器），再重跑 64 连接 + stale TLB 写入。
3. 之后才是多组 stale TLB 变体（写后物理回读判据）。


---

## 3. 未完探针与已知状态（限流中断点）

源码（去敏）已归档于 `research/sptm_probes_2026-12-28/`，见同目录 `HANDOFF.md`。均为已编译、**结果未归档**：

| 目录 | 用途 | 已知状态 |
|---|---|---|
| `multi_inst` | 同一 `io_service_t` 多次 `initWithAcceleratorPort:` 建多个 `MTLDevice` / GART | **dev[0] 独立 Metal 设备完整跑通**（GPU 写 `0xaabb0000..0xaabb000f` 成功）；**dev[1] 段错误 Signal 11**，疑为同一 `io_service_t` 复用参数不当，正查 `IOGPUMetalDevice::initWithAcceleratorPort:` |
| `pool_verify` | 干净多实例验证 | 输出 `clean_multi.log`，无结果 |
| `mtl_priv` | 直调 `IOGPUDeviceCreate` / `IOGPUCommandQueueCreate` | 输出 `devs3.log`，无结果 |
| `res_create` | `IOGPUDeviceCreate` + `IOGPUResourceCreate` + GPU VA | 输出 `res.log`，无结果 |
| `blit_raw` / `blit_cap` | 私有 IOGPU API raw blit / 捕获官方 `blitA.bin`、`blitB.bin` | 无结果归档 |
| `shmem_addr` | `sel 12` 用户态指针与 `MTLBuffer.gpuAddress` 关系 | 输出 `shaddr.log`，无结果 |
| `raw_compute` | 裸连接 `sel 6/14/24/12` + compute | 源码归档 |
| `pool_70` | 多连接池耗尽 / 偷槽骨架 | **未运行**；若用必须改成 64 而非 70 |
| `pool_64` | 恰好 64 连接受控偷槽 PoC（Session 12 已跑） | 64/64 `status=0`，无 panic；不能证明偷槽（见 Session 12） |
| `steal_tlb` | 64 连接后受害 GART stale TLB 写尝试（Session 12 已跑 3 版） | 物理回读 `hits=0 0 0 0`；未命中（见 Session 12） |
| `gart_vis` / `props_check` / `qin_scan` | GART 可视化 / 服务属性 / `qIn` 扫描 | 无结果归档 |
| `sel25_intercept` | Metal hook + 原连接 `sel 25` 重放多变体 | `compute_main.mm` / `dump_main.mm` / `empty_kernel_main.mm` 等 |

---

## 4. 恢复后的优先顺序（Session 12 后更新）

1. **先把“偷槽发生”变成可观测事实**：64 连接已跑完、无 panic，但 `status=0` 不算证据。下一步要给偷槽本身找物理/行为判据（受害 GART 的 `m_contextID == -1` 或等价可观测差异），或确认 `0x10000` 命令块确实进入 `pool_alloc` 慢路径。`multi_inst` 原生多 `MTLDevice` 路线已因用户态 SIGSEGV 降级，不再作为优先项。
2. **再做 stale TLB 窗口验证**：在偷槽可确认的前提下，用“旧 VA 打魔数 + 物理页回读”判据跑多组变体（每组独立编号、目标页、魔数）。Session 12 第 3 轮物理回读 0 命中，当前没有 stale TLB 证据。
3. 始终不重提交 `m_contextID == -1` 的受害 GART；不用 KRW 盲读未知 tag 内核堆；死守 `24A437`。

---

## 5. 关键路径

- 远端：`https://github.com/Zichao-xu/ADAM`，分支 `air-27-public-docs` / `air-27-amfi-probes-wip`（同步），交接归档提交 `d6450cd`。
- 本地归档：`<local-archive>/`；报告在 `reports/`（Session 4–11），去敏探针源码在 `research/sptm_probes_2026-12-28/`。
- Session 12 真机日志：`docs/evidence/2026-12-28/pool64_console.log`、`steal_tlb_console.log`、`steal_tlb_v2_console.log`、`steal_tlb_v3_console.log`。
- 设备：iPhone Air（`iPhone18,4`），iOS 27.0 `24A437`，在线（`xcrun devicectl list devices` 可查 UDID），测试锁已释放，无残留进程。

---

## 6. 可直接粘给恢复会话的开场指令

> 继续 ADAM 项目的 SPTM Path B 攻坚，设备 iPhone Air `iPhone18,4` / iOS 27.0 `24A437`（死守不升级）。先读 `https://github.com/Zichao-xu/ADAM` 分支 `air-27-public-docs` 的 `docs/SPTM_ONDEVICE_SESSION8..11_2026-12-28.zh-CN.md`、`research/sptm_probes_2026-12-28/HANDOFF.md` 和本地 `docs/SPTM_HANDOFF_RESUMED_SESSION_2026-12-28.md`。Session 8–11 已坐实 `sel 25` 命令流执行、Metal 拦截重放、`pool_alloc` 触发链与 63+第 64 GART 偷槽数学；用户已放行 64 个受控串行 GART 的最小偷槽 PoC。硬约束：不 KRW 盲读未知 tag 内核堆、不重提交 `m_contextID == -1` 的受害 GART、上机前先备份并复核 `24A437`。
