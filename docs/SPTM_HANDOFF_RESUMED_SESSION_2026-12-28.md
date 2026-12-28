# SPTM Path B 会话交接文档（2026-12-28 15:43）

> 用途：**直接复制全文发给恢复后的攻坚会话**，使其在不读历史聊天的情况下接上进度。
> 中断原因：上一会话因模型限流停止，未产出最终报告；真机实验无半截残留，测试锁已释放。

---

## 1. 一句话背景与硬约束

- **项目**：ADAM / Terminus iPhone Air 内核安全研究（`Zichao-xu/ADAM`）。
- **目标设备**：iPhone Air（`iPhone18,4` / T8150），**iOS 27.0 `24A437`**；机器必须死守该版本，不升级，已升级不可降级。
- **主线目标**：SPTM Path B —— 通过 AGX IOGPU context pool 偷槽，把受害 GART 的 `m_contextID` 改成 `-1`，制造 UAT/GMMU TLBI 异步完成窗口（stale TLB），进而绕过 SPTM 对页表的保护；后续才是 AMFI / 原生 dylib / Sileo。
- **硬约束（必须遵守）**：
  1. 不用 Codex；不碰 `/tmp/iphone_test.lock` 以外的并发真机会话；上机前先备份。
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
| `gart_vis` / `props_check` / `qin_scan` | GART 可视化 / 服务属性 / `qIn` 扫描 | 无结果归档 |
| `sel25_intercept` | Metal hook + 原连接 `sel 25` 重放多变体 | `compute_main.mm` / `dump_main.mm` / `empty_kernel_main.mm` 等 |

---

## 4. 恢复后的优先顺序

1. **先解 `multi_inst` 的 dev[1] SIGSEGV**：离线从 macOS dyld shared cache 提取 `IOGPU` / `Metal` 符号（`/tmp/dyld_ext/` 曾提取过），核对 `initWithAcceleratorPort:` 的 port 参数与正确多实例建法。若单进程能拿到多个独立 GART，就能用远小于 64 的连接数凑满池，彻底避开红线。
2. **30 分钟内无结论则执行已放行的 64 连接受控偷槽 PoC**：以 `pool_70` 骨架改 64 个受控串行 GART，观察第 64 次慢路径是否进入偷槽扫描、受害 `m_contextID` 是否变 `-1` 且系统不 panic。绝不重提交已 `-1` 的受害 GART。
3. 偷槽坐实后，再进入 stale TLB 窗口验证（F1 竞态，无任何真机证据，是全程最大赌点；门控字节 `0xfffffff02709c319 == 1` 限制 ep6/ep7/ep9）。

---

## 5. 关键路径

- 远端：`https://github.com/Zichao-xu/ADAM`，分支 `air-27-public-docs` / `air-27-amfi-probes-wip`（同步），交接归档提交 `d6450cd`。
- 本地归档：`<local-archive>/`；报告在 `reports/`（Session 4–11），去敏探针源码在 `research/sptm_probes_2026-12-28/`。
- 设备：iPhone Air（`iPhone18,4`），iOS 27.0 `24A437`，在线（`xcrun devicectl list devices` 可查 UDID），测试锁已释放，无残留进程。

---

## 6. 可直接粘给恢复会话的开场指令

> 继续 ADAM 项目的 SPTM Path B 攻坚，设备 iPhone Air `iPhone18,4` / iOS 27.0 `24A437`（死守不升级）。先读 `https://github.com/Zichao-xu/ADAM` 分支 `air-27-public-docs` 的 `docs/SPTM_ONDEVICE_SESSION8..11_2026-12-28.zh-CN.md`、`research/sptm_probes_2026-12-28/HANDOFF.md` 和本地 `docs/SPTM_HANDOFF_RESUMED_SESSION_2026-12-28.md`。Session 8–11 已坐实 `sel 25` 命令流执行、Metal 拦截重放、`pool_alloc` 触发链与 63+第 64 GART 偷槽数学；用户已放行 64 个受控串行 GART 的最小偷槽 PoC。优先解 `multi_inst` 的 dev[1] SIGSEGV（单进程多 GART），30 分钟无结论就执行已放行的 64 连接受控 PoC。硬约束：不用 Codex、不 KRW 盲读未知 tag 内核堆、不重提交 `m_contextID == -1` 的受害 GART、上机前先备份并复核 `24A437`。
