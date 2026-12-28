# 2026-12-27 会话收工总结：`53cfb4a6` / `f99330f1` SPTM 池槽偷取线（Path B）

- **目标设备：** iPhone Air（`iPhone18,4`，A19 Pro / T8150，arm64e），iOS 27.0 build `24A437`（Darwin 27.0.0）。
- **终极目标：** 完整越狱 → Sileo + 原生 `.dylib` 插件注入（当前整体进度约 **15%～20%**，仅打通部分前置通道，尚无 kRW / PPL 绕过 / AMFI 关闭 / rootless bootstrap / Sileo）。
- **设备红线（全程遵守）：** 死守 `24A437`，不升级、不主动重启；不修改 `/Users/redacted/terminus`；不使用 Codex。
- **本次结束状态：**
  - 手机 **无 panic、无重启**，仍在 `24A437`。
  - `/tmp/iphone_test.lock` **已释放**（目录不存在），与另一会话 `de081bdc` 的互斥未破坏。
  - 会话由用户主动要求结束归档；最后一次真机运行正常退出（`exit code 0`）。

---

## 1. 本次会话硬结论（按可信度排序）

### 1.1 已真机验证成立

1. **iOS `clientType=1` 裸连接上 `sel 25` 提交 70/70 返回 `kr=0, status=0`**
   - 在 70 个独立的 `IOServiceOpen(AGXAcceleratorG18P, ..., clientType=1)` 连接上，依次执行：
     1. `sel 6`：`stInSz=0x410`（全 0），`stOutSz=16`（**必须精确 16**），`sOutCnt=0` → `qid=1`。
     2. `sel 14`（建通知队列）：`sIn={0x100, 0x28}`，`stOutSz=16` → `nqId`。
     3. `sel 24`（绑定队列与通知队列，初始化 `queue+0x428`）：`sIn={qid, nqId}`。
     4. `sel 12`：**`sIn={1, 0x10000}`**（第一个 u32 是 `1`；返回 `id8=1`、资源 `rid` 从 1 递增；插入 `AGXShared+0x78` 命名空间）。
     5. `sel 25`：`sIn={qid, 0, 1, 0x40}`（第 4 个参数必须等于 stride `0x40`），`sOut` 传 **1 个标量**（`sOutCnt=1`）且 **`stOut=NULL`**（`stOutSz=0`），64B `rec` 中 **`u32[0]=u32[1]=1`**（或 sel 12 返回的有效 rid），其余 0。
   - 实测 `Submit ok(kr=0) = 70, status=0 count = 70 / 70`（`run5.log`），`status=9` 已通过使用 `sel 12` 而非 `sel 8` 的资源彻底解决（`sel 8` 插 `+0x10` 命名空间，`sel 25` 查 `+0x78`）。
   - **注意：** `status=0` 是在用户态 IOConnect 调用层面返回；是否每次确实走到描述符 `prepare`（`0x84cc1f8`）并调用 `pool_alloc`（`0x8507d38`）进而真实触发“占满 1..63 → 第 64 个偷槽”，**尚未通过无内核读手段直接观测证实**。

2. **`sel 9` 删除资源后旧 VA 仍可读，根因已查明：是资源缓存池复用，不是 stale TLB（证伪）**
   - 通过 `MTLMG_CreateDevices(1, ...)` 建原生 Metal 设备并读其 `_deviceRef` ivar（`dref + 0x14`）拿到默认 Metal GART 的 `io_connect_t`，验证 `sel 8`（`stInSz=0x68`）建资源 + GPU warm（`useResource:` 声明）+ `STO_ProbeExternalVA` 探测链路 4/4 正常工作。
   - 实验（`run5.log` `BASELINE-1/2` 与 `POST-STEAL-1/2`）：
     - `sel 8` 建 A（64KB，`vaA=0x10000018000`，`rid=2`），GPU warm 后 `sel 9` 删除返回 `kr=0`。
     - 删后 `+0ms / +5ms / +50ms` 用同一 Metal 队列只读探测旧 VA：**`warm(A)=4/4` 持续 50ms 不变**。
     - 随后 `sel 8` 建 B0：**立刻分到同一个 `rid=2` 与同一个 `va=0x10000018000`**；GPU 写入 B0 tag 后，旧 VA 立刻变成 `warm(B0)=4/4`、`warm(A)=0`。
   - **结论：** 普通 `sel 9` 把资源归还到 IOGPU/AGX 驱动缓存池，延迟复用而不立即拆 PTE / 刷 TLB。`POST-STEAL` 阶段观察到的同样现象**不能作为偷槽生效或 TLB 残留的证据**。
   - 此前另一条线已证：Metal buffer 真正析构（`weak=nil`）时旧 VA `t=0ms` 立即读全 0；普通 `MTLBuffer` 释放同样不残留。因此**“找到一个 100% 真正拆 PTE 的用户态释放/unbind 路径”仍是当前最大瓶颈之一**。

3. **金属多实例与崩溃边界**
   - `initWithAcceleratorPort:` 创建的额外原生 `MTLDevice` 实例有自己的 `io_connect_t` 与独立 GART，但**在多个 `MTLDevice` 原生 compute / CommandBuffer 提交路径上会在用户态 `AGXMetalG18P` 触发 SIGSEGV（signal 11）**，该路线已放弃。
   - 扫描未知指针寻找 Metal 连接（`findMetalConn` 盲扫）曾导致 SIGBUS（`run4`），已彻底移除，改为 `MTLMG_CreateDevices` + `_deviceRef+0x14` 固定读法。

### 1.2 离线静态闭环（理论成立，真机效果未闭环验证）

- 池位于 `accel+0x13838`，共 64 槽：`ctx=0` 默认占用，空闲槽 `1..63`，`pool_alloc` 在 `0xfffffe0008507d38`。
- 描述符完成清理只将 `refcount[ctx]--` 减到 0，**保留 `owner` 与 GART 的 `m_contextID`**，不推回 `free_stack`（在 `full_flag` 置位前）。
- 偷取分支找到 `refcount==0` 槽后调用旧 GART `registerContextID(-1)` → PPL ioctl `0xbee1` → SPTM ep11：
  - 清 TTBAT、按旧 ctx 刷 TLB，旧 GART `m_contextID`（`gart+0x230`）变为 `-1`，SPTM `context_id` 变为 `0xffff`。
  - ep9 unmap 在 `context_id==0xffff` 时会跳过 CPU 侧 `issue_tlbi_by_addr`（`0xfffffff0270b7ed0`），**但仍会下发私有 GMMU 失效指令 `0x20132b` / `0x201401`**——私有 GMMU 失效是否会让 stale TLB 思路失效，属于核心未证风险。
- **运行时最大隐患：** `pool_alloc` 开头检查 GART `m_contextID != -1` 才复用；一旦旧 GART 被偷成 `m_contextID == -1`，**严禁再对旧 GART 提交会触发描述符 prepare 的新命令**，否则会重新分配槽位、覆盖 `m_contextID`，破坏偷槽状态。
- 观察者（observer）使用哪个队列 / 哪个 ASID 去读已释放/已转移的旧 VA，尚未闭环设计验证（ep11 已按旧 ctx 刷过 TLB，且 `TTBAT[ctx]` 已交给新主人）。

---

## 2. 下一步接手建议（按优先级）

1. **先验证 `sel 25 status=0` 是否真实调用 `pool_alloc`（偷槽是否真发生）：**
   - 用极小副作用的可观测手段，而不是再依赖 `sel 9` 删资源的旧 VA 残留。
   - 候选方向：对比偷槽前后受害者 GART 上正常提交的行为变化，或找纯只读、不触发新描述符分配的侧信道；小规模（2~3 连接先验证槽分配顺序）再扩大，避免盲目 64 连接猛冲导致 SPTM/GPU panic。
2. **找到并真机验证“100% 真正拆 PTE（unbind/unmap）”的用户态操作：**
   - 不再用普通 `sel 9`（已证明进缓存池）下 stale 结论。
   - 待查候选：`sel 26`（`set_resource_purgeable_state`，TableA `sInCnt=1, stInSz=12, sOutCnt=1, stOutSz=0`，需继续查 `0xa09a5d8` 为什么报 `0x2c2`）、`sel 10/11/13`、特定资源类型的 close/unmap 是否走到 `AGXMemoryMap` / `unmapFromThisGart` 并真正 `CFRelease` 到底。
3. **设计不破坏 `m_contextID=-1` 的最小残留验证：**
   - 偷槽后只对旧 GART 做 unmap/只读观测，不再对它提交新命令描述符。
   - 评估 ep9 私有 GMMU 失效指令 `0x20132b/0x201401` 是否彻底否定旧 ctx stale TLB；若否定，应及时止损或转向 Path B 之外的路径（如另一条线的 AMFI / launchd spawn 线）。

---

## 3. 本次归档文件

- `research/sptm_context_pool_2026-12-27/poc53_main.mm`：本 session 真机测试源码（`findMetalConn` 修正版 + 70 连接 `sel 25` 提交 + A/B 缓存池交叉验证）。
- `research/sptm_context_pool_2026-12-27/poc53_build.sh`：构建/签名脚本（`com.example.devprobe`）。
- `research/sptm_context_pool_2026-12-27/mtl_multi_gart.h` / `.mm`：多原生 `MTLDevice` 实例及获取 `_deviceRef` 底层连接辅助代码。
- `research/sptm_context_pool_2026-12-27/SHARED_DEVICE_FACTS.md`：共享设备静态/动态事实汇总。
- `docs/evidence/2026-12-27/poc53_run5_sel25_70ok_sel9_cache.log`：`run5.log` 原始真机输出。
- 关联文档：`docs/SPTM_COMMAND_SUBMIT_2026-12-27.zh-CN.md`、`research/sptm_context_pool_2026-12-27/PATH_B_CLOSURE.md`。

---

## 4. 并行线 `de081bdc`（`steal_gart` Stage 2）补充归档

> 补充提交时间：2026-12-27 18:14。对应 `research/sptm_context_pool_2026-12-27/steal_gart_stage2/`（含完整源码与 6 份真机日志）。
> **后台状态说明：** `de081bdc` 会话在归档时仍被协调员通过后台进程 `de_v3` resume 运行中（正在做离线反汇编，后续新产出未包含在本次提交内）。

- **多 `MTLDevice` 路线证伪（`stage2a_run2.log`）：** 66 个 `MTLDevice` 实例全部创建成功，但首个实例原生 CB 提交即触发用户态 `signal 11`（非内核 panic），该路线已放弃。
- **命名空间问题定位（`stage2b_run1.log` / `stage2e_run1.log`）：** `sel 8` 资源用于 `sel 25` 全部 `status=9`（`out0=9`），因其 rid 在 `AGXShared+0x10` 命名空间，而提交查找 `+0x78`；`sel 12` 才进 `+0x78`。
- **真实 `cbEntry` 抓包（`stage2d_run1.log`）：** 通过 swizzle `AGXG18PFamilyCommandBuffer.fillCommandBufferArgs` 抓到 64B 真实记录（`u32[0]=4, u32[1]=3`，`+0x10/+0x18` 为递增指针）。
- **72 连接 `status=0` 与重提交（`stage2f_run1.log`）：** 前 63 连接 63/63 `status=0`，第 64..70 新连接 7/7 `status=0`，随后对老连接 `conn[0..]` 重提交也全部 `status=0`，App 正常 `rc=0` 退出、无 panic。**注意：若 `status=0` 确实触发 `pool_alloc`，重提交会让 `m_contextID=-1` 的受害 GART 重新分配槽位，可能已覆盖偷槽状态。**
