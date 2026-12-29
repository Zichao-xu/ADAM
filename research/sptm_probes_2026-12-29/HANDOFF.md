# SPTM Path B — Session 13–15 探针归档与交接（2026-12-29）

> 本目录仅归档**去敏后的源码**（不含 `ent.plist`、`.mobileprovision`、`.app`、`compA.bin` 及设备 UDID / Team ID / 容器 UUID）。
> 证据日志在 `docs/evidence/2026-12-29/`。设备全程 iPhone Air（`iPhone18,4` / T8150）iOS 27.0 `24A437`，无 panic、无重启，测试锁已释放。
> 全程**纯用户态**（`IOServiceOpen(type=1)` + `sel 6/14/24/12/25`），**未使用 KRW**，未重提交任何受害 GART。

---

## 1. 本轮最重要的结论（离线可判决）

**AGX context pool 偷槽路径（`ep11 REMOVE_CTX_ID` → `ep10 SET_CTX_ID`）不执行任何 GMMU TLB 失效。**

全枚举 SPTM `__TEXT` 中全部 **7 个** GMMU 私有失效点并归属 endpoint：

| 归属 | 失效点 VA |
|---|---|
| ep13 `REVOKE_SAPT_MULTIPAGE` | `0xfffffff0270b7528` |
| ep9 `UNMAP_CONTINUE` | `0xfffffff0270b8588`、`0xfffffff0270b85a8` |
| ep5 `MAP_CONTINUE` | `0xfffffff0270b9f88` |
| UAT 表外（retype 等） | `0xfffffff0270eb2b4`、`0xfffffff0270f9e64`、`0xfffffff0270f9e6c` |
| **ep11 `REMOVE_CTX_ID`** | **0** |
| **ep10 `SET_CTX_ID`** | **0** |

配合第一性原理：`SET_CTX_ID` 描述符只有 bit0 有效位、**无权限位**（权限权威在 SAPT，按物理页）；而 **`perform_gmmu_tlbi_if_needed` 函数的存在本身即证明 GMMU TLB 命中不重验 SAPT**。故 stale GMMU 翻译是**权限绕过面**，不是单纯数据泄露面。

详见 `docs/SPTM_SESSION15_GMMU_INVALIDATION_MAP_2026-12-29.zh-CN.md`。

---

## 2. 探针清单

| 目录 | 用途 | 真机结果 |
|---|---|---|
| `pool_o1`（**已归档于 `research/sptm_probes_2026-12-28/pool_o1/`**，本目录不重复） | 64 个独立裸连接各提交一次**未修改**官方 `compA`，用 `GPURestartSignaled` 归因偷槽 | **64/64 偷槽成立**：精确 64 次 restart（1.7–5ms），70ms 串行间隔，无 panic。证据 `docs/evidence/2026-12-29/pool_o1/`（含 `pairing_table.md`） |
| `sc_fullflat` | 捕获 Metal blit/compute 命令块 + 页级读取内部 GPU 内存，拷进裸连接 `sel 8` 资源后重放 | v4→v14 迭代。**内核提交层打通**（最小 shB → `sel 25` 稳定 `status=0`）；但 **Metal 块无法纯内存拷贝重放**（见 §3）。证据 `sc_fullflat_v5_status0.log`、`sc_fullflat_v14_unmodified_block.log` |
| `steal_verify` | victim 写 marker → 63 连接占槽 → 第 64 thief，检查 CPU 侧是否共享物理页 | **64 次 restart 一一对应，偷槽再确认**；但 thief 读 marker=0、cross-write=0、victim 数据完好 → **偷槽转移 ctx ID，页表根仍 per-connection**。证据 `steal_verify.log`、`steal_verify_gpurestart.log` |
| `tlb_oracle` | 用 GPU fault 计数当"VA 是否已映射"的 oracle（A 已映射 / B 未映射对照） | **否定**：69 次提交 = 69 次 restart 严格 1:1，**A（本连接已映射 VA）同样 fault**。fault 计数无法区分映射状态。证据 `tlb_oracle.log`、`tlb_oracle_gpurestart.log` |
| `dt_keys2` | 只读 `/arm-io/sgx`、`/chosen`、`/` 的 CFProperties，核 UAT 相关 DT 键 | `/arm-io/sgx` 仅暴露 **5 个公开白名单键**（连 `compatible`/`reg` 都不可见）→ **用户态读不到 DT 键 ≠ SPTM 引导时没读到**。证据 `dt_keys2_console.log` |

`sc_fullflat/main_v3.mm.bak` 保留 v3 版本（跨 9MB 连续窗口读取导致 GPU fault 的失败版），供对比页级读取修复。

---

## 3. 已否定的路线（不要重走）

### 3.1 Metal AGXCL 块纯内存拷贝重放 —— 封死
根因：块 `+0x120` / `+0x128` 是**指向 GPU 内存中 rid 表的指针**，`0x855c4a4` 按 `[ptr + index*2]` 读 u16 rid，`0xa0798d0` 查表。`0xe0028` 处 rid=`0x160` 等是 **Metal 连接私有资源**，裸连接查不到 → GPU fault。

尝试与否决：零 rid / 换 `ownRid` / 零 `ibCount`(`+0x88`) / 零内部描述符 / 全零 header
→ 分别得到 `status=0` 仍 fault、`status=0x100`（parser 拒绝，subtype 在 `+0xa0` 被误清）、`status=8`。

### 3.2 fault 计数当映射状态 oracle —— 封死
`compA` 无论把 8 个 direct-VA 槽改成什么都会因 Metal 私有 rid 引用而 fault，**连本连接已映射 VA 也 fault**。

### 3.3 内核提交层的三个精确阻塞（已修，供后续复用）
1. **`Invalid eIOGPUKernelCommands enum (command_id=3)`**：type 0 段顶层块走 `IOGPUCommandQueue::processSegmentKernelCommand`（`0xa0abb38`），**只接受 command_id 0/1**。walker `0xa0abcdc` 严格按 `[ptr+4]` 块长步进，`end` 必须停在块尾，**不能拼 SignalEvent**。
2. **`kernelCommandStart(172) or kernelCommandEnd(1028) exceeds kernelCommandDataSize(16384)`**：这是**误导性日志**。反汇编 `processCommandBuffer` 校验段（`0xa0ac300`）证明真正越界的是 **`shB+0x20` extraSize**（拷 Metal 原始 shB 时带入 =1，而 extra 数据界初始为 0）。打印的 start/end/DataSize 其实都合法。
3. **修复：最小 shB**（全零，只写 `+8=1`、`+0xc=0x80000000`、`+0x18=start`、`+0x1c=end`、`+0x20=0`、`+0x2c=0`）→ `sel 25` 稳定 `status=0`。

页级读取（16KB 粒度，8 个 VA 字段邻域 + 两轮嵌套指针扩展）：blit/comp 各 **17 页全 ok、0 失败**，彻底消除跨未映射空洞的 GPU fault。

---

## 4. 剩余唯一缺口与候选方向

机制链已闭合且离线可复核，**唯一缺口是：需要一个能在裸连接上真正执行的 GPU 访问来观测 stale 翻译**。

候选（按优先级）：
1. **换观测面：直接打 unmap 与 remove 的并发窗口** —— 不依赖 GPU 执行，绕开已证明很难的前提，且直接落在 27.2b3 补丁位置（`remove_ctx_id` / `sapt_update_permissions_uat_unmap_sync` / `prepare_fw_unmap_continue` 三处 Dekker gate + `dmb ish`）。
2. 手工构造 AGXCL 最小子集命令（需继续逆 subtype 3 的 firmware 提交格式）。
3. 让 Metal 队列绑定到裸连接 qid。

---

## 5. 硬约束（继承，必须遵守）

1. 设备死守 **iOS 27.0 `24A437`**，不升级。
2. **不用 KRW 盲读未知 tag 的内核堆**（MTE tag check fault；`0xF` 不是 match-all；对象内相邻 granule tag 也会变）。
3. **绝不重提交 `m_contextID == -1` 的受害 GART**（会走 `pool_alloc` 绑回有效 ctx，破坏偷槽状态）。
4. 64 连接为已推导证实的受控规模，**不做 64/70/72 盲测**。
5. 探针主线程不得阻塞：后台队列执行 + 完成后 `_exit(0)`，避免 SpringBoard 20s `process-launch` 看门狗（`0x8BADF00D`）。
6. 真机测试前后获取/释放 `/tmp/iphone_test.lock`，每次复核 OS build 仍为 `24A437`。