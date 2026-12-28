# ADAM / Terminus SPTM Path B 最新交接文档

> 更新时间：2026-12-28 17:15（GMT+9）  
> 用途：恢复会话后只读本文件即可继续；Session 8–11 的详细过程见同目录分轮报告。  
> 当前阶段：**已确认裸连接命令可进入硬件 ring 并触发 `pool_alloc`，但尚未证明第 64 个 GART 真正偷槽成功。**

---

## 1. 项目、设备与不可违反的约束

- 项目：ADAM / Terminus iPhone Air 内核安全研究。
- 设备：iPhone Air，`iPhone18,4` / T8150。
- 系统：iOS 27.0，build **`24A437`，死守不升级**。
- 主线：通过 AGX IOGPU context pool 偷槽，使受害 GART 的 `m_contextID` 变为 `-1`，再研究 UAT/GMMU TLBI 异步失效窗口；最终目标才是 SPTM bypass 后的代码签名链与原生 dylib。
- 用户已明确：**没有 64/70/72 连接数量红线，可以为达成目的直接打通 context pool 偷槽。**但仍应受控、串行、逐条记录，不做无意义盲压测。
- 不使用 Codex；离线反汇编与验证均由当前会话完成。
- 不用 KRW 跨 MTE tag 盲读内核堆；`0xF` 不是 match-all。
- **绝不向已经 `m_contextID == -1` 的受害 GART 再提交命令**，否则可能重新执行 `pool_alloc`、分回有效 ctx 并破坏偷槽状态。
- 上机前复核系统版本并备份；每种解析变体使用新连接/新队列，避免 `queue+0x520` 粘性 status 污染后续结果。

---

## 2. 当前结论一页速览

### 已实机坐实

1. 用户态可经 `sel 6 → 14 → 24 → 12 → 25` 构造并执行命令流；SignalEvent、Metal 原连接重放、blit 写内存均有明确副作用。
2. 每次 `IOServiceOpen(type=1)` 都产生独立 `IOGPUDevice`、独立主 GART 和独立 GPU 地址空间。
3. 将 Metal GART 的命令流原样放进另一裸连接执行，会访问不属于自己的 GPU VA 并触发 BIF0 page fault；这同时证明裸连接的完整 `0x10000` 命令确实穿过 prepare 并到达硬件。
4. `queue+0x548` 可由 opcode 9 控制，输入 `<16` 返回 `status=0`，`>=16` 返回 `status=0xa`；但子 GART 默认关闭，不能借此减少 GART/连接数量。
5. 每次新建 `initWithAcceleratorPort:` Metal 设备可得到独立 conn/GART；6 个实例并存已成功。第 2 个及以后实例的 compute/blit encoder 会在用户态驱动崩溃，因此**不能直接拿 64 个 Metal 实例各提交一次原生 encoder**。

### 已离线闭环

1. context pool 初始只有 63 个可分配槽；第 63 次慢路径耗尽 `free_stack`，第 64 次慢路径才进入 `refcount==0` 受害者扫描与偷槽。
2. `pool_release` 不会把槽推回 `free_stack`，也不会清 `m_contextID`；命令完成后的 GART 可保持“槽仍被 owner 持有、refcount=0”的可被偷状态。
3. sel 25 的 `rec+0x10/+0x18` 是完成通知/事件句柄，**不是命令块指针，也不是触发硬件 ring 的钥匙**；手工重放时置零是合法的。
4. 正常 sel 25 提交末尾会调用 `queue->vt+0xb8(queue, 0)`，把 `queue+0x548` 复位为 0。若要让 opcode 9 影响同一批命令，必须与目标命令放在**同一个 rec**中，不能依赖前一次 sel 25 留下的 queue type。

### 仍未闭环

1. 尚未取得“第 64 次分配确实把某个 `m_contextID` 改成 `-1`”的直接观测证据；`status=0` 不能作为偷槽证明。
2. 裸连接 blit/compute 重放还需要把捕获流中的每个 GPU VA 和资源引用改成当前连接自己的资源，否则可能 `status=9`、静默不写或 BIF0 fault。
3. 偷槽成功后的 stale TLB/F1 窗口仍没有真机证据，是后续最大不确定点。

---

## 3. 命令提交 ABI 与完整调用链

### 3.1 已验证的基本配方

1. `sel 6`：`stInSz=0x410`，`stOutSz=16`，`qid=*(u64*)out`。
2. `sel 14`：`sIn={0x100,0x28}`，通知队列 ID 在 `out+8`。
3. `sel 24`：`sIn={qid,nqId}` 绑定。
4. `sel 12`：`sIn={1,0x10000}`：
   - `out+0`：用户态 CPU 可写映射；
   - `out+8`：handle；
   - `out+12`：`[AGXShared+0x78]` 命名空间 rid，供 rec 使用。
   - 注意：实测 CPU 映射只有 **0x4000**；对返回指针 `memset(...,0x10000)` 会 SIGSEGV，当前探针应只清 `0x4000`。
5. `sel 25`：`sIn={qid,0,1,0x40}`，输入一个 64B rec，`sOutCnt=1` 返回 status。

### 3.2 64B rec 的最新布局

| 偏移 | 含义 | 备注 |
|---|---|---|
| `+0x00` | shA / segment data shmem rid | 必须属于当前连接 |
| `+0x04` | shB / segment list shmem rid | 必须属于当前连接 |
| `+0x08` | 可选 sideband shmem rid | 0 表示无 |
| `+0x10` | 完成通知/事件句柄 | 可空；成功路径在提交后立即通知 |
| `+0x18` | 提交/最终完成事件句柄 | 可空；作为 `x4` 传给 fence/command 对象的 `vt+0x90`，失败路径也会通知 |
| `+0x20` | 可选资源组 ID | 非零时查命名空间并调用 `queue->vt+0x80` |
| `+0x30` | AGX 提交包装层使用的 u32 | `0x84f9bc8` 读取；重放官方 rec 时保留原值 |
| `+0x38` | AGX 提交包装层使用的 u64 | `0x84f9bcc` 读取；重放官方 rec 时保留原值 |

纠错依据：`0xa0ab6c8` 和 `0xa083a70` 显示 `rec+0x10/+0x18` 被组装成带时间戳、status 的 0x28B 完成通知；旧文档把它们称为“completion block 指针”不准确。

### 3.3 真正的硬件提交链

```text
sel 25
  -> 0xa0ab3b4 遍历 rec
  -> 0xa0ab6c8(queue, rec)
       -> 创建 queue+0x518 命令/fence 对象
       -> 对象 vt+0x90(..., rec+0x18, ...)
       -> queue->vt+0x118(queue, rec)
            AGX 0x84f9b74
            -> 基类 0xa0ae008 解析 rec+0/+4/+8 的 shmem
            -> type 1: queue->vt+0xc8 -> 0xa0adee0 -> queue->vt+0xd0
            -> type 0: queue->vt+0xa8 -> 0xa0abe8c -> 0x84fc080
       -> 描述符进入硬件 ring
       -> 0xa091660 / 0xa0a3d5c 调描述符 vt+0x90（prepare，PAC disc 0xbed3）
       -> pool_alloc
       -> queue->vt+0xb8(queue, 0)，复位 queue+0x548
```

关键结论：**rec+0x10/+0x18 与命令块地址无关；置零不会阻止 ring 提交。**真正决定命令内容的是 rec 前三个 rid 所指向的 shmem，以及后续 type 0/type 1 段格式。

### 3.4 段格式要点

- type 1：shB 头 `{u64 tag, u32 count, u32 ctrl}`，`ctrl=0xc0000001`；`shB+0x10` 起为 `(start,end)` 对，偏移相对 shA。
- type 1 内层命令为 `{u32 opcode,u32 size}`；SignalEvent 为 24B，opcode 3。
- type 0：外层 ctrl 可用 `0x80000000|L`；段目录项 0x20B，`start/end` 相对 shA，`kc_off=0`，`n_extra` 必须与实际资源引用一致。
- `0x10000` 大命令块进入 `0x84fc080`；subtype 2 走 AGX3D，subtype 3 走 AGXCL。
- `end` 必须精确等于被消费字节数；解析错误会写入粘性的 `queue+0x520`。

---

## 4. Context pool 与偷槽数学

### 4.1 初始化与分配

- pool 位于 `accel+0x13838`。
- `N=64`，ctx 0 保留给默认 GART；初始 `free_stack` 含 1..63，`free_top=62`。
- `pool_alloc` fast path 只对已有 ctx 做 `refcount[ctx]++`。
- 慢路径从 `free_stack` 取槽并写 `owners[ctx]`；第 63 个独立 GART 取走最后一个空闲槽后 `free_top=-1`。
- **第 64 个独立 GART 的慢路径**才扫描 `refcount[i]==0`，选中后对受害者 `setContextID(-1)` 并把槽转给新 GART。

### 4.2 `full_flag` 的设置与作用（本轮重新核对）

`pool_alloc`（`0x8507d38`）在已有 ctx 分支（`GART+0x230 != -1`）增加 refcount 并返回既有映射；新 GART 分支先看 `free_top`（pool `+0x48`）。当 `free_top < 0` 时进入 `0x8507f8c`：

1. 从 pool `+0x10/+0x14` 读取槽总数与扫描下界（`min_limit`），从下界向上扫描 refcount 数组 `pool+0x38`。
2. 遇到 refcount 非零的槽继续；遇到 refcount=0 且槽号有效，取 `owners[ctx]`（`pool+0x30`），调用 owner GART 的 `vt+0x128(ctx=-1)`（`0x850805c`），再重试 free-stack/分配流程。
3. 扫描到上界仍无可偷候选时，写 `pool+0x1c = 1`（`full_flag`），返回 ctx `-1` / 失败。
4. 因此 `full_flag` 是“空闲栈耗尽且没有 refcount=0 可回收候选”后的饱和状态，不是第 64 个连接刚进入慢路径就立即置位；成功偷槽分支不置它。

### 4.3 释放与完成路径

- `pool_release = 0x85080c4`；ring slot 回收触发点 `0x84f1364`，由 completion callback `0x8594908`（相关 vtable `0x7f32cd0`）调用。
- 补充精确边界：`pool_release` 在 `full_flag==0` 时，refcount 降到 0 仍保留 GART owner/ref。`full_flag==1` 时，若减计数结果为 0，会对 `owners[ctx]` 再执行一次对应 teardown/release 路径；但 `pool_alloc` 的偷槽扫描发生在第 64 个 slow path、即扫描失败写 `full_flag=1` 之前，所以首轮“63 个已完成 + 第 64 个触发偷槽”不依赖 `full_flag` 释放分支。置位与置位后的后续 release 生命周期需按独立批次分析。
- refcount 降到 0 时：
  - 不清 `owners[ctx]`；
  - 不清 `m_contextID`；
  - 不推 `free_stack`；
  - 对 `owners[ctx]` 存在连续两次 `release`（PAC disc `0x3a87`，`vt+0x28`），其对象生命周期影响尚未完全核对。
- 因此正确的占槽模型不是“关闭 63 个连接”，而是：**保持 63 个 GART 存活，各完成一次分配，让它们成为 refcount=0 但 owner/contextID 仍保留的候选；第 64 个存活 GART 再触发慢路径。**
- 若旧 GART 仍保持 refcount>0（例如命令未完成/挂起），它们不应被偷；可用完成组与挂起组做对照，但挂起实验不是首选第一步。

---

## 5. 多 GART 来源与裸资源 API

### 5.1 Metal 多实例：可建设备，但不能直接全员提交 encoder

正确建法：每个实例都重新调用 `IOServiceGetMatchingService`，再对 `[MTLCreateSystemDefaultDevice() class]` 使用 `initWithAcceleratorPort:`。也可用 `initWithAcceleratorPort:simultaneousInstances:` 产生独立 conn 实例。

已验证：

- 6 个独立实例并存成功；
- 每个实例有独立 conn / IOGPUDevice / GART；
- `newBuffer` 在第 2+ 实例仍成功，并能返回该 GART 自己的 `gpuAddress`（见过 `0x10000018000`）。

阻塞点：

- 第 2+ 实例的 `computeCommandEncoder` 和 `blitCommandEncoder` 都会在 `AGXMetalG18P` 用户态驱动崩溃；
- 崩溃位置：`ContextCommon::newCommand` 读取 `NULL+0xe0`，用户态偏移约 `0x35b0d4`；
- 这是 App 自身 SIGSEGV，不是内核 panic。

结论：多实例适合证明 conn/GART 独立和获取资源，不应继续把“64 个原生 Metal encoder 提交”作为首选路线。

### 5.2 iOS 沙盒内可直接使用的 IOGPU 私有 API

`dlopen("/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU", ...)` 后，dlsym 可直接取得：

- `IOGPUDeviceCreate`
- `IOGPUResourceCreate`
- `IOGPUResourceGetGPUVirtualAddress`
- `IOGPUResourceGetDataBytes`
- `IOGPUResourceGetClientShared`

实测裸连接 `IOGPUResourceCreate(type=0)` 可返回：

- `gpuVA=0x10000000000`；
- CPU 可写 data 指针。

`sel 4` 的 `out+8/out+16` 还返回 `0x1_02d34000` 形式的 GPU VA，且每连接不同，进一步证明每连接 GART 有独立映射段。

---

## 6. 最近探针结果与失败含义

| 探针 | 结果 | 解释/下一步 |
|---|---|---|
| `sel25_intercept` | Metal 原连接重放成功，blit 写满、事件触发 | 最可靠的正控制 |
| `blit_cap` / `blit_raw` | 官方 shB 两段式返回 `status=9`，`n_extra=4` | 捕获流引用了 Metal rid，裸连接命名空间没有这些对象；不能只复制字节 |
| 干净 type 0 单段 | `status=0`，但目标内存未写 | 不能据此宣称已执行；需修 GPU VA、资源引用并用副作用确认 |
| `raw_compute` | 跨连接重放曾触发 BIF0 fault | 原 Metal GPU VA 在裸 GART 未映射；需换成本连接资源 VA |
| `multi_inst` | 6 设备并存，第 2+ encoder SIGSEGV | 放弃全员原生 encoder，转裸连接逐 GART 构造合法流 |
| `pool_70` | 骨架存在，未形成有效偷槽证据 | 含禁止的“前 5 个连接重提交”阶段，**不得原样运行** |
| `shmem_addr` | sel 12 映射与 GPU 地址关系探针 | sel 12 的 `out+0` 是 CPU VA，不是 GPU VA |
| `qin_scan` | `setQueueType` / opcode 9 系列探针 | val<16 / >=16 边界已闭环 |

研究期间出现过 GPU 固件 BIF0 page fault（`bug_type=284`，曾见 fault addr `0x100000b0000`），固件自动恢复；另有 App 自身 shmem 越界写和 Metal 多实例 SIGSEGV。设备始终保持 `24A437`，未因这些实验发生系统 panic 或系统版本变化。

---

## 7. 恢复后建议执行顺序

### 第一步：先让 2–3 个裸连接各自产生确定性硬件副作用

1. 每个连接独立 `IOServiceOpen(type=1)`、建 queue/nq、创建自己的 `IOGPUResource`。
2. 以已经到达硬件的 compute/CL 捕获流为模板，不要直接借用 Metal 连接的 GPU VA/rid。
3. 全流扫描并修补所有旧 GPU VA，不只是已知的 `shA+0x3ec`；同时修正 `n_extra` 及资源引用段，使它们指向当前连接命名空间中的对象。
4. 每个连接写自己的 buffer，并检查 CPU data 指针和/或 SignalEvent；2–3 个连接全部独立成功后，再扩大到 64。
5. 每个解析变体换新 queue；任何 `status!=0` 都单独记录，不继续复用被污染的 queue。

### 第二步：受控 64 GART 实验

1. 保持所有连接和 GART 存活，串行执行，每轮写日志并 flush。
2. 前 63 个 GART 各完成一次真实 ring 提交，等待完成，使其进入 refcount=0 候选状态。
3. 第 64 个 GART 只提交一次；观察其 status、目标 buffer、事件以及固件日志。
4. **不要重提交前 63 个连接来“看看谁被偷”**。这会破坏受害状态，是旧 `pool_70` 骨架中的明确错误。
5. 另做 refcount>0 对照组时，使用独立批次，不与首批偷槽候选混合。

### 第三步：先补“非重提交”的偷槽观测，再进入 unmap/stale TLB

- 第 64 次返回 `status=0` 仍不等于偷槽成功；必须设计不依赖旧 GART 重提交的观测。
- 可以结合分配顺序、后续第 65 个 GART 行为、资源/事件副作用与固件日志做交叉证据，但不要把间接现象直接写成已坐实。
- 只有受害身份和 `m_contextID=-1` 状态有足够证据后，才进入 `unmapFromThisGart`、UAT unmap/commit 与 stale TLB oracle。
- 不重走 KRW 盲读；若必须读内核，先解决已知对象、已知 tag、稳定指针和读取时长问题。

---

## 8. 明确不要重走的路

1. 不用 opcode 9 尝试减少连接数：子 GART 门控 `[accel+0x10bb4]` bit0 默认关闭，pool_alloc 回落主 GART。
2. 不把前一次 sel 25 设置的 `queue+0x548` 当作持久状态：正常 rec 提交结束会清零。
3. 不在第 2+ Metal 实例上继续调原生 compute/blit encoder 作为 64 GART 主方案。
4. 不把 Metal 捕获流连同旧 GPU VA/rid 直接放进裸连接。
5. 不对 sel 12 返回映射写满 0x10000；实际可用映射曾实测只有 0x4000。
6. 不在同一 queue 上连续试解析错误变体；`queue+0x520` status 是粘性的。
7. 不运行旧 `pool_70` 的 Phase 3（前 5 个 GART 重提交）。
8. 不把 `status=0` 当成硬件执行或偷槽成功的充分条件；必须看内存/事件等副作用。

---

## 9. 文件与工具地图

本地主归档：`<LOCAL_ARCHIVE>/`

- 本交接：`reports/HANDOFF_FOR_RESUMED_SESSION_2026-12-28.md`
- 分轮报告：`reports/SPTM_*SESSION8..11*2026-12-28*.md`
- 总索引：`MASTER_INDEX.zh-CN.md`（其中早期结论若与本文件冲突，以本文件最新逆向/实机结果为准）
- kernelcache：`binaries/kernelcache.iphone18,4-24A437.macho`
- SPTM：`binaries/sptm.t8150.24A437.bin`
- 反汇编工具：`tools/fixup.py`、`tools/cls.py`、`tools/vd.py`
- 安装启动：`tools/run_app.sh`；CoreDevice/trustd 偶发卡顿时可重启 CoreDeviceService，旧会话的具体 PID 不要照抄
- 探针：`tools/{qin_scan,raw_compute,gart_vis,pool_70,pool_verify,multi_inst,shmem_addr,res_create,blit_cap,blit_raw,wait_cap,sel25_intercept,sel25_seg0}/`

远端参考：`https://github.com/Zichao-xu/ADAM`，研究分支 `air-27-public-docs` / `air-27-amfi-probes-wip`。Session 11 报告提交为 `b0bb83e`；早期去敏探针交接提交为 `d6450cd`。**本次更新后的本地交接文档尚未提交/推送。**

---

## 10. 2026-12-29 公开研究扫描（GitHub / X）

### 10.1 最相关新仓库：T8150 的 SPTM 27.2 TLBI race-fix 分析

- 仓库：`https://github.com/CrackerCat/iOS27.0.1-SPTM-Research`（fork 自 `SlGJNF/iOS27.0.1-SPTM-Research`）。公开 README 针对 iPhone18,4/T8150 比较 27.0.1 `24A446`、27.2 beta1 `24B5084k`、beta3 `24B5099f`；注明不含 working exploit。
- 有用的新机制证据：27.2 beta1 的 SPTM 与 27.0.1 字节相同；beta1→beta3 新增 per-CPU UAT Dekker gate、barriers 和可选 GMMU TLBI completion verification；guard 覆盖 `sptm_uat_remove_ctx_id`、UAT unmap 与 `prepare_fw_unmap_continue`。这是 context-ID removal / GPU translation invalidation 相关的真实版本差异。
- **关键公开负结果**：该作者检查的是 `com.apple.AGXG18P` 中 `AGXDeviceUserClient::externalMethod`，selector 0–17、18 项表；其 handler 形状是 32B telemetry/power sampling，不调用 UAT map/unmap。作者明确排除“这个 telemetry user client 可触发 SPTM gate 所保护的 UAT mutation”，但也明确不证明所有 user client 或 kernel 内部路径都不可达。
- **与本地 `24A437` 结果不可混为一谈**：本地 `clientType=1` 的 `IOGPUDeviceUserClient` 是不同的 Table A/selector namespace；其 `sel 25` 是 `s_submit_command_buffers`，实机已执行命令并产生 GPU 写入/事件副作用，且裸连接命令可穿过 prepare 到 ring。公开研究的 telemetry selector 0–17 不能否定本地 sel 25 提交路径。
- 这仍**没有**提供 63+1 context theft PoC，也没有证明 `sel 25` 的 `pool_alloc` 结果能直接驱动 SPTM mutation。可迁移价值是：把 “用户态可 submit GPU work” 与 “用户态可直接调 SPTM UAT mutation” 分开；后者不能仅由 sel 25 成功推出。
- 公开 README 同时说明 `verify-gmmu-tlbis-at-sync` 为 boot/DT opt-in；外部资料中“d94ap 缺 key”的证据只适用于 iPhone17,2/T8110，不可外推到本机 T8150。

### 10.2 其他相关公开结果

- `https://github.com/RussPalms/iOS-Research_dev` 的 SPTM diff 也把 27.0.1→27.2 的 GMMU TLBI completion verify 描述为 DT-gated，且对 d94ap 给出 key 缺失证据；同时强调 race exploitability 是 inference、未动态确认。与本地最有用的对照仍是 T8150 DT 自身是否含 `verify-gmmu-tlbis-at-sync`，目前本交接未完成这项新版本 DT 对照。
- `https://github.com/Asuka4scape-team/natsuk1`（T8110 / iOS 27.2 RC）公开 AGX reopen/close 第 18 次 hang、F1 IOSurface wrap、TTBAT skip 等研究；设备不是 T8150，且没有 context theft。reconnect hang 可作为生命周期测试设计参考，不能作为本机 GART quota 证据。
- `https://github.com/A5omics/agx-research` 是 macOS 26.3 的 AGX user-client selector/ABI 调研；可借用 selector map 与 fast/slow submit 的研究方法，不可把 macOS selector #9 或其接口语义映射成本机 iOS `sel 9` / segment opcode 9。
- X 上 `@0xjohnny` 的 AGX firmware R/W PoC 公开说明是基于 iOS 18.6.2 + ClearSword KRW，且明确“不是 SPTM bypass”；不提供本机 27.0/T8150 的新 Path B primitive。
- 新检索到 `https://github.com/3j27/sl0pra1n`，针对 iPhone Air/iOS 27.0 `24A437` 的 Safari/WebKit exploit-chain PoC。README 明确列出 WebKit UAF、Brotli OOB、CoreIPC limited sandbox escape 与 decmpfs KASLR disclosure；同时明确 decmpfs 部分**只给 KASLR leak、不包含 kernel R/W**。其 iPhone Air MediaToolbox native-call composition 的 live gates/T1/T2/T2b 仍未运行通过，独立 x3/x5 proof 与 B2 未闭环。它不是 SPTM bypass、不是 AGX context pool primitive；对本 Path B 没有可直接套用的技术部件，只能列为同 build 的外部 research context，勿将其可控 call 参数误称为任意内核调用或完整 KASLR/kernel R/W 链。

### 10.3 本轮判断与下一步

- **没有发现可直接套用的公开 63+1 context pool / GART stealing exploit。**最值钱的新增内容是 T8150 SPTM 27.2 beta3 对 context-ID removal 和 GPU TLBI 同步的修复证据，以及独立 telemetry user client 的 reachability 负结果。
- 下一步先在本地 `24A437` kernelcache 对照公开的 `0xfffffe00085553b0` telemetry selector table 与本地 IOGPU Table A，确认类/服务归属独立；然后查可用的 T8150 DeviceTree/固件版本是否包含 GMMU verification key。**不要**因公开仓库提到的 gate/Dekker lock 就修改或尝试调用任何未确认的 SPTM endpoint。
- 需补一项本地核验：公开研究给出的 telemetry dispatcher 入口 `0xfffffe00085553b0`，本地对该地址的反汇编首条指令落在函数中段，入口处不是完整 prologue；不要只凭这个地址直接做 class ownership 判定。下一轮应从本地 metaclass/vtable/selector table 反向确定其拥有类与 service，再与 IOGPU Table A 分开比对。
- 公开来源：上述 GitHub README 与报告链接；本轮 X 检索只找到 `@0xjohnny` 的旧版 AGX R/W 说明，未找到新的 T8150 Path B exploit 公告。`sl0pra1n` 是新增的 24A437 同 build WebKit 链研究，但不属于 SPTM/AGX context-pool 路线。

## 11. 可直接粘给恢复会话的指令

> 继续 ADAM / Terminus 的 SPTM Path B。设备是 iPhone Air `iPhone18,4` / T8150，iOS 27.0 `24A437`，死守不升级，不用 Codex，不 KRW 跨 MTE tag 盲读，不重提交 `m_contextID=-1` 受害 GART。先读 `<LOCAL_ARCHIVE>/reports/HANDOFF_FOR_RESUMED_SESSION_2026-12-28.md`。当前已确认裸连接完整 `0x10000` 命令能穿 prepare 到硬件，且每连接一个独立主 GART；`rec+0x10/+0x18` 是可空事件句柄而非命令块；正常 sel 25 结束会复位 `queue+0x548`。下一步先用 `IOGPUResourceCreate` 在 2–3 个裸连接各自创建资源、修补捕获流的全部 GPU VA/rid，做到每连接独立硬件写内存，再受控扩到 63 个 refcount=0 候选 + 第 64 个慢路径。不要运行旧 `pool_70` 的重提交阶段，不要把 `status=0` 当偷槽证据。


---

## 12. Session 13（2026-12-29 上午）真机 O1 与离线 ep9 更新（最新交接，覆盖前文冲突项）

> 当前现场状态（截至 2026-12-29 09:00 GMT+9）：**手机已被用户临时拿走，真机测试窗口暂停。在设备归还前，严禁执行任何连机指令（不跑探针、不重启、不查询设备状态触发挂载）。** 所有后续工作转纯离线反汇编。` /tmp/iphone_test.lock ` 当前不存在，Mac 上无残留 `DevProbe` / `idevicesyslog` / `devicectl` 测试进程。手机最后核实版本为 `24A437`、boot 正常。

### 12.1 O1 已坐实：context pool 偷槽在真机真实发生
- 证据与源码已推送：
  - 探针源码 `research/sptm_probes_2026-12-28/pool_o1/`（`main.mm` / `Info.plist` / `build_probe.sh` / `run_probe.sh`）；
  - 原始 console 时间戳与 GPU restart 日志 `docs/evidence/2026-12-29/pool_o1/`（`console.log`、`pool_o1.log`、`gpu_faults.txt`、`pairing_table.md`、`analysis_summary.txt`）；
  - Session 13 报告 `docs/SPTM_ONDEVICE_SESSION13_2026-12-29.zh-CN.md`。
- 协议：64 个全新 `IOServiceOpen(type=1)` 裸连接，每个只提交 1 次未修改官方 `compA`（引用 Metal GART 外部 VA），间隔 70ms 串行，保持全部连接打开，进程最后 `exit(0)`，绝不重提交任何已提交连接。
- 结果：**64 次提交 = 64 次 `GPURestartSignaled` = 64 次 `GPURestartEnd`**。前 63 次 fault 重启后 AGX pool 的 `refcount` 确实归零（否则第 64 次慢路径扫描找不到 `refcount==0` 会返回 -1、不会到达硬件）。第 64 次 `pool_alloc` 只能经偷槽分支（`0x8507f8c`）拿到 ctx 才让命令到达硬件。
- 受害者推断：按最低空闲槽 `ctx=1` 先被选中，**受害者是 idx=0 连接的 GART**，其 `m_contextID = -1`、SPTM `context_id = 0xffff`。
- **铁律（不可违反）**：绝不向任何 `m_contextID == -1`（或怀疑已被偷槽的）受害 GART 再提交会触发描述符 prepare / `pool_alloc` 的命令，否则它会重新分配/绑定有效 ctx，摧毁偷槽状态。

### 12.2 真机工程经验：避开 20s process-launch watchdog（`0x8BADF00D`）
- App 在 `main` 线程同步做超过 20 秒的循环会被 SpringBoard `process-launch` 看门狗 SIGKILL（信号 9）。
- 正确做法：在 `main` 里启动 `dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ runExperiment(); })` 后台线程跑长任务，主线程**不能 return（否则进程被挂起）**，而是调用 `CFRunLoopRun()` 保持事件循环；实验结束在后台线程调 `exit(0)` 正常退出。提交间隔 70ms 足够串行归因重启。

### 12.3 离线 ep9 修正结论（推翻「ctx=0xffff 时 unmap 0 TLBI」）
- 详见 `docs/SPTM_OFFLINE_SPTM_EP9_GMMU_TLBI_2026-12-29.zh-CN.md` 与注释笔记 `docs/evidence/2026-12-29/EP9_ANNOTATED_DISASM_NOTES.md`。
- ep9 状态机 `0xb8460`：
  - CPU `sys TLBI`（`issue_tlbi_by_addr` `0xb7ed0`）在 `context_id == 0xffff` 时确实跳过（0 条 CPU TLBI）；
  - 但 GMMU TLBI 队列（`ctx+0x48` 存值、`ctx+0x248` 计数）在拆 PTE 回调 `0xb8f98` 中填充，**不检查 `context_id`**；state 2 在 `0xb8588`（`0x00201401`，批量 >63）和 `0xb85a8`（`0x0020132b`）发射 Apple 私有 GMMU 系统指令，只执行 `dsb oshnxs`（异步完成，不等 GMMU 硬件做完）。
  - 额外风险：ep9 state 3（`0xb85f4`）有 `ldrh context_id; cmp #0x41; b.hs panic`，若状态流转进入 state 3 且 `context_id == 0xffff` 可能 panic，真机恢复前须先离线闭合状态流转条件。

### 12.4 外部情报与离线主线（手机离场期间执行）
- 27.2b3 新增的 per-CPU Dekker gate 精确守卫 ep11（`remove_ctx_id`）、ep9（`sapt_update_permissions_uat_unmap_sync`）、`prepare_fw_unmap_continue` 三个 mutation 点，印证这三处是 Apple 重点加固的翻译变更路径。
- GMMU TLBI 完成校验 `verify-gmmu-tlbis-at-sync` 为 DT opt-in，d94ap 默认关闭；需在本机 T8150（`d23ap`）DeviceTree 离线核实。
- 离线优先级：
  1. 核清 `0x20132b` / `0x201401` 精确指令编码、寄存器参数（地址 vs ASID 来源），判断 `context_id=0xffff` 下 GMMU TLBI 是否刷错 ASID；
  2. 查 `sptm_retype` 中 GMMU TLBI `reqGen++ → 发指令 → dsb → completedGen++` 模式、`context_id=0xffff` 越界分支、本机 DT GMMU TLBI 相关 key，以及 kernelcache 中触发页 retype 的用户态路径（如 IOSurface 跨 GART 共享）；
  3. 只列线索地梳理 `m_contextID=-1` 下 GART teardown（`0x856557c`）跳过池归还的残留影响，不展开大工程。
