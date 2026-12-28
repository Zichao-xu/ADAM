# SPTM Path B 第十三轮报告：O1 串行 64 连接证实偷槽发生（2026-12-29 08:36，GMT+9）

## 0. 设备与约束合规
- 设备：iPhone Air（`iPhone18,4` / T8150），全程 **iOS 27.0 `24A437`**，实验后已复核 `OS Build Update: 24A437`、`Boot State: booted`。
- 未做 KRW 盲读、未重提交任何受害 GART、未关闭旧连接（直到进程 `exit(0)` 统一退出）、测试锁已释放。

## 1. 核心结果：H1（偷槽发生）成立
### 方法（O1：串行逐次提交 + `GPURestartSignaled` 归因）
探针：`research/sptm_probes_2026-12-28/pool_o1/`（证据 `docs/evidence/2026-12-29/pool_o1/`）。

- 每次循环：新开一个独立 `IOServiceOpen(type=1)` 连接 → `sel 6/14/24/12` 建队列与 shA/shB → 提交**官方捕获的未修改 `compA`**（其 8 个 GPU VA 属于别的 Metal GART，在当前裸 GART 未映射，到达硬件后约 **2–5ms** 内触发 `GPURestartSignaled`）。
- 每次提交间隔 **70ms**（足够上一次 GPU 重启结束：实测 `GPURestartBegin → GPURestartEnd` 约 2ms），绝不重提交任何已提交连接；64 次提交完后保持全部连接打开 3s，随后进程 `exit(0)`。

### 观测数据
```
submissions = 64
GPURestartSignaled = 64
GPURestartEnd = 64
64/64 次提交均在 sel 25 返回后 1.7ms ~ 5.0ms 内各对应一次 GPURestartSignaled（窗口 +1.1s 内一对一匹配，无串扰）
```
- 前 63 个不同 GART 各自调用 `pool_alloc` 成功，依次取走 `free_stack` 初始的 ctx `1..63`，第 63 次后 `free_top = -1`。
- **第 64 个新 GART（idx=63）的 `pool_alloc` 也成功返回了有效 ctx 并让命令到达了 GPU 硬件**（idx=63 在提交后 `3.72ms` 产生第 64 次 `GPURestartSignaled`）。
- 根据 `pool_alloc`（`0x8507d38`）反汇编：当 `free_top < 0` 时唯一能返回非 -1 ctx 的路径就是 **偷槽分支 `0x8507f8c`**（扫描 `refcount==0` 槽位）。第 64 次能到达硬件 ⟹ **偷槽确实执行了**。
- 同时证明：前 63 个 GART 在 `fault → GPU restart` 后，其描述符的 `pool_alloc` 引用计数确实被清理归零（否则第 64 次慢路径扫描会找不到 `refcount==0` 的槽而返回 `-1`、不触发第 64 次硬件重启）。

### 受害者身份推断
- 偷槽扫描从 `min_limit=1` 向上找第一个 `refcount==0` 的槽；前 63 个按顺序占槽 `1..63`，因此**被第 64 次偷走的槽是 `ctx=1`，其受害者（`old_gart`）是 `idx=0` 连接的 GART**。
- 此刻：`owner[1]` 已被改为第 64 个 GART，`ctx=1` 在 `pool` 中归新 GART 使用；而 **`idx=0` GART 的 `m_contextID` 已被 `registerContextID(-1)` 置为 `-1`**，SPTM 侧 `context_id` 已被 ep11 `REMOVE_CTX_ID` 置为 `0xffff`，其旧 PTE 保留（CPU TLBI 在 ep11 内执行过一次，但后续 `idx=0` 上的 `unmap` 若跳过 TLBI，仍可能形成窗口——见下一步离线/真机核验）。

## 2. 过程中的两次排除性记录
1. **自包含 VA 补丁尝试（`selfcontained`）**：给裸连接建 `sel 8` 1MiB/2MiB 资源并把 8 处 VA 改成本连接资源内偏移，提交仍触发 1 次 `GPURestartSignaled`（`mode0/1/2` 各 1 次），且 `shA` 目标 buffer 未被写入 `0x4242xxxx`；证明直接拷贝 compute 包除了 VA 外还依赖官方捕获中的其他内部状态/资源引用（不为此阻塞主线，O1 用官方未改 `compA` 已足够判定偷槽）。
2. **前台 20s 启动看门狗**：第一版 O1 在主线程同步跑、间隔 1.15s，到 idx=17 被 SpringBoard `0x8BADF00D`（`process-launch` 20s 限制）SIGKILL。改为后台队列执行 + `main` 内 `CFRunLoopRun()`（保留进程不被挂起），间隔缩至 70ms 后完整跑完 64 次并正常 `exit(0)`。

## 3. 下一步（进入偷槽后的 stale TLB 验证前，先离线确认两点）
1. 受害者 `idx=0` 在偷槽时 `m_contextID=-1`、SPTM `context_id=0xffff`。在其上 `sel 8` 建资源（偷槽前后均可，注意偷槽前建好的 VA 映射 PTE 在 ep11 中被保留）并 warm TLB，偷槽后对它做 `sel 9` unmap：
   - 必须核实：ep11 `REMOVE_CTX_ID` 本身是否已把该 `context_id` 的 GMMU/CPU TLB 全部刷干净；`m_contextID=-1` 时 `IOUAT::unmap` / `commitUnmaps` 的私有 GMMU invalidate（`0x20132b`/`0x201401`）是否仍会清掉 GMMU TLB。
2. 禁止在 `idx=0` 上重提交 `sel 25` 来 warm TLB（会重新走 `pool_alloc` 绑回有效 ctx，破坏 `0xffff` 状态）；如需 post-theft warm，须找不触发 `pool_alloc` 的 GART 翻译路径，或证明 pre-theft warm 的 TLB 在 ep11 + `ctx=0xffff` unmap 后仍残留。
