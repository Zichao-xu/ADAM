# 2026-12-27 进展：iOS 裸连接命令提交链路全通与 SPTM 上下文池偷取机制

目标设备：iPhone Air（`iPhone18,4`，A19 Pro / T8150），iOS 27.0（`24A437`）。本文记录 2026-12-27 下午在物理真机上完成的 AGX `clientType=1` 命令提交链路打通结果，以及为上下文 ID 池偷取（Path B）所做的机制确认。**截至收工，设备全程未 panic、未重启，系统构建版本仍为 `24A437`。**

## 1. 真机打通的命令提交完整链路

在 `IOServiceOpen(AGXAcceleratorG18P, ..., clientType=1, &conn)` 打开的裸连接上，按以下顺序同步调用 `IOConnectCallMethod`（输出参数 `sOutCnt` 传 0 时须传 structureOutputSize 而非 `sOutCnt`；`sel 25` 用 1 个标量输出）：

| 步骤 | Selector | 输入参数 | 关键结果 |
| --- | --- | --- | --- |
| 建命令队列 | `sel 6` | `stInSz=0x410`（全 0），`stOutSz=16`（必须精确为 16） | `kr=0`，`stOut` 起始 u64 为 `qid` |
| 建通知队列 | `sel 14` | `sIn={0x100, 0x28}`，`stOutSz=16` | `stOut+0` 为 handle，`stOut+8`（u32）为 `nqId` |
| 绑定队列与通知队列 | `sel 24` | `sIn={qid, nqId}` | `kr=0`，初始化 `queue+0x428`（可重复安全调用） |
| 建提交用资源 | `sel 12` | `sIn={0x10000, 0x10000}`（首参数须 `< 0x10000001`） | `kr=0`，`stOut+0` GPU VA、`+8` 长度、**`+0xc`（u32）资源 rid** |
| 提交命令 | `sel 25` | `sIn={qid, 0, count, 0x40}`，`sOutCnt=1`（标量），`stInSz=count*0x40` | 记录中 `u32[0]=u32[1]=rid` 时 **`kr=0, status(out0)=0`** |

### 踩坑根因记录
- `sel 6` 报 `0x2c2` 的根因是 `stOutSz` 传了 64 而不是表要求的 `16`，在分发表参数校验层即被拒绝。
- `queue+0x428 == 0`（未执行 `sel 24` 绑定通知队列）时，`sel 25` 直接返回 `0x2bc`，不进入处理循环。
- 提交记录的 `rec+0`（u32）与 `rec+4`（u32）必须是 **`+0x78` 命名空间**里的资源 rid。`sel 8` 创建的资源插入的是 `+0x10` 命名空间，虽然自身 `kr=0`，但用于 `sel 25` 会返回 `status=9`（`0xa0ae008` 资源查找失败）。`sel 12` 才插入提交查找所用的 `+0x78` 命名空间。
- `sel 55` 会进入 deferred worker 睡眠路径导致调用睡死，**不可用于触发分配**。

真机日志摘录见 `evidence/2026-12-27/agx_sel25_submit_run12.log`。

## 2. 上下文 ID 池与偷取机制（离线逆向）

- 每个 `clientType=1` 连接自动创建独立的 `AGXShared` 与独立 GART，初始 `m_contextID = -1`。加速器池大小 64（`ctx=0` 归默认 GART，可用 `1..63`）。
- 提交工作循环为队列分配命令描述符并调用描述符 `prepare`（`vt+0x90`，典型实现 `0x84cc1f8`，内部 `0x84cc450` 调 `pool_alloc` `0x8507d38`）。`queue vt+0x118`（`0xa0ae008`）负责校验提交记录中的资源并设置状态码。
- `pool_alloc`：若 GART `m_contextID` 已有效，仅增加 `refcount[ctx]`；否则从空闲栈弹出新 `ctx`（1..63），写 `owner[ctx]` 并调 `GART->registerContextID(ctx)`。空闲栈弹空（`free_top<0`）时，扫描 `refcount[ctx]==0` 的槽位，对原属主 GART 调 `registerContextID(-1)`（使其 `m_contextID` 变为 `-1`，SPTM 侧 context_id 变为 `0xffff`），再把槽位交给新 GART。
- `pool_release`（`0x85080c4`）将 `refcount[ctx]` 减 1；**仅当减到 0 且 `pool->full_flag`（`pool+0x1c`）为 1 时才真正回收槽位**。池未满时，`refcount` 归 0 的 GART 继续保留 `m_contextID` 并占用槽位，正好构成可被第 64 个连接偷取的 `refcount==0` 槽位。

## 3. 当前未决问题与下一步安全验证计划

1. `sel 25` 返回 `status=0` 是否每次都会进入描述符 `prepare` 并调用 `pool_alloc`（还是空命令缓冲提前返回），仍需通过小规模对照确认。
2. 确认 GART `vt+0x128` 槽位与 setter 精确实现，并设计**不依赖内核内存读取**的用户态观测方法，判断受害 GART 的 `m_contextID` 何时被改为 `-1`。
3. 先用 2～3 个连接小规模验证占槽与偷槽行为，**严禁直接盲开 64 个连接猛冲**导致不可控 panic。
4. 设备需继续死守 `27.0 (24A437)`，绝不主动重启或升级。

## 4. 研究产物归档

代码与离线脚本位于仓库 `research/sptm_context_pool_2026-12-27/`：包含 `stale_tlb_oracle`（只读优先、驻留集绑定、32 位原子访问、带超时保护的 Metal 残留映射/TLB 探测器）、`ios_submit_probe_test_main.mm`（提交链路测试主体）以及离线反汇编辅助脚本。

## 5. 后续会话（`f99330f1`）追加总结

- 完整总结见 [SPTM_PATH_B_SESSION2_2026-12-27.zh-CN.md](SPTM_PATH_B_SESSION2_2026-12-27.zh-CN.md)。
- 新增硬结论：70/70 `sel 25` `status=0` 真机复现（`sel 12 sIn={1,0x10000}` + `rec={1,1}`）；`sel 9` 删除后旧 VA 残留已定性为**资源缓存池复用**（B0 分到同 `rid`/同 VA），非 stale TLB。
- 设备结束时保持 `24A437`、无 panic、未重启，互斥锁已释放。
