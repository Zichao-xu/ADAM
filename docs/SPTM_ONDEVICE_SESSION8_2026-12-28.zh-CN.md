# SPTM Path B 第八轮报告（真机连机验证 + KRW MTE 边界确认，2026-12-28）

## 0. 设备状态与硬约束核对
- 用户于本轮明确授权“可以连机”。
- 设备：iPhone Air（`iPhone18,4` / T8150），全程保持 **iOS 27.0 `24A437`**（每次重启后均核对 `OS Build Update: 24A437` 未变，未升级）。
- 本轮结束时手机在线、自动解锁正常、无残留测试进程、`/tmp/iphone_test.lock` 已释放。
- 全程未使用 Codex，未跑 64/70/72 连接，未对任何 GART 做 `m_contextID=-1` 后的重提交。

---

## 1. 核心真机突破：`sel 25` 确实执行我们手搓写入 shmem 的命令流（黑盒 oracle 实证）

### 背景
此前 Stage 2F 真机 `sel 25` 72/72 返回 `status=0` 被认为可能是空跑。离线逆向在 `0xa0ae008` 找到了段目录解析逻辑后，需要用真机黑盒手段证明：**往 `sel 12` 返回的 shmem 里写入符合格式的命令，能否被 `sel 25` 真正解析并执行**。

### 纯用户态黑盒测试方法（不依赖 KRW、零内核内存读写）
1. 创建 `MTLSharedEvent`（其 `+8` 偏移 u32 是内核事件标识 `event_id`，已在本机 macOS 通过 hook `_encodeIOGPUKernelSignalEventCommandArgs:value:` 实测确认）。
2. 在 `clientType=1` 的 `IOServiceOpen(AGXAcceleratorG18P)` 裸连接上执行真机已验证配方：
   - `sel 6`（`stIn=0x410` 全零，`stOutSz=16`）→ `qid`；
   - `sel 14`（`sIn={0x100, 0x28}`，`stOutSz=16`）→ `nqId`（`stOut+8` u32）；
   - `sel 24`（`sIn={qid, nqId}`）→ `kr=0`；
   - `sel 12`（`sIn={1, 0x10000}`，`sOutCnt=0, stOutSz=0x10`）创建两块独立 `IOGPUDeviceShmem` A 和 B：
     - `out+0`（u64）是**用户态可写虚拟地址**（实测 `0x100300000`、`0x100304000` 等，写读校验通过）；
     - `out+0xc`（u32）是在 `[AGXShared+0x78]` 命名空间里的资源 ID（实测 A=1、B=2，递增）。
3. 在 shmem B（传给 `rec+4`，作为段目录）偏移 0 写入 **16 字节外层段目录块（type=1）**：
   - `+0` u64 tag = `0`；
   - `+8` u32 `pair_count = 1`；
   - `+0xc` u32 `ctrl = 0xc0000001`（bit31=1 表示最后一块、bit30=1、`type = ctrl & 0x3fffffff = 1`）；
   - `+0x10` 起一对 `(u32 start=0, u32 end=0x18)`（相对 shmem A 的基址偏移区间 `[0, 0x18)`）。
4. 在 shmem A（传给 `rec+0`，作为命令数据区）偏移 0 写入 **24 字节 `sIOGPUKernelCommand` SignalEvent 块**：
   - `+0` u32 `opcode = 3`（SignalEvent，opcode 值取自官方用户态编码器返回值 `3`）；
   - `+4` u32 `command_size = 0x18`（24，须 4 字节对齐且 `>=8`）；
   - `+8` u32 `event_id = evPort`（上述 `MTLSharedEvent+8` 的 u32 值）；
   - `+0xc` u32 = `0`；
   - `+0x10` u64 `value = 42`。
5. 通过 `sel 25` 提交：`sIn = {qid, 0, 1, 0x40}`（`sInCnt=4`），`sOutCnt=1`，`stIn` 为 64B `rec`：`rec+0 (u32) = ridA`、`rec+4 (u32) = ridB`、`rec+8 = 0`，其余为 0。

### 真机实测结果
```
IOServiceOpen kr=0x0
sel 6 kr=0x0 qid=1 | sel 14 kr=0x0 nqId=1 | sel 24 kr=0x0
shA: va=0x100300000 rid=1 | shB: va=0x100304000 rid=2
sel 25 kr=0x0 soc=1 out0(status)=0
  t+50ms event.signaledValue=42
FINAL signaledValue=42
```
- **结论**：`sel 25` 完整走了 `0xa0ab3b4` → `0xa0ab6c8` → `queue->vt+0x118` → `0xa0ae008` 类型 1 段目录 → `queue->vt+0xc8`（`0xa0adee0`）→ `vt+0xd0` → SignalEvent 命令处理，**内核真实执行了我们写入的命令并将共享事件 signal 到 42**。
- 这提供了**一个完全不依赖 KRW 的确定性执行 oracle**：今后测试任意候选命令格式是否被内核真正消费，只需检查对应的可观测副作用（事件 signal、资源状态、GPU 写内存等），不再只看 `status=0`。
- 注意细节：同一块 shB 连续第二次提交时，如果外层偏移/游标状态变化可能导致 `status=10`（`status=10` 对应外层段目录格式/长度校验失败，`0xa0ae358` 或 `0xa0ae418`）；独立新 shmem 用相同块则稳定可复现。外层类型 0 块（`ctrl = 0x80000000 | len`）走的是 `queue->vt+0xa8`（`0xa0abe8c`），它还会再按 `x1` 指向的三元组去 namespace 查资源，参数语义与类型 1 不同。

---

## 2. 真机 KRW 内存 oracle 的 MTE tag 限制（2 次 tag panic + 1 次看门狗复位的根因与教训）

为了直接读取 `pool = accel + 0x13838` 槽位数据，本轮尝试在 Cyanide（Terminus KRW）里加只读 oracle（`-TerminusPoolOracle`），成功验证了：
- 本地内嵌 IM4P kernelcache（App Bundle 根目录命名 `kernelcache.iphone18,4-24A437`）使 KASLR 解析无需联网，**0.86 秒**恢复 slide；
- 非持久 ANE 读（不开持久 bulk session）可成功执行并干净 `DEINIT PASS`（`relay_restored=1`）；
- `task_get_ipc_port_kobject` 能读出 3 个连接的 `uc` 内核地址。

但深入读取时遇到 T8150 严格的 MTE tag 检查（`esr=0x96000011`）：
1. **跨 granule tag 不匹配**：`uc` 指针自带 tag `8`（`0xf8fffe28db0f9570`），但读取 `uc + 0xf8`（`0xf8fffe28db0f9668`）处内存时，实际 Allocation Tag 为 `6`（`expected tagged address: 0xf6fffe28db0f9668`），触发 `Kernel tag check fault` panic。
   - 关键认识：**不能通过“保留原指针 tag 去读对象内偏移”来假定对象所有 granule tag 一致**；`ip_kobject` 等字段读出的 tag 与目标偏移处的实际 tag 可能不同。
2. **`0xF`（`0xfffffe...`）不是 match-all 免检 tag**：强制将地址 tag 改为 `0xF` 后，`task` 结构处实测 `expected tagged address` tag 为 `7`，以逻辑 tag `0xF` 访问依然触发 MTE tag check fault panic（说明 T8150 XNU 配置下 tag `0xF` 与普通 tag 一样参与相等比较）。
3. **非持久慢速读的看门狗风险**：关闭持久 bulk 后 `cleanReadAtAddress` 每个 qword 的 relay 写入+恢复耗时 3–7 秒，且在多次读之后容易卡死在 restore 阶段超过 91 秒，触发 `watchdogd` 硬件看门狗复位（`ResetCounter` 记录 `rst wdog`，无 panic-full 文件）。
4. **持久 bulk session 的约束**：开启快（~5s），读取毫秒级，但一旦异常退出会在当前 boot 留下 `Documents/bulk_session.open` 标记，导致同 boot 拒绝重开（`TerminusBulkSessionAdmit` 保护），必须干净重启清除。

**结论**：在本机当前 Terminus ANE 读实现下，无法在不触发 MTE tag fault 的前提下任意跨对象读取未知 tag 的内核堆内存；后续除非先离线找到可靠的 granule tag 解析/免检读取机制，否则不再用 KRW 盲读 `uc` / pool 指针链。改用**用户态黑盒副作用 oracle（如上节的 `MTLSharedEvent` signal）**验证 `pool_alloc` 路径。

---

## 3. 下一阶段方向（基于已打通的黑盒命令执行通道）
- 既然 `sel 25` 能确定性执行写入 shmem 的命令流，下一步用**类型 1 段目录 + 命令流副作用**定位能触发 AGX3D / AGXCL / IOSurfaceSharedEvent descriptor prepare（进而 `pool_alloc`）的最小命令格式：
  - 已知 `processSegmentKernelCommands`（`0xa0abcdc` → `queue->vt+0xa0` `0x84fc080`）处理 `{u32 opcode, u32 command_size}` 流，其中 `0x10000` 大命令块的子类型字段决定创建 RemoteNode（type 1）、AGX3D（type 2）、AGXCL（type 3）等 descriptor；
  - 需要找到从类型 1 区间进入 `processSegmentKernelCommands` 的正确中间层封装（`0x84fae38` / `0xa0ac62c` 的命令分发），并用事件 signal 副作用作为“已走到命令流”的阳性对照。
