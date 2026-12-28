# 路径 B（Context 池偷取 → `context_id == 0xffff` Stale TLB）离线闭环结论

目标：iPhone Air (`iPhone18,4` / A19 Pro / T8150, `D23AP`)，iOS 27.0 (`24A437`)，内核缓存 `/tmp/vm_work/darwin-vm/firmware/bootkc`。
状态：**纯离线反汇编闭环**（未连接物理手机；未修改 `/Users/redacted/terminus` 源文件）。

## 1. 多独立 GART 来源（每 user client 一个独立 GART）

- 服务：`AGXAcceleratorG18P`，`IOServiceOpen` `clientType=1` 创建 `AGXDeviceUserClient`（主 vtable `0xfffffe0007f24270`）。
- `IOService::start`（`vt+0x2b0` = `0xfffffe000a07b7cc`）自动执行：
  1. super `start`（`+0x2c0`）；
  2. provider cast 为 `AGXAcceleratorG18P` 存 `uc+0xf8`；
  3. 调 `this->vt+0x5d0(this)` = **`0xfffffe000a07e6d0`**，返回值写 **`[uc+0x100]` bit0**（外部方法分发器 `0xfffffe000a07eaf4` 检查的正是这个 bit0）。
- `0xa07e6d0` 调 `accel->vt+0x588`（`0xa0a8b0c`）→ 分配并 init 全新 **`AGXShared`**（主 vt `0x7f31620`，init `0x8581d80`），存 `uc+0x120`。
- `AGXShared` 基类 init `0xa099464` 调 `AGXShared::vt+0xe0`（`0x8580b6c`）→ `accel->vt+0x860`（`0x854caa0`）分配 **`AGX·PI_300·P·A0·Gart`**（主 vt **`0x7f29118`**），init `vt+0xa8`（`0x857fa98` → `0x857f340`）把 **`m_contextID`（`[gart+0x230]`）初始化为 `-1`**，GART 指针存 `[AGXShared+0x58]`。
- 队列 init `0xa0aac98` 把 `[queue+0x480] = [AGXShared+0x58]`；命令描述符 init `0xa0a1b88` 把 `[desc+0x58] = [queue+0x480]`（即该连接的专属 GART）。
- `GART::vt+0x158`（`0x8564004`）在 `type == 0`（默认）时**无条件返回 `this`（该 GART 自身）**，不受多 GART 标志影响。

结论：**每打开一个独立的 `AGXDeviceUserClient` 连接，就自动获得一个独立的 GART 实例；不同连接的 GART 指针不同。** 连接保持打开时 `AGXShared` 持有 GART，`old_gart` 不会析构、不会走 `GART vt+0x70`（`0x857fd04` → `0x856557c`）归还池槽。

## 2. 池参数与 `pool_alloc`（`0xfffffe0008507d38`）

- pool 基址 `accel + 0x13838`：
  - 锁 `accel+0x13840`，`N` `accel+0x13848`（默认 64，`ctx=0` 留给默认 GART，可用 `1..63`），`min_limit = pool+0x14`（=1），耗尽标志 `pool+0x1c`（`accel+0x13854`），`refcount` 数组 `accel+0x13870`，`owner` `pool+0x30`，`free_stack` `pool+0x40`，`free_top` `pool+0x48`。
- 复用分支：`[gart+0x230] != -1` → `ctx = m_contextID`，`refcount[ctx]++`。
- 正常弹栈：`free_top >= 0` 依次弹 `1, 2, ..., 63`，写 `owner[ctx] = gart`（不 retain），`refcount[ctx] = 1`，调 `gart->vt+0x128(ctx)`（`registerContextID` `0x857e948`）。
- 偷取分支（`free_top < 0`）：从 `ctx = min_limit(1)` 起找 `refcount[ctx] == 0`；找不到置 `[pool+0x1c]=1` 返回 `-1`。
  - 找到后：`old_gart = owner[ctx]`，锁 `old_gart+0x1d0` rwlock，调 **`old_gart->registerContextID(-1)`**，解锁；随后 `refcount[ctx]` 0→1、`new_gart->registerContextID(ctx)`、`owner[ctx] = new_gart`。**不清旧 PTE、不析构 `old_gart`、不动 `free_stack`。**

### 用户态触发 `pool_alloc` 的具体入口

- `pool_alloc` 由命令描述符 `prepare`（各描述符类的 **`vt+0x90`**）调用，例：
  - `AGX3DCommandDescriptor` vt `0x7f32238` `+0x90` = `0x84cc1f8`（`kind = [desc+0x984]`）
  - `AGXCLCommandDescriptor` vt `0x7f23900` `+0x90` = `0x84f2a60`
  - `AGXTACommandDescriptor` vt `0x7f32038` `+0x90` = `0x858ef00`
  - 结果 `ctx` 存 `[desc+0x154]`。
- 已定位两条上层调用链：
  - **`IOConnect` selector 55（`0xfffffe000a07de2c`，`sIn=0/stIn=0/sOut=0/stOut=0`）**：取 `uc+0x120`（`AGXShared*`）→ `0xa09cbf4` 遍历其 pending 描述符链表（`[AGXShared+0xe8]`，要求 `[AGXShared+0xfc]` bit0 = 0）→ `0xa0a3cac` → `desc->vt+0x90`（prepare → `pool_alloc`）。
  - 正常 Metal / 命令队列提交路径：`0xa091564`（命令环处理，调 `desc->vt+0x90`）由 `0xa0951f8` ← `0xa091e58` 调用。
- 建队列：**selector 6 `s_new_command_queue`**（`0xa07bfd4`）：`stIn` 长度须 `>= 0x408` 且满足 `[accel+0x270]` 上限（A2 实测默认预期 `0x408`），`stOut` 16B 返回 `{queue_id, [queue+0x550]}`；**selector 7** 删除队列（`sIn[0] = queue_id`）。

## 3. `registerContextID(-1)` 到 SPTM ep11 的精确链路（已完全打通）

`registerContextID`（`0x857e948`）在旧 `m_contextID != -1` 时：
1. 检查 `[accel+0x13460] == 0`（正常 UAT 模式为 0，非 0 会 panic——所有调用共享此前置条件）。
2. 分支由全局字节 **`[0xfffffe000b9062e0]` bit0** 决定：
   - bit0 = 1（SPTM/PPL UAT 模式）：取 `x8 = [gart+0x310]`，对 `[x8+0x10]` 调 **`0xfffffe000b425580`**：
     - 内部发 PPL/PMAP ioctl **`0xbee1`**（`UAT_PPL_IOCTL` remove context，handler `0xadc8d88` 分支 `0xadc8e1c`）；
     - PPL handler 调 `0xadc8e48 → 0xb47d7b0`；
     - `0xb47d7b0` 加载 **`x16 = 0x70000000b`** → **SPTM ep11 `REMOVE_CTX_ID`**！
   - SPTM ep11 行为（前序已逆向确认）：校验 `0 <= ctx < 0x40`，**刷一次 TLB**，将 SPTM **`context_id` 置为 `0xffff`**，锁字节 CAS 回 `2`，**完整保留 PTE 与页表根**。
   - （bit0 = 0 非 PPL 分支则走 IOUAT `0x8592b5c` → `vt+0xd0`；在 T8150 SPTM UAT 模式下与 unmap 分支选择一致走 bit0=1。）
3. 调 **`accel->vt+0xeb0(old_ctx)`** = `0x84ccf58`：仅遍历位图 `[accel+0x1cde0]` 清除属于 `old_ctx` 的位，其中虚调用 `accel->vt+0x790`（`0x855a908` = `return 0` 空桩）与 `accel->vt+0xec0`（`0x8559ca8` = 直接 `ret` 空桩）——**只清位图，零副作用，不碰页表或映射**。
4. 写 `[gart+0x230] = -1`。因 `new_ctx == -1` 跳过 `setClientContextID`（ep10）。

## 4. 在 `old_gart`（`m_contextID == -1`、SPTM `context_id == 0xffff`）上触发 unmap

### 调用链

释放映射到 `old_gart` 的资源（selector 9 `delete_resource`、释放该连接的 `MTLBuffer` / map 对象）→
`AGXSecureMemoryMap::vt+0xe8`（**`0x857cb40`**，主 vt `0x7f31250 + 0xe8`）：
- 从 **`[map+0x20]`** 取出所属 GART 指针（即 `old_gart`）；
- 调 `gart->vt+0x198(gart, map, flag_w2)`（主 vt `0x7f29118 + 0x198` = `0x857d47c` 包装）→ **`AGXSecureGart::unmapFromThisGart`（`0x857d6ec`）**。

### `unmapFromThisGart` 对 `m_contextID == -1` 的原生支持（已逐指令核实）

- `0x857d764`：`m_contextID == -1` → 跳过 GART 位图 `ldsetal`，继续。
- `0x857d7c4`：`m_contextID == -1` → **跳过池 `refcount[ctx]` 自增**（不占用池槽、不改 `owner`）。
- `0x857d808`：`m_contextID == -1` → `w28 = -1, w25 = 1`，跳过 `global_locks[ctx]` 加锁；正常加 `accel+0x13470` 和 `accel+0x13468` 两把全局锁。
- 前置断言 `[accel+0x13460] == 0` 与 `registerContextID` 相同。
- 普通区域（region 5 等常规 Metal/IOGPU 资源默认区域）走 `0x857d990` 普通 unmap：
  - 分支选择同样读 **`[0xb9062e0]` bit0**（`x27 + 0x2e0`），与 `registerContextID` 完全一致；
  - bit0 = 1 时调 **`IOUAT::unmap`（`0xb425bc8`）** → `0xb425cb8` 将 `{va, desc, len}` 入 32 槽批次队列（`[IOUAT+0x540]` 计数），并在尾部（`0x857dc9c`/`0x857dae8`/`0x857dc40` 等）主动调 **`commitUnmaps`（`0xb424554`）**；
  - **完全不经过 `prepareFWUnmap`（`0xbee6`）或 ep7**（只要 VA 不在 region 9 `[0xFFFFFC20C0000000..]` 特殊窗口，region 5 天然不在）。
- 锁配对尾部（`0x857dccc`）：`tbnz w25, #0` 跳过 `global_locks[w28]` 解锁（`w25==1` 保证不会用 `-1` 索引）；释放 `gart+0x1d0` 锁后查 `m_contextID == -1` **跳过池 `refcount` 递减**。返回成功 `1`。
- **关键保护**：`pool_alloc` 开头判断 `[gart+0x230] != -1` 才走复用，否则重新分配/偷取。因此 `old_gart` 处于 `-1` 状态时，**严禁再对它提交会触发 `pool_alloc` 的新命令描述符**（会把它重新绑回池槽、破坏 SPTM `0xffff` 状态）。只对它做 unmap 是安全的（不调用 `pool_alloc`、不调 `registerContextID`）。

### SPTM 侧效果

`commitUnmaps`（`0xb424554`）触发 SPTM ep8/ep9（`UNMAP_BEGIN`/`UNMAP_CONTINUE`）：不检查 `context_id`，正常拆除 `old_gart` 的 PTE；而 ep9 的 `issue_tlbi_by_addr`（SPTM `0x70b7ed0`）在 **`context_id == 0xffff` 时早返回（0 条 TLBI）**。
→ **确定性结果：`old_gart` 页表 PTE 已清除，但 GPU MMU TLB 保留旧物理页翻译（stale TLB）**，无任何内核 panic 或竞态窗口要求。

## 5. 推荐 PoC 编排（待手机接回后真机验证）

1. 打开 `N_conn`（约 64~72）个 `AGXDeviceUserClient` 连接（保持全部打开），各自得到独立 `old/new GART`。
2. 在每个连接上用 sel 6 建队列、创建并 map 资源（普通 region 5 VA）、构造命令描述符进入 `AGXShared` pending 链表；逐个连接调 **sel 55**（或 Metal 提交）触发描述符 prepare → `pool_alloc`。
   - 前 63 个不同 GART 依次分到池槽 `ctx = 1..63`，`free_top` 降至 `-1`。
3. 制造槽位 `refcount` 归零稳态（idle 稳态，非竞态）：
   - 方案 A：让目标连接上的描述符执行完毕并释放其池引用（注意普通描述符释放路径若走 `0x85080c4` 会按当前 `owner[ctx]` 做 release，须确保其在偷取前已完成）。
   - 方案 B（更干净）：利用 `AGXPerfCtrSamplerGen15` acquire `vt+0xb8`（`0x856fb94`，`kind=0x80` 不写 `slot_map`）+ release `vt+0xc0`（`0x856fad8`：只减 `refcount[ctx]` 到 0，**完全不碰 `owner[ctx]` 指针、不 `release` GART、不推 `free_stack`**）。release 后槽位即处于完美“`refcount=0`、`owner=old_gart`、无悬挂释放”状态，且可让除目标槽外的其他已占槽保持 `refcount > 0`（或从最小 `ctx` 起排列）确保偷取循环精准命中预定目标槽。
4. 用一个未占池槽的新 GART 再触发一次 `pool_alloc` → 进入偷取分支 → 目标 `old_gart` 的 SPTM `context_id` 变 `0xffff`、`m_contextID` 变 `-1`，PTE 保留。
5. 立即释放/解除映射先前分配在 `old_gart` 上的资源（sel 9 或释放 map/buffer），触发 `AGXSecureMemoryMap::vt+0xe8` → `old_gart` `unmapFromThisGart` → `IOUAT::unmap` + `commitUnmaps`：拆 PTE 但 0 TLBI → 得到 stale TLB。

## 6. 仍需真机验证的少量参数（离线已尽力收敛）

- `[accel+0x270]`（`maxCommandQueueArgsSize`）运行时精确值（A2 报告默认 `0x408`；sel 6 传 `structureInputSize=0x408` 最稳）。
- `[accel+0x10a90]`（池 `N` 候选值）运行时值（默认回退 64；若实际为 32 等较小值，所需连接数相应减少）。
- `[0xb9062e0]` bit0 运行时必为 1（T8150 SPTM UAT 启用；可从 ep11/ep8 行为间接确认）。
- `AGXPerfCtrSampler` 的用户态 selector 触发方式（备选：直接用普通描述符完成后的 `refcount` 自然归零路径，或按 `accel+0x13870` 补查描述符完成回调中的 `refcount` 递减点）。
