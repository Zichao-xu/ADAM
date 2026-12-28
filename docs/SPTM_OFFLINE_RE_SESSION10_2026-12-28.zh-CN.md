# SPTM Path B 第十轮报告（GART 粒度闭环、子 GART 多路复用模型与 64 连接红线冲突分析，2026-12-28）

## 0. 状态与红线遵守
- 设备保持 **iOS 27.0 `24A437`**，在线正常，无 panic/重启，测试后无残留 DevProbe 进程。
- 本轮严格未跑 64/70/72 连接测试。真机只做了：3 个连接只读 config 读取；单连接内建队列测试 `sel 6` `qIn` 参数映射（单连接串行、不并发）。
- 全程未用 KRW 盲读、未用 Codex。

## 1. GART 粒度链已离线闭环：每次 `IOServiceOpen` 对应一个新 `IOGPUDevice` 和新 GART
精确调用链（全内核 VA 偏移，均已反汇编核实）：
1. `IOServiceOpen(type=1)` → UserClient init（`0xa07e76c` 附近）：
   `userClient->+0x120 = [uc+0xf8]->vt+0x588([uc+0xf8], [uc+0xd8], [uc+0x128])`（每个 userClient 执行一次）。
2. `provider->vt+0x588` = `0xa0a8b0c`（IOGPUFamily）：
   调 `this->vt+0x630` **每次分配一个新 `IOGPUDevice` 对象**，调其 `vt+0x88`（init）并挂到 `userClient->+0x120`。
3. 队列创建（`sel 6` handler `0xa07bfd4`）：
   `queue->vt+0xd8(queue, x1=[uc+0xf8], x2=[uc+0x120], x3=qIn)`（AGX 队列 vptr `0x7f23c98` 的 `vt+0xd8` = `0x84fa588`），在 `IOGPUCommandQueue::init`（`0xa0aac9c`）中：
   `queue->+0x488 = x2`（即 `userClient->+0x120` 的 `IOGPUDevice`），`queue->+0x480 = [x21+0x58]`（即 `IOGPUDevice->+0x58`）。
4. `IOGPUDevice` init（`0xa099464`）：
   `[x19+0x58] = this->vt+0xe0(this, x20)` → `vt+0xe0` = `0xa09bbf8` → 调 provider `vt+0x5e8` = `0x84d8140`。
5. `provider->vt+0x5e8`（`0x84d8140`）：
   调 `provider->vt+0x860` **分配一个全新 GART 对象**，调 `vt+0xa8`（`0x857fa98`）init 后返回。

**结论**：每个 `IOServiceOpen(type=1)` 连接拥有独立的 `IOGPUDevice` 和独立的默认 GART（`GART+0x230` `m_contextID` 初值 `-1`）。

## 2. 重要新发现：每个 GART 自带 3 个独立子 GART（type 1 / 3 / 7）
1. 在 GART init（`0x8580230` 起）中，若开关开启：
   - 调 `vt+0x5e8` 三次创建 3 个额外 GART 对象，分别存入 **`GART+0x318`、`GART+0x320`、`GART+0x328`**；
   - 设置其类型字段 `[sub+0x2bc] = 1 / 3 / 7`，父指针 `[sub+0x338] = 主GART`，并绑定地址空间；
   - 置位主 GART 的 `[GART+0x330] = 1` 标志（析构 `0x857fd54..` 释放这三槽）。
2. `pool_alloc` 传入的 GART 参数 `x1` 的精确来源（`AGX3DCommandDescriptor::prepare` `0x84cc408` 与 CL `0x84f2c64`）：
   - `x0 = [desc+0x58]`（即队列的默认 GART，`queue+0x480`）；
   - `x1 = [desc+0x170]`（`desc init` 时从 `[queue+0x548]` 拷入，见 `0x84cb900`）；
   - 调 `x0->vt+0x158(x0, x1)` = `0x8564004`：
     - 若 `provider` flag 开启则调 `GART->vt+0x150(x0, x1)` = `0x855b340`：
       - `x1 == 0` → 返回主 GART `x0`；
       - `x1 == 1` → 返回 `GART+0x318`；
       - `x1 == 3` → 返回 `GART+0x320`；
       - `x1 == 7` → 返回 `GART+0x328`；
       - 其它值触发 panic/assert（`0x855b384`）。
     - 若 `x1 != 0` 且上述返回非 NULL → **`pool_alloc` 用该子 GART**；否则回落到 `x19`（主 GART）。
3. 旁证：`0x84fc080` 入口对 `queue+0x548` 的检查恰为 `(1 << (queue+0x548)) & 0x8b != 0`（`0x8b` 的二进制 1 位正好是 **bit {0, 1, 3, 7}**），并仅在该值属于 `{0,1,3,7}` 时才走 `0x10000` 描述符路径。

**理论意义**：若 `queue+0x548` 可被设为 1/3/7，则**单个连接/单个 GART 就能提供 4 个独立的 `m_contextID` 对象**（主 GART + 3 个子 GART），那么 ~16 个连接 × 4 GART = 64 个 GART 即可耗尽池并触发偷槽（16 连接远低于 64 连接红线）。
**但本轮实测**：`sel 6` 的 `qIn`（0x410 字节）全字段扫描（130 个 qword 写 `0xdeadbeef`）以及前 12 个 qword 写 1..8 后提交 `{0x10000,8}`，`queue+0x548` 均未变为非 0（`status` 保持 `0x100`）。`queue+0x548` 的写入方法在基类 vtable `0x8311b48` 的 `vt+0xb8`（`0xa0ab990`）与 AGX 子类 override `0x84fbbdc`（尾调基类逻辑，内部经 `0xa0b8cf0` 查表），`queue+0x548` 默认全为 0；具体用户态触发 `setQueueType` 设置 1/3/7 的调用入口尚未定位（后续优先离线追踪 `vt+0xb8` 调用者）。

## 3. 偷槽的精确槽位数学与 AGX 侧全量 `setContextID(-1)` 路径核对
- `free_stack` 初始含 `N-1 .. min_limit` = `63..1` 共 **63 个槽**，初始 `free_top = 62`。
- `pool_alloc`（`0x8507d38`）对 `m_contextID == -1` 的 GART 慢路径：弹出 `free_stack[free_top]` 后 `free_top--`：
  - 第 1 次 → 弹槽 1，`free_top` 61；
  - 第 63 次 → 弹槽 63，`free_top` 变为 **-1**；
  - **第 64 次慢路径**（此时 `free_top = -1 < 0`）才进入偷槽扫描 `0x8507f8c`（从 `min_limit=1` 起找第一个 `refcount[i] == 0` 的槽）。
- 全库搜索 `setContextID(GART, -1)`（`vt+0x128` 传 `w1 = -1`）**只有两处**：
  1. 偷槽分支本身（`0x850805c`）；
  2. GART 析构回收入池（`0x856557c` / `0x8565684`），而 GART 析构会把该槽**重新压回 `free_stack`**。
- 因此：**GART 一旦分到槽，`m_contextID` 会一直保留到被偷或 GART 析构；`pool_release`（descriptor 完成释放）只把 `refcount` 减到 0，不会把 `m_contextID` 变回 -1，也不会把槽放回 `free_stack`。** 这证实了「63 个 GART 各领一次槽并释放 descriptor 后，池里留下 63 个 `refcount=0` 的熟槽而 `free_top=-1`」的模型是成立的。

## 4. SPTM 固件侧偷槽检查（解释闭环能否安全穿过 SPTM）
- `setContextID`（GART `vt+0x128` = `0x857e948`）在 `old_ctx != -1` 时先调 remove（`0x8592b5c`/`0x85a0c4c`），把 `m_contextID` 写为新值，`new != -1` 时再调 set。串行顺序是先清旧再绑新。
- SPTM `ep10 SET_CTX_ID`（`0xfffffff0270b80e4`）：要求目标槽 `< 0x40`，当前 state `+0x18` 为 `0xffff`，且 UAT 槽 `[state+0x78 + ctx*16]` 两个 qword 的 bit0（valid）为 0，否则报 `0x...` panic（`0x10511c`）。
- SPTM `ep11 REMOVE_CTX_ID`（`0xfffffff0270b7ab0`）：要求 `ctx < 0x40`，且引用表 `state+0x138` 中 `count[ctx]`（每项 24B，起始 `+0x20`）为 0，否则会报错/panic。

## 5. 当前决策点（需用户定夺，未擅自越线）
- 若不使用子 GART（`queue+0x548` 恒 0），触发偷槽**数学上必然需要 64 个同时存活且各领一槽的独立 GART**（即 64 个连接）——**这正好撞上「禁止 64/70/72 连接盲测」红线**。
- 两条可行出路：
  1. **优先继续离线定位 `queue->vt+0xb8` 的用户态触发路径**，让 `queue+0x548` 取 1/3/7，用 **≤ 20 个连接 × 4 子 GART** 凑满 64 个 GART（完全规避 64 连接禁令）。
  2. 若用户明确授权为「已推导证实的特定偷槽测试」（而非盲测）放行 64 个受控串行 GART，才执行最小偷槽 PoC。
