# 2026-12-27 第三轮离线逆向结论：`sel 25` 不触发 context pool 分配（AGXBlockFence 真相）与池回收语义复核

> 时段：2026-12-27 18:30–20:35（GMT+9）
> 设备目标：iPhone Air（`iPhone18,4`，D23AP / T8150），iOS 27.0 `24A437`（死守，勿升级）。
> **本轮全程纯离线**：未连接真机、未持有 `/tmp/iphone_test.lock`、未跑 Codex。所有结论均来自 `kernelcache.macho`（`BASE=0xfffffe0007004000`）反汇编与交叉核对。

## 0. 一句话结论

**`sel 25` 在 `clientType=1`（IOGPUDeviceUserClient）下产出的 descriptor 是 `AGXBlockFence`，其 prepare 不调用 `pool_alloc`。**
因此 Stage 2F 真机 72/72 `status=0` **不能**证明占用了 63 个 context pool 槽位，更未证明发生偷槽。要触发 `pool_alloc`，必须走产出 AGX3D / AGXCL / TA / RemoteNode / IOSurfaceSharedEvent descriptor 的路径（当前 `+0x5c0` factory 路径四个 accelerator 家族全部指向 AGXBlockFence）。

同时复核并修正了两处旧结论：
1. `pool_release`（`0x85080c4`）**从不写 `free_stack`/`free_top`**，只减 `refcount`，在“满标志置位且 refcount 归 0”时回调 `[[pool]+0x158]` 通知并释放 owner GART。
2. `pool+0x28` 不是普通 ctx 数组，而是**带 generation（代次）的句柄位域**（见 §4.3）。

## 1. Task #1 闭环：`sel 25` 完整下游链（已逐指令核实）

### 1.1 入口与外层队列提交
- Table A（`clientType=1`）表基址 `0xfffffe000830cf18`，24B/项 `{fn, sInCnt, stInSz, sOutCnt, stOutSz}`：
  - `sel 25: fn=0xa07c6fc, sInCnt=4, stInSz=0xffffffff, sOutCnt=1, stOutSz=0`
  - `sel 26: fn=0xa07c98c`（后文证明为队列状态/abort 设置，非 unmap）
- wrapper `0xa07c6fc`：`sIn` 在 `[x21+0x20]`；`x25=*(u64*)(sIn+0x10)` count，`x24=*(u64*)(sIn+0x18)` stride；校验 `count*stride == structureInputSize` 且 stride 等于 provider `+0x260`（实测 `0x40`）；`qid=*(u32*)sIn`；队列查找 `0xa09a5d8`（`ldr x0,[x0,#0x88]; b 0xa079958`）；调 `0xa0ab3b4` 前 `str wzr,[sp,#0x1c]`，以 `x4=sp+0x1c` 传状态字；返回后把该 32 位状态写到 `sOut0`，`kr` 为 `0xa0ab3b4` 返回值。
- `0xa0ab3b4`：初值 `kr=0xe00002bc`；`0xa0aa364` 检查失败置 `0xe00002d7`；`[queue+0x428]==0` 或 `[queue+0x488]==0` 走清理并把 `[queue+0x520]` 写 `sOut0`（通常 0）；`count==0` 直接 `kr=0`；循环调 `0xa0ab6c8(queue, rec)`。
- `0xa0ab6c8`：
  1. `[queue+0x520] != 0` 直接跳收尾；否则 `provider=[queue+0x530]`，调 `provider->vt+0x5c0()`（disc `0x419a`）得 `desc`，存 `[queue+0x518]`。
  2. `desc` 为 NULL → 状态置 8；否则 `desc->vt+0x90(desc, provider, queue, [queue+0x428], [rec+0x18]=0, 0)`（disc `0x5c71`）。
  3. `tbz w8,#0`（bit0=0）→ 释放 desc 并置 `[queue+0x520]=8`；bit0=1 → `str wzr,[desc+0xc8]`，调 `0xa080d8c(provider+0x140, &queue+0x498, desc+0x30)`，调 `queue->vt+0x118(queue, rec)`（disc `0x9dcc`），随后进入 `0xa0ab7cc..` 收尾。

### 1.2 `provider->vt+0x5c0` 的真实分配对象：`AGXBlockFence`
- 四个 accelerator 实例 vtable 槽位完全一致：
  | vptr | meta 全局 |
  |---|---|
  | `0xfffffe0007f294c0` | `0xfffffe0008551f64` |
  | `0xfffffe0007f2a468` | `0xfffffe0008554a50` |
  | `0xfffffe0007f2b388` | `0xfffffe000854956c` |
  | `0xfffffe0007f2cb90` | `0xfffffe0008559af0`（AGXAcceleratorG18P） |

  共同槽位：`+0x5c0 = 0x84d8708`、`+0x698 = 0x84d1b04`（AGXCommandQueue alloc）、`+0x5b8 = 0xa0a8cc0`、`+0x5c8 = 0x84d8594`、`+0x5d0 = 0x84d8588`。
- `0x84d8708`：`adrp x0,#0xb901000; add x0,#0xfc0` → metaclass **`0xfffffe000b901fc0`**，类名 **`AGXBlockFence`**，大小 **`0x158`**。
- **实例 alloc = `0x84ea0d0`**（不是 `0x84ea080` 也不是 `0x84ea210`）：
  - `0x859fe8c(tag 0x7f33f58, size 0x158)` 分配对象，`0x85a045c` 初始化；
  - `0x84ea104: adrp x16,#0x7f23000; add x16,#0x448; add x16,#0x10` → **实例 vptr = `0xfffffe0007f23458`**。
  - 纠错：`0x7f23518`（`+0x508+0x10`）是 metaclass 对象自身 vptr（由 `0x84ea228..` 的 `OSMetaClass` ctor `0x859ffec` 写入）；其 `+0x90 = 0x84ea368` 是 `AGXBlockedArray`（相邻 meta `0xb901fe8`、大小 `0x50`）的释放/析构路径，不是 prepare。此前把 `0x7f23518` 当实例 vtable 是错误的。
- `AGXBlockFence` 实例 vtable `0x7f23458` 关键槽位：`+0x88=0xa083b7c`、**`+0x90=0x84e9ac4`**、`+0x98=0x84e997c`、`+0xa0=0xa083858`。

### 1.3 `AGXBlockFence` prepare `0x84e9ac4`（无 `pool_alloc`）
1. `movi v0.2d,#0; stp q0,q0,[x0,#0x130]` 清 `desc+0x130..0x148`。
2. `x8=[0xfffffe0007f39798] = 0xfffffe000830e9d0`（父类 vtable），调其 `+0xa0 = 0xa083698`（super prepare，参数沿用调用者 `x1..x5`），返回值存 `x20`。
3. `cbz w0` 返回 0；否则访问 `[desc+0x10]→+0x550` 指向的 **slab/位图分配器**：字段 `+0x1020` 锁、`+0xf98` u64 位图字、`+0xfa0` u64 位图数组、`+0xcc0` 基址；条目区 `+0x4b08..+0x6b08`（步长 `0x200`）。反复 `rbit/clz` 找空位、加锁清位，把计算出的两个条目地址写进 `desc+0x130`、`desc+0x138`。
4. `0x84e9eac: mov x0, x20; ... retab` — 成功返回 super 的 `1`，失败返回 `0`。
5. 全函数无 `pool_alloc`（`0x8507d38`）调用，也无间接调用；配对释放从 `0x84e9ec4` 开始（清 `desc+0x130/+0x138` 对应位图位）。

父类 prepare `0xa083698`：`bl 0xa08333c`（写 `[desc+0x10]=provider`、`[desc+0xc0]=queue`、`[desc+0x18]` 时间戳）→ 存 `[desc+0xe8]=x3`、`[desc+0xd8..]=x4,x5` → 分配 `0x1000` 存 `[desc+0xf8]` → `0xa0a9ecc` 得对象存 `[desc+0xf0]` → **`mov w0,#1`**。

### 1.4 `queue->vt+0x118` 与 `status=0` 的解释
- `AGXCommandQueue`（alloc `0x8505d78`，大小 `0x8b0`，实例 **vptr `0xfffffe0007f23c98`**）：`+0x118 = 0x84f9b74`，`+0x158 = 0x84f5d24`，init `0x84fa588`。
- 父类 init `0xa0aac98`：`[queue+0x530]=provider`、`[queue+0x488]=[conn+0x120]`（资源命名空间，`0xa0aadb0: str x21,[x19,#0x488]`）。
- `0x84f9b74`：
  - 先 `queue->vt+0x158`（`0x84f5d24`）：若 `[queue+0x618]!=0` 直接返回 1；否则从 meta `0xb902260` alloc 对象，调 `vt+0x78(provider, queue, ...)`，成功存 `[queue+0x618]` 返回 1。
  - bit0=1 后取 `[queue+0x618]` 的 `+0xa8` 调 `+0x98(rec+0x30, rec+0x38)`（disc `0x9583`）；清 `+0x7f0/+0x7f2`；确保 `[desc+0x130]` 或 `[desc+0x140]` 非空；`strb 1,[queue+0x620]`；尾调父类 `[0x8311b38]+0x128 = 0xa0ae008(queue, rec, ...)`（disc `0x9dcc`）。
- `0xa0ae008`（`IOGPUCommandQueue` submit）：用 `[queue+0x488]` 命名空间查 `rec+0`（得 `x20`）、`rec+8`（非 0 时查得 `x19`）、`rec+4`（得 `x21`）；`x20==0 || x21==0` → 日志并写 `[queue+0x520]=9`（status=9）；查得到则走 `0xa0ae0cc` 继续。
- 与 Stage 2F 自洽：Stage 2F 每连接先用 `sel 12` 在 `+0x78` 对应命名空间注册了 rid=1，且 `rec+0=rec+4=1`，故查找命中、不置 status=9，`queue+0x520` 保持 0 → `status=0`。**`status=0` 只证明 AGXBlockFence prepare 与提交状态链正常返回，与 context pool 无关。**

## 2. `pool_alloc`（`0x8507d38`）全部调用者与引用方式

全 kernelcache 线性扫描 `BL`：
- **恰好 6 个 BL 调用者**，**0 个 vtable / 数据指针间接引用**：
  1. `0x84cc450` — **AGX3DCommandDescriptor prepare `0x84cc1f8`**（`x0=accel+0x13838`，`x1=[desc+0x10]+0x158` 的 GART，`w2=[desc+0x984]`，结果存 `[desc+0x154]`，`cmn w0,#1` 判失败）。
  2. `0x84f2cac` — **AGXCLCommandDescriptor prepare `0x84f2a60`**（`w2=[desc+0x62c]`，其余类似）。
  3. `0x856fbe8` — helper（**`w2=0x80` 哨兵**；`x1=0x85a0fbc(x1)` 取 GART；结果写 `[x20+0x4c]`；`cmn w0,#1; cset w0, ne` 返回布尔）。周围 `0x856fb00..` 还做 `m_contextID` 的池位图清理。
  4. `0x8578074` — **RemoteNode** prepare 区（`w2=[desc+0x41c]`，调完还取 `meta 0xb902238 = AGXCommandQueue` 查 `[x0+0x618]`）。
  5. `0x8583514` — **IOSurfaceSharedEvent** prepare 区（`w2=[desc+0x420]`）。
  6. `0x858f1b8` — **TA** prepare 区（`w2=[desc+0xe40]`，输出 `x19+0x12a8`，结果 `[desc+0x12a4]`）。
- `pool_alloc` 第三参数 **`w2`（`req_idx`）语义**：当 `req_idx != 0x80` 时写 `[pool+0x20][req_idx] = ctx`（req_idx 到 ctx 的反向映射）；`0x80` 是“不写该映射”的哨兵（位图容量 0x80/128 位，`pool+0x20` 为 u32 数组，索引 0..0x7f）。
- `pool_release`（`0x85080c4`）的 3 个 BL 调用点：`0x8594678`（`0x8594518` 函数尾部，释放后将 desc 内保存的 ctx `[x19+0x38]` 置 -1）、`0x8596d4c`、`0x8596f04`（后两者在 `0x859692c` 区域）。

## 3. Context pool（`accel+0x13838`）结构与 `pool_alloc` 精确逻辑（重读确认）

| 偏移（相对 `pool = accel+0x13838`） | 相对 `x26 = accel+0x13840` 偏移 | 含义 |
|---|---|---|
| `+0x00` | `-8` | pool 所属对象/回调上下文（`[x19]` → `[+0x158]` 回调通知） |
| `+0x08` | `+0x00` | 锁对象（`0x859fccc` 加锁、`0x859fd0c` 解锁） |
| `+0x10` | `+0x08` | `N`（u32 总槽位数，亦为生成位宽掩码的来源） |
| `+0x14` | `+0x0c` | `min_limit`（u32；steal 扫描起始 ctx，ldp 读自 `[pool,#0x10]`） |
| `+0x1c` | `+0x14` | `full_flag` 字节（bit0=1 表示满/无空槽） |
| `+0x20` | `+0x18` | `u32[N]`：按 `req_idx`（`< 0x80`）索引的 ctx 映射数组 |
| `+0x28` | `+0x20` | **u64 句柄数组（含 generation 位域，见下）**，不是裸 ctx 数组 |
| `+0x30` | `+0x28` | `owner[ctx]`：u64 GART 指针数组（`[x26+0x28]` 已验证） |
| `+0x38` | `+0x30` | `refcount[ctx]`：u32 引用计数数组 |
| `+0x40` | `+0x38` | `free_stack`：u32 栈数组 |
| `+0x48` | `+0x40` | `free_top`：w32（-1 表示空栈，`tbnz w8,#0x1f`） |

`pool_alloc` 精确行为（`0x8507d38..0x85080c0`）：
1. 加锁 `[pool+8]`，读 `w23 = [gart+0x230]`（`m_contextID`）。
2. **`m_contextID != -1` fast path**：
   - `req_idx != 0x80` → `[pool+0x20][req_idx] = m_contextID`；
   - `refcount[m_contextID]++`；
   - 返回 `m_contextID`，`*out = handle[m_contextID]`（`pool+0x28` 元素）。
3. **`m_contextID == -1` 且 `free_top` bit31 为 0（非负）**：
   - `free_top--` 写回 `[pool+0x48]`，`ctx = free_stack[old free_top]`；
   - `ctx == -1` → 跳 `0x8508088`：`[pool+0x1c] = 1`、`w23 = -1`、解锁返回 -1；
   - 否则进 `0x8507e30` 绑定：锁 `[gart+0x1d0]`，`refcount[ctx]++`，调 **`gart->vt+0x128(gart, ctx)`**（disc `0x1f57`，注册 `m_contextID`），更新 `handle[ctx]`（见下），`owner[ctx] = gart`，可选写 `[pool+0x20][req_idx]`，解锁，`strb wzr,[pool+0x1c]` **清满标志**，`*out = handle[ctx]`，返回 `ctx`。
4. **`free_top < 0` → 偷槽扫描**（`0x8507f8c`）：
   - `ldp w9, w23, [pool, #0x10]` → `w9=N`、`w23=min_limit`；`N <= min_limit` → 满池路径。
   - 从 `min_limit` 起循环最多 `N - min_limit` 次找 `refcount[ctx] == 0`。
   - 找不到 → `0x8508088`：置满标志、返回 -1。
   - 找到 `ctx`（且 `ctx != -1`）：`old = owner[ctx]`，锁 `[old+0x1d0]`，调 `old->vt+0x128(old, -1)`（把受害 GART 的 `m_contextID` 写成 -1），解锁 `[old+0x1d0]`，跳 `0x8507e30` 把 `ctx` 绑定到新 GART（refcount 从 0 变 1）。

### 3.1 `handle`（`pool+0x28[ctx]`）的位域编码（新核实）
在 `0x8507ea0..0x8507f18`：
- 取 `N = [pool+0x10]`（若 `N < 2` 走 `0x85080b8` 设 mask `-1`、shift `0x40`）：
  - `w9 = 1 << (31 - clz(N-1))`（`N-1` 的最高有效位）；
  - `w9` 减 1 得低掩码；`clz(w9)` 得 `shift_bits`（即 ctx 号编码进 `handle` 的位移量，使 `1 << shift_bits > N-1`）；
  - 低 `32 - clz(w9)` 位作为 generation 掩码（`and` 保留旧低位的低部分、加 1 递增 generation），高位拼 `ctx << shift_bits`（`orr x8, x8, x9`，其中 `x9 = x24 << shift_bits`，`x24=ctx`）。
- 含义：`*out` 给 GPU/上层的是一个 **`(generation | ctx << shift)` 编码值**，据此可推断 `pool+0x28` 同时承担“槽位标识 + 代次防 ABA”作用。
- 同样代码模式出现在 `0x856557c`（见 §4.2），它做 `handle` generation 递增并 `owner[ctx] = 0`、调 `gart->vt+0x128(gart, -1)`。

## 4. `pool_release` 与 GART setter 复核

### 4.1 `pool_release(pool, ctx)`（`0x85080c4`）
- 边界：`ctx < 0 || ctx >= N` 直接 `retab`。
- 锁 `[pool+8]`；读 `refcount[ctx]`：非 0 则减 1 并写回；若减后非 0，跳过通知。
- 若（原为 0 或减到 0）且 `[pool+0x1c] & 1`（满标志）→ 调 `[ [pool]+0x158 ]` 处对象的函数 `0x85a02cc` 通知（**注意此处并未 push free_stack**）。
- 解锁；读 `owner = pool->owner[ctx]`；对 `[owner+0x30]` 与 `owner` 本身各调 `vt+0x28`（disc `0x3a87` release）；**从不写 `pool+0x40`/`pool+0x48`**。
- 结论修正：旧索引里“`pool_release` 在满标志下把槽位回收进 `free_stack`”的描述**与反汇编不符**。`pool_release` 只释放 GART 引用并可能触发回调；`free_stack` 的写入者目前只剩两类可能：
  1. 池初始化/显式回收路径一次性填充（尚未定位初始化点）；
  2. 内联在某些函数中、以 `x26 = accel+0x13840` 之外的基址（例如 `accel+0x13878 = pool+0x40`、`pool+0x48` 的直接偏移）写入。已扫 `add #0x13, lsl #12` 后的 `#0x878/#0x880/#0x84c` 引用，在 AGX 代码段内**未发现写入 `0x84c`（min_limit）或 `0x880`（free_top）的指令**，说明池初始化可能通过别的基址偏移方式（如 `add xN, xBase, #0x838` 再 `str [xN,#0x48]`，但全局扫 `add #0x838` 配 store 也未命中）。**池初始化点仍是 Task #2 的头号未解项。**

### 4.2 `0x856557c`：释放 GART 当前占用的 ctx（关键发现）
在 `AGXGart` 系方法（`0x856557c`，x0=gart）中：
- 取 `x20 = [gart+0x10] + 0x13000`（即 `accel + 0x13000`，故 `[x20+0x840]` = `pool+0x08` 锁、`[x20+0x848]` = `pool+0x10` N、`[x20+0x860]` = `pool+0x28` handle 数组、`[x20+0x868]` = `pool+0x30` owner 数组、`[x20+0x870]` = `pool+0x38` refcount 数组）。
- 锁 pool → `w21 = [gart+0x230]`（`m_contextID`）；若 `!= -1`：锁 `gart+0x1d0` → 递增 `handle[ctx]` 的 generation 位域并清掉 ctx 低位、**`owner[ctx] = 0`** → 调 **`gart->vt+0x128(gart, -1)`** 把 `m_contextID` 置 -1 → 后续继续处理其他数组（`0x85a076c` 等）。
- **这是 `owner[ctx]` 的清零点（也是 `m_contextID` 主动归还路径），不是 `pool_release` 调用者**。它是偷槽后受害 GART 自我清理或主动解绑时更干净的路径，值得 Task #2 继续完整读完（`0x85656a0..0x8565900`）。

### 4.3 GART `vt+0x128` setter（`0x857e948`，`AGXGartG18P` 实例 vptr `0x7f2deb8`）
- 锁 `accel+0x13468`、解锁 `accel+0x13470`（`0x859fd9c/0x859fdac`）；检查 `accel+0x13460` 非零走 panic 路径（`0x857ea6c`）。
- 旧 `ctx = [gart+0x230]`：若 `!= -1`，取 `x8=[gart+0x310]`，按 `[0xb9062e0]&1` 选择 `0x85a0c4c([x8+0x10])` 或 `0x8592b5c([x8+0x18])`（**移除旧 ctx 映射**），再调 `[accel]->vt+0xeb0(accel, old_ctx)`（disc `0xfc64`）。
- `str w20, [gart+0x230]` 写新值；若新值 `!= -1`，按同一 flag 调 `0x85a0c3c` 或 `0x8592d3c` **添加新 ctx 映射**；最后解锁。**不碰 `free_stack`**。

### 4.4 `0x84d835c`：owner 扫描/替换遍历器（以 `pool+0x08` 为基址）
- 函数起点 `0x84d835c`（由 `0x84d8314` 在对象生命周期回调中 `bl` 调用；外层 `0x84d82b8` 系）。
- 先锁 `accel+0x1cd70`（`[x23+8]`）的互斥，取位图 `ldar x24,[x23]`（`accel+0x1cd70` 是另一个 u64 位图）；`x26 = accel+0x13840 = pool+0x08`。
- 循环 `rbit/clz` 取位序号 `w19`：若 `w19 >= [x26+8]`（即 `N`）跳过；取 `[pool+0x30][w19]`（owner GART）非空 → `0x85a104c(owner)` 返回 bit0=1 → 调 `owner->vt+0x130`（disc `0x68b3`）、`vt+0x20`（disc `0x2e4a`）加入本地数组，原 owner 调 `vt+0x28` 释放。
- 结尾（`0x84d8524`）释放本地收集的引用。属 teardown/资源回收扫描，不写池初始化字段。

## 5. `sel 26` 排除为 unmap 路径

- wrapper `0xa07c98c` → `0xa0ab9c0(queue, w1=opcode, w2=state, x3=status*)`。
- 校验 `w1 >= 3 && w1 != 4`（否则返回 `0xe00002c2`）；`w1==5` 有特殊分支（查 `[queue+0x488]+0x118` bit0、构造 0x20 调 `0xa0b9480`）；要求 `(w2 & ~1) == 2`（`w2 ∈ {2,3}`）。
- 随后锁 `[queue+0x458]`，写 `[queue+0x444]=w1`、`[queue+0x448]=w2`、`*status=w1`，调 `0xa0ab620(queue)`，解锁返回 0。
- **它是队列状态/abort 设置函数，不是 PTE unmap。** Task #3（确定性 unmap）需另找路径。

## 6. 离线工具与指针编码注意（供后续接手直接复用）

- 脚本 `dis2.py`（`BASE=0xfffffe0007004000`，映射长度 `0x4ae4000`，末尾 VA `0xfffffe000bae8000`）与 `u.py`（`unfix` 解 chained fixup）已随本报告归档在 `research/sptm_offline_re_2026-12-27/`。
- 依赖路径：`sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi/pylibs'); sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi')` 才能 `import kc`（`dis2.py` 内部已加）。
- vtable 槽位中的 PAC data pointer：真实 VA = `BASE + (raw & 0xffffffff)`（例 `0x84e9ac4` 的原始 u64 为 `0x80115c71014e5ac4`）。
- **metaclass 全局**（如 `0xb901fc0`）内容是 chained fixup 形式的 `lo32` 相对偏移，**不能用 `dis2.ptr()` 或只看 `0x80..0x9f` 顶部字节**，要用 `u.unfix(dis2.q(meta_va))`。
- `capstone` 输出的地址常量带 `#`（如 `adrp x0, #0xfffffe000b901000`），解析 `op_str` 时先 `.strip().lstrip('#')` 再 `int(...,16)`。
- 已知批量 vtable 映射脚本（`vtmap.py`、`vptr_*.json` 等）顶层有副作用或映射有误，**只作线索，不要直接 import 或引用其结论**。

## 7. 剩余待办（按优先级）

1. **Task #2 池初始化与 free_stack 写者**：定位 `pool+0x10/+0x14/+0x40/+0x48` 初始化点；完整读完 `0x856557c`（`owner[ctx]` 清零 + `m_contextID=-1` 路径）以及 `0x84cbf0c`、`0x84f2814`、`0x856fb00`、`0x8577ca4`、`0x857d7b8`、`0x857dd00`、`0x857ed2c`、`0x857ef40`、`0x858311c`、`0x858ece4`、`0x8596a00` 这些直接操作 `pool+0x08/+0x10/+0x28/+0x30/+0x38` 的函数（它们共同构成池的另一套引用/位图管理逻辑，很可能就是回收/回收入栈所在）。重点核对 `+0x860`（handle）、`+0x868`（owner）、`+0x870`（refcount）之外是否还有 free 位图（如 `pool+0x30` 附近存在第三个数组 `+0x878`/`+0x880` 由别处指针写入）。
2. **Task #2 用户态触发 `pool_alloc` 的路径**：找到产出 `AGX3DCommandDescriptor`（prepare `0x84cc1f8`）或 `AGXCLCommandDescriptor`（prepare `0x84f2a60`）的队列/descriptor factory。已知其 alloc thunk `0x84fd940` / `0x84fdcdc` 在静态 vtable 槽位扫描中 0 命中，下一步应从 `AGXCommandDescriptor` 家族 metaclass（`0xb904708` 等）的实例创建点或 channel/submit selector 入手，不要继续在 `provider->vt+0x5c0` 上找。
3. **Task #3 确定性 unmap PTE**：排查 `sel 10/11/13` 与 `AGXSecureGart::unmapFromThisGart`（`0x857d6ec`）的直接触发条件；注意 T8150 `prepareFWUnmap` 特殊窗口 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]` 与 SPTM `0xfffffff02709c319==1` 门控（ep7 单独调必 panic、ep9 跳过 H 页 phase3 握手但仍发私有 GMMU 失效指令 `0x20132b/0x201401`）。
4. **上机铁律不变**：必须经用户批准并重新连机；先做 2–3 连接小规模测试，禁止直接跑 64/70/72 连接；**禁止对受害 GART 重提交**；优先用 KRW/Terminus 只读观测 `pool+0x38` refcount、`owner[]`、`pool+0x1c` 满标志、`gart+0x230` `m_contextID` 作为 oracle（注意 `pool+0x28` 是句柄位域而非裸 ctx）。
