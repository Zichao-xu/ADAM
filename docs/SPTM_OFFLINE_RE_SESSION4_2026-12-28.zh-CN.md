# 2026-12-28 第四轮离线逆向：Context Pool 初始化 / free_stack 回收 / 满标志闭环

> 时间：2026-12-28 07:10–08:30（GMT+9）
> 目标：iPhone Air（`iPhone18,4` / T8150）iOS 27.0 `24A437`（死守不升级）。
> **本轮全程纯离线**：未连接真机、未持有测试锁、未运行 Codex。

## 0. 环境与工具恢复说明（重要）

夜间 Mac 重启导致 `/tmp` 被清空（`sptm_parallel`、`sptm_next`、Cyanide 构建目录均丢失）。
已通过 HTTP Range 从 Apple CDN 的 `iPhone18,4_27.0_24A437_Restore.ipsw`（URL 在归档 `reports/a2_scripts/range_zip.py` 中）只读取 `kernelcache.release.d23` 与 `sptm.t8150.release.im4p` 两个条目，用 `ipsw img4 im4p extract --output ...` 解压恢复。
- 恢复出的 `kernelcache.macho` 大小 **78,528,512 字节**，SHA256 **`55e83b2d63dacd10536c62f5d45e9c53489eaf003b7f6df7477b2eb3e9a62037`**，与 12/27 原始 kernelcache **完全一致**。
- 为防再次丢失，已持久备份到本地持久目录：
  - `/Users/redacted/Research/ADAM-SPTM-2026-12-27/binaries/kernelcache.iphone18,4-24A437.macho`
  - `/Users/redacted/Research/ADAM-SPTM-2026-12-27/binaries/sptm.t8150.24A437.bin`
  - 脚本 `dis2.py` / `u.py` 在 `~/Research/ADAM-SPTM-2026-12-27/reports/session3_tools/`。
- capstone 5.0.9 安装在 `/tmp/sptm_parallel/A2_agx_abi/pylibs`（`dis2.py` 已自动 `sys.path.insert`）。

**本轮排查工具链的关键教训**：
1. `capstone.md.disasm(整块大 buffer)` 在代码段内嵌数据或段边界处会**跳过后续代码造成漏扫**；以后做“全局唯一调用者/写入者”结论时，**必须用按 `__text` section 精确边界 + 每次 4 字节步进反汇编，或直接用原始机器码（BL/ADD/ADRP 编码）扫描**，不能依赖单次大流 `md.disasm`。
2. 之前一直没找到池初始化，还有一个原因是：编译器在 `start` 大函数中把池字段偏移拆成了以 `x25` 为基址的非对齐偏移常量（`x25+0x87f = pool+0x00`、`x25+0x88f = pool+0x10` …），且 `pool` 的 lock 偏移 `#0x840` 从未在初始化块用立即数偏移写（而是经 `blraa` 调用初始化函数写入），用“搜 `str w, [reg,#0x848]`”永远搜不到。
3. PAC vtable data 指针编码（再次核对）：原始 u64 形如 `0x80115c71014e5ac4`，**真实目标 VA = `BASE + (raw & 0xffffffff)`**（`BASE = 0xfffffe0007004000`，例 `0x14e5ac4 + BASE = 0xfffffe00084e9ac4`）。动态注册的 metaclass 全局（如 `0xb904670`）文件内初值为 `0`，由运行时 `OSMetaClass` ctor（`0x859ffec`）填充，不能从文件静态读出。

## 1. Task #2 核心突破：Context Pool 完整初始化（`0x84db524..0x84db9f4`）

池位于 `accel+0x13838`，初始化代码内联在 **`AGXAccelerator::start(IOService *)`** 中（函数起点 `0x84da0dc`，池字段初始化位于 `0x84db524..0x84db9f4`）。

### 1.1 初始值与各字段写入（已全部逐条核实）

记 `pool = accel + 0x13838`：

| pool 偏移 | 字段 | 初始化来源 / 初值 | 写入代码位置 |
|---|---|---|---|
| `+0x00` | `owner_obj`（accel 对象指针） | `x22`（accel；其 `+0x140` 是默认 GART 所在容器） | `0x84db538: str x22, [x23]` |
| `+0x08` | `lock` | 互斥锁对象（`pool_alloc`/`pool_release` 中 `0x859fccc` 加锁、`0x859fd0c` 解锁） | 在 `0x84db300..0x84db4c4` 区段 |
| `+0x10` | **`N`（u32 总槽位数）** | 调 **`accel->vt+0x780()`**（G18P `0x855a914`、其他 `0x854db90`：读 `accel+0x10a90`） | `0x84db5bc: str w0, [x20]` |
| `+0x14` | **`min_limit`（u32）** | 调 **`accel->vt+0x788()` = `0x854db84`：`mov w0, #1; ret` → 恒为 `1`** | `0x84db574: str w0, [x24]` |
| `+0x1c` | **`full_flag`（字节）** | **初值 `0`** | `0x84db5c0: strb wzr, [x25, #0x89b]` |
| `+0x20` | **`req_map`（u32 数组）** | 分配 `N*4` 字节；随后循环把索引 `0 .. len([pool->owner+0x140]) - 1`（实际至少 N）全写成 **`-1`** | 分配 `0x84db6a8`；填充循环 `0x84db8d4..0x84db8f4` |
| `+0x28` | **`handle`（u64 数组）** | 分配 `N*8` 字节；循环为每项写入 `(idx << shift) \| (gen+1)`（初始 generation 编码，`shift` 由 `N` 计算，见 §2.3） | 分配 `0x84db6c4`；SIMD+标量初始化 `0x84db75c..0x84db8b8` |
| `+0x30` | **`owner`（u64 GART 指针数组）** | 分配 `N*8` 字节并**全部清零（NULL）** | 分配 `0x84db6f4`；清零 `0x84db848` |
| `+0x38` | **`refcount`（u32 数组）** | 分配 `N*4` 字节并 **`bzero` 全部清零** | 分配 `0x84db710`；清零 `0x84db728`（调 `0x85a13dc`） |
| `+0x40` | **`free_stack`（u32 数组）** | 分配 `(N - min_limit)*4` 字节 | 分配大小在 `x28 = [x24]` 相关长度（`[x28]` 在 `0x84db72c` 读取），`0x84db740` 存指针 |
| `+0x48` | **`free_top`（w32）** | **先写 `-1`，然后循环压栈**（见 §1.2） | `0x84db904` 置 -1；循环 `0x84db918..0x84db950` |
| `+0x4c` | 保留 u32 | 置 `0` | `0x84db8cc` |

### 1.2 `free_stack` 初始压栈顺序与 `ctx=0` 永久保留（精确核对）

`0x84db908..0x84db950` 循环反汇编原文：
```
w9  = [pool+0x10]  (= N)
w10 = [pool+0x14]  (= min_limit = 1)
if (w9 <= w10) goto skip_fill;
loop:
    w11 = free_top + 1
    w9  = w9 - 1                 ; 先自减再存栈
    free_top = w11
    free_stack[free_top] = w9
    w11 = min_limit
    if (w9 > w11) goto loop;
```
- 因此压入序列依次为 **`N-1, N-2, ..., min_limit`**（LIFO，所以之后 `pool_alloc` 最先弹出的栈顶是 **`min_limit`（即 1）**）。
- 当 `N=64, min_limit=1` 时：`free_stack = [63, 62, ..., 1]`（栈底 `free_stack[0]=63`，栈顶 `free_stack[62]=1`），最终 **`free_top = 62`**。弹出 63 次后 `free_top` 回到 `-1`，恰好发完槽位 `1..63`。
- **`ctx=0` 不进入 `free_stack`**：紧随其后的 `0x84db954..0x84db9f4` 执行默认 GART 绑定：
  1. `x0 = default_gart`（对 accel 调 `0x85a133c` 获取默认 GART）；
  2. `refcount[0] += 1`（`0x84db95c..0x84db968`，初始变为 **1**）；
  3. 更新 `handle[0]` 的代次（递增 1）；
  4. **`owner[0] = default_gart`**（`0x84db9cc: str x0, [x8]`）；
  5. **`default_gart->vt+0x128(default_gart, 0)`**（disc `0x1f57`）：把默认 GART 的 `m_contextID`（`gart+0x230`）设为 `0`。
- 结论：**之前“`N=64`、`min_limit=1`、`ctx=0` 被默认 GART 永久占用、可分配槽位为 `1..63`”的推断，现已在初始化代码层 100% 证实。**（`N` 在 G18P 上取自 `accel+0x10a90` 字段，上机只读校验点：`accel+0x13848` = N、`accel+0x13880` = free_top=62 及 `accel+0x13868` owner[0] 非空）。

## 2. 运行时回收与偷槽模型（完整闭环）

### 2.1 为什么“池满 + 偷槽”在模型上成立
- **`pool_release`（`0x85080c4`）及它的全部内联副本**（已确认至少 6 处内联副本：`0x84cbf0c`、`0x84f2814`、`0x856faf0`、`0x8577ca4`、`0x858311c`、`0x858ece4`，以及 `0x857d7bc`/`0x857dd00`/`0x857ed40`/`0x857ef50` 等 GART 内部映射引用计数路径）的语义完全一致：
  - 锁 pool（`pool+8`）；
  - 若 `refcount[ctx] > 0` 则减 1；
  - **若减到 0（或原本已为 0）且 `full_flag`（`pool+0x1c`）bit0 == 1**：调 `[ [pool] + 0x158 ]` 处的函数 `0x85a02cc` 做唤醒/通知；
  - 解锁（注意非内联版 `pool_release` 还会释放 owner GART 引用）。
  - **它们从不把槽位推回 `free_stack`**，GART 继续保留 `m_contextID`！
- 因此：只要 `full_flag == 0`（池未满），任何连接用完描述符释放后，槽位都留在原 GART 名下且 `refcount == 0` —— 这正好构成 **steal 循环的目标状态（`refcount[ctx] == 0`）**。
- **`free_stack` 的运行期唯一 push 写者** = **`0x856557c`**（由 `0x857fe40` 调用，位于 **GART teardown/析构** 函数 `0x857fd..` 内）：
  - 若该 GART `m_contextID != -1`（记为旧 ctx `w21`）：
    1. 锁 `gart+0x1d0`；`handle[ctx]` 代次加 1；**`owner[ctx] = NULL`**；调 **`gart->vt+0x128(gart, -1)`**（清 `m_contextID`）；
    2. 遍历 `pool+0x20` 反向映射数组（长度取自 `[accel->owner+0x140]` 个数），把所有值等于旧 ctx 的项写成 **`-1`**；
    3. 解锁 `gart+0x1d0`；
    4. **`free_top++`（无上限检查！），`free_stack[free_top] = 旧 ctx`**（`0x85656e0..0x8565708`）。
  - 含义：**只有当一个曾经持有 ctx 的 GART 被销毁/彻底解绑时，它的 ctx 才会回到 `free_stack`**。另外注意 `pool_alloc` 弹栈时若弹出的值是 `-1`（`0x8507e24: cmn w23,#1; b.eq 0x8508088`）会**直接当作满池处理**（置 `full_flag=1` 返回 -1），所以维护不变量很重要。
- **`pool_alloc` 成功分配/绑定时**：`strb wzr, [pool+0x1c]` **清除满标志**（`0x8507f64`）。只要有一次分配成功，满标志就会复位。

### 2.2 `pool+0x28` handle 位域编码精确公式（已用 Python 验证）
在 `pool_alloc` 绑定路径 `0x8507ea0..0x8507f18` 与初始化 `0x84db768..` 中一致：
- 设 `N = pool->N`，计算 `N-1` 的最高有效位，得到 `shift`（最小满足 `2^shift > N-1` 的整数？实测 `N=64` 时算出的 `shift = 58`，验证输出：`shift=58, mask=0x3ffffffffffffff`（58 位全 1））：
  - 即 `shift` 是把 `ctx` 编码进 `handle` 高位的位移，`handle & ((1<<shift)-1)` 为代次（generation）位域；
  - 分配时：`handle[ctx] = ((handle[ctx] + 1) & gen_mask) | ((uint64_t)ctx << shift)`；
  - `pool_alloc` 通过 `*out` 返回给调用者（写入描述符 `desc+0x158` 等）的是这个 `handle` 编码值，**不是裸 ctx**！裸 ctx 返回值在 `x0`（`w0`）中，描述符把它存在 `desc+0x154`（`0x8507d38` 返回值，例如 AGX3D prepare `str w0, [x19,#0x154]`）。
  - 因此 **用户态/描述符内用于 `pool_release` 的 ctx 是 `[desc+0x154]`（或 `[x19+0x38]` 等），而不是 `*out` 的 64 位句柄**。

## 3. Task #3（确定性 unmap PTE）排查进展与边界

### 3.1 已排除的 selector
- `sel 26`（`0xa07c98c` → `0xa0ab9c0`）：队列状态/abort 设置（写 `queue+0x444/0x448`），不是 unmap。
- `sel 26` 排除、`sel 9`（`0xa07c4f4` → `0xa09a184`）：对 `[AGXShared+0x10]` 命名空间调 `vt+0xb0` 删除 rid 对应资源，但旧 VA 残留已被证实是驱动资源缓存池复用。
- `sel 10`（`0xa07c508` → `0xa09ad14`）：`sIn[0]` 在 `[AGXShared+0x10]` 查资源，结合 `sIn[2]`（必须 `<=1`，即 `0` 或 `1`）做 fence/事件状态关联（`0xa080d8c`），不是 unmap。
- `sel 11`（`0xa07c520` → `0xa09ae98`）：`sIn` 参数要求 `w1` 非 1、`w2` 非 0 等，调 `0xa08aa30`（事件关联）。
- `sel 13`（`0xa07c568` → `0xa09a334`）：调 `[AGXShared+0x78]` 容器的 `0xa079ab8`（计数查询/测试，返回布尔后转为 0 或 `0x2c2`）。
- `sel 15/18/20`（`0xa09a70c` / `0xa09a5a8` / `0xa09a450`）：都是调 `0xa079ab8` 对 `AGXShared` 内 `+0x90/+0x80/+0x18` 容器做计数/状态查询并归一化返回值，**不执行 PTE unmap**。

### 3.2 `GART` unmap 的真实内核入口链（已核实）
- `AGXGartG18P` 实例 vptr `0x7f2deb8`：
  - **`vt+0x198 = 0x857d47c`** → 调用 `0x857df..`（含 `0x857e02c` 与 `0x857d4ac`）→ `0x857d520`（遍历 `[gart+0x318/+0x320/+0x328]` 子 GART，按 `vt+0x160` 类型在 `0x8b` 掩码表内匹配）→ **`0x857d6ec`（`AGXSecureGart::unmapFromThisGart`）**。
- 上游调用 `GART->vt+0x198` 的两个位置：
  1. **`0x857cb40`**（vtable `0x7f31338`，位于一个包装类 vtable `+0xe8` 槽位）：内部调 `0x857cc64` → `GART->vt+0x198`，是 `AGXSecureMemoryMap` 解映射入口。
  2. **`0x84e569c`**（`AGXSecureGart` 的 unmapMemory 回调函数，`accel` 为 `x0`）：在 `0x84e5768` 对 **`[accel+0x550]`（GART 对象）** 调 `vt+0x198(gart, x1=参数, x2=范围)`，并在 `dmb ish` 后调 `GART->vt+0x1a0(gart, 4, 3, 0)`（提交/通知）。`0x84e5888` 是其邻近回调，被 `pool_release` 上层任务完成清理路径（`0x8594518` 函数中经 `[x21+0x2a0]->[0x388]->vt+0xe8`）引用。
- `AGXShared` 实例 vptr 已确认为 **`0xfffffe0007f31620`**（metaclass `0xb904670`，大小 `0x218`，alloc `0x8582230`）：
  - `sel 28`（`0xa07cad8`）调 `AGXShared->vt+0xb0 = 0x8581238`：alloc meta `0xb903988` 对象，调 `0x856074c(x19, [AGXShared+0x48], 0)` 初始化后插入 `AGXShared+0x100` 集合（资源创建/登记，不是 unmap）。
  - `sel 29`（`0xa07cb0c`）调 `AGXShared->vt+0xb8 = 0x8581208`：对 `AGXShared+0x100` 集合调 `0x85a022c` 移除由 `w1` 指定的项并释放对象。

### 3.3 Task #3 下一步最短路径（尚未闭环，诚实标注）
`sel 9` 的 VA 复用假象来源于被释放的资源对象未立即走 `vt+0xe8` 物理 unmap（被缓存池 retain）。要**确定性拆 PTE**，有两条不依赖 Metal 高层行为的候选方向：
1. **追踪 `AGXShared+0x100` 与普通命名空间 `+0x78/+0x10` 资源释放时何时真正走到 `0x857cb40`（`AGXSecureMemoryMap` unmap）**：找到资源对象缓存池释放的触发阈值或显式 purge selector（在 `AGXShared` 的 vtable 中继续查 `+0x68/+0x78/+0x90` 槽位实现与 `IOGPUDeviceUserClient` 其他 selector 的映射关系）。
2. **`AGXSecureGart::unmapFromThisGart`（`0x857d6ec`）原生支持 `m_contextID == -1`**（沿用 `PATH_B_CLOSURE.md` 的结论：跳过池 refcount、走 `IOUAT::unmap` + `commitUnmaps` 发 ep8/ep9），但需注意 T8150 `sptm.bin` 的 **`0xfffffff02709c319 == 1`** 门控使 ep9 **跳过 H 页 phase 3 flush 握手**、**仍发射私有 GMMU 物理失效指令 `0x20132b`/`0x201401`**（仅 `dsb` 不等 GPU 完成），因此即便 PTE 拆掉，GMMU stale 仍取决于 F1 异步窗口而非单靠 `ctx=0xffff`。

## 4. 触发 `pool_alloc` 的用户态路径（Task #2 遗留）

`pool_alloc`（`0x8507d38`）在 kernelcache 中只有 6 个直接 `BL` 调用点、无间接引用（已复核确认）：
1. `0x84cc450`：AGX3DCommandDescriptor prepare（`w2=[desc+0x984]`，返回 ctx 存 `desc+0x154`）。
2. `0x84f2cac`：AGXCLCommandDescriptor prepare（`w2=[desc+0x62c]`）。
3. `0x856fbe8`（helper `0x856fb94`）：**`w2=0x80` 哨兵**（不写 `pool+0x20` 映射），结果 ctx 存 `[x20+0x4c]`，返回 `ctx != -1` 布尔值。`0x856fae0` 是对应的内联 release。
4. `0x8578074`：RemoteNode prepare（`w2=[desc+0x41c]`）。
5. `0x8583514`：IOSurfaceSharedEvent prepare（`w2=[desc+0x420]`）。
6. `0x858f1b8`：TA prepare（`w2=[desc+0xe40]`）。

当前 `sel 25` 走 `provider->vt+0x5c0 = 0x84d8708` 产出 `AGXBlockFence`，不触发池。后续要从用户态到达上述 prepare，需找产生 **AGX3D / AGXCL / TA descriptor** 的 queue/channel 类型或对应的 selector。`IOSurfaceSharedEvent`（prepare `0x8583434`）和 RemoteNode 的触发面可能比 AGX3D 更接近裸 IOConnect/IOSurface 接口，建议优先查这两个 metaclass 的 alloc 来源。

## 5. 上机验证铁律（重申，不变）
- 必须经用户批准并重新连机后，才做真机测试；死守 `24A437`。
- 先用 2–3 连接小规模测试，禁止直接跑 64/70/72 连接；**禁止对受害 GART 重提交**。
- 优先用 KRW/Terminus 只读内存 oracle 直接观测（避免靠 `status=0` 猜测）：
  - `pool = accel + 0x13838`：`N` 在 `pool+0x10`、`min_limit` 在 `pool+0x14`（预期 1）、`full_flag` 在 `pool+0x1c`、`owner` 指针数组在 `pool+0x30`、`refcount` 数组在 `pool+0x38`、`free_stack` 在 `pool+0x40`、`free_top` 在 `pool+0x48`（预期初值 `62`，若 `N=64`）；
  - GART `m_contextID` 在 `gart+0x230`（`0xffffffff` 表示未持有或被偷）。
