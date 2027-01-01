# iOS 27 (24A437, T8150 / iPhone Air) ANE DART Bypass SID (10 / 13 / 15) 与 DSID、DMA 触发链、DAPF 约束离线逆向报告

**分析方式**：纯离线只读（Python + capstone 5.0.7 + 自写 Mach-O/DeviceTree 解析脚本 `/tmp/kcmod.py`、`/tmp/aneh.py`、`/tmp/dtparse.py`）。未运行 `xcrun devicectl` / `xcodebuild` 或任何真机命令，未修改项目源码。
**核心二进制与地址基准**：
- `AppleH16ANEInterface`（ANE kext）：`__TEXT_EXEC` VA `0xfffffe0008c093a0` 起。下文除特别注明外，函数/指令地址均用该 kext 的 VA 后缀（如 `0x8cd3508` 代表 `0xfffffe0008cd3508`），外部函数/vtable 给完整 VA。共解析 `LC_FUNCTION_STARTS` 得 4959 个函数起点（含 `bti c` 入口，`bti` 通常比 `pacibsp` 早 4 字节），296 个认证分支 stub（`__auth_stubs`）。
- `AppleT8110DART`（DART kext）：`__TEXT_EXEC` VA `0xfffffe0009784f00` 起，vtable `0xfffffe00081f5608`。
- SPTM：`/Users/adams/Research/ADAM-SPTM-2026-12-27/binaries/sptm.t8150.24A437.bin`（`__TEXT` VA `0xfffffff027004000`，`__TEXT_EXEC` VA `0xfffffff0270a4000`）。
- DeviceTree：`DeviceTree.d23ap.24A437.decompressed`（节点路径 `/device-tree/arm-io/dart-ane`）。
- 前置结论参考：`/tmp/rep_dart.md`（full bypass `SID_CONFIG` bit1=1/bit0=0、`TTBR=0`，`PA = DMA_addr`；SPTM `type=20` 页禁止建立普通 DART 映射等）。

---

## 0. 结论速览

1. **SID 10 与 SID 13 确实是 `dart-ane` 上的 full bypass 流**（`bypass-10`、`bypass-13` 均为空属性 → `bypassAddr=0`、`bypass=1`、`apf-bypass=0` → 硬件 `SID_CONFIG = 0x2`、`TTBR = 0`，总线 DMA 地址直接作为物理地址 `PA = DMA_addr`）。**SID 15 不在 bypass 列表里**，预期 `SID_CONFIG = 0x1`（启用翻译、非 bypass），且同样没有 IOKit `IODARTMapper` 节点。
2. **`DSID` 不是 DART Stream ID**。`requestDsid`、`initializeDsidPool`、`CSNE_CMD_DSID_SET` 里的 DSID 全部属于 **MCache / SLC（System Level Cache）的 Dynamic Stream ID**，由 `AppleARMPlatform` 的 `AppleMemCacheController` / `MCDataStream` 分配管理，用途是缓存策略/流标签。模型推理时 DSID 被 `calculateDSIDValue` 编码进 BAR 描述符的位域；**修改 DSID 不会改变 AXI 事务携带的 DART SID**。
3. **正常 `.hwx` 加载与推理的模型/权重/IO buffer DMA 全部走 `mapper-ane`（SID 0，非 bypass，经 DART 页表翻译）**，MPM 内存走 `mapper-ane-mpm`（SID 11）。SID 10/13/15 在 ANE kext 里没有任何对应的 `mapper-*` 节点获取、SID 号常量编程或 `SID_CONFIG` 寄存器操作；`DARTLLT` / `DARTBRD` / `DARTBWR` 三个 TRAD instance 标签对应 ANE 内部翻译主路径（LLT）与内部读/写直通主路径（BRD/BWR）的硬件端口划分，SID 10/13 是硬件固连发起者端口使用的内部 DMA 流，由 ANE 内部引擎/固件直接以物理地址发起。
4. **DAPF 不是把 bypass SID 限制在 DRAM carveout 白名单的全局过滤器**。`dart-ane` 的 `dapf-instance-0` 共 4 个 slice，**SID 位图全部只有 `0x1`（仅作用于 SID 0）**，地址区间全部是极小的 **非 DRAM MMIO 寄存器窗口**（落在 `< 0x800000000` 的外设物理地址空间），由 SPTM `t8110dart_powerup_instance` 在启动时编程并写入 lock。它既不作用于 SID 10/13，也不限制 DRAM 物理地址范围。
5. **可行性结论：仅拥有 KRW + 能加载/运行 `.hwx` 模型，不能通过篡改现有 ANE 命令/描述符/ring 的方式，让通道 10 或 13 去读写攻击者指定的物理地址 `PA_vpa0`**。根本阻塞点不在 DAPF，也不在命令包是否可写，而在于：**软件可触达的命令提交链只产生 SID 0（或 SID 11 MPM）的 DART 总线地址引用，没有任何软件/固件命令字段能把一次 DMA 的硬件发起端口切到 DART SID 10/13，也没有接口让 SID 10/13 接收任意物理地址描述符**。SID 10/13 的 full bypass 状态在硬件中真实存在且不被 DAPF 拦截，但目前找不到从 kext/UserClient/模型执行路径驱动其发出 DMA 的手段。

---

## 1. 分析点 1：SID 10 / 13 / 15 的功能归属与 DSID 机制

### 1.1 DeviceTree 事实复核（`/device-tree/arm-io/dart-ane`）

`dart-ane` 关键属性实测值：

| 属性 | 值 |
|---|---|
| `compatible` | `'dart,t8110'` |
| `sid`（u32 数组） | `(0, 10, 11, 13, 15)` |
| `exclave-sid`（u32 数组） | `(1, 2, 3, 4, 5, 6, 7)` |
| `bypass-10` / `bypass-13` | 均为 **0 字节空值**（full bypass：`bypassAddr = 0`） |
| `apf-bypass-*` | **不存在**（所有 SID `apf-bypass = 0`） |
| `reg`（4 项，每项 16B `<QQ child,size>`） | `[0] child=0x271800000 size=0xc000`（TRAD0）<br>`[1] child=0x271820000 size=0xc000`（TRAD1）<br>`[2] child=0x271840000 size=0xc000`（TRAD2）<br>`[3] child=0x271810000 size=0x4000`（FPAD0 / DAPF） |
| `instance`（64B = 4 × 16B） | 每项布局 `<u32 fourcc, u32 index, char subname[8]>`：<br>`[0]` fourcc `'TRAD'`，index `0`，subname `"DARTLLT\0"`<br>`[1]` fourcc `'TRAD'`，index `1`，subname `"DARTBRD\0"`<br>`[2]` fourcc `'TRAD'`，index `2`，subname `"DARTBWR\0"`<br>`[3]` fourcc `'FPAD'`，index `0`，subname `"DAPFLLT\0"` |

经 `arm-io/ranges` 转换（24B 一项 `<child, parent, size>`，entry 0 为 `child 0x0 -> parent 0x210000000, size 0x3f0000000`，SPTM `sptm_iommu_reg_base` 亦按此表把 child 地址换算成物理地址）：

- **TRAD0（`DARTLLT`）物理 MMIO 基址**：`0x271800000 + 0x210000000 = 0x481800000`
- **TRAD1（`DARTBRD`）物理 MMIO 基址**：`0x481820000`
- **TRAD2（`DARTBWR`）物理 MMIO 基址**：`0x481840000`
- **DAPF0（`DAPFLLT`）物理 MMIO 基址**：`0x271810000 + 0x210000000 = 0x481810000`（大小 `0x4000`；SPTM 校验 `mapDeviceMemoryWithIndex(3)` 的 size 必须等于 `0x4000`，与 FPAD entry 0 对应）

三个 TRAD 块 + 一个 DAPF/FPAD 块的结构与 subname 高度吻合 ANE 内部端口拓扑：
- `DARTLLT` = 主低延迟翻译路径（Low-Latency Translation），承载 `mapper-ane`（SID 0）与 exclave SIDs 1..7 等需页表翻译的常规模型/IO 流；
- `DARTBRD` / `DARTBWR` = 内部读/写旁路（Bypass Read / Bypass Write）主路径对应的硬件端口块。`bypass-10`（读侧）与 `bypass-13`（写侧）分布在不同 TRAD 块，与“一个 bypass 读流 + 一个 bypass 写流”由硬件固定端口发起的特征一致；
- 注意：**`DARTLLT`/`DARTBRD`/`DARTBWR` 字符串本身不以文本形式出现在 kernelcache 中**（DT `instance` 内嵌 8 字符子名，kext/SPTM 按 TRAD/FPAD fourcc 和 index 匹配 instance），也没有字符串把 SID 10/13 命名为某个具体引擎。SID 10/13 的功能定位是由 DT `bypass-N`、TRAD 端口标签与 ANE kext 的 mapper 使用情况交叉推定的。

### 1.2 `mov w?, #0xa / #0xd / #0xf`（及 w/x 寄存器）全量审计结果

在 ANE kext `__TEXT_EXEC` 全段扫描把立即数 `10`、`13`、`15` 装入寄存器的指令，并逐一检查所在函数与上下文：

- **没有任何一处把这些立即数作为 DART Stream ID 使用**。kext 内不存在 DART MMIO `SID_CONFIG` 偏移（`0x1000 + 4*sid`，即 `0x1028`、`0x1034`、`0x103c`）或 `TTBR` 偏移（`0x1400 + 4*sid`，即 `0x1428` 等）的引用，也没有任何字符串含 `"bypass"`（已全量检索 `__TEXT` 字符串表确认 0 命中）。
- `mov` 立即数 10 / 13 / 15 的命中均属于无关语义：循环上限/超时计数（如 `cmp ..., #0xa`、睡眠/重试次数）、日志级别/模块 ID、错误码、数组元素大小或字节对齐偏移、协议字段枚举值等。
- 真正与硬件流/映射相关的 IOKit 配置获取只有两处（`AppleT8110DART`/`IODARTFamily` 标准 `iommu-parent` 属性索引）：
  - `0x8cfc1d0`（调用 stub `0x8d5b8e0` 取 `iommu-parent` 索引 0）→ 结果存入 **`this+0x920`**，即 **`mapper-ane`（SID 0）**；
  - `0x8cfc880` 取 `iommu-parent` 索引 1 → 结果存入 **`this+0x928`**，即 **`mapper-ane-mpm`（SID 11）**，随后 `0x8cfc890` 调用 `0x8d2443c` 为该 mapper 创建 `ANEInVMAllocator`。
  - `mapper-ane-iso1..7`（`exclave-sid` 1..7）由 exclave/隔离内存路径按名字或 exclave 配置使用，不走 bypass SID。
- ANE kext 里唯一与 DMA 映射地址空间相关的硬编码常量是 SID 0 mapper 的 **DART 虚拟地址（DVA）窗口**（例如 `0x10000000000 .. 0x40000000000` 范围检查），这是 **映射后的 DVA**，不是物理地址，也不是 SID 号。

### 1.3 `mapper-ane`（SID 0）与 `mapper-ane-mpm`（SID 11）的使用确认

- `dartMapMemoryDescriptor` 的真实函数入口为 `bti c` 在 **`0x8cd3508`**（`pacibsp` 在 `0x8cd350c`），位于 `ANEHWDevice` vtable 偏移 **`+0x568`**（vtable `0xfffffe000805b598`、`0xfffffe000805e7b0`）。
- 直接 `bl` 调用为 0 是因为它通过 C++ 虚表调用：共找到 9 处 `mov x17, #0x568` + `add x16, x16, x17` 的虚调用点，典型调用者：
  - `AllocateSharedMemorySurface_gated`（`0x8cf035c` 附近）
  - `ANE_processISPSurfaceMapRequest_block_invoke`（`0x8cf48ac` 附近）
  - 模型权重、输入输出 surface、共享内存分配等路径。
- 在 `dartMapMemoryDescriptor`（`0x8cd3508` 起）内部，mapper 对象从 `[this+0x920]`（`0x8cd36b0` 处 `ldr`）或满足条件（版本 >= `0xc0` 且标志字节 `this+0x1c1` 置位）时的 `[this+0x928]`（`0x8cd367c`）加载。
- 因此普通 `.hwx` 模型加载/执行的所有外部可见 buffer DMA 地址都是 **`mapper-ane`（SID 0）页表翻译后的 DVA**；只有走 MPM（multi-processor/multi-core shared memory）堆分配器 `this+0x928` 的部分使用 **SID 11**。两者均非 bypass，均受 DART 页表与 SPTM `type=20` 映射禁令约束。

### 1.4 DSID 到底是什么：MCache / SLC 流 ID，而非 DART SID

这是本题最容易混淆的点。代码与字符串证据链完整且排他：

1. **管理类与外部框架**：DSID 相关代码调用 `AppleARMPlatform` 的 `AppleMemCacheController` 与 `MCDataStream`。相关类/方法字符串包括：
   - `MCDataStream`、`MCDataStreamInfoObject`
   - `AppleMemCacheController::copyDataStreamInfo`
   - 缓存流枚举名：`kISP_PyramidFusion`（值 1）、`kANE_Kernel`（值 8）、`kANE_Victims`（值 9）、`kANE_IntermediateSpillsHi`（值 31）、`kANE_IntermediateSpillsLo`（值 32）、`kANE_Prefetch`（值 33）等——全部是缓存/预取/中间溢出（spill）流的命名。
2. **DSID 池初始化**：`initializeDsidPool`（`bti c` 在 `0x8d1b2fc`）在 ANE 启动 `start`（`0x8cfd9a8` 处经 `0x8d1c738` → `0x8d1c89c` → `0x8d1c9b8` 的 `registerMcacheClient` 路径）被调用。它向 `MCDataStream` 查询分配给 ANE 的 DSID 起止范围（`AppleARMPlatform` 侧在 `0x86bc3f8`/`0x86bc420` 读取 `MCDataStream+4`/`+8` 的整型区间字段），然后在本地构建可用整数 DSID 池。
   - 旁注（不作数值断言）：DeviceTree `mcache-stream` 属性长 2112 字节，按 48 字节步长可干净解出 44 个流 ID 列，但 `AppleARMPlatform` 代码里对该 blob 使用了 44 字节（`0x2c`）步长（`0xba2e8ba3` 乘魔数 `lsr 37`），而 `AppleT8150MCC` 又使用 48 字节步长（`0xaaaaaaab`）。精确 DSID 数值区间存在解析歧义，但 **DSID 属于 MCache/SLC** 这一点不依赖该数值。
3. **DSID 申请与命令下发**：
   - `requestDsid`（`0x8d1bf38`，包装函数 `0x8cbafd4`）从上述整数池中分配一个 DSID。唯一实际调用点在 `mcacheRequest_block_invoke`（`0x8cbacf8` 内的 `0x8cbad60`），以及另一处池管理调用（`0x8cbb4bc`）。
   - 触发来源是 ISP client 的 MCache 请求处理函数 `handleISPClientMCacheRequest`（`0x8d08abc`）。
   - `CSNE_CMD_DSID_SET` 构造函数在 `0x8ce1368`：固件版本 `<= 0x8f` 时使用 opcode **`0x25`**（`0x8ce13fc` 处 `mov w8, #0x25` / `strh` 到命令字 `+4`），更新固件版本使用 opcode `0x2e` 的子命令分支。它把 MCache DSID 及其缓存尺寸配置告知 ANE 固件，**命令载荷是缓存流参数，不含任何物理地址或 DART SID**。
4. **DSID 在正常 `.hwx` 推理中的作用位置**：
   - `calculateDSIDValue`（`0x8c58bc0`）：参数类型 10..13 通过表 `{11, 10, 12, 13}`（位于 `0x7437330`）映射，从结构体 `+6` 取位宽 `size_bits`（1..16）、`+5` 取 `bitOffset`，计算：
     `encoded = (raw_dsid & ~(~0u << size_bits)) << bitOffset`。
   - 调用者：`buildFirmwareRTInferenceCallRequest`（`0x8c4a418`）和 `populateBarInfo`（`0x8c4cb04`）——即 **把 DSID 编码进 BAR（Buffer Address/Binding Record）描述符的缓存属性位域**。
   - 同一 BAR 描述符中的 buffer 地址字段则是 `mapper-ane`（SID 0）映射出来的 **DVA**（固件/硬件在执行模型时通过 SID 0 的 DART 页表把该 DVA 翻译成物理地址）。
   - **结论**：正常模型执行确实使用 DSID（用于 MCache/SLC 缓存流标记与替换策略），但 **BAR 里的 DSID 位域与 DART Stream ID 完全正交**。即便用 KRW 任意改写 BAR 中的 DSID 位域，也只会改变缓存策略标签；AXI 总线上这笔 DMA 仍然由原来硬件端口发出（仍然是 SID 0 或 SID 11），不可能变成 SID 10/13。

### 1.5 DSID_SET 周边 CSNE opcode 对照（已按正确表基址校准）

CSNE 命令名/opcode 查找函数在 `0x8cdbd2c`（循环 `cmp x13, x9` 比较 16 字节项的首字段 opcode，返回 `+8` 的名字指针）。正确的表基址是 **`0xfffffe000805d5f8`**（96 项 × 16B，布局 `{u64 opcode, char* name}`；从 `0x805d600` 起读会错位一项）。关键值（均已与命令构造函数里 `strh w?, [cmd, #4]` 的立即数核对）：

| opcode | 名称 | 与本次主题的关系 |
|---|---|---|
| `0x0` / `0x1` / `0x2` | `CSNE_CMD_START` / `STOP` / `RESET` | 程序/引擎启停 |
| `0x10` | `CSNE_CMD_BOOT` | 固件启动 |
| `0x24` | `CSNE_CMD_SUSPEND` | 挂起 |
| `0x25` | `CSNE_CMD_DSID_SET` | 下发 MCache DSID 配置（非 DART SID） |
| `0x26` | `CSNE_CMD_MCACHE_SIZE_GET` | 查询 MCache 尺寸 |
| `0x30` / `0x31` | `CSNE_CMD_EXCLAVE_MODE_START` / `STOP` | exclave 模式 |
| `0x200` / `0x201` | `CSNE_CMD_LOAD_PROGRAM` / `UNLOAD_PROGRAM` | 加载 `.hwx` 程序（引用 SID 0 DVA） |
| `0x202` / `0x203` | `CSNE_CMD_CREATE_PROCESS` / `TERMINATE_PROCESS` | 进程上下文 |
| `0x204` | `CSNE_CMD_PROCEDURE_CALL` | 过程调用 |
| `0x205` | `CSNE_CMD_LOAD_AFPP` | 加载 AFPP（经映射 buffer 引用） |
| `0x304` | `CSNE_CMD_PREFETCH_DSID_EVENT` | 预取缓存流事件 |
| `0x404` | `CSNE_CMD_INFERENCE_CALL` | 推理调用（引用 BAR / SID 0 DVA） |
| `0x7000` | `CSNE_CMD_BACK_CHANNEL_RPC` | 反向通道 RPC |

固件镜像与 CTRR 补充：`ANEHWDevice::start` 读取 `/chosen` 的 `ctrr-disabled` 以及 provider `this+0x810`（`ane` `AppleARMIODevice`）上的 `pre-loaded`、`segment-ranges`（后者由 iBoot 在运行时填充，静态 DT 转储中没有）。`mapFwCTRRRegion`（`0x8ce85b4`）把 CTRR 中的 FW `__TEXT`/`__DATA` 以及 heap/sharedMalloc **映射进 ANE 的 SID 0 DART 地址空间**。`ANE_LoadFirmware_gated`（`0x8ce9c68`）及其包装（`0x8d03324`）在当前二进制中无任何代码或数据引用（死代码路径），正常加载由预加载固件 + `BOOT` 流程完成。

---

## 2. 分析点 2：DMA 描述符 / 命令的存放位置与触发链

### 2.1 命令提交完整调用链（从固件命令到 doorbell）

1. **命令入口**：`aneCmdSend`（`0x8cde018`）→ `aneFirmwareCommandSend`（`0x8ceae20`）。
2. **按 pipe handle 选命令通道**：`getCommandChannelForPipeHandle`（`0x8ce7e28`）。
   - pipe handle `0, 1, 2, 3` 分别映射到 `ANECommandChannel*` 成员：
     - handle 0 → `this+0x41d0`
     - handle 1 → `this+0x41d8`
     - handle 2 → `this+0x41e0`
     - handle 3 → `this+0x41e8`
   - 这些对象在 `ANEHWDevice::start`（`0x8cf9d54`）内的 `0x8cfd314..0x8cfd410` 通过工厂 `0x8ccf44c` → 构造函数 `0x8ccf1d4` 创建（通道对象池上限 8；`0x8cfd314` 起四次创建对应的 pipe handle 顺序为 0、2、3、1，存入上述四个槽位）。
   - 注意：这些 `ANECommandChannel` 的编号 `0..3` 是**软件命令管道句柄**，与 DART Stream ID 没有任何数值或硬件对应关系。
3. **入队与处理**：`ANECommandChannel::enqueueFirmwareCommand`（`0x8ccf4a8`）→ 基类 `ANEChannel::enqueue`（`0x8d317d4`）→ `ANEChannel::processQueue`（`0x8d31dc0`）→ 虚表 `+0x30` 的提交回调（`0x8cd0e00` → `handleFirmwareCommandSubmission` `0x8ccf9e4`）→ `executeFirmwareCommandDirect`（`0x8ccf754`）。
4. **写入底层 IOProcessor 环形通道**：`IOProcessorChannelSendRetry`（`0x8ceca04`）→ `IOProcessorChannelSendWithLog`（`0x8cec938`）→ 环形队列写入函数（`0x8c096e8`；同类发送/收尾函数族 `0x8c09a28`、`0x8c09bd8`）。
   - 环形通道对象 `IOProcessorChannel` 由 `0x8c0940c` 初始化（对象大小 `0x1c0`）。底层 ring entry 固定 **64 字节**，布局为 4 个 u64：`{flags, arg1, arg2, timestamp}`。这里传递的是**命令缓冲区在 ANE 地址空间中的地址（DVA）和长度**，不是裸物理地址。
5. **敲门铃（触发硬件取指）**：doorbell 回调 `ANEHWDevice::doorBellRing`（`0x8ce5bcc`）。它通过 MMIO 写对象 `[hw+0x188]` 的虚表 `+0x18` 方法写入 `1 << doorbell` 位到 ANE MMIO doorbell 寄存器，通知 ANECPU/固件取走 ring 中的命令。

### 2.2 命令包（ANEFirmwareCommandBuffer）的内存位置与地址换算

- **池分配**：命令包来自 slab 池，底层池对象位于 **`this+0x980`**，在 `ANEHWDevice::start` 的 `0x8cfd6a8` 通过 `0x8cf0234` 分配，单个池大小 **`0x40000`**（256 KB），标签 `'MDM '`（另外 `this+0x968` 是 64 字节 slab 分配器 `0x8cb4c3c`）。
- **池对象布局**（已从 `aneFirmwareCommandSend` `0x8ceb658` 与地址转换函数交叉验证）：
  - `+0x00`：池大小
  - `+0x18`：**池基址的 ANE DMA 地址**（即 `mapper-ane` SID 0 映射的 DVA）
  - `+0x38`：**池基址的主机虚拟地址（kernel VA）**
- **换算公式**（`aneFirmwareCommandSend` `0x8ceb658` 实测指令序列）：
  ```
  commandANEAddress = ([pool+0x18] - [pool+0x38]) + command_host_ptr
  ```
  反向转换函数 `aneAddressToHostAddress`（`0x8ce5860`）执行严格的白名单边界检查：一个 ANE 地址必须落在以下已知区域之一，才会被换算成主机指针，否则返回 `0` 并打印日志 `"Error: ANE address 0x%llx invalid"`：
  1. 固件 `__TEXT`（CTRR/映射区）
  2. 固件 `__DATA`
  3. 固件 heap
  4. sharedMalloc 区
  5. 驱动已预先映射的 surface / 池区域（含 `this+0x980` 等池的 `[+0x18, +0x18+size)` 区间）

  也就是说，固件和驱动之间传递的指针全部是 **DART SID 0 地址空间里的 DVA**（或 CTRR 物理基址经固件固定映射的地址），主机侧用 `aneAddressToHostAddress` 校验并转成 kernel VA 后才能解引用。

### 2.3 底层通道表（`sIOProcessorChannelDescriptor`）的来源与限制

- 初始化代码在 `ANE_Init`（`0x8ce32ac`；完整反汇编保存在 `/tmp/ane_ch_init.txt`）。
- 时序：ANECPU 启动后，由固件把通道描述表写入共享内存，再把表的基址/数量写到 ANE MMIO 寄存器（偏移保存在驱动的 `this+0x438`、`this+0x43c`）。
- 驱动读取该 MMIO 值（`0x8ce4be8` 附近），把它作为 ANE 地址传入 **`aneAddressToHostAddress`** 转换成主机指针。因此固件写的通道表基址必须落在已注册的 FW/heap/sharedMalloc 白名单内。
- 驱动随后把每个通道描述符拷贝进 `IOMalloc(numChannels * 0x100)` 分配的数组（保存在 `this+0x41f8`，每项步长 `0x100` = 256 字节），关键字段：
  - `+0x40`：通道方向/类型（`0` = send）
  - `+0x44`：通道 Source / 索引号
  - `+0x48`：ring 大小
  - `+0x50`：名称或 ring 缓冲区的 ANE 地址指针（拷贝后由 `0x8ce4ce4` 处再次经 `aneAddressToHostAddress` 转成主机 ring 指针，传给 `IOProcessorChannel` 初始化 `0x8c0940c`）。
- 除主命令通道外，调用 `IOProcessorChannelSendRetry`（`0x8ceca04`）的其他调用方只有 Debug Work Processor 相关函数：`ANE_CompleteDebugWorkProcessorItem_gated`（`0x8cd6748`）、`ReleaseDebugWorkProcessor`（`0x8cd7924`）、`ANE_QuiesceDebugWorkProcessor`（`0x8cd84f4`）。它们同样只把映射后的 buffer DVA 和长度交给固件调试通道。

### 2.4 用户态可达的攻击面（UserClient 外部方法表）

`H11ANEInUserClient`（对象大小 `0x1a0`，vtable `0xfffffe0008059660`，初始化 `0x8cb23d0`）有两张外部方法表（每项 **40 字节**，首字段函数指针，后续为 `IOExternalMethodArguments` 的 scalar/struct 输入输出尺寸声明）：

- 表 1：`0xfffffe000805b0c0`（11 项）
- 表 2：`0xfffffe000805b340`（11 项）：
  | idx | 函数 | 地址 |
  |---|---|---|
  | 0 | `ANE_DeviceOpen` | `0x8cb250c` |
  | 1 | `ANE_DeviceClose` | `0x8cb2664` |
  | 2 | `ANE_ProgramSendRequest` | `0x8cb33a0` |
  | 3 | `ANE_ProgramOutputSetEnqueue` | `0x8cb3684` |
  | 4 | `ANE_ProgramInputsReady` | `0x8cb3774` |
  | 5 | `ANE_MemoryMapRequest` | `0x8cb3864` |
  | 6 | `ANE_MemoryUnMapRequest` | `0x8cb39f8` |
  | 7 | `ANE_SessionHintRequest` | `0x8cb3b78` |
  | 8 | `ANE_ProgramChainingSetActiveProcedure` | `0x8cb3d00` |
  | 9 | `ANE_MapMutableWeightsBuffer` | `0x8cb3df0` |
  | 10 | `ANE_UnmapMutableWeightsBuffer` | `0x8cb40ac` |

- `ANE_ProgramSendRequest` 调用 `programSendRequest`（`0x8caaff8`）：校验 `numWaitEvents`/`numSignalEvents` 边界、优先级/提示合法性，然后构造 procedure-call / inference 固件请求，把用户传入的 buffer 关联到**已映射的 surface**（即 SID 0 DVA）。不接受用户直接给定裸物理 DMA 地址去下发 DMA 的参数。
- `ANE_MemoryMapRequest`（`0x8cb3864`）最终走 `dartMapMemoryDescriptor` → `mapper-ane`（SID 0）或 `mapper-ane-mpm`（SID 11），映射关系写入 DART 页表由 IOKit/SPTM 管控，不能选 SID 10/13。
- 权限门槛：entitlement `com.apple.ane.iokit-user-access`（在 `0x8ca9e34` 检查）和 `com.apple.ane.allow-dataChaining-access`（在 `0x8d0c0f4` 检查）。此外还存在 `ANEPrivilegedVMAccessUserClient`（vtable `0xfffffe0008062f40`）用于特权 VM 访问，但它同样基于已建立的 mapper/VM 分配器，不暴露 bypass SID 物理直通接口。

### 2.5 为什么 KRW 篡改命令/描述符也无法驱动 SID 10 / 13

假设攻击者已经拥有稳定的内核读写（KRW），能任意改写 `this+0x41f8` 通道描述符、ring buffer（64B entry）以及 `this+0x980` 池里的固件命令包和 BAR 描述符：

1. **命令/ring 里的指针只被当作数据交给固件，且受 `aneAddressToHostAddress` 白名单约束**：
   - 驱动侧遇到 ring/命令里的 ANE 指针时，若地址不在 FW text/data/heap/sharedMalloc/已映射 surface 范围内，`aneAddressToHostAddress` 返回 `0` 并拒绝执行，攻击者连让驱动/固件按自己指定的非法地址解引用都做不到。
2. **BAR / 模型执行描述符中的地址是 SID 0（或 11）的 DVA，而不是全局物理地址**：
   - 固件拿到命令后，硬件 DMA 引擎在发起读写时，其 AXI 事务的 Stream ID 由**硬件端口连线**决定。模型加载、权重/激活/输入输出读写所在的引擎端口硬连到 `DARTLLT`（SID 0，查 DART 页表）。把 BAR 里的地址改成 `PA_vpa0`，结果只是让 DART 在 SID 0 页表里查 `PA_vpa0` 这个虚拟页号——要么 fault（页表项不存在），要么映射到别的合法页；**绝不会绕过页表去访问物理 `PA_vpa0`**。
   - 而 `type=20`（`XNU_PAGE_TABLE`）页面被 SPTM 明确禁止映射进任何普通 DART 页表（见 `/tmp/rep_dart.md`），所以也无法预先把 `PA_vpa0` 建到 SID 0 页表里间接命中。
3. **没有“指定 DART SID 下发 DMA”的命令字段或描述符字段**：
   - CSNE 命令表（96 个 opcode）覆盖程序加载、进程创建、推理、DSID（缓存流）设置、预取、exclave、调试等，不存在配置硬件 AXI Stream ID 或旁路端口物理基址的命令。SID_CONFIG / TTBR 寄存器属于 DART MMIO，ANE kext 与 ANE 固件命令通道均无写入通路（DART MMIO 由 `AppleT8110DART` / SPTM 独占管理，SPTM 还做了写权限隔离）。
   - SID 10/13 若被 ANE 内部硬件用于固件自有的内部数据搬移（例如内部预加载/内部拷贝引擎），其源/目的物理地址由内部硬件状态机或受保护固件内部结构决定，**不经过主机侧 `ANEFirmwareCommandBuffer` 池暴露给 KRW 篡改的格式**。在全部 96 个 CSNE 命令与 kext 提交函数中均未见可把任意主机物理地址写入 SID 10/13 通道的接口。
4. **触发面结论**：KRW 可以篡改 SID 0 域内的 DVA、ring flags/参数、DSID 缓存位域，最多造成 SID 0 域内的越界读写、崩溃或信息泄露，**无法跨域切换到 bypass SID 10/13 去写 `PA_vpa0`**。

---

## 3. 分析点 3：DAPF（`dapf-instance-0`）解析、物理地址含义与限制范围

### 3.1 `dapf-instance-0` 二进制布局与 4 个 slice 实测值

`dapf-instance-0` 共 208 字节，为 **4 个 slice × 52 字节（`0x34`）**。SPTM 解析函数 `t8110dart_bootstrap_dapf_instance_properties`（`0xfffffff0270dad00`）确认的每项布局：
- `+0x00` u64 `start`
- `+0x08` u64 `end`（闭区间上界，与 `start` 相差 3 或 19 字节）
- `+0x10 .. +0x2f`：4 个 u64 的 **SID 位图**（共 256 位，`word[sid/64]` 的 `bit (sid%64)`）
- `+0x30 .. +0x33`：4 个控制字节 `b[0..3]`，打包为 slice 控制字：
  `ctrl = ((b[0] & 3) << 8) | ((b[1] & 1) << 4) | (((b[1] >> 1) & 1) << 5) | (b[2] & 3)`

`dart-ane` 4 个 slice 实测（原始控制字节均为 `00 03 01 00` → **`ctrl = 0x31`**）：

| slice | `start`（物理） | `end`（物理） | 字节数 | SID 位图 | `ctrl` | 地址性质与所属外设 |
|---|---|---|---|---|---|---|
| 0 | `0x321668000`（十进制 13445267456） | `0x321668003` | 4 B | `0x1`（仅 **SID 0**） | `0x31` | **ISP MMIO**：`isp` 节点 `reg` child `0x110000000`（物理 `0x320000000` 起，大小约 `0x3ffc000`）内偏移 `0x1668000`（child 视角 `0x111668000`） |
| 1 | `0x300700210`（十进制 12892242448） | `0x300700213` | 4 B | `0x1`（仅 **SID 0**） | `0x31` | **PMGR MMIO**：`pmgr` `reg` child `0xf0700000`（物理 `0x300700000`）内偏移 `0x210` |
| 2 | `0x30070c000`（十进制 12892291072） | `0x30070c013` | 20 B | `0x1`（仅 **SID 0**） | `0x31` | **PMGR MMIO**：`0x300700000 + 0xc000` 起的寄存器块 |
| 3 | `0x48a668000`（十进制 19501842432） | `0x48a668003` | 4 B | `0x1`（仅 **SID 0**） | `0x31` | **GPU / SGX 相关 MMIO**：child `0x27a668000` + `0x210000000`（位于 `sgx`/`gfx-asc` MMIO child `0x27...` 区间） |

### 3.2 物理地址区间到底是什么：不是 DRAM carveout 白名单

- **区间数值的物理含义**：`start`/`end` 是 **SoC 总线物理地址（parent 物理地址，不是 ANE child 地址，也不是 DRAM 物理帧）**。
- 对照 SPTM 的 DRAM 基址判定（SPTM `0xfffffff0270dbff0..0xdbffc`）：SPTM 从 `[0xfffffff02709e208]` 读 `dram_start`，用 `~0x1fffffff` 对齐后校验必须等于 **`0x800000000`（32 GB）** 或 **`0x10000000000`（64 GB）**。也就是说 DRAM 从 `0x800000000` 起步。
- 而 `dart-ane` 全部 4 个 slice 的 `start` 分别为 `0x321668000`、`0x300700210`、`0x30070c000`、`0x48a668000`，**全部小于 `0x800000000`**，且能逐一对应到具体外设（ISP、PMGR、GPU/SGX）的 MMIO 寄存器偏移。它们覆盖的内存总共只有几十字节（4+4+20+4 = 32 字节），显然是用于**限制特定非 bypass 主设备（SID 0）访问特定外设寄存器（APF = Address Protection Filter / 访问保护过滤）**的细粒度保护规则，而不是给 DMA 划一块 DRAM carveout 白名单。
- **交叉验证（`dart-isp`）**：`dart-isp` 的 DAPF slice 使用的 SID 位图为 `0xdc3`（即 SID 0、1、6、7、8、10、11），**刻意排除了它自己的 bypass SID 15**。这直接证明：
  1. APF slice 只对**位图里显式列出的 SID** 生效，而不是作用于整块 DART 上所有 bypass SID；
  2. bypass SID 的设计预期就是**绕过这些 APF 过滤器**（所以 `dart-isp` 才把 bypass SID 15 排除在 `0xdc3` 之外）。
- `dart-ane` 更严格：它的 4 个 slice 位图全为 `0x1`，连 SID 10/13/11/15 都没列进去。**对 SID 10 和 SID 13 而言，DAPF 规则在硬件匹配逻辑中根本不会命中**。
- SPTM 还有一条反向约束（防配置冲突）：如果 DAPF slice 落在受管 DRAM `[dram_start, dram_end)` 内，必须列入 DT `allow-dram-apf-slices-%d`，否则 SPTM 直接 panic：`"APF slice %u instance %u is in managed DRAM: [%#llx, %#llx]"`。`dart-ane` 没有 `allow-dram-apf-slices-*` 属性，其 slice 也确实都不在 DRAM 内。这进一步排除了“DAPF 把 bypass 流量限制在某个 DRAM carveout”的解释。

### 3.3 SPTM 如何编程并锁定 DAPF（以及 KRW 能否改 DAPF）

- **唯一写入者**：SPTM `t8110dart_powerup_instance`（`0xfffffff0270d3210`，反汇编存于 `/tmp/sptm_powerup_dart.txt`）是唯一调用 `t8110dart_write_dapf_reg`（`0xfffffff0270d4f84`，仅在 `0xd36bc` 处被引用）的地方。`t8110dart_init_instance`（`0xfffffff0270d1bc0`，`/tmp/sptm_init_inst_dart.txt`）在初始化时做 DAPF 预配置校验（`t8110dart_verify_dapf_preconfiguration`）。
- **寄存器写入格式**（每个 slice `i` 位于 DAPF 物理基址 `0x481810000 + i * 0x40`）：
  - `+0x00`：`ctrl`（`0x31`，写入掩码 `0x333`）
  - `+0x08`：`start_lo`（低 32 位，掩码 `~3`）
  - `+0x0c`：`start_hi`（高 4 位，掩码 `0xf`）
  - `+0x10`：`end_lo`（掩码 `~3`）
  - `+0x14`：`end_hi`
  - `+0x20`：低 16 位 SID mask（`dart-ane` 16 个 SID，值为 **`0x0001`**）
- **硬件锁定**：SPTM 在 powerup 结束时向 DAPF 基址偏移 **`+0x200` 写 `4`**、**`+0x208` 写 `4`**（bit 2 = lock）。lock 置位后，这些 DAPF slice 配置寄存器在下次 DART 掉电复位前**拒绝普通 MMIO 写**（SPTM 在 `init_instance` 中还会校验 lock 位确实已生效）。
- 因此即便攻击者有 KRW（通常也只能写普通 DRAM 内核 VA），也无法改写 DAPF 规则把 SID 10/13 加进去或扩大区间；不过如前所述，**DAPF 本来就没有限制 SID 10/13，无需绕过它**。
- 另一个前提提醒：SPTM 对 DART 页表/TTBR/SID_CONFIG 的寄存器写入也是通过 SPTM 自身受保护映射完成，普通内核 KRW 若只有 DRAM `phystokv` 映射能力，直接读/写 `0x4818...` 这类 I/O 物理地址会失败（见第 5 节验证注意事项）。

---

## 4. SIDs 10 / 13 / 15 属性对比与 SID_CONFIG 预期值

由 SPTM `t8110dart_bootstrap_sid`（`0xfffffff0270de358`，`/tmp/sptm_bootstrap_sid_full.txt`）与 `AppleT8110DART` kext SID 初始化逻辑（`0xfffffe0009786d3c` 起）确认的标志计算规则：

- 有 `bypass-N`（空值）：`bypass=1`（`sidInitData+0x28` 写 1），`bypassAddr=0`（`sidInitData+0x18`），无 `apf-bypass` 则 `apf-bypass=0`（`+0x29`）。SPTM 对 full bypass 设置 `SID_CONFIG`：`& 0xffffff7e`（清 bit0、bit7）→ `& 0xfffffff7`（清 bit3）→ `| 2`（置 bit1）= **`0x2`**，且 **`TTBR = 0`**。
- 无 `bypass-N` 但在 `sid` 列表中（如 SID 15）：非 bypass，SPTM 掩码 `& 0xffffff77` 保留 bit0 = 1 → `SID_CONFIG = 0x1`（启用翻译），由正常 DART 页表机制翻译。

汇总表：

| DART SID | DT 来源 | mapper 子节点 | `SID_CONFIG` 预期值 | `TTBR` 预期值 | 驱动/软件可见用途 |
|---|---|---|---|---|---|
| 0 | `sid[0]` | `mapper-ane` | 非 bypass（翻译使能，`0x1` 及特性位） | 页表 TTBR | 主翻译流：模型代码/权重/IO surface、固件命令包池、FW 段映射全部经此流 |
| 1..7 | `exclave-sid` | `mapper-ane-iso1..7` | 非 bypass | 各自页表 TTBR | exclave / 隔离推理上下文内存 |
| 10 | `bypass-10` | **无** | **`0x2`（full bypass）** | **`0x0`** | 无 IOKit mapper；kext 无 SID=10 常量；内部硬件直通读路径（对应 BRD 类内部端口） |
| 11 | `sid[2]` | `mapper-ane-mpm` | 非 bypass | MPM 页表 TTBR | ANE MPM 内存分配器（`this+0x928` + `ANEInVMAllocator`） |
| 13 | `bypass-13` | **无** | **`0x2`（full bypass）** | **`0x0`** | 无 IOKit mapper；kext 无 SID=13 常量；内部硬件直通写路径（对应 BWR 类内部端口） |
| 15 | `sid[4]` | **无** | **`0x1`（翻译使能，非 bypass）** | 非 0 / 内部维护 | 无 IOKit mapper 的内部翻译流；即便发起 DMA 也会查 DART 页表，不能裸物理寻址 |

注意：SID 15 虽然无 mapper，但它是**非 bypass** 流。即便能找到触发它的硬件功能，它发出的地址也是 DVA，必须经 TTBR 指向的 DART 页表翻译，无法直接命中任意物理 `PA_vpa0`（除非已事先在其页表中建立映射，而 `type=20` 页又被 SPTM 禁止映射）。

---

## 5. 可行性最终结论与真机只读验证建议

### 5.1 攻击可行性判定（KRW + 可加载运行 `.hwx`）

针对目标：**通过 ANE SID 10 或 13 的 DMA 去读写 SPTM `type=20`（XNU 页表）页面的物理地址 `PA_vpa0`**。

- **硬件前提成立的一半**：SID 10 和 SID 13 确实被 SPTM 配置成了 full bypass（`SID_CONFIG = 0x2`、`TTBR = 0`），且 DAPF 的 4 个 slice 只针对 SID 0 的 4 段小 MMIO 窗口。因此**一旦**有事务真的以 SID 10 或 13 出现在 ANE 总线端口上，它的 DMA 地址不会被 DART 页表翻译、也不会被 `type=20` 映射禁令拦截，DAPF 也不会拦它。
- **软件触发链不成立的另一半（决定性阻塞）**：
  1. 普通 `.hwx` 执行、权重/输入输出 buffer 映射、共享内存、命令包池全部绑定 `mapper-ane`（SID 0）或 `mapper-ane-mpm`（SID 11）。
  2. `DSID` 属于 MCache/SLC 缓存流标签，写入命令或 BAR 的 DSID 字段不会改变硬件 DART SID。
  3. 所有软件可编辑的命令包、ring entry、BAR 描述符里的地址字段在硬件取指/执行时都作为 **SID 0 / SID 11 的 DVA** 解释；改成物理 `PA_vpa0` 只会触发 DART translation fault 或落到无关页，且 SPTM 禁止把 `PA_vpa0` 映射进这些页表。
  4. 96 个 CSNE 命令与 UserClient 外部方法均不提供“选择硬件发起 Stream ID”或“向内部 bypass 端口投递任意物理地址 DMA 描述符”的接口；`IOProcessorChannel` 的通道表与 ring 指针也全部受 `aneAddressToHostAddress` 白名单校验。
  5. SID 10/13 是内部硬件端口固连的流 ID，不是可以由固件命令动态指派给任意引擎/任意队列的虚拟通道号。`DARTBRD`/`DARTBWR` 内部直通路径的地址来源在 ANE 固件内部（且固件在 CTRR/受保护区域），不在 KRW 可安全伪造的主机命令格式里。

**最终判断**：在仅掌握 KRW 与 `.hwx` 模型加载/执行能力的模型下，**无法利用 SID 10/13 的 full bypass 来读写 `type=20` 页表物理页**。要让 SID 10/13 发出攻击者指定的 `PA = PA_vpa0`，还额外需要以下至少一个未在当前攻击面中找到的能力：
- ANE 固件内部（CTRR 保护内）存在某个命令处理分支/引擎控制结构，会把命令载荷里的原始 64 位值作为**内部直通引擎**的物理地址参数下发（当前在 kext 可见的命令构造/描述符格式中未发现对应字段；若后续研究 ANECPU 固件二进制本身，应重点审计固件对内部 DMA engine MMIO 描述符的编程函数）；
- 或者存在能直接编程 ANE 内部 DMA 引擎寄存器（而非仅提交命令 ring）的驱动/调试接口（如 Debug Work Processor 之外暴露给用户的 debug MMIO 窗口），且该内部引擎的 AXI 出口恰好接在 `DARTBRD`/`DARTBWR`（SID 10/13）端口上。

### 5.2 真机只读验证步骤（不写任何硬件寄存器，仅验证静态推断）

以下均只读，不会修改 SPTM/DART 配置，也不会触发 DMA：

#### A. 读取 `AppleT8110DART` 对象内存（普通 kernel VA，KRW 直接可读）

从 `AppleT8110DART` 实例（类 vtable `0xfffffe00081f5608`，可通过 kernel object 搜索 vtable 值或 `OSIterator` 遍历 IOKit registry 中 `dart-ane` 对应的 provider client 获取）：

1. **bypass SID 位图**：读 `[dart_obj + 0x900]`，检查 bit 10 与 bit 13 是否为 1（bit 15 应为 0）。
2. **`sidInitData` 指针数组**：`this+0xc8` 是 `sidInitData*` 数组首元素位置（以 SID 为下标，每项 8 字节指针，已核对 `0x9787a04` 的 `add x9, x26, #0xc8` 与循环内 `ldr x8, [x25]`）。对每个目标 `sid ∈ {0, 10, 11, 13, 15}`：
   - `entry = KRW_read64(dart_obj + 0xc8 + sid*8)`
   - 读 `bypassAddr = KRW_read64(entry + 0x18)` → SID 10/13 预期 `0`
   - 读 `bypass` 字节 → `entry + 0x28` → SID 10/13 预期 `1`，SID 15 预期 `0`
   - 读 `apf-bypass` 字节 → `entry + 0x29` → 全部预期 `0`
   - 读 `real-time` 字节 → `entry + 0x2c`

#### B. 读取 DART 硬件 MMIO 寄存器（需 MMIO 物理地址可读能力）

物理地址（已由 `arm-io/ranges` 与 SPTM `sptm_iommu_reg_base` 双重核对）：

| 检查项 | 物理地址 | 预期值 |
|---|---|---|
| TRAD0 `SID_CONFIG[10]` | `0x481800000 + 0x1000 + 4*10 = 0x481801028` | `0x2`（至少 bit1=1, bit0=0） |
| TRAD0 `SID_CONFIG[13]` | `0x481800000 + 0x1000 + 4*13 = 0x481801034` | `0x2` |
| TRAD0 `SID_CONFIG[15]` | `0x481800000 + 0x1000 + 4*15 = 0x48180103c` | bit0=1, bit1=0（如 `0x1`） |
| TRAD0 `TTBR[10]` / `TTBR[13]` | `0x481800000 + 0x1400 + 4*sid`（`0x481801428` / `0x481801434`） | `0x0` |
| TRAD1（`0x481820000`）/ TRAD2（`0x481840000`）同偏移 | 各块自己的 `+0x1028/+0x1034` 等（多 TRAD 块 SID 窗口分布以 kext `sidInitData` 基址映射为准，建议同时扫三个 TRAD 块的 `0x1000..0x1040` 窗口比对） | 确认 10/13 落在哪个 TRAD 块窗口为 bypass |

> **重要注意事项**：`0x481800000` 等属于 **MMIO I/O 物理地址，不在普通 DRAM `phystokv` 段表覆盖范围内**。如果 KRW 原语是通过内核 DRAM `phystokv` 把 PA 转 kernel VA 再读，会查不到页表项或读出错误地址。正确做法二选一：
> - 使用驱动已建立的内核 MMIO 映射：从 `AppleT8110DART` 对象的 `IODeviceMemory`/`IOMemoryMap` 成员（或直接读 SPTM/DART kext 中保存 TRAD base 的字段）取出已映射的内核 VA，再按 `+0x1000+4*sid` 偏移读；
> - 或者使用能直接发起物理 MMIO 读（device memory attribute）的底层 KRW 原语。
> 同理，DAPF 只读验证直接读 `0x481810000` 映射后的内核 VA：`slice i` 偏移 `i*0x40` 处的 `+0x00` 应为 `0x31`、`+0x20` 应为 `1`，以及锁寄存器 `DAPF_base+0x200` 和 `+0x208` 应为 `4`（bit2=1）。

#### C. 运行时旁证（确认模型推理不走 bypass SID）

- 在静态 DT 中已确认 `mapper-ane` 绑定 SID 0。运行时可用 KRW 只读检查 `ANEHWDevice` 对象 `+0x920`（`mapper-ane`）与 `+0x928`（`mapper-ane-mpm`）非空，而对象内不存在任何指向 `bypass-10`/`bypass-13` 的 mapper 对象；同时检查 DART SID 0 页表中确实存在池 `this+0x980` 对应 `[pool+0x18]` DVA 的有效映射，且没有任何 `type=20` 页 PFN 出现在 SID 0 页表项中。
- 若后续要追查 SID 10/13 真实业务用途（超出纯离线范围），唯一可能突破的方向是**逆向 ANE 固件本身**（从 CTRR 转储或固件 cache 提取 `ANE` 固件 image，搜索其访问内部 DMA engine MMIO、以及处理 `LOAD_PROGRAM`/`INFERENCE_CALL`/`PREFETCH_DSID_EVENT` 时对硬件 DMA 描述符的填充代码），确认固件内部哪条路径使用 bypass 读/写端口以及地址字段是否可被主机命令间接控制。

---

## 附录：关键函数 / 地址速查

| 名称 | 地址（VA） | 说明 |
|---|---|---|
| ANE kext `dartMapMemoryDescriptor` | `0xfffffe0008cd3508`（`bti c`） | `ANEHWDevice` vtable `+0x568`；mapper 取 `this+0x920`（SID 0）或 `this+0x928`（SID 11） |
| `getCommandChannelForPipeHandle` | `0xfffffe0008ce7e28` | pipe 0..3 → `this+0x41d0/0x41d8/0x41e0/0x41e8` |
| `aneFirmwareCommandSend` | `0xfffffe0008ceae20` | `0x8ceb658` 计算 `commandANEAddress = pool[+0x18] - pool[+0x38] + cmd_ptr` |
| `aneAddressToHostAddress` | `0xfffffe0008ce5860` | ANE DVA → 主机 VA 白名单转换（FW text/data/heap/sharedMalloc/已映射池） |
| `ANEChannel::enqueue` / `processQueue` | `0xfffffe0008d317d4` / `0xfffffe0008d31dc0` | 队列调度 → 虚表 `+0x30` |
| `handleFirmwareCommandSubmission` | `0xfffffe0008ccf9e4` | → `executeFirmwareCommandDirect`（`0x8ccf754`） |
| `IOProcessorChannelSendRetry` | `0xfffffe0008ceca04` | → `IOProcessorChannelSendWithLog`（`0x8cec938`）→ ring 写入 `0x8c096e8` |
| `ANEHWDevice::doorBellRing` | `0xfffffe0008ce5bcc` | 写 `1 << doorbell` 到 `[hw+0x188]` MMIO 对象 |
| `initializeDsidPool` | `0xfffffe0008d1b2fc`（`bti c`） | 查询 `MCDataStream` DSID 范围建池 |
| `requestDsid` | `0xfffffe0008d1bf38` | 调用者 `mcacheRequest_block_invoke` `0x8cbad60` |
| `CSNE_CMD_DSID_SET` 构造 | `0xfffffe0008ce1368` | opcode `0x25`（fw <= `0x8f`）或 `0x2e` 子命令 |
| `calculateDSIDValue` | `0xfffffe0008c58bc0` | 把缓存 DSID 编码进 BAR 位域 |
| CSNE opcode 表 | `0xfffffe000805d5f8` | 96 项 × 16B `{u64 opcode, char* name}`，查找函数 `0x8cdbd2c` |
| `H11ANEInUserClient` 方法表 2 | `0xfffffe000805b340` | 11 项 × 40B，含 `ANE_ProgramSendRequest` 等 |
| SPTM `t8110dart_bootstrap_dapf_instance_properties` | `0xfffffff0270dad00` | 解析 52B slice（start/end/SID bitmap/ctrl） |
| SPTM `t8110dart_powerup_instance` | `0xfffffff0270d3210` | 写 DAPF slice 寄存器并 `+0x200/+0x208` 写 4 上锁；写 `SID_CONFIG`/`TTBR` |
| SPTM `t8110dart_bootstrap_sid` | `0xfffffff0270de358` | full bypass `SID_CONFIG |= 2`、`bypassAddr=0` 处理 |
