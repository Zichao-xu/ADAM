# iOS 27 (24A437, T8150 / iPhone Air) T8110 DART Bypass、ANE Mapper 与 SPTM 硬件约束离线逆向报告

**分析方式**：纯离线只读（capstone 5.0.7 + 自写脚本 + `ipsw kernel cpp` + 本地已解压 DeviceTree `DeviceTree.d23ap.24A437.decompressed`）。未运行任何真机命令、未改项目源码。
**核心二进制**：
- `AppleT8110DART`（kernelcache 内嵌 kext，`__TEXT_EXEC` `0xfffffe0009784f00`，`__TEXT` `0xfffffe0007798180`，`__DATA_CONST` `0xfffffe00081f55d8`）
- `IODARTFamily`（`__TEXT_EXEC` `0xfffffe000a0039a0` 起）
- `AppleH16ANEInterface`（`__TEXT_EXEC` `0xfffffe0008c...`/`0x8d...`）
- `ApplePIODMA` / `AppleT6020PCIePIODMA`
- SPTM：`/Users/adams/Research/ADAM-SPTM-2026-12-27/binaries/sptm.t8150.24A437.bin`，Mach-O `__TEXT` VA `0xfffffff027004000`（fileoff 0），`__TEXT_EXEC` VA `0xfffffff0270a4000`（fileoff `0xa0000`）。下文 SPTM 字符串同时给出 VA 与文件偏移（两者相差 `0xfffffff027004000`）。

---

## 一句话总结

1. **Bypass SID 不做页表遍历**，与 DART L3/PTE 内容完全无关。bypass 分 **full bypass**（`bypass-N` 空值，`bypassAddr=0`、`TTBR=0`：DMA 地址直接作为物理地址透传 `PA = DMA_addr`）和 **legacy bypass**（`bypass-N` 带 8 字节物理基址 `A`：`TTBR[sid]` 写入 `A` 的页帧编码、`valid=0`，硬件以 `bypass_address` 为窗口物理基址做基址映射）两种。`+0x18=0` 表示 **full bypass（无 bypass 基址，TTBR=0）**；非 full-bypass 硬件上 `+0x18=0` 会被 kext 自检直接 panic 拒绝。
2. `dart-ane` 的 `bypass-10`/`bypass-13` 对应 **SID 10 / SID 13**（均为空值 → full bypass）。这两个 SID **没有对应的 `IODARTMapper` / mapper 子节点**，普通用户态加载/执行模型（含 `.hwx`、CoreML / 私有 ANE 框架）的驱动 DMA **不走 SID 10/13**，而走 `iommu-parent[0]` 的 **`mapper-ane`（SID 0，非 bypass）**（MPM 内存走 `mapper-ane-mpm`，SID 11）。SIDs 10/13 是 ANE 内部非 IOKit 的硬件 DMA Stream ID（固件/内部引擎直接使用物理地址）。
3. `AppleT6020PCIePIODMA` 的 DMA **走 `mapper-apcie0-piodma`（SID 17 = `0x11`，非 bypass）经 DART 页表翻译**，通过 `IOMapper` + `IODMACommand` 生成 DMA 段地址，**不是裸物理地址直通，也不是 PIO 窗口绕过 DART**。`dart-apcie0` 的 bypass 是 SID 16 和 SID 18。
4. **SPTM 既做软件/元数据权限检查，也直接编程并锁定硬件 DART 页表、TTBR、SID_CONFIG**。SPTM `map`/`map_table` 拒绝在 bypass SID 上建映射（报 `VIOLATION_T8110_DART_SID_TRANSLATION_DISABLED`），也拒绝在 `type=20`（`XNU_PAGE_TABLE`）物理页上建立普通 DART 映射（在 `sptm_iommus.c` 的 `iommu_frame_acquire_type` / `iommu_register_mapping` 中报 `VIOLATION_FRAME_TYPE` / `VIOLATION_ILLEGAL_MAPPING_TYPE`）。**但 bypass SID 一旦在启动时被 SPTM 配成 `SID_CONFIG.bypass=1, translation_enable=0`，其硬件 DMA 根本不查 DART 页表**——这是唯一绕开 `type=20` 页无法进入 DART 页表限制的路径。

---

## 1. Bypass SID（`sidInitData+0x28=1`）在硬件上的地址解释与 `+0x18=0` 的含义

### 1.1 kext 侧 `sidInitData` 字段来源

`AppleT8110DART` 初始化函数（起点 `0xfffffe0009786d3c`，SID 循环在 `0x9787a00` 附近，`x24` = SID，`x23` = 当前 SID 的 `sidInitData` 结构指针，存于 `this+0xc8` 指针数组）：

- `0xfffffe0009787b10`: `bl 0xfffffe000978baac`（拼接 `"bypass"` + `"-%d"`，即 `"bypass-N"`），若返回非 NULL：
  ```
  0xfffffe0009787b30: mov  w8, #1
  0xfffffe0009787b34: strb w8, [x23, #0x28]      ; bypass 标志 = 1
  ...
  0xfffffe0009787b4c: cmp  x8, #8                ; 属性长度 == 8 ?
  0xfffffe0009787b50: b.ne #0xfffffe0009787b78   ; 长度 0 则跳过，+0x18 保持 0
  ...
  0xfffffe0009787b64: ldr  x8, [x16, #0xd8]!     ; OSData vtable +0xd8 (getBytesNoCopy)
  0xfffffe0009787b6c: blraa x8, x16
  0xfffffe0009787b70: ldr  x8, [x0]              ; 取 8 字节值
  0xfffffe0009787b74: str  x8, [x23, #0x18]      ; +0x18 = bypassAddr
  ```
- 同时把该 SID 的 bit 置进 **`this+0x900` 的 bypassed SID 位图**（`0x9787a18` 设基址，`0x9787b38..0x9787b44` `orr` 置位）。后面 vtable `+0x570`（`0xfffffe0009789fd0`）就是测试 `this+0x900` 位图判断 `is_bypassed(sid)`（SID >= `0x20` 还需 `this+0xc6b` 标志）。
- `+0x29` 字节由 `apf-bypass-N` 设置（`0x9787af0`），`+0x2c` 为 `real-time`（`0x9787ba0`），`+0x20`/`+0x24` 为 `vm-base`/`vm-size`（`0x9787bb4` 等）。

### 1.2 XNU `libsptm`（kernel `t8110dart.c`）把 `sidInitData` 转成硬件/共享配置

kernel 内嵌 `t8110dart.c` 初始化函数 `0xfffffe000adcd4e4` 读取 `this+0xc8` 数组（`0xadcd72c: add x28, x27, #0xc8`），逐项读取：
```
0xfffffe000adcd790: ldrb w21, [x9, #0x28]   ; dartBypass
0xfffffe000adcd798: ldrb w23, [x9, #0x29]   ; apf-bypass
0xfffffe000adcd7a0: ldrb w24, [x9, #0x2a]   ; remap
0xfffffe000adcd7a8: ldrb w20, [x9, #0x2b]   ; remapSID
0xfffffe000adcd7b0: ldr  x13, [x9, #0x18]   ; bypassAddr
0xfffffe000adcd7b8: ldrb w10, [x9, #0x2c]   ; realtime
0xfffffe000adcd7c0: ldr  w11, [x9, #0x20]   ; vm-base (页号)
```
写入 `libsptm` 的 `state->sids[sid]`（`state+0x1e0` 指针数组、`0x40` 字节/项，`+0` 为 `ttbr` 影子，`+0x14` 为 `flags`）：
- 校验：`bypass` 与 `remap` 互斥；`bypassAddr != 0` 而 `bypass == 0` 报 `"invalid config bypass=%u bypassAddr=%#llx"`（`0xadcd808: cbnz x13, #0xadce408`）；`bypass=1` 在 DART 非 Gen 2.x 时不允许 SID >= 0x20（`0xadcd7fc..0xadcd804` 报 `"bypass not support for SIDs >= %u if DART is not Gen 2.x"`）。
- `bypass == 1` 分支（`0xfffffe000adcd9e8..0xadcda20`）：
  ```
  ldr  w8, [x0, #0x14]
  and  w8, w8, ~0xb          ; 清 bit0(translationEnable)、bit1、bit3
  orr  w8, w8, #2            ; 置 bit1 = dartBypass = 1
  str  w8, [x0, #0x14]
  ... ldrh w9, [state, #0xaec] ; 硬件版本
      ldr  x11, [sp, #0x80]    ; x11 = bypassAddr (x13 保存在此)
      lsr  x10, x11, #4
      and  x10, x10, #0x3ffffffc00 ; (A>>14)<<10
      lsr  x11, x11, #8
      and  x11, x11, #0x7fffffffc0 ; (A>>14)<<6
      cmp  w9, #0x301
      csel x9, x10, x11, lo
      stp  x9, xzr, [x0]     ; sid_obj->ttbr 影子 = x9，bit0 (TTBR valid) 恒为 0！
  ```
  当 `bypassAddr = 0`（空 `bypass-N`）时，`sid_obj->ttbr` 影子 = **0**。

### 1.3 SPTM 直接编程硬件 `SID_CONFIG` 与 `TTBR`（关键 MMIO 证据）

SPTM 从 DeviceTree 自行解析 `bypass-N`（`t8110dart_bootstrap_sid`，SPTM VA `0xfffffff0270de358`，`"bypass"` 格式 `"%s-%d"` 在 `0xfffffff0270de5fc..0xde614`）：
```
0xfffffff0270de638..0xde64c: 检查长度 w8：0 -> 保持 0；8 -> w8=1；其他长度报 invalid size
0xfffffff0270de678: mov w12, #-0x82   ; 0xffffff7e = ~0x81
0xfffffff0270de67c: and w11, w11, w12 ; 清 flags bit0 (translation_enable) 与 bit7 (remap)
0xfffffff0270de68c: and w11, w11, #0xfffffff7 ; 清 bit3
0xfffffff0270de69c: orr w11, w11, #2  ; 置 flags bit1 (bypass) = 1
0xfffffff0270de6a0: str w11, [x10, #0x20] ; SPTM 内部 sid_cfg->flags (+0x20)
0xfffffff0270de6a8: stp xzr, xzr, [x10, #0x10] ; vm_base(+0x10)=0, vm_limit(+0x18)=0
0xfffffff0270de6ac: cbz w8, #0xfffffff0270de77c ; 空值 -> 不写地址，ttbr 影子保持 0
0xfffffff0270de6b0: ldr x8, [x9]      ; 读 8 字节 bypassAddr = A
0xfffffff0270de6b4: ldr x9, [x19, #0xb98]
0xfffffff0270de6bc: cmp x8, x9        ; A < max_pa（物理地址上限校验）
0xfffffff0270de6c8: lsr x8, x8, #0xe  ; A >> 14（16KB 页帧号；失败时 assert 名为 t8110dart_addr_to_te_phy）
0xfffffff0270de6cc: bfi x9, x8, #0xa, #0x1c ; 写入 ttbr 影子 bits [37:10]
0xfffffff0270de6d0: str x9, [x10]     ; sid_cfg->ttbr (+0) = ((A>>14)&0xfffffff)<<10
```
`new_sid`（`0xfffffff0270dee98`）预先把 `sid_cfg->ttbr` 清 0（`0xdef34: str xzr, [x8]`）。

SPTM 把内部配置写入硬件 MMIO（`t8110dart_powerup_instance` / `powerup_instance`，起点 `0xfffffff0270d3210`）：
```
; SID_CONFIG[sid]：字索引 (0x400 | sid)，即字节偏移 0x1000 + 4*sid
0xfffffff0270d3bc8: ldr w9, [x9, #0x20]        ; sid_cfg->flags
0xfffffff0270d3bcc: orr w11, w22, #0x400       ; w22 = sid
0xfffffff0270d3bd4: str w9, [x12, w11, uxtw #2] ; MMIO[0x1000 + 4*sid] = flags

; TTBR[sid]：字索引 (0x500 | sid)，即字节偏移 0x1400 + 4*sid
0xfffffff0270d3b58: ldr  x12, [x9]             ; x9 = sid_cfg，[sid_cfg] = ttbr 影子
0xfffffff0270d3b5c: lsr  x8, x12, #8
0xfffffff0270d3b60: and  w8, w8, #0x3ffffffc   ; 保留 bits [29:2]
0xfffffff0270d3b64: bfxil w8, w12, #0, #1      ; bit0 取 ttbr 影子的 bit0（valid 位）
...
0xfffffff0270d3bf8: mov w9, #0x500
0xfffffff0270d3bfc: orr w10, w22, w9
0xfffffff0270d3c04: str w8, [x11, w10, uxtw #2] ; MMIO[0x1400 + 4*sid] = w8
```
同一 TTBR 换算公式还出现在 `sptm_t8110dart_enable_translation`（`0xfffffff0270d1328..0x1334`）和 `t8110dart_update_ttbr`（`0xfffffff0270d8848..0x8854` 及 `0x88dc..0x88e0`）。对比普通翻译根页表：`sptm_t8110dart_map` / `map_table` 在 `0xfffffff0270d8fe4..0x8ff0` 写入的 ttbr 影子带 `|1`（valid=1），即 `TTBR_MMIO = (root_pt_pa >> 14) << 2 | 1`。

因此对 bypass SID 硬件寄存器的精确结果是：

| 模式 | `bypass-N` 属性 | `SID_CONFIG[sid]`（MMIO `0x1000+4*sid`） | `TTBR[sid]`（MMIO `0x1400+4*sid`） |
|---|---|---|---|
| **Full bypass** | 存在、长度 0（`+0x28=1, +0x18=0`） | bit0(`translation_enable`)=**0**，bit1(`bypass`)=**1**，bit7(`remap`)=0 | **`0x00000000`**（valid bit0=0，基址位全 0） |
| **Legacy bypass** | 存在、长度 8 = `A`（`+0x28=1, +0x18=A`） | 同上（translation 关、bypass 开） | **`(A >> 14) << 2`（即 `A[41:14]` 放在 bits `[29:2]`，掩码 `0x3ffffffc`），bit0(valid)=0** |

### 1.4 硬件如何解释（回答三个候选）

- **Bypass SID 完全不遍历 DART 页表**：`SID_CONFIG` 中 `translation_enable`（bit0）为 0、bypass 位（bit1）为 1，硬件不会根据 `TTBR` 去遍历普通 L0/L1/L2/L3 页表页，所以 **往 `type=20` 页或其他 DART 页表里写 PTE 对 bypass SID 没有任何作用**。
- **空值 `+0x18 = 0`（`bypassAddr = 0`）= Full bypass（裸物理地址直通 `PA = DMA_addr`）**：
  - `TTBR[sid] = 0`。SPTM/kext 把 `bypassAddr=0` 的 bypass 明确命名为 **"full bypass"**，把带非零地址的命名为 **"legacy bypass"**：
    - SPTM `t8110dart_init_instance` 中的校验报错字符串：`"SID %u full bypass addr %#llx"`（VA `0xfffffff02700e55d`，引用点 `0xfffffff0270d2b80`）与 `"SID %u legacy bypass addr 0x%llx"`（VA `0xfffffff02700e5aa`，引用点 `0xfffffff0270d2bac`）；以及 `"unexpected non-zero TTBR for full bypass %#llx"`（VA `0xfffffff02700ec73`，引用点 `0xfffffff0270d2cd4`）和 `"unexpected zero TTBR for legacy bypass %#llx"`（VA `0xfffffff02700ecd0`，引用点 `0xfffffff0270d2d00`）。full bypass 对应 TTBR=0、legacy bypass 对应 TTBR 含非零基址。
    - 硬件 full-bypass 支持位来自 DART MMIO 寄存器：kext 自检函数 `0xfffffe0009792fc4` 在 `0x979300c..0x9793018` 读 `[MMIO+0]` 检查 bits `[27:24] == 0xe`（16KB 页大小编码），在 `0x9793028` 读 `[MMIO+4]` 并 `tbnz w8, #0` 跳过检查——即 **`MMIO + 4` 的 bit0 = 硬件支持 full bypass**。
    - 该自检遍历所有 `is_non_remap && is_bypassed` 的 SID（调用 vtable `+0x560` `0x9789f54` 和 `+0x570` `0x9789fd0`），若 `[state->sids[sid] + 0]`（`ttbr` 影子）为 0 且硬件不支持 full bypass，则走 `0x97930cc..0x97930f0` panic：
      `"full bypass mode not supported and bypass-%d property does not specify a bypass address"`。
  - **推论（重要）**：本机 DT 中 `dart-ane` 的 `bypass-10`、`bypass-13` 都是 0 字节空值且设备能正常启动不 panic，说明 **T8150 `dart-ane` 硬件支持 full bypass，SID 10 和 SID 13 在硬件上处于 full bypass 直通状态——DMA 地址原样当作物理地址 `PA` 使用（`PA = DMA_addr`），既不是 `bypass_address + 偏移` 的非零偏移，也不是特殊 SMMU 编码**。在 `bypassAddr=0` 时即便按基址加偏移理解，基址也是 0。
- **Legacy bypass（`bypassAddr = A != 0`）= 以 `bypass_address`（A）为物理基址的 bypass 窗口映射**：`TTBR` 非零（保存 `A` 的 16KB 页帧号但 `valid=0`），`A` 本身被 SPTM 当作物理地址校验（`< max_pa`，经 `t8110dart_addr_to_te_phy` 转为页帧号），SPTM `init_instance` 在 bypass 分支还检查该恢复出的物理地址 `A`（由 `(ttbr << 4) & 0x3ffffffc000` 还原，见 `0xfffffff0270d2130..0x2138`）不越界，越界报 `"invalid ... legacy bypass addr 0x%llx"`。即硬件在此模式下使用 `TTBR` 里的基址做窗口基址映射（`bypass_address` + 窗口内偏移），供不支持纯 full-bypass 的硬件/场景把一段 DMA 偏移映射到指定物理窗口。

---

## 2. `dart-ane` 的 `bypass-10`、`bypass-13` 对应什么功能？普通 ANE 模型加载走哪个 mapper？

### 2.1 DeviceTree 精确证据（本地 `DeviceTree.d23ap.24A437.decompressed`）

- `dart-ane`（`/device-tree/arm-io/dart-ane`，phandle `0xe9`，`compatible = "dart,t8110"`）：
  - `sid`（LE `uint32_t[5]`）= **`[0, 10, 11, 13, 15]`**（原始字节 `00000000 0a000000 0b000000 0d000000 0f000000`）
  - `exclave-sid` = `[1, 2, 3, 4, 5, 6, 7]`
  - `bypass-10` = 空（0 字节）、`bypass-13` = 空（0 字节）
  - `vm-base = 0x10000000000`、`vm-size = 0x30000000000`
  - `reg`（4 个 MMIO 段）= `0x271800000`(0xc000)、`0x271820000`(0xc000)、`0x271840000`(0xc000)、`0x271810000`(0x4000)
- `dart-ane` 的 **`iommu-mapper` 子节点只有以下 9 个**：
  | mapper 名 | `reg`（SID） | phandle |
  |---|---|---|
  | `mapper-ane` | 无 `reg`（默认 SID **0**） | `0xea` |
  | `mapper-ane-iso1` .. `mapper-ane-iso7` | `0x1`..`0x7`（SID 1..7） | `0xeb`..`0xf1` |
  | `mapper-ane-mpm` | `0xb`（SID **11**） | `0xf2` |
  **SID 10 和 SID 13（以及 SID 15）没有 mapper 子节点**——IOKit 不会为它们注册对外可用的 `IODARTMapper` nub（mapper nub 由 `mapper-*` 节点驱动，`IODARTFamily` 字符串 `dart-mapper`、`IODARTMapperNub` 等）。
- `/device-tree/arm-io/ane`（`name = "ane"`，`compatible = "ane,t8132exclave"`，`AAPL,phandle = 0xe8`）：
  - `iommu-parent` 原始字节 **`ea000000 f2000000`**（LE `uint32_t[2]`）= **`[0xea, 0xf2]`** = **`mapper-ane`（SID 0）** 和 **`mapper-ane-mpm`（SID 11）**。没有引用 SID 10/13。

### 2.2 ANE kext（`AppleH16ANEInterface`）DMA 映射路径

- ANE kext `__TEXT` 中**没有任何 `"bypass"` 字符串**，不读取 `bypass-10`/`bypass-13`。
- 默认 mapper 获取与 `IODMACommand` 创建（在 `ANEHWDevice` `start` 大函数 `0xfffffe0008cf9d58` 中）：
  - `0xfffffe0008cfc1c8..0x8cfc1d4`:
    ```
    ldr x0, [x22, #0x810]   ; ANE 的 IOService（DT 节点 ane）
    mov w1, #0              ; index = 0
    bl  #0xfffffe0008d5b8e0 ; -> 解析桩到 0xfffffe000b39ea54
    str x0, [x22, #0x920]   ; mapper0 存于 this+0x920
    ```
    kernel 函数 `0xfffffe000b39ea54` 明确通过 vtable `+0x148`（`getProperty`）读 **`"iommu-parent"`**（字符串 `0xfffffe00070c3d22` 于 `0xb39eab0` 引用）并按下标 `w21` 取出 phandle 查找 mapper。所以：
    - `this + 0x920` = `iommu-parent[0]` = phandle `0xea` = **`mapper-ane`（SID 0，非 bypass）**。
    - 在 `0x8cfc878..0x8cfc884` 用 `mov w1, #1` 调同一函数得到 `this + 0x928` = `iommu-parent[1]` = phandle `0xf2` = **`mapper-ane-mpm`（SID 11，非 bypass）**。
  - `IODMACommand` 池（`this+0x930`，容量 `0x400` 个）在 `0x8cfc790..0x8cfc814` 用 `x6 = [x22, #0x920]`（即 **`mapper-ane`**）调 `0x8d5b3d0`（桩到 `0xfffffe000b39c9fc`）。`0xb39c9fc` 经 `IODMACommand` 元类（`0xfffffe000b80d538`，与 `ipsw kernel cpp -c IODMACommand` 输出一致）创建对象并调 `init`（vtable `+0x80`），`x6`（mapper）作为参数传入。
  - 普通内存/模型映射入口 **`dartMapMemoryDescriptor`**（`0xfffffe0008cd350c`）：
    - `0x8cd3688` 从 `this+0x930` 命令池取 `IODMACommand`，或 `0x8cd36b0: ldr x23, [x20, #0x920]` 并以 `x6 = x23`（`0x8cd37d0`）调 `0x8cd37d8`（桩到 `IODMACommand::withSpecification` `0xb39c9fc`）新建。
    - 随后对该 `IODMACommand` 调 vtable `+0x88`（`setMemoryDescriptor` 类操作，`0x8cd3830`）与 vtable `+0xb8`（`genIOVMSegments`，`0x8cd3878`）生成 **DART 映射后的 DMA 段地址**。因此用户态模型张量/权重缓冲的 DMA 走的是 **SID 0（`mapper-ane`）的普通 DART 页表翻译**。
  - **MPM 内存映射走 `mapper-ane-mpm`（SID 11）**：`ANE_MapMPMMemoryAtOffset`（`0xfffffe0008d1debc`）在 `0x8d1def0`（`ldr x8, [x0, #0x928]`）和 `0x8d1e14c`（`ldr x4, [x20, #0x928]` 作为 mapper 参数传入）使用 `this+0x928`。ANE 有专门的 `AppleANEMPMMapMemoryFunction` / `AppleANEMPMUnmapMemoryFunction`（字符串 `0xfffffe000744582f` 等）和 `ANE_MapMPMMemory_gated`（`0xfffffe0007446cdd`）。
  - `mapper-ane-iso1..7`（SID 1..7）对应 `exclave-sid = [1..7]` 与 ANE 隔离/exclave 执行上下文；`ANEInVMAllocator`（vtable `0xfffffe0008060730`，由 `0x8d24440` 创建）是 ANE 的 `IODARTVMAllocator` 子类，用于内部 VM 地址空间分配，也不涉及 SID 10/13。

### 2.3 那 `bypass-10` / `bypass-13` 是什么用途？

- SID 10、SID 13 被列在 `dart-ane` 硬件 `sid` 数组 `[0,10,11,13,15]` 中，却没有 `iommu-mapper` 子节点，且被配置为 full bypass。这说明它们是 **ANE 硬件块内部硬连线的非 IOKit DMA 流通道（Stream ID）**（例如 ANE 内部特定 DMA 引擎/固件直接发起的通道，而非 `IOKit IODMACommand` 管理的用户态缓冲映射），其描述符/地址寄存器由 ANE 固件/底层 HAL 直接写入**物理地址**，依靠 full bypass 在硬件层直通内存（绕过 DART 页表）。对比同模式：`dart-isp` 的 `bypass-15`（SID 15 空值）、`dart-pmp` 的 `bypass-5`（SID 5 空值）、`dart-apcie0/1` 的 `bypass-16`/`bypass-18` 也是同样"硬件内部 SID 直通"的设计。
- **普通用户态加载模型（CoreML 或直接 `ANE` 私有框架/IOKit 调用、包括 `.hwx` 模型执行）的 DMA 映射走 `mapper-ane`（SID 0，`this+0x920`）**（特殊 MPM 映射走 `mapper-ane-mpm` SID 11），**绝不走 bypass SID 10/13**。
- 即便尝试绕过正常 mapper 选择把映射建到 bypass SID 上也不行：
  - kext `AppleT8110DART` 内有多处（源码行 `0x397`、`0x3db`、`0x414`、`0x46f`、`0x49c` 的 panic 桩 `0xfffffe0009794cbc`、`0x9794d10`、`0x9794d64`、`0x9794db8`、`0x9794e0c`）先调 vtable `+0x570`（`is_bypassed(sid)`），再调 `0x97947cc`（`w0 != 0` 返回 `"bypassed"`，否则 `"exclave"`），触发 panic：
    `"translation not permitted for bypassed SID (%d)"`（格式串 `0xfffffe0007798edb` 于 `0x9794778` 引用）。
  - SPTM 层面同样拒绝（见第 4 节 `SID_TRANSLATION_DISABLED`）。
- 因此：bypass SID 10/13 的直通只服务于**发出 SID=10/13 的 ANE 内部硬件 DMA 主设备**；无法通过给 SID 10/13 调用普通 `IODARTMapper` map 来把任意物理页映射给普通用户态可控的 ANE 缓冲。若要用它们当 DMA 物理出海口，必须能让 ANE 固件/硬件内部通道以 SID 10/13 发起 DMA 并把目标物理地址交给该通道（这是固件/HAL 层能力，不是普通 `IODMACommand` 映射能力）。

---

## 3. `AppleT6020PCIePIODMA` 的 DMA 地址映射方式

**结论：通过 `mapper-apcie0-piodma`（`reg = 17` = `0x11`，非 bypass）对应的 `IOMapper`，用 `IODMACommand` 做标准 DART 映射生成 DMA 地址，再交给 PCIe Offload Engine（APIODMA/PIODMA）执行；不是 PIO 窗口裸物理直通，也不走 bypass SID 16/18。**

证据：
1. **DeviceTree**：
   - `/device-tree/arm-io/apcie0-piodma`：`compatible = "pcie-apiodma,t6020"`，`iommu-parent = 0x144`。phandle `0x144` 对应 `/device-tree/arm-io/dart-apcie0/mapper-apcie0-piodma`，其 **`reg = 0x11`（17）**，无 `bypass`。
   - `dart-apcie0`（及 `dart-apcie1`）只有 **`bypass-16`** 和 **`bypass-18`**（均为空），SID 17 不在 bypass 列表。
   - `/device-tree/arm-io/apcie/pci-bridge0` 和 `pci-bridge1` 也各有 `apcie-piodma-sid = 0x11`（17）。
   - `apcie0-piodma` 其他属性：`piodma-num-address-bits = 0x2a`（42 位地址）、`piodma-base-address`（3 个 u64，首值为 `0x1cb0000000` 的 PCIe/DMA 地址窗口）、`piodma-max-transfer-size = 0x80`、`piodma-byte-alignment = 0x10`。
2. **`AppleT6020PCIePIODMA` kext**：
   - 子类继承自 `com.apple.driver.ApplePIODMA` 的 `ApplePIODMA` 类（外部桩解析到 `ApplePIODMA` kext `0xfffffe0009282cd4` 等）。
   - `AppleT6020PCIePIODMA::start`（`0xfffffe000977c484`）读取 DT 属性 `"dart-bar"`（`0x977cc0c` 引用，`0x977cc60..0x977cc64` 把 `OSData` 首 u32 存入 `[this + 0x174]`，作为 PCIe 侧 BAR 索引/窗口配置），并映射 `_offloadEngineRegisters` 等 MMIO 寄存器。
3. **基类 `ApplePIODMA`**：
   - `ApplePIODMA::start`（`0xfffffe0009282dac`）在 `0x92833f0..0x92833f8` 调桩 `0x9287148`（解析到 kernel `0xfffffe000b39ea48`：`mov w1, #0; b 0xb39ea54`，即上面已证实的读 `iommu-parent[0]` 获取 mapper 的函数），结果存入 **`[this + 0xc0]`（`IOMapper*`）**（`0x92833f8: str x0, [x19, #0xc0]`）。
   - `ApplePIODMARequest`（`vtab = 0xfffffe000813db48`）的 **`initWithMapper`**（vtable `+0xf0`，函数体 `0xfffffe00092856f0`）在 `0x9285798..0x9285834` 连续 4 次调用桩 `0x92870c8`（解析到 **`IODMACommand::withSpecification` = `0xfffffe000b39c9fc`**），每次都把 mapper 参数（`x22`）放进 `x6` 传给 `IODMACommand`，创建 4 个绑定该 mapper 的 `IODMACommand`（存于 request `+0x40`/`+0x48`/`+0x20`/`+0x28`）。
   - 映射执行时（`ApplePIODMARequest::fn_0x78` `0xfffffe0009285c70`）对 `IODMACommand` 调 vtable `+0x88`（绑定/准备 `IOMemoryDescriptor`）和 vtable `+0xb8`（生成映射后的 IOVM segment 列表），然后把得到的 **DART DMA 地址** 写入 PIODMA 卸载引擎/FIFO（`hostToDevice`/`deviceToHost` 请求方向，字符串 `0xfffffe0007796f7f` / `0x7796fd2`）。
   - 即：PCIe 设备发起的 TLP DMA 读写其地址经过 `dart-apcie0` **SID 17 的 DART 页表翻译**（`IOMapper` -> `IODARTMapper` -> `AppleT8110DART` -> SPTM `map`）。所以也不能借 `AppleT6020PCIePIODMA` 绕过 `type=20` 页的 DART 映射限制。

---

## 4. SPTM 是否允许绕过硬件 DART 页表检查（SPTM 只管软件映射检查还是有硬件保护）？

**结论：SPTM 既做软件/元数据级映射权限检查（FTE type、IOMMU 归属、IO range restriction、PAPT 映射登记、DVA 范围、SID 模式），又是 DART 硬件页表、TTBR、SID_CONFIG 和锁/TLB 寄存器的实际编程者；硬件层面 DART 页表遍历由 bypass 位/translation_enable 位直接控制。SPTM 不允许通过软件接口把 `type=20` 页映射进普通 DART 页表，也不允许把普通 SID 变成 bypass 或在 bypass SID 上建映射。**

### 4.1 SPTM 直接控制硬件页表与寄存器

- DART 页表页本身的 FTE 类型必须是 **`XNU_IOMMU`（type = 24 = `0x18`）**，而不是 CPU 页表类型：
  - SPTM 页类型名字表（`__TEXT` fileoff `0xb9ec` 起顺序为 `SPTM_UNTYPED`(0) ... `XNU_DEFAULT`(11), `XNU_RO`(12), `XNU_RO_DBG_RW`(13), `XNU_USER_EXEC`(14), ... `XNU_PAGE_TABLE`(**20**), ... `XNU_IOMMU`(**24**)）及对应的 u32 字符串偏移表（`__DATA_CONST` fileoff `0x1a6b8` 起，index 20 = `XNU_PAGE_TABLE`、index 24 = `XNU_IOMMU`）确认：**`type=20` = `XNU_PAGE_TABLE`**（普通 CPU 用户态页表页）。
  - `t8110dart_retype_in`（SPTM VA `0xfffffff0270d9bb8`）在 `0xfffffff0270d9bd4` 执行 `cmp w1, #0x18; b.ne #0xfffffff0270d9ce0`——DART 页表 retype 目标类型必须是 `0x18`（`XNU_IOMMU`）。SPTM 字符串还有 `"retyping from XNU_IOMMU but not to XNU_DEFAULT %s"`（fileoff `0x1ac9`）与 `"new type not XNU_IOMMU"`（fileoff `0x1a8d`），保证 DART 页表页只处于 `XNU_IOMMU`（或 `XNU_DEFAULT`）状态，不会以 `XNU_PAGE_TABLE` 身份被当作页表。
  - `sptm_t8110dart_map_table`（`map_table` 错误串引用区 `0xfffffff0270d5f..0x65`）/`sptm_t8110dart_map`（`0xfffffff0270d6e30`..`0x7ecc`）负责把 PTE 写进这些 `XNU_IOMMU` 页表并更新 `tte->raw`/`pte->raw` 影子与 TLB 维护（`t8110dart_walk_tables` `0xfffffff0270d6610`、`t8110dart_invalidate_tlb_by_dva` 等）。普通 XNU 只能经 SPTM 接口映射，不能直接改 DART 页表而绕过 SPTM。

### 4.2 SPTM 对目标物理页 `FTE type` 与映射权限的检查（`type=20` 映射不进普通 DART）

在 `sptm_t8110dart_map`（`0xfffffff0270d6e30`）中：
- 校验 DART ID、SID（`validate_t8110dart_sid`）、电源状态（`power_state`）、DVA 上界（`lsr x8, dva, #0x2a` 要求 42 位以内）、`nbytes`/DVA 页对齐及 `vm_base`/`vm_limit`（`sid_cfg+0x10`/`+0x18`，见 `0xfffffff0270d6f64..0x6fc4`）。
- 用 `t8110dart_walk_tables`（`0x7054`）找到目标页表项；随后对每个目标物理页 `pa`（`x27`）调用：
  - `iommu_frame_acquire_type(pa, 0x46)`（`0xfffffff0270d708c` 和循环内 `0xfffffff0270d7418`，`w1 = 0x46` 为任意类型 acquire 标志）
  - `iommu_register_mapping(pa, mapping_type)`（`0xfffffff0270d7100`）
- 这两个通用 IOMMU 函数（在 `sptm_iommus.c` 中编译进 SPTM）按 `fte->type`（FTE 结构字节偏移 `+2`，16 字节/项）查 **类型属性表 `type_ops`**（VA `0xfffffff02709e240`，每项 `0x90` = 144 字节）：
  - 表项 **`+0x28` 是 64 位 `allowed_iommu_mask`**，`+0x30` 是允许映射权限/类别字节。
  - 实测表内容（Python 直接读 SPTM 二进制）：
    | type | 名称 | `+0x28` allowed_iommu_mask | `+0x30` |
    |---|---|---|---|
    | 11 | `XNU_DEFAULT` | `0xffffffffffffffff` | 2 |
    | 24 | `XNU_IOMMU` | `0x0`（走单独 `iommu_id` 归属校验分支） | 0 |
    | **20** | **`XNU_PAGE_TABLE`** | **`0x0`** | **0** |
    | 26 | `XNU_IO` | `0xffffffffffffffff` | 2 |
  - `iommu_frame_acquire_type`（`0xfffffff0270f02d4`）在 `0xfffffff0270f03c4..0xf03dc` 检查 `mask >> (current_iommu - 1)` 的 bit0；对 `XNU_PAGE_TABLE`（mask=0）必然不通过（`XNU_IOMMU` type 24 在 `0xf032c` 单独校验 `fte->iommu_page.iommu_id` 后直接返回，用于页表帧），失败跳到 `0xfffffff0270f04a4` 报 **`w0 = 0x46`**（`0xf04e8: mov w0, #0x46; bl 0xfffffff02710511c`），general violation 表（VA `0xfffffff02701e8d8`）第 `0x46` 项字符串为 **`VIOLATION_FRAME_TYPE`**，日志打印 `fte->type(XNU_PAGE_TABLE)` 与 `iommu_id`。
  - `iommu_register_mapping`（`0xfffffff0270f0b48`）在 `0xfffffff0270f0bf8..0xf0c08` 再次检查 `allowed_iommu_mask` 及 `byte[+0x30] >= mapping_type`（`type 20` 的 `byte[+0x30] = 0`），失败跳 `0xfffffff0270f0cdc`，在 `0xfffffff0270f0d30` 传 **`w0 = 0x2a`** 报 **`VIOLATION_ILLEGAL_MAPPING_TYPE`**（格式串 `"paddr(...), fte(%p), fte->type(%s), current_iommu(%u), allowed_permissions(%u), mapping_type(%u)"`）。
  - 关于提示中提到的 `VIOLATION_T8110_DART_INVALID_FTE_TYPE`：它位于 T8110 DART 违规字符串偏移表（表 VA `0xfffffff02701f300` = fileoff `0x1b300`，每项 8 字节 `{u32 str_off, u32 flag}`；该串在 index 16 / `0x10`，fileoff `0x6f1a`）。对 SPTM 全部 `bl`/`b` 到违规上报函数 `0xfffffff02710511c` 的 `w0` 常量做逆向跟踪后，该表 40 项中 `index 16` 在此 build 中**没有直接以 `0x06000010` 发出的代码点**（枚举表来自公共头文件，存在未用项）；实际拦截 `type=20` 叶页映射的就是上述通用层 `VIOLATION_FRAME_TYPE` 与 `VIOLATION_ILLEGAL_MAPPING_TYPE`（以及 `map` 自身的 `INVALID_PTE_REMAP` `0x6000013`、`INVALID_MAPPING` `0x6000023`）。
  - 另外 `map` 内联了 `dart_check_restrictions`（字符串 `0x7e3c`），对 IO range 目标页检查 IOMMU restriction（`iommu_get_restriction`），不符时报 **`VIOLATION_IOMMU_RESTRICTED_IO_RANGE`**（general code `0x3d`，`0xfffffff0270d7ec4`）。PAPT / IOMMU frame 引用计数和 mapping 登记也由 `iommu_register_mapping` 等维护。

### 4.3 SPTM 拒绝把 bypass 当普通映射后门

- **在 bypass SID 上 `map` / `map_table` 被拒绝**：
  - `sptm_t8110dart_map` `0xfffffff0270d6ef0..0x6ef4`：
    ```
    ldrb w9, [x8, #0x20]   ; sid_cfg->flags
    tbz  w9, #0, #0xfffffff0270d7b30 ; translation_enable(bit0)==0（bypass 必为 0）则拒绝
    ```
    `0x7b30..0x7b7c` 处指令为 `mov w9, #0x23; movk w9, #0x600, lsl #16` 后于 `0x7b74: orr w0, w9, #4` 得到 **`0x06000027`**，再调违规上报函数 `0xfffffff02710511c`；按违规表解码 `index 0x27 = 39` = **`VIOLATION_T8110_DART_SID_TRANSLATION_DISABLED`**。
  - `sptm_t8110dart_map_table` 同样有 `SID_TRANSLATION_DISABLED` 违规点（如 `0xfffffff0270d6384`）。
- **XNU 不能用 SPTM `enable_translation` 把普通 SID 变 bypass 或给 bypass SID 开翻译**：
  - `sptm_t8110dart_enable_translation`（`0xfffffff0270d11b8`）在 `0xfffffff0270d1284..0x1288` 同样检查 `flags` bit0：`tbz w9, #0, #0xfffffff0270d155c` -> `0xfffffff0270d15a0` 算 `w0 = 0x06000016 + 0x11` = **`0x06000027`**（`SID_TRANSLATION_DISABLED`）报违规。
  - `sptm_t8110dart_disable_translation`（`0xfffffff0270d1768`）在 `0xfffffff0270d1838` 要求 `flags` bit0 原本为 1（否则同样违规），其硬件操作是向命令/TLB MMIO 寄存器写 `1`（`0xfffffff0270d1870..0x18d0`，字索引 `0x308 | (sid>>5)`），并不是把 `SID_CONFIG` 改成 bypass 模式。非 bypass SID 被关翻译后 DMA 只会被拦截/报错，不会变成物理地址直通。
- **硬件锁与影子校验（防止绕过 SPTM 直接改 MMIO）**：
  - `t8110dart_write_dart_reg` / `t8110dart_verify_dart_reg` 会检查寄存器锁，字符串 `"DART instance %u: Attempt to modify locked reg at offset %x 0x%08x->0x%08x"`（fileoff `0x86aa`，引用点 `0xfffffff0270d31fc`、`0xfffffff0270d5174`）。
  - `powerup_instance` 对 TTBR 有锁检查，若对已锁定 TTBR 尝试修改直接 panic：`"DART instance %u: Locked register update TTBR[%u] 0x%08x->0x%08x"`（fileoff `0xafdb`，引用点 `0xfffffff0270d48f8..0x48fc`）。
  - `sptm_t8110dart_enable_translation` 在 `0xfffffff0270d1328..0x1340` 读回硬件 `TTBR[sid]` 并与 SPTM `ttbr` 影子逐位比对（不符报错 `"TTBR[%u] 0x%08x does not match shadow 0x%08x"`，字符串 fileoff `0xb7e1`）；另有 `t8110dart_set_ps_wr_dis`（写保护禁用计数，字符串 `PSWRDIS`）与 `dart-clock-protection`。

### 4.4 对攻击路径的最终判断

1. **`type=20`（`XNU_PAGE_TABLE`）页确实无法通过任何 SPTM `map`/`map_table` 接口进入普通 DART 页表**：即便不用 XNU `IODARTMapper` 而直接构造 SPTM T8110 DART `MAP` 调用，SPTM 里的 `iommu_frame_acquire_type` / `iommu_register_mapping` 也会因 `type 20` 的 `allowed_iommu_mask = 0` 抛出 `VIOLATION_FRAME_TYPE` / `VIOLATION_ILLEGAL_MAPPING_TYPE`（SPTM 违规默认 panic）。常规 DART PTE 映射这条物理出路在 `type=20` 状态下是封死的。
2. **Bypass SID 是硬件层面的物理直通，不依赖也不受 DART 页表/PTE 限制**：`SID_CONFIG` 在启动时已由 SPTM 设为 `bypass=1, translation_enable=0`，full bypass 下 `TTBR=0` 而 DMA 地址直接作为物理地址使用。SPTM 在运行期**不允许**把普通 SID 改成 bypass、不允许在 bypass SID 上 map，但这并不妨碍**已经存在的硬件 bypass SID（如 `dart-ane` SID 10/13）本身绕过 DART 页表读写物理内存**。
3. **真正的瓶颈转移到"谁能以该 bypass SID 发起 DMA"**：
   - 普通 IOKit `IODMACommand`/`IODARTMapper` 拿不到 `dart-ane` SID 10/13 的 mapper（无 `mapper-*` 节点），而且 map 也会被 kext/SPTM 拒绝。
   - 普通 ANE 用户态模型执行用的是 `mapper-ane`（SID 0，非 bypass，页表翻译受 SPTM 控制）。
   - 所以若要走 SID 10/13 直通写物理页，必须从 **ANE 固件/硬件内部通道**（或已能以这些硬连线 SID 发出总线事务的主设备侧）入手，让总线事务带上 SID=10/13 和目标物理地址，而不是试图用软件 DART map 接口去驱动它们。同理，`AppleT6020PCIePIODMA`（SID 17）也不能用于直通。
