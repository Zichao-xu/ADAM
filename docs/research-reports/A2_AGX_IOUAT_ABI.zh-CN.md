# A2 AGX / IOUAT / IOGPU ABI 逆向报告（T8150 D23AP 27.0）

## 1. `0xfffffe000adc8d88`（命令 `0xbee0`–`0xbee7`）的真实身份（已确认）

- 该函数位于 **`com.apple.kernel`（XNU）`__TEXT_EXEC`**，不是 AGX kext，也不是普通 IOUAT UserClient 的 selector，而是 **UAT pmap 后端 vtable 的 `iommu_ioctl` 虚方法**（由 `pmap.c` 的 `pmap_iommu_ioctl_internal` 分发）。
- **vtable 位置**：`0xfffffe0007e82180`（名字字符串指针 `"uat"` 在 `0xfffffe0007e82180`，此表不是 OSObject C++ vtable，而是 XNU 内部 `pmap_iommu` / DART 描述符函数表，表项带 PAC `0x8010...`）：
  - `+0x38`（slot 7）= `0xfffffe000adc8d88`（`iommu_ioctl`）
  - 同一 struct 由 `0xfffffe000adc8d78` 返回；在 `0xfffffe000adcad70/ada0/add0` 被写入 UAT 全局状态 `0xfffffe000b8a0290` 区域。
  - 初始化字符串：`"UAT SHARED_MODE_TTBR1"`（`0xfffffe00070685a5`）与 `"UAT PRIVATE_MODE_GFX_FW_SHARED_L2"`（`0xfffffe00070685bb`）。
- **上层调用链（已闭环）**：
  1. XNU wrapper `pmap_iommu_ioctl` = `0xfffffe000ada3dc0`（检查 `in_data`/`out_data` 不 wrap，否则报 `pmap.c:0x3a34` `pmap_iommu_ioctl_internal`），随后 `ldr x16, [vtable, #0x48]` 调用描述符的 `iommu_ioctl` 槽位（注意区分：`0xadc8d88` 在描述符表 `0x7e82180` 中的直接槽偏移是 **`+0x38`**；wrapper 里 `ldr x16, [x?, #0x48]` 的 `#0x48` 是包装对象内指向该描述符/子表指针字段或另一层虚表槽，并非描述符表本身的槽号，最终分发目标即为 `0x7e82180+0x38` 的 `0xadc8d88`）。
  2. 内核调用方（共 4 处直接 BL 到 `0xada3dc0`，全部在 `com.apple.kernel` 的 **IOUAT** 实现中，`0xb423xxx`–`0xb426xxx`，日志字符串明确写 `"IOUAT %s:%d: *** IOUAT object %p ..."`）：
     - `0xfffffe000b423e04`：cmd **`0xbee5`**（in 8B, out 8B）→ 查页表映射统计
     - `0xfffffe000b423f7c`：cmd **`0xbee7`**（in 4B, out 8B）→ 按 index/ctx 读映射标志/统计
     - `0xfffffe000b424114`：cmd **`0xbee4`**（in 16B, out 1B）→ 检查窗口/属性位
     - `0xfffffe000b4260b8`：**`IOUAT::prepareFWUnmap`**（函数入口 `0xfffffe000b425fe0`，日志字符串 `"IOUAT object %p prepareFWUnmap entry virt:%010llX length: 0x%llX"` 在 `0x70cae3b`）：**发 cmd `0xbee6`**（in 16B `{u64 virt, u32 length/pagecnt...}`, out 1B `bool`）。
  3. **AGX 侧的调用入口**（关键闭环）：
     - `AGXSecureGart::unmapFromThisGart`（`0xfffffe000857d6f0`）在 `0x857d8f8` 调 `0x85a0c2c` → GOT `0x7f390a8` → `0xfffffe000b425fe0` = **`IOUAT::prepareFWUnmap` wrapper**！
     - 另一个 GOT 槽 `0x7f390a0` → `0xfffffe000b424554`（IOUAT 另一方法），`0x7f390d8` → `0xfffffe000b425bc8`（`IOUAT::unmap` wrapper，发 `0xbee6`/`0xbee4` 走普通 unmap，日志 `"IOUAT object %p unmap virt..."`）。

## 2. `prepareFWUnmap` 特殊窗口的精确条件（修正/补充 SHARED_DEVICE_FACTS）

`AGXSecureGart::unmapFromThisGart(this=AGXSecureGart* x19, map=AGXSecureMemoryMap* x21)`（`0x857d6f0`）：

- `x20 = [ [map + 0x18] + 0x78 ]`：map 的 GPU VA（`vaddr`）。`blraa [vtable+0x98]`（`0x857d7a4`）返回值也写 `x20`（map 起始 VA）。
- 前置条件：
  - `this->field_0x230`（GART context ID，`[x19+0x230]`，`-1` 表示共享/default）：若非 -1，在 GART bitmap 置位；`w28 = ctxID`（若 -1 则 `w28 = 0x40`）。
  - `[x19 + 0x10]`（所属 AGXAccelerator / device）`+ 0x13*0x1000 + 0x460` 处的 32-bit 字段 **必须 == 0**（`0x857d86c–0x857d87c`，非零则 assert panic `agxk_secure_mmu.cpp:0x432`，注意原 SHARED_DEVICE_FACTS 把偏移记为 `0x13460`，实际是 `[x19+0x10] + 0x13460`，即 AGXAccelerator+0x13460）。
- **窗口与标志判断**（`0x857d888–0x857d8c4`）：
  - `map->byte_0x58`（`[x21+0x58]`）**`& 8 == 0`**（bit3 = 0；该 bit3 很可能是 "no FW unmap / keep mapped / special" 或相反，总之 bit3=1 会跳过 prepareFWUnmap）。
  - **VA 窗口是区间长度检查，不完全是绝对区间判断**（`0x857d890–0x857d8bc`）：
    - `x9 = x20 + 0x3de7ac00000`（= `0x3de_7ac0_0000`? 实为 `movk x9,#0x3de,lsl#32` + `0x7ac00000` = `0x3DE7AC00000`）
    - 检查 `x20 >= 0xFFFFFC20C0000000`（`mov x10, #-0x40000000; movk x10, #0xfc20, lsl#32` = `0xFFFFFC20C0000000`）
    - `ccmp x9, #...` + `x20 <= 0xFFFFFC217FFFFFFF`（`mov x8, #-0x80000001; movk x8,#0xfc21,lsl#32` = `0xFFFFFF7FC1...` 实际计算为 `0xFFFFFC217FFFFFFF`）
    - 实际窗口大小 = `0xFFFFFC217FFFFFFF - 0xFFFFFC20C0000000 + 1 = 0xC0000000`（**3 GB**，对应 43 位 UAT 地址空间顶部区域）。
  - 满足后：`prepareFWUnmap` 返回 true（`tbz w0,#0` 为 false 则退回 `0x857d990` 普通 unmap）→ 调 `[x8+0x550]` 对象（firmware/queue）的 vtable `+0x230` 和 `+0x240` 方法（GPU FW 通知/提交 unmap 命令）。
  - `0x857d990` 之后：普通 unmap 分支用 `OSDynamicCast`（`bl 0x85a057c`）判断 `map` 的 `+0x18` 成员类型；`map->byte_0x59`（`[x21+0x59]`）是 shift 位（`1 << byte_59 & 0x5f80` 判断页大小类型）。

## 3. IOGPUDeviceUserClient 选择子 ABI（Table A/B 对沙盒均开放）

UserClient 类为 **`IOGPUDeviceUserClient`**（字符串 `0xfffffe0007997920`），内部持有 `IOGPUDevice*` 在 `[this+0x120]`。
`IOExternalMethodArguments*`（x2）关键字段偏移（XNU 标准 64-bit）：
- `+0x20` = `scalarInput` (u64*)，`+0x28` = `scalarInputCount`
- `+0x30` = `structureInput` (ptr)，`+0x38` = `structureInputSize`
- `+0x40` = `structureInputDescriptor` (IOMemoryDescriptor*)
- `+0x48` = `scalarOutput` (u64*)，`+0x50` = `scalarOutputCount`
- `+0x58` = `structureOutput` (ptr)，`+0x60` = `structureOutputSize` 指针（或 structureOutputDescriptor 区域，依版本；见各 fn 具体读取）

已核实选择子（sIn/stIn/sOut/stOut 来自 `tables_raw.json`）：
- **sel 6** `fn=0xfffffe000a07bfd4` = **`IOGPUDeviceUserClient::s_new_command_queue`**
  - `sIn=0, stIn=-1 (variable), sOut=0, stOut=16`
  - 检查 `structureInputSize >= 0x408 && <= device->maxCommandQueueArgsSize ([dev+0x270])`（默认 expected `0x408` = 1032 B）。
  - 调用 device/queue vtable `+0x698` 创建 queue，`+0xd8` init，加入 namespace 后输出 16B 到 `structureOutput`（`[x22]` 写入 `{u64 queue_id, u64 queue->field_0x550}`）。
- **sel 7** `fn=0xfffffe000a07c2d8` = **`IOGPUDeviceUserClient::s_delete_command_queue`**
  - `sIn=1, stIn=0, sOut=0, stOut=0`：取 `scalarInput[0]`（低 32 位 queue ID），在 `[this->device+0x88]` namespace 查 queue，找到后 release（`0xa0aaf08`）并 `0xa07b998(this, -1)`。找不到返回 `0xe00002c2`（kIOReturnBadArgument）。
- **sel 8** `fn=0xfffffe000a07c36c` = **`IOGPUDeviceUserClient::s_new_resource`**
  - `sIn=0, stIn=-1, sOut=0, stOut=-1`
  - 输入：`structureInput`（若非空来自 structureInputDescriptor 映射地址，见 `0xa07c3a0`），`structureInputSize`（`[x22+0x38]`）必须 **`>= 0x58`（88 B）**，`structureOutput`（`[x22+0x58]`）必须非空。
  - 调 `IOGPUDevice::new_resource(IOGPUNewResourceArgs *args, IOGPUNewResourceReturnData *ret, IOByteCount size, uint32_t *...)`（`0xfffffe000a09b210`），包装在 `0xa07ec24`（加锁）。
- **sel 9** `fn=0xfffffe000a07c4f4` = **`IOGPUDevice::delete_resource`（按 resource ID 销毁）**
  - `sIn=1, stIn=0, sOut=0, stOut=0`：`x0 = [this+0x120]`（IOGPUDevice*），`w1 = [scalarInput][0]`（resource ID，u32），尾调 `0xfffffe000a09a184`（查 `[device+0x10]` namespace 中 resource 并调 vtable `+0xb0` 删除）。
- **sel 25** `fn=0xfffffe000a07c6fc` = **`IOGPUDeviceUserClient::s_submit_command_buffers`**（不是 setPurgeableState！）
  - `sIn=4, stIn=-1, sOut=1, stOut=0`
  - 检查 `structureInputSize == 4` 时才用纯标量路径；`scalarInput[2]` 与 `scalarInput[3]`（`ldp x25, x24, [x8,#0x10]`，其中 `x8=[x21+0x20]` 即 scalarInput 指针）相乘不得溢出且等于 `structureOutputSize` 相关值（`cmp x0, x9`）。主要用于 command buffer 提交。
- **sel 26** `fn=0xfffffe000a07c98c` = **resource 状态/purgeable 设置**（调 `0xa0ab9c0`）
  - `sIn=1, stIn=12, sOut=1, stOut=0`
  - `w1 = scalarInput[0]`（resource ID，经 `0xa09a5d8` 查 `[device+0x88]` namespace 得 IOGPUResource*），`x21 = structureInput`（12B，`ldp w1,w2,[x21]` 传 state 和 options 到 `0xa0ab9c0`），`scalarOutput[0]` 写回一个 u32（初值 3）。内部 `0xa0ab9c0` 修改 resource `+0x444/+0x448` 字段（purgeable state / volatile state 切换并触发 `0xa0ab620` 回收！**这是用户态制造“资源回收/unmap”的重要原语**）。

## 4. `IOGPUNewResourceArgs` 字段布局（sel 8，`IOGPUDevice::new_resource` 0xa09b210 实测）

`x23 = args`（至少 0x58 字节）：
- `+0x00` u32 **type**：判断 `w8 & 0xf`（子类型/缓存模式相关）；具体值：
  - `0x00`–`0x0f`（低4位为0）：普通 buffer/heap 路径（`0xa09b2f8` 检查 wire 内存上限 `args+0x48` 大小）
  - `0x40`：分支 `0xa09b4fc`（heap / IOSurface 相关）
  - `0x80`：分支 `0xa09b40c`（需 `w27 != 0`，即 parent resource ID 非 0 → **suballocation 子分配**）
  - `0x82`：分支 `0xa09b288` / `0xa09b548`：**IOSurface** 路径！`args+0x38` = IOSurface ID，`args+0x3c` = plane index（与 IOSurface plane 数比较，`%s invalid plane %d in IOSurface with %d planes`）。
- `+0x15` u8 flags 位域：bit3（`0x08`）= **suballocation flag**（若置位则 `args+0x50` u32 = parent resource ID 必须非零，否则报 `suballocation flag is set without parent resource id`）。
- `+0x18` u64：用于 type 0x80 路径（heap/resource 关联）
- `+0x20` u64 与 `+0x28` u64：成对读取 `ldp x8, x9, [x23,#0x20]`（`x9` 在 `0x3e0` 存入 `sp+0x30` 作为大小/对齐相关；`+0x48` 明确是大尺寸 length，参与 wire 限制检查）
- `+0x30` u32 与 `+0x34` u32：`ldp w8, w28, [x23,#0x30]`，`w8` 若为 0/1 则归一为 1（`csinc w26, w8, wzr, hi` → cache_mode / cpu cache mode，后面 `0xa09b434+` 检查 `cache_mode 0x%x` 合法性）
- `+0x38` u32：IOSurface ID（type 0x82 时）
- `+0x3c` u32：IOSurface plane（type 0x82 时）
- `+0x40` u64、`+0x48` u64（length/alloc size）、`+0x50` u32（parent resource ID / options）

（后续继续补充 VA 窗口归属、byte88 bit3 含义、recipe 与 selectors_t8150.json。）

## 5. GART VA 区域表与 byte88/byte89（region 9 = prepareFWUnmap 特殊窗口）

GART VA 区域表位于 `0xfffffe0007126d68`（每项 32 字节：`u64 base, u64 size, u32 field_10, u32 field_14, u8 b16...`），由 `AGXMemoryMap` 初始化函数 `0x857d098` 中的 `map->byte_0x59`（byte89）索引（引用点 `0x857d068` 等）：

| region idx (byte89) | base | size | 说明 |
|---|---|---|---|
| 1 | `0x1000000000` | `0x5c00000000` | 低区 GART 窗口（371 GB） |
| 5 | `0x10000000000` | `0x20000000000` | **默认区域**（byte89=0 时缺省改为 5） |
| 6 | `0x7200000000` | `0x2000000000` | 128 GB |
| 13 | `0x7000000000` | `0x200000000` | 8 GB |
| 7 | `0xFFFFFC1FFFE00000` | `0x200000` | 顶部小窗口（2 MB） |
| 8 | `0xFFFFFC2000000000` | `0xC0000000` | 3 GB（紧邻特殊窗口下方，byte88 高位区） |
| **9** | **`0xFFFFFC20C0000000`** | **`0xC0000000`** | **正好等于 prepareFWUnmap 特殊窗口 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]`（3 GB）！** |
| 10 | `0xFFFFFC2180000000` | `0x1400000` | 20 MB |
| 11 | `0xFFFFFC2181400000` | `0x4000000` | 64 MB |
| 12 | `0xFFFFFC2185400000` | `0x4000000` | 64 MB（上界正好对应窗口检查常数 `0x3DE7AC00000` 的补码边界 `2^64 - 0x3DE7AC00000 = 0xFFFFFC2185400000`） |

`AGXMemoryMap` 初始化（`0x857d098`）中 options（64-bit `x22`）到 `map` 字段的编码规则：
- `map->byte_0x59`（region 索引）= `ubfx(x22, #32, #4)`（options bits 32..35）；若为 0 则默认 5。若 `(options & 0x1ff8000000000) == 0x8000000000` 且 region 在 1..5，经表 `0x7126d53`（`[1,2,3,4,5]`）重映射。
- `map->byte_0x58`（即 byte88）由 options 高位拼装：
  - bit0 (`0x01`) ← options bit36 (`1ULL<<36`)
  - bit1 (`0x02`) ← options bit37 (`2ULL<<36`)
  - **bit3 (`0x08`) ← options bit40 (`1ULL<<40`)**（`0x857d0xx` 处 `(options >> 0x25) & 8`）
  - bit5 (`0x20`) ← options bit41 (`1ULL<<41`)
- **额外强制置 byte58 bit3=1 的条件**（`0x857d15c..0x857d1a8`）：`OSDynamicCast([map+0x18] 内存描述符, meta_0xb901f28)` 命中，且其关联对象 vtable `+0xa8` 方法返回 **`2`** 时，执行 `orr w8, w8, #8`。
- **结论**：要进入 `0x857d8c8`（`prepareFWUnmap`）必须同时满足：
  1. GPU VA 落在 region 9 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]`；
  2. `byte88 & 8 == 0`，即 **options bit40 = 0** 且内存描述符未触发上述 `+0xa8 == 2` 强制置位；
  3. `[[GART+0x10] + 0x13460] == 0`（加速器内部模式字，非零会在 `agxk_secure_mmu.cpp:0x432` 触发 assert panic）；
  4. `IOUAT::prepareFWUnmap`（`0xb425fe0`）返回 bit0=1（true），否则回退普通 unmap。
- 映射侧也存在对称调用：`0x857eddc..0x857ee2c` 在同一 VA 窗口内对已存在映射做覆盖/重映射时同样调用 `0x85a0c2c`（`IOUAT::prepareFWUnmap`）。
- **更正与精确区分（两个不同函数）**：
  - `0xfffffe0008514984`（GART 虚表偏移 `+0x188`，PAC discr `0x968e`，调用点 `0x84e53bc`）**返回的是 `IOMemoryMap*` 对象指针，不是 options 整数**。参数 `(x0=this(含[0x2a0] accelerator), x1=内存描述符, w2=region编号, w3=bool)`；`w2==0` 或 `0xd` assert；`w2==9` 时 options 基值为 **`0x20900000000`**（region 9 + **options bit41 `0x200000000`**），否则 `(w2&0xf)<<32`；再 OR `0x85`（w3==0）或 `0x100000085`（w3!=0），随后调 `x1` vtable `+0x90` 创建 map 并返回。对 region 9 附加的是 **bit41（映射到 `map->byte_0x58` bit5 `0x20`）**，**不是 bit40**，因此不会直接把 byte88 bit3 置 1。该调用点位于操作 `[GART+0x10]+0x550`（firmware 接口对象）的路径中。
  - `0xfffffe0008579df0` 才是返回 `uint64_t` 的 `AGXMemoryMap::encodeMappingOptions(uint32_t, bool, uint64_t)`（签名字符串 `0x713516c`）：根据描述符类型字节 `+0x10`（如 `0x80`/`0x82`）、`+0xb1` 标志和 VA 区间选择 region 编码（region 5=`0x500000000` 默认区、region 7 起自 `0xFFFFFC1FFFE00000`、region 8=`0x800000000` 对应 `0xFFFFFC2000000000..<0xFFFFFC20C0000000`、**`0x20900000000`（region 9+bit41）对应 `0xFFFFFC20C0000000..<0xFFFFFC2180000000`**、region 10=`0xa00000000`、region 11=`0xb00000000`）并 OR 低位保护位。
- 上述证据共同提示 **region 9 属于 GPU firmware / 驱动内部共享或上下文交接映射**，而非普通用户 `MTLBuffer` 默认区（普通 buffer 默认区为 region 5 `0x10000000000...`）。


## 6. AGXSecureGart vtable（vptr = `0xfffffe0007f29090`）、IOUAT map/unmap 槽位补充

- 对象 vptr 安装于构造函数 `0x8551b20..0x8551b34`（`0x7f29080 + 0x10`）。关键虚表偏移：
  - `+0x110` = `0x857fc48`（map 包装：读 `map->byte_0x59` 并检查锁掩码 **`0x5f80`**，对应 region 位 **[7,8,9,10,11,12,14]**；byte59==0xe 特殊跳过，否则调 `0x8565388` 分配 GPU VA；命中 `0x5f80` 位时额外持有 GART 全局锁 `[[this+0x10]+0x13468/+0x13470]`）
  - `+0x120` = `0x85650a8`（reserve 指定 region 区间：w1=region，非 0 非 0xd）
  - `+0x158` = `0x857f014`（6 参 `mapWithAddress` 类，内部 `0x857f22c` 调 stub `0x85a0c7c` → GOT `0x7f390d0` → **`IOUAT` map `0xb425688`**）
  - `+0x160` = `0x857ebe8`（`unmapWithAddress` 相关，字符串引用点 `0x857efec`）
  - `+0x190` = `0x857eb48`、`+0x198` = `0x857ea94`、`+0x1c8` = `0x857e800`（向两个非空出参写 **`base=0x1000000000, size=0x5c00000000`（region 1 区间）**）
  - `+0x200` = **`0x857e738` = `AGXSecureGart::createRestrictedRangeMapping`**（字符串 `0x713574c` 引用点 `0x857e7d8` 为其内部 assert 分支；先查 `[[this+0x10]+0x13460]==0`，加锁后调 `0x85a08fc` → GOT `0x7f38f10` → `0xb3a3390` 创建受限 `IOMemoryMap`）
  - `+0x208` = `0x857e694`、`+0x210` = `0x857e5f8`、`+0x218` = `0x857ddf0`（调用 `mapInThisGart` 实体 `0x857e088`）
- IOUAT 其他 GOT/函数：普通 `IOUAT::unmap` = `0xb425bc8`（GOT `0x7f390d8`，stub `0x85a0c8c`，BL 点 `0x857d9e8/0x857dab8/0x857db74/0x857dc10/0x857eee4`）；IOUAT map `0xb425688` 另有 BL 点 `0x857e298/0x857e3d4/0x857e4d0/0x857e580`。

## 7. `IOGPUNewResourceArgs` / ReturnData 精确补充（`IOGPUDevice::new_resource` `0xa09b210`）

- `args`（输入 stIn，至少 `0x58` = 88B）：
  - `+0x00` u32 `type`：`0` 普通 buffer（suballoc 由 `+0x15` bit3 决定）；`3` → `0xa088dd0`；`0x40` → `0xa0890dc`（heap 类资源，额外把 `[res+0x90]` vtable `+0x78` 写入 `ret+0x18`）；`0x80` → suballoc/heap 子分配（`args+0x50` parent ID 必须非零，按 `args+0x16` bit5 选调 `0xa0888c0`/`0xa0875c4`）；`0x82` → IOSurface（`0xa088544`，`+0x38` IOSurfaceID、`+0x3c` plane、`+0x40` 低 32 位参数）。
  - `+0x04` u32：type 0 普通路径做 `(w24 ror 8) < 0xa` 检查（保守置 0 即通过）。
  - `+0x14` u32 位域：bit13 在 type 0 非 suballoc 分支影响 options 取 `0x763` 还是 `0x10063`（device `[0x230]` bit5 决定缺省基值 `0x763`/`0x10063`）；`ldrb [args+0x14]` bit6 参与 `ret+0x20` bit0。
  - `+0x15` u8 flags：bit3（`0x08`）= suballocation（置位则 `+0x50` parent ID 须非零）。
  - `+0x16` u8 flags：bit0=映射后额外校验 backing IOMemoryDescriptor（失败即销毁资源），bit1=额外调用 `[res+0x20]` 处理，bit5=type 0x80 分配器选择。**保守建议全部置 0**。
  - `+0x18/+0x20/+0x28` u64、`+0x30` u32 cache_mode（`<=1` 归一为 1）、`+0x34` u32（写入 `ret+0` 高 32 位）、`+0x48` u64 length、`+0x50` u32 parent resource ID。
  - 内部 map 触发：`[res vt+0x88]` 初始化后调 `[res vt+0x90]` 返回 flags `w1`，**`w1` bit2 置位**（`tbz w1,#2`）才调 `[res vt+0xc0]` 执行 GPU map（实体参考 `IOGPUResource::map` `0xa08a060` / `mapAtAddressLength` `0xa089f14`，写 `[res+0x20]`）。
- `ret`（stOut，建议分配 ≥ 96B 缓冲并按内核实际返回长度读取）：已确认写入 `+0x00` u64（`resource_id | ([args+0x34]<<32)` 或未映射成功时 0）、`+0x08/+0x10`、`+0x18`、`+0x20` u32 flags、**`+0x24` u32 resource_id**（权威 namespace ID）、`+0x28/+0x30/+0x38/+0x48/+0x50`、条件 `+0x58`。用户态提取 resource_id 优先读 `ret+0x24`，回退 `ret+0` 低 32 位并用 sel 9 验证。

## 8. `gpu_driver_recipe.mm` 交付说明（已本机编译验证为 `.o`）

- 文件路径：`/tmp/sptm_parallel/A2_agx_abi/gpu_driver_recipe.mm`（同目录已用 `xcrun clang++ -x objective-c++ -std=c++17 -fobjc-arc -Wall -c` 编译通过生成 `gpu_driver_recipe.o`；未连接任何设备、未安装/启动 App）。
- 纯 ObjC++（Metal / IOSurface / IOKit / Foundation），无需 root 或私有 entitlement：
  1. `IOServiceMatching("AGXAcceleratorG18P")` 以 `clientType=1` 调 `IOServiceOpen` 请求 `IOGPUDeviceUserClient`，失败时如实打印 kr 并回退到 Metal 设备路径；只读探测 sel `2/3/4/5`（输出缓冲分别 536/8/32/16 B）。
  2. 批量并发 `MTLBuffer`（Shared 4MB / Private 16MB）创建、释放、`MTLHeap`（64MB heap + 2MB/512KB 子分配）分配释放、IOSurface + `MTLTexture`（`newTextureWithDescriptor:iosurface:plane:`）GPU 映射/释放多线程并发 churn，直接对普通 UAT map/unmap 与重映射路径施压。
  3. 可选 raw selector 封装：sel 6/7（1032B 零初始化 stIn、16B stOut 取 `queue_id`）、sel 8/9（88B `IOGPUNewResourceArgs88` 静态断言布局，`type=0`、`+0x04=0`、flags `+0x15/+0x16=0`、`+0x30` cache_mode、`+0x48` length；从 `stOut+0x24` 优先提取 `resource_id` 并用 sel 9 释放）、sel 26（`sIn[0]=rid`、12B `{state, options, 0}`，`size_t` 长度参数的 `IOConnectCallMethod`）。
  4. Metal compute kernel `write_pattern` 向 Shared buffer 写入 `uint32_t` 伪随机标记序列并在 CPU 侧逐字校验（`verifyPatternOnBuffer:count:seed:`），验证并发 map/unmap 期间映射数据一致性。
- **核心结论（用户态能否直接制造 `prepareFWUnmap` 特殊窗口内的 unmap）**：**不能直接制造**。卡点在三层：
  1. **VA 区域层**：region 9 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]` 由固件/驱动内部路径（`GART+0x188` 包装 `0x8514984` 对 `[dev+0x550]` FW 对象调用、`0x8579df0` 顶部区间编码）使用；公开 Metal/IOSurface 分配默认落在 region 5（`0x10000000000..`）等区域，`IOGPUNewResourceArgs` 无已证实字段可直接指定 region 9 且 `bit40=0`。
  2. **映射属性层**：即便 VA 进入 region 9，还要求 `map->byte_0x58 & 8 == 0`（options bit40=0 且描述符关联对象 `vtable+0xa8` 返回值 ≠ 2）、`[[GART+0x10]+0x13460] == 0`（否则 `agxk_secure_mmu.cpp:0x432` assert panic）且 `IOUAT::prepareFWUnmap`（内部走 PPL `UAT_PPL_IOCTL_PREPARE_UNMAP` / XNU `pmap_iommu_ioctl` cmd `0xbee6`）返回 true。
  3. **接口入口层**：`0xfffffe000adc8d88` 是 XNU `pmap_iommu` 后端描述符表 `0x7e82180` 的 `+0x38` 槽 `iommu_ioctl` 实现，没有任何用户态 `IOConnect` selector 或 ioctl 号直接调用它；用户态最多通过大量并发普通 unmap / purgeable 状态切换 / heap 子分配释放间接触发普通 `IOUAT::unmap`（`0xb425bc8`）以及满足内部条件时的映射侧重映射分支（`0x857ee2c` 也调 `prepareFWUnmap`）。
