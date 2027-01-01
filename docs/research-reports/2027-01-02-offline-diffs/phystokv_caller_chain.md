# phystokv / phystokv_reason 离线逆向与调用链审计报告

- **目标版本**：iOS 27 (24A437, iPhone Air T8150, `kernelcache.iphone18,4-24A437.macho`)；对照 iOS 27.3 (24C69, `/tmp/kc273/k273/com.apple.kernel`)。
- **方法**：纯离线只读分析（Python 解析 Mach-O 段与 `LC_FUNCTION_STARTS` (`cmd=0x26`)、capstone ARM64 反汇编、原始指令字 B/BL/ADRP+ADD/ADR 扫描、chained fixup 指针/GOT/PLT stub 解析、`ipsw kernel cpp/syscall/mach/mig` 离线导出交叉定位函数与入口）。所有地址运算均用 Python 64 位整数完成。
- **结论先行**：
  1. 24A437 底层 `phystokv` 精确 VA 为 **`0xfffffe000b47ab4c`**（签名 `(pa=x0, out_kv=x1) -> status`）。它本身**不做 SPTM FTE 页类型检查**，对落在其静态物理段表内的任何 PA 直接返回直接映射内核 VA `base_kv + (pa - base_pa)`。
  2. 24A437 中没有 27.3 的 `phystokv_reason`。底层 `phystokv` 共有 **164 个直接 BL 调用点、0 个尾调用 B、90 个唯一函数**（全部由 `LC_FUNCTION_STARTS` 复核），**全部位于 `com.apple.kernel` 内**，kext 无一直接调用（无 BL、无 GOT/chained 指针引用）。
  3. **未发现**任何从 app 可达入口（syscall、Mach trap/MIG、`IOUserClient` externalMethod、IOSurface、`IOMemoryDescriptor`）把攻击者指定的任意物理页地址 `PA_target`（如 type=20 页表页）送入 `phystokv`，并把所得页**映射为可写用户 VA**或**由内核向 `*phystokv(PA_target)` 写入攻击者数据**的路径。
  4. 挡住该设想的核心原因不是底层 `phystokv` 拒绝 type=20，而是：(a) 所有可达调用点的 `pa` 来源受限（内核自身页表 TTE 中的页表页 PA、`vm_page`/`upl` 的 `pnum<<14`、DART 自有 TTE/TTBR、iBoot Device Tree `/chosen/memory-map` 项、或经 FTE 类型强校验的 Exclaves 描述符），外部输入只能影响 VA/偏移/页索引而非任意物理页帧号；(b) 返回的 `kv` 是**内核直接映射地址**，从不被交给 `pmap_enter` 或映射进用户任务（90 个函数中 0 个直接调用 `pmap_enter` 或 `pmap_enter_options_internal`，0 个直接调用 `IOMemoryDescriptor`/`IOSurface`/`IOUserClient` 虚方法）；(c) 唯一绕过范围保护直接向 `phystokv` 结果写入固定长度值的 `ml_phys_write_data` (`0xadb1218`) 在镜像内**没有可达的外部 PA 调用者**（可达调用者均传固定 MMIO 寄存器地址，另有若干完全无引用的死代码 thunk）。

---

## 1. 24A437 底层 `phystokv` 与相关包装函数的精确地址

24A437 `com.apple.kernel` 段布局（内嵌 macho 起始见 `kcmod.machos['com.apple.kernel']`，段 `fileoff` 为 kernelcache 内绝对偏移）：
`__TEXT_EXEC` `vmaddr=0xfffffe000aba4000`、`fileoff=0x3ba0000`、`filesize=0x8fb3d8`。

### 1.1 底层转换函数 `0xfffffe000b47ab4c`

与 27.3 `0xfffffe000b5155f8` 逐指令同构（仅全局页地址不同）：

- 函数起始：`0xfffffe000b47ab4c`（`LC_FUNCTION_STARTS` 起始，首指令 `bti c`；最后一个 `ret` 在 `0xfffffe000b47aba0`；`LC_FUNCTION_STARTS` 下一符号边界 `0xfffffe000b47abf8` 恰好就是 FTE 类型查询函数 `sptm_get_frame_type`）。
- 关键全局变量（均在 `__DATA_CONST`）：
  - 开关字节：`0xfffffe0007efd2d0`（`0xfffffe000b47ab54` `ldrb w8, [x8, #0x2d0]`；bit0 为 0 时在 `0xfffffe000b47abe0` 返回 `w0=1`）
  - 物理段计数指针（解引用得 `uint32` 个数）：`0xfffffe0007efd2d8`（`0xfffffe000b47ab64` `ldr x8, [x8, #0x2d8]`）
  - 物理段表数组指针：`0xfffffe0007efd2e0`（`0xfffffe000b47ab78` `ldr x10, [x10, #0x2e0]`）
  - 上述全局及后续 FTE 信息（`0x7efd2e8` FTE 起 PA、`0x7efd2f0` FTE 止 PA、`0x7efd310` FTE 表指针等）统一由 `0xfffffe000b4ae908` 从启动传入的 SPTM 信息结构初始化（`ldp` + `str` 序列见 `0xb4ae914`–`0xb4ae960`）。
- 段表记录布局（步长 `0x18` = 24 字节）：`+0x00 base_pa`（64 位）、`+0x08 base_kv`（64 位，代码中预加 `0x10` 到 `x11`，用 `ldur x8, [x11, #-8]` 于 `0xfffffe000b47abc8` 读取）、`+0x10 num_pages`（32 位，左移 14 即段字节数 `num << 14`）。
- 查找循环：`0xfffffe000b47abac`–`0xfffffe000b47abc4`（`base_pa <= pa < base_pa + (num_pages<<14)`）。命中后 `0xfffffe000b47abcc` `adds x8, x8, x12`（`base_kv + (pa-base_pa)`），`0xfffffe000b47abd4` `mov w0, #0`，`0xfffffe000b47abd8` `str x8, [x1]` 写回 KV。
- 返回值：`0` 成功；`1` 开关未启用；`2` `out_kv == NULL`（`0xfffffe000b47ab5c` `cbz x1`）；`4` 未在任何段中找到（`0xfffffe000b47abe8` `mov w0, #4`，包括命中段但 `base_kv + offset == 0` 的边界情况 `b.eq #0x...b47abe8`）。**全程无 FTE 类型、`vm_page` 归属或写权限检查。**

### 1.2 指针返回型包装函数与相关辅助函数

24A437 中除直接内联调用底层函数外，还有以下等价包装/辅助函数：

| VA (24A437) | 性质 | 说明 |
|---|---|---|
| `0xfffffe000adaa994` | `phystokv_kv(pa) -> kv` 包装副本 | 大小 `0x34`（`pacibsp` 开头），`0xfffffe000adaa9ac` BL 调底层，返回 `kv` 或 `NULL`（`csel x0, x8, xzr, eq`）。3 个内部 BL 调用点：`0xfffffe000ace6460`（调用函数 `0xfffffe000ace56cc`，`vm_fault_enter_prepare` 路径）、`0xfffffe000adcfa98`（`0xfffffe000adcf46c`，t6000dart）、`0xfffffe000add0928`（`0xfffffe000adcfc14`，t6000dart）。 |
| `0xfffffe000adb94ac` | `phystokv_kv(pa) -> kv` 包装（被 kext 链接引用） | 大小 `0x34`，与 `0xadaa994` 逻辑完全相同，`0xfffffe000adb94c4` BL 调底层。1 个直接 BL 调用点 `0xfffffe000b4a05c0`（在 `__KLD` 段函数 `0xfffffe000b4a03c8` 内，启动 device tree `/chosen/memory-map` 属性处理代码）。此外有 **2 个 kext GOT 槽** 指向它：`0xfffffe00081b33e0`（`com.apple.driver.AppleSEPManager`）和 `0xfffffe00084359c0`（`com.apple.driver.RTBuddy`），分别经 PLT stub `0xfffffe00096446e4` 和 `0xfffffe000a925220` 被 3 个 kext 调用点调用（详见 3.4 节）。全 kernelcache 无对 `0xadb94ac` 的 `b` 尾调用。 |
| `0xfffffe000adab578` | 按 `pnum` 页号转换并清 icache | `ubfiz x0, x0, #0xe, #0x20` 把参数 `pnum` 转成 `PA = pnum<<14`，检查 `pa - [0x7eb9b48] < [0x7eb9b50]` 范围后调底层 phystokv（`0xfffffe000adab5b4`），随后以 `(kv, 0x4000)` 尾调 `0xfffffe000aba650c`（`ic ivau` 指令缓存失效）。唯一 BL 调用点 `0xfffffe000ad077a4`（函数 `0xfffffe000ad0767c`），`pnum` 取自 `vm_page`（`vm_pages` 下标或 `[page+0x3c]`）。 |
| `0xfffffe000b47abf8` | `sptm_get_frame_type(pa, &type_out)` | 紧邻底层 phystokv 之后的函数（`bti c` 开头）。对 16KB 页帧在 FTE 表中查 16 字节记录（二分区间查找 `[0x7efd330]` 描述符或 `(pa-base)>>10 & ~0xf` 索引），于 `0xfffffe000b47acec` `ldrb w8, [x12, #2]` 取 **FTE 偏移 +2 的类型字节**；找不到时类型取默认 `0x1a`（`0xfffffe000b47acf4`）。Exclaves 的类型门禁即调用它。 |

### 1.3 关于 `ml_phys_read_data` / `ml_phys_write_data` 的分支结构（后文多次引用）

- `ml_phys_read_data`：`0xfffffe000adb0f98`（1 个底层 phystokv BL 站点 `0xfffffe000adb1074`）。
- `ml_phys_write_data`：`0xfffffe000adb1218`（1 个底层 phystokv BL 站点 `0xfffffe000adb12fc`），原型 `(pa=x0, val=x1, val_hi=x2, size=x3)`：
  - 先检查 `[pa, pa+size-1]` 不跨 `0x4000` 边界（`0xfffffe000adb1238`–`0xadb124c`），再比较 `pa` 与全局物理范围 `[0xfffffe0007e80df0, 0xfffffe0007e80df8)`（初始化于 `pmap_bootstrap` 类函数 `0xfffffe000ada893c` 的 `0xfffffe000ada8a60`/`0xfffffe000ada8a6c`）。
  - `pa` **在** `[0x7e80df0, 0x7e80df8)` 内（`b.lo` 于 `0xfffffe000adb1278` **不跳转**）走 **CPU copy-window**：`pmap_map_cpu_windows_copy_internal` (`0xfffffe000ad9df9c`)，写 prot=`3`（调用点 `0xfffffe000adb12a4`），在窗口 VA 上执行 `strb/strh/str/stp`（`0xfffffe000adb12d8`–`0xadb1338`）。
  - `pa` **不在**该范围内（`b.lo` 跳到 `0xfffffe000adb12f4`）时调底层 `phystokv` 得 `kv`（失败则 `kv=0`），随后直接向 `kv` 写 `size`（仅允许 `1/2/4/8/16` 字节）数据：`strb` `0xadb1358`、`strh` `0xadb12e8`、`str w` `0xadb1340`、`str x` `0xadb134c`、`stp` `0xadb1334`，**不查 FTE 类型**。若该 PA 在 phystokv 段表中且指向受保护页（例如 type=20 页表页），这条路径本身**确实能直接写该物理页**。因此它的**参数可达性**是审计关键（见 3.3 节：结论是没有外部可控 `pa` 到达它）。

---

## 2. 24A437 全部调用者及与 27.3 的交叉印证

### 2.1 底层 `phystokv` (`0xb47ab4c`) 的直接调用统计

对全 kernelcache 所有可执行段（含全部 kext 与 `__KLD`）按原始指令字扫描 `BL` (`op=0x25`) 与 `B` (`op=0x05`)：

- **BL 站点：164 个；B 尾调用：0 个；唯一函数：90 个**（用 `com.apple.kernel` 的 `LC_FUNCTION_STARTS` 归属，均与之前匹配到的函数起始一致）。
- **所属 macho：90 个函数全部属于 `com.apple.kernel`**；没有任何 kext 直接 BL 到底层 phystokv。
- **数据/间接引用**：全 kernelcache 按 qword 原始值与 chained fixup（低 32 位文件偏移）扫描，指向 `0xfffffe000b47ab4c` 的指针为 **0 个**。因此不存在通过 GOT/函数表间接调用底层 phystokv 的隐藏路径。

90 个函数按功能与 PA 来源无重叠归类（各类数量之和恰为 90，完整逐函数地址、站点地址列表见 **附录 A**）：

| 类别 | 函数数 | 代表函数与 PA/kv 特征 |
|---|---|---|
| pmap 内部 / PTD / PV / 页分配管理 | 35 | 如 `0xfffffe000ad91b9c` (`pmap_remove_range_options`)、`0xfffffe000ad98b74` (`pmap_remove_options_internal`)、`0xfffffe000ad99508` (`pmap_protect_options_internal`)、`0xfffffe000ad95780` (`pmap_create_options_internal`)、`0xfffffe000ad90814` (`ptd_info_init` 相关) 以及页表 VA->PA 遍历 `0xfffffe000ad99f70`。绝大多数 `pa` 计算形态为 `ldr x8, [tte_ptr]; and x0, x8, #0xfffffffff000` —— 即**从父级页表项 TTE 中取出的下一级页表页物理地址**；`kv` 用来读写该页表页的 TTE/PTD 字段，或做页分配/PTD 初始化。 |
| DART / SART / NVMe IOMMU | 20 | `t8110dart.c`（`0xadcb540`–`0xadce944` 等）、`t6000dart.h`（`0xadcf10c`–`0xadd14b8`）、`t8020dart.c`（`0xadd1ce4`–`0xadd4004`）、`sart.c` (`0xadd45d8`)、`nvme.c` (`0xadd4a3c`)。PA 来自 DART TTE（如 `and x0, ..., #0x3ffffffc000`）或 DART 页表描述符，写入的是 DART 页表项（IOMMU TTE），不映射到用户 CPU 地址空间。 |
| Exclaves 初始化 / conclave upcall | 6 | `0xabf03b4`、`0xabf9cd8`、`0xac03850`、`0xac03ff4`、`0xac04244`、`0xac7a7dc`（详见 3.2 节，带一次性启动状态门、物理范围检查或 SPTM FTE `0x40`/`0x41` 类型硬门禁）。 |
| UAT 页表遍历 | 4 | `0xfffffe000adc8d88` (`uat_destroy_state_and_free_pages` 等)、`0xfffffe000adc9fa4`、`0xfffffe000adca180`、`0xfffffe000adcaa88`（`uat.c`）。PA 来自 SPTM/UAT 根表与状态查询（`[x?, #0x2d0] -> [#0x2c8]` 表结构）和 `and x24, x9, #0xfffffffff000` 页表项，用于遍历 UAT 页表。 |
| Pager / VM 页 / MTE 页辅助 | 5 | `shared_region` pager（`0xad5b6b0`、`0xad5d30c`，位于 pager ops 结构 `0x7df23f8`/`0x7df2460`）、`apple_protect` pager（`0xad8d7e0`）、`0xacea4e4`（`vm_object`/`vm_fault`）、`0xad04b90`（`mte.c`）。PA 均为 `vm_page`/`upl` 的 `pnum<<14` 或页帧索引换算值（如 `0xad5d794`–`0xad5d7d0`：检查指针在 `vm_pages` `[0x7e80008, 0x7e80010)` 内，差值 `>>6` 加起始 pnum，再 `ubfiz #0xe`）。 |
| 物理寄存器读写辅助 | 3 | `ml_phys_read_data` `0xadb0f98`、`ml_phys_write_data` `0xadb1218`、无引用的 `apply_func_phys` `0xadb14b4`（见 3.3 节）。 |
| CPU copy-window 页映射辅助 | 2 | `0xfffffe000adb050c`、`0xfffffe000adb0a80`（字符串 `pmap_cpu_windows_copy_addr`）。`x0` 传入页物理地址；调用者来自 `vm_fault`、`vm_page_copy`、`vm_resident`、`zalloc` 或 stackshot 页拷贝，均为内核管理的页。映射目标是**内核每 CPU 临时 copy-window**，不是用户任务映射。 |
| stackshot 页拷贝 | 2 | `0xfffffe000abb8088`、`0xfffffe000abb9f78`（详见 3.1 节；PA 由页地址解析辅助 `0xabb81c8`/`0xabb9db4` 返回，kv 用作 `memmove` **源**读出）。 |
| SPTM 页类型/属性转换 | 1 | `0xfffffe000adb9740`：先用 `kvtophys` 变体 `0xfffffe000b49c01c` 把输入内核 VA 转 PA，再于 `0xfffffe000adb97cc` 调 phystokv 得 `kv`，循环内查 `vm_page` 并更新 FTE 类型（如 `0xadb9910` 调 `sptm_get_frame_type`、`0xadb9930` 调 `0xb47b460` 设置类型）与 `vm_page` 链表字段（`0xadb99c0` 等写 `vm_page` 元数据），**不向 `*kv` 写攻击者数据**。 |
| 包装函数 / pnum 辅助 | 3 | `0xadaa994`、`0xadb94ac`、`0xadab578`（见 1.2 节）。 |
| 启动 / 设备树 / TrustCache / 早期初始化 | 9 | `preoslog` `0xabecc88`、`page_frame_init` `0xad3dc04`、commpage 页初始化 `0xada1c14`、TrustCache `0xadaa218`/`0xb190f1c`、OSKext VT[15] `0xb2e73cc`、fileset jettison `0xb2ec04c`、memory-map 属性 `0xb3391f8`、DT 启动打印 `0xb41067c`；PA 均来自 `/chosen/memory-map`、启动分配页或设备树内存映射节点，非运行时 app 输入。 |
| **合计** | **90** | — |

### 2.2 与 27.3 `phystokv_reason` 的交叉印证

在 27.3 `com.apple.kernel` 中复核 `LC_FUNCTION_STARTS` 与全部 `__TEXT_EXEC` BL 指令：

- `phystokv_reason` 起始地址确认为 **`0xfffffe000ae394c8`**；直接 BL 调用点 **142 个**，调用函数 **77 个**，与 `/tmp/pt_reason27_callers.txt` 的 77 个地址**集合 100% 相等（77/77）**。
- 27.3 底层 `phystokv` (`0xfffffe000b5155f8`) 自身仍有 **14 个**直接调用函数（其中一个是 `phystokv_reason` 本身，其余 13 个为保留直接底层调用的点）。
- 用函数内引用的字符串集合（`__func__`、panic 格式串、源文件名）对 77 个 `phystokv_reason` 调用者做 24A437 匹配，结果与上面 90 个底层调用者的子系统构成高度吻合：27.3 的改动主要是把一批原本直接（或内联包装）调用底层 `phystokv` 的 **pmap / DART / UAT / SPTM** 站点改走 `phystokv_reason(pa, reason)`。典型一一对应（按高重合度字符串匹配）：

| 27.3 `phystokv_reason` 调用者 | 24A437 对应函数 | 对应 24A437 直接低层调用/特征 |
|---|---|---|
| `0xfffffe000ae2e7dc` | `0xfffffe000ad9ff9c` | PVH/页批处理（22 个字符串全重合匹配；`0xae2e7dc` 在 27.3 也直接调低层） |
| `0xfffffe000ae2cea8` | `0xfffffe000ad9e638` | pmap trim / TTE 校验（10/10 字符串） |
| `0xfffffe000ae2c83c` | `0xfffffe000ad9df9c` | `pmap_map_cpu_windows_copy_internal`（4/4） |
| `0xfffffe000ae24070` | `0xfffffe000ad95780` | `pmap_create_options_internal`（6/6） |
| `0xfffffe000ae25ba4` | `0xfffffe000ad972e0` | 页表删除一致性检查（7/7） |
| `0xfffffe000ae274b0` | `0xfffffe000ad98b74` | `pmap_remove_options_internal`（7/7） |
| `0xfffffe000ae5861c` | `0xfffffe000adc8d88` | `uat_destroy_state_and_free_pages`（6/6） |
| `0xfffffe000ae5ad80` / `0xae5b2fc` / `0xae5b8dc` | `0xadcb540` / `0xadcbacc` / `0xadcc0b8` | `t8110dart.c` 页表遍历/映射 |
| `0xfffffe000ae5cce4` | `0xfffffe000adcd4e4` | `t8110dart_init`（40/40） |
| `0xfffffe000ae5ec44` | `0xfffffe000adcfc14` | `t6000dart` 映射遍历（6/6） |
| `0xfffffe000ae61834` | `0xfffffe000add25fc` | `t8020dart.c`（4/4） |
| `0xfffffe000ae63cc0` / `0xae64118` | `0xadd45d8` / `0xadd4a3c` | `sart.c` / `nvme sptm` |
| `0xfffffe000ae37be8` | `0xfffffe000ada893c` | 启动 `BootKC-*` / 物理范围初始化（30/33） |
| `0xfffffe000b228850` | `0xfffffe000b190f1c` | `kern_trustcache.c`（10/10） |

**对 27.3 `phystokv_reason` 语义的重要修正**：用控制流图枚举 `0xfffffe000ae394c8` 的所有正常返回（`retab`）路径，**每一条非 panic/非 `brk` 的正常返回路径都执行了 `bl 0xfffffe000b5155f8`（底层 phystokv）**。其中：
- `0xfffffe000ae36b78` 是按 `pa>>14` 在 `vm_pages`（64 字节/项）中查 `vm_page` 结构的辅助函数；`phystokv_reason` 按 `reason` 位检查 `vm_page` 的 `[+0x1c]` 字段和 `ldg` MTE tag，若不符合预期则走诊断/断言路径（`0xfffffe000b51f55c` 内部转调 `0xac72d9c`，或 `0xfffffe000ae39a08` 记录计数与栈回溯），之后仍然汇合到 `0xfffffe000ae39650` 调底层 `phystokv`。
- 换言之，`phystokv_reason` 更像**带类型断言与遥测/诊断的安全包装**，最终仍把 PA 交给同一个不做段表类型拒绝的底层 `phystokv`。24A437 与 27.3 在“能否把任意 PA 变成可写用户映射”上的差异，核心都在**调用者参数来源**，而不在 `phystokv` 返回值本身。

---

## 3. 外部输入可达性与写/映射审计

### 3.1 是否有调用者把 `phystokv` 结果映射给用户态？

**没有。** 用直接调用图（全 kernelcache BL/B 边）与虚方法表目标双重核对：

- `pmap_enter_options_internal` = `0xfffffe000ad8fa1c`，`pmap_enter` 包装 = `0xfffffe000ad8f954`（内部调用前者），`pmap_enter_pv` = `0xfffffe000ada6bb0`（仅被 `0xad8fa1c` 调用）。**90 个底层 phystokv 调用者中，0 个直接 BL/B 调用 `0xad8fa1c` 或 `0xad8f954`。**（间接经 `blraa` 调用 pmap_enter 也未见：这些函数的间接调用仅为页分配回调或自旋锁/工作环，未见把 `kv` 或输入 `pa` 交给用户 pmap 映射器。）
- 90 个函数对 `IOMemoryDescriptor`、`IOGeneralMemoryDescriptor`、`IOMemoryMap`、`IOSurface`、`IOUserClient` 类所有 vtable 方法目标（取自 `ipsw kernel cpp` 导出，数十万个槽位）的**直接 BL 调用为 0**。
- 唯一出现在 `ipsw` 类虚表中的 phystokv 直接调用函数是 `OSKext` 槽 15 的 `0xfffffe000b2e73cc`，其字符串明确是 `"Can't translate physical address 0x%x of kext bundle path for device tree..."` —— 启动期 prelink/device tree kext 加载，PA 来自启动 32 位属性数据，且 `kv` 用于内核解析 kext Mach-O/属性，与用户映射无关。
- 唯一把 `phystokv` 返回 `kv` 作为 `memmove` 参数直接使用的典型非页表路径是 **stackshot 辅助函数 `0xfffffe000abb8088`**：
  - 地址取自 `kern_stackshot.c` 函数 `0xfffffe000abb65a0` 的 `0xfffffe000abb703c`–`0xabb7048`（`pacia` 签名后作为闭包/回调存入请求），`0xabb65a0` 被 `0xfffffe000abb40bc` 调用，再上层为 `0xfffffe000abb2814`/`0xfffffe000abb3d50`（stackshot 子系统）。
  - 在 `0xabb8088` 内：先做对齐检查 `(size-1) & off == 0`（`0xabb80d0`–`0xabb80dc` 返回 `0x16`），缓存 miss 时调内部地址解析 `0xfffffe000abb81c8`（`0xabb8128` BL，内部再调 `0xfffffe000abb9db4`）得到物理地址 `pa`；于 `0xfffffe000abb816c` 调底层 phystokv 得到 `kv`，随后 `msr tco, #1` 开 tag-check override，`mov x0, x20`（目标缓冲参数）、`mov x1, x8`（`kv` 页对齐值）、`bl 0xfffffe000b49f0d0`（`memmove`），最后 `msr tco, #0`。
  - 方向是 **`memmove(目标缓冲, kv, size)` —— 从 `phystokv` 物理页读出**，不是写入目标页；且 `pa` 由 `0xabb81c8`/`0xabb9db4` 页地址解析返回，不是用户直接传入的 `PA_target`。stackshot 本身在 iOS 上也需特权/entitlement。

### 3.2 syscall / Mach / Exclaves 路径（含 `exclaves_ctl`）

全入口集合（`syscall26.txt` 系统调用实现、`mach26.txt` Mach trap、`mig26.txt` MIG `_X...` stub、251 个名称含 `UserClient` 的类的全部虚方法，共约 3440 个入口函数）对 90 个底层 phystokv 调用函数做反向直接调用图 BFS（含 `b` 尾分支），确实能找到不少 syscall/mach/MIG 路径，但**全部落在上述 pmap/VM 页管理框架内**。例如（地址均为函数起始）：

1. `mmap` (`0xfffffe000b14d528`) → VM map 辅助 (`0xfffffe000acf78fc`) → VM fault/map 进入 (`0xfffffe000acea974`) → `pmap_enter_options_internal` (`0xfffffe000ad8fa1c`) → 页表/PTD 辅助 (`0xfffffe000ad90814` 或 `0xfffffe000ad919f8`) → 底层 `phystokv`。
   - 参数路径：用户提供 **虚拟地址 VA 与长度/prot**，`pmap_enter_options_internal` 把 VA 所在层级的页表页物理地址（来自页表描述符 TTE）交给 `0xad90814` 做 `phystokv`，再在这些页表页上写新 PTE。**用户控制 VA 索引和权限请求，不控制传给 `phystokv` 的物理页帧地址**；`phystokv` 的 `kv` 不直接交给用户。
2. `mprotect` (`0xfffffe000b14e41c`) / `mach_vm_protect` (`0xfffffe000abdac30`) → `0xfffffe000acfb35c` → `0xfffffe000ad99324` → `pmap_protect_options_internal` (`0xfffffe000ad99508`) / `pmap_remove_options_internal` (`0xfffffe000ad98b74`) → `phystokv`（PA 同样取自 TTE 页表页地址）。
3. `msync` (`0xfffffe000b14e26c`) / `_Xmach_vm_msync` (`0xfffffe000acb83d0`) → `0xfffffe000ad07f0c` → `0xfffffe000ad1ce48` → `0xfffffe000ad9c1d0` (`phys_attribute_clear_range_internal`) → `phystokv`（页表页 PA）。

**Exclaves 专用入口 `exclaves_ctl`（Mach trap #88）**：

- Mach trap 表第 88 项：`0xfffffe000abeeb38`（`exclaves_ctl(name, operation_and_flags, identifier, buffer, size, size2, offset, status)`，`nargs=8`）。开头 `tst w19, #0xffffff` 要求 `operation_and_flags` 低 24 位为 0，操作号 `w22 = w19 >> 24`，并有分支级权限/entitlement 检查（如 `0xabeec10`–`0xabeecdc` 调 `0xac6d96c` 检查 task 标志位及 `0xb411fd4` 字符串权限/检查函数）。
- 从 `exclaves_ctl` (`0xabeeb38`) 到任何底层 `phystokv` 调用函数的**唯一**反向直接调用链是：
  `0xfffffe000abeeb38`（`exclaves_ctl`，在 `0xfffffe000abeee4c` 用 `b #0xfffffe000abf3e28` 尾分支，此时 `x0 = [sp,#0x18]` = 用户参数 `identifier`）
  → `0xfffffe000abf3e28`（`0xfffffe000abf3ea0` `bl 0xfffffe000abf03b4`）
  → `0xfffffe000abf03b4`（一次性调度器初始化，在 `0xfffffe000abf0974` 调 `0xabf9cd8`、在 `0xfffffe000abf0c38` 调 `0xac03ff4` 及其注册的 block 回调 `0xac03850`/`0xac04244`）。
- 这条链**传不进用户物理地址**：
  - `0xabf3e28` 只把 `identifier` 低 32 位当枚举：仅 `w0==0`（`0xabf3e68` `cbnz w0` 拦截）或 `w0==0x64` 通过；且要求全局状态 `[0xfffffe000b810d28]` 等于 `2`（`0xabf3e8c`–`0xabf3e94`）才会调 `0xabf03b4`，执行后状态置为 `3`（`0xabf3ed4` `mov w9, #3`），此后同样调用直接在 `0xabf3ed8` 返回 `w0=4`。因此**只有一次初始化窗口**。
  - `0xabf03b4` **完全不使用传入的 `x0`**（序言后 `0xfffffe000abf040c` 立即把 `x0` 覆盖为 `sp+0x28`）。其 phystokv `pa` 来自全局 boot 描述符数组（如 `0xb810c70` 指向的结构）与栈局部，并在 `0xfffffe000abf0514`–`0xabf0528`、`0xabf05f0`–`0xabf0600` 显式检查 `pa` 位于 `[0xfffffe0007e80df0, 0xfffffe0007e80df8)` 内；所得 `kv` 存入新分配的内核指针数组（`0xabf0638` `str x0, [x9]`）或作为参数传给内部调度器回调函数指针（`0xabf0574` `blraa x21`，首参 `w0=0x10`），不回传给用户。
  - 其余 Exclaves 底层 phystokv 调用点都有硬类型或来源门禁：
    - `0xfffffe000abf8ec0`（检查页对齐后调 `sptm_get_frame_type` `0xb47abf8`，于 `0xfffffe000abf8ef4` `cmp w8, #0x40` 要求 **FTE type == `0x40`**）：用于 `0xabf9cd8` 的 8 个 phystokv 站点（每次先检页框再检页内指针指向的页，任一不符在 `0xabf9e5c`/`0xabf9e68` 执行 **`brk #0xbffc`**，如 `0xabf9e64`、`0xabf9e70`），以及 `0xac7a7dc`（`task_crash_info_conclave_upcall`：在 `0xfffffe000ac7a888` 检 type 0x40，不符 `tbz` 于 `0xac7a88c` 跳过；通过后 phystokv 并 `memmove` **从 `kv` 拷贝 0x4000 字节到 `kalloc` 缓冲** `0xac7a8ac`/`0xac7a8e8`，方向是读出而非写入目标页）。`0xac7a7dc` 的直接调用者为 `0xfffffe000abf4950`/`0xfffffe000abf4bc0`（分别被 conclave upcall 处理块 `0xfffffe000ac02ccc`/`0xfffffe000ac022c0` 在 `0xac02cdc`/`0xac022d0` 调用），属于内核 conclave upcall 机制，非用户直接传 PA。
    - `0xfffffe000abf8f40`（要求 **FTE type == `0x41`**，比较指令 `0xfffffe000abf8f74`）：用于 `0xac03850` 在 `0xfffffe000ac03890` 校验 PA，失败走 `0xac03914` **`brk #0xbffc`**；通过后 phystokv 得到的 `kv` 仅被写入内核元数据字段 `[[this+0x20]+8]`（`0xac038c4` `str x8, [x9, #8]`），不写入目标物理页，也不映射给用户。`0xac03850` 是由 `0xfffffe000ac036c4` 构造 block（函数指针于 `0xac03764` 装入）交给 `0xac11920` 的回调，只服务于初始化流程。
    - `0xac04244`：要求消息 `[x1+8]==3`（`0xac0424c`）且 `[x1+0x20]` 的 `pa` **不在** `[0x7e80df0, 0x7e80df8)` 内（`0xac0425c`–`0xac04270` `b.hs` 返回），转换后 `kv` 只写入全局结构 `0xfffffe000b870ff8` 的 `+8` 字段（`0xac042c0`），同样不写目标页；由 `0xac03ff4` 的初始化 block 调用。

### 3.3 `ml_phys_write_data` (`0xadb1218`) / `ml_phys_read_data` (`0xadb0f98`) 可达性

这是 90 个函数中**唯一“向 `phystokv(pa)` 的 `kv` 直接写入数值”且不查 FTE 类型**的通用形式（写入值 `x20`、长度 `x19`、目的 `x8` 均直接来自函数参数），因此单独彻底追踪其调用图：

- `ml_phys_write_data` (`0xadb1218`) 的所有分支来源（BL 或尾 B）：
  1. 本地定长尾调用 thunk：`0xfffffe000adb1438`、`0xadb144c`、`0xadb1460`、`0xadb1474`、`0xadb1488`（通过 `b 0xadb1218` 跳转）。对这 5 个 thunk 做全 kernelcache 原始 B/BL、ADRP+ADD、ADR 和 chained qword 指针扫描，**引用者均为 0** —— 在本 kernelcache 镜像中是不可达死代码（导出符号未被任何内嵌 kext 绑定）。
  2. 一组 PMGR/平台封装函数（地址 `0xfffffe000b39f...` 段，如 `0xfffffe000b39f318`、`0xadb...` 的调用点 `0xb39f42c`、`0xb39f560`、`0xb39f694` 尾跳到 `0xadb1218`）。其中：
     - 真正被内嵌代码引用的写封装是 `0xfffffe000b39f580` 等，经各 kext 的 PLT stub（如 `0xfffffe00086cc134` 等）被 `AppleARMWatchdogTimer` (`0xfffffe00086c96dc` —— 读-改-写寄存器掩码辅助函数，先调读 `0x86c9704` 再尾调写 `0x86c9734`)、`ApplePMGR` (`0x92c5624`)、`AppleThunderboltNHI` (`0x9922504` 等) 调用。核对其参数：`pa` 是 MMIO 寄存器地址（例如 Thunderbolt `0x99228e8`–`0x99228f4` 中 `pa = 常量基址 + port*4` 的寄存器偏移，Watchdog/PMGR 传自身 MMIO 基址+寄存器偏移），**不是 DRAM 页表页的物理地址**（且 MMIO 地址若不在 phystokv 段表中，底层 phystokv 返回 4 得到 `kv=0`）。这些封装最多只有驱动内部路径传入受约束的设备寄存器偏移，不存在外部传入任意 `PA_target` 的入口。
     - 而直接透传外部 `(pa, val)` 参数的 `0xfffffe000b39f318` 本身没有任何 BL/B/ADRP+ADD/GOT 引用（不可达）。
- `ml_phys_read_data` (`0xadb0f98`) 同理，且其操作是**读取** `kv` 返回值，不修改目标物理页。
- 另一个同样向 `kv` 回调写接口的 `apply_func_phys` (`0xadb14b4`，`loose_ends.c`，限制 `pa` 不在 `[0x7e80df0,0x7e80df8)` 且不跨 16KB 页) 在全 kernelcache 中也是 **0 个调用/指针引用**（不可达）。

### 3.4 kext 通过包装函数 `0xadb94ac` 的路径（AppleSEPManager / RTBuddy）

包装 `0xadb94ac` 是底层 phystokv 唯一被 kext GOT 引用的形式，3 个 kext 调用点逐一核查如下：

1. **AppleSEPFirmware 内部页操作**：
   - 入口/上层：`AppleSEPFirmware` 虚方法槽 170 `0xfffffe000960e2c0` → 在 `0xfffffe000960e378`、`0xfffffe000960e4f8`、`0xfffffe000960e5b4` 调用辅助 `0xfffffe000960e1c4`。
   - `0x960e1c4` 对参数 `x1` 的对象调用 `0xfffffe00096440f4`（thunk 到内核 `0xfffffe000b3af4c4`，再调 `IOMemoryDescriptor` 虚表槽 19 `getPhysicalSegment/getPhysicalAddress`，`IOGeneralMemoryDescriptor` 实现为 `0xfffffe000b3a93a4`）取 `pa`，页对齐后于 `0xfffffe000960e228` 调 `phystokv_kv` (`0xadb94ac`)。
   - 返回的 `kv` 只与长度一起传给 `0xfffffe000adb9740`（见 2.1：SPTM 页类型/属性与 `vm_page` 元数据操作，不往目标页写外部数据）。
2. **AppleSEPManager 的 DT `SEPFW` 内存映射**：
   - 链 A：`0xfffffe00096030e8` → `0xfffffe000960316c` → `0xfffffe0009604dec` → `0xfffffe0009604f70` → 在 `0xfffffe0009604fd0` 调 `0xfffffe00096274ac`。
   - 链 B：`0xfffffe000960f67c` 等（叶子虚方法，经 `blraa` 调用）→ `0xfffffe00096217f8` → `0xfffffe000960df58` → `0xfffffe000960dfd4` → 在 `0xfffffe000960e014` 调 `0xfffffe000960e614` → 在 `0xfffffe000960e648` 调 `0xfffffe00096274ac`；另一路 `0xfffffe000961f644` → `0xfffffe000960e078` → `0xfffffe000960e0dc` → `0xfffffe000960e110` 调 `0xfffffe000960e614`。
   - 关键点在 `0x96273ec`：它从对象属性中取名为 **`SEPFW`**（在 `0x960e614` 中字符串地址 `0xfffffe000773923e`）或来自 `/chosen/memory-map`（`0x96273c4` 中字符串 `0xfffffe00077422d0`）的 16 字节 `OSData` 属性（`0x9627448` `cmp w0, #0x10` 检查数据长度恰为 16 字节，读出 `{pa, size}` 后于 `0x9627498` 尾调 `IOMemoryDescriptor::withPhysicalAddress` stub `0x9644114`）。**物理地址 `pa` 来自 iBoot 写死的 Device Tree `/chosen/memory-map/SEPFW`（SEP 固件保留内存），app 无法修改 DT，也无法把它换成任意 type=20 页表页 PA。**
   - `0x96274ac` 对该 `IOMD` 的 PA 调 `phystokv_kv` 后，把 `kv` 作为参数 `x2` 传给 `IOMD` 虚表槽 30（`0xb3a3324` → 创建 `0x58` 字节 `IOMemoryMap` 对象的 `0xb3a3390`，`x1` 来自全局指针 `[0x81b3608]` 指向的 map），得到 `IOMemoryMap` 存入驱动对象字段（如 `[this+0x90]`），随后调用者 `0x9604f70` 读取 `IOMemoryMap` 槽 15 (`0xb3a3c98`，`ldr x0, [x0, #0x28]`) 取虚拟地址存入 `[obj+0xd8]`。映射的 PA 仍来自上述 `IOMD`（即 DT `SEPFW` 固定物理区域），映射目标为内核使用的映射对象，不是把任意 `phystokv` KV 映射给调用 app 的用户 pmap。
3. **RTBuddy DMA 缓冲类型维护**：
   - 链：`0xfffffe000a8fe248` → `0xfffffe000a8fe254` 调 `0xfffffe000a8e011c` → `0xfffffe000a8e0248` 调 `0xfffffe000a8e0544`。
   - `0xa8e0544` 从 `this` 内部结构 `[this+0x398]` 取出偏移 `+0x18` 的物理地址并检查 `0x4000` 页对齐（`0xa8e05f0` `tst x0, x8`，未对齐走错误分支），于 `0xfffffe000a8e05f8` 调 `phystokv_kv`，随后用对齐后的长度调 `0xfffffe000adb9740`（同样是页属性/`vm_page` 操作），最后释放描述符并清空 `this+0x398`。`pa` 来自 RTBuddy 内部 DMA/IOMemoryDescriptor 缓冲结构，非外部任意 PA。

---

## 4. 最终判定与阻挡点精确地址汇总

### 4.1 明确判定

**在 24A437 (iOS 27) 上，不存在从普通 app（或仅具备常规 IOKit/syscall 入口的攻击者）可达的 `phystokv` 路径，能把一个已知的任意物理页地址 `PA_target`（例如 SPTM FTE type=20 的页表页物理地址）送入 `phystokv`，从而获得该页的 CPU 可写用户映射，或让内核直接向 `*phystokv(PA_target)` 写入攻击者控制的数据。**

- 若已有内核任意读写/任意物理地址构造能力（例如先有一个能创建任意物理地址 `IOMemoryDescriptor` 的漏洞原语），底层 `phystokv` 本身**不会**因为页是 type=20 而拒绝转换；但此时已经不需要 `phystokv` 来提供物理内存访问原语了。就 `phystokv` 自身作为原语放大/绕过环节而言，找不到从 app 侧输入闭合到 `PA_target` 的链。
- 即便假设把 `PA_target` 送进 `phystokv` 拿到内核直接映射 `kv`，**该 `kv` 也不会被映射进用户空间**：没有任何 phystokv 调用者把它传给 `pmap_enter`/`pmap_enter_options` 或 `IOMemoryDescriptor::map` 给用户任务。内核侧对 `kv` 的写（pmap/DART 页表遍历器写 TTE）写在“内核自己取出的页表页”上，攻击者不能指定它是 `PA_target`。

### 4.2 各道具体检查/限制的位置（24A437 精确 VA）

1. **底层 `phystokv` 段表成员检查（唯一内建过滤）**：
   - `0xfffffe000b47ab4c`：段表指针全局 `0xfffffe0007efd2e0`、段数指针 `0xfffffe0007efd2d8`、启用字节 `0xfffffe0007efd2d0`。
   - 范围比较循环 `0xfffffe000b47abac`–`0xfffffe000b47abc4`：PA 不在任何 `[base_pa, base_pa + (num<<14))` 段内时跳到 `0xfffffe000b47abe8`（返回状态 `4`），调用方如 `0xadb94ac`/`0xadaa994` 用 `csel` 得到 `NULL`（`0x0`）。MMIO 等未纳入静态物理段的地址在此被挡。
2. **调用者 PA 来源限制（最主要防线）**：
   - 页表遍历类（pmap/UAT/DART，占 90 个函数中的 57+ 个）：`pa = TTE & #0xfffffffff000`（例如 `0xfffffe000ad919f8` 站点 `0xad91ae8` 前的 `and x0, x8, #0xfffffffff000`；`0xfffffe000ad99f70` 的 `0xfffffe000ad9a14c`）或 DART TTE 掩码（`#0x3ffffffc000` 等）。TTE 只能由 `pmap`/`pmap_enter` 或 SPTM 合法创建，用户只提供 VA。
   - `vm_page`/pager 类：`pnum` 来自 `vm_pages` 数组指针下标（`[0xfffffe0007e80008]`–`[0xfffffe0007e80010)` 范围校验，如 `0xfffffe000ad5d794`–`0xad5d7c8`）或 `vm_page+0x3c` 的 `ppnum` 字段，再 `ubfiz #0xe`。
   - 启动/device tree 类：解析 `/chosen/memory-map`（如 `0xfffffe000b3392dc`、KLD `0xfffffe000b4a03c8`）或固定 16 字节 `"SEPFW"` 属性（`0xfffffe00096273ec`），DT 由 iBoot 建立并受启动链/SPTM 保护。
3. **Exclaves 路径的 SPTM FTE 类型硬门禁（若攻击者尝试借 Exclaves 消息传入 type=20 页表 PA）**：
   - SPTM FTE 类型查询原语：`sptm_get_frame_type` = **`0xfffffe000b47abf8`**（读 FTE `+2` 类型字节于 `0xfffffe000b47acec`）。
   - type `0x40` 门禁包装：`0xfffffe000abf8ec0`（`cmp w8, #0x40` 于 `0xfffffe000abf8ef4`）；调用与拦截点：
     - `0xabf9cd8`：BL 调用点 `0xfffffe000abf9cf4`（及 `0xabf9d18`、`0xabf9d4c`、`0xabf9d70`、`0xabf9da4`、`0xabf9dc8`、`0xabf9dfc`、`0xabf9e20`），失败分别落入 `0xfffffe000abf9e5c` 或 `0xfffffe000abf9e68`，执行 **`brk #0xbffc`**（`0xabf9e64`、`0xabf9e70`）。
     - `0xac7a7dc`：BL `0xfffffe000ac7a888`，`tbz w0, #0, #0xfffffe000ac7a9ac`（`0xfffffe000ac7a88c`）直接跳过 phystokv 调用。
   - type `0x41` 门禁包装：`0xfffffe000abf8f40`（`cmp w8, #0x41` 于 `0xfffffe000abf8f74`）；`0xac03850` 在 `0xfffffe000ac03890` 调用，失败 `tbz`（`0xac03894`）跳 `0xfffffe000ac0390c`–`0xac03914` 执行 **`brk #0xbffc`**。
   - 物理 DRAM 范围门禁（全局上下界地址）：`0xfffffe0007e80df0` / `0xfffffe0007e80df8`；检查代码点 `0xfffffe000abf0514`–`0xabf0528`、`0xfffffe000abf05f0`–`0xabf0600`（`0xabf03b4`）、`0xfffffe000ac0425c`–`0xac04270`（`0xac04244`），以及 `0xac03ff4` 调用前 `0xfffffe000abf0c20`–`0xabf0c34`。type=20 页表页虽属 DRAM 可过此范围检查，但过不了 Exclaves 的 `0x40`/`0x41` 类型检查，且这些函数的 `kv` 只存内核结构或读出，从不写入目标页。
4. **用户可写映射入口的 SPTM 帧类型检查（兜底防线，防止映射 type=20 页给用户）**：
   - 即便另有代码试图把某个物理页映射进用户 pmap，`pmap_enter_options_internal` (`0xfffffe000ad8fa1c`) 会调用 pmap SPTM 类型核验包装 `0xfffffe000ad91654`（内部 `0xad916f4` 调 `sptm_get_frame_type` `0xb47abf8`，并与 `0xad926ec` 返回的 `sptm_get_paddr_type` 类型交叉比较 `0xad91728`–`0xad91734` 等）：
     - 调用点 1：`0xfffffe000ad8feec`，结果检查 `cmp w0, #1` + `b.hi #0xfffffe000ad8ff58`（`0xfffffe000ad8fef4`–`0xad8fef8`）。
     - 调用点 2：`0xfffffe000ad90314`，结果检查 `cmp w22, #2` + `b.hs #0xfffffe000ad904a4`（`0xfffffe000ad9033c`–`0xad90340`）。
     - 只有检查返回允许后才在 `0xfffffe000ad8ff14` 调 `pmap_enter_pv` (`0xfffffe000ada6bb0`) 提交 PTE（且 `0xad8f954` 包装还有 kernel pmap 可执行映射限制等断言）。`phystokv` 的直接映射 KV 本身不是用户 VA 映射入口。

### 4.3 复现/动态验证建议

- **app 侧无法给出有效复现 `PA_target` 的 selector/参数组合**（因为链在参数来源处断开，而不是差一个 selector 或偏移）。
- 若做**纯验证性质的离线/调试态实验**（非漏洞触发）：
  - 可用自定义测试 KEXT（或调试器在内核上下文执行，非 app 环境）调用导出的包装 `0xfffffe000adb94ac`（与 AppleSEPManager/RTBuddy 相同链接方式）对已知 DRAM `PA_target` 做 PA→KV 转换，观察底层 `phystokv` 对段表内页不区分 type=20 的行为。这只能证明 `phystokv` 本身是转换器，**不代表 app 可达**。
  - 对 `exclaves_ctl`（Mach trap 88）：可在无 Exclaves 初始化完成的窗口测试 `operation_and_flags` 高 8 位对应尾分支到 `0xabf3e28` 的操作（使低 24 位为 0），并令 `identifier` 低 32 位为 `0` 或 `0x64` 观察 `0xabf3e28`；在系统正常启动后全局状态 `[0xb810d28]` 已为 3/4，预期只会返回 `0x4`（`0xabf3ed8`）或 `0x2e`（`0xabf3f54`），不会再次执行 `0xabf03b4` 的 phystokv 初始化块。

---

## 附录 A：24A437 底层 `phystokv` (`0xfffffe000b47ab4c`) 全部 90 个直接调用函数明细

（全部经 `LC_FUNCTION_STARTS` 定位函数起始；164 个 BL 站点全列于“调用点 VA”列。）

| 函数起始 VA (24A437) | 分类 | 站点数 | phystokv 调用点 VA | pa 来源与 kv 用途 |
|---|---|---|---|---|
| `0xfffffe000adcb540` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000adcb750` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcbacc` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000adcbd28` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcc0b8` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000adcc32c`,`0xfffffe000adcc7a4` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcce30` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000adcd184` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcd4e4` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000adcd558` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adce944` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000adcea08` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcf10c` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000adcf224`,`0xfffffe000adcf26c` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcf46c` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000adcf6bc`,`0xfffffe000adcf744` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000adcfc14` | DART/SART/NVMe IOMMU | 4 | `0xfffffe000adcfe6c`,`0xfffffe000adcfef4`,`0xfffffe000add0280`,`0xfffffe000add0308` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add0930` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add0acc`,`0xfffffe000add0b88` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add0c14` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000add0c80` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add14b8` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add157c`,`0xfffffe000add15d4` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add1ce4` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add1e50`,`0xfffffe000add1ed0` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add20f8` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000add22f8` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add25fc` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add28b8`,`0xfffffe000add2bd8` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add3130` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add326c`,`0xfffffe000add33b4` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add34e8` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000add355c` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add4004` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add4104`,`0xfffffe000add4184` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add45d8` | DART/SART/NVMe IOMMU | 1 | `0xfffffe000add4634` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000add4a3c` | DART/SART/NVMe IOMMU | 2 | `0xfffffe000add4aac`,`0xfffffe000add4ac0` | DART TTE/TTBR 页表物理地址（TTE 掩码或 DART 描述符） |
| `0xfffffe000ac7a7dc` | Exclaves conclave upcall | 2 | `0xfffffe000ac7a89c`,`0xfffffe000ac7a8d8` | PA 经 sptm_get_frame_type==0x40 校验后 phystokv，memmove 从 kv 读出到 kalloc 缓冲（读非写） |
| `0xfffffe000abf03b4` | Exclaves 初始化 | 2 | `0xfffffe000abf0558`,`0xfffffe000abf060c` | 全局 boot 描述符 PA，且调用点前置 [0x7e80df0,0x7e80df8) 范围检查；忽略传入 x0 |
| `0xfffffe000abf9cd8` | Exclaves 初始化 | 8 | `0xfffffe000abf9d08`,`0xfffffe000abf9d2c`,`0xfffffe000abf9d60`,`0xfffffe000abf9d84`,`0xfffffe000abf9db8`,`0xfffffe000abf9ddc`,`0xfffffe000abf9e10`,`0xfffffe000abf9e34` | 每个 PA 及其间接指针均经 sptm_get_frame_type==0x40 (0xabf8ec0) 校验，失败 brk |
| `0xfffffe000ac03850` | Exclaves 初始化 | 1 | `0xfffffe000ac038b0` | PA 经 sptm_get_frame_type==0x41 (0xabf8f40) 校验，失败 brk；kv 仅存入内核元数据字段 |
| `0xfffffe000ac03ff4` | Exclaves 初始化 | 1 | `0xfffffe000ac04020` | 调用者 0xabf03b4 已检查 PA 在 [0x7e80df0,0x7e80df8) 内；一次性调度器初始化 |
| `0xfffffe000ac04244` | Exclaves 初始化 | 1 | `0xfffffe000ac042b0` | 要求 [msg+8]==3 且 [msg+0x20] PA 不在 [0x7e80df0,0x7e80df8) 内；kv 仅写入全局结构字段；由 0xac03ff4 内部 block 调用 |
| `0xfffffe000b41067c` | IOPlatform/DT 启动打印 | 1 | `0xfffffe000b410bec` | DT memory-map 节点物理地址（仅 kernel_task 启动初始化 0xb105e04 调用） |
| `0xfffffe000ad04b90` | MTE 批量操作辅助 | 1 | `0xfffffe000ad04cfc` | 调用者传入的物理页 PA（mte.c 内部页帧） |
| `0xfffffe000b2e73cc` | OSKext 启动加载（VT[15]） | 3 | `0xfffffe000b2e7440`,`0xfffffe000b2e76b8`,`0xfffffe000b2e7768` | 设备树/prelink 32 位物理地址字段（kext bundle/可执行文件/info dict PA，仅启动期） |
| `0xfffffe000adb9740` | SPTM 页类型/属性转换 | 1 | `0xfffffe000adb97cc` | 先经 kvtophys (0xb49c01c) 把输入内核 VA 转成 PA，再 phystokv；操作 vm_page 元数据与 FTE 类型 |
| `0xfffffe000adaa218` | TrustCache 启动加载 | 1 | `0xfffffe000adaa378` | /chosen/memory-map/TrustCache 属性 PA |
| `0xfffffe000b190f1c` | TrustCache 启动加载 | 1 | `0xfffffe000b190fcc` | /chosen/memory-map/TrustCache 物理地址（启动期） |
| `0xfffffe000adc8d88` | UAT 页表遍历 | 10 | `0xfffffe000adc93ac`,`0xfffffe000adc9470`,`0xfffffe000adc94f8`,`0xfffffe000adc9570`,`0xfffffe000adc9608`,`0xfffffe000adc9688`,`0xfffffe000adc9720`,`0xfffffe000adc974c`,`0xfffffe000adc97a8`,`0xfffffe000adc97f0` | SPTM UAT 根表/状态查询返回的页表页 PA |
| `0xfffffe000adc9fa4` | UAT 页表遍历 | 2 | `0xfffffe000adca040`,`0xfffffe000adca098` | SPTM UAT 根表/状态查询返回的页表页 PA |
| `0xfffffe000adca180` | UAT 页表遍历 | 4 | `0xfffffe000adca208`,`0xfffffe000adca330`,`0xfffffe000adca3bc`,`0xfffffe000adca3e0` | SPTM UAT 根表/状态查询返回的页表页 PA |
| `0xfffffe000adcaa88` | UAT 页表遍历 | 1 | `0xfffffe000adcab50` | SPTM UAT 根表/状态查询返回的页表页 PA |
| `0xfffffe000acea4e4` | VM 页对象辅助 | 1 | `0xfffffe000acea568` | vm_pages 数组下标/pnum 换算的物理地址 |
| `0xfffffe000ad8d7e0` | apple_protect pager | 2 | `0xfffffe000ad8dc9c`,`0xfffffe000ad8dcb8` | upl/vm_page 的 pnum<<14（同上） |
| `0xfffffe000adb14b4` | apply_func_phys（无引用） | 1 | `0xfffffe000adb1508` | PA 不在 [0x7e80df0,0x7e80df8) 内时 phystokv 后回调 x3 函数指针；全 kernelcache 无任何调用/引用 |
| `0xfffffe000ada1c14` | commpage 页初始化 | 2 | `0xfffffe000ada1c6c`,`0xfffffe000ada1c94` | pmap 页分配器分配的页帧 PA |
| `0xfffffe000b2ec04c` | kext fileset 启动装载 | 1 | `0xfffffe000b2ec360` | /chosen/memory-map 中 booter memory map 段 PA（经 0xb3392dc 解析） |
| `0xfffffe000b3391f8` | memory-map 属性转换 | 1 | `0xfffffe000b339224` | 调用者传入的 memory-map 段 PA（调用点仅启动期 0xabecd14 与 0xb2ec04c） |
| `0xfffffe000adb0f98` | ml_phys_read_data | 1 | `0xfffffe000adb1074` | 外部寄存器/MMIO 读取：PA 不在 [0x7e80df0,0x7e80df8) 内时走 phystokv，在范围内走 CPU copy-window |
| `0xfffffe000adb1218` | ml_phys_write_data | 1 | `0xfffffe000adb12fc` | 外部寄存器/MMIO 写入：PA 不在 [0x7e80df0,0x7e80df8) 内时直接向 kv 写入 1/2/4/8/16 字节；可达调用点仅固定 MMIO 包装 |
| `0xfffffe000ad3dc04` | page_frame_init | 1 | `0xfffffe000ad3e05c` | 启动页帧初始化管理的物理页 PA |
| `0xfffffe000adaa994` | phystokv_kv 包装副本 | 1 | `0xfffffe000adaa9ac` | 纯包装函数：调用者传入 PA（3 个内部调用点：vm_fault/2 处 t6000dart） |
| `0xfffffe000adb94ac` | phystokv_kv 导出包装 | 1 | `0xfffffe000adb94c4` | 纯包装函数：1 处 KLD 启动调用 + 3 处 SEP/RTBuddy 调用（详见正文） |
| `0xfffffe000ad90814` | pmap 内部/PTD/PV 管理 | 2 | `0xfffffe000ad90918`,`0xfffffe000ad90df0` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad919f8` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad91ae8` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad91b9c` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad91c74` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad94594` | pmap 内部/PTD/PV 管理 | 9 | `0xfffffe000ad94684`,`0xfffffe000ad9471c`,`0xfffffe000ad947b4`,`0xfffffe000ad9491c`,`0xfffffe000ad949b4`,`0xfffffe000ad94a4c`,`0xfffffe000ad94bec`,`0xfffffe000ad94c90`,`0xfffffe000ad94d34` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad94dc0` | pmap 内部/PTD/PV 管理 | 2 | `0xfffffe000ad94ea0`,`0xfffffe000ad94ee0` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad95780` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad95e80` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad962f4` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad965d8` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad96c0c` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad96d8c` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad972e0` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad97360` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad97b30` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad97c18` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad98b74` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad98c7c` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad99508` | pmap 内部/PTD/PV 管理 | 3 | `0xfffffe000ad996d4`,`0xfffffe000ad997b8`,`0xfffffe000ad99948` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad99bf8` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad99d1c` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9c1d0` | pmap 内部/PTD/PV 管理 | 2 | `0xfffffe000ad9c370`,`0xfffffe000ad9c47c` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9d6a8` | pmap 内部/PTD/PV 管理 | 3 | `0xfffffe000ad9d7d8`,`0xfffffe000ad9d8d0`,`0xfffffe000ad9db38` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9df9c` | pmap 内部/PTD/PV 管理 | 3 | `0xfffffe000ad9e088`,`0xfffffe000ad9e120`,`0xfffffe000ad9e1b8` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9e638` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad9e7f4` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9eecc` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad9f0bc` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9f3b0` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad9f560` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9fe80` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ad9ff48` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ad9ff9c` | pmap 内部/PTD/PV 管理 | 4 | `0xfffffe000ada0648`,`0xfffffe000ada0730`,`0xfffffe000ada0fd4`,`0xfffffe000ada1678` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada1a24` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada1afc` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada1cc0` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada1e30` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada1fc8` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada2078` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada2284` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada2320` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada2634` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada26d0` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada276c` | pmap 内部/PTD/PV 管理 | 2 | `0xfffffe000ada28d4`,`0xfffffe000ada29b0` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada2e38` | pmap 内部/PTD/PV 管理 | 3 | `0xfffffe000ada2f6c`,`0xfffffe000ada304c`,`0xfffffe000ada3284` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada5554` | pmap 内部/PTD/PV 管理 | 2 | `0xfffffe000ada5620`,`0xfffffe000ada5658` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada66c4` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada6720` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada7414` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada75c8` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada78fc` | pmap 内部/PTD/PV 管理 | 1 | `0xfffffe000ada7a24` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada893c` | pmap 内部/PTD/PV 管理 | 5 | `0xfffffe000ada8a30`,`0xfffffe000ada9e38`,`0xfffffe000ada9efc`,`0xfffffe000ada9fac`,`0xfffffe000adaa068` | 父级页表项 TTE 中的下一级页表页 PA（&0xfffffffff000）或 pmap 自有 PTD PA |
| `0xfffffe000ada59a4` | pmap 页分配辅助 | 1 | `0xfffffe000ada5b00` | pmap 页分配器分配的页帧 PA |
| `0xfffffe000ad99f70` | pmap 页表 VA->PA 遍历 | 1 | `0xfffffe000ad9a154` | 当前页表项 TTE 中的下一级页表页 PA（TTE & 0xfffffffff000） |
| `0xfffffe000adab578` | pnum 页缓存维护 | 1 | `0xfffffe000adab5b4` | vm_page pnum<<14 且检查 [0x7eb9b48,0x7eb9b50) 范围；kv 仅用于 ic ivau |
| `0xfffffe000ad5b6b0` | shared_region pager | 2 | `0xfffffe000ad5bbb4`,`0xfffffe000ad5bbd0` | upl/vm_page 的 pnum<<14（[0x7e80008] vm_pages 范围校验） |
| `0xfffffe000ad5d30c` | shared_region pager | 2 | `0xfffffe000ad5d7dc`,`0xfffffe000ad5d7fc` | upl/vm_page 的 pnum<<14（同上） |
| `0xfffffe000abb8088` | stackshot 页拷贝 | 1 | `0xfffffe000abb816c` | 经 0xabb81c8 从页表翻译得到的进程栈/数据页 PA；kv 作为 memmove 源（tco=1）拷入目标缓冲，不写目标页 |
| `0xfffffe000abb9f78` | stackshot 页拷贝 | 1 | `0xfffffe000abba0f4` | 页表/页描述符翻译 PA；经 CPU copy-window (pmap_cpu_windows_copy_addr) 访问，不直接用 kv 写任意页 |
| `0xfffffe000adb050c` | CPU copy-window 页映射辅助 | 6 | `0xfffffe000adb0604`,`0xfffffe000adb06fc`,`0xfffffe000adb0740`,`0xfffffe000adb0780`,`0xfffffe000adb07d0`,`0xfffffe000adb0898` | x0 为页物理地址（调用者来自 vm_page/zone 分配页或 stackshot 页表翻译）；phystokv 用于 copy-window 内部页表/页帧访问，映射目标为内核 CPU copy-window 而非用户空间 |
| `0xfffffe000adb0a80` | CPU copy-window 页映射辅助 | 1 | `0xfffffe000adb0b7c` | x0 为页物理地址（调用者来自 vm_page/zone 分配页或 stackshot 页表翻译）；phystokv 用于 copy-window 内部页表/页帧访问，映射目标为内核 CPU copy-window 而非用户空间 |
| `0xfffffe000abecc88` | 启动/preoslog | 1 | `0xfffffe000abeccf4` | preoslog 物理缓冲地址（启动期/低 32 位） |
