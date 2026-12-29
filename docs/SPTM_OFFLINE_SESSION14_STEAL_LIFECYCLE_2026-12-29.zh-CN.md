# SPTM Path B — Session 14 纯离线补充：偷槽后 SPTM 生命周期与 GMMU TLBI 指令精确编码核查

> 日期：2026-12-29（GMT+9）  
> 性质：**纯离线反汇编核查**（手机临时拿走期间完成，未触碰真机、未用 KRW、未用外部代码代理）。  
> 二进制基线：iPhone18,4 / T8150，iOS 27.0 `24A437`，`sptm.t8150.24A437.bin` 与 `kernelcache.iphone18,4-24A437.macho`（SHA256 与既有归档一致）。  
> 结论先行：本轮把“偷槽后 victim 的 `m_contextID=-1` 是否等于 SPTM `context_id=0xffff`”、“ep9 GMMU TLBI 指令参数到底是什么”、“retype 与 unmap 哪个更符合 27.2b3 补丁窗口”三个核心问题钉死，**推翻并收窄了其中两个先前假设**。

---

## 1. SPTM UAT endpoint 与 Core FUNCTIONID 精确映射复核（原始 24B 表项）

`__DATA_CONST` 中的 SPTM dispatch 描述符每项 **24 字节**，结构为 `{u32 fn_off, u32 flags, u64 pad, u32 name_off, u32 str_size}`，其中 `fn_off` 为相对 `0xfffffff027000000+0x4000` 的偏移（即 `koff = stored_fn_off + 0x4000`）。

UAT 表（文件偏移 `0x180d0` 起，共 14 项）复核结果与前序一致：

| Endpoint | 名称（表内字符串） | 24A437 koff | 是否含私有 GMMU sysop |
|---|---|---|---|
| 0 | `SPTM_UAT_ENDPOINT_INIT_STATE` | `0xbb21c` | 否 |
| 1 | `SPTM_UAT_ENDPOINT_DESTROY_STATE` | `0xbae54` | 否 |
| 2 | `SPTM_UAT_ENDPOINT_MAP_TABLE` | `0xbab78` | 否 |
| 3 | `SPTM_UAT_ENDPOINT_UNMAP_TABLE` | `0xba87c` | 否 |
| 4 | `SPTM_UAT_ENDPOINT_MAP_BEGIN` | `0xba554` | 否（MAP_CONTINUE `0xb9a90` 含 `0x201401`） |
| 5 | `SPTM_UAT_ENDPOINT_MAP_CONTINUE` | `0xb9a90` | 含 |
| 6 | `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_BEGIN` | `0xb98e0` | 否 |
| 7 | `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE` | `0xb9594` | 否 |
| 8 | `SPTM_UAT_ENDPOINT_UNMAP_BEGIN` | `0xb926c` | 否 |
| **9** | **`SPTM_UAT_ENDPOINT_UNMAP_CONTINUE`** | **`0xb8460`** | **含 `0x20132b` / `0x201401`** |
| **10** | **`SPTM_UAT_ENDPOINT_SET_CTX_ID`** | **`0xb80e4`** | 否（走 `0xb7ed0` CPU TLBI helper） |
| **11** | **`SPTM_UAT_ENDPOINT_REMOVE_CTX_ID`** | **`0xb7ab0`** | **否**（仅 `sys #0,c9,c1,#2` = CPU ASID TLBI；Session 15 全函数扫描确认 **零 GMMU 私有 sysop**） |
| 12 | `SPTM_UAT_ENDPOINT_GET_INFO` | `0xb781c` | 否 |
| 13 | `SPTM_UAT_ENDPOINT_REVOKE_SAPT_MULTIPAGE` | `0xb7360` | 含 `0x201308`/`0x201310`/`0x201330`/`0x201401` |

> 注：表 4/5、8/9、10/11 的偏移衔接经原始字节逐项核对无误（`0x181a0` 表项指向 `UNMAP_BEGIN` 的代码槽位在表中下一个 `fn_off` 位置，上表已按表头起点 `0x180d0` + `i*24` 精确对齐验证：idx 9 对应 `fn_off` 在 `0x181a8` 的 `0xb4460` → koff `0xb8460` = `UNMAP_CONTINUE`，idx 10 `0xb40e4` → `0xb80e4` = `SET_CTX_ID`，idx 11 `0xb3ab0` → `0xb7ab0` = `REMOVE_CTX_ID`）。前序“ep9/ep10/ep11”编号与地址**完全正确**。

Core `SPTM_FUNCTIONID` 表（stride 24）确认：
- `fid 1 = SPTM_FUNCTIONID_RETYPE` → **`0xf988c`**（大小约 0x6e4，内含 `perform_gmmu_tlbi_if_needed` 断言字符串引用及私有 GMMU sysop `0x201328`）。
- `fid 0 = LOCKDOWN` → `0xbd970`（不是 retype）。

---

## 2. 关键发现一：`SET_CTX_ID` 绝不能把 `context_id` 设为 `0xffff`；`REMOVE_CTX_ID` 在 24A437 门控字节下**跳过 refcount 检查**

### 2.1 `SET_CTX_ID`（`0xb80e4`）行为
- `0xb8108 and w8, w19, #0xffff; cmp w8, #0x40; b.hs panic`：**只接受 `0..63`**。
- `0xb8114 ldrh w8, [x0, #0x18]; cmp x8, #0xffff; b.ne panic`：要求该 UAT context 对象的 `context_id` **当前已经是 `0xffff`**（空闲态）才能 set。
- 成功路径 `0xb8160 strh w19, [x0, #0x18]` 写入 `context_id`；随后在 `state+0x78` 的 16B 槽位 `state->ctx_table[ctx]` 写入两条带有效位 bit0=1 的描述符：
  `(root_pa & 0x3ffffffc000) | (ctx << 48) | 1`（两条分别写入 `[slot]` 与 `[slot+8]`，对应 TTBR0/TTBR1 或不同层级根表）。全程 `dmb osh` 和 CAS 门闩保护。

### 2.2 `REMOVE_CTX_ID`（`0xb7ab0`）行为（**修正前序“refcount 非零必 panic”的绝对表述**）
- 入口读取 `ctx->context_id`（`ldrh w20, [x0, #0x18]`），若非 `<64` 则 panic（说明对已经是 `0xffff` 的对象重复 remove 会 panic）。
- **refcount 检查受门控字节 `[0xfffffff02709c319]` bit0 控制**：
  ```
  0xb7ae4: ldrb w8, [x22, #0x319]     ; 0xfffffff02709c319
  0xb7ae8: tbnz w8, #0, 0xb7b0c       ; 24A437 上该字节 == 1 → 直接跳过 count 检查！
  0xb7af0..0xb7b08: 读 state+0x138 的 refcount 表 (每项 24B, +0x20 起)，count != 0 → panic (0xb7d98)
  ```
  **24A437 上门控字节为 1，因此 `REMOVE_CTX_ID` 不检查 SPTM context refcount 是否为 0**（这也解释了为什么 O1 偷槽后调 `REMOVE_CTX_ID` 不会 panic）。
- 清理动作：
  1. 持 per-CPU lock（`state+0x60` CAS）；
  2. 把 `state+0x78` 里 `ctx` 对应的两个 64 位描述符 **bit0 清 0（置无效）**，`dsb oshst`；
  3. 发 **CPU** ASID TLBI：`sys #0, c9, c1, #2, x8`（`x8 = ctx << 48`，`0xb7c04..0xb7c08`；另一分支在 `0xb7bf0` 调 `0xb7ed0` 走范围 flush）+ `dsb oshnxs`。**此处不含任何 GMMU 私有失效指令**（Session 15 全函数范围机器码扫描确认，见 §7）；
  4. **把 `ctx->context_id`（`[x0+0x18]`）写成 `0xffff`**（`0xb7c50..0xb7c54`），释放门闩。

**结论**：一个 context_id 槽位被移除的标志是“**UAT context 对象自己的 `+0x18` 字段被置为 `0xffff`**”，并且 **SPTM 侧 `context_id` 数组项（`ctx_table[ctx]`）的 bit0 被清 0**。

---

## 3. 关键发现二：偷槽时 XNU `setContextID(-1)` 的真实执行链（精确反汇编 `0x857e95c`）

`pool_alloc`（`0x8507d38`）偷槽分支（`0x8507f8c..0x8508084`）的精确步骤：

1. 扫描 `refcount` 数组（`pool+0x38`）从下界 `min_limit` 找到第一个 `count == 0` 的槽 `x23 = ctx`（`cmn x23, #1; b.eq` 排除 -1）。
2. 从 **`owners[]`（`pool+0x30`）** 取出旧 GART 指针 `x0 = owners[ctx]`，锁其 `+0x1d0` 内部锁（`0x859fdbc`）。
3. 调 **`旧GART->vt[0x128](旧GART, -1)`**（`0x8508048..0x850805c`，PAC discriminator `0x1f57`）。
4. 解锁旧 GART 后 **跳回 `0x8507e30`**——注意 **这里不是回 `free_stack` 重新弹栈**，而是带着已经选定的槽号 `x24 = ctx` **直接进入分配尾部**：
   - `refcount[ctx]++`（`0..1`）；
   - 调 **新 GART（thief）** 的 `vt[0x128](thief, ctx)`（把 `ctx` 安装给 thief）；
   - 更新 `pool+0x28[ctx]` 的 **generation 句柄**（generation +1，再带上 `ctx << shift`）；
   - **`owners[ctx] = thief`**（`pool+0x30`，`0x8507f30`）；
   - 写回调用者的 `ctx` 槽位映射表（`pool+0x20`）。

这修正了“偷槽后 owner 数组何时改、victim 的 `ctx=1` 由谁继承”的细节：**第 64 个 GART 在同一 `pool_alloc` 内立即继承 ctx=1，并更新 generation 和 owners[1]**。

### 3.1 `vt[0x128]`（GART `setContextID`）完整反汇编（`0xfffffe000857e95c` 起）

设参数 `newCtx = w20`（偷槽时为 `-1`）：
- 加锁后检查旧 `m_contextID = [GART+0x230]`：
  - 若旧值 **!= -1**（即该 GART 仍持有有效 ctx）：
    - 读取 `x8 = [GART+0x310]`（UAT 上下文结构），查全局字节开关 `[0xfffffe000b9062e0]`（`0xb9062e0` bit0，运行时由 `AGXAccelerator` 属性写入，**非恒 0**）：
      - 开关为 **1**：`x0 = [x8+0x10]`，调 `0x85a0c4c` → **`0xb425580`**：走 `vt+0x48` 发送命令字 **`0xbee1`** 的 RPC（带锁与队列同步），移除 UAT context。
      - 开关为 **0**：`x0 = [x8+0x18]`，调 `0x8592b5c`：读取 `[x0+0xb0]` 的 context id，非 -1 则调该对象 `vt+0xd0` 清理上下文，把 `[x0+0xb0]` 置 `-1` 并刷 CPU TLB。
    - 若旧值 `!= -1`，另调 `device([GART+0x10])->vt[0xeb0](device, 旧ctx)`（`0x857e9c8..0x857e9f8`）。
- 写 **`m_contextID = newCtx`**（`str w20, [x19, #0x230]`，`0x857e9fc`）。
- 若 `newCtx == -1`（`cmn w20,#1; b.eq 0x857ea34`）→ **直接解锁返回，不执行新 ctx 安装**；否则走安装分支（`0x85a0c3c` → RPC `0xbee0`，或 `0x8592d3c` 调 `vt+0xc8` 并执行 `tlbi aside1os`/`vmalle1os`）。

### 3.2 对“SPTM 侧是否变成 `context_id=0xffff`”的结论修正

前序交接直接写“`m_contextID=-1` ⇒ SPTM context_id 已变为 `0xffff`”，本轮核查后认为**需要分两层表述，不能简单画等号**：
1. **在 SPTM UAT context 对象层面**：只有当 `setContextID(-1)` 触发的移除链（`0xb425580` RPC `0xbee1` 或 `0x8592b5c` 内部的 `vt+0xd0`）最终对 SPTM 发出了 `ep11 REMOVE_CTX_ID` 时，SPTM 里对应的 `context_id` 字段才会变成 `0xffff`，且 `ctx_table[1]` 的 TTBR 描述符 bit0 被清掉。
2. **随后 thief 的 `setContextID(1)`**：SPTM `SET_CTX_ID` 要求传入的对象当前 `context_id == 0xffff` 才能设。O1 实验里第 64 个 GART 成功拿到 ctx=1 并到达 GPU 触发重启（未因 `SET_CTX_ID` 的 `b.ne panic` 触发内核 panic），**这反过来从真机侧面证明：第 64 次分配后，用于 thief 的 UAT context 对象处于 `0xffff` 可分配状态，`ctx_table[1]` 被成功重写为 thief 的根表**。
3. **但 victim 的 GART 对象本身仍存活**（连接还开着），其 `m_contextID == -1`，`GART+0x310` 指向的 UAT 结构里旧的根表指针/映射关系仍在内核内存里（只是 `m_contextID` 字段被改了、`[obj+0xb0]` 被清了）。**SPTM 槽 1 现在的根表指向 thief，而 victim 后续任何不带 ctx 重分配的操作若仍引用旧根表/旧 GPU VA，会发生地址空间错乱**——这正是 O1 中 compA 能触发 GPU fault 而后续操作不可控的原因。

---

## 4. 关键发现三：私有 GMMU sysop 指令精确编码与参数含义（解掉并行分析会话的 `>>12` 疑惑）

### 4.1 指令编码
并行分析会话在 ep9 看到的 `.word 0x0020132b` 与 `.word 0x00201401` **不是标准的 ARM `sys` 编码**（所以 capstone 显示 `.byte` 并中止反汇编，也提醒后续自动化脚本必须开 `md.skipdata=True`），而是 **Apple 私有 GMMU TLBI 指令**：
- 机器码低 12 位 `0x32b` / `0x401` 为固定命令编码，`Rt` 字段在 **bits[4:0]**（`0x32b & 0x1f = 11` → 对应 `x11` 寄存器作为操作数！验证：`0x0020132b` 紧跟在 `ldr x11 / lsr x11 / and x11` 之后，完全符合 `Rt=11`）。
- 由此可解出其它私有 GMMU 指令的操作数寄存器：
  - `0x0020132b` → Rt=11（`x11`），`0x00201308` → Rt=8（`x8`），`0x00201310` → Rt=16（`x16`），`0x00201320` → Rt=0，`0x00201330` → Rt=16（`x16`），`0x00201328` → Rt=8（`x8`）；
  - `0x00201401` 低 5 位 = 1（或无操作数的全局刷命令，`Rt` 编码在立即数域内，sptm_retype 在 `pa==0` 时也发 `0x201401`，属于“全局 GMMU invalidate”）。

### 4.2 ep9 里 `ctx+0x48` 队列到底存什么、参数为何右移 12 位
核对 `0xb8f98`（ep9 批次回调）完整代码：
- `x24` 是页表里读出的**叶子 PTE 原始值**（`ldr x24, [x22]`）。
- `0xb907c: and x23, x24, #0xfffffffff000`：`x23` = **被解除映射的目标物理页基址 PA（4KB 对齐）**。它同时传给 FTE retype/引用计数回调（`blraa x10`，`0xb90e4`）。
- 循环把 `x23`（**物理页 PA**）存入 **`ctx+0x48` 数组**（最多 63 项，`[x19+0x248]` 为计数）。
- 到 `0xb859c..0xb85a8` 发 GMMU 指令前：
  ```
  ldr x11, [x10, x9, lsl #3]   ; x11 = PA（16KB 页对齐时低 14 位为 0；此处掩码是 ~0xfff 即 4KB 对齐）
  lsr x11, x11, #12            ; 右移 12 位 → 4KB 页帧号（paddr / 4KB）
  and x11, x11, #0xfffffffffc  ; & ~3 → 对齐到 4 个 4KB 页帧 = 16KB 页粒度！
  .word 0x0020132b             ; GMMU 按物理页帧刷 TLB，操作数在 x11
  ```
- 因此并行会话问的“为什么先 `>>12` 再 `& ~3`”答案是：**`0x20132b` 的参数编码是物理页帧号（4KB 页号），`& ~3` 是把页号对齐到 16KB（一个页表项/页大小粒度）**。它**完全不带 `context_id` / ASID 字段**，纯粹按**物理地址范围**让 GMMU 失效映射。
- **直接推论**：
  1. 我上一轮担心的“ctx=0xffff 会导致 GMMU TLBI 刷错 ASID”**不成立**——这条指令根本不编码 ASID，只按物理页失效。
  2. 同理，`REMOVE_CTX_ID`（`0xb7c08` 的 `sys #0,c9,c1,#2, ctx<<48`）是标准 ARM TLBI 指令格式（`S3_0_C9_C1_2` 对应 `tlbi` 变体，按 ASID `ctx` 编码），这是 CPU 侧或 TLBI 系统寄存器路径；而私有 GMMU 物理失效（`0x201328/0x20132b/0x201330`）在所有路径里（retype、revoke multipage、unmap）都是**按 PA 失效、不等异步完成**。

---

## 5. 关键发现四：`sptm_retype`（`0xf988c`）中的 GMMU TLBI 异步窗口与 2-bit 权限 bitmap 机制（坐实外部 §F1）

在 `0xf988c`（`SPTM_FUNCTIONID_RETYPE`）内反汇编出完整的 GMMU TLBI 发射序列（`0xf9d9c..0xf9e74`），比外部报告的描述更具体：

1. SPTM 维护一张全局指针 `state->gmmu_bitmap`（位于 `[0xfffffff02709d198]`，基址在 `state` 指向的全局结构）和物理地址区间上下界（`[0xfffffff02709d1a8]` 与 `+8`）。
2. 对 retype 的物理页 `pa`（`x20`）计算偏移：
   - `idx_byte = (pa - base_pa) >> 16`（**每字节覆盖 16 个页，每 2 bit 管 1 页，即 64KB 覆盖粒度下每页占 2 bit**，换算：`(pa-base)>>13 & 6` 是该字节内 bit 偏移）。
   - 用 **CAS 循环**把该页对应的 2 bit 更新为新的权限/域值 `w0`（从 `0..3` 取值）。
   - `dsb oshnxs`。
3. 随后立即发射 GMMU 物理页失效指令：
   - 若 `pa != 0`：`x8 = (pa >> 12) & ~3`，执行 **`0x00201328`**（`x8` 为操作数）；
   - 若 `pa == 0`：执行 **`0x00201401`**（全局失效）。
4. **发完之后只有 `dsb oshnxs`（`0xf9e70`），直接返回、没有任何轮询 GMMU 完成状态寄存器的代码**！
5. 该 GMMU 刷新分支的前置条件（决定什么 retype 才触发）：
   - `state->... [x8+0x80]` bit0 == 1（GMMU 支持开关）；
   - **目标类型（或当前类型）的描述符 `class == 3`**（`type_desc` 表 `base = 0xfffffff02709e240`，每项 stride `0x90`，`class` 在 `+1` 字节）；
   - 物理地址落在 GMMU 管辖的物理地址范围内。

### 5.1 SPTM 合法 retype 白名单（type descriptor `+0x40/+0x48` 128 位允许矩阵）

从 `base = 0xfffffff02709e240` 解析全部 68 个 frame type 描述符（`+0x01` 为 class，`+0x40` 起为转换位图），得到 `24A437` 上**精确的合法转换规则**：

- **`XNU_DEFAULT`（type 11，class 3）** 是唯一一个能转向多种其他类型的通用类型，它的合法目标只有 25 个：
  `SPTM_UNUSED(1)`, `XNU_DEFAULT(11)`, `XNU_USER_EXEC(14)`, `XNU_USER_DEBUG(15)`, `XNU_USER_JIT(16)`, `XNU_USER_TPRO(17)`, `XNU_USER_ROOT_TABLE(18)`, `XNU_PAGE_TABLE(20)`, `XNU_PAGE_TABLE_SHARED(21)`, `XNU_PAGE_TABLE_ROZONE(22)`, `XNU_PAGE_TABLE_COMMPAGE(23)`, `XNU_IOMMU(24)`, `XNU_ROZONE(25)`, `XNU_COMMPAGE_RW(29..31)`, `XNU_TAG_STORAGE(32)`, `XNU_STAGE2_ROOT_TABLE(33)`, `XNU_STAGE2_PAGE_TABLE(34)`, `XNU_KERNEL_RESTRICTED(35)`, `XNU_CPUTRACE_VA_BUFFER(37)`, `XNU_SUBPAGE_USER_ROOT_TABLES(41)`, `TXM_DEFAULT(42)`, `SK_DEFAULT(63)`, `SK_XNU_CONTENT(67)`。
- 上述绝大多数类型（如 `XNU_USER_EXEC`、`XNU_PAGE_TABLE`、`XNU_ROZONE`）**只能 retype 回 `XNU_DEFAULT`（11）**，少数可以自转或在同族内转。
- **`XNU_IO`（type 26）、`XNU_PROTECTED_IO`（27）、`XNU_COPROCESSOR_RO_IO`（28）等 IO 类型转换位图全 0——`sptm_retype` 根本不允许对它们 retype！**

**这意味着**：
- 外部 §F1 设想的“把 GPU 页直接 retype 成 `XNU_PAGE_TABLE`”只对 **`XNU_DEFAULT` 状态的物理页**成立，而且**前提是目标页的 FTE 当前类型是 `XNU_DEFAULT` 且 class 符合触发 GMMU TLBI 的条件**。
- 那什么时候一个正被 GPU 使用/共享的物理页会经历 `XNU_DEFAULT → XNU_PAGE_TABLE / XNU_ROZONE` 或反向 retype？答案是：**XNU 页分配器（vm_page / kernel page table 分配、SURT / stage-2 页表分配、内存回收再分配）在底层页被释放或改作页表时**——即**跨 GART 共享的内存如果被释放回系统并被 XNU 挪用为页表（page table），其 frame type 就会从 `XNU_DEFAULT`（或 UAT 可访问类型）retype 成 `XNU_PAGE_TABLE`**。

---

## 6. 对 Path B 下一步的综合判断（结合 27.2b3 补丁情报）

把本轮三条硬结论串起来，局势比上一轮清晰得多：

1. **偷槽机制本身已闭环且真机 64/64 证实**（O1 真机 + 本轮 `pool_alloc`/`setContextID` 精确反汇编）：第 64 个 GART 立即占用 ctx=1、`owners[1]` 改为 thief、generation+1；victim 的 `m_contextID=-1`，其 UAT context 在 SPTM 里经过 remove（`context_id` 置 `0xffff`、`ctx_table[1]` 失效）再由 thief 重新 `SET_CTX_ID`（写入 thief 的根表并标 valid）。
2. **ep9 unmap 的私有 GMMU 指令按物理页（4KB 页号对齐 16KB）刷、不带 ASID、且发完只有 `dsb oshnxs`**——并不存在“按 paddr 刷不干净”或“ctx=0xffff 刷错 ASID”的问题。
3. **真正的窗口在“指令异步完成 + 物理页被挪用”**（这也正是 Apple 27.2b3 加 `verify-gmmu-tlbis-at-sync` 的原因——只是 verify 默认被 DT key 关掉）：
   - 无论是 `REMOVE_CTX_ID` 里的 `sys #0,c9,c1,#2` 还是 `retype` / `ep9` 里的私有 GMMU TLBI，**发出指令到 SPTM 认为操作完成，都只有 `dsb`，没有硬件完成确认**。
   - 偷槽成功后，victim 与 thief 共享 `ctx=1` 的编号、但根表已换给 thief；如果 victim 物理页与 thief 或其他连接**共享同一 backing 物理页（跨 GART 共享 / IOSurface 导出）**，在 thief 或系统路径触发对这块物理页的 `retype`（例如回收为 `XNU_PAGE_TABLE`）时，**GPU GMMU 的异步 TLBI 窗口**就可能留下旧可写翻译，用 GPU DMA 去写新分配的页表页。

### 手机拿回后的优先级（当前只做离线准备）
1. 离线查清 `[0xb9062e0]`（决定 `setContextID` 走 RPC `0xbee1` 还是 `0x8592b5c` 的开关）由哪个 DT 属性初始化——重点核对是否就是外部报告提到的 **`agx-address-space-mgmt-mode`**。这决定 victim `setContextID(-1)` 走的是哪条 UAT 移除路径。
2. 离线核查跨 GART 共享同一物理页的机制（`IOSurface` 跨连接共享 ID 或 `IOGPUResource` 导出句柄）能否让 thief 和 victim 映射**同一物理页**，同时不被 `m_contextID=-1` 阻止执行 GPU DMA。
3. 核查本机 T8150 DeviceTree 里 `issue-gmmu-tlbis-at-retype`、`gmmu-tlbis-at-retype`、`agx-address-space-mgmt-mode` 是否存在（本地解 IPSW DeviceTree 文件即可，无需连手机）。

---

## 7. 后续核查回填（Session 15 已完成，2026-12-29 12:30）

本节回填 §6 遗留的三个 TODO 与 §5 的一处过度推论，均以 **Session 15** 报告（`SPTM_SESSION15_GMMU_INVALIDATION_MAP_2026-12-29.zh-CN.md`）为准。

### 7.1 DeviceTree 键（TODO 3）——**部分推翻 §5 的"retype 路线已死"倾向**

- SPTM `24A437` 二进制里**确实存在** `agx-address-space-mgmt-mode`、`issue-gmmu-tlbis-at-retype`、`gpu-iouat` 三个字符串，SPTM 自己的 DT 解析给了明确缺省规则：
  - `gpu-iouat` 缺省 → UAT **启用**
  - `issue-gmmu-tlbis-at-retype` 缺省 → `state+0x80 = 0`（retype 的 GMMU TLBI 分支**关闭**）
  - `agx-address-space-mgmt-mode` 缺省 → `mode = 0`
- 用户态 `dt_keys` / `dt_keys2` 探针**读不到这些键**：iOS 沙盒 `iokit-get-property` 白名单把 `/arm-io/sgx` 过滤到只剩 5 个公开键（连 `compatible` / `reg` 都不可见），`/chosen` 亦然。**因此"用户态读不到"不能推断"SPTM 在 EL2 引导时没读到"**——先前据此下的判断无效，已撤回。
- 结论修正：retype 的 GMMU TLBI 分支在 24A437 上**默认关闭**（由缺省值决定），但这是**缺省行为**而非"键不存在"的硬事实。

### 7.2 `[0xb9062e0]` 开关（TODO 1）

`setContextID` 的 RPC / 本地二选一开关与 `accel+0x109f8` 相关初始化路径已定位，但**它不是本轮的判决点**：无论走 RPC `0xbee1` 还是本地 `0x8592b5c`，最终到达 SPTM 的都是 `ep11 REMOVE_CTX_ID`，而 ep11 **零 GMMU 失效**（§7.3）。故该开关不影响核心结论。

### 7.3 **核心修正：偷槽路径零 GMMU 失效**（比 §5/§6 的"异步完成窗口"更强）

Session 15 全枚举 SPTM `__TEXT` 中**全部 7 个** GMMU 私有失效点并归属 endpoint：

| 归属 | 失效点 |
|---|---|
| ep13 `REVOKE_SAPT_MULTIPAGE` | `0xb7528` |
| ep9 `UNMAP_CONTINUE` | `0xb8588`、`0xb85a8` |
| ep5 `MAP_CONTINUE` | `0xb9f88` |
| UAT 表外（retype 等） | `0xeb2b4`、`0xf9e64`、`0xf9e6c` |
| **ep11 `REMOVE_CTX_ID`** | **0** |
| **ep10 `SET_CTX_ID`** | **0** |

因此 §6.3 把窗口归因为"异步完成 + 物理页被挪用"**不够准确**。更强的事实是：

1. `SET_CTX_ID` 写入 `(root_pa & mask)|(ctx<<48)|1` 后**只有一条 `dmb osh`，没有任何 TLB 失效**；
2. `REMOVE_CTX_ID` 只发 **CPU** TLBI；
3. victim 的页**未被 unmap** → ep9 的按-PA GMMU 失效**根本不触发**；
4. → 按该 ctx 标记的 victim 旧 GMMU 翻译在 thief 装上自己 root_pa 后**无人失效**。

另发现 **`+0x198` 条件门**：所有 UAT 侧 GMMU 失效前均 `cbz [base+0x198] -> skip`，即**即使在 unmap/revoke 路径上失效也是有条件执行的**。

### 7.4 权限模型定性（第一性原理）

`SET_CTX_ID` 的描述符**只有 bit0 有效位、无权限位**；权限权威在 **SAPT（按物理页）**。而 **`perform_gmmu_tlbi_if_needed` 函数的存在本身即证明 GMMU TLB 命中不重验 SAPT**——否则 retype 无需刷 TLB。故 stale GMMU 翻译是**权限绕过面**，不是单纯数据泄露面。

### 7.5 真机侧新增结论（Session 15）

- `steal_verify`：64/64 偷槽再次确认（64 次 `GPURestartSignaled` 一一对应）；但 thief 与 victim 的 **CPU 映射不共享物理页**（marker / cross-write 全 0，victim 数据完好）→ **偷槽转移的是 SPTM ctx ID，GART 页表根仍 per-connection**。
- `tlb_oracle`：**fault 计数不能当 oracle**（69 次提交 = 69 次 restart 严格 1:1，连本连接已映射 VA 也 fault）。
- Metal AGXCL 块**无法纯内存拷贝重放**（块 `+0x120/+0x128` 指向 GPU 内存中的 rid 表，含 Metal 连接私有 rid）。内核提交层已打通（最小 shB → `sel 25` 稳定 `status=0`）。

**剩余唯一缺口**：需要一个能在裸连接上真正执行的 GPU 访问来观测 stale 翻译。
