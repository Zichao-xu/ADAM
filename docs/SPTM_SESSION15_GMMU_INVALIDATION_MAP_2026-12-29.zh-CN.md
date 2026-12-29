# Session 15 — GMMU 失效点全枚举与偷槽路径失效缺口（T8150 / 24A437）

日期：2026-12-29
目标：iPhone Air `iPhone18,4` / T8150，iOS 27.0 `24A437`（不升级）
方法：纯离线反汇编 + 纯用户态真机探针（全程无 KRW）
二进制：`sptm.t8150.24A437.bin`（`KBASE=0xfffffff027000000`，文件偏移 = koff − 0x4000）

---

## 0. 一句话结论

**AGX context pool 偷槽路径（`REMOVE_CTX_ID` → `SET_CTX_ID`）不执行任何 GMMU TLB 失效。**
全部 7 个 GMMU 失效点已枚举并归属到具体 endpoint，偷槽涉及的两个 endpoint 命中数为 **0**。

---

## 1. 第一性原理：为什么 GMMU TLB 是关键面

SPTM 的权限权威在 **SAPT（按物理页）**，不在 GART PTE 里。字符串证据：

```
sapt_update_permissions_uat_map
sapt_update_permissions_uat_unmap
sapt_update_permissions_uat_unmap_sync
VIOLATION_UAT_ILLEGAL_HW_FW_PERMS
VIOLATION_UAT_ILLEGAL_CACHED_MAPPING
VIOLATION_UAT_ILLEGAL_CACHE_FLUSH
```

关键推论：**`perform_gmmu_tlbi_if_needed` 这个函数的存在本身，就证明 GMMU TLB 命中不重新校验 SAPT。**
若每次 GPU 访问都重验权限，retype 时根本无需刷 TLB。Apple 专门实现该函数 = 承认 stale 翻译会绕过权限检查。

配套断言字符串（同二进制）：

```
perform_gmmu_tlbi_if_needed
%s: Only CPU pages may need a GMMU TLBI on retype
```

因此：**stale GMMU 翻译不是单纯的数据泄露面，而是权限绕过面。**

---

## 2. GMMU 私有指令编码

Apple 私有系统指令，op0=0，capstone 默认不识别（需 `md.skipdata=True`，按 4 字节匹配）：

| 机器码 | 语义 | 操作数 |
|---|---|---|
| `0x0020132b` | TLBI by PA | `Rt` = bits[4:0] → x11 |
| `0x00201330` | TLBI by PA（另一变体） | x16 |
| `0x00201328` | TLBI at retype | x8 |
| `0x00201401` | TLBI all（全局） | 无 |

PA 换算固定为 `lsr #12` 后 `and #0xfffffffffc`（4KB 页号 → 16KB 粒度对齐）。
**参数是物理页帧，不含 ASID。**

---

## 3. 全枚举：SPTM `__TEXT` 中全部 7 个 GMMU 失效点

扫描范围 `0xa0000..0x108000`（VA `0xfffffff0270a4000`+0x68000），4 字节步进。

| VA | 指令 | 归属 endpoint |
|---|---|---|
| `0xfffffff0270b7528` | TLBI_ALL（前有 `0x201330` by-PA 分支） | **ep13 REVOKE_SAPT_MULTIPAGE** |
| `0xfffffff0270b8588` | TLBI_ALL（>63 页时） | **ep9 UNMAP_CONTINUE** |
| `0xfffffff0270b85a8` | TLBI_BY_PA（≤63 页逐项） | **ep9 UNMAP_CONTINUE** |
| `0xfffffff0270b9f88` | TLBI_ALL | **ep5 MAP_CONTINUE** |
| `0xfffffff0270eb2b4` | TLBI_ALL | UAT 表外（其他模块） |
| `0xfffffff0270f9e64` | TLBI_RETYPE | UAT 表外（retype 路径） |
| `0xfffffff0270f9e6c` | TLBI_ALL | UAT 表外（retype 路径） |

### UAT endpoint 表（已核对）

表基址文件 `0x180d0`，stride 24B：`{u32 fn_off, u32 flags, u64 pad, u32 name_off, u32 str_size}`，`VA = KBASE + fn_off + 0x4000`。

```
ep0  0xfffffff0270bb21c  INIT_STATE
ep1  0xfffffff0270bae54  DESTROY_STATE
ep2  0xfffffff0270bab78  MAP_TABLE
ep3  0xfffffff0270ba87c  UNMAP_TABLE
ep4  0xfffffff0270ba554  MAP_BEGIN
ep5  0xfffffff0270b9a90  MAP_CONTINUE          <- 有 GMMU 失效
ep6  0xfffffff0270b98e0  PREPARE_FW_UNMAP_BEGIN
ep7  0xfffffff0270b9594  PREPARE_FW_UNMAP_CONTINUE
ep8  0xfffffff0270b926c  UNMAP_BEGIN
ep9  0xfffffff0270b8460  UNMAP_CONTINUE        <- 有 GMMU 失效
ep10 0xfffffff0270b80e4  SET_CTX_ID            <- 无
ep11 0xfffffff0270b7ab0  REMOVE_CTX_ID         <- 无
ep12 0xfffffff0270b781c  GET_INFO
ep13 0xfffffff0270b7360  REVOKE_SAPT_MULTIPAGE <- 有 GMMU 失效
```

---

## 4. 偷槽路径的失效缺口（核心结果）

按 4 字节步进匹配 `{0x0020132b, 0x00201401, 0x00201328, 0x00201330}`，全函数范围扫描：

| 函数 | 扫描范围 | CPU TLBI | GMMU 私有指令 |
|---|---|---|---|
| `REMOVE_CTX_ID` ep11 | `0xb7ab0` + 0x420 | ✅ `sys #0,c9,c1,#2`（`ctx<<48`）/ 走 `0xb7ed0` | **0** |
| `issue_tlbi_by_addr` | `0xb7ed0` + 0x214 | ✅ 范围失效 | **0** |
| `SET_CTX_ID` ep10 | `0xb80e4` + 0x37c | ❌ 仅一条 `dmb osh` | **0** |
| `UNMAP_CONTINUE` ep9（对照） | `0xb8460` + 0x300 | — | **2** |

对照组命中 2 条，证明扫描方法有效。

### 4.1 `SET_CTX_ID` 精确行为

```
要求 ctx < 64，且目标 UAT context 对象 +0x18 (u16 context_id) == 0xffff，否则 panic
x12 = (root_pa & 0x3ffffffc000) | (ctx << 48) | 1
x13 = (fw_root_pa & 0x3ffffffc000) | (ctx << 48) | 1
str x12, [state+0x78 + ctx*16]
str x13, [state+0x78 + ctx*16 + 8]
dmb osh                    <-- 唯一的屏障，无任何 TLB 失效
```

描述符里**只有 bit0 有效位，没有权限位** —— 权限完全由 SAPT 承载，印证 §1。

### 4.2 `REMOVE_CTX_ID` 精确行为

```
门控字节 [0xfffffff02709c319] bit0 == 1（24A437 实测为 1）
  -> 跳过 SPTM context refcount 非零检查
清 state+0x78[ctx] 两项 bit0
dsb oshst
若 context_id != 0xffff 且 flags&5：
    走 0xb7ed0 范围失效 或 sys #0,c9,c1,#2 (ctx<<48)   <-- 仅 CPU TLB
dsb oshnxs
context_id = 0xffff
```

### 4.3 缺口的完整论证

1. victim 的页**没有被 unmap** → ep9 的按-PA GMMU 失效**不触发**
2. 偷槽走 ep11 → ep10，两者**零 GMMU 失效**
3. thief 通过 ep10 把**自己的 root_pa** 装进同一个 ctx 号
4. GMMU TLB 中按该 ctx 标记的 **victim 旧翻译**无人失效
5. 由 §1，命中 stale 翻译**不重验 SAPT**

→ **构成权限绕过面，而非仅数据泄露。**

与 27.2b3（SPTM `820.40.23`）恰好给 `remove_ctx_id` / `sapt_update_permissions_uat_unmap_sync` / `prepare_fw_unmap_continue` 三处加 Dekker gate + `dmb ish` **精确吻合**。

---

## 5. 新发现：`+0x198` 门（此前未记录）

所有 UAT 侧 GMMU 失效前均检查 `[base+0x198] != 0`：

```
0xb74d0: ldr x16, [x12, #0x198]
0xb750c: cbz x16, -> skip_flush
0xb7510: dsb oshnxs
0xb7514: cbz x8, -> TLBI_ALL
0xb7518: lsr x16, x8, #0xc ; and #~3 ; 0x00201330
```

ep9 侧另有 `[0xfffffff02709d1c0]` 索引 + `[tbl+0x20] >= 2` 的条件。
**这意味着 GMMU 失效即使在 unmap/revoke 路径上也是有条件执行的**，进一步扩大了 stale 窗口。

---

## 6. 本轮真机结果（纯用户态，无 KRW）

### 6.1 内核提交层已打通（sc_fullflat v4→v14）

三个精确阻塞逐一定位并修复：

1. **`Invalid eIOGPUKernelCommands enum (command_id=3)`**
   type 0 段顶层块走 `IOGPUCommandQueue::processSegmentKernelCommand`（`0xa0abb38`），**只接受 command_id 0/1**。walker `0xa0abcdc` 严格按 `[ptr+4]` 块长步进，`end` 必须停在块尾，不能拼 SignalEvent。

2. **`kernelCommandStart(172) or kernelCommandEnd(1028) exceeds kernelCommandDataSize(16384)`**
   反汇编 `processCommandBuffer` 校验段（`0xa0ac300`）证明这是**误导性日志**：真正越界的是 `shB+0x20` extraSize（拷 Metal 原始 shB 时带入 =1，而 extra 数据界初始为 0）。打印的 start/end/DataSize 其实都合法。

3. **修复：最小 shB**（全零，只写 `+8=1`、`+0xc=0x80000000`、`+0x18=start`、`+0x1c=end`、`+0x20=0`、`+0x2c=0`）
   → **`sel 25` 稳定 `status=0`**，内核接受提交。

页级读取（16KB 粒度，8 个 VA 字段邻域 + 两轮嵌套指针扩展）：blit/comp 各 **17 页全 ok、0 失败**，彻底消除 v3 的跨空洞 GPU fault。

### 6.2 Metal AGXCL 块无法纯内存拷贝重放（否定）

根因：块 `+0x120/+0x128` 是**指向 GPU 内存中 rid 表的指针**，`0x855c4a4` 按 `[ptr+index*2]` 读 u16 rid，`0xa0798d0` 查表。`0xe0028` 处 rid=`0x160` 等是 Metal 连接私有资源。

尝试与否决：零 rid / 换 ownRid / 零 ibCount(`+0x88`) / 零内部描述符 / 全零 header
→ 分别得到 `status=0` 仍 fault、`status=0x100`（parser 拒绝，subtype 在 `+0xa0` 被误清）、`status=8`。

**结论：Metal 块深度耦合 Metal 驱动内部状态，放弃重放路线。**

### 6.3 steal_verify：偷槽转移 ctx ID，页表根仍 per-connection

`docs/evidence/2026-12-29/steal_verify.log`：victim 写 marker `DEAD0000..` → 63 连接各提交 1 次 → 第 64 thief。
**64 次 GPURestartSignaled 一一对应，偷槽再次确认。**

但 thief 读 marker = 0、cross-write（thief 写 `BEEF0000` → victim 读）= 0，victim 自身 marker 完好。

→ **偷槽转移的是 SPTM context ID；GART 页表根仍 per-connection。**
thief 与 victim 的 `ownVA` 数值同为 `0x10000000000` 但映射到不同物理页，**CPU 侧不共享**。
可利用面在 **GPU 侧 stale GMMU TLB**，不在 CPU 映射。

### 6.4 tlb_oracle：fault 计数不能当 oracle（否定）

`docs/evidence/2026-12-29/tlb_oracle.log`：A(已映射 VA)/B(未映射 VA) 对照 + victim 16MB + 62 filler + thief 三次提交 + fresh-ctx 对照。

**69 次提交 = 69 次 GPURestartSignaled，严格 1:1。A（本连接已映射 VA）同样 fault。**

→ compA 无论把 8 个 direct-VA 槽改成什么都会因 Metal 私有 rid 引用而 fault，**fault 计数无法区分映射状态**。

---

## 7. 当前状态与剩余缺口

**已坐实（离线可复核）**
- 全部 7 个 GMMU 失效点及归属
- 偷槽路径 ep11/ep10 零 GMMU 失效
- GMMU TLB 命中不重验 SAPT（由 `perform_gmmu_tlbi_if_needed` 存在性推断）
- `+0x198` 条件门
- 与 27.2b3 补丁位置的精确对应

**已坐实（真机）**
- 64/64 偷槽发生，无 panic，设备保持 24A437
- 内核提交层 `status=0`
- 偷槽转移 ctx ID 而非页表根

**仍缺的一环**
需要一个**能在裸连接上真正执行的 GPU 访问**来观测 stale 翻译。
fault 计数已证明不可用；Metal 块重放已封死。

候选方向：
1. 手工构造 AGXCL 最小子集命令（需继续逆 subtype 3 的 firmware 提交格式）
2. 让 Metal 队列绑定到裸连接 qid
3. **换观测面：直接打 unmap 与 remove 的并发窗口**（不依赖 GPU 执行，直接对应 b3 补丁位置）

---

## 8. 复现要点

```python
# GMMU 失效点枚举
GMMU = {0x0020132b, 0x00201401, 0x00201328, 0x00201330}
data = open('sptm.t8150.24A437.bin','rb').read()
for i in range(0xa0000, 0x108000, 4):
    w = struct.unpack_from('<I', data, i)[0]
    if w in GMMU:
        print(hex(0xfffffff0270a4000 + (i - 0xa0000)))

# UAT endpoint 表
for i in range(14):
    fn, fl, pad, nm, sz = struct.unpack_from('<IIQII', data, 0x180d0 + i*24)
    print(i, hex(0xfffffff027000000 + fn + 0x4000))
```

探针：`research/sptm_probes_2026-12-29/{sc_fullflat,steal_verify,tlb_oracle,dt_keys2}`
证据：`docs/evidence/2026-12-29/sc_fullflat_v5_status0.log 等`、`docs/evidence/2026-12-29/steal_verify.log`、`docs/evidence/2026-12-29/tlb_oracle.log`
