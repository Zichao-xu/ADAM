# 离线核对：SPTM ep9 unmap 在 `context_id=0xffff` 下的 CPU / GMMU TLBI 行为（24A437）

日期：2026-12-29（纯离线，基于 `binaries/sptm.t8150.24A437.bin` 与 `kernelcache.iphone18,4-24A437.macho`）

## 1. 结论速览
修正旧交接文档中「`context_id == 0xffff` 时 unmap **0 条 TLBI**，从而确定性留下 stale TLB」的简化说法：
- **CPU `TLBI`（`sys` 指令）：确实 0 条。** `issue_tlbi_by_addr`（SPTM `0xfffffff0270b7ed0`）开头检查 `[ctx+0x18] == 0xffff` 即直接返回；函数体内发出的全部是 ARM 标准 CPU TLBI 系统指令（`sys #0, c9, c1/c5, #1/3/5/7` 等 thunk，机器码位于 `__TEXT_EXEC` 文件偏移 `0xb80d8` 等），参数高 16 位为 `context_id << 48`（ASID）。
- **GMMU 私有 TLBI：不因 `context_id == 0xffff` 跳过。** 同一 unmap 状态机里存在独立的 GMMU 刷新代码段，不检查 `context_id`。

## 2. SPTM 代码证据

### Endpoint 归属
`__DATA_CONST` endpoint 表（每项 0x18 字节）：
- `0xfffffff02701c1c0`：ep10 `SET_CTX_ID`（`0xfffffff0270b80e4`）
- `0xfffffff02701c1d8`：ep11 `REMOVE_CTX_ID`（`0xfffffff0270b7ab0`）
- `0xfffffff02701c1a8`：ep10 前一项 = **ep9**（`0xfffffff0270b8460`，状态机处理 `[ctx+0x20]` state 1/2/3/4/5）

### ep11 `REMOVE_CTX_ID`（`0xb7ab0`）
- 偷槽时调用：校验 `ctx < 0x40` 且 SPTM refcount 表 `count[ctx] == 0`（注意：`[x21+0x1f8]+0x138` 是 **SPTM 侧** context refcount 表，与 AGX pool 的 refcount 不同；AGX pool 偷槽分支触发时 SPTM 侧 count 为 0，所以未 panic）。
- 在 `0xb7bc4` 对 `ctx` 调一次 `issue_tlbi_by_addr`（`x1=0x1000000000, x2=0x6000000000`，大范围刷 CPU TLB ASID `ctx<<48`），或执行 `sys #0, c9, c1, #2`（`x8 = ctx<<48`）；随后 `strh 0xffff, [x0, #0x18]` 将 SPTM `context_id` 置为 `0xffff`。**PTE 完整保留。**

### ep9 状态机（`0xb8460`）的 GMMU TLBI 段
- state 1（`0xb84a0`）：以回调 `0xb8f98` 调用 `0xb87ac` 遍历批次中的 UAT 页表项。在回调内（`0xb907c..0xb9104`）：
  - 对拆下的 PTE（`x24`）取 `x23 = x24 & ~0xfff`（物理页基址），执行 FTE/refcount 回调后，把 `x23` 写入 `ctx+0x48` 数组并累加 **`[ctx+0x248]`**（最多 0x40=64 项），**全程未读取/检查 `[ctx+0x18]`（`context_id`）**。
- state 2（`0xb84e4`）：
  - `0xb84f8..0xb8528`：对 `[ctx+0x250]` 批次列表调 `issue_tlbi_by_addr` → `context_id==0xffff` 时全部跳过（CPU TLB 不刷）。
  - `0xb8538` 起：`x8 = [ctx+0x248]`（GMMU 队列计数）：
    - 若 `x8 == 0`：跳过 GMMU 循环；
    - 若 `1 <= x8 <= 0x3f`：`0xb859c..0xb85b4` 循环读取 `ctx+0x48[i]`，执行原始字为 **`0x0020132b`** 的 Apple 私有系统指令（capstone 显示为 `.byte`，非标准 ARM 指令，属 op0=0 Apple 扩展系统指令空间）；
    - 若 `x8 > 0x3f`（>63 个页）：`0xb8588` 执行原始字为 **`0x00201401`** 的 Apple 私有系统指令（对应全局/大批量 GMMU 刷新）；
    - 最后 `0xb85b8` 清零 `[ctx+0x248]`。此段同样**没有 `context_id == 0xffff` 检查**。

### IOUAT / GART 侧配合
- `AGXSecureGart::unmapFromThisGart`（`0x857d6ec`）在 `m_contextID == -1` 时：跳过 GART bitmap `ldsetal`、跳过 `pool->refcount[ctx]` 增减、跳过 `global_locks[ctx]` 加解锁；仍正常走 `IOUAT::unmap`（`0xb425bc8` 入队 `{va,desc,len}`）并调 `commitUnmaps`（`0xb424554` → `0xada3cec` 发 PPL/SPTM unmap ioctl）。IOUAT 本身不含任何 `sys` TLBI 指令（TLBI 集中在 SPTM）。

## 3. 对 Path B 的影响
1. `m_contextID = -1` 的 victim GART 上 `sel 9` unmap **不会刷 CPU TLB**（若页表根也映射在 CPU UAT 且存在 CPU 侧缓存项），但**会对被拆 PTE 的页执行 GMMU 私有刷新（`0x20132b` / `0x201401`）**。
2. 因此 Path B 下一阶段必须先用真机实验确认：普通 GART 资源 `sel 9` unmap 时 `ctx+0x248` 是否非空、GMMU 旧 VA 翻译在 unmap 后是失效（GMMU fault）还是残留。
3. 若 GMMU TLBI 确实使旧 VA 失效，则「靠 `ctx=-1` unmap 不刷 TLB」路线在 GMMU 层面受阻，应转向：
   - 在 unmap 的 GMMU TLBI 与页表释放之间寻找**异步窗口**（`commitUnmaps` 分批/异步，或 `issue-gmmu-tlbis-at-retype` 的异步完成时序——外部资料已指出 27.2 新增的 TLBI completion verify 在 DT 中默认关闭）；或
   - 利用偷槽后 `m_contextID=-1` 状态在**其他生命周期路径**（如 GART teardown 跳过池归还、UAT 根页表释放与 `context_id` 重绑定竞态）上的副作用。
