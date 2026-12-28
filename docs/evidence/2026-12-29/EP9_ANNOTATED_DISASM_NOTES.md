# SPTM `24A437` ep9 / ep11 注释反汇编笔记（UAT unmap 与 GMMU TLBI 队列）

> 基于 `sptm.t8150.24A437.bin` 静态反汇编；VA 为固件 preferred base（image base `0xfffffff027004000`，`__TEXT_EXEC` 起 `0xfffffff0270a4000`）。
> 仅归档关键片段与语义注释，完整上下文用 capstone/objdump 按 VA 复核。

## 1. Endpoint 表定位（`__DATA_CONST`）
每项 `0x18` 字节（`+0` flags，`+8` PAC 签名函数指针，`+0x10` 字符串偏移）：

| VA | 函数 VA | 身份 |
|---|---|---|
| `0xfffffff02701c1a8` | `0xfffffff0270b8460` | **ep9**（unmap sync / `sapt_update_permissions_uat_unmap_sync`） |
| `0xfffffff02701c1c0` | `0xfffffff0270b80e4` | ep10 `SET_CTX_ID` |
| `0xfffffff02701c1d8` | `0xfffffff0270b7ab0` | ep11 `REMOVE_CTX_ID` |

## 2. ep11 `REMOVE_CTX_ID`（`0xb7ab0`）偷槽相关流程
```asm
0xb7ad4: ldrh w20, [x0, #0x18]        ; UAT context_id (1..63)
0xb7ad8: cmp  w20, #0x40; b.hs panic
; 若 gate [0x2709c319] bit0 == 0，检查 SPTM 侧 context refcount 表 [state+0x138] 中 count[ctx]==0，否则 panic
0xb7b30: casab w10, w9, [x8]          ; 获取 UAT 全局锁
0xb7b4c: ...                          ; 清 context descriptor entry (16B) 的 bit0/bit1（保留其余位）
0xb7b94: ldrb w9, [x8, #0x80]         ; per-context generation 标志（若有则 ldaddb 递增 generation）
0xb7bb0: dsb oshst
0xb7bc4: ldrb w9, [x0]
0xb7bc8: mov w10, #5; tst w9, w10     ; UAT 类型含 CPU/GMMU 位 (1|4)
0xb7bd0: b.eq 0xb7dec (panic path)
0xb7bd4: ldr x9, [state, #0x1a0]; tbz w9, #0, 0xb7bfc
0xb7be4: mov x1, #0x1000000000; mov x2, #0x6000000000; mov w3, #0
0xb7bf0: bl issue_tlbi_by_addr (0xb7ed0)  ; ctx 仍有效 -> 按 ASID (ctx<<48) 刷大范围 CPU TLBI
; 否则 0xb7c04: lsl x8, x8, #0x30; sys #0, c9, c1, #2, x8  (TLBI ASIDE1IS by ASID)
0xb7c0c: dsb oshnxs
0xb7c50: mov w8, #0xffff; strh w8, [x0, #0x18]   ; 将 SPTM context_id 置为 0xffff（在 TLBI 之后写！）
; 解锁、调用 0xe23a4 / 0xf0518 做页表帧记账收尾
```
要点：`context_id` 是在 CPU TLBI 执行完并 `dsb oshnxs` 之后才写成 `0xffff` 的；`REMOVE_CTX_ID` 本身不拆 PTE。

## 3. ep9 unmap 状态机（`0xb8460`）
### state 1：拆 PTE 并收集 GMMU 队列（`0xb8498..0xb84c8` + 回调 `0xb8f98`）
`0xb84a4` 把回调地址 `0xb8f98`（PACIA disc `0xc120`）传给 `0xb87ac` 遍历 `[ctx+0x28 .. ctx+0x30]` 批次区间：

回调 `0xb8f98` 内核心循环（`0xb900c..0xb9108`）：
```asm
0xb9014: ldr   x24, [x22]              ; x24 = 当前 UAT PTE 值
0xb9018: mvn   w8, w24; tst x8, #3
0xb9020: b.ne  0xb9160                 ; 非有效叶子 PTE 走其他分支
0xb907c: and   x23, x24, #0xfffffffff000  ; x23 = PTE 输出物理页基址（按 16KB 粒度掩码）
; 0xb9080..0xb90e4：若物理页落在特定窗口内，调 [table+0x18] 回调做 retype/refcount 处理
0xb90e8: ldr   x8, [x19, #0x248]       ; x19 = ctx 对象；x8 = GMMU 队列当前计数
0xb90ec: cmp   x8, #0x3f
0xb90f0: b.hi  0xb8ff8                 ; 队列已满 64 项则不再追加，继续下一轮
0xb90f4: ldur  x9, [x29, #-0x60]       ; x9 = ctx + 0x48（队列基址）
0xb90f8: str   x23, [x9, x8, lsl #3]   ; 把 x23 存入 ctx+0x48[idx]
0xb90fc: ldr   x8, [x19, #0x248]
0xb9100: add   x8, x8, #1
0xb9104: str   x8, [x19, #0x248]       ; 计数 +1
0xb8ff8: and   x8, x24, #0xfffffffffffffffc  ; 清 PTE 低 2 位（valid/table 位）后写回页表（在原循环中）
```
**关键事实：入队 `ctx+0x48` / `+0x248` 全过程不读 `ctx+0x18`（SPTM `context_id`）。** 因此 `context_id` 已被改成 `0xffff` 时，拆 PTE 依然会往这个队列塞值。
注意矛盾点（留待优先级 1 精确核对）：`ctx+0x48` 存的是 `x23`（`PTE & ~0xfff`，16KB 对齐物理地址），而发射处 `0xb85a0` 对队列元素又做了一次 `>> 12` 再 `& ~3`，可能是在组装 GMMU TLBI 的 address/page-size 编码（16KB 页帧 → 硬件操作数格式），不应直接武断称为「裸物理地址」。

### state 2：发 TLBI（`0xb84e4..0xb85e0`）
```asm
0xb84e4: ldr   x20, [x19, #0x28]       ; 批次项数
0xb84e8: dsb   oshst
0xb84f8..0xb8528:                       ; 遍历 [ctx+0x250] 的 {va, pages} 项调 issue_tlbi_by_addr
0xb851c: bl    0xb7ed0                 ; issue_tlbi_by_addr：内部 0xb7ef8 cmp ctx_id, #0xffff; b.eq return -> ctx==0xffff 时这里 0 条 CPU TLBI

0xb852c: adrp  x8, ...; ldr x8, [x8, #0x198]; cbz x8, panic  ; GMMU 全局结构体非空断言
0xb8538: ldr   x8, [x19, #0x248]       ; x8 = GMMU 队列计数
0xb8548: ldapr x10, [x9]               ; SPTM 特性位图（bit 11 必须置位，否则 panic）
0xb8574: ldrb  w9, [x11, #0x20]; cmp w9, #2; b.lo 0xb85b8    ; 平台/固件版本门控（>=2 才走 GMMU 指令）
0xb8580: cmp   x8, #0x3f
0xb8584: b.ls  0xb8590
0xb8588: .word 0x00201401              ; x8 > 63 时执行一次：capstone 不识别的 Apple 私有系统指令（原始字节 01 14 20 00）
0xb858c: b     0xb85b8
0xb8590: cbz   x8, 0xb85b8             ; 计数为 0 跳过
0xb8594: mov   x9, #0
0xb8598: add   x10, x19, #0x48
0xb859c: ldr   x11, [x10, x9, lsl #3]  ; 取队列元素（即 0xb90f8 写入的 x23）
0xb85a0: lsr   x11, x11, #0xc          ; x11 >>= 12
0xb85a4: and   x11, x11, #0xfffffffffc ; x11 &= ~3（32 位/64 位掩码清低 2 位）
0xb85a8: .word 0x0020132b              ; 执行 Apple 私有系统指令（原始字节 2b 13 20 00）；未写 Rt（不是 mov/mrs 类结果写回），操作数依赖寄存器（x0/x1/x11 等需按 A64 SYSop 编码位域核对）
0xb85ac: add   x9, x9, #1
0xb85b0: subs  x8, x8, #1
0xb85b4: b.ne  0xb859c
0xb85b8: str   xzr, [x19, #0x248]      ; 队列计数清零
0xb85bc: dsb   oshnxs                  ; 注意：dsb 不等异步 GMMU TLBI 硬件完成
```
后续 state 3（`0xb85f4`）有 `ldrh w8, [x19, #0x18]; cmp x8, #0x41; b.hs panic` —— 若执行流走到 state 3 且 `context_id == 0xffff`，`cmp #0x41` 无符号上 `0xffff >= 0x41` **会走 `b.hs` 到 `0xb8728` 触发 SPTM panic**！但正常顺序下 state 2 末尾（`0xb85c0..0xb85e0`）根据 `[ctx+0x40]` 和 `[ctx+0x319]` 把 `[ctx+0x20]` 置为 `3` 或 `4`：若置为 `4`（`[ctx+0x40]` bit0 != 0 时 `w8 = 4`）则跳到 `0xb863c` 跳过 state 3；若置为 `3`（`[ctx+0x40]` bit0 == 0 且 gate 字节 bit0==1 时 `w8 = 4`，gate==0 时 `w8=3`）则下一步进 state 3 会踩 `context_id == 0xffff` 的 `cmp #0x41` 边界。此风险点必须记录：**在偷槽受害者上做 unmap 有可能触发 ep9 state 3 的 context_id 上界 panic**。
