# T8150 SPTM UAT 端点与共享交接页逆向报告（A1-RE 最终版）

- 二进制：`/tmp/sptm_research/sptm.bin`，`BASE = 0xfffffff027004000`（本报告所有 VA 均为未 slide 的链接 VA）。
- 端点表 VA：`0xfffffff02701c0d0`，每项 24B `{ fn_ptr(PAC), flags, name_cstr_ptr }`，ep0–ep13 共 14 个有效端点。
- panic 函数：断言式 `0xfffffff02710511c`（参数：x0 = 错误码，stack[0]=func, stack[8]=file, stack[0x10]=line, stack[0x18..]=表达式名和值）；格式化 panic `0xfffffff0271050dc`（x0=fmt 字符串，栈传可变参数）。两者均不返回。

## 0. 执行摘要与最关键结论

1. **G 指针槽**：`[0xfffffff02709e1f8]` 存 `uat_instance`（全局状态结构 **G**）指针。`G+0x128` = gfx-handoff 物理基址，`G+0x130` = 页数（size>>14），**`G+0x138` = 共享交接页 H 的虚拟地址指针（`handoff_region`）**（G+0x138 处存的是指针，不是内嵌 H）。
2. **H 页布局**（证据指令见第 2 节）：`H+0` 写 `0x4B1D000000000002`；ep6/ep8 在 `H+8` 读 `micro_magic` 与该值比较；`H+0x18` = `active_ctx_id`（u32，初值 `0xffff`）；`H+0x20` 起是 **65 个 24B 的 flush 槽**：`slot(ctx) = H + 0x20 + 24*ctx`（ctx 合法 `0..64`），槽内 `+0`（u32）= `flush_state`（0 空闲 / 1 请求中 / 2 SPTM 已接管）、`+8`（u64）= `start_vaddr`（高 16 位可带 `0xDEAD...` 标记）、`+0x10`（u64）= `total_size`；**`H+0x638`**（u8）= **`powered_off`**（bootstrap 初始化为 **1**）。
3. **T8150 独有静态门控字节 `0xfffffff02709c319`（恒为 1）**：镜像初始数据即 `0x01`，SPTM 内唯一直接写入是 `0xfffffff0270bbc70 strb w8(1)` 写 1，没有任何地方写 0（直接地址引用扫描全覆盖；也无 adrp+add 指向其邻域结构体）。它控制所有 H 交接握手分支：
   - **ep6 `PREPARE_FW_UNMAP_BEGIN`**：因该字节为 1，入口 `0xfffffff0270b9904 tbz` 不跳，直接 **`return 0`**（空操作，不碰 state_object）。
   - **ep7 `PREPARE_FW_UNMAP_CONTINUE`**：因该字节为 1，入口 `0xfffffff0270b95c0 tbnz w8,#0,0xfffffff0270b98a0` **直接触发 `uat.c:2626` panic**（call VA `0xfffffff0270b98dc`）。因此 T8150 上单独调用 ep7 必崩。
   - **ep11 `REMOVE_CTX_ID`**：跳过 `flush_state != 0`（`uat.c:3623`）与 `active_ctx_id == context_id`（`uat.c:3705`）两处 H 检查；**但行号 2729/3460/3623/3705 在 T8150 二进制中全部真实存在**，分别是：ep7 flush_state 非零断言（2729）、ep9 unmap_continue flush_state==1 且 !powered_off（3460）、ep11 flush_state 非零（3623）、ep11 active_ctx_id 冲突（3705）。
   - **ep8 `UNMAP_BEGIN`**：跳过 `micro_magic` 检查（`uat.c:2807` 分支不可达）。
   - **ep9 `UNMAP_CONTINUE`**：跳过 phase 3 的 H flush 槽握手，unmap 清理后直接进入 phase 4，因此 `uat.c:3460` 在 gate=1 时不可达。
4. **状态锁 `UAT_STATE_LOCKED`**：不在 G/H，而是 **`state_object+0x1a` 的 `uint8_t current_state` 字节**在 CAS 加锁期间的瞬态值 **1**。辅助函数 `acquire_uat_state_object` VA = `0xfffffff0270cc6a8(handle, expected_state, allowed_types)`，用 `casab` 把 `current_state` 从 `expected_state` 改成 1；不匹配即 panic `uat_validation.c:102`（call VA `0xfffffff0270cc9b4`，字符串含 `UAT_STATE_LOCKED`）。

## 1. 全局状态结构 G（`uat_instance`，指针槽 `0xfffffff02709e1f8`）

| 偏移 | 类型 | 字段含义 | 关键证据 VA |
|---|---|---|---|
| 0x10 | u64 | `uat_instance->mode` = DT `agx-address-space-mgmt-mode`（0=Shared Mode, 1=Private Mode；D23AP DT=1） | str @ 0xfffffff0270bb928（属性串 0xfffffff027005b72）；GET_INFO 读 0xfffffff0270b7878/0x7928 |
| 0x18 | u64 | Shared Mode 全局数据指针（使用前调 0xfffffff0270e23a4 转换；要求 mode==1） | 0xfffffff0270cc6e4；0xfffffff0270b796c |
| 0x20..0x5f | u64[] | 各 TTBR/模式允许的虚拟地址范围下界与上界表（按 `(vaddr >> G[0x1a1]) & 1` 选槽） | helper 0xfffffff0270cccac（`add x13,x9,x12` 偏移 0x20/0x40 与 0x50/0x30） |
| 0x60 | u8 | `ttbat_lock`（mga_lock CAS 字节；0 -> (1|cpumask)） | 0xfffffff0270b7b34、0xfffffff0270b8150 |
| 0x78 | u64 | `ttbat_region` 映射基址（TTBAT 数组，每 ctx 16B：`+0` ttba0_entry，`+8` ttba1_entry，bit0=valid） | 0xfffffff0270bbc64 写入；0xfffffff0270b7b48 / 0xb8168 读取 |
| 0x80 | u8(bool) | DT `issue-gmmu-tlbis-at-retype`（D23AP DT=1） | 0xfffffff0270bb9bc 写入；0xfffffff0270b7b94 读取 |
| 0x82 + 2*ctx | u8×2 | retype TLBIS 计数器（每 ctx 2 字节，ep10 不加、ep11 各 ldaddb 加 1） | 0xfffffff0270b7b9c..0xbbac、0xfffffff0270b7c1c..0xc30 |
| 0x108 | u64 | 根表/特殊页 paddr（ep2/ep3 比较子表或父表 paddr，GET_INFO 9 读取并转 VA） | 0xfffffff0270bac60、0xfffffff0270b78a0 |
| 0x128 | u64 | `gfx-handoff` 物理基址（来自 DT `gfx-handoff-base`） | 0xfffffff0270bbcbc str x8,[x22,#0x128] |
| 0x130 | u64 | `gfx-handoff` 页数（`size >> 14`，要求 size >= 0x4000 且 16KB 对齐） | 0xfffffff0270bbd18 str x1,[x22,#0x130] |
| 0x138 | void* | **`handoff_region`（H 页的映射虚拟地址指针 H_va）**；当 gate byte==1 时 `0xfffffff0270bc590 tbnz` 跳过此处 str | 0xfffffff0270bc594 str x0,[x8,#0x138]；读取：0xfffffff0270b7af4、0xb8608、0xb9708、0xb92c4、0xb9938 |
| 0x140..0x19f | struct | gfx-data 区域描述数组（3 个槽位，每项 base/size） | 0xfffffff0270bbdbc 起 |
| 0x1a0 | u8(bool) | TLBI 方式选择：1 = 调 `issue_tlbi_by_addr`（0xfffffff0270b7ed0 按 VA 范围刷）；0 = 直接 `tlbi aside1osnxs`（按 ASID 刷） | 0xfffffff0270b7bd8（ep11）、0xfffffff0270b9114 等 |
| 0x1a1 | u8 | TTBR0/TTBR1 选择位移：`(vaddr >> G[0x1a1]) & 1` 决定访问 root_table[0] 还是 [1] | 0xfffffff0270b7f10（TLBI）、0xfffffff0270bac00（MAP_TABLE）、0xfffffff0270ccbd8 |
| 0x1a8 | u64 | GET_INFO(4) 返回值 | 0xfffffff0270b7998 |
| 0x1b0 | u64 | 最大 segment 数 / 表项数上限（`validate_uat_segment_number` 比较对象；GET_INFO(5)） | 0xfffffff0270ba5ec（ep4）、0xfffffff0270b930c（ep8） |
| 0x1b8 | u64 | 单次 CONTINUE 处理的映射数配额（map/unmap walker 分批阈值；GET_INFO 未直接列出） | 0xfffffff0270b967c、0xfffffff0270b8858 |
| 0x1c0 | u64 | `uat_instance->state_object_size`（状态对象页内步长；GET_INFO(8)） | 0xfffffff0270bc5a4 计算写入（`16*G[0x1b0] + 0x250`）、0xfffffff0270cc72c 读取 |

注：`G+0x1c0 = 16*G[0x1b0] + 0x250`（`0xfffffff0270bc598..0xbc5a4`），而 ep8 的段表副本也放在 `state_object+0x250`，与 G+0x1b8（CONTINUE 配额）相区分：G+0x1b0 是最大段数上限。

## 2. 共享交接页 H（`handoff_region`）精确布局与证据

- **H 基址获取**：`H = *(uint64_t **)(G + 0x138)`（先读 `[0xfffffff02709e1f8]` 得 G，再 `ldr xN,[Gx,#0x138]`）。物理页来自 DT `gfx-handoff-base`（存 G+0x128）。
- **Bootstrap 初始化序列**（VA `0xfffffff0270bc534–0xbc598`，x0 为映射后的 H VA）：
```
0xfffffff0270bc538: mov  x9, #0x2
0xfffffff0270bc53c: movk x9, #0x4b1d, lsl #48      ; x9 = 0x4B1D000000000002
0xfffffff0270bc540: str  x9, [x0]                   ; H+0x00 = 0x4B1D000000000002
0xfffffff0270bc544: mov  w9, #0xffff
0xfffffff0270bc548: str  w9, [x0, #0x18]            ; H+0x18 = 0x0000ffff (active_ctx_id 初值)
0xfffffff0270bc54c: str  xzr, [x0, #0x640]          ; H+0x640 = 0
0xfffffff0270bc550: mov  w9, #0x1
0xfffffff0270bc554: strb w9, [x0, #0x638]           ; H+0x638 (powered_off) = 1
0xfffffff0270bc558: add  x9, x0, #0x20              ; H+0x20
0xfffffff0270bc55c: mov  w10, #0x41                 ; 循环 65 次 (0..64)
0xfffffff0270bc560..0xbc57c: 每项清 [H+0x20+24*i +0], [+8], [+0x10] 三个字段
0xfffffff0270bc580..0xbc594: 若 gate byte [0xfffffff02709c319] bit0==0 才执行 str x0,[G,#0x138]
```

> **诚实说明 H+0 与 H+8 的差异**：bootstrap 在 `H+0` 写入 magic，但 ep6（`0xfffffff0270b993c ldr x9,[x8,#0x8]`）与 ep8（`0xfffffff0270b92c8 ldr x10,[x9,#0x8]`）读取的是 **`[H+8]`** 与 `0x4B1D000000000002` 比较（断言变量名均为 `uat_instance->handoff_region->micro_magic`）。这说明 H 页前 16B 可能是两个字段（例如 `+0` 版本/header magic，`+8` `micro_magic`），`micro_magic` 由后续运行期代码或固件侧写入 H+8（本 SPTM 镜像中无其它直接常量写 H+8 的点）；且因 gate byte=1，本固件运行时两处 micro_magic 断言均被绕过。

H 布局汇总：
- `H+0x00`（u64）：初始化写入 `0x4B1D000000000002`。
- `H+0x08`（u64）：`micro_magic`（ep6/ep8 比较值 = `0x4B1D000000000002`）。
- `H+0x18`（u32）：`active_ctx_id`（当前活跃 context id，初值 `0xffff`）。读取证据：ep11 `0xfffffff0270b7c44 ldr w8,[x8,#0x18]`（与 ctx 比较）、ep7 `0xfffffff0270b9728`。
- `H+0x20`：`flush[65]` 槽数组（`0x41` 个，24B 一项，`65*24 = 1560 = 0x618` 字节，正好延伸到 `0x20+0x618 = 0x638` 的 `powered_off`！布局完全自洽）。槽地址 = `H + 0x20 + 24*ctx_id`。
  - `slot+0x00`（u32）：`flush->flush_state`（0=无请求，1=请求固件刷新/待处理，2=SPTM 已写入参数并接管状态）。证据：ep9 `0xfffffff0270b8620 cmp w11,#0x1`（==1 时若无 powered_off 则触发 3460）、ep7 `0xfffffff0270b9778 str w10(2),[x8]`、ep11 `0xfffffff0270b7b04 ldr w8,[slot]; cbnz`。
  - `slot+0x08`（u64）：`start_vaddr`（低 48 位有效，ep7 `and x9,x9,#0xffffffffffff` 清高位后 `orr` 入 `0xDEAD000000000000`（`mov x10,#-0x2153000000000000` 即 `0xDEAD000000000000`）作为无需固件执行/完成标记）。
  - `slot+0x10`（u64）：`total_size`（字节数，`num_mappings << 14`）。
- `H+0x638`（u8）：`powered_off`（字符串实锤 `uat_instance->handoff_region->powered_off` @ `0xfffffff027005858`；bootstrap 初值 **1**；读取点 ep9 `0xfffffff0270b8618 ldrb w11,[x10,#0x638]`、ep7 `0xfffffff0270b972c ldrb w10,[x10,#0x638]`）。
- `H+0x640`（u64）：bootstrap 清零的尾部字段。

## 3. state_object 布局与状态锁（`UAT_STATE_LOCKED`）

`state_object` 是一页大小的内核对象（由 `acquire_uat_state_object` 根据 handle VA 页内偏移 + `state_object_size` 校验定位，并验证物理页 FTE/owner），本任务关心的偏移：
- `+0x00`（u8）：`type`。取值标志位：1、2、4、8（`allowed_types` 掩码检查 `tst type, mask`；type==1 单 TTBR、type==4 双 TTBR 表、type&5 表示具有 TTBR0/ASID 语义、mask `0xa`=10 表示另一侧 TTBR）。根表 paddr 存在 `+0x08`（slot 0）与 `+0x10`（slot 1）。
- `+0x08` / `+0x10`（u64）：根页表物理地址（`ttbr_root_table_paddr`），初始/清空为 `-1`（`0xffffffffffffffff`）。
- `+0x18`（u16）：`context_id`（`0xffff` = 未分配/无效；合法 ctx `0..63`，个别边界检查 `< 0x41` 是因 id 0x40 用于特殊保留或数组长度 65）。
- **`+0x1a`（u8）：`current_state`（状态守卫字节，state_guard）**：
  - `0`：未初始化（仅 ep0 INIT_STATE 以 `expected_state=0` 获取，释放到 `2`）。
  - `2`：已初始化空闲态（ep1/ep2/ep3/ep4/ep8/ep10/ep11 均 `acquire(expected=2)`，完成后释放回 `2`；ep1 DESTROY 完成释放回 `0`；ep7/ep5 完成也回 `2`）。
  - `3`：MAP 进行中（ep4 MAP_BEGIN 释放到 3 并立即进入 ep5；ep5 MAP_CONTINUE 以 `expected=3` 获取，未完释放回 3 返回 1，完成释放回 2 返回 0）。
  - `4`：PREPARE_FW_UNMAP 中间态（ep6 设计释放到 4 并调 ep7；ep9 在完成部分阶段也会释放到 4）。
  - `5`：UNMAP 进行中（ep8 释放到 5；ep9 UNMAP_CONTINUE 以 `expected=5` 获取）。
  - **`1` = `UAT_STATE_LOCKED`**：只在 CAS 加锁持有期间出现，表示对象已被当前操作独占锁定。任何其它预期值与 `current_state` 不符都会 panic。

### 锁获取/释放的证据指令
- `acquire_uat_state_object`（VA **`0xfffffff0270cc6a8`**，参数 x0=handle VA, w1=expected_state, w2=allowed_types）：
  - `0xfffffff0270cc81c ldrb w8,[x0]` + `0xfffffff0270cc820 tst w8,w20`：type & allowed_types 为 0 则 panic `uat_validation.c:93`（call `0xfffffff0270cc954`）。
  - `0xfffffff0270cc828 add x8,x0,#0x1a`；`mov w9,#1`；`mov x10,x19`（expected_state）；`0xfffffff0270cc834 casab w10,w9,[x8]`。
  - `0xfffffff0270cc838 cmp w10,w19` -> `0xfffffff0270cc83c b.ne 0xfffffff0270cc958`：进 `0xfffffff0270cc9b4 bl 0xfffffff02710511c` panic，`uat_validation.c:102`，参数 `func=acquire_uat_state_object`, `&state_object->current_state`, `expected_state`, `UAT_STATE_LOCKED`。
- `release_uat_state_object`（内联在每个端点结尾）：对 `[state+0x1a]` 做 `caslb`（期望值 1 = UAT_STATE_LOCKED，目标值为下一状态 0/2/3/4/5），失败跳 `bl 0xfffffff0271050dc` 打印 `%s: state_guard_release - %#llx, %#llx`。

## 4. ep0–ep13 逐端点详细分析（输入、分支、锁、panic 行号与 VA）

### EP0 `SPTM_UAT_ENDPOINT_INIT_STATE` — VA `0xfffffff0270bb21c`

- **函数签名/输入**：INIT_STATE(x0 = state_object_handle (VA), x1 = ttbr0_root_table_paddr, x2 = ttbr1_root_table_paddr)
- **状态锁获取**：expected_state=0, allowed_types=0x5 (bl acquire_uat_state_object @ 0xfffffff0270bb24c)
- **关键逻辑与分支**：
  - 若 type==1（单 TTBR0 类型）且 x2 != -1（非 0xffffffffffffffff）则走校验失败 panic（0xfffffff0270bb26c b.ne 0xfffffff0270bb524）。
  - 对 x1/x2 根表页做页对齐/类型校验与 frame retype/refcnt 操作（type==4 双根表同时设置 state_object+8 与 +0x10）。
  - 若根表 paddr 原值非 -1（非空）则 panic `Non-zero root table paddr in state object`（0xfffffff0270bb500，x0 fmt @ 0xfffffff0270054fd）。
  - 正常完成：把 state_object+0x8（和 +0x10）写入新根表 paddr，释放状态锁 current_state 1 -> 2（CAS 在 0xfffffff0270bb414），返回。
  - 不使用 H 页，不做 TLBI（只做 dsb/dmb）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270bb4a0` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270bb3a0, 0xfffffff0270bb42c, 0xfffffff0270bb44c | uat_state_get_root_table_paddr |
| `0xfffffff0270bb4e4` | `fmt_panic` | :2 | 0xfffffff0270bb3a0, 0xfffffff0270bb3b0, 0xfffffff0270bb41c, 0xfffffff0270bb44c | release_uat_state_object |
| `0xfffffff0270bb500` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270bb3a0, 0xfffffff0270bb3b0, 0xfffffff0270bb3c8, 0xfffffff0270bb41c, 0xfffffff0270bb44c | sptm_uat_init_state |
| `0xfffffff0270bb56c` | `assert_fmt` | uat.c:1881 | 0xfffffff0270bb26c, 0xfffffff0270bb314, 0xfffffff0270bb3c8 | sptm_uat_init_state; state_object->type; sanitize_integer(ttbr1_root_table_paddr_U.UNSAFE_VALUE) |
| `0xfffffff0270bb5c0` | `assert_fmt` | uat_utils.h:307 | 0xfffffff0270bb390 | uat_atomically_change_subtype; uat_page_paddr; old_subtype; new_subtype |

### EP1 `SPTM_UAT_ENDPOINT_DESTROY_STATE` — VA `0xfffffff0270bae54`

- **函数签名/输入**：DESTROY_STATE(x0 = state_object_handle, x1/x2 未用)
- **状态锁获取**：expected_state=2, allowed_types=0x5 (0xfffffff0270bae80)
- **关键逻辑与分支**：
  - 读取 state_object+8（type==4 时也读 +0x10），对根表页做释放/retype 回 XNU 类型（frame retype CAS 1<->2/3）。
  - 要求 `state_object->context_id == 0xffff`（未绑定 ctx，见 0xfffffff0270baff0 cmp #0xffff，b.ne 到 0xfffffff0270bb0e4/0xbb12c uat.c:2033），否则 panic。
  - 把 +8（和 +0x10）设为 -1（全 1），current_state 1 -> 0（caslb w9(1), wzr 在 0xfffffff0270bb030），返回。
  - 不使用 H 页。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270bb0e0` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270bae8c, 0xfffffff0270baed8, 0xfffffff0270bafd4, 0xfffffff0270bb048 | uat_state_set_root_table_paddr; ttbr0_root_table_paddr; ttbr0_refcnt |
| `0xfffffff0270bb12c` | `assert_fmt` | uat.c:2033 | 0xfffffff0270bafd4, 0xfffffff0270baffc | sptm_uat_destroy_state; state_object; state_object->context_id |
| `0xfffffff0270bb14c` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270bafd4, 0xfffffff0270baffc, 0xfffffff0270bb038 | release_uat_state_object |
| `0xfffffff0270bb1a4` | `assert_fmt` | uat.c:2003 | 0xfffffff0270baef8, 0xfffffff0270bb038 | sptm_uat_destroy_state; state_object; ttbr1_root_table_paddr; ttbr1_refcnt |
| `0xfffffff0270bb218` | `assert_fmt` | uat_utils.h:307 | 0xfffffff0270baf5c, 0xfffffff0270bafc4 | uat_atomically_change_subtype; uat_page_paddr; old_subtype; new_subtype |

### EP2 `SPTM_UAT_ENDPOINT_MAP_TABLE` — VA `0xfffffff0270bab78`

- **函数签名/输入**：MAP_TABLE(x0 = state_object_handle, x1 = vaddr, x2 = target_level (u8), x3 = pt_paddr / ttep value (u64))
- **状态锁获取**：expected_state=2, allowed_types=0xf (0xfffffff0270baba8)
- **关键逻辑与分支**：
  - 校验 vaddr 属于对应 TTBR 的地址区间且页对齐（0x4000 对齐，helper 0xfffffff0270ccbc4，区间上限 G+0x20/0x28/0x40/0x48，选择位 = (vaddr >> G[0x1a1]) & 1）。
  - target_level 只允许 3..255？看 `sub w8,w21,#3; and w8,w8,#0xff; cmp w8,#0xfd; b.ls panic`：即 (level-3)&0xff <= 0xfd 时 panic —— 等价于 level 在 {0,1,2,255?} 之外检查，实际合法 level = {3, 4}? 精确计算：b.ls 到 panic，故不 panic 条件是 ((level-3)&0xff) > 0xfd，即 (level-3)&0xff == 0xfe 或 0xff => level&0xff ∈ {1, 2}（level=1 或 2，或 257 等但按 u8 为 1、2）！注意 cmp w22,#0x1 用 w22=level&0xff 选择 level==1（TTBR1 slot?）的 refcnt 类型 w1=4 vs w1=5（0xfffffff0270babdc..0xbabe8）。因此本函数 target_level 合法值为 **1 或 2**（u8 下其它值全部触发 uat_validation.c:174 validate_uat_table_descriptor_level）。
  - 找到 TTE 指针 ttep（bl 0xfffffff0270b8d24），要求 `*ttep` 低 2 位 != 3（即 `~*ttep & 3 != 0`，表项无效或 block？`mvn w9,w8; tst x9,#3; b.eq panic 2090`，即低 2 位为 3（valid table descriptor）时 panic，要求槽位未指向有效下级表）。
  - 对子表 pt_paddr 增 refcnt（bl 0xfffffff0270f0848 加 1），若 prev_refcnt != 0（已有人引用）则 panic `uat.c:2113`；写入 TTE = (pt_paddr & 0x1fffffff000) | 3。
  - 释放锁 current_state 1 -> 2，返回 0（无显式 mov x0，返回值为 x20 相关或 0，正常 retab）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270bad18` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270bac20, 0xfffffff0270bac68, 0xfffffff0270bacd8 | uat_state_get_root_table_paddr |
| `0xfffffff0270bad8c` | `assert_fmt` | uat.c:2090 | 0xfffffff0270bac20, 0xfffffff0270bac54 | sptm_uat_map_table; state_object; vaddr; target_level; ttep |
| `0xfffffff0270badec` | `assert_fmt` | uat.c:2113 | 0xfffffff0270bac9c | sptm_uat_map_table; state_object; pt_paddr; prev_refcnt |
| `0xfffffff0270bae10` | `fmt_panic` | :2 | 0xfffffff0270bac9c, 0xfffffff0270bacc8 | release_uat_state_object |
| `0xfffffff0270bae50` | `assert_fmt` | uat_validation.c:174 | 0xfffffff0270babd4, 0xfffffff0270bacc8 | validate_uat_table_descriptor_level; level |

### EP3 `SPTM_UAT_ENDPOINT_UNMAP_TABLE` — VA `0xfffffff0270ba87c`

- **函数签名/输入**：UNMAP_TABLE(x0 = state_object_handle, x1 = vaddr, x2 = target_level (u8))
- **状态锁获取**：expected_state=2, allowed_types=0xf (0xfffffff0270ba8a8)
- **关键逻辑与分支**：
  - 同样校验 vaddr 区间/对齐（0x4000）与 target_level（合法值同为 1 或 2，否则 uat_validation.c:174）。
  - 要求 `*ttep` 低 2 位 == 3（是有效表项，`tst ~w9,#3; b.ne panic` 低2位!=3 时 panic uat.c:2155）。
  - child_pt_paddr = *ttep & 0xfffffffff000；清 `*ttep = 0`（0xfffffff0270ba94c str xzr,[x22]）+ `dsb oshst`。
  - 发 TLB 失效：调用 `issue_tlbi_by_addr`（`bl 0xfffffff0270b7ed0` @ `0xfffffff0270ba964`，参数 (state_object, vaddr, 0x4000, 0)）。
  - 子表 refcnt 减 1（frame retype refcnt -1 @ 0xfffffff0270f0848），要求减后 != 0（`cbz w0 -> 0xfffffff0270bab20` panic `Parent page table has a zero refcnt`）。父表 refcnt 检查：`cmp w0,#1; b.ne panic`（0xfffffff0270ba9b4 -> uat.c:2197，子表 prev_refcnt 必须恰好为 1 才能释放）。
  - 释放状态锁 current_state 1 -> 2。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270baa24` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270ba908, 0xfffffff0270ba97c, 0xfffffff0270ba9e4 | uat_state_get_root_table_paddr |
| `0xfffffff0270baa98` | `assert_fmt` | uat.c:2155 | 0xfffffff0270ba908, 0xfffffff0270ba938 | sptm_uat_unmap_table; state_object; vaddr; target_level; ttep |
| `0xfffffff0270baaf8` | `assert_fmt` | uat.c:2197 | 0xfffffff0270ba9b4 | sptm_uat_unmap_table; state_object; child_pt_paddr; prev_refcnt |
| `0xfffffff0270bab1c` | `fmt_panic` | :2 | 0xfffffff0270ba9b4, 0xfffffff0270ba9d4 | release_uat_state_object |
| `0xfffffff0270bab34` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270ba998, 0xfffffff0270ba9d4 | sptm_uat_unmap_table |
| `0xfffffff0270bab74` | `assert_fmt` | uat_validation.c:174 | 0xfffffff0270ba8d4, 0xfffffff0270ba998, 0xfffffff0270ba9d4 | validate_uat_table_descriptor_level; level |

### EP4 `SPTM_UAT_ENDPOINT_MAP_BEGIN` — VA `0xfffffff0270ba554`

- **函数签名/输入**：MAP_BEGIN(x0 = state_object_handle, x1 = segments_page_paddr, x2 = num_segments, x3 = segments_buf_paddr (x22 = x3? 核对: mov x23,x2 (num_segments?), mov x22,x3), x4 = map_options)
- **状态锁获取**：expected_state=2, allowed_types=0xf (0xfffffff0270ba590)
- **关键逻辑与分支**：
  - 实际寄存器映射：x19=x0(handle), x24=x1, x23=x2, x22=x3, x21=x4。
  - 用 x1 经 helper 0xfffffff0270ccbc4 校验一段区间（size=0x4000）得到 VA 写入栈 [sp+0x28]，随后与 x20 一起存进 state_object+0x20/+0x28（0xfffffff0270ba6b8 stp x8,x22,[x20,#0x20]，其中 x8=[sp+0x28]，x22=x3）。
  - x2（x23）为 `segments_page` 物理地址：`tst x23,#0x3fff` 不 16KB 对齐 -> uat_validation.c:285 panic；要求 x23 在 [sptm_first_phys, sptm_last_phys) 内（enforce_paddr_managed，uat/sptm_internal.h:935）；复制段表内容到 state_object 内嵌缓冲（位置 `state_object+0x48` 与 ep4 中 +0x48 或 +0x250 视函数而定：ep4 在 `x20+0x48` 0xfffffff0270ba5f8，ep8 在 `x20+0x250` 0xfffffff0270b9318），段数 x3（x22）非 0 且 <= G+0x1b0（validate_uat_segment_number，uat_validation.c:316），且拷贝字节数 x22*16 不溢出状态对象页（溢出 -> `Copying segments into %p will overflow` panic 0xfffffff0270ba7b8）。
  - `map_options` = x4（w21）：`tst w21, #0xfff0fcf0`（mask 由 w8=0xfff0fcf0）非零 -> `uat_validation.c:326 validate_uat_map_options` panic（即只允许低位 bit0..3、bit4? 精确 mask 0xfff0fcf0 对应允许位 ~0xfff0fcf0 = 0x000f030f，即 bits {0,1,2,3,8,9,10,11} 等，准确允许位掩码 = 0x00000f03? 见报告备注：mov w8,#0xfcf0; movk w8,#0xfff0,lsl#16 => w8 = 0xfff0fcf0，~w8 = 0x000f030f）。
  - 初始化 map 状态：state_object+0x20 = segments VA 基址，+0x28 = 段数（x22? 实际 stp x8,x22 在 +0x20 => [0x20]=x8(VA), [0x28]=x22(x3)），+0x30=0,+0x38=0（cur_seg/cur_off），+0x40 = map_options（w21），+0x44=0（tlbi 级别统计）。
  - 释放锁 current_state 1 -> 3（0xfffffff0270ba6d8 caslb w10(1),w9(3)），然后 **尾调用进入 ep5 `MAP_CONTINUE`**（0xfffffff0270ba704 bl ep5，再 retab）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270ba758` | `assert_fmt` | sptm_internal.h:935 | 0xfffffff0270ba5d0, 0xfffffff0270ba6f0 | enforce_paddr_managed; paddr |
| `0xfffffff0270ba79c` | `assert_fmt` | uat_validation.c:316 | 0xfffffff0270ba5d0, 0xfffffff0270ba5e0, 0xfffffff0270ba5f4 | validate_uat_segment_number; num_segments |
| `0xfffffff0270ba7b8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270ba5e0, 0xfffffff0270ba5f4, 0xfffffff0270ba60c | uat_copy_segments_locally |
| `0xfffffff0270ba7f4` | `fmt_panic` | :3 | 0xfffffff0270ba5f4, 0xfffffff0270ba60c, 0xfffffff0270ba61c, 0xfffffff0270ba6e0 | release_uat_state_object |
| `0xfffffff0270ba834` | `assert_fmt` | uat_validation.c:285 | 0xfffffff0270ba5b4, 0xfffffff0270ba61c, 0xfffffff0270ba6e0 | acquire_uat_segments_page; segments_page |
| `0xfffffff0270ba878` | `assert_fmt` | uat_validation.c:326 | 0xfffffff0270ba5b4, 0xfffffff0270ba6b4 | validate_uat_map_options; map_options |

### EP5 `SPTM_UAT_ENDPOINT_MAP_CONTINUE` — VA `0xfffffff0270b9a90`

- **函数签名/输入**：MAP_CONTINUE(x0 = state_object_handle)  // 参数主要由 MAP_BEGIN 预存在 state_object 中
- **状态锁获取**：expected_state=3, allowed_types=0xf (0xfffffff0270b9abc)
- **关键逻辑与分支**：
  - 读取 state_object+0x28（num_segments）和 +0x30（cur_seg_idx）：正常进入循环时要求 cur_seg < num_seg（否则走 0xfffffff0270ba2b8 的边界处理/报错路径）；循环结束后统一回写进度并释放锁返回 `w20`（1 = 未完成需继续，0 = 全部映射完成）。
  - 遍历每个 segment（16B：+0 start_paddr/start_vaddr，+8 num_mappings），映射 PTE 进页表；检查 `*ptep` 低 2 位 != 3（已占用则 panic `uat.c:2398`）。
  - 根据 map_options（[x25,#0x40]）计算权限/AP、DT `issue-gmmu-tlbis-at-retype` 相关 SAPT 权限（`sapt_update_permissions_uat_map`），SAPT 未 bootstrap 则 panic。
  - 每次调用受 `G+0x1b8` 配额限制分批处理；部分完成时回写 `state_object+0x20`（当前 vaddr）、`+0x30/+0x38`（cur_seg/cur_off），释放锁 current_state 1 -> 3 并返回 `w20=1`（表示还有剩余，调用者需再次调 MAP_CONTINUE，`0xfffffff0270b9f3c..0xb9fcc`）。
  - 全部完成时执行缓存/TLB 维护（[x25,#0x44] 非零则 dsb 系列），释放锁 current_state 1 -> 2，返回 `w20=0`（0xfffffff0270b9fa0..0xb9fac）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270ba04c` | `assert_fmt` | uat.c:2398 | 0xfffffff0270b9c18, 0xfffffff0270b9f60, 0xfffffff0270b9fbc | uat_map_segment; state_object; cur_vaddr; ptep; *ptep |
| `0xfffffff0270ba0d4` | `assert_fmt` | uat.c:2410 | 0xfffffff0270b9cd4 | uat_map_segment; state_object; cur_vaddr; cur_paddr; uat_instance->ttbat_region.paddr |
| `0xfffffff0270ba0ec` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9de0 | sapt_update_permissions_uat_map |
| `0xfffffff0270ba118` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9de0, 0xfffffff0270b9df0 | bootstrap_stage_enforce_after |
| `0xfffffff0270ba130` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9d18, 0xfffffff0270b9de0, 0xfffffff0270b9df0 | current_iommu |
| `0xfffffff0270ba170` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9d18, 0xfffffff0270b9d48, 0xfffffff0270b9df0 | iommu_mark_coprocessor_cache_flush_needed |
| `0xfffffff0270ba1a8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9d18, 0xfffffff0270b9d48, 0xfffffff0270b9d60 | cpu_page_tsd |
| `0xfffffff0270ba1c0` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9d48, 0xfffffff0270b9d60, 0xfffffff0270b9d8c, 0xfffffff0270b9d90 | frame_release |
| `0xfffffff0270ba1dc` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9b24, 0xfffffff0270b9d60, 0xfffffff0270b9d8c, 0xfffffff0270b9d90 | sptm_uat_map_continue |
| `0xfffffff0270ba250` | `assert_fmt` | uat.c:2327 | 0xfffffff0270b9b24, 0xfffffff0270b9b34 | uat_validate_map_segment; state_object; segment; segment->start_paddr; segment->num_mappings |
| `0xfffffff0270ba2b4` | `assert_fmt` | uat.c:2334 | 0xfffffff0270b9b40 | uat_validate_map_segment; state_object; segment->start_paddr; seg_size; last_paddr |
| `0xfffffff0270ba2d0` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9acc, 0xfffffff0270b9b40 | sptm_uat_map_continue |
| `0xfffffff0270ba350` | `assert_fmt` | uat.c:727 | 0xfffffff0270b9c40 | hw_fw_perms_to_dprr_index; fw_write; fw_read; hw_write; hw_read |
| `0xfffffff0270ba388` | `fmt_panic` | :3 | 0xfffffff0270b9f4c, 0xfffffff0270b9f70, 0xfffffff0270b9fa8 | release_uat_state_object |
| `0xfffffff0270ba3a4` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9e9c, 0xfffffff0270b9f4c, 0xfffffff0270b9f70, 0xfffffff0270b9fa8 | uat_state_get_root_table_paddr |
| `0xfffffff0270ba3d8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9d34, 0xfffffff0270b9e9c, 0xfffffff0270b9f4c, 0xfffffff0270b9f70, 0xfffffff0270b9fa8 | enforce_iommu_id_valid |

### EP6 `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_BEGIN` — VA `0xfffffff0270b98e0`

- **函数签名/输入**：PREPARE_FW_UNMAP_BEGIN(x0 = state_object_handle, x1 = arg1, x2 = arg2 (size 页数相关))
- **状态锁获取**：（设计为 expected_state=2, allowed_types=0xf @ 0xfffffff0270b992c；但前置 gate byte 使其不会执行）
- **关键逻辑与分支**：
  - **T8150 关键特性**：入口先查 `[0xfffffff02709c319]`（`ldrb w8` @ 0xfffffff0270b9900，`tbz w8,#0,0xfffffff0270b9910` @ 0xfffffff0270b9904）。由于该字节恒为 1，直接 `mov w0,#0` 在 `0xfffffff0270b990c` 跳向 retab 返回 0，**什么都不做、不锁 state_object、不调用 ep7**。
  - 若 gate byte 为 0（理论路径）：acquire(2, 0xf)，检查 H+8 micro_magic == 0x4B1D000000000002（否则 panic uat.c:2582 @ 0xfffffff0270b9a8c）；校验 size 范围（`sptm_validation.h:1271 validate_size`，maximum=0x3ffffffffffff，x2 << 14 字节），写 state_object+0x20 = 映射 VA、+0x28=0、+0x30=x20、+0x38=0，释放锁 current_state 1 -> 4（0xfffffff0270b9990 caslb w10(1),w9(4)），随后调用 `ep7`（0xfffffff0270b99bc bl 0xfffffff0270b9594）并返回 ep7 结果。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b9a1c` | `assert_fmt` | sptm_validation.h:1271 | 0xfffffff0270b9954, 0xfffffff0270b99a8 | validate_size; size; maximum |
| `0xfffffff0270b9a40` | `fmt_panic` | :4 | 0xfffffff0270b9954, 0xfffffff0270b9998, 0xfffffff0270b99a8 | release_uat_state_object |
| `0xfffffff0270b9a8c` | `assert_fmt` | uat.c:2582 | 0xfffffff0270b9944, 0xfffffff0270b9998 | sptm_uat_prepare_fw_unmap_begin; 0x4B1D000000000002ULL; uat_instance->handoff_region->micro_magic |

### EP7 `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE` — VA `0xfffffff0270b9594`

- **函数签名/输入**：PREPARE_FW_UNMAP_CONTINUE(x0 = state_object_handle)
- **状态锁获取**：（设计为 expected_state=4, allowed_types=0xf @ 0xfffffff0270b95cc；但被 gate byte 拦截）
- **关键逻辑与分支**：
  - **T8150 关键特性**：`0xfffffff0270b95bc ldrb w8,[gate]`，`0xfffffff0270b95c0 tbnz w8,#0,0xfffffff0270b98a0`。gate byte==1 时**直接跳到 panic** `uat.c:2626`（`sanitize_integer(state_object_handle_U.UNSAFE_VALUE)`，panic call @ `0xfffffff0270b98dc`）！即在此固件构建上调用 ep7 必 panic。
  - 理论路径（gate==0）：acquire(4, 0xf)，遍历 cur_mapping（+0x28）到 num_mappings（+0x30），范围起始 VA = [x0+0x20]（start_vaddr）；按 16KB 页步进检查 PTE，必要时设置/清除 bit3（`orr x9,x9,#8`），累计是否修改了权限字节 [state+0x38]。
  - 修改过权限时：dsb oshst，按 VA 范围调 `issue_tlbi_by_addr`（bl @ 0xfffffff0270b96f0），然后检查 `context_id < 0x40`（cmp x9,#0x40; b.hi 跳过），取 H flush 槽 `H+0x20+24*ctx_id`：若 `flush->flush_state != 0` 直接 panic **`uat.c:2729`**（call VA `0xfffffff0270b989c`）。
  - 否则写 `flush->start_vaddr = start_vaddr`（slot+8）、`flush->total_size = total_size`（slot+0x10），读 `H->active_ctx_id`（[H+0x18]）和 `H->powered_off`（[H+0x638]）：若 `!powered_off` 且 `type&5 != 0` 且 `active_ctx_id != ctx_id` 则无需固件执行（`w10` 置 1、返回 w19=2），在 slot+8 高位 OR 入 `0xDEAD000000000000` 标记；`flush->flush_state` 写 2（`str w10(2),[x8]` @ 0xfffffff0270b9778）。最后释放锁 current_state 1 -> 2（w8=2）并返回 w19。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b97fc` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b95d8, 0xfffffff0270b96d4, 0xfffffff0270b9700, 0xfffffff0270b9748, 0xfffffff0270b9750 | sptm_uat_prepare_fw_unmap_continue |
| `0xfffffff0270b9820` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b95d8, 0xfffffff0270b97a4, 0xfffffff0270b97b4 | release_uat_state_object |
| `0xfffffff0270b989c` | `assert_fmt` | uat.c:2729 | 0xfffffff0270b971c | sptm_uat_prepare_fw_unmap_continue; state_object; flush; flush->flush_state; start_vaddr |
| `0xfffffff0270b98dc` | `assert_fmt` | uat.c:2626 | 0xfffffff0270b95c0 | sptm_uat_prepare_fw_unmap_continue; sanitize_integer(state_object_handle_U.UNSAFE_VALUE) |

### EP8 `SPTM_UAT_ENDPOINT_UNMAP_BEGIN` — VA `0xfffffff0270b926c`

- **函数签名/输入**：UNMAP_BEGIN(x0 = state_object_handle, x1 = segments_page_paddr (x22), x2 = arg2 (x21 = num_segments), x3 未用)
- **状态锁获取**：expected_state=2, allowed_types=0xf (0xfffffff0270b92a0)
- **关键逻辑与分支**：
  - 检查 gate byte `[0xfffffff02709c319]`：为 0 时校验 `H+8 micro_magic == 0x4B1D000000000002`（不等则 panic `uat.c:2807` call `0xfffffff0270b9590`）；**gate byte 恒为 1，直接跳过 micro_magic 检查**（0xfffffff0270b92b4 tbnz -> 0x92d4）。
  - x22 = segments_page_paddr：16KB 对齐检查（`tst x22,#0x3fff` b.ne panic `acquire_uat_segments_page` uat_validation.c:285），要求落在受管物理内存 `[0xfffffff02709e208, 0xfffffff02709e210)` 内（enforce_paddr_managed，sptm_internal.h:935）。
  - x21 = num_segments：非 0 且 <= G+0x1b0（否则 uat_validation.c:316 validate_uat_segment_number），复制 `x21*16` 字节段描述符到 **`state_object+0x250`**（复制大小加页内偏移不得超 0x4000，否则 panic `uat_copy_segments_locally: Copying segments into %p will overflow the state object page %zu` @ 0xfffffff0270b94c4）。
  - 初始化 unmap 状态：`state_object+0x20` 字节 = 1（阶段 phase=1），`+0x28` = num_segments，`+0x30` = 0，`+0x38` = 0，`+0x40` = 0，`+0x248` = 0。
  - 释放锁 current_state 1 -> 5（0xfffffff0270b93e8 caslb w9(1),w8(5)），尾跳 `ep9 UNMAP_CONTINUE`（0xfffffff0270b942c b 0xfffffff0270b8460）并返回其结果。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b9464` | `assert_fmt` | sptm_internal.h:935 | 0xfffffff0270b92f4, 0xfffffff0270b93fc | enforce_paddr_managed; paddr |
| `0xfffffff0270b94a8` | `assert_fmt` | uat_validation.c:316 | 0xfffffff0270b92f4, 0xfffffff0270b9304, 0xfffffff0270b9314 | validate_uat_segment_number; num_segments |
| `0xfffffff0270b94c4` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b9304, 0xfffffff0270b9314, 0xfffffff0270b932c | uat_copy_segments_locally |
| `0xfffffff0270b9500` | `fmt_panic` | :5 | 0xfffffff0270b9314, 0xfffffff0270b932c, 0xfffffff0270b933c, 0xfffffff0270b93f0 | release_uat_state_object |
| `0xfffffff0270b9540` | `assert_fmt` | uat_validation.c:285 | 0xfffffff0270b92d8, 0xfffffff0270b933c, 0xfffffff0270b93f0 | acquire_uat_segments_page; segments_page |
| `0xfffffff0270b9590` | `assert_fmt` | uat.c:2807 | 0xfffffff0270b92d0, 0xfffffff0270b92d8 | sptm_uat_unmap_begin; 0x4B1D000000000002ULL; uat_instance->handoff_region->micro_magic |

### EP9 `SPTM_UAT_ENDPOINT_UNMAP_CONTINUE` — VA `0xfffffff0270b8460`

- **函数签名/输入**：UNMAP_CONTINUE(x0 = state_object_handle)
- **状态锁获取**：expected_state=5, allowed_types=0xf (0xfffffff0270b8480)
- **关键逻辑与分支**：
  - 按 `state_object+0x20` 字节（阶段 phase，1/2/3/4）驱动状态机：
  - phase 1 -> 调用 helper `0xfffffff0270b87ac`（uuc_segment_walker，回调 0xfffffff0270b8f98 执行 PTE 清除/unmap），完成后 phase 写 2；若本次批处理未完成则先走刷 TLB 路径再返回，未完成返回 0/需继续。
  - phase 2：dsb oshst；对 state_object+0x250 段数组中剩余页调 `issue_tlbi_by_addr`（bl @ `0xfffffff0270b851c`，参数 (state, start_va, num_pages<<14, 1)）；然后做 SAPT 权限同步（若 SAPT 未 bootstrap 或 bootstrap stage 未达则 panic）；最后根据 `[state+0x40]` 与 gate byte 计算下一阶段 phase：`w9 = (gate&1)+3`（gate=1 => w9=4），若 `[state+0x40]&1 != 0` 取 w9（即 4），否则取 4 -> 均落为 **4**（`0xfffffff0270b85d0..0xb85e0`），写回 `[state+0x20] = 4`。（gate==0 且 flag==0 时才为 3，phase 3 才走 H flush 槽等待握手。）
  - **phase 3（本构建不可达，gate=1 时跳过）**：检查 `context_id < 0x41`（>=0x41 则 panic `Context ID not set despite cache flush maybe being needed` @ 0xfffffff0270b873c）；取 `slot = H+0x20+24*ctx`；若 `H->powered_off`（H+0x638）==0 且 `slot->flush_state` == 1，则触发 **`uat.c:3460`** panic（call VA `0xfffffff0270b87a8`，打印 `flush`, `flush->flush_state`, `state_object->context_id`, `uat_instance->handoff_region->powered_off`）——含义是请求了缓存 flush 却未由固件处理完。否则把 `flush->flush_state` 清 0，`dmb osh`，phase 置 4。
  - phase 4 -> 调 walker helper 0xfffffff0270b87ac（回调 0xfffffff0270b89a4 完成最终权限撤销/SAPT），未完成则释放锁 current_state 1 -> 5 并返回 0；释放锁 `0xfffffff0270b8688 caslb w10(1), w8, [state+0x1a]`：若本轮未跑完（`0x8674` 分支）则 `state+0x20` 清 0、`w8=2`，释放锁回 **2**，返回 `w20=0`（表示本阶段结束/成功返回 0）；若仍需继续（`0x8660` 分支）则 `w8=5`，释放锁回 **5**，返回 `w20=1`。
  - 每次 state_object 释放前检查 type&5，非零则调 0xfffffff0270e23a4（帧/retype 后处理）和 0xfffffff0270f0518。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b86e8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b84c0, 0xfffffff0270b84e0, 0xfffffff0270b85f0, 0xfffffff0270b865c, 0xfffffff0270b8690 | release_uat_state_object |
| `0xfffffff0270b8700` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b8534, 0xfffffff0270b865c, 0xfffffff0270b8690, 0xfffffff0270b86a0 | sapt_update_permissions_uat_unmap_sync |
| `0xfffffff0270b8724` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b8534, 0xfffffff0270b8548, 0xfffffff0270b8690, 0xfffffff0270b86a0 | bootstrap_stage_enforce_after |
| `0xfffffff0270b873c` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b8534, 0xfffffff0270b8548, 0xfffffff0270b85fc, 0xfffffff0270b8690, 0xfffffff0270b86a0 | sptm_uat_unmap_continue |
| `0xfffffff0270b87a8` | `assert_fmt` | uat.c:3460 | 0xfffffff0270b85fc, 0xfffffff0270b8628 | sptm_uat_unmap_continue; flush; flush->flush_state; state_object->context_id; uat_instance->handoff_region->powered_off |
| （helper 内）`0xfffffff0270b8984` / `0xfffffff0270b89a0` | `assert_fmt`/`fmt_panic` | `uat.c:2867` (`uat_validate_unmap_segment`)、`uuc_segment_walker` fmt | 由 walker 子调用跳入 | `segment->start_vaddr`, `segment->num_mappings`, `seg_size` |

### EP10 `SPTM_UAT_ENDPOINT_SET_CTX_ID` — VA `0xfffffff0270b80e4`

- **函数签名/输入**：SET_CTX_ID(x0 = state_object_handle, x1 = context_id (取低 16 位))
- **状态锁获取**：expected_state=2, allowed_types=0x5 (0xfffffff0270b8104)
- **关键逻辑与分支**：
  - 校验 `context_id < 0x40`（64），否则 panic `uat_validation.c:263 validate_uat_context_id`（call 0xfffffff0270b82b0）。
  - 要求 `state_object->context_id`（[x0+0x18] 半字）当前为 `0xffff`（未设置），否则 panic `uat.c:3514`（call 0xfffffff0270b8368；注意 eps_panics 里未抓到 3514 因共享 bl 0x8368，已人工核实）！
  - 获取 TTBAT 自旋锁 `G+0x60`（CAS 0 -> (1 | cpu_id<<1)），失败 panic `uat.c:3518 (&uat_instance->ttbat_lock)`（call 0xfffffff0270b845c）。
  - 写入 `state_object->context_id = context_id`（strh @ 0xfffffff0270b8160）；检查 TTBAT 槽 `G->ttbat[context_id]`（G+0x78 + 16*ctx）两个 qword（ttba0_entry, ttba1_entry）bit0（有效位）必须为 0，若任一有效则 panic `uat.c:3536`（call 0xfffffff0270b8368，两个行号 3514/3536 共用同一 panic call 点！）。
  - 构造两个 TTBA 表项（paddr & 0x3ffffffc000，加上 ctx 到 bits[62:48] 的 ASID 字段并 orr 1），写入 `G->ttbat[ctx]` 和 `G->ttbat[ctx]+8`，`dmb osh`，释放 TTBAT 锁，释放 state_object 锁 current_state 1 -> 2（0xfffffff0270b822c）。不访问 H 页。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b82b0` | `assert_fmt` | uat_validation.c:263 | 0xfffffff0270b8110, 0xfffffff0270b8244 | validate_uat_context_id; context_id |
| `0xfffffff0270b8368` | `assert_fmt` | uat.c:3536 | 0xfffffff0270b8128, 0xfffffff0270b817c | sptm_uat_set_ctx_id; state_object; context_id; ttba0_entry; ttba1_entry |
| `0xfffffff0270b839c` | `fmt_panic` | :1 | 0xfffffff0270b817c, 0xfffffff0270b818c, 0xfffffff0270b81b8 | uat_state_get_root_table_paddr |
| `0xfffffff0270b83e0` | `fmt_panic` | :2 | 0xfffffff0270b818c, 0xfffffff0270b81b8, 0xfffffff0270b81f0, 0xfffffff0270b8220, 0xfffffff0270b8234 | release_uat_state_object |
| `0xfffffff0270b83f8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b818c, 0xfffffff0270b81a0, 0xfffffff0270b81b8, 0xfffffff0270b81f0, 0xfffffff0270b8220 | uat_shared_mode_global_data |
| `0xfffffff0270b845c` | `assert_fmt` | uat.c:3518 | 0xfffffff0270b815c, 0xfffffff0270b81a0 | sptm_uat_set_ctx_id; (&uat_instance->ttbat_lock); 0; _mga_lock |
| `0xfffffff0270b8368` | `assert_fmt` | `uat.c:3514` | `0xfffffff0270b8120 b.ne 0xfffffff0270b82b4`（`state_object->context_id` 不为 0xffff 时跳入） | `sptm_uat_set_ctx_id`, `state_object`, `context_id` |

### EP11 `SPTM_UAT_ENDPOINT_REMOVE_CTX_ID` — VA `0xfffffff0270b7ab0`

- **函数签名/输入**：REMOVE_CTX_ID(x0 = state_object_handle)
- **状态锁获取**：expected_state=2, allowed_types=0x5 (0xfffffff0270b7ad0)
- **关键逻辑与分支**：
  - 读 `context_id = state_object->context_id`（ldrh [x0,#0x18]），要求 `< 0x40`，否则 panic `uat.c:3604`（call `0xfffffff0270b7d2c`，分支来自 `0xfffffff0270b7adc b.hs 0xfffffff0270b7ce4`）。
  - H flush 槽检查（仅 gate byte `[0xfffffff02709c319]`==0 时执行）：取 `H+0x20+24*ctx` 的 `flush_state`（u32），若非 0 则 panic `uat.c:3623`（call `0xfffffff0270b7de8`）。**本构建 gate=1，直接跳过该检查**（`0xfffffff0270b7aec tbnz w8,#0,0xfffffff0270b7b0c`）。
  - 获取 `ttbat_lock`（`G+0x60` CAS，失败 panic `uat.c:3628` call `0xfffffff0270b7ecc`）。检查 TTBAT 槽 `G->ttbat[ctx]`（16B）两项 bit0 均有效，否则 panic `TTBAT already contains invalid entries`（call `0xfffffff0270b7d50`）；随后用 `& ~1` 把两项有效位清 0 写回。
  - 若 `G+0x80`（issue-gmmu-tlbis-at-retype）==1，对 `G+0x82 + 2*ctx` 字节做 `ldaddb` 加 1（0xfffffff0270b7bac）；`dsb oshst`。
  - 若 `ctx != 0xffff`（前文已保证 <0x40）且 `state_object->type & 5 != 0`：若 `G+0x1a0 != 0` 调 `issue_tlbi_by_addr`（bl @ `0xfffffff0270b7bf0`）；若 `G+0x1a0 == 0` 直接执行 **`tlbi aside1osnxs, x8`**（VA `0xfffffff0270b7c08`，x8 = ctx << 48）。随后 `dsb oshnxs`。若 type&5 == 0 则 panic `issue_tlbi_by_asid: Attempted a TLB Invalidate by ASID on a UAT state object with type %d`（call `0xfffffff0270b7e00`）。
  - active_ctx_id 一致性检查（仅 gate byte==0 时执行）：若 `H->active_ctx_id`（`[H+0x18]` 的 u32）**等于** `state_object->context_id`，则 panic **`uat.c:3705`**（分支 `0xfffffff0270b7c48 cmp w8,w20; b.eq 0xfffffff0270b7e04`，panic call VA **`0xfffffff0270b7e50`**）！含义：该 ctx 正处于固件活跃/交接上下文中，禁止移除。gate byte==1 时跳过此检查。
  - 把 `state_object->context_id` 写回 `0xffff`（strh @ 0xfffffff0270b7c54），释放 `ttbat_lock`（若 G+0x80==1 再做一次 ldaddb 计数），释放 state_object 锁 current_state 1 -> 2（`caslb` @ 0xfffffff0270b7c98，期望值 1、目标值 2）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b7d2c` | `assert_fmt` | uat.c:3604 | 0xfffffff0270b7adc, 0xfffffff0270b7cb0 | sptm_uat_remove_ctx_id; state_object; state_object->context_id |
| `0xfffffff0270b7d50` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b7adc, 0xfffffff0270b7b10, 0xfffffff0270b7b54, 0xfffffff0270b7b5c, 0xfffffff0270b7cb0 | sptm_uat_remove_ctx_id |
| `0xfffffff0270b7d94` | `fmt_panic` | :2 | 0xfffffff0270b7b10, 0xfffffff0270b7b54, 0xfffffff0270b7b5c, 0xfffffff0270b7c5c, 0xfffffff0270b7c8c | release_uat_state_object |
| `0xfffffff0270b7de8` | `assert_fmt` | uat.c:3623 | 0xfffffff0270b7b08, 0xfffffff0270b7c8c, 0xfffffff0270b7ca0 | sptm_uat_remove_ctx_id; state_object; context_id; flush_state |
| `0xfffffff0270b7e00` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b7b08, 0xfffffff0270b7bd0, 0xfffffff0270b7ca0 | issue_tlbi_by_asid |
| `0xfffffff0270b7e50` | `assert_fmt` | uat.c:3705 | 0xfffffff0270b7bd0, 0xfffffff0270b7c4c | sptm_uat_remove_ctx_id; state_object; state_object->context_id |
| `0xfffffff0270b7e6c` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b7bd0, 0xfffffff0270b7c00, 0xfffffff0270b7c4c | issue_tlbi_by_asid |
| `0xfffffff0270b7ecc` | `assert_fmt` | uat.c:3628 | 0xfffffff0270b7b44, 0xfffffff0270b7c00 | sptm_uat_remove_ctx_id; (&uat_instance->ttbat_lock); 0; _mga_lock |

### EP12 `SPTM_UAT_ENDPOINT_GET_INFO` — VA `0xfffffff0270b781c`

- **函数签名/输入**：GET_INFO(x0 = info_type (u8))
- **状态锁获取**：无（纯只读查询，不调用 acquire_uat_state_object）
- **关键逻辑与分支**：
  - jump table @ 0xfffffff0270b7a88（基址 0xfffffff0270b7860），要求 info_type < 10（>=10 panic `uat_validation.c:273 validate_uat_get_info_type` call 0xfffffff0270b7a3c）。
  - info_type=0: 返回 G+0x10 (`uat_instance->mode`)；1: 若 mode!=0 则 panic `uat.c:3808`（call 0xfffffff0270b7a3c 分支 0xfffffff0270b7a80），否则返回 shared_mode_global_data 经 0xfffffff0270e23a4 处理后的地址（即 `G+0x18` 转换）；2: 要求 mode==1 返回 G+0x18（Shared Mode global data），mode!=1 则 panic `uat.c:3815`；3: 返回 `G+0x1a1`（ttbr 选择 shift 字节）；4: 返回 `G+0x1a8`；5: 返回 `G+0x1b0`；6: 返回常量 `0x7000000000`（UAT VA 上界相关，43-bit 上限 0x80000000000 或 0x7000000000）；7: 返回 `0x7000000000`？核对：type 7 target 0xfffffff0270b7980 mov x0,#0x7000000000（type 6 在 0x79c4 直接返回 x0=0x1000000000，因为入口 0xfffffff0270b7844 `mov x0,#0x1000000000`！所以 type 6 返回 `0x1000000000`（64GB），type 7 返回 `0x7000000000`）；8: 返回 `G+0x1c0`（state_object_size）；9: 返回 `G+0x108` 对应的物理地址转换（pa2va 或 TTBAT 区域地址）。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b7a3c` | `assert_fmt` | uat_validation.c:273 | 0xfffffff0270b7838, 0xfffffff0270b78b0, 0xfffffff0270b78bc, 0xfffffff0270b78d8 | validate_uat_get_info_type; info_type |

### EP13 `SPTM_UAT_ENDPOINT_REVOKE_SAPT_MULTIPAGE` — VA `0xfffffff0270b7360`

- **函数签名/输入**：REVOKE_SAPT_MULTIPAGE(x0 = paddr, x1 = page_count (u32))
- **状态锁获取**：无 state_object（SAPT 物理页权限撤销，不拿 state guard）
- **关键逻辑与分支**：
  - 校验 `paddr` 16KB 对齐且在 `[sptm_first_phys (0xfffffff02709e208), sptm_last_phys (0xfffffff02709e210))` 内（失败跳 validate_managed_page / validate_managed_addr：`sptm_validation.h:127` @ call 0xfffffff0270b75ac，`sptm_validation.h:107` 跳 0xb757c）。
  - 校验 `page_count`：1..128（`sub w8,w1,#0x81; cmn w8,#0x81; b.ls panic` => 合法 1 <= page_count <= 128 = 0x80，否则 `sptm_validation.h:939 validate_page_count` call `0xfffffff0270b77b8`）。
  - 遍历页帧 FTE（frame table entries，每页 16B，从 `0xfffffff02709d538` 或 CPU 特定表取），用 `casah` 拿帧锁，`[x13+2]` 为 FTE type 要求 `== 0xb`（XNU 相关类型）：type != 0xb 时进 `0xfffffff0270b75b0`（若 CAS 前已占用 w17!=0 或 type!=0xb 分支）panic `uat.c:3747`（call `0xfffffff0270b75f8`）；type != 0xb 的另一路径在 `0xfffffff0270b744c cmp w16,#0xb; b.ne 0x75fc` 报 `uat.c:3752`（call `0xfffffff0270b7640`，打印 `paddr, fte->type`）。
  - 要求 FTE class 匹配（字节 `0xfffffff02709e871` == 3，否则 cpu_page_tsd panic @ 0xfffffff0270b766c）；读取 `read_refcnt`（[x13+8]）和 `write_exec_refcnt`（[x13+0xc]），若 `read_refcnt | write_exec_refcnt != 0`（仍有引用计数）则 panic **`uat.c:3760`**（call `0xfffffff0270b76d0`）——**撤销前必须引用计数已清零**。
  - 做缓存维护（dc civac / ivac 类指令 llvm 显示为 unknown）与 SAPT 权限表更新（向只读/无权限方向 CAS 更新位域），`dsb oshnxs` + TLB 失效；若 old_perm 状态异常（`w17 == 3` 分支）则 panic `uat.c:3782`（call `0xfffffff0270b7750`，字段 `paddr`, `old_perm`）；释放帧锁 `stlrh wzr,[x13]` 循环下一页，全部完成 retab。
- **Panic 分支清单（call VA / 文件:行号 / 相关跳转入点 VA / 字符串证据）**：

| panic call VA | 目标函数 | 文件:行号 | 主要跳入分支 VA（条件） | 表达式/字符串证据 |
|---|---|---|---|---|
| `0xfffffff0270b75ac` | `assert_fmt` | sptm_validation.h:127 | 0xfffffff0270b7424, 0xfffffff0270b7514 | validate_managed_page; paddr; sptm_first_phys; sptm_last_phys |
| `0xfffffff0270b75f8` | `assert_fmt` | uat.c:3747 | 0xfffffff0270b7448 | sptm_uat_revoke_sapt_multipage |
| `0xfffffff0270b7640` | `assert_fmt` | uat.c:3752 | 0xfffffff0270b7448, 0xfffffff0270b7450 | sptm_uat_revoke_sapt_multipage |
| `0xfffffff0270b766c` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b7450, 0xfffffff0270b745c | cpu_page_tsd; XNU_DEFAULT |
| `0xfffffff0270b76d0` | `assert_fmt` | uat.c:3760 | 0xfffffff0270b745c, 0xfffffff0270b746c | sptm_uat_revoke_sapt_multipage; paddr; read_refcnt; write_exec_refcnt |
| `0xfffffff0270b76e8` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b746c, 0xfffffff0270b7498, 0xfffffff0270b74a4 | sapt_paddr_to_pai |
| `0xfffffff0270b7700` | `fmt_panic` |  (fmt_panic 无行号) | 0xfffffff0270b746c, 0xfffffff0270b7498, 0xfffffff0270b74a4, 0xfffffff0270b750c | sapt_synchronize_permissions_update |
| `0xfffffff0270b7750` | `assert_fmt` | uat.c:3782 | 0xfffffff0270b7498, 0xfffffff0270b74a4, 0xfffffff0270b750c, 0xfffffff0270b7534 | sptm_uat_revoke_sapt_multipage; paddr; old_perm |
| `0xfffffff0270b77b8` | `assert_fmt` | sptm_validation.h:939 | 0xfffffff0270b739c, 0xfffffff0270b73ac | validate_page_count; page_count; max_page_count; sptm_last_phys |

### 指定重点行号核对（T8150 真实存在性验证）

| 行号 | T8150 所属端点 | 函数 | panic call VA | 触发条件（源码语义还原） |
|---|---|---|---|---|
| `uat.c:2729` | **ep7** PREPARE_FW_UNMAP_CONTINUE | `sptm_uat_prepare_fw_unmap_continue` | `0xfffffff0270b989c`（条件分支来源 `0xfffffff0270b971c cbnz w11,0xfffffff0270b9824`） | 向 H 的 `ctx` flush 槽写入新请求前，`flush->flush_state != 0`（槽被占用）。**注：gate byte=1 时函数入口 0xb95c0 已提前在 uat.c:2626 panic，2729 不可达。** |
| `uat.c:3460` | **ep9** UNMAP_CONTINUE | `sptm_uat_unmap_continue` | `0xfffffff0270b87a8`（条件分支来源 `0xfffffff0270b8628 b.eq 0xfffffff0270b8740`） | 在 phase 3 检查点：`context_id < 0x41` 且 `handoff_region->powered_off == 0` 且 `flush->flush_state == 1`（SPTM 在期望固件刷新时槽状态不符）。gate byte=1 时 phase 3 被跳过。 |
| `uat.c:3623` | **ep11** REMOVE_CTX_ID | `sptm_uat_remove_ctx_id` | `0xfffffff0270b7de8`（条件分支来源 `0xfffffff0270b7b08 cbnz w8,0xfffffff0270b7d98`） | 移除 ctx 时该 ctx 的 H flush 槽 `flush->flush_state != 0`（尚有未完成 flush）。gate byte=1 时跳过此检查。 |
| `uat.c:3705` | **ep11** REMOVE_CTX_ID | `sptm_uat_remove_ctx_id` | `0xfffffff0270b7e50`（条件分支来源 `0xfffffff0270b7c4c b.eq 0xfffffff0270b7e04`，前置 cmp 在 `0xfffffff0270b7c48 cmp w8,w20`） | 移除 ctx 时发现 `H->active_ctx_id`（H+0x18）**等于** 要移除的 `state_object->context_id`（该 ctx 仍是共享页里的活跃上下文）。gate byte=1 时跳过此检查。 |

结论：**2729 / 3460 / 3623 / 3705 四个行号在 T8150 上全部存在且含义与名字完全吻合**，但由于全局门控字节 `0xfffffff02709c319` 恒为 1，这四行断言在当前固件的实际运行路径上全部不可达（ep7 入口即 2626 panic；ep11 跳过两处 H 检查；ep9 跳过 phase 3）。

## 5. TLBI 调用点与 TLBI 机制汇总

- 核心函数 `issue_tlbi_by_addr` VA = **`0xfffffff0270b7ed0`**（签名 `(state_object, start_vaddr, size_bytes, flags)`）：按 16KB/32KB 块构造 RTLBI 参数（含 context_id 左移 48 位进 ASID/VMID），通过 `blraa x8, x17`（`0xfffffff0270b7f98`）调用 `0xfffffff02701c6e8` 表中的 8 个签名跳板（`bti c` 起始，PAC 校验目标为各 tlbi 指令 VA）：
  - `0xfffffff0270b8088` `tlbi rvaale1osnxs, x0`
  - `0xfffffff0270b8094` `tlbi rvaae1osnxs, x0`
  - `0xfffffff0270b80a0` `tlbi rvale1osnxs, x0`
  - `0xfffffff0270b80ac` `tlbi rvae1osnxs, x0`
  - `0xfffffff0270b80b8` `tlbi vaale1osnxs, x0`
  - `0xfffffff0270b80c4` `tlbi vaae1osnxs, x0`
  - `0xfffffff0270b80d0` `tlbi vale1osnxs, x0`
  - `0xfffffff0270b80dc` `tlbi vae1osnxs, x0`
- `issue_tlbi_by_addr` 的 `bl` 调用点（UAT 端点内）：
  - `0xfffffff0270b7bf0 (ep11 remove_ctx_id)`
  - `0xfffffff0270b851c (ep9 unmap_continue loop)`
  - `0xfffffff0270b96f0 (ep7 fw_unmap_continue, unreachable due to gate byte)`
  - `0xfffffff0270ba964 (ep3 unmap_table)`
- 直接 TLBI 指令（非跳板）：
  - **`0xfffffff0270b7c08`：`tlbi aside1osnxs, x8`** —— 位于 **ep11 `REMOVE_CTX_ID`** 内（当 `G+0x1a0 == 0` 时按 `x8 = context_id << 48` 刷 ASID，前后有 `dsb oshst` / `dsb oshnxs`）。
  - ep3 UNMAP_TABLE 清 TTE 后调用 `issue_tlbi_by_addr`（call VA `0xfffffff0270ba964`）。
  - ep9 UNMAP_CONTINUE 在 phase 2 清完 PTE 后调用 `issue_tlbi_by_addr`（call VA `0xfffffff0270b851c`，`w3=1`）。
  - 此外 unmap walker 回调函数（`0xfffffff0270b8f98`、`0xfffffff0270b89a4` 等）内部也含清页表项与缓存/TLB 同步指令，详情见 `ep9_helpers.asm`。
