# 2027-01-02 — UAT-LIVE：T8150 24A437 `H`(gfx-handoff) 布局 / 动态只读观测

设备：iPhone Air / iPhone18,4 / T8150 / iOS 27.0 `24A437`
本次 boot slide：`0x49c24000`（KASLR cache hit，`globs`: ASC=`0xfffffecc683a4000`, L2=`0xfffffecc68424000`, TTBAT=`0xfffffecc6842c000`, H=`0xfffffecc68430000`）
探针：`demo/app/jb_probe.m` constructor 145 (`UAT_LIVE`, v1) / 146 (`UAT_LIVE2`, v2 快速 16B-window 采样)
日志：`uat_live_v1_run1.log`、`uat_live_v2_run2.log`、`uat_live_v2_run4.log`、`uat_live_app_side.log`；反汇编 `t8150_sptm_ep6_ep7_ep9_disasm.txt`

## 1. 探针设计

- **v1（慢速全页）**：一次 `krw_kreadbuf(H, 0x680)` = 104 个 16B bulk window 重定位 → ~650 ms/次，1.7 s 只采到 2 个样本；同时暴露 `kBulkReadWindowLimit = 262144`（跑满后 bulk 读全部失败返回 0，注意不要把失败读出的 0 当真实值）。
- **v2（快速单窗口）**：采样线程钉死在**单个 16B 对齐窗口**（`HostStatisticsFill` 同一窗口无需 ANE 重载），实测 33k–47k samples/s（~21–30 µs/样本）；非 16B 对齐地址（如 `H+0x638`）会跨两个窗口 → 退化为 98 samples/s，必须改成 `H+0x630` 对齐读。
- 负载：4 条 `MTLCommandQueue` 并发提交 compute（每轮 4 个 cb，每段 1.0–1.5 s，共 3265–6834 轮），另测 buffer 分配/释放 churn。

## 2. `H` 实测布局（与 T8150 SPTM ep6/ep7 反汇编逐字段对齐）

| 偏移 | 实测值（idle 与负载后一致） | 含义（T8150 ep6/ep7 代码核实） |
|---|---|---|
| `H+0x00` | `0x4B1D000000000002` | SPTM init 写的 magic |
| `H+0x08` | **`0`** | `micro_magic` 镜像（固件 bootstrap 才写；**当前 boot 未写**） |
| `H+0x10` | `0`（flags/turn 全 0） | Dekker flag[0]/flag[1]/turn |
| `H+0x18` | **`0xFFFF`**（全程不变） | 固件当前活跃 `context_id` |
| `H+0x20 + 24*ctx` | 65 槽全 0 | `flush[ctx] {u32 state, u64 start, u64 size}` |
| `H+0x638` | **`1`**（全程不变） | `powered_off`（SPTM init=1；固件 bootstrap/wake 才写 0） |
| `H+0x648` | `0` | b3 新增校验字节（27.0 不读） |

## 3. 动态观测结果（v2 run4，slide 0x49c24000）

| 子测 | 窗口 | 样本数 | 速率 | 变化 | 观测值 |
|---|---|---|---|---|---|
| A | `H+0x10`（flags/turn/active_ctx） | 60,000 | 33,767/s | **0** | `v0=0, v1=0x000000000000ffff`（active_ctx 恒 0xFFFF） |
| B | `H+0x630`（powered_off@+8） | 60,000 | 34,091/s | **0** | `v0=0, v1=1`（powered_off 恒 1） |
| C | `H+0x640`（b648@+8） | 40,000 | 31,743/s | **0** | 全 0 |
| E | `H+0x000`（magic + micro_magic） | 60,000 | 47,761/s | **0** | `v0=0x4b1d000000000002, v1=0`（H+8 恒 0） |
| D | 我方 `TTBAT ctx[8]` | 20,000 | 15,710/s | **0** | `d0=00080101b9f94001 d1=00080102a0698001` 恒定 |

- 每段同时跑了 3265–6834 轮 4-queue Metal compute；`H+24` / `H+1592` / flush 槽 / `H+8` **无一变化**。
- TTBAT：baseline valid=8（ctx0..7 系统），我方 Metal 上下文分配到 `ctx[8]`（valid 0→1，`d0=00080101ae3d0001 d1=000801016e8d4001`），teardown 后进程存活期间 valid 仍为 1（与既有 REMOVE=进程退出才触发一致）。

## 4. T8150 24A437 SPTM 端点核对（本地 `sptm.t8150.24A437.bin`，UAT 表 @VA `0xfffffff02701c0d0`）

| ep | 名称 | T8150 24A437 VA | 与 27.0 静态模型核对 |
|---|---|---|---|
| 6 | `PREPARE_FW_UNMAP_BEGIN` | `0xfffffff0270b98e0` | **检查 `*(H+8) == 0x4B1D000000000002`**，不等则 panic（字段 `uat_instance->handoff_region->micro_magic`，`uat.c:0xa16`）；`G = [0xfffffff02709e1f8]`，`H = *(G+0x138)`（+312） |
| 7 | `PREPARE_FW_UNMAP_CONTINUE` | `0xfffffff0270b9594` | flush 槽 = `H+0x20+24*ctx`；断言 `flush_state==0`（panic `uat.c:0xaa9`）；读 `H+0x18`(active_ctx) 与 `H+0x638`(powered_off)；`powered_off&1` 或 `(type&5)&&active_ctx!=ctx` → 写 `0xDEAD<<48` 标记 + `flush_state=2`、返回 0；否则 `flush_state=1`、返回 2 |
| 9 | `UNMAP_CONTINUE` | `0xfffffff0270b8460` | state 布局与 27.0 模型一致（phase@+0x20、segments@+0x250 等）；无 `0x638` 立即数访问（phase 3 细节未逐行核完） |
| 10 | `SET_CTX_ID` | `0xfffffff0270b80e4` | 与既有 ctx-race 结论一致 |
| 11 | `REMOVE_CTX_ID` | `0xfffffff0270b7ab0` | 同上 |

> 注：UAT 表项是 chained-fixup 编码：`fn VA = 0xfffffff027004000 + (raw & 0xffffffff)`，`name VA` 同法（`name` 指向 `SPTM_UAT_ENDPOINT_*` 字符串）。

## 5. 判决（对 I1/I2 竞争窗口的直接含义）

1. **I1（ep7 与固件活跃 ctx 切换交错）前提在 T8150 24A437 真机上不成立**：`H+24` 在 6000+ 轮真实 GPU 负载下恒为 `0xFFFF`（33k samples/s 采样零变化），与静态结论“固件 setter 无调用者”一致。**I1 关闭**（除非有办法让固件写 `H+24`，目前无入口）。
2. **`powered_off` 恒为 1**（6000+ 轮负载零变化）：按 ep7 代码，`powered_off&1` 时 ep7 直接走 `0xDEAD` 标记 + `flush_state=2`、返回 0，**永远不会把 `flush_state` 置 1** → AGX `prepareFWUnmap` 返回 false，不会进 `blockForRingEmpty` → **I2 的 ring 超时/phase 3 断言路径在当前固件状态下不可达**。
3. **`H+8`（micro_magic 镜像）恒为 0**：ep6 一旦被调用会直接命中 `micro_magic != 0x4B1D000000000002` panic（`uat.c:2582`）。即固件 bootstrap 未发生前，ep6 路径本身是“一碰就 panic”。正常 Metal 负载（shared/private buffer、4 队列 compute）**不会唤醒 UAT 固件**（`powered_off`/`H+8` 均不变）。
4. **flush 槽全 0**：正常 Metal 分配的 GPU VA 在低区（历史实测 `0x10000080000` 级），不在 `prepareFWUnmap` 窗口 `[0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]`，从未进入 ep6/ep7。

## 6. 下一步候选（未执行）

- 确认**什么路径能产生窗口内 GPU VA**（`[0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]`）以及**什么触发 UAT 固件 bootstrap/wake**（`H+8=magic`、`powered_off=0`）——若二者都只能由系统/固件内部产生，则 UAT 竞争线对 app 完全不可达，可关闭。
  - 离线：在 kernelcache 中定位 `AGXSecureGart::unmapFromThisGart`（字符串 `unmapFromThisGart(AGXSecureMemoryMap *)` @VA `0xfffffe00071358f0`，`Timed out waiting for FW...` @VA `0xfffffe000712f636`）与 `IOUAT::prepareFWUnmap`，看窗口内 VA 的来源与谁调用 wake。注意 24A437 的 IOGPUFamily/AGX 代码疑似有 OLLVM 风格混淆（0xfffffe0009c1ec64/0x9d40974 一带），xref 扫描未直接命中字符串（可能走表/间接引用）。
  - 动态：用不同 Metal 资源类型（private/managed/MTLHeap/IOSurface/纹理）或 GPU 电源事件（锁屏/解锁、切后台）观察 `powered_off`/`H+8` 是否翻转。

## 7. run628 — TTBAT d0 写测试（2027-01-02 13:36 JST，探针 `TTBAT_WTEST` constructor 147）

- 目标：`TTBAT = 0xfffffecc6842c000` 的**未使用槽 16 d0**（`0xfffffecc6842c100`，orig=0），写入 `testVal=0xdead0000`（bit0=0，槽保持无效），原语 `krw_kmax64`。
- 结果：**立即 kernel data abort panic（bug_type 210）**，设备重启。
  - `esr = 0x9600004f`（WnR=1 写，DFSC=0xF = L3 写权限故障）
  - `far = 0xfffffecc6842c100`（精确命中目标槽地址）
  - 故障 pc unslid `0xfffffe0008c499ac`：`0x...99c ldr x8,[x24]`（**读成功**）→ `ldr x9,[x19,#0x1f0]` → `cmp` → `csel x8,x8,x9,hi` → **`0x...99ac str x8,[x24]` fault**（x8=0xdead0000）。
- **判决**：**TTBAT 页在 EL1 内核页表中只读（读允许、写拒绝），SPTM 对其 EL1 写保护与 type=20 页同类，没有独立的 EL1 可写权限档。**
- 探针日志中的 FTE `type=0` 为无效读数（误把用户 pmap `rootVA-rootPA` 当线性 physmap delta，算出假 PA `0x1dc7654c000`），已在 HANDOFF 中标记勿引用。
- 证据文件：`run628_ttbat_wtest_console.log`、`run628_panic_socd.ips`、`ttbat_wtest.log`。
