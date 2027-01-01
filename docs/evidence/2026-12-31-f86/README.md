# F86 实验证据链 — 2026-12-31 至 2027-01-01

设备：iPhone Air / iPhone18,4 / T8150 / iOS 27.0 `24A437`
探针：`demo/app/jb_probe.m`（env `DEVICECTL_CHILD_F86=1`，`DEVICECTL_CHILD_STAGE3_UNPIN32=1`）
运行方式：见 `HANDOFF.md` §3 流水线

## 一、F86 目标

阶段 7.4/7.5：让内核 `vm_page_alloc`/`pmap_enter` 分配我们选定的物理页并为其写 PTE
→ 可控 PTE 写入 → 任意物理映射 → 持久化原语。

路径：向当前 CPU 的 per-CPU 空闲页槽（`pcpu+0x38`）注入一个伪造/选定的 `vm_page_t`，
anon fault 时 `vm_page_alloc` 弹出它 → `pmap_enter` 把该页的 PA 写进我们的 L3 表 PTE。

## 二、判决表

| 版本 | run | 结果 | 证据文件 |
| --- | --- | --- | --- |
| v51/v56 | 355 | 注入 `pcpu+0x40` 成功，anon fault 在 CPU4 弹出该页并走到 `pmap_recycle_page(PA)` → 机制成立（因 PA 仍有 SPTM refs 而 panic） | `s3_run355.log`, `panic_f86_r355.ips` |
| v68c | 386 | 注入 qs=10 (ON_ACTIVE_Q) 页 → 弹出后 `vm_page_queues_remove` packed 链断 → panic 0xad42894 | `s3_run386.log`, `panic_f86_r386.ips` |
| v69a | 391 | munmap 后页停在 inactive 队列（qs 9→11，4s 不变），FTE rd=wx=0 | 日志未归档（结论在 HANDOFF） |
| v69b | 396 | 五槽链检查：+0x30 单槽为 clean free 页（qs=3, q0=q2=q3=0） | 日志未归档 |
| v69c | 402 | **anon fault 弹 `pcpu+0x38` 单槽**（弹后清 0）；块恒为 pcpu（全线程共用） | 日志未归档 |
| v70 | 407/408 | 从 +0x30 取页 kzero 注入 → CVPreAllocateThread MTE tag check fail（双分配竞态） | 应用崩溃报告（HANDOFF §4） |
| v71a/b | 413/420 | `kzero64`/`kmax64` 单独调用不崩 app（exit 0） | 日志未归档 |
| v72a/b | 423/428 | SPTM 检查 = FTE `rd|wx == 0`；mapped wx=1 → munmap 后 wx=0 | 日志未归档 |
| v73 | 435/442 | **run442：`kzero64(+0x38)`+`kmax64(+0x38,scratch)` 回读 `s1==scratch` → fault=1 → UREAD=0x7777**（注入成功一次，但 PLog 间隙槽被重填，PTE 未命中） | `s3_run442.log` |
| v75 | 459/463 | 注入真实 in-array vm_page_t：s1=0 但 PTE PA≠bestPA（重填竞态） | 日志未归档 |
| v76 | 469/481 | **run469 round0 `s1==X`**（kmax 写入成功且 spinner 停止后槽仍为 X）；run481 spinner 耗尽后槽被重填成 >X | `s3_run469.log`, `s3_run481.log` |
| v77 | 491/501 | 扫数组顶部 512 页找 clean free 页 → 无（顶部页 qs=1/2，q2/q3 为 packed 链） | 日志未归档 |

## 三、关键 panic

| 文件 | 根因 |
| --- | --- |
| `panic_f86_r355.ips` | `pmap_recycle_page: page is referenced`（PA 仍有 SPTM refs） |
| `panic_f86_r386.ips` | 注入 qs=10 active 页 → `vm_page_queues_remove` packed 链断（pc unslid 0xad42894） |
| `panic_f86_r435.ips` | aned 内核 data abort（pc unslid 0xb49f11c，16KB memcpy MTE 坏指针）——未 quiesce 时 ANE 延迟 unload 导致 |
| `panic_f86_r436.ips` | 同上（run436） |
| `panic_f86_r467.ips` | 注入真实 inactive 队列 vm_page（q0 非 0）→ 清 q0 破坏队列（pc unslid 0xad42894） |

## 四、关键地址与公式

```
FTE 条目:  0xfffffdf000000000 + (fpn − 0x4001293) × 16      fpn = PA >> 14
FTE 字段:  type=(w0>>16)&0xff  rd=w1&0xffffffff  wx=(w1>>32)&0xffffffff
SPTM 检查: pmap_recycle_page → sptm_frame_is_last_mapping(pa,0) → (rd|wx)==0
vm_page:   pagesPtr + ((PA>>14) − firstPnum) × 0x40
           firstPnum @0x7e80000+slide(u32)  pagesEnd @+8  pagesPtr @+0x10
           qs=(q5>>16)&0xf  wire=q5&0xffff
per-CPU:   pcpu = 0xfffffe000b78c2c0+slide；块 = pcpu + ([thread+0x1b0]>>16)
           实测块=pcpu；5 槽 +0x20/+0x28/+0x30/+0x38/+0x40
vm_page_alloc(0xad4442c): bit4=1 先弹 x28(+0x38 单槽)；bit4=0 先弹 x27(+0x40 链)
           弹出后 fn_0xad44750 清 q_state 与 q0
写原语:    krw_kzero64 对槽有效且快(~5ms)；krw_kmax64 慢(~0.6-1s) 且 max 语义
```

## 五、未归档日志

本轮（v69a/b/c、v70、v71、v72、v73 部分、v75、v77）的完整 `s3_run*.log` 在 `/tmp`，
未全部复制进本目录；结论已写入 `HANDOFF.md` 与本文档判决表。
