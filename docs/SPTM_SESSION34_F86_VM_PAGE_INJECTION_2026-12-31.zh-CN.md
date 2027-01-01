# Session 34：F86 —— 可控 PTE 写入的最后一步（vm_page 注入）

> 日期：2026-12-31 23:00 – 2027-01-01 11:30（GMT+9）
> 设备：iPhone Air（iPhone18,4 / T8150 / D23AP），iOS 27.0 `24A437`（死守）
> 探针：`demo/app/jb_probe.m`（env `DEVICECTL_CHILD_F86=1`）
> 证据：`docs/evidence/2026-12-31-f86/`（含 README 判决表、关键日志、panic）
> 运行流水线：见 `HANDOFF.md` §3

---

## 1. 目标

阶段 7.4/7.5：**可控 PTE 写入 → 任意物理映射 → 持久化原语**。

路径（F86）：让内核 `vm_page_alloc`/`pmap_enter` 分配我们选定的物理页，
使我们的 L3 表 PTE 指向目标 PA；一旦能控制 PTE，就能做任意物理映射。

核心机制：anon fault 时 `vm_page_alloc` 从当前 CPU 的 per-CPU 空闲页槽弹出 `vm_page_t`，
`pmap_enter` 把该页的 PA 写进 PTE。**只要把选定的 `vm_page_t` 塞进那个槽，就能控制 PTE。**

## 2. 本轮打通的关键事实（真机实证 + 离线反汇编）

### 2.1 per-CPU 空闲页槽结构（v68b/v69b/v69c）

- `vm_page_alloc`（unslid `0xad4442c`）取块：`x0 = 0xfffffe000b78c2c0+slide + ([thread+0x1b0] >> 16)`。
- `tpidr_el1` = 当前 thread（panic 的 `TPIDRx_ELy` 与 panicked thread 一致）。
- 实测块恒为 `pcpu`（offset 0，全线程共用，与 CPU 号无关）。
- 5 个槽：`+0x20/+0x28/+0x30/+0x38/+0x40`。
- **anon fault（w0 bit4=1, bit17=0）先弹 `+0x38` 单槽**（`ldr x0,[x28]; str xzr,[x28]`，弹后清 0），
  再弹 `+0x40` 链（`x0=[x27]; x27=x0->q0`）。
- 弹出后 `fn_0xad44750` 清 `q_state` 与 `q0`（`ldrb w8,[x1,#0x2a]; and #0xf0; strb; str xzr,[x1]`）。

**证据**：v69c run402 —— 单次 anon fault 后 `pcpu+0x38` 从 `0xfffffe0071bca880` **变为 0**，
其它槽值也变化（链更新），确认弹的是 `+0x38`。

### 2.2 SPTM 的页回收检查（v72a/v72b）

`pmap_recycle_page` → `sptm_frame_is_last_mapping(pa, 0, &out)`：
- 读 SPTM 帧元数据表（`[0x7efd310]` 基址），取 `entry = base + ((pa - [0x7efd2e8]) >> 14) * 16`；
- 检查 `entry[8] | entry[0xc]`（即 FTE 的 rd/wx）== 0，否则 panic `page ... is referenced @pmap_data.c:2287`。

**实测**：mapped 页 `rd=0, wx=1`；**munmap 后 `rd=0, wx=0`** → 通过检查。

### 2.3 页状态生命周期（v69a）

munmap 后的 anon 页**不会变 free**：`q_state` 从 9（ON_ACTIVE_LOCAL_Q）→ 11（ON_INACTIVE_INTERNAL_Q），
4 秒内不变；但 FTE `rd=wx=0`、稳定不被分配器再分配 → **适合做伪造页的目标 PA**。

### 2.4 写原语语义（v71a/v71b）

- `krw_kzero64` 对槽位有效且快（~5ms）；单独调用不崩 app。
- `krw_kmax64` 慢（~0.6–1s）且 max 语义（只能升）；单独调用不崩 app。
- 不调 `krw_transport_quiesce` 时，kmax 后 ~24s **aned 必 panic**（16KB memcpy MTE 坏指针，
  pc unslid `0xb49f11c`，run435/436）；加 `quiesce(5000)` 后干净退出（run442/448）。

## 3. 注入实验进展（v73 → v77）

### 3.1 v73：注入成功一次（run442）

`kzero64(+0x38)` → `kmax64(+0x38, scratch)` → 回读 `s1 == scratch`（**注入成功**）→ `fault=1` →
用户态读 `fv[0]=0x7777`。但 PLog 间隙（~5ms）槽被内核重填，PTE 指向普通页，未命中目标 PA。

### 3.2 竞态模型验证（v76，run469）

并发 fault spinner + `kmax64(+0x38, X)`：
- **run469 round0 `s1 == X`**（kmax 的 store 落地且 spinner 停止后槽仍是 X）→ 机制可行；
- 但 spinner 480 个 entry 在 kmax 完成前耗尽，run481 中 kmax 落地时槽已被重填成
  `0xfffffe006f45cd40`（**> X**），max 语义下输。

### 3.3 选页策略撞墙（v77）

- 扫 vm_page 数组顶部 512 页找高地址 clean free 页（q0/q2/q3==0、qs=3/4、FTE rd=wx=0）→
  **没有**：顶部页 qs=1/2，q2/q3 为 packed 链；干净 free 页只在 per-CPU 槽（+0x20/+0x30），地址不够高。
- `pagesEnd` 之上不可读（v74a run455 探测直接 panic）。

## 4. 判决表（详见证据 README）

| 版本 | run | 结果 |
| --- | --- | --- |
| v51/v56 | 355 | 注入 `pcpu+0x40` 成功，anon fault 在 CPU4 弹出并走到 `pmap_recycle_page` → 机制成立 |
| v68c | 386 | 注入 qs=10 active 页 → `vm_page_queues_remove` packed 链断 → panic 0xad42894 |
| v69c | 402 | anon fault 弹 `pcpu+0x38` 单槽（弹后清 0）；块恒为 pcpu |
| v73 | 435/442 | run442 注入成功一次（`s1==scratch` → fault=1 → UREAD=0x7777） |
| v76 | 469/481 | run469 `s1==X`；run481 spinner 耗尽后槽被重填成 >X |
| v77 | 491/501 | 数组顶部无 clean free 页（X=0） |

## 5. 已定性负面结论（永不重试）

- **注入目标必须是真正无引用页**：qs=10 (active) 页 → 弹出后队列链断 → panic 0xad42894（run386）；
  真实 inactive 队列 vm_page（q0 非 0）→ 清 q0 破坏队列 → panic 0xad42894（run467）。
- **不要从热槽（+0x30）取页再 kzero 注入**：v70 run407/408 双分配竞态 → CVPreAllocateThread
  MTE tag check fail（app 崩溃）。
- **`+0x38` 槽被内核重填极快（~5ms）**：kzero64 后立刻 RawRead 读到的值已非 0（run448）。
- **kmax64 慢事务期间槽值会被重填**：run481 重填值 > X，max 语义下输。
- **kmax64 后若在 fault 前插入 PLog/RawRead，槽会被重填**（run442）。
- **数组顶部没有 clean free 页**：顶部 qs=1/2、q2/q3 为 packed 链。
- **`pagesEnd` 之上不可读/不可写**（run455 panic）。
- **aned 延迟 unload panic**：不调 `krw_transport_quiesce` 时 kmax 后 ~24s 必 panic。

## 6. 下一步

1. **解决 +0x38 槽被重填的竞态**（核心卡点）：
   - a. `kzero64(+0x38)` 紧接 `kmax64(+0x38,scratch)`（中间零读取），压缩窗口；
   - b. 或改用 `+0x40` 链表路径（pop=head->q0），把伪造页挂到链头；
   - c. 或反向利用：kzero64 后让内核自己把目标页重填进 +0x38；
   - d. 或接受「注入真实 in-array 页 + 队列破坏」的代价（panic 前先拿 PTE 证据）。
2. F86 成功后：同法写任意 PTE → 阶段 7.4/7.5 完成。
3. rootshell 旁线（积压，独立）。

## 7. 归档

- `docs/evidence/2026-12-31-f86/README.md`（判决表 + 地址公式 + panic 清单）
- `docs/evidence/2026-12-31-f86/s3_run{355,386,435,442,467,469,481}.log`
- `docs/evidence/2026-12-31-f86/panic_f86_r{355,386,435,436,467}.ips`
- 现场权威文件：`HANDOFF.md`
