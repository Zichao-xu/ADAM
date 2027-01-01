# Session 26：physmap 孔径实测与 PT_LANDED 检测链闭合

> 日期：2026-12-31 00:40–02:40
> 设备：iPhone Air（iPhone18,4 / T8150 / D23AP），iOS 27.0 `24A437`（死守不升级）
> 前置：Session 25 恢复 retype 路线后，本轮进入真机 PT_LANDED 判定
> 工具链：KRW（Terminus ANE 链，pinned 签名 `app.coconut3627.rainbow5883`）+ MTL4/Metal 用户态

---

## 0. 一句话结论

本轮把 **physmap 物理孔径从"经验猜测"变成了"实测常量"**（安全别名读上限 **+9 GiB**），据此让所有探针从"随机 panic"转为"安全拒绝执行"；并用 **RETYPE30 拿到一条决定性判决**：普通 MTLBuffer 的页回收是 **unmap-first-then-reclaim**，因此普通 buffer **结构上无法**呈现 PT_LANDED 窗口。路线被锁死到 `detachBacking` 异步拆除系。

---

## 1. 起点：RETYPE24 的 panic 根因

上一轮 VMPAGE_RETYPE24 在 `BUF userVA=...` 之后连接失效（rc=1）。本轮拉取并解析 `panic-full-2026-12-30-224638.0002.ips`：

```
panic(cpu 4): Unexpected fault in kernel physical aperture
  pc: 0xfffffe004502b178   far: 0xfffffdf2bc528400
```

`far=0xfffffdf2bc528400` 对应 PA `0x102ca5b0400`（**+11.16 GiB**）。

### 1.1 反汇编定位检查点

kernelcache `0xfffffe000adb3a5c`–`0xadb3e1c`（孔径分类函数）：

```
0xadb3a5c  adrp x8, 0xfffffe0007e81000
0xadb3a60  ldr  x8, [x8, #0x7a0]        ; 上界候选 A
0xadb3a64  cmp  x23, x8
0xadb3a68  b.hs 0xadb3dac               ; 越过 -> panic
0xadb3a6c  adrp x8, 0xfffffe0007e80000
0xadb3a70  ldr  x8, [x8, #0xe18]         ; 上界候选 B
0xadb3a74  cmp  x23, x8
0xadb3a78  b.lo  0xadb3a8c
0xadb3a7c  adrp x8, 0xfffffe0007ec0000
0xadb3a80  ldr  x8, [x8, #0xc70]         ; 上界候选 C
0xadb3a84  cmp  x23, x8
0xadb3a88  b.lo  0xadb3d9c
...
0xadb3dbc  adrp x0, 0xfffffe0007065000
0xadb3dc0  add  x0, x0, #0xe83           ; "Unexpected fault in kernel physical aperture"
0xadb3dc8  bl   panic_helper
```

**判决**：`vm_pages` 管理范围 `[firstPnum<<14, (firstPnum+count)<<14)` **不等于**内核物理孔径。此前 `VMGuardAlias`（RETYPE23/24 用的守卫）是**必要非充分条件** —— 之前几次过关是运气。

---

## 2. APERTURE_BOUNDS25：零风险实测孔径边界

新增 constructor 130，**只读内核 VA 全局，零别名读**，因此绝对安全。

本 boot（KASLR slide `0x3b4e4000`）实测：

| 全局 | 值 |
|---|---|
| `0xfffffe0007e817a0`（首检查） | `0xfffffdf000000000` |
| `0xfffffe0007e80e10` | `0xfffffe0066e04000` |
| `0xfffffe0007e80e18` | `0xfffffe001aa4c000` |
| `0xfffffe0007ec0c70` | `0xfffffe0066e04000` |
| `0xfffffe0007e81780/88` | `0xfffffdf2bc618000` / `0xfffffdf2bc61c000` |

vm_pages：`firstPnum=0x40056b3 count=733582`，范围 `[0x10015acc000, 0x102e2104000)`。

### 2.1 跨 boot 经验边界（决定性的实用常量）

| 事件 | PA | 相对 DRAM 基址 |
|---|---|---|
| 成功别名读最高 | `0x1023cf08000` | **+8.95 GiB** |
| panic 最低 | `0x102ca5b0400` | **+11.16 GiB** |

⇒ **安全别名读上限锁 `0x10240000000`（+9 GiB）**。此后所有探针以此为硬守卫，越界即拒绝执行，不再赌。

### 2.2 RETYPE26：守卫生效（rc=6，零 panic）

48 次 fresh 16KB buffer 全落在同一 L1 表页 `0x10278a44000`（+9.61 GiB，越守卫）。

**结构性发现**：用户 VA 分配器把进程的 L1 表钉死在该位置，换 buffer 只改 L2 项，L1 表页不变 ⇒ **用户 pmap 页表路由在本 boot 不可用**。

---

## 3. 换路由：GPU 页表 + pagesPtr 元数据

### 3.1 RETYPE27（rc=0，首次跑通）

GPU 表页历次都在低区。新槽定位用「前后 `d0` 快照变化」：

- `TTBAT preValid=7` → 提交后新槽 **slot 4**，`d0=0004010038744001`
- root `0x10038744000`（3.5 GiB）→ L1 `0x10031ce0000` → L2 `0x10031ce4000`
- leaf `PA=0x100d7400000`，`LEAFCHECK word=0xcafe27272727beee match=1`
- 压力 `lvl 58→24`（4448MB held）：**`qs=10 wire=0` 全程不变**

**元数据阴性**。且与 TRACK23（`qs=14 wire=1`）相反 ⇒ **`qs` 依赖 boot 状态，不是 Metal Shared buffer 固有属性**。

### 3.2 pagesPtr 是安全基线

`pagesPtr + (pnum - firstPnum)*0x40` 是**内核 VA**，零别名、零 panic。此后所有页级元数据追踪统一走这条。

---

## 4. RETYPE29：页回收实证，但目标不是页表

### 4.1 第 6 轮（★ 中间观测）

- ATT0 锚定：root `0x1011bb38000`、leaf `0x100d1f28000`
- `t0`：`qs=11 wire=0`，`CLS=MAGIC`
- ramp 前 66 次采样全 `MAGIC`；**第 67 次翻转为 `OTHER`，`q0=0x5a5a5a5a5a5a5a5a`**
- 同步 META 变 `qs=14 wire=1 fl=0x8`
- 该轮以 `signal 9`（jetsam）结束

`0x5a` 是本探针自己的 16MB 压力块填充值 ⇒ **victim 页确实被内核回收并重分配**。

### 4.2 第 7 轮（干净全程，rc=0）

- root `0x100a65b8000`（+0.16 GiB）
- `t0`：`qs=14 wire=1 fl=0x8`，`CLS=MAGIC`
- 压力 `lvl 59→27`，held 3712MB，**全程无 FLIP**
- `post`：`qs 14→11`、`wire 1→0`，内容仍 `MAGIC`

**压力不足**，`14→11` 只是 unwire 回落。

---

## 5. RETYPE30：决定性判决 —— unmap-first-then-reclaim

设计：常驻页表喷发线程（2GB 匿名映射，每 2MB touch 一页 → 强制内核分配 L3 页表页）+ **双轨检测**（旧 PA 内容 + 重走 GPU 页表取当前 leaf PA）。

run r1 关键数据：

```
ATT0 ANCHOR leaf=0x100e5790000 L2=0x101a06c8000[54]
t0        qs=14 wire=1 fl=0x8 CLS=MAGIC q0=cafe30303030beee
FLIP r=51 lvl=28 held=832MB q0=5a5a5a5a5a5a5a5a NOWPA=0
```

**`NOWPA=0`** —— 翻转发生时 GPU 页表的 leaf 项**已被清空**。

### 5.1 判决

1. **顺序是 UNMAP FIRST，然后 RECLAIM。** 普通 MTLBuffer **永不呈现**「GMMU 翻译仍存活而 PA 已被 retype」的窗口。
2. 这与 16e 记录的失败原因（IOGPU 在 TLBI 后把 backing refault 到新页）是同一机制，但这次是**正向证明**而非推测。
3. `qs 11→14` 不是 retype，是 **PA 释放后重新 wire 给压力块**。
4. 页表喷发即使同时在跑也抢不到 —— 该 PA 是在 unmap 之后才进 free-list 的，且压力块先一步拿到。

**结论：普通 MTLBuffer + 压力 这条路线结构性关闭。**

---

## 6. RETYPE31/32：detachBacking 系与孔径阻塞

### 6.1 动机

Session 29 §13 已实测 `-[IOGPUMetalBuffer detachBacking]` 的异步拆除窗口（**+0..+100ms 映射存活，+250ms 消失**）。这个窗口的顺序是**反的** —— 内核已释放 backing，GMMU 翻译仍活着 —— 正是需要的形态。

### 6.2 RETYPE31（bytesNoCopy）

- `detachBacking responds=1` ✓
- `GPU touch status=4`（Completed）✓ —— 注意 `bytesNoCopy` 是**惰性映射**，必须先让 GPU 访问一次页表项才存在
- 阻塞：`WALKDBG V0 e0=000001028c8c8003` → L1 表页 `0x1028c8c8000`（**+10.21 GiB**）超守卫，4 个 victim 全在此断开

### 6.3 RETYPE32（普通 Shared + detachBacking）

按 §6.2 修正，改用普通 Shared buffer（页表历史常落低区）+ 24 次 device 重建重试。

本次 boot 全部表页落点：

```
0x10274000000  (+9.25 GiB)
0x1027f2e8000  (+9.49)
0x1028ec0c000  (+9.87)
0x10298c0c000  (+9.88)
0x102aa904000  (+10.67)
```

**全部越界**，24 次重建无一落进守卫。

### 6.4 一个附带的确凿证据

本轮出现了 ASCII 文本读数：

- `e1=626f6d2f7261762f` = `"bom/rav/"`（字节倒序）
- `e1=6576206c6d783f3c` = `"</xml v"`

**跨段用单次 `delta` 读到了完全无关进程的字符串数据** —— 直接证实 `delta` 在跨段时被解析到错误物理位置，读出的内容**不可信**。

### 6.5 重启窗口（重要操作常量）

| 时刻 | GPU 表页落点 | 结果 |
|---|---|---|
| RETYPE27/29（重启后 5–20 分钟） | +0.16 ~ 3.5 GiB | ✅ 跑通 |
| RETYPE30（重启后约 15 分钟） | 低区 | ✅ 拿到 NOWPA=0 判决 |
| RETYPE31/32（设备已运行 1–2 小时） | +9.2 ~ 10.7 GiB | ❌ 全部越界 |

⇒ **重启后的低地址分配窗口约 10–20 分钟**。之后 GPU 页表分配永久落在孔径之外，直到下次重启。

---

## 7. 净成果

### 7.1 确立（可复现）

1. **孔径实测常量**：安全别名读 ≤ **+9 GiB**（`0x10240000000`）；`vm_pages` 范围 ≠ 孔径。
2. **孔径检查反汇编**：三个上界全局 + panic 点，字符串 VA `0xfffffe0007065e83`。
3. **pagesPtr 安全基线**：页级元数据追踪零别名零 panic。
4. **`qs` 非固有属性**：同一 16KB Shared buffer 三次 boot 得 14 / 11 / 10。
5. **unmap-first-then-reclaim**（RETYPE30 决定性）：普通 MTLBuffer 结构上无 PT_LANDED 窗口。
6. **跨段 delta 不可信**：ASCII 文本实证。
7. **重启窗口 10–20 分钟**：所有 GPU 页表路由实验的操作前提。

### 7.2 关闭的路线

- ❌ 用户 pmap 页表 walk（L1 表页被钉在高区）
- ❌ 普通 MTLBuffer + 内存压力 → PT_LANDED（RETYPE30：unmap 先行）
- ❌ 页表喷发抢占（PA 进 free-list 晚于压力块）
- ⚠️ bytesNoCopy（页表落 +10.2 GiB，需低区窗口）

### 7.3 仍然开放的

- ✅ **detachBacking 异步拆除 + 低区 GPU 页表**：唯一形态正确的载体，实现已就位（RETYPE32），只差重启窗口。

---

## 8. 下一步

1. **重启后 10 分钟内一枪执行 RETYPE32** —— 实现已完整（锚定重试 + detach 竞态 + 页表喷发 + PT 分类），只需低区窗口。
2. 若命中低区：观察 detach 后 +0..+120ms 内旧 PA 是否出现 `cls=PT`（≥2 个 PTE 形状项指向 vm_pages 内）。
3. 若仍未命中：考虑在重启后**先建立基准 ctx（普通 Shared）占住低区**，再切 bytesNoCopy。

---

## 9. 证据归档

`docs/evidence/2026-12-30-ctx-race/`：

| 文件 | 内容 |
|---|---|
| `aperture_bounds25_run1.log` | 孔径边界实测（零别名读） |
| `panic_retype24.ips` | RETYPE24 panic 原始日志 |
| `vmpage_retype24_run1.log` | 崩溃前输出 |
| `vmpage_retype26_run1.log` | 守卫拦截（rc=6，零 panic） |
| `vmpage_retype27_run1.log` | GPU walk 跑通，qs 元数据阴性 |
| `vmpage_retype29_run6_jetsam.log` | 页回收实证（q0→0x5a5a） |
| `vmpage_retype29_run7_clean.log` | 干净全程（qs 14→11 unwire） |
| `vmpage_retype30_run1_flip_noremap.log` | **NOWPA=0 决定性判决** |
| `vmpage_retype31_run2_lazy_map.log` | bytesNoCopy 惰性映射 |
| `vmpage_retype31_run3_blocked.log` | bytesNoCopy L1 越界 |
| `vmpage_retype32_run2_aperture_blocked.log` | 普通 Shared 表页全部越界 |
| `README.md` 附录 A/B/C | 三段完整判决表 |

探针源码：`demo/app/jb_probe.m` constructor 130–137（APERTURE_BOUNDS25、VMPAGE_RETYPE26–32）。
