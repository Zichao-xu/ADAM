# 2027-01-02 — GPU Writer / type=20 锁存 / 数据面与 DMA 侦察证据目录

> **最新系统分析主报告**：[SPTM_SESSION35_TYPE20_LOCKIN_AND_PROTECTION_MAP_2027-01-02.zh-CN.md](../../SPTM_SESSION35_TYPE20_LOCKIN_AND_PROTECTION_MAP_2027-01-02.zh-CN.md)。
> 本目录前半部分日志来自 run606–620（v105–v116），后半部分（`v122_*` 起）来自 Session 35 自包含探针。

## 一、早期节点（run606–620）

| 变体 | 内容 | 判决 |
|---|---|---|
| v105 | launchd(PID 1) EXC_GUARD 注入 60s | `MACH_SEND_TIMED_OUT` → launchd 路线关闭 |
| **v106** | FTE-of-FTE 自指 + aperture 24 规则 dump | FTE 表页自身 **type=2 SPTM_DEFAULT 只读**——账本保护无例外 |
| v107 | ppid=1 绕过 Sandbox execve 假设 | 被否——本 app getppid 本=1，posix_spawn rc=1 EPERM；门禁不靠 ppid |
| **27.3 patch diff** | 离线对照（commit `8689c44`） | 24A437 缺 `phystokv_reason`（后经查证为内部包装断言）与 TLBI verify/Dekker |
| v108–v110 | GPU 命令队列 writer | GPU 执行 15.5–16.8 万次写命令——通路激活（注：15 万条走 MTL4 裸写或参数有误，未写进 16KB victim，见下文 v112 尺寸结论） |
| v112 | 地址构造调整 | `out0=aaaa0000 out1=aaaa0001` 精确命中——小 arena（≤12KB）MTL4 裸写值可控；16KB 大 arena 裸写 0/2048 |
| **v113** | argbuf 通道 | marker=2048/2048 整页命中（需 `useResource` 的初判在 v122 被修正：无需 `useResource`） |
| **v114** | writer-without-useResource | 2048/2048——GPU 裸写不依赖 useResource |
| v115/v116 | pre-purge / cb-released 释放窗口 | 时序未对齐（pre unwire 等待不足），后由 v122 重新定量 |

## 二、Session 35 判决汇总（v122–v126 + ucred + MACF）

| 实验 | 日志 / 文件 | 核心结果 | 判决 |
|---|---|---|---|
| v122 首轮 | `v122_r1.log` | 独立作用域 prime、无 `useResource` 时 **`cA=2048` 全部轮成立** | argbuf 裸写本身无需 `useResource` |
| v122b | `v122_r2.log` | kernel 误写成 `o[g]` 直接写 argb 自身（`cA=0`）；但 `wire=0` 页多轮命中 type=20 | kernel 须用 `struct Args{device ulong* p;}` 的 `a.p[g]` |
| v122c | `v122_r3.log` | 修正 `a.p[g]` 后 `cA=2048`；`unwire` 上限设 7s 导致部分 9~10s 才 unwire 的页被误 drop | unwire 须死等 20s |
| v122d | `v122_r5.log` | 前 5 轮全部触发 `type==20`，但因 HIT 后先 `usleep(30ms)` 再停 fault，页被 munmap 重用成数据页（`finType=11`、`pte=0x46`） | **关键教训：读到 type=20 第一行停 fault（保留 mapping）** |
| v122e | `v122_r6.log` | 修正停 fault 顺序后 `fTypeAtHit=20 → fTypeStopped=20 → finType=20` 锁存成功，但写旧 GVA `marker=0` | **稳定锁存原语建立**；旧 GVA 写不生效 |
| v123 G2 | `v123_g2.log`、`v123_g1final.log` | 锁表后 GMMU `ne2=0`、MTL4 裸读旧 GVA 全 0、`recoveryCount=0`；跨窗口在飞长 cb（88ms×4）写旧 GVA 仍 marker=0 | 旧 GVA 的 GMMU 叶子已清 0，不是 TLB 未命中而是页表映射没了 |
| GVA 扫描（G3） | `v124_scan.log` | 锁存的 type=20 页上，MTL4 并行扫描 `gva0` ±256MB（32,768 个页槽）**`foundGva=0`**，旧 `gva0` MTL4 读全 0 | **无任何 GVA 别名指向锁存的 type=20 页，stale-GVA 路线物理闭环封死** |
| 池复用证伪 | `v125_pool.log`、`v126_poolkeep.log` | 128 候选抽干池 + 全局只出不进后后续轮仍卡 `q14 wx2` | 卡 `q14` 非池 LIFO 复用；以 `q5` 的 `qs!=14`（`wire=0`）为释放前提 |
| `ucred` 数据面 | `ucred_spawn1.log`、`ucred_spawn2.log`、`panic_ucred1.ips`、`panic_ucred2.ips` | ① `Canon47` 留 MTE tag 传 `RawRead` 导致 KRW 物理窗口算错 panic（`panic_ucred1`）；② 改 `KReadPtr` 后正确读 `cred`（`+0x18` 为 501/501），但写 `cred+0x18` 原值即 panic **`ESR 0x9600004f`、`far=cred+0x18`**（`cred` 在 zone map `.RO` 内） | **`ucred` / `label` 在 SPTM RO zone 只读，数据面改 cred/label 提权/去沙盒不可行** |
| MACF `policy_list` 数据面 | `macoff1.log`、`panic_macoff.ips` | 找到 4 项 policy `[0]AppleImage4 [1]AKSAnalytics [2]AMFI [3]Sandbox`（`sbIdx=3`）；槽位 `arrPtr+0x18` 写原值即 panic `ESR 0x9600004f`、`far=slotAddr` | **`policy_list` 在 `__DATA_CONST` 只读段，MACF 数据面关闭** |

## 三、离线分析产物（已归档到 `docs/research-reports/2027-01-02-offline-diffs/`）

- `exclaves_userspace_entry_map.md`（`/tmp/rep_entry_map.md`）：Exclaves / xnuproxy 用户态可达入口穷举（IOKit newUserClient、MIG/Tightbeam 服务、Mach trap #88 `exclaves_ctl` 32 个 op 权限矩阵）。
- `phystokv_caller_chain.md`（`/tmp/rep_phystokv.md`）：24A437 底层 `phystokv`（`0xfffffe000b47ab4c`）全部 164 个 BL / 90 函数调用链反推与外部 PA 可控性判决。
- `dart_bypass_iommu_semantics.md`（`/tmp/rep_dart.md`）：DART full/legacy bypass 的 `SID_CONFIG`/`TTBR` 硬件语义（full bypass 时 DMA 地址=物理地址直通，不查 DART 页表）、SPTM 对 `type=20` 的 `allowed_iommu_mask=0` 映射禁令、`dart-ane` Full-Bypass SID 10/13 存在性证据。

- `ane_bypass_sid10_13_dsis.md`（`/tmp/rep_ane_sid.md`）：ANE Full-Bypass SID 10/13 硬件配置成立，但软件侧无法驱动其发出 DMA（DSID≠DART SID，模型 DMA 全走 SID 0/11，DAPF 不拦 10/13）。

## 四、SBX recon（sandbox 状态/扩展集旗标只读侦察，2027-01-02 13:31）

探针：`demo/app/jb_probe.m` 的 SBXR 块（`SBXInitPhysSegments` 读 papt ranges 全局 `0xfffffe0007efd2d8/0x7efd2e0`，按 24B 段表做 PA↔VA；`WalkPageTablesByPA` 走 kernel pmap）。本轮全部只读，无写入。

| 变体 | 日志 | 结果 |
|---|---|---|
| v1 | `sbx_recon_v1.log` | 初版 allproc walk 失败（`np=0`，commOff=-1），无有效数据 |
| v5 | `sbx_recon_v5_sync.log` | allproc 遍历成功（`nseen=468/486`）；读出 kernel pmap：`pm=0xfffffe003f500f50`（= `kernel_pmap` `0xfffffe000b7d0f50`+slide）、`rootVA=0xfffffe001ad98000`、`rootPA=0x1000cd98000`、`delta=0xfffffd000e000000`；launchd `sbx=0xffffffffffffffff`（无 sandbox），self `sbx=0xfffffe19b21d2ec0` |
| v11 | `sbx_recon_v11_slot_fix.log` | 修正 slot/指针后 dump self 的 `sb`/`state`：`sbSlot=0`、`sb+0x10=state`、`state+0x8/0xd8` 为指针、`state+0xe8=0`（self） |
| v12 | `sbx_recon_v12_ro_zone_proof.log` | RO zone 范围 `0xfffffe16e4000000-0xfffffe197e000000`；`label_inRO=1`（launchd/SpringBoard/self），`sb_inRO=0`；`backMatch=1`；**launchd/SpringBoard `state[e8]=0x100 → byte[e9] bit0=1`，self=0** |
| v13 | `sbx_recon_v13_proc_hdr.log` | proc 头部 16×u64 对照 dump（pid0 / pid1 / self），用于定位可写标志字段 |

判决：sandbox `label` 在 SPTM RO zone（不可写）；`sb`/`state` 不在 RO zone，但唯一观察到的差异位是 `state[e9]` bit0（launchd/SpringBoard=1，self=0），本轮仅侦察未做写入验证。
