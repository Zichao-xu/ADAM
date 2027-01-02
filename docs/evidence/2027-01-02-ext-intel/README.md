# 外部一手细粒度情报核查（2027-01-02 06:00–06:12 UTC / 15:00–15:12 JST）

方法：GitHub `git ls-remote` + `commits/<branch>.atom`（绕开未认证 REST 403 rate limit）秒级核对远端 HEAD，配合浅克隆源码、commit `.patch` 与 `raw.githubusercontent.com` 原文；opa334 一手信源用其本人声明 X 已停用的 Mastodon `opa334@infosec.exchange` 公共 API（`/api/v1/accounts/109536372445845756/statuses` 与 status JSON/context）。未依赖二手总结。

## 0. 秒级远端核对快照（CHECK_UTC = 2027-01-02T06:09:36.853Z）

- **yc2334756386-tech/sptm-shell**（`iphone16,2-ios27.0.1`）在我们核查期间连续推送 6 个版本：
  - `28c941f` 05:50:42Z v1.18.1
  - `1bff824` 05:53:30Z v1.19.0（探 ANE 窗口可读性 + mode byte）
  - `ebfbc0f` 05:59:12Z v1.20.0（`hostVMInfo64ControlBase/DataBase` 从内核 `__DATA` 改到 ANE scratch，原址写导致 panic）
  - `f8d8aa3` 06:03:38Z v1.21.0（停用 frozen HOST_VM_INFO64 探针：写 `UINT64_MAX`/`0x100` 破坏 ANE scratch 上下文致 panic）
  - `10cab70` 06:06:57Z v1.22.0（停用第二处 frozen 探针）
  - `3e88d09` 06:09:59Z v1.23.0（在我们 ls-remote 后 **23 秒** 推送：拒绝对 `scratchAddress..+0x3000` 写 `UINT64_MAX`/`0x100` 哨兵）
  - 判读：他们踩的坑是**往 ANE scratch 上下文字段写哨兵**破坏下一次模型加载，不是 HOST_VM_INFO64 bulk 会话本身不可用；其 v1.18「传输只能读 ANE IOMMU 窗口（`0xfffffff04aa00000..4ab00000`）」硬门也是基于错误地址（SPTM 固定 VA 不可直接 EL1 读 + 被破坏的探针状态）的自我误诊。我们 T8150 上现有 bulk 会话按 16B 对齐窗口 33k–47k samples/s 正常工作，不受其结论限制。
- **odiecay/terminus-probe**：HEAD 仍 `ce3f99d`（05:37:21Z）。UAT 相关提交 `fb56fb1`（00:59:19Z，`--gpu-child` Metal 短生命周期子进程测 UAT teardown）、`d7a6f86`（00:41:39Z，`nocopy2` 测 noCopy 页回收后旧 `gpuAddress` 偏移写入，含 `0xC0FFEE04` poke）；仓内只有探针代码，无公开真机运行结果日志。代码含只读 sysctl 计数器 `kern.sptm.event_counters.{RETYPES,SWWA_TLBI_ASID,SWWA_TLBI_ALL,UAT_UNMAP_PROCESSED,UAT_UNMAP_MARKED,UAT_UNMAP_UNMARKED}`。
- **dylldev/a19-sptm-research**：HEAD `eef3a0a`（04:30:18Z，自 05:50 后未变）。**注意：其设备是 `iPhone18,3`（iPhone 17，T8150）iOS 27.2 `24B119`**，SPTM 函数地址（如 UAT MAP_BEGIN `0xfffffff0270caa60`、REMOVE_CTX_ID `0x270c7acc`、表 `0x2701c0d0`）是 **24B119** 的，**不能**直接套用到我们的 24A437（我们的 ep6 `0x270b98e0`、ep11 `0x270b7ab0` 等）。其 PROGRESS 自述多次纠正（8 字节错位表扫描把 158 操作撤回为 118 条命名记录），结论仍是 "Nothing works yet / no bypass"。
- 未变 HEAD：`Revealer-team/Terminus` `0d25e14`（12-30 19:42:50Z）、`rowanwang67/ios-27-krw-vmobject-rebind` `e11da45`（01-01 14:53:23Z）、`rowanwang67/ios-27-sptm-uat-wimg-xnu-analysis` `ab5cf98`（12-30 19:16:22Z）、`reyyanbereka2010-dotcom/sptm-dart-diffs` `aa3a1ad`（01-01 23:36:37Z）、`OkemoVail/slop27` `903d963`（12-31 14:25:39Z）、`SlGJNF/iOS27.0.1-SPTM-Research` `84a5c7d`（10-21）。
- SL4TER（`@S14T3R`）SPTM bypass **截至本次核查未公开代码**；GitHub 上 `S14T3R`/`SL4TER` 无对应 SPTM 仓库。

## 1. SL4TER 与 opa334 一手原话（Mastodon API 核验，UTC）

opa334 在 POC2026 幻灯片中明确 `@opa334dev on X (inactive)`，活跃一手号是 `opa334@infosec.exchange`（account id `109536372445845756`）：

1. **2026-10-17 14:46 UTC**（https://infosec.exchange/@opa334/117456791363298956 ，API `/api/v1/statuses/117456791363298956`）：
   > "...as 27.2 Beta 3 is **rumored** to have patched an SPTM bypass. ... While this doesn't have anything to do with what Calif showed off, it could still be used for a jailbreak on it's own (of course support for >26.0.1 requires a new kernel exploit)."
2. **2026-10-18 09:46 UTC**（https://infosec.exchange/@opa334/117461272770416402）：
   > "Califs project does not use an SPTM bypass ... The SPTM bypass patched in 27.2 Beta 3 is unrelated to that however ... Note however that this SPTM bypass is **allegedly incredibly cursed** and it won't be easy to reconstruct it using patchdiffing."
3. **2026-11-03**：`117553947632435234`（A14+ 仍需 n-day SPTM bypass，"we don't have a sample available"）；回复 `117554809583926503`："It patched one but we don't have it"。
4. **最新 12-30 / 12-31 动态**：
   - `2026-12-30T10:53:03Z` `117874883535553500`：Dopamine 代码本人手写（非 AI slop）；"Dopamine on iOS 27 is a lot more broken than I anticipated based on Corellium testing (I don't really know why yet), so it will still take a while"。
   - `2026-12-30T10:54:16Z` `117874888335456861`："Progress as of last night."（附件未展开）。
   - `2026-12-31T19:01:50Z` `117882467791085717`："shit is mad fucked bruh"。
   - 截至最新 API 查询，opa334 **没有**发布任何 SL4TER 代码或确认其在 A19/24A437 可用。

Apple 官方安全公告侧（slop27 `research/apple-sptm-advisories.md` 对照 Apple/CNA）：
- **27.2.1**（2026-11-09，24B156）9 个 CVE 中无 SPTM/Secure Exclaves 项；27.2b3 的 UAT 改动是 beta 内未单独发 CVE 的固件修复。
- **27.3**（2026-12-14）Secure Exclaves 下两条 post-kernel-exec 内存保护绕过：`CVE-2026-145396`（integer overflow，credit Stefan Esser (Calif)）与 `CVE-2026-145402`（memory corruption，credit Apple）；另有 `CVE-2026-145421`（权限问题提权）。它们属于 Secure Exclaves，不应与 27.2b3 的 UAT TLBI 竞态混为一谈。
- 中文二手文章把修复版本写成「27.3 Beta 3」与一手原话（27.2 Beta 3 rumored）冲突，不采用。

## 2. 27.2b3 补丁真身 = UAT/GMMU TLBI 完成竞态（"cursed race"）

来源交叉核对：
- `reyyanbereka2010-dotcom/sptm-dart-diffs`（`iPhone17,5/27_2_24B5089g_vs_27_2_24B5099f/SPTM.md`）
- `SlGJNF/iOS27.0.1-SPTM-Research` `84a5c7d` README（iPhone18,4 T8150 27.2b1 `24B5084k` vs b3 `24B5099f`；注意 SlGJNF 表内把 27.0.1 SPTM 版本标成 `820.40.18` 是错的，27.0.1 实为 `SPTM-820.0.22`）
- `OkemoVail/slop27` `research/sptm-cursed-race-reconstruction-2026-12-30.md`、`research/static-retype-edge-fte6-2026-12-30.md`、`research/trigger-placement-ctxid-census-2026-12-31.md`
- `AzozzALFiras/iOS-Research`（HEAD `476c91a`，2026-12-08）：`27.0.1/sptm/` 与 `27.0.1/sptm-bypass/reports/gmmu-tlbi-device-test.md`

### 2.1 二进制 diff 硬事实
- SPTM `820.40.20 → 820.40.23`，`__text` +3400 B，`dmb ish` **3 → 27（+24）**；handoff magic **`0x4B1D000000000002ULL → 0x4B1D000000000003ULL`**。
- 新字符串：`uat_dekkerlock_lock`、`uat_dekker_gate_lock`、`uat_sync_outer_tlb_sapt_flush`、`Failed to verify TLBI`、`verify-gmmu-tlbis-at-sync`、`gmmu-tlbi-verification-reg/-bit`，以及 DART 侧 `VIOLATION_T8110_DART_UNGANG_GAPF_RACE`。
- 受保护的核心变更函数是翻译变更/拆除路径（ep11 `remove_ctx_id`、`sapt_update_permissions_uat_unmap_sync`、ep7 `prepare_fw_unmap_continue` 等），只读 accessor 指令数不变（27.2 中后三者函数体各增长约 `0x1A8`）。

### 2.2 机制（slop27 静态反汇编 + Azozz 动态结果合起来解释）
- 27.0/27.0.1 ep11 `remove_ctx_id`：清 TTBAT 两个 store → `dsb oshst` → TLBI-by-ASID → **`dsb oshnxs`（NXS 非同步屏障）** → 无条件 `ldaddb` bump completed 计数。即 **completed 提前上报，GMMU 实际 drain 尚未完成**。
- 消费方：frame-release（`0x…b89a4`）比对 `request == completed` 后 CAS 写 `FTE+6` 半字（match: `0x4000|count<<8|completed`；mismatch: wait `0xffff8000|request<<8`），释放/回收槽位。`sptm_retype` 自身 drain 检查 `FTE+6 & 0xc000` 不等时**只 bump telemetry（`+0x17f0/+0x17f8`），不阻止 retype**。
- **锁不共享**：ep11 拿 per-CPU guard CAS + `ttbat_lock`；`sptm_retype` 拿 per-FTE `casah` 锁。SAPT（PA 维度，无 ctx 维度）更新发生在 retype **内部、retype 的 GMMU TLBI 之前**；ep11/teardown 本身不改 SAPT。
- **为什么 Azozz 93.75% 命中却 0/64 stale（其 2026-12-02 iPhone17,2 `24A446` 真机报告）**：他们打的是 **retype 窗口**（Run 38：30/32 `code=4 AccessRevoked`，0/64 stale；Run 39 加 256MB pre-pressure + 1–4ms warmup 仍 0/64）——因为 retype 先改 SAPT 再发 TLBI，stale TLB 过了翻译也过不了 SAPT 硬件检查。这**只否定 retype 内窗口**，并不否定「ep11 teardown → SAPT 更新前」的窗口（slop27 指出的差异）。
- **但 slop27 在 T8150 上把相邻两种几何都打成阴性**：
  - **F50 / p438 task-death**：GPU 固件在 task 死亡时 abort 掉被遗弃的 queue，无 GMMU 访问在 ep11-at-death TLBI 后存活（0 后死亡 marker）。
  - **F52 / p439 retype-site 压存重定型**：在 T8150 上保持 `PT_LANDED` 低内存带（freeMB 84–127，约 3 分钟，`churnraw=1` 不可压缩 churn，避免 compressor 吃掉 memset 池）并以 KRW 预置 witness，**214,528 次 marker dispatch 打到 live-GPU-mapped victim 上，CPU readback 0 个 foreign hit**。同时测得 `kern.memorystatus_level` 与真实 free-MB 背离（free=69MB 时 memlvl=37）。
  - 唯一还没上机的是 **p440（`research/p440-ep10-torn-pair-interval-spec.md`，状态 pre-build）**：resident-claim relay（预驻留无 ctx 的 claimer 在 victim 被外部 SIGKILL 后立即 create Metal device，不走 fresh-launch 的 ~9s 冷启动，目标压缩到 <500ms）；ep10 install 本身是 `d0`/`d1` 两个 store 中间只隔一个 `dmb osh`（27.0.1 `0x…b81dc`/`0x…b81e4`），无 TLBI/Dekker。预声明判决：H1 间隔 <500ms（>~1s 则 K1 杀）、H2 新设备确实 reclaim 最低空闲槽（find-first-free）、H3 消费异常仅 armed/deferred（ns 窗口弱负）。配套 **W4** 纯只读 sysctl 漂移 `(MARKED - PROCESSED - UNMARKED)`。

### 2.3 关键 DeviceTree 解除武装（DT disarm）——多块板子独立验证
- slop27 对 **d23ap（iPhone18,4 的 board，27.0.1 `24A446` / 27.2.1 / 27.3.1）** 的 DT 解析：`verify-gmmu-tlbis-at-sync` **缺席**（初始化器在无 DT 键时显式 `strb wzr` 清零 per-CPU `+0x81`，运行时 `tbz` 直接跳过整个新 Dekker/verify 块！）；`issue-gmmu-tlbis-at-retype` = 1；`uat-enforce-gpu-carveout` = 0（走 TLBI-by-ASID 快路径）。
- Azozz 对 **iPhone17,2 / d94ap** 在 27.0.1、27.2、27.3 三版 IPSW `DeviceTree.d94ap.im4p` 解压后 grep：`verify-gmmu-tlbis-at-sync` 计数全 0，`issue-gmmu-tlbis-at-retype` 全为键在（=1）。
- 即：Apple 在 **27.2b3 beta 的 DT** 里打开了 `verify-gmmu-tlbis-at-sync`（=1，配合 MMIO `gmmu-tlbi-verification-reg` 验证），正式版 DT 又把它关了。我们 d23ap / 24A437 静态对应的就是未走 Dekker 的 `dsb oshnxs` 路径（但注意「代码路径未关」≠「漏洞可利用」，F50/F52 已否定两个直接几何）。

### 2.4 FTE 与类型表精确事实（T8150 27.0.x slop27 解码）
- 类型 ID：`0x09` SPTM_PAGE_TABLE、`0x0b` XNU_DEFAULT、`0x12` XNU_USER_ROOT_TABLE、`0x14` XNU_PAGE_TABLE、`0x18` XNU_IOMMU、`0x1a` XNU_IO（共 68 个 type，retype 检查 `<0x44`）。
- FTE 16B：`+0` 16 位锁/in-flight 半字（`casah`）、`+2` type u8、`+4..+5`、`+6` 半字（arm/wait 编码 + refcnt 语义视路径）、`+8` read_refcnt、`+0xc` wx/mapping_refcnt。
- `MTLBuffer` 显式 dealloc 回池 **不会清零 FTE+6 的 arming 位**：bits 14–15 随页带进 free pool，下一次 `0xb→0x14` alloc 侧 retype 会在 drain gate（`FTE+6 & 0xc000`）进入 GMMU TLBI 协议；retype 的 metadata 清零（`XNU_DEFAULT` 清 +4..+7）发生在 drain gate **采样之后**。
- 触发链（slop27 24A446 T8150 静态地址，24A437 需重定位）：`MTLCreateSystemDefaultDevice` → `AGXSecureGart::registerContextID` → 全局 mode byte bit0（IOUAT 路径；由 accel `+0x19b58 & 1` 在 boot 初始化）→ auth-GOT → XNU `IOUAT::setClientContextID`/`removeClientContextID`（ioctl `0xBEE0`/`0xBEE1`，**两者进入后先 `commitUnmaps()` 再操作 ctxid**）→ SPTM ep10/ep11。mode byte bit0=0 则走 legacy AGX 内部路径不过 SPTM。

## 3. sptm-lab `Run 193 PT_LANDED` 真相与后续（非正面可利用结果）

来源：`reyyanbereka2010-dotcom/sptm-lab` 分支 `ios-26.4.1-t8140-root-16e`（末次提交 `6513907f` 2026-12-28T21:25-06:00），文件 `16e_sptm_bringup.md`、`JBApp/README.md`、`STATUS.md`。

- **设备是 iPhone 16e（`iPhone17,5` / T8140 / A18 / 27.0.1 `24A446`）**，不是 T8150。
- **Run 193（v101_uptwatch）真的发生了物理页落地为 CPU 叶页表**：持续内存压力下保留的 GPU `MTLBuffer` 页被 XNU unwire（`qs=14→...`）并回池，SPTM 完成 `XNU_DEFAULT → XNU_PAGE_TABLE` retype，churn 4GB 映射拿到它作 L3 叶表：
  `BYPASS UPT PT_LANDED tag=CHURN src=L1SCAN buf=3 page=26 pa=0x100f5078000 qs=1 wire=1 va=0x7042000000 l1e=0x100f5078003 entry0=0x6001010d77ca43`。
  启动条件：低基线 free=3934 pages 起，8 个 64MB 连续压力块打到 free=312 / comp=61571，在 chunk 7 触发（`kw=3 freeP=2`），随后 fault 4GB `PROT_NONE`→32MB `mprotect` 稀疏区（512GB 等大 VA reserve 在 iOS 全部 `ENOMEM`）。
- **但 GPU 并没有写到这张新页表**：`PT_GPUREAD` 读到的是旧 canary `0xcafef00d0003001a` 而非叶表内容，GPU 写也未改目标 PA；`PT_WRITE_TEST` 又恰好是 no-op（目标 PTE 的 AF bit10 本来就是 0，且旧 `UPTIsLeafPte` 错查 `(e>>60)==6` 过滤掉 AF=0 叶 PTE）。作者判断 SPTM GMMU TLBI 后 IOGPU/VM 把 MTLBuffer backing refault 到了**新物理页**，旧 GPU GVA 已不再指向 tracked PA。
- **Run 194–205（v102–v113）** 改测「retype/建表在飞窗口内 GPU shader 并发写」：Run 194 有 4 次 PT 落地但 `ptWriteLanded=0 injected=0 userProof=0`，且 compute shader 8M 迭代在 ~505ms 触发 `kIOGPUCommandBufferCallbackErrorHang`（后续提交被忽略，须 ≤500k 迭代）；v107 起用 `sprayHits` MTLBuffer 零 KRW 回传命中，Run 200/201/203/204 继续 0 命中，v113 起改用 `kern.memorystatus_level<=14` 再压（文档在该处截断，STATUS 只保留 "Run 193 landed leaf tables under pressure, later versions zero-KRW hit signaling, recorded campaigns 0 hits / write path not implemented"）。
- **两次物理孔径 panic 教训**（Run 190 v98、Run 202 v110）：用单一 `rootVA - rootPA` delta 算物理页 VA 并读未校验的 L1/L2/leaf PA，会落到分段物理孔径（`ptov_table`）外 → `Unexpected fault in kernel physical aperture`。**这与我们 run628 把用户 pmap rootVA-rootPA 当线性 delta 算出假 FTE 是同一类错误。**

## 4. 修正 phys→kva 的官方正解：`libsptm_papt_ranges` / `ptov_table` 区间表

多源独立互证：
- opa334 POC2026 一手幻灯片 PDF（https://powerofcommunity.net/uploads/2026/slides/2571ef7659fc95df.pdf ，已下载并 pdftotext 提取）：SPTM 后 `phystokv` 不能再用 PPL 硬编码 8 段的 `ptov_table_entry`，要遍历 **`libsptm_papt_ranges`**，每项 `{paddr_start, papt_start, num_mappings}`（`papt_start + num_mappings*PAGE_SIZE` 为该段 VA 上界），段数由动态全局 **`libsptm_n_papt_ranges`** 给出。
- 上游 Terminus `sources/krw/krw_socket.m`（`0d25e14`）`socket_map_physical_page`：同样遍历 24B 表项 `{physicalStart@+0, virtualStart@+8, pageCount@+16}`（表指针/数量指针在 `layout->socketApertureCountPointer` 解析处），`alias = virtualStart + (physical - physicalStart)`，未命中即报 `physical page is absent from aperture ranges`，绝不盲读。
- rowan §6.1（A15 `24A437`）给出 XNU `uat.c` 自用同款翻译器（unslid `0xfffffff00aa025f0`），全局 `0xfffffff007c5f530`（指向 u32 段数 N 的指针）与 `0xfffffff007c5f538`（指向 24B `{pa_start, va_base, page_count}` 数组的指针），自洽校验：FTE `tblBase` 落在 `region[0]` VA 窗口内。作者用它在 A15 上 400ms 读完全部 FTE `type=24` 页（167/167、175/175，0 失败）。
- **用途**：下次只读 run 若要查 TTBAT 真实 PA 或按 PA 读 UAT/FTE，先在 T8150 `24A437` kernelcache 里定位 `libsptm_n_papt_ranges`/`libsptm_papt_ranges`（或 `ptov_table`）的精确地址，用区间表查 VA 并先验证 canary/区间，禁止再用 `rootVA-rootPA`。

## 5. Rowan 新原语「X2」：KRW 改 `vme->object` 让 XNU 自己调 SPTM `MAP_PAGE` 映射任意 `type=11` 页

仓库：`rowanwang67/ios-27-krw-vmobject-rebind`（3 个提交 `5769d9c` → `dd55392` → `e11da45`，2027-01-01，全部 A15 `iPhone14,7` `24A437` `SPTM-820.0.22` 真机验证）。

- **原语**：有普通 KRW 后，把自建壳命名项（`IKOT_NAMED_ENTRY`）首 `vm_map_entry` 的 `object` 槽（`vme+0x28`，**无 PAC、无 MTE 高位掩码**）临时改写为目标 `vm_object*`，调 `mach_vm_map(copy=FALSE, cur_prot=RW, max_prot=RW)`，XNU 走正常 SPTM `MAP_PAGE` 把该 `vm_object` 的常驻物理页以用户 `attr_idx=7`（EL0 RW NX）映射进来；返回后立即恢复原槽并读回核验。
- 地址链：`port+0x50`（`ip_kobject` 带 PAC discriminator `0x7e`，**只读剥 PAC 用 39 位掩码，绝不写 port+0x50**）→ `ne`（`ne_flags` 在 `+0x30`，需 `is_object` bit12 `0x1000`、非 `is_copy` bit14 `0x4000`、RW `0x0300`，实测 `0x3300`）→ `*(ne+0x10)` = `vm_map_copy` → `*(copy+0)` = `vme` → 写 `vme+0x28`。
- 真机结果：同进程 `ok=1, write_through_A=1`；跨进程 4/4 守护进程（cfprefsd×2、logd、configd）M2 写标记被独立 M3 读到且原字节恢复；`kernel_map` 下枚举 `vm_object` 常驻页（`obj+0x00` 32 位压缩 memq 链、`obj+0x2c` count、`decode(w)=0xffffffdc00000000+(w<<6)`、节点步长 64B、`+0x10` next、`+0x1c` vmp_object、`+0x20` vmp_offset、ppnum 由 `vm_pages_base` 下标算不读 `+0x3c`），筛 FTE `type=11` 且 mask bit7：52/54 命中，映射 4/4 成功读出非零内核数据（如 `0xefefefef`），对目标页 0 写、slot 100% 恢复、0 panic。
- **硬边界（对我们 7.4 至关重要）**：
  - `type=11`（`0x0b` XNU_DEFAULT）描述符 `u16` 权限掩码 `0x8888`（含 bit7）放行用户 `attr_idx=7`。
  - **`type=20`（`0x14` XNU_PAGE_TABLE）与 TXM 页类型 `u16` 掩码 = 0 → `MAP_PAGE` 拒绝**；`type=35` 掩码 `0x0808` 只有 `attr_idx` 3/11，又撞用户根表硬门 `(attr_idx&7)!=3`。
  - 所以 X2 **不是页表写/SPTM 绕过原语**，但它是「**CPU 直访任意指定 `type=11` 数据页（含跨进程、内核活动 `type=11` 页）的 RW 用户映射**」，速度快（普通 CPU load/store，不走 ANE bulk 16B 窗口、不烧模型实例）。
  - 其 PoC 里的 `kernel_map`/`vm_pages`/`firstPp`/FTE 全局地址是 **A15 24A437** 的（如 `kernel_map` `0xfffffff007c5b790`），移植到 T8150 `24A437` 必须先从 T8150 kernelcache 重定位。
- 与 rowan 另一条 `wimg` 结果（`ab5cf98` §6）合看：SPTM `func 0x15`（`24A437` handler `0xfffffff0270eeb48` → `papt_update_mapping` `0x270d1924`，`w3∈{0,2,0x80,0x82}`，永远不含 bit6 `0x40`）只改 PAPT cache attr，**从不写 UAT 叶 PTE、不做 L2 clean/inval、不发 GMMU outer-shareable TLBI**；但 Metal shared buffer 的 UAT 叶全是 `memattr=2` UNCACHED（PTE 形如 `0xc00008...c8b`），5400 轮持态分裂 CPU↔GPU 测试 0 mismatch。`sel 6` 窗口 `options=0x3` 能产生 `memattr=0` CACHED 的 UAT 叶（甚至同 PA 同时挂 `memattr=0` 与 `2` 双 UAT 别名），但那些池页在我们的进程里**没有 user VA**且改不到 `wimg`。SL4TER 与 wimg 的关联**未证实**。

## 6. Socket-mbuf carrier 在 T8150 的 MTE 问题与 ANE cap

- 上游 `krw_socket.m`（`0d25e14`）`krw_access_pointer` 对 42 位地址保留 MTE tag 位 `[59:56]`（`tagMask=0x0f00000000000000`），但 fake mbuf 队列链和 extent 指向 **`setup->pageAlias`（锁定用户页在物理孔径里的别名，tag=0）**。上游在 `24B156` iPhone 11 Pro Max（A13，无 MTE）验证通过。
- slop27 `research/status-consolidated-2026-12-30.md`（T8150 `iPhone18,4`）：`gSocketT8150` 禁用 socket carrier（mbuf MTE 探针 tag mismatch panic），bulk session 也被跳过（DMA copyout MTE tag panic），全走 `cleanRead` 导致烧 ANE program instance 很快耗尽 ~100/128 额度、返回 code 54。
- **可检验的 MTE 假说**：fake mbuf header 放在带非零 MTE 分配标签的用户页里、却用 tag=0 的物理孔径 VA（`pageAlias`）让内核 `recv`/`send` 去访问，会触发 tag check fault；同理 `message->data` 指向有标签的内核堆页时 tag 必须一致。要救 T8150 socket carrier，需先拿到 slop27 所述 mbuf MTE 探针的 panic `ESR/FAR`（仓内 status 未附 ESR/FAR 原文）并改用一个 tag 确定匹配的 fake mbuf 载体页（或保持原分配 tag 的指针）。未解决前**不要**在我们设备上开 socket carrier。
- **ANE cap 精确位置（T8150，slop27 commit `903d963` F57）**：cap 是内嵌在 driver 对象 **`driver+0xa8`** 的 `uint32_t`（默认 `0x80`=128），不是旧猜的 `+0x90→+0x7c`；写低 32 位 `0x7fffffff`（保高 32 位原值）即可解除 128 实例上限。slop27 代码里的 driver 静态地址 `0xfffffe000b8b4380` 对应 **`iphone18,4-24a446`**，我们是 **24A437**，必须在我们自己的 kernelcache 上重定位 driver 对象地址后再用。另外 r54 还验证过「3s intra + 每 4 次 8s drain 靠 ANE 固件 timer 回收实例」可不写 cap 提到 ~81 kreads。

## 7. 其他仓库真假核对

- **Azozz `silentIO`（SmartIO 固件 arm64、0/27232 PAC、SPTM 0 dispatch）**：其 README 标 "CONFIRMED VIABLE" 但**从未真机跑过 bypass**——他们自己的 `STATUS.md` 写明 kernel write 仍是 BLOCKER（143+ kwrite 路径全死，只拿到 IOSurface UAF kread 与 IGMP UAF 候选）。且 slop27 在 T8150 上实际测 SmartIO 出现 wedge 双态（F53/F54），Q4 items 1–3 被 transport 杀掉。不能当成现成的 SPTM bypass。
- **Cinder27（`LethalLethes/Cinder27`，HEAD `c10fb91` 2026-11-08，`iPhone19,7` / t8160 27.2 diff）**：其 `SPTM-MIE-27.2.md` 只是静态假设（GMMU TLBI race、DART ungang-GAPF race 为 candidate hypotheses），并明确指出 MTE/SK tag page 检查按 PA 区间判断、无别名绕过，kernel R/W 从其测的 CVE 集不可得。不是已实现的 bypass。
- **asuka4scape-27**：PTE 双线程 `vm_protect` 竞态只对 TTBR0 用户态页有效（可读只读用户页、改 r-x 字节但执行被 TXM 杀），对 TTBR1 内核页/页表无效。
- **Apple 27.3 的 `pmap_check_uat_wimg_change`**：rowan 已证 27.0/27.2/27.2.1 无此检查，但 sandbox 可达 UAT 页都是 UNCACHED，此路真机阴性；opa334 也说 27.2b3 那个 bypass 不是 wimg/Calif。
