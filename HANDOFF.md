# HANDOFF — ADAM 推进现场（恢复会话先读这个）

> 规则：本文件是"当前现场"唯一权威。**每个会话结束前必须更新本文件**（当前状态 / 下一步 / 新结论 / 新负面结论 / 新文件路径 / 新命令）；恢复会话第一步只读本文件即可直接接手，不要翻源码、不要翻会话历史重建现场。
> 最后更新：2027-01-02 14:40 JST（run628 TTBAT 写测试：对未用槽16 d0 写 0xdead0000 立即 kernel data abort，ESR=0x9600004f（WnR=1、L3 写权限故障），FAR=TTBAT+0x100，pc=unslid 0xfffffe0008c499ac 的 `str x8,[x24]`，前一条 `ldr x8,[x24]` 正常执行 → TTBAT 页在 EL1 页表只读，无独立可写权限档。证据 `docs/evidence/2027-01-02-uat-live/`）

## 1. 当前状态

- 7 阶段路线：1/2 ✅、3 GPU unpin ✅、4 伪造页被分配器接受 ✅、5 sptm 重类型化 ✅、6 ✅、7.1/7.2/7.3 ✅。**7.4/7.5 ⬜ 唯一目标：可控 PTE 写入 → 任意物理映射 → 持久化。**
- **方向 A（写 type=20 页 delta 窗口）确认死路**：run549/550 ESR=`0x9600004f`（WnR=1, DFSC=0xF = L3 写权限故障，far=vpa0+delta+4800），不是 aperture 越界而是 SPTM 把 type=20 页映射成只读。v87 别名验证未完成但已无意义。
- **方向 2（per-CPU 缓存指针 `S+0x8f8`）已打通到「内核真的 pop 我们的页」**：
  - 离线 RE 24A437：`0xfffffe000ada6090` = per-CPU PTE 页缓存 pop（`S=[tpidr+0x1b8]`，`S+0x8f8` 缓存页 VA，`S+0x900` 计数）；`0xfffffe000ada5c30` = push/install（把旧缓存页 VA 折算成 PA 填进 `[x1]` 的 PTE bits22..63，新页 x0 成缓存，`+0x900 += w2`）。
  - **pop 只在 `S+0x900 <= 1` 时触发**（`0xad8fe0c: ldr w8,[S,#0x900]; cmp w8,#1; b.ls 0xad901ec`），调用者 `0xad8fa1c`（13 个调用点，pmap 通用路径）。
  - **每颗 CPU 的 S 独立**（run570_3：5 颗 CPU 的 S 不同地址，需逐颗 kmax）；`S+0x8f8` 与 `S+0x900` 均可 kmax64 写（`0xfffffe00...` 普通内核数据）；`S+0x900` 用 kzero64+kmax 置 1 成功。
  - **v88d/v89 实证**（run570_3 / run571_1）：把 `S+0x8f8` 设为自己 mmap 的 type=11 匿名页 P（PVA=P+delta）、`S+0x900` 设 1，多线程 fault 64MB → 内核 pop 真的发生：c2/c3 的 cnt 变成负数（4294967262/4294967171）、P 页被改写（`[0]=00000002b6143a6a [1]=00309da9ec400000`，预填的 2..511 槽保留）、`S+0x8f8` 被内核换成别的值。
  - **但 P 页 FTE 仍是 `type=11 rd=0 wx=1`**（run571_1），**没有**重类型化为 type=20 → 这条路径是「pmap PTE 页缓存」，不是「L3 页表安装」路径；`0xada5c30(P,P,1)` 只往 P 的第一个 16B 槽写（自指 PTE 形态），不触发 SPTM retype。
  - 关键前提：**P 必须是可写页（type=11）**——用 type=20 页当 P 会在 pop 的 `str x9,[P,#8]` 处触发 ESR `0x9600004f` 写权限 panic（run565，pc unslid 0xada6104，far=PVA+8）。
  - P 的 `[+8]`（链指针）必须为 0（否则 pop 会把链算成垃圾值，cnt 变负）；v89 已改为只预填 2..511 槽、0/1 留 0。

## 2. 下一步（按序）

> **⭐ 2027-01-01 17:55 战略 B 判决（v94 / run583_7）**
>
> **战略 B 失败**：`thread_policy_set(THREAD_AFFINITY_POLICY, tag=0x101)` rc=0，但 `kzero64(pcpu+0x38)` 后槽 **7~9µs 就被重填**（首轮 3.33ms；40/40 轮，zeroRounds=0；`mach_absolute_time()` 是 24MHz tick，1 tick≈41.7ns，旧稿 150~220ns 是 ticks 误当 ns）。重填是内核全局页分配活动（vm_page 指针来自 vm_pages 数组，非本线程 fault、与绑核无关），窗口从 5ms 实测缩到 ~7-9µs——**kmax（23-35ms 快档）必输**。
>
> **当前所有已知路径均被堵**：
> 1. delta 窗口写（type=20 页表 / type=24 GPU 页表）→ 只读，ESR 0x9600004f。
> 2. per-CPU 缓存 pop（S+0x8f8）→ 内核真 pop 我们的页，但**不 retype 成 type=20、不安装为 L3 表**（v90/v93）。
> 3. F86 vm_page 注入 → `+0x38` 槽 7~9µs 重填，max 语义必输；真实页注入撞不变量（qs/tag_op/listq）。
> 4. 别名候选（0xfffffe0000000000+…）→ 未映射 VA 读即 panic（v92）。
> 5. GPU 页表 type=24 → 同样只读（run577_6）。
>
> **⭐ 2027-01-01 18:40（v95c 实测）**：5 个 per-CPU 页槽全部是热槽（2~8ms 重填，stayedZero=0），无冷槽可注入；战略 B 彻底关闭。
>
> **⭐ 2027-01-01（用户：「不要想着用传统路径」）→ 转非传统出口**：四条传统线（delta 直写 / per-CPU 缓存 / F86 注入 / 别名）全停，不再调参。新候选：① 借内核批量建表路径（`0xada652c` + 全局 `[0xfffffe000b89f3e0]` 链，让内核替我们写 PTE，离线先查）；② 数据面（ucred→root、cs_flags/trustcache，不碰 PTE）；③ 改 FTE 的 wx（kmax 只能升正好 0→1）；④ 换总线主控（ISP/USB/Wi-Fi/SEP）；⑤ rootshell 旁线（RemoteCall→launchd→ucred）。
>
> **新的第一性原理出口（待评估）**：
>
> **A. 找「能写 PTE」的内核代码路径**：`0xada5c30` 是「把页 VA 折算成 PA 填进 PTE 槽」的函数（w2 条）；它的调用者 `0xada652c`（w2=0x3ff）是 L3 表批量初始化。若能让内核在**正常分配 L3 表**时把我们的页当新表（不是走 pop，而是走「pmap_alloc_pt 拿页 → 填 0x3ff 槽 → 挂父表」），SPTM 会 retype 它。关键：找到 pmap_alloc_pt 从哪个槽拿页（vm_page_alloc 的 +0x38 槽 7~9µs 重填 → 唯一可能是别的槽/别的路径）。
>
> **B. 已判决（战略 B 失败，不再投入）**：v94 的 refill 值是 `0xfffffe007b68f480` 等 vm_page 指针。**谁在 7~9µs 内重填？** v94 期间已无任何 worker/fault，仍 40/40 轮被重填 → 内核全局 per-CPU 页缓存活动，不可控。
>
> **C. rootshell 旁线（独立，不依赖以上）**：RemoteCall 借 launchd(PID 1) spawn dev 签 sh → 写 ucred → `id`。
>
> **D. 回到 PT_LANDED 的 retype 条件**：vpa[0] 变 type=20 的路径是「vm_page_alloc → pmap 分配 L3 表 → sptm_retype」。若找到 sptm_retype 的 XNU 调用点（sys #0,c9 之外），也许能直接调用它把我们的页 retype 成 type=20。

1. ~~B（静机实验）~~：已由 v94 判决（无 worker 仍 7~9µs 重填，内核全局活动，不可控）→ **放弃**。
2. ~~A：离线找 pmap_alloc_pt 的页来源~~：已由 v97/v98/v99 离线+真机闭环 —— 0xad90814（新 L3 分配）→ 0xada59a4（thread->0xc8|=4 → vm_page_alloc 弹 +0x38 单槽）→ 0xb47b460 sptm_retype(pa,0xb,0x14/0x15/0x22)。**+0x38 槽 2~8ms 重填（v95c），kmax 23-35ms 必输** → 此路关闭。
3. ~~C：rootshell 旁线~~：v105（run604/605）已试 —— launchd(PID 1) 对 EXC_GUARD 注入 60s 无响应（MACH_SEND_TIMED_OUT）→ launchd 路线关闭；dtdeviceinfod spawn 被 Sandbox execve hook SIGKILL（旧结论）。
4. ~~D：sptm_retype 调用点~~：v97 已找到（`0xb47b460`，x16=1 包装；pmap 调用点 `0xad90dc0`）；但调用它需要内核代码执行，非 app 可达。
5. ~~FTE wx 位~~（v106，run606_2，2027-01-01 23:02）：
   - **FTE 表页自身的 FTE = type=2（SPTM_DEFAULT，SPTM 自有页，只读）**。`FTE_BASE=0xfffffdf000000000`，`ftePA=FTE_BASE-delta=0x1000ebd8000`，selfEntry=`0xfffffdf000028630`，w0=`0x0000000000020000`（type=2）w1=0 → **写 FTE 表会像 type=20 一样被 SPTM 写保护拦**，FTE wx 路关闭。
   - 教训重申：**RawRead 未映射 VA 候选（别名公式）会 panic**（run606_2 在 APERT[23] 之后的 4 个 cand 读处 panic，pc `0xfffffe0047b7b178`，esr `0x96000006`，far `0xfffffe000ebd8000`，Panicked task = DevProbe，说明是 app 侧 RawRead 走的 KRW 读路径）。v106 代码已移除那 4 个 cand 读。
   - 页类型名表（24A437 SPTM）：0=SPTM_UNTYPED,1=SPTM_UNUSED,2=SPTM_DEFAULT,3=SPTM_RO,4=SPTM_CODE,…,11=XNU_DEFAULT,20=XNU_PAGE_TABLE,24=XNU_IOMMU,35=XNU_KERNEL_RESTRICTED。
6. ~~ppid=1 绕过 Sandbox execve 门禁~~（v107，run607_1/607_2，2027-01-02 00:31）：
   - 假设：sandbox execve hook 的 "only launchd is allowed to spawn untrusted binaries" 检查读父进程 proc 的 ppid 字段（可写）→ 把我们的 proc ppid 改成 1 即可。
   - 实测：**本 app 的 getppid() 本来就是 1**（launchd），scan 到 2 个 u32==1 的候选（proc+0x20 / +0x48），写入 1 后 `posix_spawn` **rc=1 (EPERM)**，子进程根本没创建（pid=-1）→ 我们的 app 被 sandbox 直接拒 spawn，到不了 execve hook。且此前 dtdeviceinfod（ppid 也是 1）spawn 子进程仍被 hook SIGKILL → **hook 不靠 ppid 判定**（靠父 proc 身份/launch type），假设已否。**此路关闭**。
   - 附带发现：本 app 的 proc 有 2 个 u32==1 字段（+0x20/+0x48）——不是 ppid（因为 getppid 本就 1，无法区分）；proc 结构在可写区（kwrite64_exact rc=0，回读 1 成功）。
7. ~~GPU writer（MTL4 裸地址写）~~（v108–v112，run608–615，2027-01-02 00:20–01:12）：
   - **写原语已证**：MTL4 `MTL4ArgumentTable setAddress` 裸 GPU VA 写（rd/wr kernel）对 **4KB/8KB/12KB Shared buffer 全部生效**（controlF：512/512、1024/1024、1536/1536；4KB victim 的 controlE：2048/2048）。
   - **但 16KB buffer（=整页，唯一能被 unpin→retype 成 type=20 的尺寸）裸地址写 0/2048**：16KB 落在 **大 arena**（`0x10000080000`/`0x100001f8000`），MTL4 setAddress 只对 **小 arena**（`0x1000001c000..0x10000020000`，≤12KB）生效。
   - **小 buffer 不能 retype**：4KB/12KB victim 的 `qs=14 wire=1` 全程不变（页非独占，unpin 不释放）→ 永远到不了 type=20（run615_14/16）。
   - v108（经典 encoder 写 16KB victim）：写生效但 8/8 轮 type=20 不命中（command buffer 持有 buffer 引用 → 页不释放）；v109（32 个 MTL4 写排队）命中 1 次 type=20 但 marker=0（写全在 retype 前完成，页被 kernel 清零）。
   - **结论**：GPU writer 撞「arena/size 错配」——可裸写的 buffer 太小不能 retype，能 retype 的 16KB buffer 裸写不到。**此路关闭**（除非找到让小 arena buffer 独占整页的办法）。
   - 附：期间 3 次 panic（00:30:25 WeChat、00:32:30 cloudd、00:37:50 WeChat，Kernel data abort）出现在 v109/v110 写队列运行期间，属未明（可能是 raw 写落到被复用页；已归档 panic_v110.ips）。
8. **唯一剩余路径：总线主控 DMA**：ISP/USB/Wi-Fi/SEP 中找不走 EL1 页表、能写任意 PA 的主控（除 GPU writer 外的新主控）。
9. **⚠️ v113–v116（2027-01-02 01:17–01:30，run616–620）GPU writer 部分复活，仍未命中 type=20**：
   - **发现绕过 arena 限制的办法**：用 **argument-buffer `.pointer` 槽**（`MTLArgumentDescriptor` dataType=Pointer，encodedLength=8，槽内=裸 GPU VA）做 GPU store——不受 MTL4 setAddress 小 arena 限制。**但需要 `useResource:victim usage:Write`** 设 SAPT 写权限（不加则 marker=0，加了 marker=2048/2048，v113 control run616_3）。
   - 该写权限 **sticky**（v114 run617_1：control 后 writer 线程不用 useResource 仍 2048/2048）。
   - **副作用**：useResource:Write 造成 residency pin，victim 不再被 unpin（qs=14 全程，run618/619/620_1/3–6）；**释放 command buffer 后（v116 run620_2）unpin 恢复（qs=11 wire=0）**，但 6 轮都没命中 type=20（时序）。
   - ~~新 panic 证据~~（已纠正误判）：v113/v110 期间 WeChat/cloudd/PosterBoard 的 Kernel data abort 经精确 unslid 反汇编证实发生在 `0xada60dc`（per-CPU 页缓存 pop 函数内 `ldr x9,[x8,#8]`，`x8=[S+0x8f8]`）和 `0xada6ff0`（页表链遍历），`far=0xffffff59696969...` —— 根因是 **F86 命中 type=20 后仍继续跑后半段 v88 `S+0x8f8` 注入污染了 per-CPU 缓存链，延迟在其他进程触发 UAF**，不是 GPU stale 写打到别的进程。
   - 结论：**可继续攻**——把 writer 线程改成「每次 useResource:Write 后再释放 cb」或用别的方式设 SAPT 写权限而不 pin；先解决 type=20 命中率（FORGE29 基线约 50%，v113 流程下 0/6）。
10. **v118–v121（2027-01-02 01:33–01:50，run621–626）进展与结论**：
   - v118（purge 后立刻起 argbuf writer）：qs=14 全程（writer 一写就把页重新 pin 住，unpin 失败）。
   - v119（purge 后延迟 30ms 起 writer）：仍 qs=14。
   - **v121（关键）**：**不用 `useResource:Write`**，改用**经典 compute encoder `setBuffer:vics[0]` 写一次**设 SAPT 写权限（marker=2048/2048，且不产生 residency pin）→ 之后 argbuf writer 不用 useResource 也写得到（v121 轮 control 后 marker=2048/2048）。**unpin 可以成功**（run626_2/6：qs=11 wire=0）。
   - ~~11 轮未命中归因~~（v122 复查修正）：① v121 的 `c13=2048` 在统计前跑了经典写 cb121 把整页写满 marker，是控制污染读数；② v113/v121 的 `cb13/en13/ae13`（`ae13 setBuffer:vics[0]`）是同一大作用域的 strong 局部变量且带 autorelease，`vics[0]=nil` 时根本没释放对象；③ 基线 unpin 是驱动在 purge 前异步 unwire（`qs` 14→10/11、`wire` 1→0），需等 ~1–15s，v121 没等够就 purge。

11. **v122–v126（2027-01-02 03:00–03:40，探针代码在 jb_probe.m 尾部 `V122*` 与 `UCredSpawn*`）硬结论与可靠原语**：
   - **argbuf `.pointer` 写无需 `useResource`**：严格独立作用域正控制（prime 在独立函数+独立 queue、统计完再清 victim），不带 `useResource` 的 argbuf 写 16KB victim marker=**2048/2048（全部轮 `cA=2048`）**。kernel 必须 `struct Args{device ulong* p;}` 间接解引用（`a.p[g]`），写 `o[g]` 是直接写 argb 自己（曾因此误判 cA=0）。
   - **稳定 type=20 L3 表页制造与锁存原语已建立**：
     1. purge **前**死等驱动自动 unwire（`vm_page.q5` 的 `qs=(q5>>16)&0xf != 14` 即 `wire=0`，最长 20s；此时 FTE `wx` 从 2 变 1——`wx=2` 是 CPU+GMMU 两个写映射，`wx=1` 表示 GMMU 写映射已拆）；
     2. `setPurgeableState:Empty` + `vics[0]=nil` + 6 线程 32MB stride L3 fault；满足 `wire=0` 前提的轮次 type=20 命中率接近 100%（多轮 4/4）；
     3. 采样一旦读到 FTE `type==20`，**第一行立即 `g_f15run=0` 并 join fault 线程**（fault 线程必须检查 `!run` 保留最后一轮 mapping 不 munmap！v122d 曾因先 `usleep(30ms)` 再停 fault 导致 L3 表被 munmap 释放、页被重分配成 type=11 数据页 `pte=0x41+tid`，造成"假未命中"）。锁存后页稳定保持 `type=20`（`finType=20`）且知道精确 PA=`vpa0`。
   - **stale-GVA GPU 写进 type=20 被物理封死（闭环铁证）**：
     - 锁表 `type=20` 后，argbuf writer 持续写旧 GVA（短 cb 100µs 间隔 + 命中后再写 30ms；以及 G2 purge 前已启动的 `wrLong` 88ms 长 cb ×4 在飞积压流水线），marker 全为 **0/2048**（页完好，`pte0=006001...` 是内核合法 PTE）。
     - HIT 后 GMMU walk 旧 GVA：`ne0/ne1` 非 0（L0/L1 表还在）但 **`ne2=0`（GMMU L3 叶子 PTE 已清零）**；`MTL4 rd4` 裸读旧 GVA 返回 **全 0**；`AGX recoveryCount` 全程 0。
     - **MTL4 并行裸读扫描 `gva0` ±256MB（256 cb × 256 线程，步长 16KB 共 32,768 个页槽）**：扫描范围内**没有任何一个 GVA 映射到这张 type=20 页**（`foundGva=0`）。
     - 结论：IOGPU 的 GMMU unmap 在物理页回收/retype 之前已同步清零 GMMU PTE 并失效 GPU 翻译，retype 成 type=20 后不存在任何指向它的 GPU 虚拟地址映射或残留 TLB 命中。**"靠旧 GVA/stale TLB 在 retype 后写同一物理页"路线在 24A437 结案（不是调参问题，是物理映射不变量）**。
   - **数据面 `ucred` 篡改被 SPTM 只读 zone 封死（新负面结论）**：
     - 24A437 zone map **`.RO` 区间 = `0xfffffe15d0000000 – 0xfffffe186a000000`**；`ucred`（`p_ucred` 在 `proc_ro + layout.procROCredOffset(=0x30)` 处，`credLabelOffset=0x78`）、MAC `label`（`labelSandboxOffset=0x10`）**都分配在 `.RO` zone 内**（launchd `label` 的 sandbox slot 为 `0xffffffffffffffff` 特殊值）。
     - 实测 KRW `krw_kwrite64_exact` 写 `cred+0x18`（`cr_uid`）**即使写原值也立即 panic**：`esr=0x9600004f`（WnR=1 写权限 fault L3），`far=cred+0x18`（见 `docs/evidence/2027-01-02-gpu-writer/panic_ucred2.ips`）。改 uid/root 或换 `cr_label`/清 sandbox slot 提权去沙盒路线**物理不可行**。`proc` 本体在 GEN 可写 zone（v107 写 proc 成功）。
     - **KRW 读指针教训**：`proc`/`label` 等指针带 MTE/PAC 高位 tag（如 `0xf6fffe...`），用 `Canon47` 保留 bits59:56 传给 `RawRead` 会导致 KRW 物理窗口地址换算错误并触发 `Unexpected fault in kernel physical aperture` panic（`panic_ucred1.ips`）；读内核指针必须用 `KReadPtr`（内部 `XPACD Strip`）得到干净 `0xfffffe...` VA。
   - 证据归档：`docs/evidence/2027-01-02-gpu-writer/v122_r*.log, v123_*.log, v124_scan.log, v125_pool.log, v126_poolkeep.log, ucred_spawn*.log, panic_ucred1/2.ips`。
   - **下一步可选出口**：① 非 GPU 总线主控 DMA（ISP/USB/Wi-Fi/SEP，找不依赖 GMMU VA 或 DART 映射检查缝隙的物理 DMA 写；现在可用锁存的已知 PA type=20 页直接做靶页验证）；② UAT（User Address Translation）层页表独立验证（`sptm_uat_set_ctx_id` 切换 context 不发 GMMU TLBI；需读 UAT 页表本身而非 GMMU root）；③ 27.3 `phystokv_reason` 142 个调用点做真实可达性/调用链反推（CVE-2026-145402/145396 修的就是物理页转内核 VA 绕过保护，旧"无 app 可达入口"未做调用链验证）。

12. **非 GPU DMA 侦察 + MACF 策略表数据面（2027-01-02 03:45–04:20，离线静态 + 真机验证）**：
   - **SPTM 统一接管全部 IOMMU**：24A437 SPTM 二进制字符串含 `IOMMU_ID_SHART/SART/NVME/UAT/DART_T8020/DART_T8110/DART_T6000/CPUTRACE/DART_GEN3` 与 `register_sptm_iommu_dispatch_table`、`register_sptm_iommu`（`iommu_init_driver`）——SART、NVMe、DART、UAT 全部在 SPTM 内注册 XNU dispatch table。T8110 DART 映射时有 SPTM 违规检查 **`VIOLATION_T8110_DART_INVALID_FTE_TYPE`** → 普通 DMA 映射不能把 `type=20` 页映射给 DMA 写，IOVA 也经 DART 页表翻译（USB XDCI 的 TRB 地址来自 `IODMACommand` 生成的 IOVM segment，不是裸物理地址）。
   - **DART `bypass` 属性初步排查**：DT（24A437）`dart-ane` 有 `bypass-10`、`bypass-13`，`dart-isp` 有 `bypass-15`，`dart-apcie0/1` 有 `bypass-16`、`bypass-18`（属性值均为空 `null`）。`AppleT8110DART` 中属性存在置 SID init 结构（步长 `0x70`）`+0x28` byte=1，长度==8 才把值存入 `+0x18`（bypass 地址）。硬件自检 `0x9792fc4` 报 `"full bypass mode not supported and bypass-%d property does not specify a bypass address"`，空值 bypass 非直接可用物理直通窗口。`PCIe PIODMA`（`apcie-piodma-sid=17`）不在 bypass 列表内。
   - **MACF `policy_list` 数据面关闭**：`mac_policy_register`（unslid `0xfffffe000b450d2c`）使用 `__DATA_CONST` 中的全局数组（指针全局 `0xfffffe0007efced0+slide`，计数 `+0xec0`），元素为深拷贝的 `mac_policy` 结构（`+0` 名称字符串、`+0x20` ops 表、`+0x38` flags/active bit0），当前 4 项 `[0]AppleImage4 [1]AKSAnalytics [2]AMFI [3]Sandbox`。真机把 Sandbox 槽位（`arrPtr+0x18`）用 `krw_kwrite64_exact` **写原值**即 panic：`esr=0x9600004f`（写权限 fault）、`far=slotAddr`（`docs/evidence/2027-01-02-gpu-writer/panic_macoff.ips`）—— **`policy_list` 数组在 `__DATA_CONST` 只读段（boot 后 SPTM 锁 RO）**，改 MACF 策略表路线关闭。
   - **27.3 Exclaves patch 线索再核**：`exclaves_xnuproxy.c` 核心函数 24A437 `0xac03d78` vs 27.3 `0xac8cce8`：27.3 把多处 `ldr x1`（64 位读 `scid`）改为 `ldrh w1`（16 位读），说明 `scid` 字段在 27.3 被收窄为 `uint16_t` 并在 bootinfo/ctx 边界新增 `<= UINT16_MAX` / `ctx->scid == scid` 断言（对应 CVE-2026-145396 整数截断族）。27.3 `exclaves` boot 初始化函数（`0xac8cf40`）调 `phystokv_reason`（`reason=2` = EXCLAVES_MEMORY）。
   - **进行中（离线并行子代理）**：① Exclaves/xnuproxy 用户态可达入口穷举（报告 `/tmp/rep_entry_map.md`）；② 24A437 `phystokv` 调用链外部输入可达性（报告 `/tmp/rep_phystokv.md`）；③ DART bypass 硬件地址语义与 ANE bypass SID 10/13 用途（报告 `/tmp/rep_dart.md`）。

13. **DART bypass 硬件结论与 ANE Full-Bypass SID 10/13（2027-01-02 04:25，子代理 `/tmp/rep_dart.md`，已归档仓库）**：
   - **bypass SID 硬件语义（精确反汇编）**：`SID_CONFIG`（MMIO `0x1000+4*sid`）写 `bit1(bypass)=1, bit0(translation_enable)=0` → **完全不遍历 DART 页表**（写 PTE 对它无效）。**Full bypass**（DT `bypass-N` 为空值）时 `TTBR`（`0x1400+4*sid`）为 0（valid=0），**DMA 地址直接作为物理地址 `PA` 透传**！前序"空值不是直通"猜测被推翻——空值就是 full bypass（本机正常 boot 证明硬件支持，自检 `0x9792fc4` 的 panic 未触发）。`TTBR` 有硬件锁，SPTM 对 bypass SID 的软件 `map`/`enable_translation` 抛 `SID_TRANSLATION_DISABLED`。
   - **普通 DMA 不能映射 type=20 的真正原因**：SPTM 中 `type=20`（`XNU_PAGE_TABLE`）的 `type_ops` 结构（`0xfffffff02709e240 + 20*stride`）`allowed_iommu_mask`（`+0x28`）= **0** → SPTM `map` 在 `iommu_frame_acquire_type`/`iommu_register_mapping` 抛 `VIOLATION_FRAME_TYPE` / `VIOLATION_ILLEGAL_MAPPING_TYPE` 拒绝（比 `INVALID_FTE_TYPE` 更上游）。
   - **`dart-ane` bypass 配置（实锤）**：DT `dart-ane` 的 `sid = (0, 10, 11, 13, 15)`，`exclave-sid = (1..7)`，`bypass-10`、`bypass-13` 均存在且为空 → **SID 10 和 SID 13 是 Full Bypass**。SID 0 = `mapper-ane`（普通 `.hwx` 模型走 `dartMapMemoryDescriptor` `0x8cd350c` 用它，IOVA 经 DART 页表，**不走 10/13**）；SID 11 = `mapper-ane-mpm`；SID 1..7 = Exclave 隔离通道；**SID 10/13（以及 15）为 ANE 内部硬连线、由固件/内部 DMA 通道使用**。
   - **结论**：SPTM 把软件页表、只读 zone、普通 DART 映射全锁死，但 **ANE 内部 Full-Bypass DMA 通道若被触发，可在硬件层用裸物理地址直接读写内存（绕过 SPTM）**！要打的不是改 DART 映射，而是**让 ANE 内部通道以 SID 10/13 发一次目的地址为我们指定 `PA`（锁存的 `type=20` 页 `vpa0` 或普通可写页做先行验证）的 DMA**。
   - 文档已整理：主报告 `docs/SPTM_SESSION35_TYPE20_LOCKIN_AND_PROTECTION_MAP_2027-01-02.zh-CN.md`；三份离线报告已归档至 `docs/research-reports/2027-01-02-offline-diffs/`（`exclaves_userspace_entry_map.md`、`phystokv_caller_chain.md`、`dart_bypass_iommu_semantics.md`）；证据 README 与总索引已更新。
   - 正在跑离线子代理：分析 SID 10/13/15 对应 ANE 哪条硬件功能（firmware IO channel / DSID / context save-restore / 内部 DMA）、触发与描述符位置、DAPF 物理范围过滤限制（报告 `/tmp/rep_ane_sid.md`）。

    - **ANE SID 10/13 专项最终结论（`/tmp/rep_ane_sid.md`，已归档 `docs/research-reports/2027-01-02-offline-diffs/ane_bypass_sid10_13_dsis.md`）**：DAPF 4 个 slice 位图全 `0x1`（只管 SID 0）不拦 10/13；`DARTLLT/DARTBRD/DARTBWR` 物理 MMIO `0x481800000/0x481820000/0x481840000`。但**软件无法让 AXI 事务携带 SID 10/13 发出**：① DSID 是 MCache/SLC 缓存标签（`CSNE_CMD_DSID_SET` 只设缓存流参数），与 DART SID 正交；② 所有模型 buffer/ring/BAR 地址在硬件上按 SID 0/11 的 DVA 解释；③ 96 个 CSNE opcode 与 UserClient 无"选硬件 Stream ID"接口；④ 通道表/ring 指针有 `aneAddressToHostAddress` 白名单。**结论：仅靠现有 ANE KRW + `.hwx` 执行无法借 ANE full-bypass SID 写物理页**；唯一未排除的理论窗口在 CTRR 内 ANE 固件二进制是否有把命令载荷直接编程给内部直通 DMA 引擎的分支（固件二进制本地未找到）。

14. **UAT-LIVE 真机只读观测（2027-01-02 12:53–13:04，探针 jb_probe.m constructor 145 `UAT_LIVE` / 146 `UAT_LIVE2`，证据 `docs/evidence/2027-01-02-uat-live/`，slide=0x49c24000）**：
   - **H 页（gfx-handoff）实测布局与 T8150 SPTM ep6/ep7 反汇编对齐**：H=`0xfffffecc68430000`；H+0=`0x4B1D000000000002`；H+8=**0**（micro_magic 镜像，固件 bootstrap 才写）；H+0x10 flags/turn=0；H+0x18 active_ctx=**0xFFFF**；flush[0..64] 全 0（`H+0x20+24*ctx`）；H+0x638 powered_off=**1**；H+0x648=0。
   - **快速采样法（可复用）**：bulk session 每个 16B window 重定位 ~6ms；钉死同一 16B 对齐窗口可 33k–47k samples/s；非 16B 对齐（如 `H+0x638`）跨两窗退化到 98/s。`kBulkReadWindowLimit=262144` 跑满后 `krw_kreadbuf` 全部失败返回 0（别当真实值）。
   - **动态判决**：6000+ 轮 4-queue Metal compute 下，A(`H+0x10`) 60000 样本、B(`H+0x630`) 60000、C(`H+0x640`) 40000、E(`H+0x0`) 60000、D(我方 TTBAT ctx[8]) 20000 全部 **changes=0**。→ **I1（ep7 vs 固件 active ctx 切换）前提不成立**（H+24 恒 0xFFFF）；**powered_off 恒 1** → ep7 只走 `0xDEAD` 标记+flush_state=2 返回 0，**永不置 1** → **I2 ring 超时/phase 3 路径不可达**；**H+8=0** → ep6 一调用即 `micro_magic != 0x4B1D000000000002` panic（`uat.c:0xa16`）。
   - **T8150 24A437 SPTM UAT 表**：@VA `0xfffffff02701c0d0`（chained-fixup：`fn VA = 0xfffffff027004000 + (raw & 0xffffffff)`）；ep6=`0xfffffff0270b98e0`，ep7=`0xfffffff0270b9594`，ep9=`0xfffffff0270b8460`，ep10=`0xfffffff0270b80e4`，ep11=`0xfffffff0270b7ab0`；`G=[0xfffffff02709e1f8]`，`H=*(G+0x138)`。ep7 逻辑与 27.0 模型逐条吻合。
   - **下一步**：确认窗口内 GPU VA（`[0xFFFFFFA0C0000000,0xFFFFFFA17FFFFFFF]`）与 UAT 固件 bootstrap/wake（`H+8=magic`、`powered_off=0`）是否有任何用户态可达触发；若均无，UAT 竞争线整体关闭。
   - **run627（2027-01-02 13:24 JST，`/tmp/s3_run627.log`，`UAT_LIVE` v1，slide=0x49c24000）**：STAGE0（idle）与 STAGE5（teardown 后）H 页逐字段完全一致：`H+0=0x4b1d000000000002`、`H+8=0`、flags/turn=0、`active_ctx=0xffff`、`powered_off=1`、`b648=0`、flush 65 槽全 0；期间 20 轮×4 队列 compute + 12×4MB mapping churn。TTBAT：STAGE0 valid=9（ctx0..8），STAGE5 valid=10（我方新增 `ctx[9] d0=0009010133358001 d1=000901013c75c001`，ctxfield=9），无其他槽变化。v1 慢采样 samples=2/changes=0（0x680 读 ~650ms，后续一律用 UAT_LIVE2）。**负面结论：正常 Metal 负载下 H 全字段零变化、无 flush 槽写入、无 active_ctx/powered_off 变化，与 run4 快速采样（33k–47k/s）一致；UAT 竞争线在当前固件状态下无用户态可达触发。**
   - **run628（2027-01-02 13:36 JST，探针 `TTBAT_WTEST` constructor 147，`/tmp/s3_run628.log` → 归档 `run628_ttbat_wtest_console.log` / `run628_panic_socd.ips` / `panic_full_run628.ips` / `ttbat_wtest.log`）——TTBAT 写测试硬结论**：
     - 目标：`TTBAT` VA=`0xfffffecc6842c000`（slide=`0x49c24000`），选**未使用槽 16 d0**（`addr=0xfffffecc6842c100`，orig=0，写 `testVal=0xdead0000` 保持 bit0=0 不影响 GPU），调 `krw_kmax64`。
     - 结果：**立即内核 panic（bug_type 210）**，设备重启。`panicString`：`Kernel data abort. at pc 0xfffffe005286d9ac`，**`esr=0x9600004f`（WnR=1 写访问，DFSC=0xF = L3/stage-1 写权限故障）**，**`far=0xfffffecc6842c100`**（精确等于目标描述符地址），`x24=0xfffffecc6842c100`、`x8=x9=0xdead0000`。
     - 故障指令离线定位（unslid pc = `0xfffffe0008c499ac`）：`0x8c4999c ldr x8,[x24]`（**读成功，未 fault**）→ `ldr x9,[x19,#0x1f0]` → `cmp` → `csel x8,x8,x9,hi`（取 max）→ **`0x8c499ac str x8,[x24]` 写入时 fault**。
     - **判决**：**TTBAT 页在 EL1 内核页表上是只读的（读允许、写 L3 权限拒绝），SPTM 对 UAT/TTBAT 表页的 EL1 写保护同样生效，没有独立的 EL1 可写权限档**。EL1 直接 store 路线对 TTBAT 关闭（唯一理论剩余路径是 SPTM/GXF 域或全 bypass DMA 写 TTBAT PA，但常规 DMA 写 type 受 `allowed_iommu_mask` 限制）。
     - 探针方法学修正记录（负面）：`rootVA - rootPA` 中用户 pmap `rootVA` 位于 `0xfffffdf1...` 页表虚拟空间而非线性 physmap，不能当 `delta` 用（导致 `TTBAT-delta` 算出假 PA `0x1dc7654c000`，FTE type=0 是假读数，勿引用）；用户 pmap L0 也不含内核 `0xfffffecc...` 映射（lvl0 tte=0）。测内核高端 VA 的真实 PA/FTE 须走 **kernel pmap** 根表或 SPTM 侧地址。
> **⭐⭐ 2027-01-01 18:47 外部情报综合（用户指令，权重同战略三条）——历史成功 SPTM bypass 的共性公式**
>
> 泛化核实（多源交叉：The Apple Wiki PPL/SPTM Bypasses 索引、onejailbreak.com、iphoneplay.cn、OkemoVail/slop27 `research/public-sptm-disclosures.md`）确认：**全世界公开的完整 SPTM bypass 只有三个，全部走 GPU/侧翼路径，没有一个是正面攻 CPU 侧 SPTM 的**：
> 1. **Rocket/Titan**（CVE-2024-23296，A14-A17，iOS 16.1-17.4b3）：GPU 协处理器（RTKit）信任边界失败——借 GPU 侧内存操作绕过应用处理器页保护。
> 2. **Momentarius**（A12/A13，iOS 17-27 公开完整链 Slopamine = Terminus+Momentarius，Revealer 团队 2026-12-16 演示）：**GPU 物理内存通路改写页表映射**。A14+ 官方明确无解（@0xjohnny 原话），T8150 属无解区——我们的战场就是公开前沿。
> 3. CVE-2026-145396/145402（Secure Exclaves，27.3 修复）：内核代码执行后绕过内存保护，归因未公开，同属 post-kernel 保护边界类。
>
> **共性公式（三条，全部与我们的既有资产吻合）**：
> a. **入场全走 GPU/UAT 侧**——SPTM 管两套页表（CPU 侧 L3 + GPU 侧 type=24 XNU_IOMMU），成功者都从 GPU 侧进入，借 RTKit 独立 trust domain。我们已有：Phase 3 GPU unpin ✅、run527 tag_op 坐标（sptm.c:4924）、type=24 页 rd=wx=0（=recycle 合格）。
> b. **让 SPTM 自己犯错，不伪造合法状态**——6 条死路的共同死因正是"伪造合法 vm_page/PTE 全被不变量拦"。改问法：不造 SPTM 愿意收的页，而是**让 GPU 侧的写入者在 SPTM 校验缺口里替我们写**（OkemoVail 教训：只扫不写不行，他自己提过 "an in-flight GPU writer we dropped"）。
> c. **骑页类型转换的天然窗口**——Rocket 用 hibernate/resume 切换窗；OkemoVail 标定 **FTE+6 lifetime across MTLBuffer dealloc**（GPU buffer 释放期页类型转换窗口，参数已实测：free 可压到 69-105MB 不触发 jetsam）。我们可复用：GPU unpin 已通 = 我们能制造页的 GPU→CPU 转换事件。
>
> **落到行动**：路线 A（pmap_alloc_pt）升级为「GPU 侧写入者」主攻——离线逆向优先级：① AGX/RTKit 命令路径中**写页表槽位的指令**（GPU writer 在哪、写哪个 PA）；② type=24 页在 MTLBuffer dealloc 期的 FTE 状态机（+6 窗口在 T8150 是否存在）；③ run527 的 tag_op 校验在 GPU writer 写入时是否同样触发（若 GPU 写绕过 tag_op，即是缺口）。外部参考仓库：`OkemoVail/slop27`（research/ 目录 20+ 份文档，p438 攻击方案全稿、p439 压力参数）、`OkemoVail` 引用的 `dunkeyyfong/ios27-sptm-agx-uat-race`。注意：OkemoVail 未见成功实机写入，其 F26 "PT_LANDED never receipted on T8150" 是二手推断（RECONSTRUCTION-FROM-PUBLIC-PATCH，无实机证据链），不得据此修改我们已实测的结论。

> **⭐⭐⭐ 2027-01-01 21:45 战略转向（用户决策：轰击取代狙击）+ CVE-2026-145396/145402 精确核实**
>
> **A. 实验模式改造（第一优先）**：用户判定 583 轮的"一轮一假设"串行模式效率过低，改为**轰击模式**：
> 1. **sweep 化探针**：F86 增加 sweep 参数化模式（env 传参数组），一次 app 启动跑完「槽位 × 注入页型 × 时序 × 压力」参数网格（参照 v95 一次扫 4 槽的先例，目标单轮 30-60 组合），日志按矩阵行输出。**这是最大提速点，583 轮的量 sweep 化后约 30 轮可覆盖。**
> 2. **离线并行轰击**：pmap_alloc_pt 页来源 / GPU writer 位置 / sptm_retype 调用点三个静态逆向问题，改用 5-10 个并行子代理各领一条函数链同时分析，产出汇成地图。
> 3. **硬件层（用户已口头同意考虑购买）**：第二台 iPhone Air（¥8999 起）作 panic 专用机，消除每 panic 5-10 分钟的重启停机；理想配置加一台纯压力机（持续制造 69-105MB band 而不干扰主实验）。
>
> **B. CVE-2026-145396/145402 精确核实（重要新情报）**：多源（阿里云 AVD、VulDB、Apple 官方 150186）确认：
> - **受影响版本明确包含 iOS 27.0-27.2.x（即我们的 24A437）**，27.3/26.7.4 修复。**我们的设备在受影响窗口内**。
> - CVE-2026-145396 = **整数溢出**（CWE-190，Secure Exclaves 组件输入未校验）——溢出计算进入内核内存保护逻辑前未拦截 → **破坏内存保护边界**。
> - CVE-2026-145402 = **内存越界**（Secure Exclaves 访问 buffer 边界错误）。
> - 利用前提 = 已有内核代码执行（✅ 我们有 KRW）→ **这两个 CVE 就是"KRW 之后如何绕过内核内存保护"的官方确认答案，且打的就是我们 7.4 卡住的那堵墙**。
> - **行动**：离线逆向新增最高优先级——在 24A437 内核cache/SPTM 二进制里定位 Secure Exclaves 组件的整数溢出点（CVE-2026-145396）与越界点（CVE-2026-145402）。27.3 修复 patch 已可 diff（公开版本对照），静态可定位。若复现成功，7.4 不需要找 L3 表来源——直接用官方承认的保护边界缺陷。Apple 官方文档（support.apple.com/150186）确认两 CVE 均在 Secure Exclaves 组件、由改进输入验证/内存处理修复。
> - 另注意同批 CVE-2026-145421（Secure Exclaves 权限提升，CVSS 8.5）同样在我们设备受影响窗口内。
>
> **⭐⭐ 2027-01-01 23:50 离线 27.3 patch diff 结果（CVE patch diff 这条未开火已打完，结论如下）**
>
> 方法：CDN range-fetch 27.3 (24C69) IPSW 的 zip64 目录 → 远程抽 `kernelcache.release.d23`（LZFSE 解码）+ `Firmware/sptm.t8150.release.im4p`（SPTM-820.60.12，1,327,136 B）+ `DeviceTree.d23ap.im4p`；与本地 24A437（kernelcache / SPTM-820.0.22 / DeviceTree.d23ap）做字符串+函数级 diff。产物在 `/tmp/kc273/`（`k273/com.apple.kernel`、`sptm273.bin`、`dt273.bin`）。
>
> 1. **kernel 24A437→27.3**：新增 784 条字符串。核心新检查 = **`phystokv_reason` 强制**（`phystokv_reason: illegal phys->kv translation of pa=0x%llx (reasons=0x%b)` / `invalid reasons` / boot arg `phystokv_reason_enforce` / `REASON_PMAP_MEMORY, REASON_EXCLAVES_MEMORY, REASON_DEVICE_MEMORY, REASON_EARLY_BOOT, REASON_KASAN_SHADOW, REASON_KDP, REASON_HIBERNATE, REASON_BOOT_OBJECT, REASON_RO_ZONE, REASON_DEBUG_ONLY`）。函数 `0xfffffe000ae394c8`（27.3，142 个调用者；强制级别全局 `0xfffffe0007e14f8c` 初值=2），**24A437 完全没有这些字符串/函数** → 27.3 才加的 phys→kv 翻译理由校验（CVE-2026-145402/145396 族的 kernel 侧修复）。其余：`exclaves_ctx.c`、xnuproxy scid 16 位化（`c->scid <= UINT16_MAX`）、`ctx->scid == scid`、IOExclaveLPW 等（与 duper-cves AI 报告一致）。
> 2. **SPTM 27.0→27.3**：+54/-19 字符串。27.3 新增 **UAT Dekker gate**（`uat_dekkerlock_lock`/`uat_dekker_gate_lock`，timeout 日志）、**`verify-gmmu-tlbis-at-sync` + `gmmu-tlbi-verification-reg/bit`**（TLBI 完成校验）、**`iommu_read_refcnt > read_refcnt` 检查**（`xnu_generic_retype_out` 新增 `iommu_read_refcnt` 字段）、`sptm_remap_region_rnx`/`sptm_prepare_region_for_remapping`/`SPTM_FUNCTIONID_REMAP_REGION_RNX`、`enforce_no_hib_latch`、`sptm_is_iuou_or_iuos_device`。**`sptm_uat_set_ctx_id` (ep10) 在 27.3 仍无任何 GMMU TLBI/Dekker**（与 slop27 对 27.3.1 的结论一致）。
> 3. **DeviceTree 24A437 vs 27.3（d23ap）**：两版都 **有** `issue-gmmu-tlbis-at-retype=1`、`agx-address-space-mgmt-mode=1`、`uat-enforce-gpu-carveout`；两版都 **没有** `verify-gmmu-tlbis-at-sync` / `gmmu-tlbi-verification-*` → 27.2/27.3 的 TLBI 校验修复在本机 DT 上 disarm；ep11 的 fire-and-forget TLBI（F4 broken oracle）在本机仍是未校验的。
> 4. **对本机的直接含义**：24A437 同时缺 ①phystokv_reason 强制 ②TLBI verify/Dekker → 官方 27.3 修的这两块在 24A437 都是敞开的；但两者都是 kernel/SPTM 内部调用面（phystokv 的 142 个调用者全是 pmap/物理映射内部），**没有一个是 app 可达入口**，与 duper-cves 的 "no app-reachable entry" 结论一致。→ CVE patch diff 这条线索**到此结案：可解释 27.3 修了什么，但不能直接变成 7.4 的可控 PTE 写入**。剩余未开火：**FTE wx 位 / 总线主控 DMA**（FTE wx 已在 v106 关闭，见 §2 第 5 条 → 只剩总线主控 DMA / GPU writer）。
> 5. **顺带核清**：`docs/evidence/2026-12-30-ctx-race` 的 GMMU 页表 walk/PT_LANDED 路线（RETYPE27-32）已全部判死（unmap-first-then-reclaim、+9GiB 孔径、detachBacking bytesNoCopy 落 +10.2GiB），不要回头重做。

> **⚠️ 说明**：HANDOFF 此前的 `v100-v104` 块（§6 尾部）已定性：XNU 是 3 级页表，lvl1 的 L2 表页才是 L3 表页（type=20），v100-v102 的"突破"是 walk 层级误判已撤回；v104 证实 L3 表页 type=20 delta 只读。

## 3. 构建 / 签名 / 安装 / 运行 流水线（已验证）

```sh
cd /Users/adams/Research/adam-wip-check/demo && xcodebuild -project Demo.xcodeproj -scheme Demo \
  -configuration Release -derivedDataPath /tmp/demo_dd_s3d \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build

rm -rf /tmp/s3d2.app && cp -R /tmp/demo_dd_s3d/Build/Products/Release-iphoneos/Demo.app /tmp/s3d2.app
cd /tmp/s3d2.app && mv Demo DevProbe \
  && /usr/libexec/PlistBuddy -c 'Set :CFBundleExecutable DevProbe' Info.plist \
  && /usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier app.coconut3627.rainbow5883' Info.plist \
  && cp /tmp/s3d.app/*.hwx . && cp /tmp/s3d_build_backup/embedded.mobileprovision .
/Users/adams/Research/ADAM-SPTM-2026-12-27/tools/mem_pressure/sign_probe.sh /tmp/s3d2.app

DEV=6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB
xcrun devicectl device install app --device $DEV /tmp/s3d2.app
# 运行前先看 lockState passcodeRequired:false
DEVICECTL_CHILD_STAGE3_UNPIN32=1 DEVICECTL_CHILD_F86=1 DEVICECTL_CHILD_ALIAS_MAX_PA=10300000000 \
  xcrun devicectl device process launch --device $DEV --console --terminate-existing \
  app.coconut3627.rainbow5883 > /tmp/s3_runNNN.log 2>&1
# F74 skip 就重跑（typeNow!=20）。应用内日志：appDataContainer tmp/jbprobe.log（下载用 --domain-type appDataContainer --domain-identifier app.coconut3627.rainbow5883 --user mobile --source 'tmp/jbprobe.log'）
# panic：xcrun devicectl device info files --device $DEV --domain-type systemCrashLogs | grep panic；copy from --domain-type systemCrashLogs --source '<file>'
```

## 4. 文件地图

| 位置 | 内容 |
| --- | --- |
| `demo/app/jb_probe.m`（~8150 行） | 全部探针。STAGE3_UNPIN32 入口 :7407；F15 工蜂 :7377；**F86 块 :7841-8030（当前 v87，直接写 PTE 实验）**；F84 :8030+ |
| `docs/evidence/2026-12-31-f86/` | F86 证据链（README 判决表 v51→v87 + 关键日志 + panic，27 文件 14MB） |
| `/tmp/s3_run391..558.log` | 真机日志（v69a→v87） |
| `/tmp/panic_f86_r386.ips` | run386 panic（qs=10 active 页注入 → vm_page_queues_remove 链断 0xad42894） |
| `/tmp/panic_f86_r435.ips` | run435 panic：aned 内核 data abort，pc unslid 0xb49f11c（memcpy），坏指针 0xfffffeadd9120000（MTE tag 0xad） |
| `/tmp/panic_f86_r436.ips` | run436 同 aned panic（未 quiesce） |
| `/tmp/panic_f86_r467.ips` | run467 panic：Unexpected fault in kernel physical aperture，pc unslid 0xad42894（vm_page_queues_remove packed 链走断），x0=0xfffffe0073444516 → 注入真实 inactive-queue vm_page_t 清 q0 破坏队列 |
| `/tmp/DevProbe-2027-01-01-084556.ips` `/tmp/DevProbe-2027-01-01-084839.ips` | run407/408 应用崩溃：CVPreAllocateThread EXC_ARM_MTE_TAGCHECK_FAIL（kzero(+0x30)+取 X 双分配竞态） |
| `/tmp/DevProbe-2027-01-01-081404.ips` `/tmp/DevProbe-2027-01-01-081500.ips` `/tmp/DevProbe-2027-01-01-081553.ips` | run371-373 应用崩溃（SIGABRT/PAC fail/SIGKILL，旧 v67 时代） |
| `docs/evidence/2026-12-31-pt-landed/` | 阶段 5 铁证 27 份 + README |
| `docs/SPTM_SESSION34_F86_VM_PAGE_INJECTION_2026-12-31.zh-CN.md` | Session 34 报告（F86 vm_page 注入 + v86 直接写 PTE） |
| `docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md` | 总索引 |

## 5. 关键公式与地址（校准后，可信）

```
FTE 条目:  0xfffffdf000000000 + (fpn − 0x4001293) × 16      fpn = PA >> 14
FTE 字段:  type=(w0>>16)&0xff  rd=w1&0xffffffff  wx=(w1>>32)&0xffffffff
SPTM 检查: pmap_recycle_page → sptm_frame_is_last_mapping(pa,0,&out)
           out = ((FTE.rd | FTE.wx) == 0)   （mapped 页 wx=1；munmap 后 wx=0）
           失败即 panic "page ... is referenced @pmap_data.c:2287"
vm_page:   pagesPtr + ((PA>>14) − firstPnum) × 0x40
           firstPnum @0x7e80000+slide(u32)  pagesEnd @+8  pagesPtr @+0x10
           qs=(q5>>16)&0xf  wire=q5&0xffff
           伪造模板: q5=0x0000000100800000 (canonical bit23 + busy bit32), q7=(pnum<<32)
PT window: delta = rootVA − rootPA（pmap+0 / pmap+8）；页表页 VA = delta + PA
per-CPU:   pcpu = 0xfffffe000b78c2c0+slide；块 = pcpu + ([thread+0x1b0]>>16)；
           实测块=pcpu（offset 0，所有线程共用）；5 槽 +0x20/+0x28/+0x30/+0x38/+0x40
           tpidr_el1 = 当前 thread（panic TPIDRx_ELy == panicked thread）；low16([thread+0x1b0]) = cpu number
vm_page_alloc(0xad4442c):
           bit17=0 家族: x28=+0x38(单槽,pop=清0), x27=+0x40(链,pop=head->q0)
           bit17=1,bit19=0: +0x20/+0x28 ; bit17=1,bit19=1: +0x38/+0x30
           bit4=1 先弹 x28；bit4=0 先弹 x27；anon fault w0 bit4=1 → 先弹 +0x38
           弹出后 fn_0xad44750 清 q_state 与 q0
写原语:    krw_kzero64 对槽位有效且快(~5ms)；krw_kmax64 慢(~0.9s) 且 max 语义(只能升)
           伪造页 scratch = pcpu+0x3000（BSS 全 0，run355/435 验证可写）
guard:     DEVICECTL_CHILD_ALIAS_MAX_PA=10300000000
```

## 6. 已定性负面结论（永不重试）

- **MTE tag 按 16B granule 独立随机；KRW 不能跨 granule 读 thread 结构**（F91 run114 / run353）。
- **GPU 写页表页 / TLBI 竞态 / qs=3 laundry / execve 门禁 / 不升级系统** 等旧结论保持（见旧版记录）。
- **F86 注入目标必须是真正无引用页**：run386 注入 qs=10 (ON_ACTIVE_Q) 页 → 弹出后 vm_page_queues_remove 走 packed 链断 → panic 0xad42894（pc unslid）。判据：FTE rd=wx=0 且 qs=3/4/9/11 等；**qs=10/active 不可用**。
- **munmap 的 anon 页不会变 free**：v69a 实测 qs 9(active local)→11(inactive internal)，4s 不变；但它们 FTE rd=wx=0、稳定不被分配器再分配，适合做伪造页的目标 PA。
- **不要从热槽（+0x30）取页再 kzero 注入**：v70 run407/408 出现双分配竞态（kzero 与内核并发 pop），导致 CVPreAllocateThread MTE tag check fail（app 崩溃）。
- **kzero64 / kmax64 单独调用不崩 app**（v71a/v71b exit 0）；但多次 kmax 后可能触发 aned 异步 unload panic（run435，pc 0xb49f11c，16KB memcpy 坏 tag 指针）→ 用 `krw_transport_quiesce` 排空。
- **kmax64 只能升**：写 +0x38 前若槽值 > 目标值则无效；必须先 kzero64(+0x38) 再 kmax64(+0x38, val)（v73 round=2 实证成功）。
- **不要注入真实 in-array vm_page_t（除非 q0/q2 已为 0）**：run467 注入 inactive 队列上的真实 vm_page（q0/q2 为 packed 链接），fn_0xad44750 清 q0 后破坏 inactive 队列 → 32s 后 panic 0xad42894（vm_page_queues_remove）。
- **数组顶部没有 clean free 页**：run491/501 扫 pagesEnd 向下 512 页：q5 多为 0x1000d00000810001 等（qs=1/2, wire），q2/q3 为 packed 链；q0==0 但 qs 不是 3/4。干净 free 页只在 per-CPU 槽里（+0x20/+0x30）。
- **+0x38 槽被重填的值 > +0x20/+0x30 槽的页**：run481 s1=0xfffffe006f45cd40 > X=0xfffffe006d88f980（X 来自 +0x20 槽），kmax 输。
- **真实页消费被 SPTM tag_op 拦（v81 run527）**：X（qs=3 clean free + q5 改造为 canonical+busy/q_state=0）被 anon fault 弹出后，aned 线程消费它时触发 `[SPTM] VIOLATION_ILLEGAL_TAG_FRAME: sptm_tag_op(sptm.c:4924) - paddr(0x101daf30000), page_fte(0xfffffdf000759390)`。X 原 q5=0x2000000400840000（含 bit61/bit34），改造后 0x0000000100800000 清掉了这些位 → 疑似 tag_op 检查与这些位有关。
- **v78（qs=4 真实页 + 零间隙 fault）**：X 被消费后 vm_page_queues_remove packed 链断 panic（0xad42894，x19=X），与 run386/run467 同类。
- **设备重启后 GPU ctx slot 残留**：TTBAT ctx[4..15] 全 valid → ATT 锚定 rule=3 fallback 选错 slot → e0=0 → `no anchored victim` exit 7（run502-513）。**重启设备后恢复**（run515 起正常）。
- **注入真实页必须同时处理 q0/q2/q3**：v78（qs=4, q0=q2=q3=0, 未改 q5）→ vm_page_queues_remove panic 0xad42894；v81（qs=3, 改 q5）→ SPTM tag_op panic；v84（munmap 页, q2=0x30000 残留）→ panic 0xad61278（packed listq 走断）。**唯一不 panic 的是 v80（qs=4 + q5 改 q_state=0）**，但也未命中 PTE（s1=0 每轮，X 被别的线程弹走）。
- **delta 窗口（0xfffffdf0...）只能读不能写**：v86 run549/550 用 krw_kmax64 写 vpa[0]+delta+4800 → 内核 aperture 校验 panic（far=该地址，pc 0x8c499ac）。kmax64 的 max-store 是内核代码（aned 上下文）做的，会校验地址是否在合法范围。→ 直接写 PTE 这条路被 aperture 挡住（除非能拿到 0xfffffe00... 直接映射的别名）。
- **`pagesEnd` 之上不可读**：v74a run455 RawRead pagesEnd+0x0/0x4000 等 → 内核 panic（unmapped），不要探测/写入 pagesEnd 之上。
- **+0x38 槽被内核重填极快（~5ms）**：kzero64(+0x38) 后紧接着 RawRead 读到的 s0 已非 0（run448 s0=0xfffffe005fbc5240）。kmax64 是慢事务（~0.6-1s），期间槽值会被重填成 vm_page 指针（通常高于 scratch 与多数页），max 语义下写不进去；run463 s1=0 但 PTE PA≠bestPA。
- **kmax64 后若在 fault 前插入 PLog/RawRead，槽会被重填**（run442 s1==scratch 但 PTE 指向普通页）→ fault 必须紧跟 kmax 返回。
- **aned 延迟 unload panic**：不调 krw_transport_quiesce 时，kmax 后 ~24s aned 在 memcpy(0x3fe0, bad MTE-tagged ptr) 处内核 data abort（pc unslid 0xb49f11c，run435/436）；调用 quiesce(5000) 后干净退出（run442/448）。
- **type=20 页的 delta 窗口只能读不能写**：run549/550 ESR `0x9600004f` = 写权限故障（不是 aperture）；run565 用 type=20 页作 per-CPU 缓存 P 也在 pop 清链 `str x9,[P,#8]` 处 panic（pc unslid 0xada6104）。
- **per-CPU 缓存 pop（0xada6090）/push（0xada5c30）不是 L3 页表安装路径**：run571_1 实证 P 被 pop 后 FTE 仍 `type=11 rd=0 wx=1`，未 retype 成 type=20；页内只被写 `[0]/[1]`（packed 值），不是 512 条 PTE。
- **`S+0x900 <= 1` 才走 pop**（0xad8fe0c）；cnt 正常是 100~1800，不先清零不会触发。
- **v89 的 P 页 FTE 观察**：pop 后 wx 变 1（rd=0），说明内核把它当「可写缓存页」引用，但没登记为页表。
- **F84 的 l3type 实际是 24（XNU_IOMMU），不是 11**（run562_1 日志 `l3type=24 rd=5 wx=0`）；F84 本身 gpuWrote=0 未成功。

- **v88/v89 完整判决（run563-571）**：
  - F85PTE（run563）：per-CPU 缓存页（`S+0x8f8` 指向的页）FTE 全是 `type=11 rd=0 wx=0`（空闲数据页），不是页表页。
  - v88b（run565）：把 type=20 页（vpa[0]）设为缓存 P → panic（pc unslid 0xada6104 = pop 里 `str x9,[P,#8]` 清链，ESR 0x9600004f 写权限，far=PVA+8）。**P 必须是可写页（type=11）**。
  - v88c（run566_2/3）：P=自映射匿名页（type=11），仅设 1 颗 CPU 的 `S+0x8f8` + cnt=1 → fault 后 `changed=0`（fault 线程不在那颗 CPU 上，或 pop 条件未满足）。
  - v88d（run570_3）：对全部 5 颗 CPU 的 `S+0x8f8` kmax 到 PVA、`S+0x900` kzero+kmax 到 1，多线程 fault 64MB → **内核真的 pop 了**：c2/c3 的 cnt 变负（4294967262/4294967171，说明 pop 循环把链走穿）、P 页被改写、`S+0x8f8` 被内核换成别的值。
  - v89（run571_1）：P 槽 0/1 留 0、预填 2..511 为 PTE 模板（指向 vpa[0] PA）；fault 后 P 内容 `[0]=00000002b6143a6a [1]=00309da9ec400000`（预填 2..511 保留），**P FTE = type=11 rd=0 wx=1**（未 retype 为 type=20）→ **per-CPU 缓存 pop/push（0xada6090/0xada5c30）不是 L3 页表安装路径，不调 sptm_retype**。
  - 每颗 CPU 的 S 独立（run570_3 五颗 S 地址不同）；`S+0x900` 是 u32 计数（`ldr w8,[S,#0x900]`），pop 时 `-1`，push 时 `+w2`。
  - pop 触发条件：`0xad8fe0c: ldr w8,[S,#0x900]; cmp w8,#1; b.ls 0xad901ec`（cnt<=1 才走 pop 循环）。
  - SPTM 调用通过 `sys #0,c9,cX,#n` 指令（如 `0xad8f15c` 等，共 101 处）；sptm_retype 的调用点尚未定位。

- **pop 返回值语义（v89 离线）**：`0xada6090` 返回 x21 = 1 或 2（`0xada6358: and w0,w21,#1; bl 0xada66c4; cmp w0,#0; mov w8,#1; cinc w8,w8,ne`）→ 1=重试，2=成功。`0xad90234` 在 pop 返回 2 且 w20==1 时调 `0xada5c30(P,P,1)` 后走 `0xad904e4`（w8=6 存 sp+0x44）→ `0xad9052c: bl 0xad914dc`（锁/引用管理）结束——**pop 返回 2 后没有「安装进父表」的动作**。
- **`0xada5c30` 的另一个调用点 `0xada652c`（x1=x19, w2=0x3ff）是 L3 表批量初始化路径**（`0xada64a4..0xada6544`：从全局 `[0xfffffe000b89f3e0]` 取页、沿链走 0x3ff 步、`0xada5c30(x0=next, x1=x19, w2=0x3ff)` 填 1023 槽）——说明 `0xada5c30` 确实是「往 L3 表填 PTE」的函数，但 v89 的 `0xada5c30(P,P,1)` 并未让 SPTM retype P。
- **SPTM 调用约定**：内核通过 `sys #0,c9,cX,#n` 调 SPTM（共 10 处：`0xad8f15c/1ac/1c4/1d0/1e8/1fc/20c/220/230` + `0xada37d0`）；无 hvc/smc。`sptm_retype` 的 XNU 调用点尚未定位（可能通过 SPTM 函数表间接调用，不在 __TEXT_EXEC 的直接 sys 序列里）。
- **v89 的 P 页 FTE 变化**：pop 前（mmap 写入后）到 pop 后 FTE 为 `type=11 rd=0 wx=1`（w1=0x0000000100000000）——**wx=1 说明 SPTM 记录了写引用**；PT_LANDED 的 type=20 页是从 `rd=0 wx=0` 的空闲页（如 per-CPU 缓存页原状态）被内核分配为页表时 retype 的。**假设：只有 rd=0 wx=0 的干净页才能被 SPTM retype 成 type=20**（未验证）。
- **v90（已写好并编译通过，待设备恢复后运行）**：`DEVICECTL_CHILD_F86=1 DEVICECTL_CHILD_F86V90=1`。用「另一颗 CPU 的原始缓存页」（FTE type=11 rd=0 wx=0，干净）作 P：读各 CPU 的 S+0x8f8 缓存页 VA 及其 FTE，选 X=cva[0]，找一颗 cva[c] < X 的 CPU 设 `S+0x8f8=X` + `S+0x900=1`，多线程 fault 64MB → 观察 X 的 FTE 是否变成 type=20。若仍不 retype，则 per-CPU 缓存路径彻底关闭。
- **设备当前 unavailable**（2027-01-01 16:33 起，无线断开/休眠）：`devicectl list devices` 显示 unavailable，需等设备恢复或用户唤醒。

- **v90（run572_2）**：用另一颗 CPU 的原始缓存页（FTE type=11 rd=0 wx=0）作 P 设到 c3 → fault 后 X 的 FTE 仍 type=11 rd=0 wx=0（不 retype），X 内容被改写（非 PTE 形态）。**per-CPU 缓存路径不产生 type=20**。
- **v91（run573/574/575）**：16GB mmap 失败（NORESERVE 被拒，mp=-1），改 4GB；kzero(S+0x8f8)+kmax 后 back != X（S+0x8f8 被内核 5ms 重填，kmax 慢输）；run574 崩在 aned 延迟卸载（unslid 0xb497178）。v91c（run575_5）fault 128 页后 X 内容被改写但仍 type=11。
- **GPU 页表（type=24）delta 写也失败**：run577_6（F84_ALLOW24=1）→ F84 走到 `krw_kwrite64_observed(p2+delta+l2b*8, newLeaf)` → panic ESR 0x9600004f（写权限），pc unslid 0x8c418f4，far=0xfffffdf21deac228（delta 窗口）。**type=24 页表页在 delta 窗口同样只读**（与 type=20 一样）。F84 的 `l3type=24` 是 XNU_IOMMU。
- **v92 别名验证崩溃**：cand=0xfffffe0000000000+(vpa0-pmPaBase) 等 6 个候选，RawRead 读未映射内核 VA → 内核 data abort（aned memcpy，unslid 0xb497178，run579_6/580_7）。**读未映射的候选别名地址会崩，别名思路无法安全验证**；且 physmap 本身就是 delta 窗口（0xfffffdf...），未见第二个内核合法别名。
- **v93（run581_1）**：v89 的 P 被 pop 后，读 `mp+2*16KB` = 0x7777（fault 写入值），不是预填 PTE 指向的 vpa[0] 内容（006001...）→ **P 没有被安装为 L3 表**（per-CPU 缓存路径彻底证伪：pop 但不 retype、不安装）。

- **v94（run583_7，战略 B 判决）**：`thread_policy_set(THREAD_AFFINITY_POLICY, tag=0x101)` 返回 0（rc=0），但 **`kzero64(pcpu+0x38)` 后槽在 7~9µs 内就被重填**（40 轮: 第一轮 3.33ms，其余 144~223 ticks ≈ 6~9.3µs；zeroRounds=0 refill=40）。**`mach_absolute_time()` 单位是 24MHz tick（1 tick≈41.7ns），旧稿把 ticks 当 ns 报成了 150~220ns**。**与绑核/CPU 无关**（重填来自内核全局页分配活动 vm_pages 数组，非本线程 fault、本轮已无 worker）。**战略 B（空闲核拉宽 +0x38 窗口）失败**——窗口不存在，kmax（23-35ms 快档）在 7~9µs 窗口下数学必输。
  - 实测 hold_ns 序列（run583_7，单位是 24MHz ticks 不是 ns）：round0=79879 ticks≈3.33ms, round1=223, round2=188, round3=194, ... round39=161 ticks≈6.7µs。
  - `pinCpu=-1 okpin=0` 的误读澄清：`okpin=0` 是 KERN_SUCCESS（成功），不是失败；历史上 F86CPU=0 时也 rc=0。但 affinity tag 只是调度偏好，不保证绑到指定 CPU，且不影响 +0x38 重填。
- **战略 B 判决后剩余出口**：方向 2（per-CPU 缓存）已证 pop 可触发但不 retype/不安装（v90/v93）；F86 vm_page 注入三堵墙（+0x38 槽 7~9µs 重填使 max 语义必输）；delta 窗口只读（type=20/24 均只读）；别名不可验证（未映射 VA 读即 panic）。**当前所有已知路径均被堵，需要新的第一性原理出口**（见 §2）。

- **v95（run584-586，五槽重填实测）**：修正 v94 只测 +0x38 的局限，测了全部 5 槽（+0x20/+0x28/+0x30/+0x38/+0x40）的 `kzero64` 后保持时间。v95c（run586_2，3 reps，带 stayedZero 标志）**全部 5 槽稳定在 2~8ms 被重填**（0x20=6.1/8.4/7.7ms，0x28=2.6/2.1/2.1ms，0x30=5.4/6.0/5.5ms，0x38=1.9/2.5/2.3ms，0x40=6.1/5.2/6.0ms；stayedZero 全 0）。v95b（run585_1）曾见 0x38=904ms、0x28=927ms、0x40=320ms 等长保持，但该版有计时 bug（2s 上限按 ticks 算成 83s），不可信；v95c 修正后复测无长保持。
  - 结论：**5 个 per-CPU 页槽全是热槽，2~8ms 级重填，无冷槽可用**。kmax 快档 23-35ms 仍必输。v94 的「7~9µs」与 v95c 的「2~8ms」差异源于 v94 采样循环在 kzero 后立即读（可能读到异步清零前/后的不同状态），以 v95c 的 stayedZero 口径为准。
  - 副产物：v95c 的 v0 值（kzero 后立即读到的值）全部非 0（`0xfffffe00698666c0` 等 vm_page 指针），说明 kzero 落地前槽已被内核重填。
- **SPTM retype 的 XNU 调用点找到了（v97 离线，2027-01-01 晚）**：不是 `sys #0,c9`，而是一套 SPTM 专用调用序列 `0x00201420`（+ `0xd4e00000`），入口在 `0xb47b430..0xb47dc70` 共 50 个包装函数（`mov x16,#0..0x32`，随后 `bl 0xaba8018`（等 SPTM 空闲：`mrs x14,s3_6_c15_c8_0; cmp x14,#0; b.ne 自旋`）→ 特殊指令 → `bl 0xaba8084`）。其中 **`0xb47b460`（x16=1）= sptm_retype(pa, from=0xb, to, flags)**：pmap 调用点 `0xad90dc0`（w1=0xb=11=XNU_DEFAULT，w2=0x14/0x15/0x22=20/21/34，x0=PA）。
  - 含义：**SPTM 页表页类型（type=20/21/34）的登记确实由 XNU 在「分配新 L3 表」时显式调用完成**；这正是 v89 的 pop 路径（`0xada5c30(P,P,1)`）不 retype 的原因——它没走这条调用。
- **`0xad90814` = pmap「分配新 L3 表」函数**：`0xada59a4(&out_pa, flag)` → `vm_page_alloc(flag<<1)`（w0=0 或 2 → bit4=0）→ **从 `+0x40` 链（x27）弹 vm_page**（不是 anon fault 用的 `+0x38` 单槽）→ 取 `vm_page->pnum<<14` 得 PA → `0xb47b460(pa,0xb,0x14/0x15,flags)` 调 SPTM retype → 后续挂父表。
  - **新入口**：注入 `+0x40` 链（F86 v51/v56 run355 曾成功）即可让「新 L3 表分配」拿到我们的页并被 SPTM retype 成 type=20 —— 与 F86 的 `+0x38` 注入不同槽；但 `+0x40` 也是热槽（v95c 2~6ms 重填），max 语义仍需挑更高地址页。
- **Aperture 校验全局都在 `__DATA_CONST`（maxprot=1，只读）**：`0x7e817a0`/`0x7e80e10`/`0x7e80e18`/`0x7ec0c70` 的 Mach-O 段 `initprot=maxprot=1` → **v96（kmax 抬高 0x7e817a0）必然 panic，未执行已判定不可行**（设备磁盘满也装不上新包，未跑）。
- **全局 L3 页池 ring（`0xfffffe000b89f3e0` 链头 / `0xfffffe000b89e3d0` 头尾 / `+0x3e8` 计数）在 `__DATA`（`0xfffffe000b718000`，可写）**——与 `__DATA_CONST` 不同，kmax 可写；批量建表路径 `0xada6498..0xada6544` 会沿该链走 0x3ff 步后 `0xada5c30(x0, x19, 0x3ff)` 填 1023 槽。利用它需要构造合法 packed 链（`[页+8]` 高位 = (nextVA-base)>>22 编码），成本高、未验证。

- **v97（run590_5，2027-01-01 19:47）**：读 `pcpu+0x40` 链头 vm_page=`0xfffffe0069502980`（q7=`0x00000000292910c0`，pnum=0），把 q7 高32改成自 mmap 页 P（`0x1013df68000`）的 pnum=`67434458` → `kz=0 kmax=0 back=0404f7da292910c0 match=1`（写成功）→ 64MB fault（4104 页）后 `P FTE type=11 rd=0 wx=1`（**没 retype**）。**原因（离线确认）**：vm_page 在 vm_pages 数组内时 `pnum` 是「算出来的」（`firstPnum + (vp−pagesPtr)>>6`，见 `0xada5a80..0xada5ad4` 分支），**不读 `+0x3c`** → 改 q7 无效；只有数组外（伪造）vm_page 才读 `+0x3c`，但那是 F86 的 max 语义墙。`pagesPtr/pagesEnd/firstPnum` 全局在 `__DATA_CONST`（只读）改不了。
- **v98（run591_1，2027-01-01 19:57）**：读 `+0x40` 链头 vm_page 的 pnum 对应 PA（`0x1025c3a0000`）FTE：fault 前 `type=11 rd=0 wx=1` → 64MB fault（4104 页）后**仍 `type=11 rd=0 wx=1`** → **链头 vm_page 没被弹/没走 `0xad90814`**。原因：`0xad8fa1c` 两条路——`cnt<=1` → pop per-CPU 缓存（v88d 走这条）；`cnt>1` 正常路径 → `w22==7`（批量 pmap_enter flags）才走 `0xad90814`（新 L3 分配 → `0xada59a4` → `vm_page_alloc(0/2)` → `+0x40` 链 → `0xb47b460` retype）。普通 anon fault 不触发 `0xad90814`。
- **SPTM retype 调用链（v97/v98 离线补充）**：`0xad90814`（pmap 新 L3 分配，调用者 0xad904c8/0xad95380/0xad9efc0/0xad9f464/0xada1d68）→ `0xada59a4(&pa, flag)` → `vm_page_alloc(flag<<1)`（w0=0/2 → bit4=0 → 弹 `+0x40` 链 x27）→ `ldr w8,[x22+0x3c]`（或数组内算）得 pnum → PA=`pnum<<14` → `0xb47b460(pa, w1=0xb, w2=0x14/0x15/0x22, x3)` = sptm_retype(→type=20/21/34)。

- **v98 验证对象修正（2027-01-01 21:05 离线）**：`0xada59a4`（分配页表页）里 `thread->0xc8 |= 4`（0xada5a14-0xada5a1c），使 `vm_page_alloc` 的 `w19 = w0 | (thread->0xc8 & 4)` **bit4=1** → **弹的是 `+0x38` 单槽（x28），不是 `+0x40` 链（x27）**。所以 v98 读 `+0x40` 链头是错的验证对象；「新 L3 表分配」与 anon fault 数据页**共用同一个 +0x38 单槽**。
- **`0xad91654`（pmap walk）里也有 `0xb47b460` 调用**（0xad91914-0xad91924）：`x1=w0`（0xad93674 返回的当前 type），`x2=w27`（目标 type）；`if (w27 != w0)` → sptm_retype(pa=x19, from=w0, to=w27)。即 walk 校验页表页 type 时也会调 retype 修正。
- **`0xad8fa1c` 触发 `0xad90814` 的条件**：`cnt>1` 正常路径 → `0xad91654` walk 返回 `w25==7`（0xad8ff84: cmp w25,#5/b.le；cmp w25,#7/b.ne；→ 0xad904b4 → `0xad90814`）。`w25==7` = 「L3 表缺失需新建」。`0xad90814(x0=pmap, x1=va, w2=flags&1, w3=count)`，w2 bit0 → `vm_page_alloc(0/2)`。

- **v99 系列（run592-596，2027-01-01 20:19-20:30）**：
  - v99b（run593_1）：读 `+0x38` 槽 vm_page=`0xfffffe005fcefac0`（PA `0x1009be34000`，FTE type=11 rd=0 wx=1），64MB fault 后 **`slot38_after=0 changed=1`**（+0x38 被弹）但 **FTE 仍 type=11** → fault 走的是「anon 数据页分配」路径，不是「新 L3 表分配」。
  - v99e（run596_2）：`slot38=0` 空 → 回退用 `+0x40` 链头 `0xfffffe006020c2c0`（PA `0x100edab4000`，FTE type=11 rd=0 wx=1）；**mmap 1GB（fm=0x7600000000，l1=768）+ 每 2MB touch（512 页）** 后 **`slot40_after=0xfffffe0061ca4d80 changed=1`**（+0x40 链头被弹）但 **FTE 仍 type=11** → 1GB touch 的 fault 同样走「数据页分配」，没走 `0xad90814`。
  - **结论**：`0xad91654` walk 没返回 `w25==7` → `0xad90814`（新 L3 分配 + retype + 挂父表）没被触发；普通 fault（无论 64MB 还是 1GB 新区域）走的都是「数据页分配」。
- **0xad90814 完整流程（v99 离线）**：`0xada59a4(&pa, flag)`（`thread->0xc8 |= 4` → vm_page_alloc w19 bit4=1 → 弹 `+0x38` 单槽；空则弹 `+0x40` 链）→ `0xb47b460(pa, 0xb, 0x14/0x15)` retype → `0xb47b4d8(...)`（x16=3，0xad90f00）挂父表（SPTM 设置页表项）。
- **`0xad91654`（pmap walk）**：返回值 w25 来自 `0xad936d8`；`w25==7` → `0xad904b4` → `0xad90814`。普通 fault 的 walk 返回值不是 7（v99 系列实证）。

- **v100-v104（2027-01-01 21:05-21:19）—— 一次 walk 层级误判与修正（重要，勿再犯）**：
  - v100/v101/v102 用「3 级 walk（va>>36, >>25, >>14）」把 lvl=2 的 `e&mask` 当 L3 表页 → 实际那是**叶子 PTE 指向的数据页**（v103 实证：`l3[0]=0x41` 是我们 touch 写的值）。**XNU 是 3 级页表：lvl2 是叶子 PTE**；**真正的 L3 表页 = lvl=1 的 `e&mask`（L2 表页）**。
  - 因此 v100/v101 的「L3 FTE type=11」= 数据页 FTE（type=11 正常）；v102 的「delta 写成功（kmax=0 after=ffffffffffffffff）」= **数据页（type=11）delta 可写**（无价值，用户态本来可写）。
  - **v104（run603_1）修正 walk 后**：`l2ent=00000100ef7e8003 l3tab=0x100ef7e8000`；**`L3TAB FTE type=20 rd=1 wx=0 w0=0001000300140000 w1=0000000000000001`**；`l3tab[0..3]=00600101d5ce4a43 0 0 0`（有效 PTE）。→ **普通 anon fault 建的 L3 表页确实是 type=20（SPTM 已登记）**；随后 `kmax64(l3tab+delta+2047*8, ...)` **panic**（try1 EXIT=1，无 v104 done）→ **type=20 页 delta 只读（与 v86 一致）**。
  - 结论：**7.4「直接写 PTE」仍被 SPTM type=20 只读拦住**；v100-v102 的「突破」是误判，已撤回。

- **v105（run604-605，2027-01-01 21:37-21:47）：rootshell 旁线 —— RemoteCall 到 launchd（PID 1）失败**
  - 先把 `duo_milestone.m` 的 `RCTargetPIDFromArguments` 从 `value > 1` 改成 `value >= 1`（允许 --rc-target-pid 1）；但 `RCRunDuoRemoteCall` 里 `if (springBoardPID > 1)` 仍是 >1 → `--rc-target-pid 1` 会被当「没指定」→ 默认到 SpringBoard（run604_1: `remote getpid passed=1 remotePID=37`，pid=37=SpringBoard）。
  - 改走 `--rc-target-name launchd`（RCResolveProcByName 路径）→ 目标确实是 pid=1（`RC DUO TARGET pid=1 proc=0xf5fffe29dc0b2380 task=0xf5fffe29dc0b2ae8 thread=0xfbfffe29dc3b58a0 tro=0xfffffe1775fe6780 ctid=0x9dde0`），注入 AST 已发出（`RC DUO INJECT ast=0x1000 code=0x200001000000f503 state=issued`），但 **60s 内 launchd 没有触发 EXC_GUARD 异常** → `RC DUO FAIL error=SpringBoard EXC_GUARD exception wait failed: 0x10004003`（MACH_SEND_TIMED_OUT）→ `remote getpid passed=0`。
  - 结论：**launchd 不响应 EXC_GUARD 注入**（task_exc_guard 状态/线程 park 条件不满足）→ 「RemoteCall 到 launchd spawn」这条路堵了；root 守护进程（dtdeviceinfod）spawn 又被 Sandbox execve hook 杀（SIGKILL，旧结论）。

- **app 侧堆损坏风险**：ANE 载体 churn 会损坏 app heap（krw.m 注释 + run371-373 的 SIGABRT/PAC/SIGKILL），长循环/大量 PLog 会加剧；热路径尽量少分配、少日志。

## 7. 运维备忘

- 设备：iPhone Air `6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB`，无线 localNetwork；锁屏时 launch 被拒（FBSOpenApplicationErrorDomain 7 Locked），先 `xcrun devicectl device info lockState` 看 `passcodeRequired`。
- 设备时钟比主机(JST)慢 1 小时（panic 文件名用设备本地时间 UTC+8）。
- panic 后设备自动重启，约 1-2 分钟恢复连接；应用内日志在 appDataContainer `tmp/jbprobe.log`（每次启动 truncate，F86 行 fsync）。
- 实验判定 grep：`grep 'F29 hit\|typeNow\|F74 \|F86 ' <log>`。
- 每会话结束：更新本文件；重大成果同步 `docs/evidence/` + 总索引 + `git push origin air-27-amfi-probes-wip:air-27-public-docs`。


---

## 外部一手细粒度情报增量（2027-01-02 15:12 JST 核查，非真机 run）

完整带 SHA/时间戳/URL 报告已落盘：`docs/evidence/2027-01-02-ext-intel/README.md`。要点（均已读源码/commit diff/一手 API 原文核对）：

1. **秒级 GH 核对**：用 `git ls-remote` + `commits/<branch>.atom`（绕开 REST 403 限流）于 `06:09:36Z` 核对。`yc2334756386-tech/sptm-shell` 在 05:50–06:09Z 连推 v1.18.1→v1.23.0（最后一个提交 `3e88d09` 在 ls-remote 后 23 秒推送）：其 panic 源于往 ANE scratch 写 `UINT64_MAX`/`0x100` 哨兵破坏上下文，与「ANE 窗口外不可读」的自我误诊，不否定我们现有 bulk 会话。
2. **SL4TER 未开源**；opa334 一手在 Mastodon（X 已停用）：10-17 只说 27.2b3「rumored」修 SPTM bypass、10-18 称「allegedly incredibly cursed」；最新 12-30/12-31（`117874883535553500`、`117882467791085717`）只说 iOS 27 Dopamine 在真机比 Corellium 预期的破、还要等，未给任何代码。27.3 的 `CVE-2026-145396`（Calif/Stefan Esser 整数溢出）与 `CVE-2026-145402` 属于 Secure Exclaves，与 27.2b3 UAT 补丁不是一回事。
3. **27.2b3 SPTM diff 真身 = UAT/GMMU TLBI 竞态补丁**：`dmb ish` 3→27、handoff magic `0x4B1D...2`→`...3`、ep11 在 `dsb oshnxs` 后提前 bump completed。修复代码受 DT 键 `verify-gmmu-tlbis-at-sync` 门控，而该键在 **d23ap（iPhone18,4 板）与 d94ap 的正式版 DT（含 27.2.1/27.3）均缺席（flag=0，`tbz` 跳过 Dekker 块）**，`issue-gmmu-tlbis-at-retype`=1。
4. **既有真机负面包围圈（防重复踩坑）**：Azozz 打 retype 内窗口 93.75% 命中但全被 SAPT 拦（`AccessRevoked` 0/64 stale）——因 SAPT 在 retype 内先于 TLBI 撤销；slop27 在 T8150 上已测负：F50 task-death（GPU 固件在死时 abort 队列）、F52 retype-site 压存重定型（PT_LANDED 带内 214,528 次 marker dispatch 0 foreign hit）。sptm-lab Run 193 `PT_LANDED` 是 **16e T8140 24A446** 真实发生了 GPU 页→`XNU_PAGE_TABLE` 重定型并成 L3 叶表，但 GPU 旧映射只读到旧 canary（未写进新页表），后续 Run 194–205 `injected=0 userProof=0`。唯一公开未上机 spec 是 slop27 **p440**（resident-claim relay 压缩 ep11→ep10 间隔 <500ms + W4 sysctl `UAT_UNMAP_MARKED-PROCESSED-UNMARKED` 漂移）。
5. **修掉 `rootVA-rootPA` 假 delta（run628 假 FTE/Run 190/202 物理孔径 panic 同类根因）**：必须改用 **`libsptm_papt_ranges` / `libsptm_n_papt_ranges` 或 `ptov_table` 24B 区间表 `{paddr_start, va_start, count}`** 查 PA→VA（opa334 POC2026 幻灯片、上游 `krw_socket.m` `socket_map_physical_page`、rowan §6.1 三方互证）。下次只读查 TTBAT PA/FTE/UAT 页前先定位 T8150 24A437 的这两个全局。
6. **Rowan X2 原语（`rowanwang67/ios-27-krw-vmobject-rebind` `e11da45`，A15 `24A437` 已验证）**：KRW 临时改壳命名项 `vme+0x28` `object` 指针（无 PAC）→ `mach_vm_map(copy=FALSE,RW)` → 立即恢复槽位，走正常 SPTM `MAP_PAGE` 把目标 `vm_object` 的 **`type=11`（XNU_DEFAULT）** 物理页以 `attr_idx=7` RW 映射进用户态 CPU 直读直写（跨进程 4/4、内核 `type=11` 页 52/54 验证通过，映射后 CPU load/store 不占 ANE/bulk 窗口）。**硬边界**：`type=20` 页表页、`type=35` 映射掩码拒绝，不能写页表/破 SPTM；移植 T8150 须重定位 `kernel_map`/`vm_pages`/FTE 全局地址。
7. **wimg 阴性定论**（rowan `ab5cf98`）：`func 0x15` 不改 UAT 叶 PTE、不做 L2 clean/inval；Metal UAT 叶全是 `memattr=2` UNCACHED，5400 轮 0 mismatch。`sel 6` 窗口虽有 `memattr=0` UAT 叶但无用户 VA。
8. **T8150 KRW 加速/容量**：ANE cap 在 **`driver+0xa8`**（u32 默认 `0x80`，改低 32 位 `0x7fffffff`，slop27 `903d963`；其 `0xfffffe000b8b4380` 是 24A446 的 driver 地址，24A437 须重定位）。Socket carrier 在 T8150 因 MTE tag mismatch panic 被 `gSocketT8150` 关掉（fake mbuf 用 tag=0 的 `pageAlias` 指带 MTE 标签的用户页是首要嫌疑），未拿到 ESR/FAR 前别在 T8150 开。`dylldev` 地址全是 **27.2 `24B119`** 不可套 24A437。

#### 秒级复查补记（CHECK_UTC 2027-01-02T06:16:08.681Z / JST 15:16:08）
- `yc2334756386-tech/sptm-shell@iphone16,2-ios27.0.1` 在我们上轮 `ls-remote`（06:09:36Z，`3e88d09`）之后又推了 **`6f75fce`**（committer time `06:15:43Z`，距本次 `ls-remote` 仅 **25 秒**）；`odiecay/terminus-probe` 仍 `ce3f99d`（05:37:21Z），`Revealer-team/Terminus` 仍 `0d25e14`。
- 该仓仍在实时迭代中，引用其探针结论前必须重新 `git ls-remote` 核对 HEAD。

---

## 离线只读定位结果（2027-01-02，无真机 run）：24A437 papt ranges + event_counters sysctl

证据：`docs/evidence/2027-01-02-offline-papt/README.md`（全部 unslid，运行时 + slide）。二进制：`binaries/kernelcache.iphone18,4-24A437.macho`（fileset 301 kext）。

1. **XNU papt ranges（物理孔径区间表）定位完成**：
   - `0xfffffe0007efd2d0` = u8 门控（bit0；0 则 phystokv/kvtophys 直接返回 1）。
   - **`0xfffffe0007efd2d8` = `u32 *count_ptr` 全局**（双层间接得段数 N）；**`0xfffffe0007efd2e0` = 24B 表指针全局**（与 Terminus `iPhone18,4 24A446` 行 `socketApertureCountPointer=0xfffffe0007efd2d8`、`+8=table` 同址；A15 对应 `0xfffffff007c5f530/38`）。
   - 表项 24B：`{u64 paddr_start; u64 papt_start; u32 num_mappings; u32 pad}`，页大小 0x4000。
   - `phystokv` @ `0xfffffe000b47ab4c`：PA→VA，命中区间 `paddr_start<=pa<paddr_start+N*0x4000` → `va = papt_start + (pa-paddr_start)`。
   - `kvtophys` @ `0xfffffe000b49c020`：VA→PA 同表反算，未命中 fallback `at s1e1r` @ `0xfffffe000b47ab18`。
   - `kernel_pmap` 结构地址 = `0xfffffe000b7d0f50`（`pmap_enter_options_internal` @ `0xad8fa1c` 的 `0xad8facc: cmp x19, x8`）。
   - 文件内 `0x7efd2d0..0x7efd300` 全为 0（运行时初始化，__DATA_CONST）；必须真机读。
   - 注：TTBAT 页（`0xfffffecc6842c000`）是 IOUAT 用 `IOMemoryDescriptor::withPhysicalAddress` + `IOMemoryMap` 映射的 kernel_map 动态 VA（IOUAT init `0xfffffe000b4231a0` → helper `0xfffffe000b423764` 读 DT 8B 物理地址→`0xb3adb0c`→map→`getVirtualAddress`→存 `0xb80ec38/40/48/50`），**大概率不在 papt 孔径内**，不能直接用 papt 表拿它的 PA，需 kernel 页表 walk（`kernel_pmap` 已定位；字段偏移未真机验证）。
   - 下一次只读探针（未跑）：读 `[0x7efd2d8]`→N + `[0x7efd2e0]`→dump N 个 24B 条目；先按 papt 反算 TTBAT PA，未命中再走 kernel 页表 walk；拿到 PA 后 `FTE(fpn)=0xfffffdf000000000+(fpn-0x4001293)*16`、`type=(w0>>16)&0xff`（替代 run628 假 delta 读数）。
2. **`kern.sptm.event_counters.*` sysctl 在 24A437 未注册**：
   - 6 个名字字符串只在 `com.apple.AGXG18P __TEXT`（`0xfffffe0007129945/966/98e/9b5/9e2/a0c`）；唯一引用是 AGX telemetry 函数 `0xfffffe00084e2384`（依次 `(name, buf, &size=8, 0, 0)` 调 GOT stub `0xfffffe00085a16ac` 读 6 个 u64；任一返回非 0 就 `cbnz w8, 0x84e2844` 跳过统计）。
   - 全 kernelcache 无任何注册点，XNU kernel / SPTM 二进制中无对应字符串 → **24A437 上不可用，W4 的 MARKED−PROCESSED−UNMARKED 漂移不能用 sysctl**（24A446/27.0.1 是否存在未验证）。

---

## 战略原则（2027-01-02 19:20 JST，用户指定）：只找高概率/确定性事件，不做竞态抽奖

- **主线只接受确定性（或近 100% 可复现）路径**；亚毫秒/毫秒级竞态窗口一律降级或关闭，不再投入真机轮次。
- **按此原则关闭/降级（抽奖类，不再调参）**：
  - UAT ep10 torn-pair（p440，d0/d1 两 store 之间 ns 级窗口，且 DT `verify-gmmu-tlbis-at-sync` 在 d23ap 缺席）；
  - ep11/ep10 UAT TLBI 竞态（UAT-LIVE 已证 I1/I2 不可达：`H+0x18` 恒 `0xFFFF`、`powered_off` 恒 1）；
  - F86 per-CPU 槽注入（2~8ms 重填 vs kmax 23-35ms，数学必输）；
  - GPU stale-GVA 写（已物理闭环：`ne2=0`、±256MB 扫描 `foundGva=0`）；
  - ANE SID 10/13（无软件触发面）；phystokv（无外部 PA 入口）。
- **按此原则保留的高概率候选**：
  1. **27.3 反向 patch-diff（离线）**：找 24A437 缺失的确定性检查/漏洞（非竞态），优先可从沙盒 app 或 KRW 触达者。
  2. **L3 页池 ring 批量建表路径（确定性）**：`0xada652c` + `0xfffffe000b89f3e0`（`__DATA` 可写），构造合法 packed 链后内核确定性调用 `0xada5c30` 填 1023 槽；离线先验证是否走 `0xb47b460` retype。
  3. **SpringBoard RemoteCall 数据面（已在真机跑通 `getpid`，run604_1 pid=37）**：确定性走 `sandbox_extension_issue_file` → `consume`、`mkdir/chown /var/jb`，不依赖竞态；作为可交付能力先落地。
  4. **可写内核数据（`__DATA`/kalloc）回调指针审计（离线新候选）**：KRW 可写普通内核内存，找用户 syscall/ioctl 可达的未签名/可借签函数指针，争取确定性内核侧动作；注意 PAC 签名限制。

### 静态核查结果（2027-01-02 19:35 JST，L3 页池 ring 路径）—— **静态不通，候选①关闭**

对 `kernelcache.iphone18,4-24A437.macho` 反汇编确认（unslid）：
- **`0xada6090`**（per-CPU PTE 页缓存 pop/refill 函数，含 `0xada6498` ring 路径）内部 **没有任何 SPTM 包装调用**（BL 目标只有 `ac39588/ac39724/ac39850/ac3996c/ac548b0/ac55674/ac57c30/ac836b0/ada5c30/ada66c4/ada6938/adb17b8/adbad4c/b4895dc/b4958bc`，无 `0xb47b460`）→ **ring 批量建表路径不调用 sptm_retype，不产生 type=20**。候选①（借 `0xada652c` + `0xb89f3e0` 链让内核 retype）**静态关闭**。
- **`0xad90814`**（pmap 新 L3 分配，函数范围 `0xad90814..0xad9115c`）才是唯一 retype 路径：`0xad909e4 bl 0xada59a4`（vm_page_alloc 弹页）→ `0xad90dc0 bl 0xb47b460(pa, 0xb, type)`，type 计算：`pmap+0x20` 指向对象 `+0x4c` bit0 → 0x22(34)，否则 `pmap+0x74==3` → 0x15(21)，否则 0x14(20) → 后续 `0xad90f00 bl 0xb47b4d8`（安装父表项）。`0xada59a4` 已证 `thread->0xc8 |= 4` → vm_page_alloc bit4=1 → 弹 `+0x38` 单槽。
- 触发条件仍是 `pmap_enter_options_internal`（`0xad8fa1c`）walk 返回 `w25==7`（L3 缺失）才进 `0xad90814`；v99 系列已证普通 anon fault（64MB/1GB）不触发。
- 剩余静态问题：**哪条用户态可达 pmap_enter 路径会产生 w25==7（或 w22==7 批量 flags）**——这是候选①关闭后唯一与「内核替我们 retype」相关的确定性入口，需继续离线查 `0xad8fa1c` 的 walk 返回值分布（`0xad936d8`/`0xad91654`）。

### 静态核查续（2027-01-02 19:50 JST，pmap_enter walk 返回值链路）

- **`0xad91654`（pmap walk）的真实身份**：不是「walk 检查」而是一个 **SPTM 查询包装**——内部 `0xad917f0: ldr x0,[x20,#8]; x1=va; x2=perm; w3=0; bl 0xb47b49c`（SPTM 包装 x16=2 = `SPTM_FUNCTIONID_MAP_PAGE`，即 `sptm_map_page` 查询/校验），其返回值 w0 直接作为 walk 的返回值。另在 `0xad916f4 bl 0xb47abf8`（`sptm_get_frame_type`）交叉比对；`0xad918cc` 路径调 `0xad92888`（另一个 SPTM 类型/权限查询）→ `0xad93674`（`sptm_get_frame_type` 变体）→ 不一致时 `0xad91924 bl 0xb47b460`（retype 修正）。
- **w25 取值含义（pmap_enter `0xad8fa1c`）**：`0xad8fef0 mov x25,x0; cmp w0,#1; b.hi → w25>1 路径`：
  - `w25<=5`：走 `0xad904fc`，其中 `w25==2` 直接返回、其余 `0xad905d8` 判 `w25==3`（→0x32=50）否则 5（失败）。
  - **`w25==6`**：`0xad8fc1c cmp w25,#6 → 0xad8fc24 bl 0xad919f8`（L2/L3 表项展开/安装辅助，内部用 `0xb47ab4c phystokv` 遍历 TTE）。
  - **`w25==7`**：`0xad8ff8c → 0xad904b4 → bl 0xad90814`（新 L3 分配 + `sptm_retype`）。
- 即 **w25==7 是 `0xb47b49c`（sptm_map_page 查询）返回的状态码 7**（SPTM 侧对「该 VA 尚无映射/需新表」的返回码），不是本地 walk 自己算出来的。**结论不变**：只有让 SPTM MAP_PAGE 查询返回 7 才会进 `0xad90814`；普通 anon fault 路径 SPTM 返回 0/1（已有映射或权限允许），v99 实证。
- 13 个 `pmap_enter_options_internal` 调用点 flags（w5/w7）已列（w5=0/0x80/0x400 等，w7=2/0x20/0x200000/0x18）；`w22=flags&1` 与 `w25` 无直接关系。
- 仍未闭合：**如何让 sptm_map_page 对目标 VA 返回 7**（需要 SPTM 侧状态码表与 MAP_PAGE 语义，当前 24A437 sptm.bin 无符号/字符串，需按函数表定位 `SPTM_FUNCTIONID_MAP_PAGE` 实现并读其返回码枚举）。

### 2027-01-02 19:55 JST — 规范化：本轮静态核查已产出/未产出（防瞎忙）

- **已闭合的静态结论（新增）**：
  1. L3 页池 ring 路径（`0xada6090` 函数内 `0xada652c`）**无任何 SPTM 包装调用**（无 `0xb47b460`）→ 不 retype，候选①关闭。
  2. `0xad91654`（pmap walk）实为 SPTM 查询包装（`0xad917f0 bl 0xb47b49c` = x16=2 `SPTM_FUNCTIONID_MAP_PAGE`）；其返回值 w0 即 `pmap_enter` 的 w25；**w25==7 来自 sptm_map_page 状态码**，不是本地 walk 计算。
  3. `pmap_enter` 的 13 个调用点 flags 已枚举（w5/w7：0/0x80/0x400/0x20/0x18/0x200000 等），`w22=flags&1` 与 w25 无直接关系。
  4. Sandbox execve hook 函数已定位：`0xa94f8c4`（`com.apple.security.sandbox`），`0xa94f96c` 处 `bl 0xa964374; cmp w0,#1; b.ne 0xa94fb5c`（字符串 `only launchd is allowed to spawn untrusted binaries`，VA `0x7d56c3f`）→ 该判定函数返回 1 才放行。
- **未闭合（明确不做/不做抽奖）**：
  - `sptm_map_page` 状态码表与「如何让返回 7」未解（sptm.bin 无符号，需定位 `SPTM_FUNCTIONID_MAP_PAGE` 实现）。
  - 27.3 diff（本地无 27.3 kernelcache，需重新下载）。
  - RemoteCall 数据面（`--rc-root-ops` 已在 `dtdeviceinfod` 上真机跑通：`uid=0`、`/private/var/jb` mkdir/chown、`.rootok` 持久、`sandbox_extension` token 签发+consume 已验证）——**无新工作量，属已交付资产**；唯一未试的是从 launchd(PID 1) spawn（v105 已证 launchd 不响应 EXC_GUARD 注入，关闭）。
- **规范化纪律（后续每步必做）**：每条候选先写「判决判据」→ 离线验证 → 只有离线通过才上真机；真机每 run 立刻回写 HANDOFF；不做无判据的试跑。

### 2027-01-02 20:10 JST — 路线 A 静态闭环：SPTM FUNCTIONID 分发表解出，MAP_PAGE 无 7，w25==7 分支不可达

对 `sptm.t8150.24A437.bin` 与 kernelcache 的反汇编（全部 unslid）：

1. **SPTM XNU→SPTM 函数分发表已定位并解出**（`__DATA_CONST`，VA `0xfffffff027022360`，表头计数 `0xfffffff0270222a8 = 21`，每项 24B：`{u32 name_rel; u32 name_flag; u32 fn_rel; u32 fn_flag; u64 0}`，`fn = 0xfffffff027004000 + fn_rel`）：
   - `[0] LOCKDOWN` `0xfffffff0270f988c`
   - `[1] RETYPE` `0xfffffff0270fa56c`
   - `[2] MAP_PAGE` `0xfffffff0270fbe74`
   - `[3] MAP_TABLE` `0xfffffff0270fca6c`
   - `[4] UNMAP_TABLE` `0xfffffff0270ff584` …（共 21 项，索引与内核包装 `0xb47b430+0x3c*i` 的 `mov x16,#i` 一一对应）
2. **MAP_PAGE（`0x270fbe74`）全部返回码枚举**：`w0 ∈ {0, 1, 6, 8, 0x1b, 0x25, 0x2a, 0x41, 0x42, 0x52, 0x53}`（`mov w0,#imm` 全扫，无其它写 w0 路径）——**没有 7**。
3. **`pmap_enter` 的 `w25==7 → 0xad90814` 分支不可达**：`0xad91654` 的返回值在 `w0>=2` 时就是 `0xb47b49c`（MAP_PAGE）的返回码；MAP_PAGE 从不返回 7，故该分支是死代码。此前 v98 记录「w25==7 = L3 缺失需新建」的推断**作废**。
4. **正常 fault 的 L3 创建走另外 4 个 `0xad90814` 调用者**：`0xad95310`、`0xad9eecc`、`0xad9f3b0`、`0xada1cc0`（经 `0xad01d50` ← `0xac6e390`/`0xacba7c4`/`0xb14c76c` 的 vm_fault/mmap 链），与 v104「普通 anon fault 建的 L3 页 FTE=type=20」一致。
5. **`0xad90814` 尾部还有第二处 retype**：`0xad90f74 bl 0xad94020`，`0xad94020` 内 `0xad94100 bl 0xb47b460`（retype 到 0x14/0x15/0x22），参数 x1 = `[sp+0x60]` = `0xada59a4` 分配出的新页 PA。
6. **判决**：L3 建表路径的可控输入仍然只有 `vm_page_alloc` 的 `+0x38` 单槽（`0xada59a4` 置 `thread->0xc8 |= 4` → 弹 +0x38），该槽 2~8ms 重填（v95c）→ **kmax 必输，路线 A 无新增入口**。候选「让 sptm_map_page 返回 7」静态证伪。
