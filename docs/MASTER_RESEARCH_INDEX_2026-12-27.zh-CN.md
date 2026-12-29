# ADAM / Terminus iPhone Air（24A437）研究资料总索引与阶段结论（2026-12-27）

> 整理时间：2026-12-27 18:20（GMT+9）
> 目标设备：iPhone Air（`iPhone18,4`，D23AP / T8150），iOS 27.0，build **`24A437`（死守，切勿升级）**。
> 收工状态：真机无 panic、无重启，保持 `24A437`；后台测试/逆向子进程均已停止；`/tmp/iphone_test.lock` 已释放。

---


> - **2026-12-29 第二十一轮（外部细粒度资料驱动 —— "干净且能读内存"瓶颈已解决）**：① **第一性原理纠正瓶颈表述**：「干净」由**命令流来源**决定、「读内存」由**数据指针来源**决定，两者**正交**，可分别满足；S20 把它们塞进单一载体是 S19 错误的复发。② **外部终审（Kurt-228 `agx_queue_execution.md` §8.6）**：device command stream 语法只存在于 AGXMetal 编码器，kext 只校验边界 ⇒ **裸 sel 25 手工流永不执行，停止解 id=2/id=4 布局**。③ **★ 瓶颈解决**：`metal_fuzz.swift` 证实 argument buffer `.pointer` 槽即**裸 GPU VA**（`encodedLength=8`，偏移 0）。用合法编码器生成流 + 提交前改写那 8 字节 ⇒ **`argbuf_gva` P2 判决 256/256 读到另一 buffer、hitA=0、status=4、recDelta=0**，**干净任意 GVA GPU 读原语成立**，无需新命令 ID/entitlement/KRW。④ **★ 新性质**：`gva_reach` 证明未映射地址**读 0 且不 fault**、事后对照全好 ⇒ **非破坏性 GPU 侧映射探针**，填补 S20 记录的观测缺口。⑤ **纠正误判**：`xowner_arg` 的 `foreignHits=184320` **不是跨属主**——24 连接同进程同 device、GVA 同连续 arena，属同属主正常访问。⑥ **仍未闭合**：裸固定 GVA 驻留（`sel 11`/`sel 52` 在 G18P 全拒，四条路径 bestHit=0），窗口测量卡在驻留而非读原语；真跨属主需独立进程。详见 [SPTM_SESSION21_ARGBUF_GVA_BOTTLENECK_RESOLVED_2026-12-29.zh-CN.md](SPTM_SESSION21_ARGBUF_GVA_BOTTLENECK_RESOLVED_2026-12-29.zh-CN.md)。
（消除两大测量污染，建立可信阴性；修正 S18 对 id=2 的错误断言）**：① 审计发现**全项目零 `sel 11` 调用**且裸 GVA 读绕过 Metal 驻留追踪 ⇒ 此前 `hits=0/64` 属**不可信阴性**（驱逐/fault 污染无法排除）。② **解法用性质而非载体**：普通 Metal buffer + 真实 Metal 提交保持驻留、N 队列 SignalEvent 干净施压。**实测 40/40 有效基线、1280 次零失败提交、zeroReads=0、双向零串台、recDelta=0 ⇒ 可信阴性，假阴性嫌疑排除**。③ 固化纪律：**每轮前置基线校验 + 丢弃无效轮**，污染分离统计。④ 裸 backing 60/60 完好，但**CPU backing 不被驱逐清零，故 GPU 侧隔离仍未测**。⑤ **`sel 11` 非 G18P purgeable 接口**（300 组 ABI 穷举否定），但不阻塞目标。⑥ **修正 S18**：id=2 的 handle **不在 cmd+8**（照抄 SignalEvent 布局导致无效句柄阻塞 10.76s），换 cmd+12 即快返回；但 `wait_clean` 反证**阈值 -1 仅 8µs、步进 40 次无双峰** ⇒ 该布局不产生等待语义，**真实 threshold 字段仍未解出**，不得当作移植成功。⑦ **当前唯一瓶颈：缺"干净且能读内存"的 GPU 命令**。详见 [SPTM_SESSION20_TRUSTWORTHY_NEGATIVE_2026-12-29.zh-CN.md](SPTM_SESSION20_TRUSTWORTHY_NEGATIVE_2026-12-29.zh-CN.md)。
（第一性原理重审 —— 修正 Session 18 的机械结论，并发现 Session 16 取证位置有误）**：① **占槽与干净正交**：占槽源于队列/描述符创建+`pool_alloc`，干净源于命令内容合法；A15 事件等待的价值是"完成条件用户态可控"而非 65540 这个数字，载体可替换。② **★ 发现 Session 16 查错函数**：ctx 由**提交 prepare 链**（`0x84cc1f8`/`0x8583430`/`0x858ef00`，写 `+0x154`）分配，而 `AGXBlockFence`（`0x84eabd8`/`0x84ead00`）只**消费** ctx；Session 16 查 fence 得出"SignalEvent 不占槽"取证位置有误。③ **ctx 是队列级资源**，type 取自队列创建配置（`[obj+0x810]+0x18` → `queue+0x984`），与命令内容无关。④ **真机：512 队列 × 干净 SignalEvent 全部成功、零重启**（B 64/64、C 64/64、D 512/512），是可复用的干净批量提交原语；但**按自设否证判据（池耗尽 `pool+0x1c=1`/返回 -1）占槽仍未证明**，36 组队列类型扫描亦无信号。⑤ 缺口：无 KRW 无法直读 `queue+0x154`，需先静态查清 `sel 6` 配置字段。详见 [SPTM_SESSION19_FIRST_PRINCIPLES_QUEUE_CTX_2026-12-29.zh-CN.md](SPTM_SESSION19_FIRST_PRINCIPLES_QUEUE_CTX_2026-12-29.zh-CN.md)。
（公开"干净占槽"配方移植 T8150 实测 —— 判定不可移植）**：① 情报发现 A15 上用**事件等待 `65540` + 步进阈值 + 即时信号**做到 23,320 次零重启，本轮移植到 Air 独立验证。② **实测 G18P 只接受内核命令 id 2/3/4**，`65540` 一律 `o0=10`，且**八种 command_size 全拒**（排除长度写错）；id=3 是 SignalEvent，**id=2 恒阻塞 ~10.756s 固定超时**（即使 15ms 后即推事件到 T 也不返回）⇒ 非阈值等待。③ **结论：配方不可移植，Session 17 的"占槽 vs 干净"互斥在 T8150 依然成立**；本轮所有 delta=0 均发生在命令被拒或探针超时前提下，**不构成干净占槽成功**。④ 两处实现修正：事件句柄须读 `MTLSharedEvent+8`（`sel 28` 本机不支持）；**`sel 25` 在 T8150 同步阻塞**，"提交后再信号"必自死锁，须预置并发信号器。详见 [SPTM_SESSION18_T8150_PORT_OF_CLEAN_POOL_RECIPE_2026-12-29.zh-CN.md](SPTM_SESSION18_T8150_PORT_OF_CLEAN_POOL_RECIPE_2026-12-29.zh-CN.md)。
（AGX external method 表完整解出 —— "干净占槽"被私有 entitlement 封死，判决性负面结果）**：① 定位 `getExternalMethodForSelector`(`0x8508a54`)，**完整解出 selector 256–274 分发表**（表基址 `0x7f24938`，步长 0x30，handler 在项内 +8 且带 PAC 签名）。② Session 16 的独立占槽函数 `0x856fb94` 归属链闭合：**PerfCtrSampler vt+0xb0 → AGXAccelerator vt+0x938 遍历 `accel+0x3a0` sampler 链表 → sel 265 挂 sampler**，全程不下发渲染命令，确实是"干净占槽"。③ **但 sel 265 需 `com.apple.private.agx.performance-spi` 私有权限**，普通开发者签名不可得；**所有能到达占槽的 method（261/265/266/269/271/272/274）无一例外被同一权限封闭**，无门控的 256–260/262 经调用图分析确认不可达占槽，267/268 是 unsupported 桩。④ 新增可复用工具 `tools/reach.py`（带间接 vtable 边的可达性分析，245 个 vptr 基址，已用 sel 265 交叉验证）。⑤ **核心矛盾钉死：目前已知路径上"占槽"与"干净"互斥**。详见 [SPTM_SESSION17_EXTERNAL_METHOD_TABLE_AND_ENTITLEMENT_WALL_2026-12-29.zh-CN.md](SPTM_SESSION17_EXTERNAL_METHOD_TABLE_AND_ENTITLEMENT_WALL_2026-12-29.zh-CN.md)。
> - **2026-12-29 第十六轮（用户态 fault oracle + 干净执行原语 + AGXChannel 独立占槽路径）**：① **`recoveryCount` 用户态 GPU fault oracle 打通**（`AGXAcceleratorG18P` 的 `PerformanceStatistics` 可读，取前后差值判决重启，**不依赖 idevicesyslog**，网络配对下可用）；据此推翻 v15 的 `fault=0` 假阴性——精确 ridfix 后仍每次 fault，Metal 块重放维持否定。② **裸连接干净可执行 GPU 原语确认**：type 1 SignalEvent **63/63 signaled、零 GPU 重启**，成功由 `MTLSharedEvent.signaledValue` 直接观测；但反汇编确认 `AGXBlockFence::prepare` **不调 `pool_alloc`**，故它**不占 context 槽**，不能当干净占槽用。③ **★ 定位 `AGXChannel` 独立占槽函数 `0x856fb94`**：仅检查 `obj+0x4c==-1` 即调 `pool_alloc`，**完全不读命令块**，是"占槽但不执行脏命令"的正解方向，待找用户态入口。④ `unmap_race` A/B/C 真机：`sel 9` 仅 0.07ms 返回 → **unmap 入队延迟提交**，并发窗口须对齐 commitUnmaps 而非 sel9 返回。详见 [SPTM_SESSION16_CLEAN_PRIMITIVE_AND_CHANNEL_ALLOC_2026-12-29.zh-CN.md](SPTM_SESSION16_CLEAN_PRIMITIVE_AND_CHANNEL_ALLOC_2026-12-29.zh-CN.md)。
> - **2026-12-29 第十五轮（★ GMMU 失效点全枚举：偷槽路径零 GMMU 失效）**：全枚举 SPTM `__TEXT` 中 **7 个** GMMU 私有失效点并归属 endpoint，**`ep11 REMOVE_CTX_ID` 与 `ep10 SET_CTX_ID` 命中数均为 0**。配合"`SET_CTX_ID` 描述符无权限位（权限在 SAPT）"与"`perform_gmmu_tlbi_if_needed` 存在即证明 TLB 命中不重验 SAPT"，判定 stale GMMU 翻译是**权限绕过面**而非单纯数据泄露。另发现 `+0x198` 条件门（unmap/revoke 路径的失效也是有条件执行）。真机侧：`steal_verify` 证实偷槽转移 **ctx ID 而非页表根**（CPU 侧不共享）；`tlb_oracle` **否定** fault 计数当 oracle；Metal AGXCL 块**无法纯内存拷贝重放**（rid 表耦合），但内核提交层已打通（最小 shB → `status=0`）。详见 [SPTM_SESSION15_GMMU_INVALIDATION_MAP_2026-12-29.zh-CN.md](SPTM_SESSION15_GMMU_INVALIDATION_MAP_2026-12-29.zh-CN.md)。
> - **2026-12-29 第十四轮（纯离线：偷槽生命周期与 GMMU 指令编码核查）**：核实 UAT 24B dispatch 表与 ep9/ep10/ep11 映射；`SET_CTX_ID` 只接受 ctx<64 且要求对象 `context_id==0xffff`；`REMOVE_CTX_ID` 在 24A437 门控字节 `[0x...09c319]` bit0=1 下**跳过 refcount 检查**；解出私有 GMMU sysop 的 `Rt` 在 bits[4:0]、参数为**物理页帧号不含 ASID**（推翻"ctx=0xffff 刷错 ASID"假设）；`sptm_retype` 发完只有 `dsb oshnxs` 无完成轮询；retype 白名单仅 `XNU_DEFAULT`(11) 可多向转换。**§7 已回填 Session 15 的修正**（DT 键"读不到"是沙盒过滤，不能推断 SPTM 没读到）。详见 [SPTM_OFFLINE_SESSION14_STEAL_LIFECYCLE_2026-12-29.zh-CN.md](SPTM_OFFLINE_SESSION14_STEAL_LIFECYCLE_2026-12-29.zh-CN.md)。
> - **2026-12-29 第十三轮（O1：64/64 偷槽真机成立）**：64 个独立裸连接各提交一次**未修改**官方 `compA`，70ms 串行间隔，得到精确 **64 次 `GPURestartSignaled`**（1.7–5ms），证明前 63 个 GART fault 后 refcount 归零、第 64 个走偷槽分支。**全程纯用户态、无 KRW、无 panic**。详见 [SPTM_ONDEVICE_SESSION13_2026-12-29.zh-CN.md](SPTM_ONDEVICE_SESSION13_2026-12-29.zh-CN.md)。
> - **2026-12-28 离线交接文档（恢复会话最新交接）**：汇总 Session 8–12 阶段结论、裸连接进入硬件 ring 与触发 `pool_alloc` 的现状、硬约束与下一步受控偷槽计划。详见 [HANDOFF_FOR_RESUMED_SESSION_2026-12-28.md](HANDOFF_FOR_RESUMED_SESSION_2026-12-28.md)。
> - **2026-12-28 离线分析 T2（Context-Pool 偷槽路径可达性与不重提交 oracle）**：离线反汇编分析 64 连接裸 compA 是否走到 `pool_alloc` 慢路径偷槽、异常/未完成命令是否使池 refcount 归零，并设计绝不重提交受害 GART 的用户态可观测判定 oracle。详见 [ANALYSIS_STEAL_ORACLE_2026-12-28.md](ANALYSIS_STEAL_ORACLE_2026-12-28.md)。
> - **2026-12-28 离线分析 T1（自包含 0x10000 / subtype-3 AGXCL 命令块）**：从 kernelcache 反汇编还原裸 IOGPU 连接自包含 AGXCL 命令块格式、VA 描述符与位掩码布局，配套离线校验/修补脚本（`research/sptm_offline_re_2026-12-27/agxcl_block.py`）。详见 [ANALYSIS_AGXCL_SELF_CONTAINED_2026-12-28.md](ANALYSIS_AGXCL_SELF_CONTAINED_2026-12-28.md)。
> - **2026-12-28 第十二轮（64 连接受控偷槽 PoC + stale TLB 物理判据写尝试）**：64 个全新 `IOServiceOpen(type=1)` 连接各提交一次（`status0=64`、无 panic）；随后在 Metal 自身连接上 `sel 8/9` 并在同一 Metal GART 队列对 4 个旧 VA 页打独立魔数（`0xd0010001..0xd0040004`），物理回读 `hits=0 0 0 0`，**未命中**。`status=0`/`kr=0`/`rid=1`/同 VA 复用均不算证据；偷槽是否发生仍待可观测判据（**已由第十三轮 O1 解决**）。详见 [SPTM_ONDEVICE_SESSION12_2026-12-28.zh-CN.md](SPTM_ONDEVICE_SESSION12_2026-12-28.zh-CN.md)。
> - **2026-12-28 第十一轮（`queue+0x548` 命令可控实证、跨连接 GART 隔离验证与子 GART 门控排除）**：opcode `9` 内核命令可设置 `queue+0x548`；子 GART 门控默认关闭；跨连接 GART 隔离已验证。详见 [SPTM_ONDEVICE_SESSION11_2026-12-28.zh-CN.md](SPTM_ONDEVICE_SESSION11_2026-12-28.zh-CN.md)。
> - **2026-12-28 第十轮（GART 粒度闭环、子 GART 多路复用模型与 64 连接红线冲突分析）**：每次 `IOServiceOpen` 对应新 `IOGPUDevice` 与新 GART，梳理子 GART（types 1/3/7）多路复用模型与 64-GART 偷槽/连接数约束。详见 [SPTM_OFFLINE_RE_SESSION10_2026-12-28.zh-CN.md](SPTM_OFFLINE_RE_SESSION10_2026-12-28.zh-CN.md)。
> - **2026-12-28 第九轮（type 0 segment 通道打通 + Metal 命令流拦截重放 oracle）**：打通外层类型 0 segment 路径（`0xa0ae008` type 0 → `queue->vt+0xa8` → `0x84fc080` 命令处理，`status=0x100` 指纹验证），并实现 Metal 命令流拦截与 `sel 25` 重放执行 GPU 命令。详见 [SPTM_ONDEVICE_SESSION9_2026-12-28.zh-CN.md](SPTM_ONDEVICE_SESSION9_2026-12-28.zh-CN.md)。
> - **2026-12-28 第八轮（`sel 25` 执行手搓命令流实证 + KRW MTE 边界确认）**：纯用户态黑盒 oracle 证明 `sel 25` 确实解析并执行写入 shmem 的 `SignalEvent` 命令流（event=42），并确认真机 KRW oracle 的 MTE tag 边界限制。详见 [SPTM_ONDEVICE_SESSION8_2026-12-28.zh-CN.md](SPTM_ONDEVICE_SESSION8_2026-12-28.zh-CN.md)。
> - **2026-12-28 追加（第四轮离线）**：Context Pool 初始化（`AGXAccelerator::start` 内 `0x84db524..`）与 `free_stack` 回收模型完整闭环：`N` 来自 `vt+0x780`、`min_limit=1`、`free_stack` 初值压入 `63..1`（`free_top=62`）、`ctx=0` 归默认 GART（`owner[0]`、`refcount[0]=1`、调 `vt+0x128(...,0)`）；`pool_release` 及内联副本均不写 `free_stack`，运行期唯一入栈点 `0x856557c` 在 GART teardown 中。详见 [SPTM_OFFLINE_RE_SESSION4_2026-12-28.zh-CN.md](SPTM_OFFLINE_RE_SESSION4_2026-12-28.zh-CN.md)。另：kernelcache/sptm.bin 已备份到本地 `~/Research/ADAM-SPTM-2026-12-27/binaries/`（SHA256 `55e83b2d...` 验证一致）。
> - **2026-12-28 第七轮离线（官方段循环字节级核验与池布局不变量）**：字节级核验官方 segment 循环与 pool oracle 布局及不变量。详见 [SPTM_OFFLINE_RE_SESSION7_2026-12-28.zh-CN.md](SPTM_OFFLINE_RE_SESSION7_2026-12-28.zh-CN.md)。
> - **2026-12-28 第六轮离线（`rec` 布局与 shmem ABI 闭环）**：从用户态 `IOGPU.framework` 还原 64B `rec` 官方布局（`+0`/`+4` 为 segment list 与 kernel command shmem 的 `shmemID`，`+0x20` 非 0 触发额外资源组调用）；真机历史日志与内核 `0xa09a1e4` 交叉证实 `sel 12`（`sIn={1,0x10000}`）直接返回用户态可读写映射指针（`out+0`）与 namespace ID（`out+0xc`，即 `sel 25` 查表所用 ID），并还原了段头格式。详见 [SPTM_OFFLINE_RE_SESSION6_2026-12-28.zh-CN.md](SPTM_OFFLINE_RE_SESSION6_2026-12-28.zh-CN.md)。
> - **2026-12-28 第五轮离线（重要修正 `sel 25` 结论）**：`sel 25` 并非只能走 `AGXBlockFence`——`queue->vt+0x118` 尾跳父类 `0xa0ae008` 后会解析 `rec+0/rec+4` 资源中的命令段，在满足条件时走到 `desc->vt+0x90`（命令描述符 prepare disc `0xbed3`）与 `pool_alloc`；Stage 2F 72/72 `status=0` 是因为 `id=1` 资源未提供有效命令段，在循环前检查即退出。详见 [SPTM_OFFLINE_RE_SESSION5_2026-12-28.zh-CN.md](SPTM_OFFLINE_RE_SESSION5_2026-12-28.zh-CN.md)。
> **最新离线更新（20:35 追加，见 `docs/SPTM_OFFLINE_RE_SESSION3_2026-12-27.zh-CN.md`）**：
> - 已离线闭环证实 **`sel 25`（`clientType=1`）分配的是 `AGXBlockFence`（meta `0xb901fc0`、实例 vptr `0x7f23458`、prepare `0x84e9ac4`），全程不调用 `pool_alloc`**；四个 accelerator 家族的 `vt+0x5c0` 相同。因此 `sel 25 status=0`（含 Stage 2F 72/72）**不代表占了 context pool 槽或发生偷槽**。
> - `pool_release` 反汇编复核：只减 `refcount` 并在满标志下通知/释放 GART，**不写 `free_stack`**；下文 2.4 节关于 `pool_release` 回收进 `free_stack` 的旧描述作废。
> - `pool+0x28` 是带 generation 位域的句柄数组，不是裸 ctx 数组；`0x856557c` 会把 `owner[ctx]` 清零并 `m_contextID=-1`。

## 0. 一句话现状

- **无 SPTM bypass 的路线（借权 / RemoteCall）已到达天花板**：KRW、`/var/jb` 写入、RemoteCall 进 root daemon 执行平台二进制均打通；但 RO zone（`ucred` / `proc_ro` / MAC `label`）不可写，`hook..execve` 内核沙盒钩子拒绝非 `launchd` 父进程拉起未登记二进制（开发证书重签也照样 `SIGKILL(9)`）。完整越狱（Sileo + 原生 dylib）仍必须破 **SPTM / UAT 或代码签名链**。
- **SPTM 主方向转向 UAT / GMMU TLBI 失效竞态与上下文池（Path B）**：
  - 用户态到 SPTM UAT 的静态链路已逆向闭环；真机打通 `clientType=1` 裸连接的队列/资源/通知队列绑定与 `sel 25` 提交（`status=0`）。
  - **【2026-12-29 更新】偷槽已由 O1 真机证实 64/64 发生**（第十三轮，纯用户态、无 KRW）：64 个独立裸连接各提交一次未修改官方 `compA`，得到精确 64 次 `GPURestartSignaled`。
  - **【2026-12-29 更新】机制依据已闭合**：偷槽走的 `ep11 REMOVE_CTX_ID` / `ep10 SET_CTX_ID` **零 GMMU TLB 失效**（第十五轮全枚举 7 个失效点，两者命中 0）；victim 页未被 unmap → ep9 按-PA 失效不触发 → stale GMMU 翻译无人失效。且 `perform_gmmu_tlbi_if_needed` 的存在证明 **TLB 命中不重验 SAPT** → 这是**权限绕过面**。
  - **【2026-12-29 更新】已否定**：Metal AGXCL 块纯内存拷贝重放（rid 表耦合 Metal 私有资源）；fault 计数当映射状态 oracle（连已映射 VA 也 fault）；偷槽后 CPU 侧共享物理页（页表根仍 per-connection）。
  - `sel 9` 删资源后旧 VA 仍可读已被证实是**驱动缓存池复用**而非 stale TLB。
  - 早期直接 Metal unmap / evict 压测批次与离线候选 A/B 在当前模型下均未观察到 stale hit。
  - **剩余唯一缺口**：需要一个能在裸连接上真正执行的 GPU 访问来观测 stale 翻译；首选换观测面直接打 unmap 与 remove 的并发窗口（对应 27.2b3 补丁位置）。

---

## 1. 仓库内文档地图

### 1.1 主报告（`docs/`）
| 文档 | 内容 |
| --- | --- |
| `PROGRESS_A19_IOS27.md` / `.zh-CN.md` | A19 / iOS 27.0 借权、沙盒逃逸与 RemoteCall 总进展（无 SPTM bypass 部分） |
| `EXECVE_HOOK_FINDINGS_2026-12-27.md` / `.zh-CN.md` | Sandbox `hook..execve` 门禁（`only launchd is allowed to spawn untrusted binaries`）与 RO zone 写 panic 证据 |
| `SPTM_COMMAND_SUBMIT_2026-12-27.md` / `.zh-CN.md` | iOS `clientType=1` 命令提交链（`sel 6 → 14 → 24 → 12 → 25`）、上下文池 `refcount`/`full_flag` 静态结论 |
| `SPTM_PATH_B_SESSION2_2026-12-27.zh-CN.md` | Path B 第二轮真机结果：`sel 25` 70/70 `status=0`、`sel 9` 缓存池证伪、`steal_gart` Stage 2a–2f 汇总 |
| `SPTM_ONDEVICE_SESSION13_2026-12-29.zh-CN.md` | **O1：64/64 偷槽真机成立**（64 次 `GPURestartSignaled` 归因，纯用户态无 KRW）；§4 回填 Session 15 判决 |
| `SPTM_OFFLINE_SESSION14_STEAL_LIFECYCLE_2026-12-29.zh-CN.md` | 偷槽生命周期精确反汇编：`SET/REMOVE_CTX_ID` 语义、门控字节跳过 refcount 检查、私有 GMMU sysop 编码（`Rt` 在 bits[4:0]、参数为 PA 不含 ASID）、retype 白名单；§7 回填 Session 15 修正 |
| `SPTM_SESSION15_GMMU_INVALIDATION_MAP_2026-12-29.zh-CN.md` | **★ 判决性：GMMU 失效点全枚举（7 个）+ 偷槽路径零 GMMU 失效**；第一性原理定性 stale TLB 为权限绕过面；`+0x198` 条件门；v4→v14 与两条否定结论 |
| `SPTM_SESSION16_CLEAN_PRIMITIVE_AND_CHANNEL_ALLOC_2026-12-29.zh-CN.md` | **用户态 `recoveryCount` fault oracle**；type 1 SignalEvent 干净执行原语（63/63，零重启，但不占槽）；**`AGXChannel` 独立占槽 `0x856fb94`**；unmap 入队延迟；v15 假阴性修正 |
| `SPTM_SESSION17_EXTERNAL_METHOD_TABLE_AND_ENTITLEMENT_WALL_2026-12-29.zh-CN.md` | **AGX external method 表（sel 256–274）完整解出**；干净占槽入口 = sel 265 但被 `com.apple.private.agx.performance-spi` 封死；全部占槽 method 同一权限门；`tools/reach.py` 可达性分析工具；"占槽"与"干净"互斥判决 |\n
| `SPTM_SESSION18_T8150_PORT_OF_CLEAN_POOL_RECIPE_2026-12-29.zh-CN.md` | **G18P 内核命令 ID 白名单实测（仅 2/3/4）**；A15 的 65540 阈值等待配方**不可移植**；`sel 25` 同步阻塞特性；事件句柄取 `MTLSharedEvent+8`；占槽/干净互斥仍成立 |\n### 1.2 离线逆向与并行线报告（`docs/research-reports/`）
| `SPTM_SESSION19_FIRST_PRINCIPLES_QUEUE_CTX_2026-12-29.zh-CN.md` | **占槽/干净正交**；修正 S18 机械结论；**S16 取证位置有误（fence 消费 vs 提交分配）**；ctx 为队列级；512 队列干净批量提交原语；池耗尽判据 `pool+0x1c`；占槽仍未证明 |\n| 文件 | 关键结论 |
| `SPTM_SESSION20_TRUSTWORTHY_NEGATIVE_2026-12-29.zh-CN.md` | **可信阴性建立**（40/40 基线、zeroReads=0、1280 干净提交）；驻留/fault 双污染消除法；基线校验纪律；`sel 11` 非 G18P 接口；**修正 S18 对 id=2 的断言**；瓶颈=缺干净读内存命令 |\n| --- | --- |
| `SPTM_SESSION21_ARGBUF_GVA_BOTTLENECK_RESOLVED_2026-12-29.zh-CN.md` | **★ 干净任意 GVA GPU 读原语**（argument buffer `.pointer` 槽=裸 GPU VA，P2 256/256、零 fault）；**非破坏性 GPU 侧映射探针**（未映射读 0 不 fault）；外部终审停止解命令 ID；纠正 xowner 跨属主误标；驻留仍未打通 |\n| `A1_T8150_SPTM_ENDPOINTS.zh-CN.md` | T8150 `sptm.bin` 逐指令核对：UAT 14 端点表、G 结构、H 交接页布局与**本机独有门控修正**（见 §2.3） |
| `A2_AGX_IOUAT_ABI.zh-CN.md` | `iommu_ioctl` 虚表、`0xbee0–0xbee7` 命令归属、AGX 调用链与 T8150 专用 `prepareFWUnmap` 3GB VA 窗口 |
| `B_DATA_ONLY_AND_SPTM_BYPASS_AUDIT.zh-CN.md` | 非 SPTM data-only 路径审计：哪些能纯文件达成，哪些绕不开 SPTM/AMFI；`SemiJB27` 核查结论 |
| `M9_MTE_PROCWALK_ROOTCAUSE.md` | `allproc` 遍历触发 MTE tag check panic 的真正根因（`cleanRead` 太慢导致链表节点释放重分配）与安全遍历规则 |
| `COORD_BOARD_ARCHIVE_2026-12-27.md` | 多会话并行协调板完整存档（含各线实时纠错记录，避免重复踩坑） |

### 1.3 代码与证据目录
- `research/sptm_probes_2026-12-29/`：**Session 13–15 探针归档**（`sc_fullflat` / `steal_verify` / `tlb_oracle` / `dt_keys2` / `signal_steal` / `gpu_stats` / `unmap_race`；`pool_o1` 见 `sptm_probes_2026-12-28/`）+ `HANDOFF.md`（含已否定路线与剩余缺口）；证据在 `docs/evidence/2026-12-29/`。
- `research/sptm_context_pool_2026-12-27/`：Path B / `stale_tlb_oracle` / `poc53` / `steal_gart` Stage 2 源码与真机日志。
- `research/sptm_offline_candidates/`：候选 A（区分 stale hit 与 VA 复用假阳性）与候选 B（context rebind 对照）离线 Metal 探针模块及 Mac 基线说明。
- `research/stage1_uat_env/`：`UATEnvProbe` 与 `MetalLoadGen`（已在 `com.example.devprobe` 槽位真机跑通，15ms 退出码 0；证明沙盒内 `IOServiceOpen(IOGPU, clientType=1)` `kr=0`，sel 2/3/4/5 均可达，但 IOKit 过滤了 DT `sgx` 属性）。
- `research/early_uat_unmap_evict/` + `docs/evidence/2026-12-27/sptm_early_uat/`：14:30–15:30 早期 unmap / evict / rebind / V3 / raw-SEL 探针源码与 35 份真机日志（当前测试形态下 stale hit 均为 0，部分日志 `signal 15` 为外部主动终止）。
- `docs/cyanide-port/`：Cyanide 2.0 移植到 `iPhone18,4/24A437` 的脚本、M9 根因报告、3 份代表性 panic 日志与 12:15 无 bulk 自检通过日志。
- `patches/2026-12-27/`：
  - `terminus-air_unstaged_devprobe_and_rc.patch`：worktree `/private/tmp/terminus-air` 中尚未提交的 `jb_probe.m` / `duo_milestone.m` 改动（`--rc-dp-small`、AMFI gate 探针、DevProbe spawn 矩阵等）。
  - `cyanide-terminus_local_pbxproj.patch`：Cyanide 本地工程文件改动（bundle id、去 appex 嵌入），刻意保留在源码仓库外，单独归档。

---

## 2. 关键技术事实（已核实，供后续接手直接使用）

### 2.1 KRW 与 RemoteCall（24A437 已验证）
- `allproc` 未 slide 静态 VA：`0xfffffe000b7f8840`（XPF 独立交叉验证一致）。`proc_le_next=0x0`、`le_prev=0x8`、`pid=0x60`(低 32 位)、`p_name=0x56d`、`proc_pid_hash_link=0x78`（**不是** iPhone19,x 的 `0xa0`）。
- 线程偏移与 Cyanide H18 分支一致（21 项全对：`t_tro=0x420`、`ast=0x43c`、`mach_exc` `0x3c0/0x3c4/0x3c8`、`task_exc_guard=0x614` 等）。
- 借权 `dtdeviceinfod`（uid=0）执行 `/sbin/mount` 成功；`DevProbe` 正式开发签名从 `dtdeviceinfod` spawn `rc=0` 但被沙盒 `execve` hook 杀（`SIGKILL`）。下一步若走此路需从 `launchd`（pid=1）发起（但 launchd RemoteCall 有看门狗风险，Blu3Jay74 的“非主线程异常端口劫持 + data-only”思路尚未公开代码）。

### 2.2 MTE 与 ANE sealed read 铁律
- 24A437 不支持 socket carrier（仅 `24B156` 实现）；未开持久 bulk 时唯一读路径是 ANE `cleanRead`（单 qword 约 5.4–14 秒）。
- 指针 bits 59:56 会作为 `aned` CPU load 的 MTE tag；`xpaci` 剥 tag 救不了跨 granule 读取。遍历链表必须先验 `(uint32_t)pid <= 65536` 再读 `p_name`，`p_name` 按 `0x568/0x570` 对齐读。
- `-TerminusNoBulk` 在 Cyanide 中须配合显式 CLI 参数启动；iOS 会后台预热 App，手动点 GUI 或 `devicectl` 参数解析（须加 `--` 或改 plist）都踩过坑。

### 2.3 UAT / SPTM 在本机（T8150 24A437）的硬事实与纠错
- UAT 处于启用且 Private Mode（DT `agx-address-space-mgmt-mode=1`、`issue-gmmu-tlbis-at-retype=1`；缺 `gfx-handoff-base` 属 iBoot 运行期注入）。
- **A1 逆向对社区报告的重要修正**：本机 `sptm.bin` 存在静态恒为 1 的字节 `0xfffffff02709c319`（全二进制无写 0 路径），控制 H 交接握手门控：
  - `ep6 PREPARE_FW_UNMAP_BEGIN` 入口直接 `return 0`（空操作）。
  - **`ep7 PREPARE_FW_UNMAP_CONTINUE` 单独调用会因入口 `tbnz` 直接触发 `uat.c:2626` panic**。
  - `ep9` 跳过 phase 3 的 H flush 槽握手（因此外部报告里的 `uat.c:3460` Oracle 在 gate=1 时不可达），但 `unmap` 内**仍额外发射私有 GMMU 物理地址失效指令 `0x20132b` / `0x201401`**（仅 `dsb` 不等 GPU 完成，且 `context_id==0xffff` 时只跳过 CPU TLBI 不跳过这条私有指令）。
  - `ep11 REMOVE_CTX_ID` 跳过 `flush_state != 0`（3623）与 `active_ctx_id`（3705）检查。上下文池偷槽走 `registerContextID(-1)` → PPL ioctl `0xbee1` → ep11，把受害 GART `context_id` 置 `0xffff` 且保留 PTE。
- **T8150 `prepareFWUnmap` 特殊 VA 窗口是 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]`（3GB）**，绝不可套 A15 的 `0xFFFFFFA0...` 常量。
- **IOUAT 32 槽延迟批队列**：`IOUAT::unmap` 只入队（`this+0x40`，count 在 `+0x540`），满 32 或 `commitUnmaps` 才真正发 ep8/ep9。ep10/ep11 在同一把锁内先 `commitUnmaps` 再发 SPTM。

### 2.4 iOS `clientType=1` Table A ABI（真机验证过的坑与配方）
- 分发器校验结构：`Table A` 每项 24B `{fn, sInCnt, stInSz, sOutCnt, stOutSz}`，`structureOutput` 调用 `sOutCnt` 必须为 **0**，`stOutSz` 必须精确匹配（如 `sel 6` 建队列 `stInSz=0x410, stOutSz=16`）。`0xe00002c2` 多为这一层校验拒绝，未进 handler。
- iOS 选择子表与 macOS `IOGPU.framework` 表**完全不同**（Mac 上 sel 7 建队 / sel 9 建资源不能搬到 iOS）。iOS 实测：`sel 6` 建队、`sel 7` 删队、`sel 8` 建资源（`stInSz=0x68`，长度在 `+0x48`；`stOut+0` 是 GPU VA、`+8` CPU 地址、`+0x24` rid，插 `+0x10` 命名空间）、`sel 9` 删资源。
- `sel 25` 提交可用配方（70/70 `status=0`）：`sel 6` → `sel 14`（`sIn={0x100,0x28}` 建 nq）→ `sel 24`（`{qid,nqId}` 绑定，写 `queue+0x428`）→ `sel 12`（`sIn={1,0x10000}`，rid 在 `stOut+0xc`，插 `+0x78` 命名空间）→ `sel 25`（`sIn={qid,0,1,0x40}`，64B 记录 `u32[0]=u32[1]=rid`，`sOutCnt=1` 标量返回 status）。
- `sel 25` 的下游链：队列 `vt+0x118`（`0xa0ae008` 资源查找）→ worker `0xa0ab3b4` → 描述符分配 → `desc vt+0x90`（prepare，典型 `0x84cc1f8`，`0x84cc450` 调 `pool_alloc` `0x8507d38`）。
- `pool_release`（`0x85080c4`）**仅当 `pool->full_flag(+0x1c)==1` 时**才把 refcount=0 的槽回收进 `free_stack`，否则 GART 保留 `m_contextID` 且 `refcount=0`——这正是池满偷取分支选目标的稳态来源。

---

## 3. 已排除 / 已证伪的方向（不要重走）
1. **直接写 `ucred` / `proc_ro` / `label` 提权**：RO zone / SPTM 页表只读，EL1 写必 panic（Data Abort permission fault）。A2 `zalloc_ro_mut`/`sprr_pperm_el1` 路径也被 XNU 27.0 源码排除（`pmap_ro_zone_prepare_write` 为空）。
2. **Development 证书重签 / `/var/jb` 路径绕过 exec**：均拦在 Sandbox `hook..execve`（仅允许 launchd spawn 非 trustcache 二进制）。
3. **公开 SPTM PoC 误认**：`asuka4scape` 系列只是 TTBR0 用户态只读页 PTE 竞争；`Cinder27` 是 diff/测试工具箱非可用 PoC；`leinn32`/`SlGJNF`/`IvanIVGrozny` 对 27.2b3 补丁的分析本身有寄存器误标（`S3_3_C4_C2_1` 实为 DAIF）和 selector 归属误判（AGXDeviceUserClient vs AGXArmFirmwareASC），引用前须核对本报告与 A1。
4. **`sel 9` 删资源后旧 VA 可读**：已被 B0 复用同 rid 同 VA 实验证伪为缓存池复用。
5. **66 个多实例 `MTLDevice` 提交原生 compute CB 占池**：`Stage 2A` 首个实例 CB 提交即用户态 `SIGSEGV`（`AGXMetalG18P` 崩，非内核 panic），该用法已放弃。
6. **直接在 `context_id=0xffff` 的老 GART 上重提交**：会重新触发 `pool_alloc` 把 `m_contextID` 改回有效 ctx，破坏偷槽状态。Stage 2F 末尾的 resubmit 犯过这个错，后续验证偷槽后**禁止对受害 GART 重提交**。

---

## 4. 下一步优先待办（接手顺序建议）
1. **离线核实 `sel 25` `status=0` 路径**：确认最小 64B CB 记录是否真走到 `0x84cc1f8` prepare 并调用 `pool_alloc`（还是空 CB 早退）；核对 GART `vt+0x128` setter 槽位（候选 `0x857e9dc` / `0x857e9e8`）。同时观察 `pool->full_flag` 何时被置 1。
2. **小规模占槽/偷槽可观测验证（2~3 连接起步，勿直接猛开 64）**：找用户态可观测的指标（或 KRW 只读 `accel+0x13838` 池状态与 `GART+0x230` `m_contextID`，注意 MTE tag 与读取速度限制，最好在稳态单次读）确认偷槽发生。
3. **偷槽成功后的 unmap 触发**：对 `old_gart`（已变 `context_id=0xffff`）走 `AGXSecureGart::unmapFromThisGart`（原生支持 `m_contextID==-1`，跳过池 refcount 与 ep7，走 `IOUAT::unmap` + `commitUnmaps` 的 ep8/ep9），再用**非 Metal 资源管理器干扰**的只读 oracle 验证残留（注意 A1 指出的 `ep9` 私有 GMMU 物理失效指令，需结合 F1 异步窗口而非单靠 `ctx=0xffff`）。
4. **Cyanide 线**：PR `kolbicz/Cyanide-terminus#13`（`9ea0a6c`）已开放未合并。若要继续非 SPTM 的 SpringBoard 内存 tweak，需先修 `cleanRead` 慢导致的遍历超时（M9 规则）或在安全条件下重开持久 bulk（修 tag 传播）。

---

## 5. 本地持久备份位置（不在仓库中的大文件）
- 本机目录：`/Users/redacted/Research/ADAM-SPTM-2026-12-27/`
  - 包含 `/tmp/sptm_parallel/COORD_BOARD.md` 原版快照、`PATH_B_CLOSURE.md`、A1/A2 反汇编辅助 Python 脚本、`raw_iogpu` 用户态探针源码、外部社区仓库 README 快照与 HPI SPTM 论文 PDF（`arXiv:2510.09272`）、`retype_t8150.asm` 片段、Cyanide 其他测试脚本，以及本地 git bundle（`patches/branches/terminus-air_branches.bundle`，含 `air-24a437-profile`、`air-27-bootstrap`、`air-27-public-docs`、`air-27-amfi-probes-wip` 分支）。
- 未纳入归档的大体积原始文件仍留在 `/tmp`（未删除，但重启可能丢失）：
  - `/tmp/sptm_research/sptm.bin` / `sptm.asm`（T8150 24A437 SPTM 固件，从 IPSW 提取，可按需重提）
  - `/tmp/sptm_parallel/t8150_textexec.macho`（48MB kernelcache `__TEXT_EXEC` 切片）与 `agx_userspace/`（345MB 反汇编文本，可用脚本重新生成）
