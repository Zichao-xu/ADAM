# Session B 数据通路审计报告：不依赖 SPTM 绕过的提权、沙盒放宽与 Sileo 路线

- 目标设备环境：iPhone Air（`iPhone18,4` / T8150 / A19），iOS 27.0 build `24A437`。
- 已有原语：Terminus ANE 普通内核 KRW（可读写普通 `XNU_DEFAULT`/普通 zone/kalloc 内存；不能写 `ZC_READONLY` zone、页表、`trustcache` 等 SPTM 保护对象）。
- 审计纪律：全程未连接手机、未执行任何 `devicectl` 或真机命令；未修改 `/Users/redacted/terminus`；克隆与产物仅位于 `/tmp/sptm_parallel/B_datapath/`。
- 源码依据：
  - 本机 XNU：`/tmp/xnu27/xnu`（`xnu-12377.1.9`）。下文 XNU 引用均省略该前缀，写作相对路径 `文件:行号`。
  - SemiJB27 克隆：`/tmp/sptm_parallel/B_datapath/SemiJB27`。下文引用写作 `SemiJB:路径:行号`。
- 红线遵守：不设计直接写 `ucred` 内容；仅评估可写结构中 cred/指针替换的权限效果、PAC 约束、引用计数和稳定性。

---

## 0. 一页结论总表

| 方向 | 能否用当前普通 KRW 直接做 | 关键原因 | 结论与建议 |
|---|---|---|---|
| 写自身 `proc_ro->p_ucred` 借 launchd root cred | **否** | `proc_ro` 是 `ZC_READONLY`（`bsd/kern/kern_proc.c:227-228`）；SemiJB 自己也实测 `EFAULT` 并标为 unused（`SemiJB:Cyanide/utils/process.m:1140-1147,1152-1179`） | 放弃。不要重试写 `proc_ro` |
| 写 `p_csflags` / `p_flag` 提权 | **否（`p_csflags`）/ 无效（`p_flag`）** | `p_csflags` 在 `proc_ro`（`bsd/sys/proc_ro.h:83`）；`struct proc.p_flag` 虽在可写 `proc`，但不决定 euid、platform binary 或 TXM 授权 | 放弃用 flags 冒充 root/platform |
| 伪造 `ucred` 或改 `cr_label` 指向自造 label | **否** | `ucred` 在 `ZC_READONLY` zone 且 `kauth_cred_require` 走 `zone_require_ro`（`bsd/kern/kern_credential.c:3304,1900-1907` 调用链见 3.2）；`label` 也在 `ZC_READONLY` 且 `l_owner` 回指校验（`security/mac_label.c:40-42,145-155`） | 伪造对象/伪造 label 都会 panic |
| 替换 `fg_cred`（已打开 fd 的 fileglob） | **指针在可写区但带 PAC；不能裸写未签名值** | `fg_cred` 是 `XNU_PTRAUTH_SIGNED_PTR("fileglob.fg_cred")`（`bsd/sys/file_internal.h:184`）；`fp_glob` 也带 PAC（`file_internal.h:125`） | 仅在能合法取得“同 discriminator 的有效签名指针”时可换；否则写入后第一次读写即 PAC auth 失败/panic |
| 替换 `so_cred`（socket） | **可以裸写（无 PAC），权限面窄** | `so_cred` 无 `__ptrauth`（`bsd/sys/socketvar.h:221`）；只影响部分 `soopt_cred_check`（`bsd/kern/uipc_socket.c:4682-4701`）；create/bind/connect 的 MAC 检查用 `kauth_cred_get()`（`uipc_syscalls.c:284,382,1017`） | 对 socket sandbox 和通用 root 基本无效；还有 close 时 unref 副作用，不推荐 |
| 改 `p_fd.fd_cdir` / `fd_rdir` 做“伪 chroot/目录切换” | **可以（无 PAC），作用有限** | 内嵌于可写 `proc.p_fd`（`bsd/sys/proc_internal.h:314`），无 `__ptrauth`（`bsd/sys/filedesc.h:149-150`）；路径解析确实读它们（`bsd/vfs/vfs_lookup.c:404,480`） | 不能改变 root cred、DAC、MAC/sandbox、data vault 或 SSV；引用计数不配套，非提权主线 |
| 直接改 MAC label 的 sandbox slot | **否** | `MAC Labels` zone 为 `ZC_READONLY`（`security/mac_label.c:40-42`）；SemiJB 实测 `EFAULT`（`SemiJB:Cyanide/utils/process.m:1196-1204`） | 放弃 |
| 改自有 sandbox extension 图（`patch_sandbox_ext`） | **理论可写（对象不在 XNU 公开 RO zone 声明内，需只读确认所属分配域），未在 27.0 验证** | SemiJB 逆向结构来自 iPad Air M3 / 18.3 DEVELOPMENT，头文件自述可能不准（`SemiJB:Cyanide/research/sandbox_research.h:13-14`） | 列为第三优先级实验：先完整只读 dump，核对偏移、zone 归属和缓冲容量，再考虑 |
| RemoteCall 借特权进程文件/token 能力 | **可行路线（代码层可复用，偏移需自校准）** | 劫持目标已签名进程线程并调用其已有函数；不依赖写 `proc_ro`/`ucred`；PAC 密钥通过可写 `thread->machine.rop_pid/jop_pid` 借签（`SemiJB:Cyanide/TaskRop/Thread.m:218-238`） | **投入产出比第 1**：借 SpringBoard/特权 daemon 创建 `/var/jb`、写文件、签发 sandbox extension token |
| SpringBoard `sandbox_extension_issue_file` → 本进程 consume | **可行路线（无需本进程 sandbox label 可写）** | token 消费走正常 sandbox 用户态/内核接口；SemiJB 已有实现（`SemiJB:Cyanide/ViewController.m:159-203`） | **投入产出比第 1（与 RemoteCall 合并验证）**：优先于 `patch_sandbox_ext` |
| `/var/jb` 落盘 | **不需要绕过 `/` 根卷 SSV** | `/var` 是 `/private/var` 的符号链接，落在 data 分区；只有改 `/` 根目录项或系统文件才碰 SSV/rootfs `MNT_RDONLY`（`bsd/vfs/vfs_subr.c:1147`） | 层级 1 完全可达；层级 2 的瓶颈是维护脚本/二进制 exec，而非 `/` 只读 |
| 原生 `.dylib` tweak 注入（层级 3） | **纯 data-only 只能过一部分** | `cs_blob` 也在 RO zone（`bsd/kern/ubc_subr.c:116,4199`）；TXM 管注册/关联/AllowInvalidCode；页哈希逐页验证（`ubc_subr.c:5857` 起、`vm_fault.c:2779`） | 未签/ad-hoc tweak `.dylib` 注入平台进程仍卡 AMFI/TXM；先用 RemoteCall 调已有代码覆盖 tweak 功能子集 |

---

## 1. 任务 1：`mingzi88066/SemiJB27` 审计

### 1.1 它到底是什么：不是 Sileo 半越狱，而是“KRW + RemoteCall 的用户态注入框架”

1. README 自我定位是 SpringBoard/App 用户空间 tweak 注入（主题、UI、越狱检测绕过），明确把 **Sileo / Zebra 及需要真实 root 的完整插件** 列在“不能做”一侧（`SemiJB:README.md:25-29,39`）。
2. 官方支持 profile 只有：
   - `iPhone12,1`（`24B156`/`24C65`）、`iPhone12,3`（`24B156`）、`iPhone12,8`（`24B156`）、`iPhone19,2`（`24A446`）、`iPhone19,4`（`24A94425`/`24C65`）（`SemiJB:README.md:25-29`；`SemiJB:Cyanide/terminus/device_profiles/` 目录下对应 JSON）。
   - **没有 `iPhone18,4` / `24A437`**。`device_profiles/*.json` 保存的是 ANE exploit 的静态内核地址和 kernelcache 布局 profile，不含 `proc`/`ucred` 字段偏移，不能把 `iphone19,2-24a446.json` 当作 T8150 `24A437` 使用。
3. 激活与注入分离：
   - `matchedProfile` 严格匹配 `hw.machine` 与 `kern.osversion`（`SemiJB:Cyanide/SemiJB/SemiJBManager.m:76-97` 附近，`32` 行读 `kern.osversion`）。
   - `activateWithProgress` 在无精确 profile 时于 Terminus 初始化前失败（`SemiJB:Cyanide/SemiJB/SemiJBManager.m:120-128`）。
   - `applyInjectionWithCompletion` 本身不注入，只检查激活并调用 `settings_run_actions()`（`SemiJB:Cyanide/SemiJB/SemiJBManager.m:165-171`）。
   - **推论**：开箱不能用；但我们已经拥有 Terminus ANE KRW，可以绕开其 profile/激活包装，直接复用 `TaskRop`、偏移校准和沙盒模块。

### 1.2 “用户空间注入”的核心机制（RemoteCall + PAC 借签）

核心位于 `Cyanide/TaskRop/RemoteCall.m`、`PAC.m`、`Thread.m`：

1. 通过 `proc_find_by_name` 找目标（如 `SpringBoard`、`launchd`），读 `proc` 关联 `task`；在本进程建异常端口、创建 dummy/签名辅助线程。
2. 修改目标任务可写的 `task_exc_guard`（`task` 在 `proc_task` 普通可写 zone，见 2.1），把目标线程诱导到 `EXC_GUARD` 异常并投递到本进程异常端口，取得并劫持目标线程状态。相关生命周期管理、registry 和恢复逻辑见 `SemiJB:Cyanide/TaskRop/RemoteCall.m:770-1180`。
3. PAC 处理不依赖写 `thread_ro` 或内核代码：
   - 读取目标线程（创建时从 task 复制的）用户态 ROP/JOP 密钥缓存到 `g_RC_pacKeyA/B`（`SemiJB:Cyanide/TaskRop/RemoteCall.m:860-881`）。
   - 在**本进程创建的临时签名线程**上，通过普通 KRW 写其 `thread->machine.rop_pid` 和 `jop_pid`（位于可写 `struct thread` 内嵌 `struct machine_thread`，`thread.h:496`），调用本进程已签名的 `pacia` gadget 代码执行 `pacia x16, x17`，给目标地址用目标 task 的 key + `pc/lr` discriminator 签名（`SemiJB:Cyanide/TaskRop/Thread.m:218-238`；`PAC.m:28-38,243-267`）。
   - XNU 线程状态转换本身也使用 `thread->machine.jop_pid` 做认证/签名计算（`osfmk/arm64/status.c:768-789,1068-1088`），与上述借签机制一致。
   - 注意默认路径：cached 签名默认关闭（Round 29 注释称 recycled thread 上出现过 CODESIGNING kill），每次签名走 oneshot 临时线程并回读校验 `rop_pid/jop_pid` 写入（`SemiJB:Cyanide/TaskRop/PAC.m:308-314,470-505`）。复用时**不要默认打开 `pacSignCacheEnabled`**。
4. 派发时 `sign_state` 对 `pc/lr` 调 `remote_pac`（`SemiJB:Cyanide/TaskRop/RemoteCall.m:2160-2175`），再经 `do_remote_call_stable*` 调用目标进程里**已经映射且已签名**的函数（`dlopen`、`dlsym`、文件 API、`sandbox_extension_issue_file` 等）。
5. 失败与稳定性边界：
   - 代码中大量记录 launchd wedge、“initproc exited” panic、CODESIGNING kill、ABBA 死锁的历史日志（`PAC.m:455-460,485-495`；`RemoteCall.m:880-900,1040-1055`）。
   -  hijack SpringBoard/launchd 失败可能影响系统 UI 或触发看门狗/launchd 崩溃。必须小步、先选非关键目标（如本 App 的扩展/辅助进程或 SpringBoard 的单次短会话）验证，并确保 `task_exc_guard` 恢复与端口生命周期清理。
   - `task_exc_guard`、线程 `t_tro` 关联、PAC key 偏移在 `offsets.m` 中按 CPU 型号分支很多（如 `off_thread_t_tro`、`off_task_task_exc_guard`、`off_thread_machine_rop_pid`），A19/T8150 不能盲套。

### 1.3 写了哪些 `csflags`/`ucred`/`proc`/label 字段，与 SPTM 是否冲突

| 模块 | 实际操作 | 本机（SPTM）结果 |
|---|---|---|
| `procmgr_escalate` | 读 launchd `proc_ro + off_proc_ro_p_ucred`（`0x28`），`kwrite64` 到自身 `proc_ro->p_ucred`（`SemiJB:Cyanide/utils/process.m:1152-1179`） | **冲突，失败**。作者注释：18.4+ 实测 `EFAULT`，KRW fail-safe 跳过，已标 `UNUSED ... do not re-add`（`process.m:1140-1147`） |
| `procmgr_unsandbox` | 读 `proc_ro→ucred→cr_label`，用 `kwrite_zone_element` 清 `label + 0x10`（sandbox slot）（`process.m:1216-1239`） | **冲突，失败**。作者实测 21D61/22F76 均 `EFAULT`，因 MAC label 在只读 zone（`process.m:1196-1204`） |
| `patch_sandbox_ext` | 不改 `p_ucred`/`cr_label` 指针；改写沙盒 extension 图里的 node/extension/path 字符串和 `type_buckets[0]`（`SemiJB:Cyanide/utils/sandbox.m:26-91`） | 写的不是 `MAC Labels` 对象本身，而是其指向的 extension 对象。能否写取决于 `extension_set`/`extension_class_node`/`extension`/`data_ptr` 的实际分配 zone（XNU 公开源码不含 sandbox 扩展实现，**必须只读确认内存页/zone 属性**，不能先写试错） |
| `zero_system_file_page` | 打开 `O_RDONLY` 文件，解析 `p_fd.fd_ofiles`（`xpaci` 去 PAC）→ `fileproc` → `xpaci(fp_glob)`；改可写 mount 的 `mnt_flag` 清 `MNT_RDONLY`、写 `fg_flag |= FWRITE`、必要时加 `v_writecount`，然后 `mmap(PROT_WRITE, MAP_SHARED)` + `memset` + `msync`（`SemiJB:Cyanide/utils/file.m:91-171`） | **部分能写、但不能突破真实权限/验证**：`mount.mnt_flag`、`fileglob.fg_flag` 在普通可写对象内，可写；然而它只改了一个已 `O_RDONLY` 打开的 fileglob flag（内核写路径检查的是 `fileproc.f_flag` 还是 `fg_flag` 需注意，见 3.4），而且 vnode 的 MAC `mac_vnode_check_write`、data vault、APFS 写权限、签名/完整性监控并未被绕过。**绝对不要拿它去清零系统二进制或签名校验文件**：对根卷系统文件写会撞 SSV，对其他文件可能造成破坏或触发 AMFI/代码签名 kill。本报告只将其作为“作者确实在改普通 `proc`/`fileglob`/`mount` 内存”的证据，不建议复用其破坏性清零动作 |
| 普通 proc/vnode 辅助 | `hide_path` 改 `vnode.v_flag` 加 `VISSHADOW`（`SemiJB:Cyanide/utils/file.m:30-54`）；`kutils.m` 只读 `proc→proc_ro→ucred→cr_label` | `vnode` 与 `proc` 本体可写，但改 `v_flag`/`v_usecount` 有引用计数和 VFS 一致性风险；与 Sileo 目标无关，不建议复用 |

另外，SemiJB 的 `installer/`、`tweaks/QuickLoader.m` 生态主要是 JavaScript/脚本型 tweak 和 JS/Native bridge（`Native.callSymbol` 等），**不是标准 Sileo `.deb` + Cydia Substrate/ElleKit 原生 `.dylib` 注入框架**。

### 1.4 可复用偏移与已发现的错误

`SemiJB:Cyanide/kexploit/offsets.m`：

- `is_unsupported_new_device()` 在 iOS `27.0–27.2.1` 直接 `return false`，注释称 Terminus 覆盖 A13–A20 Pro（`offsets.m:225-231`）；这只是不拦 Terminus 后端，**不代表 `offsets_init` 正确支持 A19 CPU family**。
- CPU family 显式分支只到 A18/M4（TUPAI/TAHITI/DONAN 等），A19 新 family 可能只走通用基值而漏掉 `isA15Above`/`isA17Above`/`gIsA18Above` 修正（特别是 `off_task_itk_space`、`off_task_task_exc_guard`、`off_thread_t_tro` 等 `//different PER DEVICES` 字段）。
- iOS `>=26.0` 通用基值（`offsets.m:950-999`）：
  - `off_proc_p_proc_ro = 0x18`，`off_proc_p_pid = 0x60`，`off_proc_p_fd = 0xd0`，`off_proc_p_flag = 0x454`，`off_proc_p_textvp = 0x548`，`off_proc_p_name = 0x57D`
  - `off_proc_ro_p_ucred = 0x28`，`off_ucred_cr_label = 0x78`
  - `off_task_itk_space = 0x310`，`off_task_map = 0x28`，`off_task_task_exc_guard = 0x5d4`
  - `off_filedesc_fd_ofiles = 0x28`，`off_filedesc_fd_cdir = 0x48`，`off_fileproc_fp_glob = 0x10`，`off_fileglob_fg_data = 0x38`，`off_fileglob_fg_flag = 0x10`
  - `off_socket_so_usecount = 0x23c`（`offsets.m:927`）
  - `off_label_l_perpolicy_amfi = 0x8`，`off_label_l_perpolicy_sandbox = 0x10`（`offsets.m:998-999`；注释明确说来自 `kernel_ipadm3_183` 逆向，`offsets.m:162-163`）
- **明确可疑/错误派生偏移**：`offsets.m:1066-1067` 有 `off_proc_p_stat = off_proc_p_flag + 4`。但在 XNU `bsd/sys/proc_internal.h:290-291,323` 中，`p_stat` 紧跟在 `p_pid`（`0x60`）之后，即约 `0x64`，而 `p_flag` 在 `0x454` 附近。SemiJB 自己同时设 `p_pid=0x60`、`p_flag=0x454`，两者自相矛盾。因此 `off_proc_p_stat` 在 iOS 27 上极可能错误，会影响 `procmgr_pstat` 一类逻辑（虽不直接影响 RemoteCall 核心），所有偏移必须在 `24A437` 上只读自校准。

### 1.5 绕过 AMFI 的原理与限制

SemiJB **没有 data-only 绕过 AMFI 页签名/TXM 授权的通用原语**：

- 它绕过的是“获取目标任务端口/在目标任务里执行调用”的限制（通过异常端口 + `task_exc_guard` 劫持线程状态 + 借签 PAC），从而调用目标进程里已有的已签名代码。AMFI 不需要为“调用进程内已有的 `open`/`dlsym`/`sandbox_extension_issue_file`”放行一个新的未签名可执行页。
- 一旦换成 `dlopen` 一个不在 trustcache、非平台签名的 `.dylib`（尤其 tweak dylib 注入 SpringBoard/平台 App），仍会遇到 dyld 库验证、AMFI 签名/trustcache/entitlement 校验、`cs_blob` 创建、TXM `RegisterCodeSignature`/`AssociateCodeSignature` 和逐页哈希验证。RemoteCall 改变的是“谁执行了函数调用”，不是“目标页是否通过代码签名”。
- `Cyanide/research/amfi_research.m` 只做 AMFI label slot/`OSEntitlements` 的只读 dump，没有可复用的写绕过；且 AMFI label slot 也在 RO `MAC Labels` 内。

---

## 2. 任务 2：内核对象 zone 与 RO/可写矩阵（源码逐项核实）

### 2.1 Zone 创建标志总表

| 结构/对象 | Zone / 分配方式 | Zone 创建标志与行号 | 当前普通 KRW 可写？ |
|---|---|---|---|
| `struct proc`（与 `struct task` 合并） | `proc_task_zone`（`proc_task`） | `osfmk/kern/task.c:1218-1219`：`ZC_ZFREE_CLEARMEM \| ZC_SEQUESTER`，**无 `ZC_READONLY`**；`forkproc` 用 `zalloc_flags(proc_task_zone,...)`（`bsd/kern/kern_fork.c:920-935` 附近） | **可写**（SEQUESTER 是生命周期隔离，不是只读） |
| `struct proc_ro` | `ZONE_ID_PROC_RO` | `bsd/kern/kern_proc.c:227-228`：`ZC_READONLY \| ZC_ZFREE_CLEARMEM` | **不可写** |
| `p_ucred` 字段（指针槽位） | 在 `proc_ro` 内（`bsd/sys/proc_ro.h:84`，SMR 指针） | 同上 | **槽位不可写** |
| `p_csflags` 字段 | 在 `proc_ro` 内（`bsd/sys/proc_ro.h:83`） | 同上；更新走 `zalloc_ro_update_field`（`kern_proc.c:2065-2070`） | **槽位不可写** |
| `task_tokens`（sec/audit token） | 在 `proc_ro` 内（`bsd/sys/proc_ro.h:91`） | 更新走 `zalloc_ro_update_field`（`osfmk/kern/task.c:7897-7932` 附近） | **槽位不可写** |
| `struct ucred` | `ZONE_ID_KAUTH_CRED`（`cred`） | `bsd/kern/kern_credential.c:3304`：`ZC_READONLY \| ZC_ZFREE_CLEARMEM` | **不可写** |
| `struct ucred_rw`（weak ref / `crw_cred`） | `ucred_rw_zone`（`KALLOC_TYPE`） | `bsd/kern/kern_credential.c:3305`：普通 kalloc type zone，**无 RO** | 可写，但有双向回指校验，改了会 panic（见 3.2） |
| `struct label`（`l_perpolicy[]`、`l_owner`） | `ZONE_ID_MAC_LABEL`（`MAC Labels`） | `security/mac_label.c:40-42`：`ZC_READONLY`（本源码树中定义含 `ZC_ZFREE_CLEARMEM`，以 `mac_label.c:40-41` 为准） | **不可写** |
| `struct thread_ro`（`tro_cred`、`tro_realcred`） | `ZONE_ID_THREAD_RO`（`threads_ro`） | `osfmk/kern/thread.c:184`：`ZC_READONLY` | **不可写** |
| `struct thread`（含 `machine.rop_pid/jop_pid`、`t_tro` 槽位） | thread zone（普通） | `t_tro` 用 `zalloc_ro(ZONE_ID_THREAD_RO,...)` 分配并写入 `th->t_tro`（`thread.c:361-362`） | `thread` 本体可写；`t_tro` 指向的对象不可写 |
| `fileglob`（`fg_zone`） | `fg_zone` | `bsd/kern/kern_descrip.c:150`：`ZC_ZFREE_CLEARMEM`，无 RO | **zone 可写**，但关键指针字段带 PAC |
| `fileproc` | `ZONE_ID_FILEPROC` | `bsd/kern/kern_descrip.c:151`：`ZC_ZFREE_CLEARMEM`；`zalloc_id` 分配（`1111`） | **zone 可写**，`fp_glob` 带 PAC |
| `fd_ofiles` 指针数组 | `kalloc_type` | `bsd/kern/kern_descrip.c:939-1000,1234-1259` 附近 | **可写**（普通 kalloc）；`p_fd.fd_ofiles` 指针本身带 PAC（`filedesc.h:143`） |
| `p_fd.fd_cdir` / `fd_rdir` | 内嵌在可写 `struct proc` | `bsd/sys/proc_internal.h:314`；`bsd/sys/filedesc.h:149-150` 无 `__ptrauth` | **可写（无 PAC）**，受 `fd_dirs_lock` 保护语义 |
| `struct socket` / `so_cred` | `socket_zone` | `bsd/kern/uipc_socket.c:237`：`ZC_ZFREE_CLEARMEM`；`so_cred` 无 `__ptrauth`（`socketvar.h:221`） | **可写（无 PAC）** |
| `struct cs_blob` | `ZONE_ID_CS_BLOB` | `bsd/kern/ubc_subr.c:116`（`zalloc_ro` 于 `4131`），更新用 `zalloc_ro_update_*`（`4132,4185`），`zone_require_ro`（`4199`） | **不可写**（修正任务背景里的说法：`cs_blob` 本体在 XNU 的 `cs_blob` RO zone；其指向的 TXM `csb_csm_obj` 属于 TXM 域，同样不可由普通 KRW 写） |
| `ipc_space` / `ipc_entry` | `ipc_space_zone` 可写；entry 数组/指针有 PAC | `ipc_space_zone` 普通 zone；`ipc_space.h:136` `is_table`、`ipc_entry.h:111-114` `ie_object` 带 PAC | 遍历读取可；盲写指针会 PAC fail |

### 2.2 PAC 字段读写通则

`XNU_PTRAUTH_SIGNED_PTR` → `OS_PTRAUTH_SIGNED_PTR`（`libkern/os/base.h:357,376`），展开为：

```c
__ptrauth(ptrauth_key_process_independent_data, 1, ptrauth_string_discriminator(type))
```

即 **process-independent data key (IA)** + **字段名字符串 discriminator**（部分还带存储地址 blend，例如 `fg_data` 是手工 `ptrauth_sign_unauthenticated` + 地址与 type 混合 discriminator，`bsd/kern/kern_descrip.c:299-335`）。

重要后果：

1. **不能**把 `ucred` 的裸内核地址用 `kwrite64` 直接写进 `fg_cred`；CPU 用 `ptrauth_auth_data` 认证时会因 PAC 不匹配而失败。
2. 也**不能**直接把另一个对象（如 launchd 的 `fileglob.fg_cred`）里读出的带 PAC 值复制到我们的 `fileglob.fg_cred`，除非两个字段的存储地址未被混入 discriminator。对于纯字符串 discriminator（`XNU_PTRAUTH_SIGNED_PTR` 默认 `1` = address diversity，注意 `__ptrauth` 第 2 个参数 `1` 表示 **address diversity 开启**，即存储地址也参与 modifier！），即使 discriminator 字符串相同，存储地址不同也会导致认证失败。因此跨槽位复制 `fg_cred`/`fp_glob` 同样不可行。
   - 精确核实：`libkern/os/base.h:357` 为 `__ptrauth(key, 1, discriminator)`，第 2 个参数为 `address diversity = 1`。所以 `fg_cred` 的 PAC 同时绑定 **目标 cred 值 + 该 `fg_cred` 字段自身的存储地址 + 字符串 `"fileglob.fg_cred"`**。
3. 能合法写入带 PAC 指针的情形只有两种：
   - 值恰好是在**同一字段地址**用同一 key/discriminator 签出的（例如先备份本字段原值，稍后原样写回同一字段）。
   - 有能合法执行 `ptrauth_sign_unauthenticated`（key IA、地址+字符串 discriminator）的签名能力——本进程用户态 `pacia` 无法指定内核 PAC key（用户态 pacia 用的是用户 key，内核地址空间/用户 key 与内核 key 域不同，SemiJB 的 `PAC.m` 也只给线程 PC/LR 签用户态 PAC，并未演示伪造内核数据 PAC）。
   - **结论：对 `fg_cred`、`fp_glob`、`fd_ofiles` 只能改回“该槽位原已备份的带签名原值”，不能换成另一个 cred 的裸地址或别处拷来的签名指针。**

---

## 3. 任务 2：cred 指针替换、`fg_cred`、`so_cred` 权限与生命周期深挖

### 3.1 `struct proc` 内能改与不能改的字段

`bsd/sys/proc_internal.h:271` 起的 `struct proc`：

- `p_proc_ro`（`277` 行）在可写 `proc` 内，但**不能**把它指到普通伪造内存：`proc_get_ro` 会执行 `zone_require_ro(ZONE_ID_PROC_RO,...)` 并检查 `ro->pr_proc == p`（`bsd/kern/kern_proc.c:5456-5466`），指向非 RO zone 立即 panic；把它指向**别的真实进程的 `proc_ro`** 虽能通过 zone 和 `pr_proc` 检查吗？不能——`pr_proc != p` 同样校验失败。指向另一个 `proc_ro` 会触发 backref mismatch panic。因此 `p_proc_ro` 重定向也不可行。
- `p_uid/p_ruid` 等早期 uid 字段虽在可写 `proc`，但现代 `getuid/geteuid` 走 `kauth_getruid/kauth_getuid` → `kauth_cred_get()`（`bsd/kern/kern_prot.c:286-306`），而 `kauth_cred_get()` 返回 `current_thread_ro()->tro_cred`（`bsd/kern/kern_credential.c:3446-3449`）。改 `p_uid` 不会让 `getuid()` 变 0。
- `p_textvp`（`proc_internal.h:380`）带 `XNU_PTRAUTH_SIGNED_PTR("proc.p_textvp")` PAC，不能换成任意 vnode。
- `p_fd` 是**内嵌结构体**而非指针（`proc_internal.h:314`），其内的 `fd_cdir/fd_rdir` 无 PAC（`filedesc.h:149-150`），但 `fd_ofiles` 带 PAC（`filedesc.h:143`）。vnode 路径解析确实读 `p->p_fd.fd_rdir`（`bsd/vfs/vfs_lookup.c:404,480`），所以在**自己进程、无并发 lookup 冲突**下临时改 `fd_rdir` 到某个合法目录 vnode 可改变相对/绝对路径的查找起点（需同时处理 `fd_cdir`、路径绝对查找的 `ni_rootdir` 逻辑以及 vnode 引用计数）；但它不授予 root、不绕过 DAC/MAC sandbox/data vault/SSV，对本任务投入产出比低。

### 3.2 假设 `p_ucred` 槽位可写（例如通过别的 RO 写漏洞）：裸借 cred 的引用计数与线程缓存问题

即使未来某条线能改 `proc_ro->p_ucred`（**不是**当前普通 KRW），裸指针替换也不是干净的 root 原语。以下推演依据源码：

1. **读取与 `ucred` 校验**：
   - `proc_ucred_unsafe(p)`（`bsd/kern/kern_proc.c:1900-1907`）：`smr_serialized_load(&proc_get_ro(p)->p_ucred)` 后调 `kauth_cred_require(cred)`。
   - `kauth_cred_require` 验证 `zone_require_ro(ZONE_ID_KAUTH_CRED, ...)`，并经 `kauth_cred_rw` 校验 `rw->crw_cred == cred` 与 `cred->cr_rw == rw`（`ucred.h:148,153` 区域及 `kern_credential.c:3557` 附近）。
   - 所以只能指向**真实存在、`cred` zone 内、双向回指匹配**的 `ucred`（如 launchd 的 cred）。普通可写内存伪造 `ucred` 必 panic。`cr_label` 还带 PAC（`ucred.h:173`），但我们是借整个合法 `ucred` 而非改 `cr_label`。
2. **正常更新做了什么（`kauth_cred_proc_update`，`kern_credential.c:3927-3980`）**：
   - 新 cred：`kauth_cred_ref(new_cred)` + `kauth_cred_hold(new_cred)`（强引用 + RO `cr_ref` hold）。
   - 原子替换 RO 指针后，对旧 cred：`kauth_cred_drop(cur_cred)`，再释放 weak ref（`kauth_cred_unref(&cur_cred)`）。
   - 按 action 调用 `set_security_token` 更新 `task_tokens`。
3. **裸写 `p_ucred = launchd_cred` 少了什么**：
   - 没加 `kauth_cred_ref`/`kauth_cred_hold`：launchd cred 的引用计数**没有增加**。
   - 没减自己旧 cred 的引用：自己的旧 cred 泄漏一份引用（退出时拿新指针去 drop，旧指针永远少一次释放）。
   - 没改 `task_tokens`（`proc_ro.h:91`）：Mach `task_get_sec_token`/`task_get_audit_token` 读的是 `task_tokens`（`osfmk/kern/task.c:7897-7932`），于是 POSIX `getuid()` 可能变 0，而 audit/Mach token 仍是旧 uid，导致身份不一致。
   - **线程缓存 `tro_cred`**：大量 MAC/VFS 检查直接调 `kauth_cred_get()` → `tro_cred`（`kern_credential.c:3446-3449`），`vfs_context_current()` 也是直接复用 `current_thread_ro()`（`tro_owner/tro_cred` 与 `vc_thread/vc_ucred` 同偏移）。`tro_cred` 只有在 syscall/trap 边界的 `current_cached_proc_cred_update()` 检测到 `tro_realcred != proc_ucred_unsafe(proc)` 时才同步（`kern_credential.c:3470-3540`；调用点见 `osfmk/arm64/sleh.c` 与 `task.c:1011-1013`）。同步过程还会调用 `kauth_cred_ref` 新 cred、`unref` 旧 `tro_cred`——这会对被借来的 launchd cred **多做引用计数加减**，并和裸写时未 acquire 的状态纠缠。
4. **释放/UAF 数值推演**（设 launchd cred 原强/weak 引用计数对应为 `R`，借来后裸写，无初始 acquire）：
   - 进程退出：`proc_free`（`bsd/kern/kern_proc.c:1142-1154`）执行 `cred = proc_ro->p_ucred; kauth_cred_set(&cred, NOCRED)`，会对当前指针（即 launchd cred）做一次 unref/drop。**launchd cred 被多减一份它从未为“本进程持有”获得的引用**。
   - 正常 `setuid`/`kauth_cred_proc_update`：把当前 `cur_cred`（launchd cred）当成本进程正常持有的引用去 `drop`/`unref`（`3927-3980`）。同样多减。
   - 若期间 `tro_cred` 同步又触发 unref，或在多线程并发 `fork`（`kauth_cred_proc_ref` 读取 `proc_ro->p_ucred` 并 ref）、`exit` 同时发生，计数失衡更容易出现。极端后果是 launchd cred 提前被释放（`kauth_cred_unref` 遇到计数归零时释放 RO cred，见 `kern_credential.c:3346` 的 over-release panic 或后续 UAF），或计数残留造成泄漏。
   - 若只短暂借用、保证期间不发生并发 fork/setuid/exit 并在恢复前同步完 `tro_cred`、把原 `p_ucred` 槽位恢复原值，可显著降低对 launchd cred 的净计数改变（净退出减一份的问题只在“退出时槽位仍是借来的”时发生）；但每次线程缓存刷新带来的 ref/unref 配对是否完全抵消、donor 是否一直存活，都必须实测核对。**在当前 KRW 下这一切都不必做，因为 `p_ucred` 槽位根本写不动。**

### 3.3 `fg_cred` 权限效果与 PAC/引用限制

- 源码事实：
  - `writev_internal`（`bsd/kern/sys_generic.c:655-670`，具体 `666` 行）在 `preparefilewrite` 后执行 `context.vc_ucred = fp->fp_glob->fg_cred`，再 `fp_writev`。
  - `vn_write`（`bsd/vfs/vfs_vnops.c:1295`）调 `mac_vnode_check_write(ctx, vfs_context_ucred(ctx), vp)`；`mac_vnode_check_write`（`security/mac_vfs.c:2076-2095`）同时使用 context cred、传入的 `file_cred`（即 `fg_cred`）以及 vnode 自身的 `mac_vnode_label(vp)`。
  - `vnode_authorize`（`bsd/vfs/vfs_subr.c:8987-9009`）用 `vfs_context_ucred(ctx)` 做 `kauth_authorize_action`。
- 所以 `fg_cred` **确实参与后续已打开文件的写授权**，并非完全被 vnode cred 缓存忽略。
- 但在本机普通 KRW 下，**替换 `fg_cred` 不可行**：
  1. `fg_cred` 带 `XNU_PTRAUTH_SIGNED_PTR("fileglob.fg_cred")`（`file_internal.h:184`），modifier 含字段地址和字符串 discriminator（`base.h:357`），普通 KRW 不能伪造指向 root cred 的新签名值。
  2. 要拿到 `fileglob` 本身，`fileproc.fp_glob` 也带 PAC（`file_internal.h:125`），不过读取时去 PAC（`xpaci`）得到地址是合法的（SemiJB 在 `file.m:115-117` 就这么做）。
  3. 即使未来有 PAC 签名能力，把 `fg_cred` 换成 root cred 后，`fg_drop`/`close` 路径会按新指针释放引用（见 `kern_descrip.c:209-212` 附近 cred 清理逻辑），仍需配对 `kauth_cred_ref` 和恢复原值。并且它不能给“打开文件时就被拒绝的 fd”补开权限，也不能去掉 vnode 自身的 MAC label/sandbox/data vault 检查。

### 3.4 `fg_flag` 与 `fileproc.f_flag`（SemiJB `file.m` 的实际有效域）

- `struct fileproc` 有自己的 `f_flag`（访问模式 `FREAD/FWRITE` 存在这里），`preparefilewrite` 检查的是 `fp->f_flag & FWRITE`（`bsd/kern/sys_generic.c:537,549`）。
- SemiJB `file.m:128` 改的是 `fileglob.fg_flag`（`file_internal.h:179` 附近），它主要对应 `F_SETFL` 的状态标志（如 `O_APPEND` 等），**把 `fg_flag` 加 `FWRITE` 并不会让 `preparefilewrite` 通过 `fp->f_flag` 检查**。
- 这解释了为什么 `zero_system_file_page` 只做 `mmap(PROT_WRITE, MAP_SHARED)` 再 `msync`（`file.m:135-140`），绕开 `write(2)` 走 `mmap` 页写路径，而不是靠 `fg_flag |= FWRITE` 通过 `writev_internal`。即便如此，`mmap` 和后续写页 fault 仍会检查 vnode/MAC/APFS/SSV，不能作为通用 root 文件写原语。

### 3.5 `socket.so_cred` 权限效果与生命周期

- `socket_zone` 可写（`uipc_socket.c:237`），`so_cred` 无 PAC（`socketvar.h:221`）。因此普通 KRW **确实能把自有 socket 的 `so_cred` 改指到另一个真实 `ucred`（如 launchd cred）**。
- 权限收益很小：
  - `soopt_cred_check`（`uipc_socket.c:4682-4705`，尤其 `4697` 取 `so->so_cred` 的 uid，`4701` `priv_check_cred`）在部分 socket option 设置/获取的特权检查里用 `so_cred`。
  - 但创建 socket、bind、connect 的沙盒/MAC 检查全部用 `kauth_cred_get()`（即当前线程 RO `tro_cred`）：`mac_socket_check_create`（`bsd/kern/uipc_syscalls.c:284`）、`mac_socket_check_bind`（`382`）、`mac_socket_check_connect`（`1017,1073`）。所以把 `so_cred` 换成 root **不能绕过 sandbox 对网络 socket 的限制，也不能让本进程获得通用 root**。
- 引用计数副作用：
  - 创建时 `so->so_cred = kauth_cred_proc_ref(p)`（`uipc_socket.c:585`，内部带 ref）。
  - 释放时 `kauth_cred_unref(&so->so_cred)`（`uipc_socket.c:799`）。
  - 裸写替换而不 ref 新 cred、不 unref 旧 cred，会导致 socket close 时对 donor cred 多减一次引用（与 3.2 同理）。
  - 若做极小范围实验：只对自有、非系统关键 socket、临时写入 launchd `so_cred` 并在 close 前恢复原值，可避免退出多减引用；但因其收益仅部分 socket option，**不推荐作为提权主线**。

---

## 4. `cs_blob`、TXM、AMFI、`p_csflags` 对 fork/exec/dyld/原生 `.dylib` 的作用

### 4.1 `p_csflags` 能做什么、不能做什么

- 位置与更新：`p_csflags` 在 `proc_ro`（`bsd/sys/proc_ro.h:83`），只能由内核经 `proc_csflags_update` → `zalloc_ro_update_field(ZONE_ID_PROC_RO, ...)` 改（`bsd/kern/kern_proc.c:2048,2065-2070`）。
- `csops` 用户态接口也不能提权：
  - `CS_OPS_STATUS`（`kern_proc.c:3623-3657`）主要返回 `proc_getcsflags(p)`，其中 `CS_PLATFORM_BINARY` 等 platform 状态会结合 `csproc_get_platform_binary()`。
  - `csproc_get_platform_binary`（`bsd/kern/kern_cs.c:917-933` 附近）返回的是 `csblob->csb_platform_binary`，**来自 `cs_blob` 而非 `p_csflags` 的 platform bit**。所以即便能改 `p_csflags` 里的 platform bit，`csops` 的 platform 判定和代码路径上的 `csproc_get_platform_binary` 也不会同步变成真。
  - `CS_OPS_SET_STATUS`（`kern_proc.c:3607` 起，`3838-3871` 附近）只允许 `CS_HARD/CS_KILL/CS_RESTRICT/CS_REQUIRE_LV/CS_ENFORCEMENT` 及 exec-set 子集，且有 `mac_proc_check_set_cs_info` MAC hook；不能用来给自己加 `CS_GET_TASK_ALLOW`、`CS_INSTALLER` 或 `CS_PLATFORM_BINARY`。
- `task_for_pid`：`task_for_pid_posix_check`（`kern_proc.c:5602-5635` 附近）先看 `kauth_cred_issuser(kauth_cred_get())`（线程 cred uid 0 直接过），否则查 uid/gid，并另有 `mac_proc_check_get_task`（`5772` 附近）。`CS_GET_TASK_ALLOW` 不是通用 task port 通行证。
- 即使改 `p_csflags` 清了 `CS_HARD`/`CS_KILL`/`CS_ENFORCEMENT` 或调用 `cs_allow_invalid`：
  - `cs_allow_invalid`（`kern_cs.c:193-245`）先过 `mac_proc_check_run_cs_invalid`（AMFI MAC hook），再调 `vm_map_cs_wx_enable`（`osfmk/vm/vm_map.c:22193-22197`）→ `csm_allow_invalid_code(pmap)` 进入 TXM/CSM。
  - `cs_invalid_page`（`kern_cs.c:249-320`）只决定坏页时是杀进程还是清 `CS_VALID`，不会把坏页标记成 hash 验证通过。

### 4.2 页哈希、`cs_blob`、TXM 三层独立关卡

1. **`cs_blob`（RO zone）**：
   - 由 `ZONE_ID_CS_BLOB` 分配（`ubc_subr.c:116,4131`），含 `csb_flags`、`csb_cdhash`、`csb_entitlements`（PAC）、`csb_platform_binary`、`csb_csm_obj` 等（`bsd/sys/ubc_internal.h:106` 起）。
   - 由内核在加载已验证镜像签名时生成；普通 KRW 改不了它，也伪造不了合法签名内容来让 `csproc_get_blob` 认可（它要求 `CS_SIGNED` 并经 `p_textvp`/vnode 关联查找）。
2. **页哈希验证（每次 page fault 动态执行）**：
   - `vm_fault` 在 `osfmk/vm/vm_fault.c:2779,2782` 调 `vm_page_validate_cs`；慢路径 `vm_page_validate_cs` → `cs_validate_page`（`ubc_subr.c:5815-5935` 一带）按 CodeDirectory 的 hash slot 计算文件页哈希并比对，失败置 tainted/进入 `cs_invalid_page`。
   - 因此**写可执行文件数据页、改堆内存为 shellcode、或伪造 flags 都不能让未签名机器码长期作为有效代码执行**；只有目标进程原本已映射、已验证的代码页和函数可直接调用（这正是 RemoteCall 有效的根本原因）。
3. **TXM / CSM（独立于内核数据内存）**：
   - `struct cs_blob.csb_csm_obj` 指向 TXM 管理的 monitor 签名对象；内核通过 `csm_register_code_signature`（`ubc_subr.c:4286`）、`csm_associate_code_signature`（`ubc_subr.c:6376`）和 `csm_allow_invalid_code` 与 TXM 交互。
   - `bsd/kern/code_signing/txm.c` 显示这些操作通过 `txm_kernel_call` 进入 TXM selector：`RegisterCodeSignature`（`txm.c:1009`）、`AssociateCodeSignature`（`1245`）、`txm_allow_invalid_code` → `kTXMKernelSelectorAllowInvalidCode`（`1465-1469`）。
   - `bsd/kern/kern_codesigning.c` 读取 TXM 配置：`systemPolicy->platformCodeOnly`（`166` 行）和 exemptions（`allowAnySignature` `335`、`skipTrustEvaluation` `350`、`relaxProfileTrust` `360`），说明**策略真值在 TXM 内**，普通内核 KRW 改内核变量改不了 TXM 已生效的策略。
   - 只读观测口：`sysctl security.codesigning.monitor`、`security.codesigning.config` 是 `CTLFLAG_RD`（`kern_codesigning.c:115-120`），可在不碰内核内存的情况下从用户态读出当前 CS monitor 类型与配置。

### 4.3 `fork` / `exec` 对 `p_csflags` 的处理

- `forkproc` 子进程的 `proc_ro` 由内核 `zalloc_ro` 新建，只继承受限 flags（`csflag_inherit_mask`，`bsd/kern/kern_fork.c:1070` 附近 `p_csflags = parent & mask`）。新进程 cred 也走正常 `kauth_cred` 引用和 `proc_ro` 初始化，裸改父进程普通字段不会把未处理的 root cred 自动干净继承。
- `exec` 会解析新 Mach-O、经 AMFI 计算 `imgp->ip_csflags` 并用 `proc_csflags_update` 重算新镜像 flags（`bsd/kern/kern_exec.c`）；所以给当前进程改 flags **不会**让之后 exec 出来的 `/var/jb` 内未签名二进制获得免签名执行能力。
- `CS_INSTALLER` 在 exec 时有专门继承逻辑（`kern_exec.c:1585` 附近），`CS_RESTRICT`、setuid、`p_subsystem_root_path` 影响 dyld 环境变量处理（`kern_exec.c:7935-7944` 附近）。

### 4.4 `DYLD_INSERT_LIBRARIES`、dyld shared cache（DSC）与原生 `.dylib` 卡点

说明：XNU 源码树内**没有** `DYLD_INSERT_LIBRARIES` 的实现（它位于用户态 dyld 源码），XNU 只负责组装 `dyld_file=`、`dyld_flags=` 等 Apple 内部 boot/exec 参数（`kern_exec.c:6307-6580` 一带）。以下 dyld 行为为平台机制结论，XNU 侧提供 `CS_RESTRICT`/`CS_REQUIRE_LV`/签名验证依据：

原生 `.dylib` 注入到目标进程要依次过 5 关：

1. **文件可读 / sandbox**：目标进程需能读该 `.dylib`（data vault/sandbox 文件扩展），或已映射在共享区域。
2. **dyld 环境注入策略**：`DYLD_INSERT_LIBRARIES` 会被目标的 `CS_RESTRICT`、`CS_REQUIRE_LV`（Library Validation）、setuid/受限 entitlement 等限制忽略或拒绝；平台二进制通常要求 platform 签名或满足 LV 规则（同 team/Apple 签名例外）。这些 flag 在 `proc_ro` 且 exec 时由 AMFI 重算。
3. **dylib 自身代码签名 / AMFI / trustcache**：
   - 未签名或 ad-hoc 自签、不在 trustcache/provisioning 允许范围内的 `.dylib` 注入 SpringBoard/系统平台 App 会失败。
   - 若 `.dylib` 是**用本 App 同一开发者证书正常签名的 arm64e dylib**，能否被平台进程加载仍受 LV / platform 规则限制；注入本 App 自身（同 team/provisioning）则容易得多，但意义限于自己的进程。
4. **`cs_blob` 与 TXM 注册/关联**：加载新 Mach-O 必须生成合法 `cs_blob` 并向 TXM 注册、把签名对象关联到目标地址空间（`ubc_subr.c:4286,6376`）。data-only KRW 无法代替这些密码学对象。
5. **DSC（dyld shared cache）特例**：已存在于系统 DSC 中的 Apple 库本身已有平台签名和有效签名对象，不需要从 `/var/jb` 加载新签名页；若用 RemoteCall 在目标里 `dlopen` **DSC 内已有的系统库**并调其中函数，通常不引入未签名页，是可行的。反过来，把自研 `.dylib` 塞进 DSC 需要改只读系统卷/SPTM 保护页或 cache 映射，data-only KRW 做不到。

**小结层级 3**：纯 data-only 能稳定推进的是“RemoteCall 调目标已有函数 + ObjC runtime 调用（`objc_msgSend` 等）+ JS/脚本桥 + 改目标可写数据对象”的 **tweak 功能子集**；任意原生 `.dylib`（特别是 ElleKit/Substrate 体系下的未签名或普通开发者签名 tweak dylib 注入系统进程）仍卡在 AMFI/LV/TXM，必须等待 SPTM/TXM 线或 AMFI 宽松环境突破。

---

## 5. 任务 3：`/var/jb`、data 分区与 SSV 的边界

### 5.1 为什么 `/var/jb` 不碰根系统分区 SSV

- iOS 的 `/var` 是指向 `private/var` 的符号链接（`/private/var`）。`mkdir("/var/jb", ...)` 经路径解析后实际在 **`/private/var/jb`** 创建目录项，父目录是 data 卷根下的 `private/var`，不是 `mnt_rootfs` 的根目录 `/`。
- XNU 根挂载点初始为 `MNT_RDONLY | MNT_ROOTFS`（`bsd/vfs/vfs_subr.c:1147`），保护的是系统根卷（APFS sealed system volume，SSV）及根目录命名空间项。
- 因此，在 `/var/jb` 下创建目录、写入 rootless 包文件、`/var/jb/var/lib/dpkg` 数据库文件，**不修改 `/` 根卷的任何目录项，不需要清根 mount 的 `MNT_RDONLY`，也不需要绕过 SSV**。
- 真正限制 `/var/jb` 写入的是：
  1. **DAC**：目录属主/权限（mobile 用户能否在 `/private/var` 下 `mkdir`）。当前本 App 若以 mobile 运行，`/private/var` 根目录默认属 root 且非 `0777`，普通 `mkdir("/var/jb")` 可能返回 `EACCES/EPERM`——这是 DAC 问题，不是 SSV 问题。
  2. **MAC / App Sandbox**：App 沙盒 profile 是否允许 `file-write-create`/`file-write-data` 到 `/private/var/jb`。普通 App container sandbox 默认只放开自身 container 与少量公共路径。
  3. **Data Vault（`datavault` MAC 策略）**：对 `/private/var` 下某些受保护子目录的额外保护；`/private/var/jb` 作为新建顶层目录一般不受已有 data vault 条目保护，但父目录访问与 sandbox 仍需通过。

### 5.2 data-only 放宽能否直接 `mkdir /var/jb`

- 若已通过 RemoteCall 借 SpringBoard/root daemon 在目标进程内 `mkdir("/private/var/jb", 0755)` 或 `open(..., O_CREAT)` 写文件，则目标进程的 cred、MAC label、sandbox profile 都是它自己合法的；只要目标本身有权限（如 SpringBoard 或 root 系统 daemon），DAC/MAC 都可合法通过。**这是最干净的 data-only 落盘方法，完全不碰 `ucred`/label。**
- 若只想让自己的 App 进程直接 `mkdir/write` `/var/jb`：
  - 需要放宽本进程的 sandbox（用 token consume 或经只读验证后的 `patch_sandbox_ext`）以及绕过父目录 DAC（例如目标路径先由 RemoteCall 创建并 `chown`/`chmod` 成 App 可写，避免提本进程 uid）。**不必把本进程变成全局 uid 0**，只需把 `/var/jb` 及其子目录预先 `chown` 给本 App 的 uid 或设为可写——这比改 cred 安全得多，也避开引用计数和 `task_tokens` 不一致问题。

---

## 6. 层级 1 / 2 / 3 与提权路线的投入产出比排序

### 方案 A（ROI 第 1，优先落地）：复用 RemoteCall，借特权进程做文件/token 操作 + SpringBoard sandbox extension

**不修改本进程 `ucred`/`proc_ro`/label，不要求目标加载任何未签名代码。**

分两步独立验证（每一步都可单独验收）：

1. **A1. 自有 SpringBoard RemoteCall 最小会话 + token 发放**
   - 复用 `SemiJB` 的 `RemoteCall.m`、`PAC.m`、`Thread.m`、`Exception.m` 等，但**必须先在 `24A437` 只读自校准以下偏移**（见第 7 节）：
     `off_proc_p_proc_ro`、`off_proc_p_pid`、`off_proc_p_name`、`off_proc_task`（`pr_task`）、`off_task_task_exc_guard`、`off_thread_t_tro`、`off_thread_ro_tro_task/proc`、`off_thread_machine_rop_pid`、`off_thread_machine_jop_pid`、`off_ipc_space_is_table`（若用到端口遍历）、`off_thread` 的 `t_tro`/`state` 相关字段。
   - 参考 `SemiJB:Cyanide/ViewController.m:159-203` 的 `escape_sbx_demo2`：RemoteCall 到 SpringBoard（或一个本 App 自己有权限控制、风险更低的系统服务进程先做通流程，再上 SpringBoard），调用 `sandbox_extension_issue_file("com.apple.app-sandbox.read-write", path, ...)`，把返回的 token 字符串读回本进程，调用正常用户态 `sandbox_extension_consume(token)`（私有符号声明见 `ViewController.m:158`）。
   - 目标路径先选 `/private/var` 或 `/private/var/mobile/Library` 做 `sandbox_check` 验证，再选 `/private/var/jb`（若 SpringBoard 有权限签发）。
   - 局限：sandbox extension 只能授予**签发者自身有权访问**的路径与操作，且 App 沙盒对 extension 类型/consume 是否还有额外限制需实测；`/private/var` 根目录创建 `jb` 的 DAC 可能仍需 root daemon 或特权目标协助。
2. **A2. RemoteCall 到合适 daemon/SpringBoard 直接执行文件 API**
   - 在目标里用 `do_remote_call_stable*` 调 `mkdir`/`open`/`write`/`close`/`chmod`/`chown`（或通过 `dlopen`/`dlsym` 先取目标内 libc 函数地址，若目标已链接 `libSystem` 则直接查已知导出地址）。
   - 用途：创建 `/private/var/jb` 并 `chown` 为本 App uid（之后本 App 原生代码即可直接读写 `/var/jb`），或直接把下载的 `.deb`/解压数据写入 `/var/jb`。
   - 安全约束：
     - 默认使用 oneshot 签名路径（`PAC.m` 默认 `g_pacSignCacheEnabled=0`），不开 cached signing。
     - 每次会话限制时长与调用次数，结束后恢复 `task_exc_guard`、恢复 hijacked 线程状态、关闭异常端口；严禁在目标上跑可能长阻塞或弹窗/重启 SpringBoard 的调用。
     - 避免优先拿 `launchd`（PID 1）做高风险实验；其崩溃等于整机 panic/reboot。SpringBoard 崩溃也会 respring，同样需控制会话。

### 方案 B（ROI 第 2，配合 A 使用）：层级 1 做成自签 App 内的包管理器前端 + data 卷存储

- **Sileo 层级 1（装上、能刷源）** 完全不需要 root、不需要 SSV 绕过、不需要改 `p_csflags`：
  - 将 Sileo 或兼容的 APT 源管理 UI/逻辑（或自己实现 `Sources` 列表、Release/Packages 索引解析、包详情页）集成进已能正常签名安装的 App（Terminus/我们的宿主 App）。
  - 源列表、下载缓存、索引文件放在 App container 的 `Library/Caches` 或 `Documents`（零权限风险），安装目标才选 `/var/jb`。
  - 用方案 A 打通 `/var/jb` 目录创建与写入后，UI 上即可真实下载 `.deb` 并解包落盘到 `/var/jb`，形成可演示的“装上并能刷源、能下载安装 rootless 包文件”的形态。
  - 若坚持把官方 Sileo App 本身装上并启动：Sileo `.app` 需要有效签名（开发者证书/企业签/自签侧载）和可安装位置（用户 App 装在 `/var/containers/Bundle/Application` 由 installd 安装，而不是手工塞进 `/var/jb` 后 exec）；installd 路径与 MobileInstallation 限制属于另一条系统安装链路，不如直接内嵌包管理前端 ROI 高。

### 方案 C（ROI 第 3）：层级 2 的“无 exec rootless 包管理”与真实脚本瓶颈

**关键结论：data-only root（即便将来能安全拿到）+ 沙盒放宽，并不能让 `/var/jb` 里的未签名 `sh`、`dpkg`、postinst 二进制在 iOS 27 上通过 exec 的 AMFI/TXM 检查。** 原因：

- `execve` 会创建新的 `proc_ro`、验证 Mach-O 代码签名、生成 `cs_blob`、向 TXM 注册并逐页校验哈希（第 4 节）。包内 `postinst`/`prerm` 若是未签名 ELF/Mach-O 二进制或带 `#!/bin/sh` 的脚本（内核或 exec 包装要解释器执行未签名的 shell 二进制/脚本），都会卡 AMFI/TXM。iOS 根系统也不保证存在可自由 spawn 的 `/bin/sh`。
- 但**层级 2 的“真实装卸包文件”可以有 70–90% 的 data-only 落地子集**：
  1. **包解包与 dpkg 数据库维护在本进程原生代码内完成**：在 App 内实现/链接 `ar` 解析 + `xz`/`lzma`/`zstd`/`gz` 解压 + `tar` 解包（纯 C 库编译进已签名 App 主二进制或经正常签名的动态库），把 `.deb` 的 `data.tar.*` 按映射路径解到 `/var/jb`，维护 `/var/jb/var/lib/dpkg/info/*.list`、`status`、`available`。写 `/var` 用普通 POSIX `open/write/rename/unlink` 即可，**千万不要调用 `exec` 未签名的 `dpkg`**。
  2. **脚本执行分层**：
     - `preinst/postinst` 中大量 Debian 维护脚本只是改配置、建目录、写 plist、`ldid`/替代动作或调用 shell 内置命令。可用 App 内嵌的脚本解释器（JS bridge 或受限 shell 命令子集解释器）执行其中纯文件操作部分，文件效果真实发生。
     - 调 `launchctl` 加载 daemon plist 的部分可以改成生成 LaunchDaemon plist 到 `/var/jb/Library/LaunchDaemons` 并尝试通过已有特权目标处理；但**启动未签名 rootless 可执行文件本身仍会被 AMFI/TXM 拒绝**，不能承诺。
  3. **能诚实交付的层级 2 验收**：真实安装/卸载 rootless `.deb` 的文件树与 dpkg 状态一致；文件类维护脚本效果落地；**原生未签名 daemon/CLI 二进制运行和任意复杂 maintainer shell 脚本完整执行属于已知未通项，依赖 TXM/AMFI 线**。不要把“解包成功”宣传为“任意 `.deb` 完整安装成功”。

### 方案 D（ROI 第 4，严格只读验证后才试）：自有 sandbox extension 图改写 `patch_sandbox_ext`

- 位置：`SemiJB:Cyanide/utils/sandbox.m:26-92`，结构定义 `SemiJB:Cyanide/research/sandbox_research.h:13-95`。
- 优点：只写沙盒扩展对象和字符串缓冲，不改 `ucred`、`MAC label` 本体或 `p_ucred`。
- 风险清单（必须在写报告/实施前正视）：
  1. 头文件注明结构来自 `ipad air m3 (T8122) / 18.3.x / DEVELOPMENT` 逆向且“created/reversed by Claude AI, so might be inaccurate”（`sandbox_research.h:13-14`）。本机是 A19/T8150 release `24A437`，字段偏移、`type_buckets` 数量（硬编码 9）、`storage_class` 编码都可能变。
  2. 代码把 `class_name` 改指到 `path_buf + 2`，并把 `"/\0"` 和 `"com.apple.app-sandbox.read-write\0"`（共 2 + 32 = 34 字节）写到 container extension 的原 `data_ptr` 路径缓冲里（`sandbox.m:52-62`）。若原 container 路径很短（例如只有 10–20 字节），`kwritebuf` 会直接**越界覆盖相邻内核堆内存**。
  3. 它把 `type_buckets[0]` 直接覆盖为找到的那个 class node（`sandbox.m:75`），但 `type_buckets` 的下标通常与 class 哈希桶/类型索引绑定，盲目覆盖 bucket 0 会破坏索引一致性；同时修改 `extension_set`/`class_node`/`extension` 时没有持有其内部 `ext_lock`（`sandbox_research.h` 显示 `extension_set + 0x98` 有 `lck_rw`），若其他线程并发查沙盒扩展会读到撕裂状态。
  4. `extension` 若带 `refcnt`/`refgrp`（`sandbox_research.h:21-24`）或 `os_ref` 引用，改字段而不动 refcnt 在后续卸载 extension/进程退出时可能引起生命周期异常。
- 因此**只作为 A1（token consume）失败后的备选**：必须先只读 dump 完整结构、确认所有目标地址都在普通可写 zone（不可写就立即放弃）、确认路径缓冲容量足够或改用可分配的普通 kalloc 缓冲（但需管理生命周期）后，才考虑小范围受控实验。

### 方案 E（ROI 低/不推荐）：`so_cred`、`fd_cdir/fd_rdir`、裸借 `ucred`

- `so_cred`：无 PAC 可写，但只影响部分 socket option（`uipc_socket.c:4682-4701`），不绕 socket create/bind/connect 的沙盒（`uipc_syscalls.c:284,382,1017`），且 close 多减引用。仅可作为只读验证 socket 偏移后的次要玩具实验。
- `fd_cdir/fd_rdir`：无 PAC 可写，只改路径解析根/当前目录（`vfs_lookup.c:404,480`），不绕过 DAC/MAC/data vault/SSV；需处理 `vnode_ref` 引用，不推荐。
- 裸借 `ucred`：本机 `proc_ro` RO 写不动；`fg_cred` PAC 签不出新值；MAC label RO 写不动。这三条彻底排除，不再投入。

### 层级总目标对照

| 目标层级 | 纯 data-only + 当前 KRW 能达到的上限 | 剩余必须靠 SPTM/TXM/AMFI 突破的部分 |
|---|---|---|
| 层级 1（Sileo/包管理 UI 装上、刷源） | **完全可达**：App 内嵌包管理前端 + 源管理 + `.deb` 下载；`/var/jb` 落盘用方案 A 或容器缓存 | 若要官方未修改 Sileo App 直接装进系统并获 root entitlement，受安装签名/entitlement 限制 |
| 层级 2（真实装/卸包、跑脚本） | **文件级装卸与 dpkg 数据库维护可达**；部分文件型 maintainer 脚本可由内置解释器落地 | 执行未签名 `/var/jb` CLI/daemon 二进制、任意原生 shell 脚本与 launchd 原生程序启动卡 AMFI/TXM |
| 层级 3（原生 `.dylib` tweak 注入） | **RemoteCall + ObjC/JS 注入调已有代码可达**（SemiJB 主战场），覆盖不少 UI/行为 tweak；DSC 内已有系统库可 `dlopen` | 未签名/ad-hoc/普通自签 tweak `.dylib` 注入平台进程卡 dyld LV、`cs_blob`、AMFI trustcache、TXM 注册与页哈希 |
| 提高权限（root 身份） | 可在目标特权进程内执行受限操作（借权限而非改自身 cred）；或通过方案 A 获得特定路径的 sandbox 读写扩展 | 让本进程稳定获得全局 uid=0 且不破坏 `tro_cred`/`task_tokens`：需合法内核路径更新 RO `p_ucred` 与 tokens |

---

## 7. 只读 KRW 观测点清单与安全验证顺序（严禁试写 RO 区）

原则：**只用读操作和已知的 zone/结构属性判断可写性，绝不通过“写一下看是 `EFAULT` 还是 panic”来探测 SPTM RO 区。** 内核页表自身也受 SPTM 保护，不要假定普通 KRW 能随意遍历内核页表 PTE 来测试权限。

### 第一步：纯用户态、零 KRW 的环境基线

1. `statfs("/")` 与 `statfs("/private/var")`：记录 `f_mntonname`、`f_mntfromname`、`f_flags`（核对 `/private/var` 是独立 rw 挂载，根卷是 `MNT_RDONLY`），`stat("/var")` 确认是 symlink、`lstat`/`stat` 确认解析目标为 `/private/var`。
2. `getuid()`/`geteuid()`/`getgid()`、`csops(getpid(), CS_OPS_STATUS, ...)` 读当前 `p_csflags` 基线。
3. 只读 sysctl：`security.codesigning.monitor` 与 `security.codesigning.config`（`bsd/kern/kern_codesigning.c:115-120`），确认 TXM/CSM 是否启用以及配置掩码。

### 第二步：自身 `proc` / `proc_ro` / `ucred` 链（只读自校准偏移）

1. 用 SemiJB 的 `proc_self()`（只读）和进程链表遍历找到自身 `proc`（验证双向链表 `p_list.le_next`/`le_prev` 回指一致，读 `p_pid` 匹配 `getpid()`，读 `p_name`/`p_comm` 匹配自身进程名；若 SemiJB `p_name=0x57D` 读出不合理字符串，用 `p_pid=0x60` 附近及字符串扫描自校准，**不要用 `off_proc_p_stat = p_flag+4`**）。
2. 在 `proc + 0x0..0x200` 范围内按 8 字节扫描候选指针，对每个候选 `P` 只读检查：
   - 是否为内核高地址、16 字节对齐、可读；
   - `P` 附近字段 `pr_proc`（`proc_ro.h:75`，偏移预计 `0x0` 区域，以源码布局核对）是否指回自身 `proc`（`proc_get_ro` 有 `pr_proc == p` 检查，这是极佳的自校准锚点）；
   - `proc_ro + 0x8` 是否指向 `pr_task`/task 内核对象（`proc_ro.h:76`，与 `off_proc_ro_pr_task=0x8` 对照）。
   - 找到满足 `pr_proc == self_proc` 的地址即确定为 `p_proc_ro` 的真实地址和偏移。这**完全只读**，且不需要写 `proc_ro`。
3. 读 `proc_ro` 内容：
   - 在 `0x18..0x48` 区域找符合 `ucred` 特征的 `p_ucred`（对照 `off_proc_ro_p_ucred=0x28`）：只读检查该指针指向地址可读，且其 `cr_posix` 区域的 uid/ruid 与 `getuid()` 相等、`cr_rw` 指针回指一致（`ucred.h:148,153,172`）。不要写它。
   - 读 `p_csflags`（`0x18..0x28` 附近的 4 字节整数，与 `csops(CS_OPS_STATUS)` 返回值比对自校准）。
   - 记录 `task_tokens` 区域的 32 字节内容，供日后观察（不修改）。

### 第三步：线程与 `tro_cred` 缓存观测（只读）

1. 枚举自身 task 的线程（用户态 `task_threads()` 拿 Mach port，再通过只读内核对象映射或 `proc` 的 `uthread` 链找到对应 `thread` 内核地址），只读 `thread->t_tro`（`thread.h` 中 `t_tro` 位于普通 `thread`，由 `thread.c:361` 写入）。
2. 读 `thread_ro`（布局见 `osfmk/kern/thread.h:186-207`）：
   - `tro_owner`（`+0x0`）应指回本 `thread`；
   - `tro_cred`/`tro_realcred`（`+0x8/+0x10` 起，`tro_creds` 组）应指回 `proc_ro` 中读到的同一个合法 `ucred`；
   - `tro_proc`（`+0x18`）应指回自身 `proc`。
3. 由此可只读交叉验证 `off_thread_t_tro`、`thread_ro` 内 cred/proc 偏移，并确认 `tro_cred` 与 `p_ucred` 一致。这同时证明：**即使将来改 `p_ucred`，本线程 `tro_cred` 在下一次 trap/syscall 边界同步前仍指向旧 cred**（且当前 `thread_ro` 本身是 RO 写不动的）。

### 第四步：fd / fileglob / socket 只读偏移校准（只针对 PAC 字段去 PAC 读取）

1. 在本进程先 `open` 一个已知文件（如 `/private/var/tmp` 下自建测试文件），`fcntl`/`fstat` 得到已知 `flags`/`mode`/`inode`。
2. 读 `proc + off_proc_p_fd` 区域内嵌 `filedesc`：`off_filedesc_fd_ofiles`（候选 `0x28`）读出的原始值用 `xpaci` 去 PAC 后应指向一个普通 kalloc 数组，数组第 `fd` 项指向 `fileproc`。
3. `fileproc + off_fileproc_fp_glob`（候选 `0x10`）`xpaci` 后得到 `fileglob`：读取 `fg_flag`（候选 `0x10`）与 `fcntl(fd, F_GETFL)` 对照；`fg_count`（紧随 `fg_flag`，4 字节 refcnt）应是小整数（如 1–3）；`fg_data` 原始值含 PAC，只保存原值不要裸改。由此校准 `fd_ofiles`、`fp_glob`、`fg_flag`、`fg_cred` 偏移（`fg_cred` 原始值带 PAC 但可直接读到并去 PAC，验证去 PAC 后等于第二步读到的自身 `ucred`！这也是确认 `fg_cred` 字段 PAC 属性的直接证据）。
4. 建一个普通 socket，用 `off_socket_so_usecount`（候选 `0x23c`）附近读取 `so_usecount` 与已知值对照校准；读 `so_cred`（无 PAC）应等于自身 `ucred`。

### 第五步：Sandbox / extension 对象完整只读 dump（决定是否可做方案 D 或只用方案 A）

1. 经已验证的 `ucred + off_ucred_cr_label(0x78)` 只读去 PAC 得到 `cr_label`（`ucred.h:173` 是 PAC 指针，读值需去 PAC）。
2. 只读 `label` 的 `l_owner`（`security/_label.h:82-88` 中 `l_owner` 在开头）和 `l_perpolicy[0]`（候选 `0x8`）、`l_perpolicy[1]`（候选 `0x10`）：`l_owner` 等于持有该 label 指针的 `labelp` 槽位地址（`security/mac_label.c:78-81` 分配时 `tmp_label.l_owner = labelp`，`145-155` 严格检查 `label->l_owner == labelp`；label 被多个 ucred 共享时可能是其中之一或专门的 cred label 持有槽，`MAC_LABEL_CRED_OWNED = ~0` 是另一编码，见 `_label.h:82`），因此读到 `l_owner` 后应与合法的 `&ucred->cr_label` 槽位或 label 归属地址对照，不要盲目假定它等于 label 自身地址；确认 sandbox slot 值非 0（slot 编码经 `mac_label.c:167-177` `mac_label_slot_decode`：raw `0` 解为 `MAC_LABEL_NULL_SLOT(~0)`，raw `~0` 解为 `0`，其余原样返回；SemiJB 的 `label_get_sandbox` 只是裸 `kread64(label + 0x10)` 不做 `decode`（`SemiJB:Cyanide/kexploit/kutils.m:549-551`），因此在非 0 且非 `~0` 的正常 label 指针情形下两者一致，但若读到 `~0` 则表示已清空的 NULL slot，不要当成指针解引用）。
3. 若 sandbox slot 解出非空 `sandbox_label` 指针，按 `sandbox_research.h` 只读读出 `profile`、`extension_set` 指针，再 dump `type_buckets[0..8]`、`sc_buckets`、每条 `extension_class_node` 链和 `class_name` 字符串：
   - 检查每个指针是否为合法内核地址、字符串是否可读且以 `\0` 结尾（长度合理 <128）；
   - 用 `sandbox_check(getpid(), "file-read-data", ...)` 结果交叉验证找到的类名；
   - 测量 container extension 的 `data_ptr` 原路径字符串长度 `strlen`，核对原缓冲大小是否远大于 34 字节（注意：从 `data_ptr` 起连续读 64/128 字节看后面的非零内容或结构边界，只能粗估，**不能证明分配容量**；所以即便路径看起来够长也不保证安全，这进一步说明方案 D 不如方案 A 干净）。
   - 重点确认这些对象是否位于普通可写 zone：对比已知的普通 zone 分配地址与只读 zone（`proc_ro`/`ucred`）地址分布；如果 extension 对象本身也在 RO 区域，方案 D 直接否决。

---

## 8. 建议给 team-lead 的下一步执行顺序

1. **不碰** `proc_ro->p_ucred`、`p_csflags`、MAC label、`ucred` 内容、`fg_cred`（PAC）。把 SemiJB 的 `procmgr_escalate`、`procmgr_unsandbox`、`zero_system_file_page` 列入禁用清单。
2. 按第 7 节在 `24A437` 做一次**纯只读自校准**（`p_proc_ro` 用 `pr_proc == p` 反查，`tro_cred`/`fg_cred` 用等于自身 `ucred` 验证，`task_exc_guard` 和 `rop_pid/jop_pid` 对照同一线程结构多字段交叉验证，不盲信 `offsets.m` A19 默认值）。
3. 移植 SemiJB `TaskRop` RemoteCall 子集（剥离官方 profile 依赖），保持默认 oneshot 签名，先做最小 RemoteCall（如对 SpringBoard 调 `getpid`/`strlen` 或简单无副作用函数），确认线程恢复和异常端口清理无误。
4. 打通方案 A：SpringBoard/合适 daemon `sandbox_extension_issue_file` → 本进程 `sandbox_extension_consume`；再由目标进程 `mkdir("/private/var/jb")` + `chown` 给本 App uid，本 App 原生代码接管后续全部普通文件读写。
5. 落地层级 1（App 内嵌源管理 + `.deb` 下载）与层级 2 的“App 内原生解包 + `/var/jb` 文件树 + dpkg 数据库维护”，脚本先用受控解释器覆盖纯文件操作；明确向项目组标注**未签名原生二进制执行与未签名原生 `.dylib` 注入平台进程仍属于 AMFI/TXM 线的硬卡点**。
