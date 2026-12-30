# GitHub / X 细粒度动态情报（截至 2026-12-29 09:2x UTC / 18:2x JST）

采集方式：`gh api` 秒级 `created:` / `pushed:` 区间切片 + Events API 实时流 + issues/PR 检索；X 侧经公开转载与聚合源交叉核对。**非笼统"最近"检索**。

---

## 一、最高价值：直接解你 Session 17 核心矛盾的公开成果

### `rowanwang67/sptm-uat-tlbi-race-analysis`（★1，Python，475KB）
- 建 2026-12-26 08:58，**最后推送 2026-12-28 23:35**，但文档内含 **12-29 当日两轮更新**
- 环境：A15 / T8110（iPhone14,7）iOS 27.0 `24A437`，UAT Private Mode，全程 `unsafe_krw=false`、无 panic

**★ 干净池 ctx 绑定/偷换配方（`POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md`）**

这直接解了你 Session 16/17 钉死的"占槽与干净互斥"。关键在 AGX kext 流命令 `command == 65540` 分支（静态偏移 `0x8184030`，事件等待提交函数 `sub_17F224`）：

```c
if ( current_event_value >= threshold ) {
    unlock_event();
    return 1;   // 早退：不创建描述符、不入队、不调 pool_alloc
}
// 只有 current_event_value < threshold 才走完整提交 + pool_alloc
```

由此解释两个历史假象：
- **预满足阈值**（事件值 == 阈值）→ 早退空操作，首提 11–41µs、二次 4–10µs。**把它的 `kr=0,o0=0` 当占槽次数是假压力源**，据此得出的 0 跨属主结果不能否定池偷换假说。
- **阈值 `-1`**（`0xffffffffffffffff`）→ 真进 `pool_alloc`，但事件永不满足，GPU 等到超时 → `Channel error` + GPU 通道重启；`OP_IO_BATCH` 紧循环连发 **55 次内即触发 GPURestart 与 `Deny submissions` 黑名单**。

**干净配方（步进阈值 + 即时信号）**：
1. 每连接 `io_open("AGXAccelerator", 1)`；`sel 28` 建 eid → `sel 30 {eid,0}` 置 0；`sel 6` 建 qid → `sel 24` 绑定；`sel 12` 建 shmem；S2 kind-1 固定 `{1,0,1,0xC0000001,0,24}`
2. 维护严格递增 `k`，令 `T = k * 0x1000`，`umem_write` 只改 S1 shmem **偏移 +16 的 8B 阈值**为 T（保证当前事件值 < T，必走 pool_alloc）
3. `io_call(conn, 25, {qid,0,1,64}, item, 0, 1)` 提交
4. **立即** `io_call(conn, 30, {eid, T})` 把事件推到 T，使 GPU 等待微秒级满足

**实测：264 次 + 后续 23,320 次提交，`kr=0,o0=0` 全成功，Channel error = 0、GPURestart = 0、Deny = 0。** 耗时双峰（快簇 8–17µs / 慢簇 50–180µs）并跨轮漂移，符合 `Gart+488` 非 -1 快路径 vs 被在线偷换后重置 -1 重走 SPTM `EP10` 绑定慢路径。

**但跨属主仍被隔离**：2,880/2,880 GPU 读全中自己页，200 次交错写 0 落外部金丝雀页。机制是 `pool_alloc`（`0x1909FC`）在管理结构 `+40` 数组维护**每次换绑递增的 epoch/代际 token**（`((old & mask)+1) & mask | (ctx << shift)`），写入 `desc+480`，再拷入 `workitem+1648`（ctx 写 `workitem+12`）。旧代数工作项不会误用已重绑的新属主 ctx。

**★ 假阳性教训（对你直接有用）**：裸 GVA 读工具 `bypasses Metal residency tracking`，`sel 8` 固定 GVA 经 `sel 11` 模式 5 映射后若不经常规 Metal 提交持有驻留，会被 **AGX 后台驻留驱逐器数秒内按批异步卸载** → GPU 读变 0，但 CPU 读 backing 仍原值、VA 仍占用。**这不是 GMMU 丢映射**。单发 `sel 11 {rid,5}` 即 100% 恢复。另：`sel 11` 是 `set_resource_purgeable`，模式 1..4 不拆 GVA，**只有模式 5 是 make-resident**。

### 与你研究的关系（重要）
该仓库明确引用 **`IvanIVGrozny/iOS27.0.1-SPTM-Research`**（T8150/iPhone Air，★95，建于 10-21），并转述其阴性结果："`AGXDeviceUserClient` 的 18 个 externalMethod selector 全是功耗/性能采样接口，够不到 UAT 映射变更"。

**这与你 Session 17 的判决独立收敛**——你查明所有能到 `pool_alloc` 的 method 被 `com.apple.private.agx.performance-spi` 封死，方向一致。

---

## 二、27.4 固件前瞻（版本决策相关）

`SEL25_ABI_AND_27_4_FIRMWARE_UPDATE.zh-CN.md`，样本经 HTTP Range 从 Apple CDN 只抽 im4p，未下整包未刷机。

| 版本 | SPTM 版本串 | sptm.macho 字节 |
|---|---|---|
| 27.0 `24A437` | `SPTM-820.0.22\|2026-08-08` | 1,196,064 |
| 27.2b3 `24B5099f` | `SPTM-820.80.2\|2026-12-02` | 1,212,448 |
| 27.4b `24D5036h` | `SPTM-820.40.23\|2026-09-27` | 1,212,448 |

**不能凭 `820.40 < 820.80` 认为 27.4 更旧**——全量反编译比对后，27.4 的 6 个相关函数与 b3 **语义完全一致**。

**关键判决：b3 → 27.4h 的 DeviceTree 把三个属性移除了**（`verify-gmmu-tlbis-at-sync`、`gmmu-tlbi-verification-reg=0x204017038`、`gmmu-tlbi-verification-bit=16`），其余 `/arm-io/sgx` 与 27.0 无差异。

但精确语义是：属性缺失 → `G+129 = 0`，而该检查发生在 **Dekker 锁已获取、CPU TLBI 与锁内 `DSB SY` 已执行之后**；`G+129==0` **只跳过 GMMU MMIO bit16 忙位轮询核验与超时 panic**。

**所以 27.4 真机上 b3 的 H 页 Dekker 互斥 + CPU TLB 失效 + dsb sy 强屏障依然启用**，关掉的只是附加硬件完成位核验。→ 27.0 在 EP3/7/9/11 缺 Dekker 互斥是苹果**持续保留修复**的并发面，不是实验分支噪音。

另：第 5 处同步块由 `issue-gmmu-tlbis-at-retype` 控制（写 `uat_instance+128`），该属性在 27.0/b3/27.4h **三份 DT 中均未出现** → `sptm_retype` 内那段 TLBI 默认不执行。

---

## 三、与你设备型号完全一致的适配（3 小时前）

### `Cheese333334/lara-f2-air`（★1，今天 06:15 推送）
针对 **iPhone Air / iPhone18,4 / iOS 27.0.1 `24A446`**，patch 上游 `Ping-2o/lara-f2` `v2.0.3-terminus`（commit `0414d0e9`）。

**故障描述与你环境高度相关**：Air 上默认 42-bit/MTE 策略强制 ANE-direct bulk 后端、跳过 socket carrier，Initialize System 时 **kernel MTE tag-check fault panic**（期望 tagged `0xf6fffe210800cf08`，实际 faulting `0xf7fffe210800cf08`），发生在 SBX post-exploit 写入期。

**修法**：`iPhone18,4 + 24A446` 默认走 socket carrier（签名 Air profile 带完整 socket/PTOV globals）；socket 未激活时**拒绝 SBX** 而非重试会 panic 的 ANE-direct 写路径；VFS/SBX 日志同步落盘防 panic 丢最后阶段标记。Air offsets 见 `Cheese333334/terminus-iphone-air`。

### 其他相关
- `ClutchKickin/cyanide-terminus-fix`（★3，12-28 22:16）— **MTE tag-preserving xpaci**
- `lxreeeeeeeeenz/mte-ane-research`（12-28 16:15）— **T8150 / A19 Pro ANE DMA 的 MTE bypass 研究**，仅 README + TODO + docs
- `reyyanbereka2010-dotcom/sptm-lab`（★7，**今天 03:25** 推送，153MB，C）— 含 `cve_2026_112611.pdf`、`16e_sptm_bringup.md`、`kern rw`、`jsc27`
- `reyyanbereka2010-dotcom/Terminus-16e`（★2，今天 03:25）— iPhone17,5 / t8140 bringup
- `sileo4tweaks/Ayanam1-Research`（★13）— sptm diff for 27.0–27.3

---

## 四、上游主线动态（秒级 Events 实测）

### `Ping-2o/lara-f2`（★747，fork 127，Objective-C）
最后推送 12-28 20:35。Release 节奏极密（12-28 当晚 5 个）：
`v2.0.0-terminus`(18:26) → `v2.0.1`(18:46, wide-VA/MTE A19 Pro 修) → `v2.0.2`(19:30, Cyanide beta-5 适配核) → `v2.0.3`(20:04, 39-bit classic + 42-bit beta-4 混合) → **`v2.0.4`(20:35, MTE aned panic 修：socket 默认 + pipe-count 缓解)**

**近 40 分钟实时事件**：09:08:14 WatchEvent、09:08:03 WatchEvent、08:55:23/22 IssuesEvent(AcidBurn83)、08:41:10 ForkEvent、08:30:55 **IssueCommentEvent(khanhduytran0)**、08:15:32 ForkEvent — 社区活跃但无新 PushEvent。

未解 issue：**#226 `[iPhone18,3/24B156] v2.0.1-terminus: Initialize RemoteCall immediately panics`**（12-28 18:59）

### `kolbicz/Cyanide-terminus`（★298，fork 75）
最后推送 12-28 23:44（Beta 5）。12-28 密集迭代：beta-4(16:10) → beta-5-preview(17:59) → preview-2(19:58) → preview-3(21:04) → **beta-5(23:44)**。
关键 commit：`iOS 27: close kernel access before suspend`（22:45）、`Beta 5: sideload source entry`（23:44）。

**近 40 分钟**：09:16:38 / 09:14:20 / 09:13:27 / 09:04:17 / 08:59:36 / 08:56:41 / 08:53:23 连续 WatchEvent（**7 分钟内 7 个 star**，热度上升）；08:36:23/17 **PullRequestEvent(SamZong233)**。
issue #123（12-28 10:32）：`iPhone14,7 / 27.2.1 (24B156) Terminus kernel R/W PASS`。

### 其他今日新 issue（几小时内）
- `HHNiOS/Dopamine_Terminus` #1（**今天 07:12**）：`[terminus] KRW error -4 on iPhone12,1 / iOS 27.0.1 (24A446): ANE subtype 3 has n...`
- `huami1314/Facet` #127（**今天 08:10**）：适配 39 位机器
- `Lakr233/vphone-cli` #1425/#1424/#1422（12-28）：**SPTM SPRR 寄存器无 exit 设置**、guest 调 SPTM 时少动寄存器、按 operation 统计 SPTM 调用

---

## 五、X / 公开侧动态

- **@opa334（Lars Fröder）**：强烈建议在意越狱者**不要升 27.2**，因传言 **27.2 Beta 3 已修 SPTM 绕过**；明确声明**与 Calif 演示无关**，但该绕过本身可用于越狱（>26.0.1 需新内核漏洞）。注：其实际发布平台为 `@opa334@infosec.exchange`（Mastodon），X 侧多为转载。
- **@bellis1000（Billy Ellis）**：`At #hexacon — Calif.io demos iOS 27.0.1 untethered jailbreak on iPhone18 Pro`（Hexacon 会议现场演示，重启不丢越狱环境）
- **@sysxplore（12-27 06:00）**：Terminus  exploit 公开，Revealer 团队发布，利用 ANE 处理漏洞读写内核内存，**适用 27.0–27.2.1，iPhone 11 至 iPhone 18 Pro 已测**，**Apple 已在 27.3 修复**
- **Calif 团队（12-24）**：披露 AirDrop 零点击链（CVE-2026-114015 TLS 漏洞可自动接收并打开恶意 PDF），另有一条**不依赖该 TLS 漏洞、不在 27.3.1 修复范围内**的路径
- 27.4 Beta 1 修订版已于 12-23 推送（`24D5036l`；上文固件分析用的是 `24D5036h`）

---

## 六、对你当前任务的直接建议

1. **立刻可用**：那份"步进阈值 + 即时 sel 30 信号"配方直接解你 Session 17 的"占槽 vs 干净"死结——你之前用 SignalEvent（不占槽）和 Metal 块重放（每次 fault）都不对，正解是 **`65540` 事件等待命令 + 阈值严格大于当前事件值 + 提交后立即信号**。它走真 `pool_alloc` 且零重启。
2. **代际 token 是新的硬边界**：即使干净占槽成功，`workitem+1648` 的 epoch token 会挡住跨属主串台。这是你之前未识别的防护层，值得纳入静态模型。
3. **驻留驱逐假阳性**：你的 PHYS_JUDGE hits=0/64 可能部分受此干扰——需按 §1 的教训，每轮前置 `sel 11` 模式 5 并重验 GPU 读，否则读到 0 不代表越权失败。
4. **版本策略不变**：27.4 仍保留 Dekker 互斥，27.0 的缺口是苹果持续修复方向。保持 24A437 正确。
5. **Air 专属风险已知**：`Cheese333334/lara-f2-air` 明确指出 iPhone18,4 默认 42-bit/MTE 路径会在 SBX 写入期 MTE tag-check panic，须走 socket carrier。若你要试 SBX 相关操作，这条必读。