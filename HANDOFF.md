# HANDOFF — ADAM 推进现场（恢复会话先读这个）

> 规则：本文件是"当前现场"唯一权威。**每个会话结束前必须更新本文件**（当前状态 / 下一步 / 新结论 / 新负面结论 / 新文件路径 / 新命令）；恢复会话第一步只读本文件即可直接接手，不要翻源码、不要翻会话历史重建现场。
> 最后更新：2027-01-01 10:50 JST（v76/v77 / run468-501）

## 1. 当前状态（3 行）

- 7 阶段路线：1/2 ✅、3 GPU unpin ✅、4 伪造页被分配器接受 ✅、5 sptm 重类型化 ✅、6 ✅、7.1/7.2/7.3 ✅。**7.4/7.5 ⬜ 唯一目标：可控 PTE 写入 → 任意物理映射 → 持久化。**
- **v76（run469/474/481）**：并发 fault spinner + kmax64(+0x38,X) 验证了竞态模型——round0 曾出现 `s1 == X`（kmax 的 store 落地且 spinner 结束后槽仍是 X，run469），但随后直接 fault 时槽已被别的 anon fault 重填；spinner 480 个 entry 在 kmax 完成前就烧完，kmax 完成时槽被重填成 >X 的 vm_page（run481 s1=0xfffffe006f45cd40 > X=0xfffffe006d88f980）。
- **v77**：扫数组顶部 512 页找最高地址 clean free 页（q0/q2/q3==0、qs=3/4、FTE rd=wx=0）→ 全部没有（顶部页 q2/q3 都是 packed 链，qs=1/2），`X=0`。
- **F86 注入链路已跑通**：v69c 证明 anon fault 弹 `pcpu+0x38` 单槽（清 0）；v73 run442 完整成功一次（kzero64(+0x38)+kmax64(+0x38,scratch) → s1==scratch → fault=1 → UREAD=0x7777，但 PTE 指向普通页，因 PLog 间隙槽被内核重填）；run448/463/467 进一步定位到**槽在 ~5ms 内就被内核重填**（kzero 后 s0 立刻非 0），且 **kmax 事务期间（~0.6-1s）槽值会被重填**，max 语义下 scratch(低于 pagesPtr) 或普通高 PA 页的 vg 都很难赢。
- 关键约束已解：SPTM `pmap_recycle_page` 检查 = FTE 表 `entry[8]|entry[0xc]`（rd|wx）==0；**munmap 后的 anon 页 FTE rd=wx=0 且停在 inactive 队列（qs=9→11，稳定不被再分配）**，是理想目标页。

## 2. 下一步（按序）

1. **F86 收尾：解决 +0x38 槽被重填的竞态（当前代码 v75，`jb_probe.m` :7930-8020）**：
   - 已证实：anon fault 弹 +0x38 单槽并清 0；kzero64 有效但槽 ~5ms 内被内核重填；kmax64 慢(~0.6-1s)且 max 语义；scratch(pcpu+0x3000) 与真实 vm_page 地址都低于重填值或存在重填竞态。
   - 待验证路线（按优先级）：
     a. **kzero64(+0x38) 紧接 kmax64(+0x38,scratch)（中间不要 RawRead/PLog）**：run448 里 s0 读取(4ms) 导致重填；去掉 s0 读取后窗口可能 <1ms，若 kmax 事务快(~12ms 情况)可赢。
     b. **用真实 in-array vm_page_t（高 PA，bestVG 逼近 pagesEnd）+ 每次新空 L3 entry**：run463 已 s1=0 说明 fault 弹了槽，但 PTE 得到别的 PA（重填或 kmax 未写）；需先跑通并抓 run467 panic 日志确认（/tmp/s3_run467.log 后设备 4016，重启后取 panic-full）。
     c. 若 +0x38 永远被重填：考虑改用 +0x40 链表（pop=head->q0）或从另一路径（如 kzero64 后让内核自己 refill 进我们的页）。
   - 注意：**fault 后必须先用户态读 fv[0]**（UREAD）再 KRW；每次实验结束必须 `krw_transport_quiesce(5000)`（否则 24s 后 aned panic，pc unslid 0xb49f11c）。
2. F86 成功后：同法写任意 PTE → 阶段 7.4/7.5（可控 PTE → 任意物理映射 → 持久化原语）。
3. rootshell 旁线（积压，独立）：RemoteCall 借 launchd(PID 1) spawn dev 签 sh → 写 ucred → `id`。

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
| `demo/app/jb_probe.m`（~8150 行） | 全部探针。STAGE3_UNPIN32 入口 :7407；F15 工蜂 :7377；**F86 块 :7841-8000（当前 v73）**；F84 :8002+ |
| `/tmp/s3_run391..435.log` | 本次会话真机日志（v69a/b/c、v70、v71a/b、v72a/b、v73） |
| `/tmp/panic_f86_r386.ips` | run386 panic（qs=10 active 页注入 → vm_page_queues_remove 链断 0xad42894） |
| `/tmp/panic_f86_r435.ips` | run435 panic：aned 内核 data abort，pc unslid 0xb49f11c（memcpy），坏指针 0xfffffeadd9120000（MTE tag 0xad） |
| `/tmp/panic_f86_r436.ips` | run436 同 aned panic（未 quiesce） |
| `/tmp/panic_f86_r467.ips` | run467 panic：Unexpected fault in kernel physical aperture，pc unslid 0xad42894（vm_page_queues_remove packed 链走断），x0=0xfffffe0073444516 → 注入真实 inactive-queue vm_page_t 清 q0 破坏队列 |
| `/tmp/DevProbe-2027-01-01-084556.ips` `/tmp/DevProbe-2027-01-01-084839.ips` | run407/408 应用崩溃：CVPreAllocateThread EXC_ARM_MTE_TAGCHECK_FAIL（kzero(+0x30)+取 X 双分配竞态） |
| `/tmp/DevProbe-2027-01-01-081404.ips` `/tmp/DevProbe-2027-01-01-081500.ips` `/tmp/DevProbe-2027-01-01-081553.ips` | run371-373 应用崩溃（SIGABRT/PAC fail/SIGKILL，旧 v67 时代） |
| `docs/evidence/2026-12-31-pt-landed/` | 阶段 5 铁证 27 份 + README |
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
- **`pagesEnd` 之上不可读**：v74a run455 RawRead pagesEnd+0x0/0x4000 等 → 内核 panic（unmapped），不要探测/写入 pagesEnd 之上。
- **+0x38 槽被内核重填极快（~5ms）**：kzero64(+0x38) 后紧接着 RawRead 读到的 s0 已非 0（run448 s0=0xfffffe005fbc5240）。kmax64 是慢事务（~0.6-1s），期间槽值会被重填成 vm_page 指针（通常高于 scratch 与多数页），max 语义下写不进去；run463 s1=0 但 PTE PA≠bestPA。
- **kmax64 后若在 fault 前插入 PLog/RawRead，槽会被重填**（run442 s1==scratch 但 PTE 指向普通页）→ fault 必须紧跟 kmax 返回。
- **aned 延迟 unload panic**：不调 krw_transport_quiesce 时，kmax 后 ~24s aned 在 memcpy(0x3fe0, bad MTE-tagged ptr) 处内核 data abort（pc unslid 0xb49f11c，run435/436）；调用 quiesce(5000) 后干净退出（run442/448）。
- **app 侧堆损坏风险**：ANE 载体 churn 会损坏 app heap（krw.m 注释 + run371-373 的 SIGABRT/PAC/SIGKILL），长循环/大量 PLog 会加剧；热路径尽量少分配、少日志。

## 7. 运维备忘

- 设备：iPhone Air `6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB`，无线 localNetwork；锁屏时 launch 被拒（FBSOpenApplicationErrorDomain 7 Locked），先 `xcrun devicectl device info lockState` 看 `passcodeRequired`。
- 设备时钟比主机(JST)慢 1 小时（panic 文件名用设备本地时间 UTC+8）。
- panic 后设备自动重启，约 1-2 分钟恢复连接；应用内日志在 appDataContainer `tmp/jbprobe.log`（每次启动 truncate，F86 行 fsync）。
- 实验判定 grep：`grep 'F29 hit\|typeNow\|F74 \|F86 ' <log>`。
- 每会话结束：更新本文件；重大成果同步 `docs/evidence/` + 总索引 + `git push origin air-27-amfi-probes-wip:air-27-public-docs`。
