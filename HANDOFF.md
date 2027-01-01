# HANDOFF — ADAM 推进现场（恢复会话先读这个）

> 规则：本文件是"当前现场"唯一权威。**每个会话结束前必须更新本文件**（当前状态 / 下一步 / 新结论 / 新负面结论 / 新文件路径 / 新命令）；恢复会话第一步只读本文件即可直接接手，不要翻源码、不要翻会话历史重建现场。
> 最后更新：2027-01-01 14:25 JST（v86-v87 / run546-558）

## 1. 当前状态

- 7 阶段路线：1/2 ✅、3 GPU unpin ✅、4 伪造页被分配器接受 ✅、5 sptm 重类型化 ✅、6 ✅、7.1/7.2/7.3 ✅。**7.4/7.5 ⬜ 唯一目标：可控 PTE 写入 → 任意物理映射 → 持久化。**
- **F86（vm_page 注入）已走完**：机制全通（槽位/SPTM 检查/写原语），但被三堵墙夹死：
  1. `+0x38` 槽被内核重填极快（~5ms），`kmax64` 慢（~0.6-1s）且只能升（max 语义）→ 伪造页（scratch，地址低于 vm_pages）永远输；
  2. 真实页（vm_pages 数组内）地址高但消费时撞不变量：qs=4 未改 q5 → vm_page_queues_remove panic（0xad42894）；qs=3 → SPTM `sptm_tag_op` panic（run527）；munmap 页 → q2 listq packed 链 panic（0xad61278）；
  3. 唯一不 panic 的 v80（qs=4 + q5 改 q_state=0）也未命中（X 被别的线程弹走）。
- **v86（第一性原理转向：直接写 PTE）**：绕过 vm_page 注入，直接 `krw_kmax64(vpa[0]+delta+eidx*8, newPte)` 写 L3 表 PTE → **panic "Unexpected fault in kernel physical aperture"**（pc unslid 0x8c499ac = 内核 max-store 代码，far = 写的地址，x8=x9=newPte）→ **delta 窗口（0xfffffdf...）可读不可写**：kmax64 的 max-store 由内核代码在 aned 上下文执行，做 aperture 校验。
- **v87**：尝试找 L3 页的内核合法 VA 别名（直映候选 `0xfffffe0000000000 + (PA - pmPaBase)`）→ run555 vpa0 高于 aperture 跳过写；run558 锚定阶段崩（pc 0xb49f178 memcpy，非 v87 逻辑）→ **别名验证尚未拿到干净结果**。

## 2. 下一步（按序）

1. **v87 续：找 L3 页的内核合法 VA 别名**（`0xfffffe00...` 直接映射区）：
   - 别名成立 → `krw_kmax64(alias + eidx*8, newPte)` 直接写 PTE → **7.4 一步到位**（无竞态、无 SPTM 拦截）。
   - 需要干净跑一轮（避开 run558 那种锚定阶段崩溃）。
2. **若别名不成立 → 改打 per-CPU 缓存 PTE 指针**：`S=[tpidr+0x1b8]`，`S+0x8f8` 缓存 PTE 指针、`S+0x900` 计数（F85 发现）。这是 `0xfffffe00...` 正常内核数据，**kmax64 可写** → 改这个指针让内核自己的缺页路径把 PTE 写到我们选的位置（不跟任何线程竞速）。
3. F86 成功后：同法写任意 PTE → 阶段 7.4/7.5。
4. rootshell 旁线（积压，独立）：RemoteCall 借 launchd(PID 1) spawn dev 签 sh → 写 ucred → `id`。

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
- **app 侧堆损坏风险**：ANE 载体 churn 会损坏 app heap（krw.m 注释 + run371-373 的 SIGABRT/PAC/SIGKILL），长循环/大量 PLog 会加剧；热路径尽量少分配、少日志。

## 7. 运维备忘

- 设备：iPhone Air `6CD9CC47-8750-5C1B-AAC2-4014A91CE1FB`，无线 localNetwork；锁屏时 launch 被拒（FBSOpenApplicationErrorDomain 7 Locked），先 `xcrun devicectl device info lockState` 看 `passcodeRequired`。
- 设备时钟比主机(JST)慢 1 小时（panic 文件名用设备本地时间 UTC+8）。
- panic 后设备自动重启，约 1-2 分钟恢复连接；应用内日志在 appDataContainer `tmp/jbprobe.log`（每次启动 truncate，F86 行 fsync）。
- 实验判定 grep：`grep 'F29 hit\|typeNow\|F74 \|F86 ' <log>`。
- 每会话结束：更新本文件；重大成果同步 `docs/evidence/` + 总索引 + `git push origin air-27-amfi-probes-wip:air-27-public-docs`。
