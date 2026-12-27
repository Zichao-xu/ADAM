# T8150 SPTM / GMMU 离线候选探测模块（纯本地编译，未触碰手机）

目标机：iPhone Air (`iPhone18,4` / D23AP / T8150)，iOS 27.0 `24A437`（死守不升级）。
编译环境：Xcode 27 beta，iPhoneOS27.0.sdk，arm64e，minos 26.0，`-Wall -Wextra` 零告警。

## 1. 本轮 XNU 侧新核实的精确事实（kernelcache.macho / AGXG18P）

- **SPTM UAT 私有入口全部是 `bl pmap_iommu` 前的内核 wrapper**：
  调用前 `mov x16, #(ep_num); movk x16, #7, lsl #32`（class 7 = UAT）后 `bl 0xaba8018`（SPTM 陷入）。
  - ep8 `UNMAP_BEGIN` wrapper `0xfffffe000b47d6f0` ← 唯一调用点 `0xfffffe000adc9e20`（函数 `0xadc9b5c` 内）
  - ep9 `UNMAP_CONT` wrapper `0xfffffe000b47d730` ← 唯一调用点 `0xfffffe000adc9e38`（同一函数，紧跟 ep8 循环）
  - ep10 `SET_CTX_ID` wrapper `0xb47d770` ← 唯一调用点 `0xadc908c`（`pmap_iommu_ioctl` cmd `0xbee0`）
  - ep11 `REMOVE_CTX_ID` wrapper `0xb47d7b0` ← 唯一调用点 `0xadc8e4c`（cmd `0xbee1`）
- **IOUAT 32 槽延迟 unmap 批处理队列（极关键）**：
  - `IOUAT::unmap` 内部实现 `0xfffffe000b425cb8`：把 `{vaddr, ..., pages}` 追加到 `this+0x40` 的内联数组（每项 40B = 0x28），计数在 `this+0x540`，锁在 `this+0x548`。
  - **只有 `count == 0x20`（32 条满）才先调 `IOUAT::commitUnmaps`（`0xb424554`）再入队，否则只入队不执行 SPTM unmap**。
  - `IOUAT::commitUnmaps` 会成批跑 ep8/ep9 释放物理页。
- **ep10 / ep11 的 XNU 驱动路径**：
  - `IOUAT::setClientContextID`（`0xb425440`）：先调 `commitUnmaps` → 抢 `IOUAT+0x28` 锁 → `pmap_iommu_ioctl(0xbee0, &ctx, 4, ...)`。
  - `IOUAT::removeClientContextID`（`0xb425580`）：同样先 `commitUnmaps` → 抢同一把锁 → `ioctl(0xbee1)`。
  - 在 AGXG18P 中二者**仅被** `AGXSecureGart::registerContextID`（`0x857e94c`）调用（stub `0x85a0c3c` / `0x85a0c4c`），即 UAT 开关 `byte[0xb9062e0]` bit0=1 分支（本机 UAT 开启）。
  - `AGXSecureGart::unmapFromThisGart`（`0x857d6f0`）走 `IOUAT::unmap` stub `0x85a0c8c` 并在多段循环中频繁直接调 `commitUnmaps`（`0x85a0c1c`）→ 普通 Metal buffer 释放会同步冲刷 unmap 批。
  - **锁域结论**：XNU 侧 ep10/ep11 互相同一把锁串行；且进入前先 `commitUnmaps`。所以不要指望并发用户线程撞 `UAT_STATE_LOCKED`（同 state 必 panic）；真正无锁窗口仍是 **SPTM CPU ↔ GMMU/GPU 硬件异步完成**。

## 2. Mac 真机（M3 Pro）实测确认的 Metal 地址空间行为（写探测模块前必须知道）

1. `MTLBuffer.gpuAddress`（本机形如 `0x10000018000`，16KB 对齐）**不是分配出来就对任意队列可直接裸指针访问的**：
   - 未在该队列声明过资源时，kernel 里 `*(device uint64_t*)rawVA` 写返回 CB status=Completed(4)，但**不会写进该 buffer 的物理内存**（落到了默认/空页映射）。
   - 必须在 command encoder 里对该 buffer 调 `useResource:usage:`（或绑定一个 shader 真正使用的 `setBuffer:` 索引）一次，Metal 才会把它映射进**该队列上下文的 GPU 地址空间**。
2. **一旦在某队列上映射过一次，该映射跨 command buffer 持续存在**：后续 CB 完全不提这个 buffer、只传 `uint64_t` 地址数组，也能正常读写它（这就是预热 GMMU TLB 并做解绑后裸地址探测的原理）。
3. **Metal 队列不会偷偷 retain 用完的 buffer**：完成 CB 后把 buffer 放到内层 `@autoreleasepool` 里 `= nil`，pool drain 后 `weak` 引用立即归零（`releaseDeferred == 0`）→ 物理页释放与 GART unmap 时机确定可控。
4. 直接写 `uint64_t` 用普通指针 `*p = val` 即可（Codex 测出 Metal 4 编译器拒绝 `atomic_store_explicit(atomic_ulong)`；我们不用 64 位 atomic_store，规避该限制）。非 volatile 指针写实测也生效，但我们 shader 用 `device uint64_t*` 每线程不同地址写入已稳定复现。

## 3. 交付物（全部 arm64e `.o` 已编译验证）

目录 `/tmp/uat_candidate_harness/`：
- `UATCandidateProbes.h/.mm/.o`（37,904 B）：**候选 A —— ep8/ep9 释放物理页后陈旧 TLB 命中探测**
  - 固定同一个 `MTLCommandQueue`（同 ASID `ctx`）→ 分配 victim（Shared）→ `useResource` 映射进队列地址空间并用裸地址 kernel 反复写所有 16KB 页 → CPU 读 `.contents` 验证 warm 成功 → 内层 pool 释放 victim（可叠加 sel26/purgeable Volatile/Empty 模式）→ 立即分配 `reclaimCount` 个同尺寸 Shared buffer 抢占物理页并在每个 16KB 页首写唯一 canary → 在同一队列上用 `setBytes`/addrList 裸地址对旧 `V_i` 写唯一 magic → CPU 扫描 canary。
  - **判据（无误报设计）**：
    - `STALE_HITS`：magic 出现在 reclaim buffer `R` 的物理槽，且 `V_i` **不在** `R` 当前 `gpuAddress` 范围内（当前页表不可能把 `V_i` 合法翻译到这块物理页）→ **铁证**。
    - `vaReuseAmbiguousHits`：`V_i` 恰好又被分给了 `R`（VA 复用导致的合法重映射）→ 单独归类，不算漏洞证据。
    - `cleanMisses`：probe 正常完成且回收 canary 零改动；`gpuFaults`：CB 报错（页表无映射导致 fault 的正常基线表现）；`probeTimeouts`：超时。
  - 模式：0 纯释放、1 purge Volatile、2 purge Empty、3 冷 TLB 对照（probe 前换新队列）。
- `UATContextRebindProbe.h/.mm/.o`（30,464 B）：**候选 B —— ep11 解绑 ctx → 新队列 ep10 换绑 ctx 的 ASID 陈旧 TLB 探测**
  - `bufA` 保持存活钉住物理页 `P_A`；队列 A `useResource` 预热后销毁队列 A（`qRelDefer` 监控是否真释放）；新建队列 B 裸地址写旧 `V_A` 写入 `magicB`。
  - **自验证对照**：若 B 写中了 `bufA`，立刻换另一个从未碰过 `bufA` 的全新队列 C 再测一次；若 C 也能写进 `bufA`（`controlWroteBufA`），说明 `V_A` 仍在共享页表映射里合法可达，**不计入 `STALE_CTX_HITS`**；只有 C 写不进、B 能写进才计为跨上下文陈旧 ASID 命中。Mac 共享模式下 150 次全被对照正确判为 `controlAlsoWrote`（Mac 非 UAT Private Mode；iPhone Air DT `agx-address-space-mgmt-mode = 1` 为 Private Mode，真机表现待测）。
- Codex（`gpt-6.3-astra`）代工的干净纯 Metal 模块（也已编译为 arm64e `.o`）：
  - `/tmp/gpu_addr_bench_clean/GpuFootprintBench.o`（TLB 压测与资源分配/释放速率，Mac 实测约 16 万 buffers/s）
  - `/tmp/scatter_bench_clean/IndirectScatterBench.o`（间接 scatter/gather、裸地址写、指针追逐延迟、队列创建销毁 churn `RunCommandQueueChurnBench`）
  - `/tmp/metal_bench_clean/MetalBench.o`（多线程 purgeable churn）
  - `/tmp/sptm_parallel/A2_agx_abi/gpu_driver_recipe.o`（沙盒 `clientType=1` 打开 `AGXAcceleratorG18P` 已实测 `kr=0`；raw sel 6/7/8/9/26 封装；purgeable 与 Metal churn）

## 4. 上机测试建议流程（等手机拿回来、确认备份与风险后）

1. 先跑只读/轻量基线：`AGXUATDriver openUserClientPreferType1` + sel 2..5 确认环境；跑 `UATCandidateProbes` 模式 3（冷 TLB 对照）与模式 0 各 100 次对比。
2. 判读重点：
   - 若模式 0 出现 `staleHits > 0`（或模式 1/2 出现）且模式 3 接近 0 → 抓到**不依赖 panic 的陈旧 GMMU TLB 写原语**，随后把 reclaim spray 换成页表页（`retype` 清零对 TLB 命中无效）即可推进 SPTM 绕过。
   - 若模式 B 出现 `staleCtxHits > 0` 且 `controlWroteBufA == 0` → 抓到 ep11 ASID 失效未完成即重绑的跨上下文翻译残留。
3. **风险必须提前告知用户**：
   - 陈旧 TLB 探测在“TLB 已刷掉、页表项已失效”的正常情况下会让 GPU 访问未映射地址 → Metal 命令缓冲报错、GPU 复位，极端情况可能导致整机 panic/重启。
   - 本模块全部设置有界超时（`dispatch_semaphore` 等待 + timeoutMs），不会死循环卡死 App，但无法避免内核 panic 本身。务必在备份后、保留系统 `24A437` 的前提下测试，绝不点升级。
