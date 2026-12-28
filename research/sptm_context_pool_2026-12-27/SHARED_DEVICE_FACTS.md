# 共享真机/固件已核实硬事实（WorkBuddy 主 session 实测，供各并行线对齐）

## 1. Stage 1 真机只读探针结果（iPhone Air D23AP 24A437，2026-12-27 11:34 设备时间，已跑完退出 0，纯只读无 ANE 无污染）
- 运行身份：复用已安装 `com.example.devprobe`（自签 TeamID `XXXXXXXXXX`，无 gpu-restricted 等私有 entitlement），沙盒内运行。
- `IOServiceOpen`：`IOGPU` 匹配到服务 **`AGXAcceleratorG18P`**（class `AGXAcceleratorG18P`），`clientType=1` **打开成功 kr=0x0**。
- 只读 selector 全部 `kr=0x0`（`IOConnectCallStructMethod` 与 `IOConnectCallMethod` 无输入均成功）：
  - sel 3 (out 8B): 全 0
  - sel 5 (out 16B): 两次分别返回 `9c96020c.../9c96020d...` 与 `9c96020d.../9c96020e...`（变化计数器/时间戳）
  - sel 4 (out 32B): `9b96020c... 00c0ff0801000000 00406c0401000000 400000000000...`
  - sel 2 (out 536B): 开头 `00405d0401000000 0800000008000000 ...`（GPU 特性/配置结构）
  - `IOServiceClose` kr=0。
- IOKit 服务树可见：`AGXArmFirmwareMapper`、`AGXFirmwareKextG17RTBuddy`（**出现 2 个实例**）、`AGXAcceleratorG18P`。
- 沙盒限制：`IODeviceTree:/arm-io/sgx` 能打开（返回 OK），但 `IORegistryEntryCreateCFProperty` 只暴露 5 个属性（`device_type, metal-standard, name, opengl-standard, procedural-antialiasing`），`agx-address-space-mgmt-mode`/`issue-gmmu-tlbis-at-retype` 等在沙盒内返回 ABSENT（**属性级沙盒过滤，不代表 DT 里不存在**）；`/chosen` `gpu-iouat` 沙盒内 ABSENT。

## 2. 离线 D23AP DeviceTree（`/tmp/sptm_parallel/A2_agx_abi/DeviceTree.d23ap.bin` 原始 DT 二进制 100% 解析，432 节点）
- `/arm-io/sgx`（41 props，`compatible = "gpu,t8150"`）：
  - `agx-address-space-mgmt-mode = 1`（Private Mode）
  - `issue-gmmu-tlbis-at-retype = 1`（**27.0 该 DT 位已开 = 1**）
  - `reg` 含 `0x207800000` 等 MMIO 地址；**静态 DTB 无 `gfx-handoff-base`/`gfx-handoff-size`**（iBoot 启动期动态注入，类似 `dram-base`）。
- `/chosen`：静态 DTB 无 `gpu-iouat`。
- `/defaults`：**`uat-vaddr-size = 0x2b`（43 位 UAT 虚拟地址空间）**，`uat-enforce-gpu-carveout = 0`。

## 3. T8150 27.0 SPTM 本机二进制核实（`sptm.bin`）
- `gpu-iouat` 判定函数 VA `0xfffffff0270bcae8`（逻辑：`/chosen` 必须存在；读 `gpu-iouat` 若**属性不存在 → 返回 1（启用）**；若存在则要求 4 字节，值非 0 返回 1，值为 0 返回 0）。因此 D23AP 缺省 `gpu-iouat` → **UAT 默认启用**。
- `uat_bootstrap_parse_dt` 读取 `gfx-handoff-base`（`0xfffffff0270bbc84`）与 `gfx-handoff-size`：若属性缺失 `b.ne 0xfffffff0270bca7c` → 直接进 panic（`bl 0xfffffff0271050dc`）。真机正常启动 ⇒ **运行期 DT 必有 iBoot 注入的 `gfx-handoff-base`，`H` 共享交接页真实存在并启用**。
- `gfx-handoff-base` 物理基址写入 `G+0x128`（`[x22,#0x128]`，VA `0xfffffff0270bbcbc`），页数（`size>>14`）写入 `G+0x130`（`0xfffffff0270bbd18`）；`G` 指针槽为 `[0xfffffff02709e1f8]`（`0xfffffff0270bbc60` `ldr x22,[x8,#0x1f8]`）。`agx-address-space-mgmt-mode` 写 `G+0x10` 区域（A1 核实精确字节偏移），`issue-gmmu-tlbis-at-retype` 写 `G+0x80`（`0xfffffff0270bb9bc`）。

## 4. MTE panic 根因（11:10:59 panic）与 T8150 proc 偏移
- 详见 `/tmp/sptm_parallel/M9_mte_rootcause.md`（及 `/private/tmp/MTE_PANIC_ROOTCAUSE_FOR_KIMI.md` 给 Kimi）。
- `allproc` T8150 静态 VA `0xfffffe000b7f8840`（kc_slide `0x31af0000`）；`le_next=0x0`、`le_prev=0x8`、`pid=0x60`(低32)、`name/p_comm=0x56d` 已反汇编+真机双重核实；`offsets_24a94425.h` 的 `allproc` 与 `proc_pid_hash_link(0xa0)` 不适用于 T8150（T8150 hash link 在 `0x78`）。

## 5. A1/A2 已落盘中间产物交叉核对结果（主 session 直接读取核对，非最终报告）
- **T8150 UAT 端点表基址 = `0xfffffff02701c0d0`**（24B 项 `{fn, flags, name}`，ep0..ep13 + ep14 哨兵）：
  - ep0 `INIT_STATE` `0xfffffff0270bb21c`；ep1 `DESTROY_STATE` `0xfffffff0270bae54`；ep2 `MAP_TABLE` `0xfffffff0270bab78`；ep3 `UNMAP_TABLE` `0xfffffff0270ba87c`；ep4 `MAP_BEGIN` `0xfffffff0270ba554`；ep5 `MAP_CONTINUE` `0xfffffff0270b9a90`；ep6 `PREPARE_FW_UNMAP_BEGIN` `0xfffffff0270b98e0`；**ep7 `PREPARE_FW_UNMAP_CONTINUE` `0xfffffff0270b9594`**；ep8 `UNMAP_BEGIN` `0xfffffff0270b926c`；**ep9 `UNMAP_CONTINUE` `0xfffffff0270b8460`**；ep10 `SET_CTX_ID` `0xfffffff0270b80e4`；**ep11 `REMOVE_CTX_ID` `0xfffffff0270b7ab0`**；ep12 `GET_INFO` `0xfffffff0270b781c`；ep13 `REVOKE_SAPT_MULTIPAGE` `0xfffffff0270b7360`（T8150 特有 SAPT 端点名）。
- **T8150 选择子权限表与 A15 结构一致**：56 项；Table B 被拒（指向统一 reject stub `0xfffffe000a07de38`）的选择子恰为 `21, 27–34, 36–54`；其余全部 `same=True`。Table A/B 下 `6,7,8,9,25,26` 全部可用（选择子 6 `sIn=0/stIn=-1/sOut=0/stOut=16`；7 `sIn=1`；8 `stIn=-1/stOut=-1`；9 `sIn=1`；25 `sIn=4/stIn=-1/sOut=1`）。函数地址均在 kernelcache 非 slide 段（如 sel6 fn `0xfffffe000a07bfd4`）。
- **T8150 特殊 `prepareFWUnmap` VA 窗口 ≠ A15**（`AGXSecureGart::unmapFromThisGart` 在 kernelcache `0xfffffe000857d6f0`，窗口判断在 `0xfffffe000857d88c–0x857d8c4`）：
  - 常量构造：`x10 = 0xfffffc20c0000000`（`0x857d89c`），上界 `x8 = 0xfffffc217fffffff`（`0x857d8b4`–`0x857d8bc`）。
  - 条件链：`vaddr >= 0xFFFFFC20C0000000 && vaddr <= 0xFFFFFC217FFFFFFF`，且 `map->byte88 (&[x21,#0x58]) & 8 == 0`、GART 字段 `+0x13460`（`this+0x10 + 0x13460`）== 0（`0x857d86c–0x857d87c`），满足才走 `prepareFWUnmap`（`0x857d8d8`–`0x857d8fc`），不满足跳 `0x857d990`（普通路径）。
  - **严禁在 PoC 里用 A15 的 `[0xFFFFFFA0C..., ...]` 窗口**。另需 A2 确认用户态 Metal/IOSurface/queue 映射 VA 如何落入 `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]`（特殊窗口是谁的 VA——`AGXSecureGart` 的 GART 地址空间，对应 UAT context 里的 GPU VA）。
- A2 已在本地 `/tmp/sptm_parallel/A2_agx_abi/pylibs` 备好 Python capstone 可用（`sys.path.insert(0, .../pylibs)`）。
