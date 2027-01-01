# 2027-01-02 凌晨 — GPU 写入者路线：通路验证完成，UAT 对齐进行中

**会话**：接手 handoff 并继续工作（c08fc878）
**日志**：run606–620（本目录收 6 份关键节点）

## 时间线

| 变体 | 内容 | 判决 |
|---|---|---|
| v105 | launchd(PID 1) EXC_GUARD 注入 60s | MACH_SEND_TIMED_OUT → launchd 路线关闭 |
| **v106** | FTE-of-FTE 自指 + aperture 24 规则 dump | FTE 表页自身 **type=2 SPTM_DEFAULT 只读**——账本保护无例外；aperture 地图到手 |
| v107 | ppid=1 绕过 Sandbox execve 假设 | 被否——本 app getppid 本=1，posix_spawn rc=1 EPERM；门禁不靠 ppid |
| **27.3 patch diff** | 离线对照（commit 8689c44） | **24A437 缺 phystokv_reason 检查**（CVE-2026-145402/145396 族）+ **缺 TLBI verify/Dekker**（UAT ep10 无 GMMU TLBI 表面开放） |
| v108–v110 | GPU 命令队列 writer | **GPU 真实执行 15.5–16.8 万次写命令**——通路激活 |
| v112 | 地址构造调整 | **`out0=aaaa0000 out1=aaaa0001` 精确命中**——值可指定 |
| **v113** | argbuf 通道 | **marker=2048/2048 整页命中** |
| **v114** | writer-without-useResource | **2048/2048**——GPU 裸写不依赖资源注册，绕过 Metal 对象管理可行 |
| v115/v116 | pre-purge / cb-released 释放窗口 | cnt=1——时序未对齐，调试中 |

## 状态

- **CPU 侧所有路径已穷尽关闭**（六路负面结论 + FTE 账本自保护确认），**收敛到 GPU/总线主控唯一路线**——与历史成功案例（Rocket/Momentarius）的路径选择一致。
- GPU 写三要素验证完成：通路（10万+ 命令）、精度（值精确）、覆盖（整页 2048/2048）。
- **剩余缺口**：GPU gva 经 UAT 翻译后的 PA 与 CPU victim 页 PA 对齐（改 UAT 映射或释放窗口时序）。
- 关联：CVE-2026-145396/145402/145421 在 24A437 窗口内（phystokv_reason 缺口已静态定位）。
