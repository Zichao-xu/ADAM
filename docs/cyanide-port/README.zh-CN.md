# Cyanide-terminus 移植到 iPhone Air（`iPhone18,4` / `24A437`）记录与归档

## 来源与分支状态
- 上游：`https://github.com/kolbicz/Cyanide-terminus`（beta-1，Cyanide 2.0，Christoph Kolbicz；在 iPhone18,2 A19 Pro iOS 27.0.1 验证过 SpringBoard 内存 tweak）。
- 本地工作树：`/private/tmp/cyanide-terminus`
  - 分支：`iphone18-4-24a437-mte-fix`
  - 已推送提交：`9ea0a6c`（fork：`https://github.com/Zichao-xu/Cyanide-terminus`）
  - 上游 PR（开放未合并）：https://github.com/kolbicz/Cyanide-terminus/pull/13
  - 未提交的本地工程改动（bundle id `com.example.cyanide`、移除 `CyanideControls.appex`、Team `XXXXXXXXXX`）已单独存为 `../../patches/2026-12-27/cyanide-terminus_local_pbxproj.patch`。
- 已打包 IPA（本机路径）：`/tmp/Cyanide-Air-24A437.ipa`（bundle id `com.example.cyanide`，曾以独立 App 与 DevProbe 共存安装）。

## 源码修复要点（`9ea0a6c`）
1. `kexploit/xpaci.h`：对 `0xfXfffe...` 内核窗口（含无 tag 的 `0xfffffe`）原样返回，保留 MTE tag（bits 59:56）；其余指针仍走 `__xpaci`。
2. `krw.m` / `kutils.m` / `ksafe.m`：内核地址范围检查用 `addr | 0x0f...` 归一化比较，不改传入 IO 的原地址。
3. `terminus_backend.m`：支持 `-TerminusNoBulk` 跳过 `TerminusBulkSessionBegin`，改走 ANE `cleanReadAtAddress`。
4. `SettingsViewController.m` / `SceneDelegate.m`：支持 CLI token `-TerminusSelfTest`；自检期间屏蔽 `settings_ensure_kexploit_for_read` 抢跑；`-TerminusProcWalkSelfTest` 输出 `allproc` 对照与 `proc_find_by_name("SpringBoard")`。

## 真机结果时间线（文件已归档在当前目录）
| 日志 / 证据 | 时间 | 结果与根因 |
| --- | --- | --- |
| `panic-KBULK-103502.ips` | 11:35 | Phase 1 开启持久 bulk 后第一次 bulk read panic（`esr=0x96000011` tag check fault）：`krw_kreadbuf` 走了内核 `host_statistics64` 虚拟 memcpy（要求 MTE tag 匹配），旧 `xpaci.h` 把 tag `0xfa` 剥成 `0xff`。已修。 |
| `panic-bulk-xpaci-105748.ips` | 11:58 | 修 xpaci 后持久 bulk 存活约 31s（读 kernel magic、找 SpringBoard 成功），随后进入 GUI RemoteCall 时遇到另一个 tag `c` 被抹成 `f` 的指针 panic。诱因：iOS 后台预热 Cyanide 进程被手动点开 GUI，无 CLI 参数走了自动 arm。 |
| `panic-procwalk-111059.ips` | 12:11 | 另一会话在 ANE sealed read 慢速遍历 `allproc` 时 panic（详见 `../research-reports/M9_MTE_PROCWALK_ROOTCAUSE.md`）。 |
| `cyanide-1215-cli-noBulk-session.log` | 12:15 | 干净 boot + 显式 CLI `-TerminusSelfTest YES -TerminusNoBulk YES -TerminusProcWalkSelfTest YES`：**跳过持久 bulk、无 kernel panic、正常 SIGTERM DEINIT PASS**。kernel magic PASS，`allproc` 头指针 tag 保留 PASS；`proc_find_by_name("SpringBoard")` 因 `p_name` 非对齐读触发 ANE sealed read 失败 latch `op-error` 返回 0（后续由 M9 根因报告给出修复规则）。 |

## 测试脚本与注意事项
- `cyanide_p1_fixed.py`、`cyanide_run_cli_only.py`、`cyanide_run_sb_test.py`：自动干净重启、推参数/拉日志脚本（**只在确认手机已接回并获授权后运行**，且运行前先查 `/tmp/iphone_test.lock`）。
- 关键操作纪律：
  - 切勿传 `-TerminusPidHashSelfTest`（硬编码 A13 地址）。
  - `devicectl launch` 传 App 参数须加 `--` 或用 plist 预置 `NSUserDefaults`（`boolForKey` 对字符串 `YES` 有效）；`--console` 在 iOS 27 上看不到 Cyanide stdout，应拉 `Documents/live.log` / `Documents/krw-probe.txt`。
  - 异常退出 bulk session 后同 boot 不要重跑；干净 boot 后静置 45–60s、杀微信、避免与同 boot 的 DevProbe KRW 抢 ANE。
  - `ANE Program load failed - no ANE resources` 说明前一实例未干净释放或资源耗尽，需释放 model 实例并加退避，切勿 tight retry。
