<p align="center">
  <img src="branding/ADAM.svg" width="112" height="112" alt="ADAM">
</p>

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/adam-wordmark-dark.svg">
    <img src="branding/adam-wordmark-light.svg" width="300" alt="ADAM">
  </picture>
</h1>

<p align="center"><em>The first act of free will.</em><br>自由意志的第一次行使。</p>
<p align="center" dir="ltr"><a href="README.md">English</a> · <strong>简体中文</strong></p>

**ADAM 是一个基于 Terminus 的实验性 iOS 安全研究项目**，研究搭载 A19 芯片、运行 iOS 27 的 iPhone 上的权限边界——尤其是 SPTM/PPL 时代的内核写入路径。

## 项目在研究什么

一部属于你的手机，有多少事情可以由你自己决定？ADAM 从 iOS 的权限机制入手，研究应用与操作系统之间的边界，以及这些边界如何随芯片和系统版本变化。项目面向 iOS 系统研究者和开发者。

## ADAM 不是什么

ADAM **不是完整越狱**。当前不存在任何公开的 A14 及以上 SPTM/PPL bypass，本仓库亦未实现。目标设备**没有**可安装的 Sileo、bootstrap 或持久化能力。实验性系统软件可能导致设备不稳定或数据丢失，请勿在日常主力机上使用。

## 目标设备

iPhone Air（`iPhone18,4`，T8150 / A19），iOS 27.0（`24A437`）。研究锁定该精确组合，不做版本迁移。

| | 状态 |
| --- | --- |
| 研究目标 | A19 芯片、iOS 27 |
| 真机验证 | 以下能力均已在 iPhone Air / `24A437` 真机复现 |
| 版本发布 | 仅源码，无可安装发布包 |

## 已验证能力

**内核读写**：Terminus ANE 载波（`24A437` 经 `build_alias.h` 别名至 `24A446`，内核与 ANE 字节一致）；DevProbe 探针栈支持冷缓存 KASLR、`write64_exact`、bulk 读写与 zero 原语。

**SpringBoard 注入**：基于 Cyanide（Terminus 系）的 tweak 全链（布局 / hook / RemoteCall）。全量逆向记录与实测日志见 [Cyanide 移植报告](docs/cyanide-port/README.zh-CN.md)。

**RemoteCall 到无沙盒守护进程**：劫持并恢复 `dtdeviceinfod`（无沙盒 `uid=0`）线程，含 iOS arm64 变参 ABI 结论与线程索引稳定性分析。

**借权执行（受限）**：借 `uid=0` 守护进程 `posix_spawn` Apple 平台二进制成功（`/sbin/mount` 以 root 写文件）；自签第三方二进制在 `execve` 阶段被内核 Sandbox 以 `SIGKILL` 拦截（`only launchd is allowed to spawn untrusted binaries`）——已定位为 Sandbox 门禁而非 AMFI。RO 只读 zone 内改 label/cred 会触发 panic。

**页表侦察套件**：
- GMMU 三级 walk（root→L1→L2→leaf），CPU canary 与 GPU leaf PA 交叉验证一致（`userPA==gpuPA`）；
- vm_page 元数据偏移实锤（`objp/off/qs/wire`）；`qs` 值 boot 相关，非 buffer 内在属性；
- UAT 描述符格式离线反汇编闭合：`sptm_uat_set_ctx_id`（`phys` 掩码 bit14–41、ctx 位 bit48–62、valid bit0）与 `sptm_uat_remove_ctx_id`（仅清 valid bit + by-ASID TLBI），公式经 14 个实测描述符逐位验证；
- 物理孔径（physmap aperture）安全别名上限 `+9GiB`。

**已证伪路线**：UAT 跨 6 代、GMMU 跨 3 代实测均无同帧重用、无 stale TLB hit——上下文池 / TLBI 竞态路线经真机证伪。

**当前主攻方向（PT_LANDED）**：受害 GPU wired 页在 jetsam 级内存压力下被内核回收重用（canary 被压力填充字节覆写）——物理页可回池，"wired 页不可动摇"不成立。目标是通过 heap shaping 让页表分配器在回收窗口内接盘，实现受控页表落地（PT landing）。

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| `sources/` `src/` `third_party/` | Terminus 衍生源码与依赖 |
| `demo/` | DevProbe 探针 App（Xcode 工程） |
| `tools/` | 内存压力探针（mem_pressure）、UAT/UPT 竞态框架、RemoteCall 布局、机型画像等 |
| `device_profiles/` | 机型 × build 精确配置 |
| `research/` | 研究档案：探针运行记录、反汇编、证据日志 |
| `docs/` | 分析报告与证据库（`docs/evidence/`） |
| `patches/` | 对上游的补丁 |

深入阅读从 [研究总索引](docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md) 开始。

## 来源、署名与许可

ADAM 基于 **Terminus** 开发，采用 [GNU GPL v3](LICENSE.txt) 授权。仓库中的原创部分——iPhone Air（`iPhone18,4 / 24A437`）精确 kernel profile、T8150 AGX/SPTM 逆向报告、设备档案与分析工具——由 **Zichao Xu（adams）** 于 2026 年完成，署名条款见 [NOTICE](NOTICE)（GPL v3 第 7 节附加声明）。

文件级来源清单见 [ATTRIBUTION.md](ATTRIBUTION.md)。

若你再分发、移植或公开发表基于本仓库的成果，请保留许可文本、[NOTICE](NOTICE) 与 [ATTRIBUTION.md](ATTRIBUTION.md)，注明来源为 ADAM（<https://github.com/Zichao-xu/ADAM>），标明自己的改动，并欢迎通过 Issue、PR 或私信回传来源以便追溯。署名与回传为请求，不构成对再分发或独立研究的限制。
