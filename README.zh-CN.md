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

**ADAM 是一个基于 Terminus 的实验性 iOS 越狱项目。** 当前研究重点是搭载 A19 芯片、运行 iOS 27 的 iPhone。

## 项目在研究什么

一部属于你的手机，有多少事情可以由你自己决定？ADAM 从 iOS 的权限机制入手，研究应用与操作系统之间的边界，以及这些边界如何随芯片和系统版本变化。

项目面向 iOS 系统研究者和开发者。仓库中包含源代码、Xcode 工程、设备配置和测试。

## 兼容性与发布进度

| 项目 | 当前状态 |
| --- | --- |
| 研究目标 | A19 芯片、iOS 27 |
| 真机验证 | 已在 iPhone Air（`iPhone18,4`）、iOS 27.0（`24A437`）验证部分链路；完整越狱兼容表暂无 |
| 版本发布 | 目前提供源码，GitHub 暂无可供安装的发布包 |

研究目标不代表某台设备已能完成越狱。实验性系统软件可能导致设备不稳定或数据丢失，请勿在日常主力机上使用。

## 研究进展

- **[A19 / iOS 27.0 研究进展（完整文档）](docs/PROGRESS_A19_IOS27.zh-CN.md)** · [English](docs/PROGRESS_A19_IOS27.md)
  - 在真机 iPhone Air（`24A437`）、无 SPTM bypass 条件下打通：Terminus KRW 移植、沙盒文件扩展逃逸，以及对无沙盒 `uid=0` 守护进程 `dtdeviceinfod` 的 RemoteCall 劫持与线程恢复。
  - 借权 `posix_spawn` **Apple 平台二进制**已实测成功（`/sbin/mount` 以 `uid=0` 写出文件）。
  - 自签第三方二进制和 dylib 仍无法运行（尚未实现可用的 rootless bootstrap 与 Sileo）。
- **[2026-12-27 更新：Sandbox `hook..execve` 门禁，而非 AMFI](docs/EXECVE_HOOK_FINDINGS_2026-12-27.zh-CN.md)** · [English](docs/EXECVE_HOOK_FINDINGS_2026-12-27.md)
  - 正式安装的开发签名 App（`DevProbe`）从 `dtdeviceinfod` spawn 时 `posix_spawn` 返回 `rc=0`（子进程 `uid=0`），但随后在 `execve` 阶段被内核 Sandbox 以 `SIGKILL(9)` 杀死：`only launchd is allowed to spawn untrusted binaries`。对照 `/sbin/mount` 正常退出 `0`，目标线程完整恢复（`passed=1`）。
  - 同时记录 RO 只读 zone 内改 label/cred 触发 panic 的证据、iOS arm64 变参 ABI 对 RemoteCall 的影响，以及线程索引稳定性结论。下一步拟测：从 `launchd`（PID 1）执行 spawn。

- **[2026-12-27 更新：AGX 裸连接命令提交链路与 SPTM 上下文池研究](docs/SPTM_COMMAND_SUBMIT_2026-12-27.zh-CN.md)** · [English](docs/SPTM_COMMAND_SUBMIT_2026-12-27.md)
  - 真机打通 `clientType=1` 裸连接完整提交链（`sel 25` 返回 `status=0`），查明通知队列绑定与 `+0x78` 资源命名空间要求。
  - 记录上下文池 `refcount`/`full_flag` 偷槽条件，并在 `research/sptm_context_pool_2026-12-27/` 归档 Metal 残留映射探测器与测试代码。

- **[2026-12-27 研究资料总索引与 SPTM 归档](docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md)** · [English summary](docs/SPTM_ARCHIVE_2026-12-27.md)
  - 汇总 SPTM 逆向报告（A1/A2/B）、Path B Stage 2 真机日志、离线候选探针、早期 UAT unmap/evict 证据与 Cyanide `iPhone18,4` 移植记录（上游 PR `kolbicz/Cyanide-terminus#13`）。
  - 二进制核对关键纠错：T8150 门控字节 `0xfffffff02709c319 == 1` 使 ep6 直接空操作返回、单独调 ep7 必 panic（`uat.c:2626`）、ep9 跳过 H 交接第三阶段。下一步首查 `sel 25` `status=0` 是否真进 `pool_alloc`。

## 来源、署名与许可

ADAM 基于 **Terminus** 开发，采用 [GNU GPL v3](LICENSE.txt) 授权。仓库中的原创部分——iPhone Air（`iPhone18,4 / 24A437`）精确 kernel profile、T8150 AGX/SPTM 逆向报告、设备档案与分析工具——由 **Zichao Xu（adams）** 于 2026 年完成，署名条款见 [NOTICE](NOTICE)（GPL v3 第 7 节附加声明）。

文件级来源清单见 [ATTRIBUTION.md](ATTRIBUTION.md)。

若你再分发、移植或公开发表基于本仓库的成果，请保留许可文本、[NOTICE](NOTICE) 与 [ATTRIBUTION.md](ATTRIBUTION.md)，注明来源为 ADAM（<https://github.com/Zichao-xu/ADAM>），标明自己的改动，并欢迎通过 Issue、PR 或私信回传来源以便追溯。署名与回传为请求，不构成对再分发或独立研究的限制。
