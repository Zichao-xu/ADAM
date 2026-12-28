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
<p align="center" dir="ltr"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>

**ADAM is an experimental iOS jailbreak project based on Terminus.** Its current focus is iOS 27 on iPhones with the A19 chip.

## What ADAM explores

How much control can you have over a phone you own? ADAM approaches that question through iOS system research. It studies the boundaries between an app and the operating system, and how those boundaries vary across hardware and software versions.

The project is intended for iOS researchers and developers. The repository contains the source code, an Xcode project, device profiles and tests.

## Compatibility and availability

| | Current status |
| --- | --- |
| Research target | iOS 27 on A19 |
| Device testing | Partial chain verified on iPhone Air (`iPhone18,4`), iOS 27.0 (`24A437`); no full-jailbreak compatibility matrix yet |
| Releases | Source code only. No packaged release is available on GitHub. |

A research target alone does not establish a working jailbreak on a particular device. Experimental system software can cause instability or data loss. Keep it off your everyday phone.

## Research progress

- **[A19 / iOS 27.0 research progress (full write-up)](docs/PROGRESS_A19_IOS27.md)** · [简体中文](docs/PROGRESS_A19_IOS27.zh-CN.md)
  - Verified on physical iPhone Air (`24A437`) without an SPTM bypass: Terminus KRW port, sandbox file-extension escape, and RemoteCall into `dtdeviceinfod` (an unsandboxed `uid=0` daemon).
  - Borrowed-root execution of **Apple platform binaries** via `posix_spawn` works (verified with `/sbin/mount` writing `uid=0` files), with clean target-thread restoration.
  - Custom third-party binaries and dylibs are still blocked from running (no working rootless bootstrap or Sileo yet).
- **[2026-12-27 update: Sandbox `hook..execve` gate, not AMFI](docs/EXECVE_HOOK_FINDINGS_2026-12-27.md)** · [简体中文](docs/EXECVE_HOOK_FINDINGS_2026-12-27.zh-CN.md)
  - Installed Apple Development–signed app (`DevProbe`) spawned from `dtdeviceinfod` returns `posix_spawn rc=0` (child `uid=0`), then is killed by kernel Sandbox with `SIGKILL (9)` before `main()`: `only launchd is allowed to spawn untrusted binaries`. Control `/sbin/mount` exits `0`; target thread restored (`passed=1`).
  - Also documents RO-zone label/credential KRW panic evidence, iOS arm64 variadic ABI pitfalls in RemoteCall, and thread-index stability findings. Next proposed test: spawn from `launchd` (PID 1).

- **[2026-12-27 update: AGX raw command submission & SPTM context-pool research](docs/SPTM_COMMAND_SUBMIT_2026-12-27.md)** · [简体中文](docs/SPTM_COMMAND_SUBMIT_2026-12-27.zh-CN.md)
  - Verified on-device `clientType=1` command submission (`sel 25` returning `status=0`) with queue/notification-queue binding and `+0x78` namespace resource IDs.
  - Documented context-ID pool `refcount`/`full_flag` behavior for Path B slot stealing and archived the Metal stale-mapping oracle and probe harness under `research/sptm_context_pool_2026-12-27/`.

- **[2026-12-27 complete research index & SPTM archive](docs/SPTM_ARCHIVE_2026-12-27.md)** · [完整中文总索引](docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md)
  - Consolidated SPTM reverse-engineering reports (A1/A2/B), Path B stage-2 logs, offline candidate probes, early UAT unmap/evict evidence, and Cyanide `iPhone18,4` port findings (`kolbicz/Cyanide-terminus#13`).
  - Key correction from binary audit: T8150 gate byte `0xfffffff02709c319 == 1` bypasses ep6, panics standalone ep7 (`uat.c:2626`), and skips ep9 phase-3 H handshakes. Next step: verify whether `sel 25` `status=0` actually reaches `pool_alloc`.

## Origin, attribution and license

ADAM builds on **Terminus** and is licensed under the [GNU GPL v3](LICENSE.txt). The original ADAM contributions — the iPhone Air (`iPhone18,4 / 24A437`) exact-build kernel profile, T8150/AGX/SPTM reverse-engineering reports, device profiles and analysis tooling — are authored by **Zichao Xu (adams)**, 2026. See [NOTICE](NOTICE) for the attribution terms (GPL v3 section 7).

File-level provenance is recorded in [ATTRIBUTION.md](ATTRIBUTION.md).

If you redistribute, port, or publish work derived from this repository, please retain the license, [NOTICE](NOTICE) and [ATTRIBUTION.md](ATTRIBUTION.md), state the origin (`ADAM` / <https://github.com/Zichao-xu/ADAM>), mark your own changes, and send a brief note back via an issue, PR, or message so provenance can be tracked. Attribution is requested; redistribution and independent research remain free under the GPL.
