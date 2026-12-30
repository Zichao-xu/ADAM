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

**ADAM is an experimental iOS security research project based on Terminus.** It studies permission boundaries on iPhones with the A19 chip running iOS 27 — in particular, kernel write paths in the SPTM/PPL era.

## What ADAM explores

How much control can you have over a phone you own? ADAM approaches that question through iOS system research. It studies the boundaries between an app and the operating system, and how those boundaries vary across hardware and software versions. The project is intended for iOS researchers and developers.

## What ADAM is not

ADAM is **not a full jailbreak**. No public SPTM/PPL bypass exists for A14 and newer, and this repository does not implement one. The target device has **no** installable Sileo, bootstrap, or persistence. Experimental system software can cause instability or data loss. Keep it off your everyday phone.

## Target device

iPhone Air (`iPhone18,4`, T8150 / A19), iOS 27.0 (`24A437`). Research is locked to this exact combination; no other versions are targeted.

| | Status |
| --- | --- |
| Research target | A19, iOS 27 |
| Device testing | The capabilities below are reproduced on physical iPhone Air / `24A437` |
| Releases | Source code only. No packaged release is available on GitHub. |

## Verified capabilities

**Kernel read/write.** Terminus ANE carrier (`24A437` aliased to `24A446` via upstream `build_alias.h`; kernel and ANE bytes are identical). The in-repo DevProbe stack supports cold-cache KASLR, `write64_exact`, bulk read/write, and zero primitives.

**SpringBoard injection.** Full tweak chain (layout / hooks / RemoteCall) via Cyanide (Terminus-based). Porting notes and run logs live in [the Cyanide port report](docs/cyanide-port/README.md).

**RemoteCall into unsandboxed daemons.** Hijack-and-restore of `dtdeviceinfod` (unsandboxed, `uid=0`) threads, including iOS arm64 variadic-ABI findings and thread-index stability analysis.

**Borrowed-root execution (limited).** Spawning **Apple platform binaries** from a `uid=0` daemon works (`/sbin/mount` writes `uid=0` files); self-signed third-party binaries are killed by the kernel Sandbox at `execve` (`only launchd is allowed to spawn untrusted binaries`) — identified as a Sandbox gate, not AMFI. KRW edits to label/cred inside the read-only zone panic.

**Page-table reconnaissance kit.**
- Three-level GMMU walk (root→L1→L2→leaf) with CPU canary cross-checked against the GPU leaf PA (`userPA==gpuPA`);
- vm_page metadata offsets confirmed (`objp/off/qs/wire`); `qs` is boot-dependent, not buffer-intrinsic;
- Offline disassembly closed the UAT descriptor format: `sptm_uat_set_ctx_id` (`phys` mask bits 14–41, ctx field bits 48–62, valid bit 0) and `sptm_uat_remove_ctx_id` (clears only the valid bit + by-ASID TLBI); the formula was verified bit-for-bit against 14 live descriptors;
- physmap aperture safe-alias upper bound measured at `+9GiB`.

**Falsified lines of attack.** Across 6 UAT generations and 3 GMMU generations, no physical-frame reuse and no stale TLB hits were observed — the context-pool / TLBI race route is disproven on-device.

**Current focus (PT_LANDED).** A victim GPU-wired page was reclaimed and reused by the kernel under jetsam-level memory pressure (canary overwritten by the pressure filler byte) — physical pages do return to the pool; "wired pages never move" does not hold. The goal is heap shaping so that a page-table allocator picks up the page inside the reclamation window, achieving a controlled page-table landing (PT landing).

## Repository layout

| Directory | Contents |
| --- | --- |
| `sources/` `src/` `third_party/` | Terminus-derived sources and dependencies |
| `demo/` | DevProbe probe app (Xcode project) |
| `tools/` | Memory-pressure harness (mem_pressure), UAT/UPT race framework, RemoteCall layout, device profiling |
| `device_profiles/` | Exact model × build configurations |
| `research/` | Research archive: probe runs, disassembly, evidence logs |
| `docs/` | Analysis reports and the evidence store (`docs/evidence/`) |
| `patches/` | Patches against upstream |

Start reading with the [master research index](docs/SPTM_ARCHIVE_2026-12-27.md).

## Origin, attribution and license

ADAM builds on **Terminus** and is licensed under the [GNU GPL v3](LICENSE.txt). The original ADAM contributions — the iPhone Air (`iPhone18,4 / 24A437`) exact-build kernel profile, T8150/AGX/SPTM reverse-engineering reports, device profiles and analysis tooling — are authored by **Zichao Xu (adams)**, 2026. See [NOTICE](NOTICE) for the attribution terms (GPL v3 section 7).

File-level provenance is recorded in [ATTRIBUTION.md](ATTRIBUTION.md).

If you redistribute, port, or publish work derived from this repository, please retain the license, [NOTICE](NOTICE) and [ATTRIBUTION.md](ATTRIBUTION.md), state the origin (`ADAM` / <https://github.com/Zichao-xu/ADAM>), mark your own changes, and send a brief note back via an issue, PR, or message so provenance can be tracked. Attribution is requested; redistribution and independent research remain free under the GPL.
