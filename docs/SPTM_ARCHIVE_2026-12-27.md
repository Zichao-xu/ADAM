# SPTM / Path B / Cyanide Research Archive — 2026-12-27 Summary (English)

This archive consolidates the remaining uncommitted and unarchived research outputs from the 2026-12-27 sessions on iPhone Air (`iPhone18,4` / T8150), iOS 27.0 (`24A437`).

See the authoritative full index (in Chinese): **[`docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md`](MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md)**.

## Key additions in this archive commit
- `docs/research-reports/`
  - `A1_T8150_SPTM_ENDPOINTS.zh-CN.md` — instruction-level audit of T8150 `sptm.bin` (UAT endpoints, G/H layout, and the crucial local gate byte `0xfffffff02709c319 == 1` that bypasses ep6, panics standalone ep7 at `uat.c:2626`, and skips ep9's phase-3 H handshake).
  - `A2_AGX_IOUAT_ABI.zh-CN.md` — XNU `iommu_ioctl` table, `0xbee0`–`0xbee7` commands, AGX call chain, and the T8150-specific `prepareFWUnmap` VA window `[0xFFFFFC20C0000000, 0xFFFFFC217FFFFFFF]`.
  - `B_DATA_ONLY_AND_SPTM_BYPASS_AUDIT.zh-CN.md` — data-only / non-SPTM feasibility audit.
  - `M9_MTE_PROCWALK_ROOTCAUSE.md` — root cause of the `allproc` MTE tag fault panics (slow ANE `cleanRead` leaving stale proc pointers across tag-granule reallocations) and safe-walk rules.
  - `COORD_BOARD_ARCHIVE_2026-12-27.md` — full multi-session coordination board snapshot.
  - `EXTERNAL_SPTM_SOURCES_2026-12-27.md` — external community repo bibliography, credibility audit, and cross-corrections (DAIF mislabel, `AGXArmFirmwareASC` vs `AGXDeviceUserClient`, etc.).
- `research/sptm_offline_candidates/` — offline candidate A (stale vs VA-reuse discriminating probe) and candidate B (context-rebind control) Metal probe modules with Mac baseline notes (`README_OFFLINE.md`).
- `research/stage1_uat_env/` — `UATEnvProbe` (ran on-device successfully in 15ms, `clientType=1` open `kr=0`) and `MetalLoadGen`.
- `research/early_uat_unmap_evict/` and `docs/evidence/2026-12-27/sptm_early_uat/` — early unmap/evict/rebind/V3 probe sources and 35 on-device logs (no stale hits observed under those single-connection Metal models).
- `docs/cyanide-port/` — Cyanide 2.0 port notes, test scripts, three representative panic logs and the 12:15 `-TerminusNoBulk` clean pass log. Upstream PR: `kolbicz/Cyanide-terminus#13` (`9ea0a6c`).
- `patches/2026-12-27/` — uncommitted worktree patches (`terminus-air` DevProbe/RC probes and local Cyanide `.pbxproj` edits), saved without altering the working tree at `/private/tmp/terminus-air`.

## End-of-day state
- Device remained on `24A437` with no kernel panic or reboot during the final runs.
- All research/background test processes stopped; `/tmp/iphone_test.lock` released.
- Local persistent backup of additional scripts, bundles, external READMEs and disassembly snippets (kept out of git): `/Users/redacted/Research/ADAM-SPTM-2026-12-27/`.
