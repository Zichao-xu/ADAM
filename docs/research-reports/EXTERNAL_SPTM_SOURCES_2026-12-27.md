# External SPTM / UAT Research Bibliography & Credibility Notes (2026-12-27)

Collected via GitHub Repository Search API (web search missed several of these). Links below are external; we archive notes and cross-check results locally rather than vendoring third-party binaries or Apple firmware files.

## A. High-value analyses (with important caveats for T8150 24A437)

1. **rowanwang67/sptm-uat-tlbi-race-analysis** (2026-12-26)
   - URL: https://github.com/rowanwang67/sptm-uat-tlbi-race-analysis
   - Core claim: 27.2 beta 3 cross-component fix = DeviceTree (`verify-gmmu-tlbis-at-sync=1`, `gmmu-tlbi-verification-reg=0x204017038`, bit 16) + SPTM (UAT Dekker lock **also gated by that DT flag**) + AGX firmware (`__rtk_mmu_uat_flush_request` handshake changes). UAT endpoint table entries are 24B `{fn@0, flags@8, name@16}`; b3 adds locks on ep3/ep7/ep9/ep11 (plus non-UAT retype).
   - **Local cross-check correction**: on T8150 (`iPhone18,4`), A1 binary audit proved static byte `0xfffffff02709c319 == 1` disables several H-page handshake branches, so H-page `flush_state` oracles like `uat.c:3460` are unreachable when gate=1 (see `A1_T8150_SPTM_ENDPOINTS.zh-CN.md`). DT property is absent on our `24A437` (`issue-gmmu-tlbis-at-retype=1` is present).

2. **IvanIVGrozny — *Anatomy of an SPTM TLB-Invalidation Race Fix*** (2026-12-24, mirrored from SlGJNF/iOS27.0.1-SPTM-Research)
   - T8150 / iPhone Air focused diff (27.0.1 `24A446` vs 27.2b1 `24B5084k` vs 27.2b3 `24B5099f`): SPTM identical between 27.0.1 and 27.2b1; delta concentrated b1→b3 (`dmb ish` 3→27, new locks and `verify-gmmu-tlbis-at-sync`).
   - **Known errors in this line of research** (verified locally with clang arm64e + otool):
     - `S3_3_C4_C2_1` (mask `0x1c0`) is **DAIF** (standard interrupt mask register), not a private GMMU register.
     - `S3_3_C14_C0_6` is **`CNTVCTSS_EL0`**.
     - The 18-selector `pre_sample_idx` caller belongs to `AGXArmFirmwareASC`, not `AGXDeviceUserClient`.
     - Corrected race model: two CPU cores concurrently driving SPTM UAT map/unmap (DAIF + CAS spinlock + `dmb ish` in b3 protects against multi-core SPTM reentrancy), not merely GPU autonomous GMMU engine as initially guessed. Single-threaded Metal create/release loops miss this.

3. **leinn32/ios-research-ext1** — `findings.md` / `gmmu-tlbi-devicetree-gating.md`
   - Documents `sptm_retype` GMMU TLBI async completion window (`dsb` without waiting for GPU TLBI completion, generation counters `cfg+0x82/+0x83`).
   - Important nuance: `verify-gmmu-tlbis-at-sync` is absent on `iPhone17,2` (`d94ap`) in **27.0.1, 27.2 and 27.3** alike — i.e., the 27.2 verify block is DT-gated off on those devices too. F1 is therefore statically alive beyond 27.2, but the author explicitly labels exploitability **unproven in practice**, and mentions `cinder27` only as a claimed precedent without a public PoC.

4. **LethalLethes/Cinder27**
   - URL: https://github.com/LethalLethes/Cinder27
   - Contains `t8160 SPTM-MIE-27.2.md` diff/CVE notes and test tooling — **not** a working SPTM bypass PoC.

5. **opa334 statements (Mastodon)**
   - https://infosec.exchange/@opa334/117461272770416402 (Oct 18, 2026): the SPTM bypass fixed in 27.2b3 is unrelated to Calif, described as "incredibly cursed" to patch-diff. Later November post calls it an n-day SPTM bypass needed for A14+ full jailbreak.
   - Timing and cross-component concurrency signature overlap heavily with UAT/TLBI work, but **no 100% public proof** that they are the same private PoC.

## B. Audited and ruled out / not directly usable

- **Ping-2o/duper-cves (`SWARM_ANALYSIS` 50–56)**: proved sandboxed Metal reaches UAT unmap via `IOGPUDeviceUserClient` (selectors `0x25`/`0x26`, `prepareFWUnmap` without `dsb`/completion poll). Single-core model, stuck at sandbox PA oracle; consistent with DAIF/mutual-exclusion fix correction above.
- **Hetyey/Coruna SPTM bypass**: relies on GPU `power_thread` ROP + `resume_uat` installing raw TTBR1; targets older iOS, not directly portable to A19/iOS 27.
- **asuka4scape / privatedante1 / FangioproYT (27.2.1 fork)**: only a TTBR0 user-space read-only PTE race (`sptm_stability_hacks=0` shared lock), not a kernel/SPTM write bypass; stuck at `tfp0`.
- **reyyanbereka2010/sptm-dart-diff**: speculative text notes only.
- **natsuk1 (Asuka4scape-team)**: IOSurface wrap / AGX DoS, no KRW.
- **Momentarius (GPU physical-path bypass)**: A12/A13 only (`Slopamine`), not usable on A19.
- **Calif "AirDrop Me If You Can" (Dec 24)**: only link 1 (TLS `CVE-2026-114015`) public; links 2–4 private. Calif chain itself reportedly does not rely on an SPTM bypass.
- **Sparrow (`CVE-2024-23225`)**: iOS ≤ 17.3.1 only (`UAT state` UAF, ioctl `0xBEE2` / `TASK_DIED`).
- **HPI paper — *Hardware-Protected Pointers...* / SPTM analysis (`arXiv:2510.09272`)**: UAT dispatch table ID=7 (`GENTER` with `x16=0x7_0000000x`), A.23 conversion matrix, A.24 type_in/out tables (based on older SPTM). Architecture reference only, no vulnerability PoC.

## C. Cyanide 2.0 reference

- `kolbicz/Cyanide-terminus` beta-1 (Christoph Kolbicz): Terminus KRW + TaskRop + JavaScriptCore QuickLoader + remote ObjC for SpringBoard in-memory tweaks (no SPTM bypass needed because it never spawns unsigned Mach-O binaries).
- Our port branch `iphone18-4-24a437-mte-fix` (`9ea0a6c`) is pushed to `Zichao-xu/Cyanide-terminus` and open upstream as PR #13. See `../cyanide-port/` for port notes, evidence logs and self-test scripts.
