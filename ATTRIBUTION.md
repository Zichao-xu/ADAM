# ADAM — File-level attribution

This ledger complements [NOTICE](NOTICE) and [LICENSE.txt](LICENSE.txt). It records where the material in this repository comes from, at directory or file granularity, so downstream users can tell ADAM's original work from inherited and third-party code.

Legend:
- **ADAM original** — authored in ADAM by Zichao Xu (adams), 2026; attribution per [NOTICE](NOTICE) (GPL-3.0 §7).
- **Terminus-derived** — inherited from [Revealer-team/Terminus](https://github.com/Revealer-team/Terminus), GPL-3.0 with its stated exceptions for Dopamine and open-source MIT-licensed forks derived from Dopamine. See `docs/TERMINUS_README.md` and the upstream credits.
- **Third-party** — vendored under their own licenses; see `third_party/README.md`.
- **Referenced, not vendored** — external public research cited in ADAM's reports; no third-party binary or Apple firmware is vendored from them.

## ADAM original

| Path | Description |
| --- | --- |
| `branding/` | ADAM emblem and wordmarks (`ADAM.svg`, `adam-wordmark-dark.svg`, `adam-wordmark-light.svg`) |
| `device_profiles/iphone18,4-24a437.json` | Exact-build iPhone Air (`iPhone18,4` / 27.0 `24A437`) kernel profile, derived statically from the exact 24A437 kernelcache. Contributed upstream as `kolbicz/Cyanide-terminus#13` |
| `resources/zero_h18_s10_template.hwx` | H18 zero carrier retargeted to HWX CPU subtype 10 for iPhone Air 24A437 |
| `docs/PROGRESS_A19_IOS27.*`, `docs/EXECVE_HOOK_FINDINGS_2026-12-27.*`, `docs/SPTM_*`, `docs/MASTER_RESEARCH_INDEX_2026-12-27.zh-CN.md` | ADAM research progress, sandbox execve gate findings, AGX/SPTM command-submission and offline/on-device reverse-engineering reports (Session 2–8), master index |
| `docs/research-reports/`, `docs/cyanide-port/`, `docs/evidence/` | Local reverse-engineering reports, coordination-board archive, external-source bibliography, Cyanide port notes, panic and session logs |
| `research/` | Probe harnesses, compiled probe sources, UAT/AGX context-pool experiment code and logs (`early_uat_unmap_evict/`, `sptm_context_pool_2026-12-27/`, `sptm_offline_candidates/`, `sptm_offline_re_2026-12-27/`, `stage1_uat_env/`) |
| `patches/` | Archived working-tree patches and branch bundles |
| `NOTICE`, `ATTRIBUTION.md`, `README.md`, `README.zh-CN.md` | ADAM provenance and attribution documents (READMEs contain both ADAM-specific and inherited Terminus content) |

## Terminus-derived (with ADAM additions)

Most executable code originates in Terminus and was carried into ADAM with A19 / iPhone Air (`iPhone18,4`) bring-up changes:

| Path | Origin / notes |
| --- | --- |
| `Terminus.xcodeproj/`, `src/`, `resources/` (except `zero_h18_s10_template.hwx`), `tests/audit_static.py`, `docs/TERMINUS_README.md`, `LICENSE.txt` | Terminus upstream |
| `sources/` | Terminus upstream; ADAM additions include the `iphone18,4-24A437` row in `sources/krw/target_profile.m` and A19 / iPhone Air layout work in `sources/krw/process_layout.m` |
| `demo/` | Terminus upstream demo; ADAM additions include iPhone Air / `24A437` support in `demo/app/demo_target.{h,m}`, `demo/app/demo_run.m`, `demo/app/info.plist`, `demo/app/remotecall/offsets_24a94425.h` and `demo/app/remotecall/duo_milestone.m` |
| `tools/` | Terminus profile/model-building tools; ADAM additions include research-specific helpers |
| `device_profiles/` (except `iphone18,4-24a437.json`) | Terminus exact-build derivation records |

Upstream Terminus credits: **0xjohnny** (ANE kernel exploit), **@ecc521** (freed-page KASLR slide resolver), **forcequit** (RemoteCall), **htrowii** (ANE research), **weezerOSINT** (Zword), plus the upstream contributors credited in `docs/TERMINUS_README.md`.

## Third-party vendored

- `third_party/libgrabkernel2` — [Alfie CG](https://github.com/alfiecg24), `alfiecg24/libgrabkernel2` @ `e015c73`, MIT.
- `third_party/partial` — [dhinakg/partial](https://github.com/dhinakg/partial) @ `31667c1`, MIT.

Each retains its own `LICENSE` file under `third_party/`.

## Referenced, not vendored

ADAM's research reports cite public work by rowanwang67, IvanIVGrozny / SlGJNF, leinn32, LethalLethes, opa334, Cheese333334, and the Terminus PR #48 / Cyanide contributors, among others. These are **citations and cross-checks only** — no code or binaries from those repositories are vendored here. See `docs/research-reports/EXTERNAL_SPTM_SOURCES_2026-12-27.md` for the bibliography and local corrections.

## Maintaining this ledger

When adding a file or directory from outside ADAM, add a row here with its origin, author, and license before or in the same commit. When publishing derived work, retain [NOTICE](NOTICE) and state the origin as required there.
