# SPTM Context-Pool Path B — Research Snapshot (2026-12-27)

This directory archives the user-space probes and offline disassembly helpers used in the 2026-12-27 session for the Path B context-pool research on iPhone Air (`iPhone18,4`, iOS 27.0 `24A437`).

Contents:
- `stale_tlb_oracle.h` / `stale_tlb_oracle.mm` — Metal read-only-first stale-mapping / stale-TLB probe oracle (arm64e iOS, uses residency-set binding and 32-bit atomics; never blind-writes unknown addresses). See `ORACLE_README.md`.
- `ios_submit_probe_test_main.mm` — iOS test harness (`AGXAcceleratorG18P`, `clientType=1`) that builds a command queue, notification queue, binding, `sel 12` resource, and submits via `sel 25` with async + semaphore timeout guards.
- `disasm/` — offline Capstone scripts used to locate the selector handlers, namespace insertion (`+0x78` vs `+0x10`), and `queue+0x428` binding logic in the T8150 `bootkc`.
- `PATH_B_CLOSURE.md` — offline reverse-engineering closure notes (Chinese).

All experiments were run on a physical device and ended cleanly (no panic, no reboot, OS build remained `24A437`). See `../../docs/SPTM_COMMAND_SUBMIT_2026-12-27.md` for the full findings.
