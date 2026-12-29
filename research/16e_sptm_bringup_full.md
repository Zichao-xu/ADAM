# 16e (iPhone17,5 / t8140) SPTM bypass bringup brief

## 1. Device / image facts
- 16e: iPhone17,5, t8140, A18, iOS 27.0.1 (24A446). SE 3: iPhone14,6 / t8110 (A15).
- SPTM is SoC-specific: SE 3 offsets/analysis do NOT transfer to t8140.
- SPTM image: lab/bootchain/extracted/24A446/SPTM.raw (Mach-O arm64e):
  `__TEXT` vm 0xfffffff027004000 fo 0x0 fs 0x18000;
  `__DATA_CONST` vm 0xfffffff02701c000 fo 0x18000 fs 0x8000;
  `__LATE_CONST` vm 0xfffffff027024000 fo 0x20000 fs 0x74000;
  `__TEXT_EXEC` vm 0xfffffff027098000 fo 0x94000 fs 0x64000;
  `__LAST` vm 0xfffffff0270fc000; `__DATA` vm 0xfffffff027100000;
  `__BOOTDATA` vm 0xfffffff027110000; `__LINKEDIT` vm 0xfffffff027128000 fo 0x124000 fs 0x20.
- 16e DTs (24A446/24B156/24C101) contain only `issue-gmmu-tlbis-at-retype=1` on
  `/arm-io/sgx` (agx-address-space-mgmt-mode=1, compatible gpu,t8140).
  None of verify-gmmu-tlbi* / gmmu-tlbi-verification-* (27.2 knobs) are present.

## 2. SPTM data / type table (t8140 24A446)
- **EL2 negative result (confirmed on device)**: SPTM data VAs (0xfffffff02709xxxx)
  are not mapped in the kernel's EL1 VA space; KRW reads of those addresses return
  unrelated kernel/vmalloc data. SPTM state cannot be read directly via kernel R/W.
- Type descriptor table: VA 0xfffffff027092230, stride 0x90, ids 0x00..0x43.
  Per-type fields: +0x00 owner domain (1=XNU, 2=TXM, 3=SK), +0x01 class
  (0=SPTM/infra, 1=root table, 2=page table, 3=XNU CPU page, 4=tag storage,
  5=IOMMU/IOMMU-bootstrap, 6=IO/restricted IO, 7=subpage root);
  +0x28..0x37 fn ptrs? (type ops at +0x38 f38/finalize, +0x68 f68/retype-in,
  +0x70 f70/retype-out; values are file offsets within __TEXT_EXEC,
  VA = 0xfffffff027098000 + (off - 0x94000)); +0x40/+0x48 = 128-bit
  allowed-retype target bitmask; +0x290 flag table (FTE byte persistence mask).
- Type-name table: VA 0xfffffff02701a6b8 (file 0x1a6b8), 8-byte records,
  low32 = file offset of name string. Ids:
  0x00 SPTM_UNTYPED, 0x01 SPTM_UNUSED, 0x02 SPTM_DEFAULT, 0x03 SPTM_RO,
  0x04 SPTM_CODE, 0x05 SPTM_TXM_CODE, 0x06 SPTM_XNU_CODE,
  0x07 SPTM_XNU_CODE_DBG_RW, 0x08 SPTM_KERNEL_ROOT_TABLE, 0x09 SPTM_PAGE_TABLE,
  0x0a SPTM_IOMMU_BOOTSTRAP, 0x0b XNU_DEFAULT, 0x0c XNU_RO,
  0x0d XNU_RO_DBG_RW, 0x0e XNU_USER_EXEC, 0x0f XNU_USER_DEBUG,
  0x10 XNU_USER_JIT, 0x11 XNU_USER_TPRO, 0x12 XNU_USER_ROOT_TABLE,
  0x13 XNU_SHARED_ROOT_TABLE, 0x14 XNU_PAGE_TABLE, 0x15 XNU_PAGE_TABLE_SHARED,
  0x16 XNU_PAGE_TABLE_ROZONE, 0x17 XNU_PAGE_TABLE_COMMPAGE, 0x18 XNU_IOMMU,
  0x19 XNU_ROZONE, 0x1a XNU_IO, 0x1b XNU_PROTECTED_IO,
  0x1c XNU_COPROCESSOR_RO_IO, 0x1d XNU_COMMPAGE_RW, 0x1e XNU_COMMPAGE_RO,
  0x1f XNU_COMMPAGE_RX, 0x20 XNU_TAG_STORAGE, 0x21 XNU_STAGE2_ROOT_TABLE,
  0x22 XNU_STAGE2_PAGE_TABLE, 0x23 XNU_KERNEL_RESTRICTED,
  0x24 XNU_CPUTRACE_PA_BUFFER, 0x25 XNU_CPUTRACE_VA_BUFFER,
  0x26 XNU_RESTRICTED_IO, 0x27 XNU_RESTRICTED_IO_RO,
  0x28 XNU_RESTRICTED_IO_TELEMETRY, 0x29 XNU_SUBPAGE_USER_ROOT_TABLES,
  0x2a TXM_DEFAULT ... 0x3e TXM_SEP_SECURE_CHANNEL,
  0x3f SK_DEFAULT, 0x40 SK_SHARED_RO, 0x41 SK_SHARED_RW, 0x42 SK_IO,
  0x43 SK_XNU_CONTENT.
- Class-3 (XNU CPU page) ids: 0x07, 0x0b..0x11, 0x19, 0x1d..0x1f, 0x23..0x25,
  0x2a, 0x31, 0x3b, 0x3c, 0x3e, 0x3f, 0x40, 0x41, 0x43.
- XNU_DEFAULT (0x0b) allowed-retype mask: {1,11,14,15,16,17,18,20,21,22,23,24,
  25,29,30,31,33,34,35,37,41,42,63,67}. Other XNU types only allow {0x0b} or
  narrower transitions.
- UAT object global: VA 0xfffffff0270921e8; +0x80 bit0 =
  issue-gmmu-tlbis-at-retype (set on 16e); +0x82..+0x101 = 64 per-ASID status
  bytes; +0x102/+0x103 all-ASID status bytes.
- Range globals: 0xfffffff0270921f8 (lo), 0xfffffff027092200 (hi).
  FTE table pointer global: 0xfffffff027091520. FTE stride 0x10:
  +0x00 u16 held/refcount, +0x02 u8 type id, +0x03 u8 flags,
  +0x04 u8 flags1 (R/W/X ref state), +0x05 u8 (iommu_read_refcnt in 27.2, unused
  in 27.0.1), +0x06 u16 GMMU encoding (0xc000 mask, ASID<<8, tag), +0x08 u32
  read_refcnt, +0x0c u32 write_exec_refcnt.
- IOMMU registry array VA 0xfffffff0270913d0, 9 entries x 0x20:
  0 SHART, 1 SART, 2 NVMe, 3 UAT, 4 DART_T8020, 5 DART_T8110, 6 DART_T6000,
  7 CPTRACE, 8 DART_GEN3. Entry +8 = driver descriptor; +0x10 = state array.
  UAT descriptor at file 0x1b120 (name 'uat', stride 0x1c8, dispatch table at
  file 0x180d0 = SPTM_DISPATCH_TABLE_UAT).

## 3. Retype handler semantics (corrected; FUN_fffffff0270ece94, function id 1)
`sptm_retype(paddr, expected_old_type, new_type, retype_params)`:
1. Validate paddr (16KB aligned, in range), types <= 0x43.
2. Acquire FTE (must be 0; set held=1). old_type = FTE+2.
3. Domain check: if expected_old_type != 0, calling domain must match
   type_table[old].byte0; expected_old_type must equal FTE old type.
   Special case old == 0x0b (XNU_DEFAULT): allowed to transition to a different
   new type; allow mask is XNU_DEFAULT's (or SPTM_UNTYPED's if feature flag
   DAT_fffffff027106140 bit22 clear).
4. New type must be in old type's allow mask.
5. Call old type's f70 (retype-out) with (FTE, new_type).
6. **GMMU drain gate**: only if UAT != 0 && (UAT+0x80 & 1) &&
   `type_table[expected_old_type].byte1 == 3` (old type is a CPU page). Then
   assert held; assert FTE old type class == 3 ("Only CPU pages may need a GMMU
   TLBI on retype"). Read FTE+6 u16 `uVar3`; if (uVar3 & 0xc000) != 0:
   - per-ASID (uVar3 < 0xc000): asid=(uVar3>>8)&0x3f. If tag check
     `(uVar3&0xc000)==0x4000 && UAT[0x83+2*asid] != (uVar3&0xff)` -> skip
     (count counter+0x16f0). Else increment UAT[0x82+2*asid], DSB,
     `sys #0,c9,c1,#2,(asid<<48)`, DSB, increment UAT[0x83+2*asid].
   - all-ASID (uVar3 >= 0xc000): if fixed-tag mismatch (UAT[0x103] != uVar3&0xff)
     skip; else bump all 64 status bytes, bump +0x102, DSB,
     `sys #4,c9,c1,#4`, DSB, bump all 64 +1 bytes, bump +0x103.
   **No completion verification and no wait**: 27.0.1 is trust-based (27.2 adds
   verify-gmmu-tlbis-at-sync + verification reg/bit + iommu_read_refcnt).
   Note: the gate keys off the **old** type class 3, so retyping a GMMU-mapped
   CPU page (XNU_DEFAULT etc.) to any new type (page table, ROZONE, JIT...) does
   invoke this (unverified) TLBI. Non-GPU DART mappings do not set the GMMU
   encoding in FTE+6 -> no retype-time drain for them (variant W).
7. Clear FTE bytes +4..+0xf per old type's flag mask; call new type's f68
   (retype-in); set FTE type = new_type; apply new type CPU permissions
   (FUN_fffffff0270d4720); cache flush if flagged; update SPTM SAPT permission
   bitmap; call new type's f38(finalize); release FTE (held=0).
- Kernel-side callers: XNU alloc_ptpage at static VA 0xfffffff00ad3ab18 calls
  `sptm_retype` stub (static VA 0xfffffff00b4160ac) with
  (paddr, XNU_DEFAULT=0xb, XNU_PAGE_TABLE=0x14, params); other calls for
  commpage, SURT, root tables, page-table free (page_type -> XNU_DEFAULT).

## 4. Kernel<->SPTM call ABI (new)
- Kernel libsptm stubs live at static VA ~0xfffffff00b415594.. (173 stubs).
- Each stub loads x16 = encoded dispatch ID, then executes a custom Apple
  "SPTM domain enter" opcode: `0xd4e00000` (new) or `0x00201420` (old), chosen
  by boot flag byte at static VA 0xfffffff007e83ca0.
- Dispatch ID: bits 0..47 = SPTM function id (0=LOCKDOWN, 1=RETYPE, 2=MAP_PAGE,
  3=MAP_TABLE, 4=UNMAP_TABLE, 5=UPDATE_REGION, 6=UPDATE_DISJOINT,
  7=UNMAP_REGION, 8=UNMAP_DISJOINT, 9=CONFIGURE_SHAREDREGION, 10=NEST_REGION,
  11=UNNEST_REGION, 12=CONFIGURE_ROOT, 13=SWITCH_ROOT, 14=REGISTER_CPU,
  15=FIXUPS_COMPLETE, 16=SIGN_USER_POINTER, 17=AUTH_USER_POINTER,
  18=REGISTER_EXC_RETURN, 19=CPU_ID, 20=SLIDE_REGION,
  21=UPDATE_DISJOINT_MULTIPAGE, 22=GUEST_VA_TO_IPA, 23=GUEST_STAGE1_TLBOP,
  24=GUEST_STAGE2_TLBOP, 25=GUEST_DISPATCH, 26=GUEST_EXIT, 27=HIB_BEGIN,
  28=HIB_VERIFY_HASH_NON_WIRED, 29=HIB_FINALIZE_NON_WIRED,
  30=IOFILTER_PROTECTED_WRITE, 31=SET_SHARED_REGION,
  32=BATCH_SIGN_USER_POINTER, 33=SURT_ALLOC, 34=SURT_FREE,
  35=CONDEMN_LEAF_TABLE, 36=UNCONDEMN_LEAF_TABLE, 37=SPTM_SERIAL_PUTC,
  38=SPTM_SERIAL_DISABLE, 39=OUTPUT_AREA); bits 48.. = dispatch-table/domain
  selector (table 0 = SPTM_DISPATCH_TABLE_XNU_BOOTSTRAP; generic wrappers
  at 0xfffffff00b41565c/0xfffffff00b415698 use table 3/2 = T8110_DART_XNU/SK).
- SPTM validates the dispatch id/entry and dispatches via a per-domain table
  (handler 0x270e55e8 family; "validate_sptm_dispatch_table_id" /
  "Caller domain exceeds array dimensions").
- XNU pmap calls SPTM for all page-table updates (sptm_map_page/map_table/
  unmap_region/update_disjoint_multipage...), so XNU page tables are written by
  SPTM, not by EL1.
- SPTM IOMMU dispatch tables: T8110_DART_XNU, T8110_DART_SK, SART, NVME, UAT,
  SHART, CPTRACE, HIB, GEN3_DART_XNU, GEN3_DART_SK, T6000_DART_XNU,
  T8020_DART_XNU (file 0x180d0+ tables). UAT endpoint ops: INIT_STATE,
  DESTROY_STATE, MAP_TABLE, UNMAP_TABLE, MAP_BEGIN, MAP_CONTINUE,
  PREPARE_FW_UNMAP_BEGIN, PREPARE_FW_UNMAP_CONTINUE, UNMAP_BEGIN,
  UNMAP_CONTINUE, SET_CTX_ID, REMOVE_CTX_ID, GET_INFO.

## 5. DART nodes (16e DT, under /device-tree/arm-io)
dart-aop, dart-pmp, dart-sep, dart-sio, dart-rsm, dart-mtp, dart-usb, dart-dcp,
dart-disp0, dart-dispgrt, dart-scaler, dart-jpeg-h17a, dart-jpeg0-h17p, dart-jpeg1-h17p,
dart-isp, dart-ave, dart-ave1, dart-avd, dart-ane, dart-apr, dart-apcie0, dart-apcie1, dart-apcie2.
All carry compatible = dart,t8110 (as parsed).

## 6. Bringup plan / status
1. [DONE] Pin t8140 type table, classes, allow masks, retype semantics, call ABI.
2. [DONE] Negative: SPTM state is EL2-only; cannot read UAT/FTE via KRW.
3. [IN PROGRESS] Device-side stale-GMMU-mapping route (Terminus v91 `--sptm-bypass`):
   allocate user pages, map them into the GPU via zero-copy MTLBuffer, verify GPU
   DMA, release CPU pages (MADV_FREE / MADV_FREE_REUSABLE / munmap), force
   page-table churn (32GB sparse 16KB-page leaf-table allocation), then read the
   buffer back through the GPU and classify whether the stale GMMU translation
   now resolves to canary / churned user page / page-table page.
4. Next: if pages are reused as XNU_PAGE_TABLE while the GMMU mapping stays,
   drive the unverified TLBI race window and turn the PTE write into a kernel
   mapping primitive -> uid 0 proof.

## 7. Device-side bringup runs (v91..v99, 16e / 24A446)
- **Run 189 (v97_unwire, `RunUnwireExperiment`)**:
  - Retained GPU `MTLBuffer` pages (qs=14 `vmp_iopl_wired`, wire=1) were
    **unwired by XNU under memory pressure** (qs 14->11/12/10/2/1) while the
    retained buffer's GPU mapping could still read/write the page
    (`BYPASS UWTEST ... op=WRITE alias=0xfeedface11110000 match=1`).
  - Under pressure those tracked pages were recycled as 64MB chunk data pages
    (chunk 13/22/24/25/26 transitions qs 11->12/10/2; alias word =
    `0xD...|chunk<<32|page`). Released buffers deallocated (`gUnwireDealloc` fired).
  - No leaf-page-table landing observed; run hit 900s timeout around chunk 29/32.
- **Run 190 (v98_upt, first UPT page-table-landing experiment)**:
  - `CHURN_MAP try=512GB..16GB failed errno=12` for MAP_NORESERVE RW sparse
    reservations (iOS denies very large RW anonymous VA reservations).
  - Panic `Unexpected fault in kernel physical aperture at pc 0xfffffff0495dccb8
    ... far: 0xfffffff044d74000`, in `UPTCheckAliases` -> KReadU64(alias) ->
    `HostStatisticsFill` (bulk read window faulted on the computed alias VA).
    Device rebooted and got a new KASLR slide.
  - Cause: `WalkUserVA` returned a leaf PTE whose PA (0x1000468c000 on the old
    boot) was **below `vm_pages_first_pnum`** / not managed, yet
    `alias = pa + (rootVA-rootPA)` was passed to KRW. The physical aperture is
    slid/segmented (ptov_table), so unmanaged aliases are not valid kernel VAs.
  - Fixes in v99 (`RunUPTExperiment`):
    - Log all 256 tracked page PTEs/PA/managed/alias-canary checks; skip any
      page whose leaf PA is outside `[vm_pages_first_pnum, +count)` or whose
      alias content does not match the canary.
    - Never KRead a physical alias unless `ReadVMPage`/managed-range says the PA
      is managed; guard leaf-PTE `dataPA` reads and L1 table reads likewise.
    - Churn mapping uses `PROT_NONE` + `mprotect(32MB, RW)` so huge VA reserves
      are not charged as RW anonymous memory; try 512GB..1GB; 512 blocks/round.
    - Track 8 buffers x 32 pages = 256 pages; verify PT write via GPU readback
      as well as guarded KRead; log physmap globals + `RLIMIT_AS`.
    - Run 191 launched with `--auto` (new boot slide) after reboot.
- **Run 191 (v99_uptguard)** completed safely (45 s, no panic):
  - New boot: `physmap_base=0xfffffff0135d8000`,
    `physmap_end=0xfffffff21acb8000`, `gVirtBase=0xfffffff00d3b8000`,
    `staticEnd=0xfffffff21acb8000`, `firstPA=0x1000d0e8000`,
    `endPA=0x101e5c68000`, `RLIMIT_AS=unlimited`.
  - 256 tracked pages: 251 trackable, all with `managed=1` and alias canary
    check `checkOk=1`. 5 pages in buf6 had valid leaf PTEs with PA below
    `vm_pages_first_pnum` (e.g. 0x10009e7c000) — XNU also manages a low range
    via the vm_page radix tree, and those pages use a different ptov segment;
    using the remainder-segment `pa+delta` on them was the run 190 panic.
    Guarding alias reads with the `vm_pages` linear-range check prevents it.
  - `CHURN_MAP`: PROT_NONE 512GB/256GB/.../8GB all fail with ENOMEM; 4GB
    succeeds (`base=0x7000000000`).
  - Pressure loop stopped at maxPressure=16 (free 177570 -> 63808, 17 chunks
    total); all 8 page0s became qs=10/11 wire=0, but no tracked page was
    reused (`data=0 chunkData=0`). Single 4GB churn cycle (128 blocks) had
    no leaf-table landing (`pt=0`). Key: run 189 only recycled tracked pages
    when free dropped to ~2300 pages (13 chunks there, starting from 85722);
    v99 never reached low free.
  - v100 (`RunUPTExperiment`): maxPressure 36 (stop at free<4000), chunks[64],
    8 churn cycles of 4GB (128 leaf tables each); between cycles munmap the
    sparse region, allocate one 64MB chunk to consume freed page-table pages,
    check for chunk data/PT reuse, then remap the sparse region. Deadline
    600s. Run 192 launched.
- **Run 192 (v100_pressure)** completed safely (`== PASS ==`, no panic):
  - Start free=61906 comp=23682. Pressure stopped after chunk 9
    (free=3647 comp=23214); all 8 page0s unwired (qs=10/11 wire=0) by
    chunk 0-1.
  - 8 churn cycles (4GB, 128 blocks) + one 64MB CYCLE_CHUNK each: free
    rebounded to 23984 after cycle 1 and stayed 4470-32255; comp stayed flat
    at ~23.1k-23.3k. `data=0 chunkData=0 pt=0`. End free=2378
    active=193724 inactive=192509 wire=82360 comp=23153.
  - Root cause: pressure was not sustained. Run 189 needed continuous chunk
    allocation through ~24-29 chunks (comp 35k -> 82k) before the pageout
    scanner reached the kept GPU pages (qs=11 -> 3).
- **v101 (`Terminus_v101_uptwatch.ipa`)**: fixed leaf-PTE detector bug and
  added KRW-guided page lifecycle tracking:
  - The old `UPTIsLeafPte`/`CountPTLooks` check `(e >> 60) == 6` was wrong:
    leaf PTE PXN/UXN are bits 53-54 (top nibble at bits 52-55), not 60-63.
    Now classifies leaf PTE as valid (bits1:0=3), AF=1, PA in managed range.
  - Added `UPT RAW` dumps of all 8 vm_page qwords and full 256-page state
    scanning (`UPTScanStates`) every pressure chunk: counts IOPL-wired (qs=14),
    kernel-wired (qs=1/wire>0), compressor (qs=2), free (qs=3/4),
    active/inactive/pageout, with raw flags on every interesting transition.
  - Added direct L1 leaf-table scan (`UPTCheckMappingLeafTables`): reads the
    pmap L1 table and matches each leaf-table descriptor's PA against all
    tracked PAs, so a landing is detected even if entry0 PTE is zero/unusual.
  - Pressure chunks are now 32MB-aligned, so each 64MB chunk allocates two
    leaf tables whose entry0 PTE maps chunk data; leaf-table detection can
    derive the VA directly from the chunk dataWord (0xD<chunk><page>).
  - Sustained pressure: maxPressure=32 continuous 64MB chunks; after every
    chunk scan all 256 vm_pages. If any tracked page reaches qs=3/4 (free) or
    qs=1/wire>0 (kernel-wired), stop pressure and immediately fault a 4GB
    sparse mapping (128 fresh leaf tables) to try to grab it; up to 12 churn
    cycles, adding pressure chunks (total cap 40) whenever free>3000.
  - Run 193 launched with `--auto` (new boot slide).
- **Run 193 (v101_uptwatch)** completed safely (`== PASS ==`, ~3 min):
  - Start free=3934 comp=56612 (low baseline). 8 continuous 64MB pressure
    chunks reached free=312 comp=61571; trigger at chunk 7 with kw=3 freeP=2
    (one tracked page observed qs=3 free).
  - Churn cycle 1 (4GB, 128 blocks): 28 tracked pages became kernel-wired
    (`kw=28`) and 7 were free (`freeP=7`). First confirmed live leaf-table
    landing:
    `BYPASS UPT PT_LANDED tag=CHURN src=L1SCAN buf=3 page=26
    pa=0x100f5078000 qs=1 wire=1 va=0x7042000000 l1e=0x100f5078003
    entry0=0x6001010d77ca43`.
    This is the first direct evidence on the 16e that SPTM retyped a
    GPU-mapped tracked page (`XNU_DEFAULT` -> `XNU_PAGE_TABLE`) and XNU used
    it as a leaf page table for our churn mapping.
  - But the GPU verification was too late and one test was a no-op:
    - `PT_GPUREAD` returned the old canary `0xcafef00d0003001a` instead of
      the leaf-table content `0x6001010d77ca43`; GPU read/write on the data
      landing (`buf=3 page=3 va=0x702c000000`) also saw the old canary and
      its write did not modify the tracked page. Interpretation: after the
      SPTM GMMU TLBI completed, IOGPU/VM refaulted the MTLBuffer backing
      into fresh pages (restoring the canary), so accessing the GPU after
      the fact no longer targets the tracked PA.
    - `PT_WRITE_TEST` cleared `kArmPteAF` from `entry0=0x6001010d77ca43`, but
      AF (bit 10) was already 0 in that churn leaf PTE, so `injected ==
      orig`; the write test could not prove anything. `UPTIsLeafPte`
      required AF=1, which also hid this AF=0 leaf PTE shape.
  - Conclusion: the page-type landing works; the remaining requirement is
    to win the unverified-TLBI race by having a GPU write in flight while
    the page is retyped/populated, before the stale GMMU TLB entry is
    invalidated/refaulted.
- **v102 (`Terminus_v102_race.ipa`, built 17:59)**: race the GPU write
  against the leaf-table reuse window:
  - Runtime Metal compute shader (`newLibraryWithSource`, `upt_pte_spray`)
    with 256 threads (one per tracked 16KB page across the 8 buffers).
    Each thread loops (volatile loads) polling entry0 of its page. If entry0
    looks like a valid user data leaf PTE (valid, AP=01, nG, PXN/UXN, managed
    PA) and entries 1,2,2047 are zero, it writes a valid user mapping PTE at
    unused entry 2047 pointing to a dedicated mlocked marker page, then
    exits. A shared `stop` flag (MTLBuffer) + 50M iteration cap bounds it.
  - Each churn cycle commits the compute race **before** faulting the 128
    sparse 32MB blocks, faults blocks while the shader hammering all tracked
    pages, sleeps 50ms, stops/waits, then scans vm_page states and entry2047
    for the marker PTE.
  - Detection: `UPTScanStates` reads entry2047 for kernel-wired/q=1 tracked
    pages and logs `BYPASS UPT RACE_MARKER`; `UPTResolveInjected` locates
    the leaf-table block VA via the L1 descriptor scan and
    `UPTVerifyInjectedPTE` verifies `WalkUserVA` maps the marker PA, reads
    the magic from user space, writes a new value from user space, and
    confirms the physical marker page changed via KRW alias (user R/W proof).
  - Post-hoc test fixed: writes a distinct 8-byte probe `0xFEEDFACECAFEBEEF`
    at entry2047 via GPU blit and checks KRead; if it lands, it immediately
    writes a valid marker PTE there via GPU blit and runs the user proof.
    `UPTLooksLikeLeafPte` now accepts AF=0 user leaf PTEs (AP/nG/PXN/UXN
    shape + managed PA).
  - Churn loop no longer exits on a leaf landing alone: it keeps cycling
    unless `pteInjected`/`userProof` (or an error/deadline), and resets
    `ptFound` after remapping churn so pages can be tested again.
  - Build output: `Terminus_v102_race.ipa` (26M), `build_sptm_bypass_v102.log`
    (`** BUILD SUCCEEDED **`, only the pre-existing memset warning).
  - Install attempt failed: `CoreDeviceError 4016` — 16e showed `unavailable`
    (last connection 17:53, no USB device in `system_profiler`). Need the
    16e reconnected/unlocked via USB before run 194 can launch.
- **Run 194 (v102_race)** completed (`== PASS ==`):
  - 8 pressure chunks triggered churn; 4 PT leaf-table landings (`buf0 page25`
    `0x101c093c000` va `0x708a000000`; `buf1 page28` `0x10092d98000` va
    `0x7014000000`; `buf5 page22` `0x1006fad8000` va `0x70b0000000` and
    later `0x7098000000`). No injected page table (`ptWriteLanded=0`,
    `postHoc=0`, `injected=0`, `userProof=0`).
  - The GPU compute shader hung at 8M iterations after ~506 ms
    (`kIOGPUCommandBufferCallbackErrorHang`), and later submissions were
    ignored (`kIOGPUCommandBufferCallbackErrorSubmissionsIgnored`). Keep
    compute loops <=500k iterations.
- **v103 (`Terminus_v103_burst.ipa`)**: short bursts and 2MB per-burst effect;
  run 195 hit the 8M-iteration GPU hang (`status=5`, 506 ms) and the app was
  eventually terminated (`signal 9`, no panic).
- **v104 (`Terminus_v104_short.ipa`)**: selftest + 100k-iteration bursts,
  6 cycles, 16-block fault batches; run 196 completed cleanly (20-23 ms bursts,
  all `status=4`), landed one leaf table (`buf4 page14`,
  `0x1009edcc000`, va `0x70ce000000`), `ptWriteLanded=0`, `pt=1`, `injected=0`.
  Fault batches finished in `fault_ms=0` before the shader saw them.
- **v105 (`Terminus_v105_spread.ipa`)**: 500k-iteration bursts (~45-56 ms),
  2 ms initial delay + 500 us between faulted blocks; run 197 completed
  (`== PASS ==`) with clean bursts, 20 pressure chunks, no trigger
  (`kw=0 freeP=0`), `data=0 chunkData=0 pt=0`, `injected=0`.
- **v106 (`Terminus_v106_pressure.ipa`)**: pressure cap 36 and 300 s deadline,
  8 churn cycles; run 198 completed (`== PASS ==`, `chunks=22 cycles=8
  data=3 chunkData=49 pt=0`, `injected=0 userProof=0`). At trigger chunk 19,
  `kw=35 freeP=14`; tracked pages were consumed as data, kernel/file-wired
  pages, inactive, compressor, and free pages, but no tracked page became a
  leaf table in cycles 1-8. Conclusion: pressure frees tracked pages, but
  ordinary churn's data-page allocations compete away the tracked pages.
- **v107 (`Terminus_v107_sharedleaf.ipa`, 21:53)**: shared-file leaf-table
  spray and faster scanning:
  - Creates a temp file with one shared page, then maps that same file page
    at the base of every 32MB block in a 4GB churn region. Each block
    allocates a fresh leaf page table but shares one data page, so leaf-table
    allocations dominate instead of data pages.
  - Keeps GPU bursts at 500k iterations, 16 blocks per burst, 2 ms pre-delay,
    500 us between blocks; up to 16 cycles.
  - Pressure scanning no longer dumps per-page RAW/UW/state logs; churn
    cycles skip vm_page scans and rely on `UPTCheckAliases`/L1 scan for
    `PT_LANDED`, marker PTE detection, and user proof. Generic alias noise is
    suppressed; table-descriptor-like aliases log `TABLE_LIKE`.
  - **Run 199 (v107_sharedleaf)** timed out after 300 s during churn cycle 5,
    no panic. Trigger fired at chunk 1 with `free=5529 comp=61629 freeP=1`;
    cycles 1-4 all `found=0 pt=0 injected=0`. Pressure then vanished
    (`free=38670` -> `103198`, `comp=54413 -> 43554`) likely from system
    memory relief/jetsam. Log had 1310 `KRW TRANSPORT THROTTLE` lines: each
    churn cycle did 256 alias KReads plus a full 16 KB L1 page read (1024
    16-byte ANE bulk windows), taking ~60 s/cycle. Conclusion: cannot run
    per-cycle KRW scans; the GPU must signal hits to the CPU.
- **v108 (`Terminus_v108_leafhit.ipa`, 22:04)**: zero-KRW hit signaling and
  interleaved leaf-cycle pressure:
  - Added a 1 KB shared Metal `sprayHits` buffer bound at index 9. The
    shader writes `hits[bi*32 + pi] = 1` right after it writes the marker PTE
    at `entry2047`; CPU polls this buffer with no KRW reads.
  - Pressure loop now uses only `host_statistics64` free/comp counts (no
    per-chunk vm_page scans). Once `free<12000` or `comp>baseline+3000` or
    chunk >=6, it interleaves 2 shared-page leaf cycles per pressure chunk
    (4 if `free<3000`), keeping pressure chunks allocated. Up to 24 chunks,
    48 leaf cycles, 300 s deadline.
  - On a GPU hit, CPU reads entry0/entry2047 once, finds the block VA with a
    fast L1-entry scan (one KRead per 32MB block instead of a 16KB read), and
    runs the user read/write proof. If no hit by cycle 48, one final
    `UPTCountLeafLandings` diagnostic scans tracked entry0 words.
  - **Run 200 (v108_leafhit)** completed cleanly in under a minute:
    `chunks=24 cycles=48 data=0 chunkData=0 pt=0 injected=0 userProof=0`.
    GPU bursts all status=4. Pressure baseline `comp=34071`; cycles started at
    chunk 6 and ran interleaved until chunk 19. `free` dropped to 529-2828
    during chunks 7-19. No GPU hit and no final scan (cycle cap reached in the
    pressure loop before the post-loop diagnostic).
  - Conclusion: interleaving pressure chunks and leaf cycles can trap tracked
    pages as pressure-chunk data pages (no alias scan was freeing them), and
    cycling one 4GB region may recycle the same leaf-table pages.
- **v109 (`Terminus_v109_gpudata.ipa`, 22:16)**:
  - Shader now reports two hit types in the shared hits buffer: `1` = marker
    PTE written (race success), `2` = saw a pressure-chunk data marker
    (`0xD...`) plus stores the raw word in `dataWords`. CPU processes data
    hits by `madvise(MADV_DONTNEED)` on the corresponding chunk page, freeing
    tracked pages with zero KRW reads.
  - Added `SPRAY_PTE_SELFTEST`: fills tracked page 0 with a fake valid leaf
    PTE, runs the compute shader, verifies the shader writes the marker PTE at
    entry 2047 and sets hits[0]. Added VA probe for four 4GB reservations.
  - **Run 201 (v109_gpudata)** completed cleanly:
    - `SPRAY_PTE_SELFTEST ... hit=1 buf=0 page=0 entry2047=0x60010096edcc43
      expect=0x60010096edcc43 match=1` — shader leaf detection, marker write,
      and hit signaling are verified working.
    - `VA_PROBE idx=0 ok=1` but idx=1..3 fail `errno=12`; only one 4GB VA
      reservation is possible.
    - Warm GPU bursts after each pressure chunk all completed (`gpu_ms=55`),
      but `gpuData=0` throughout and trigger at chunk 15 (`free=529
      comp=43803`). `LEAF_SCAN FINAL leaf=0`.
  - Interpretation: warm GPU bursts during pressure likely refault/refresh
    tracked pages too early; and the single 4GB leaf cycle may recycle the
    same non-tracked page-table pages. Need landing diagnostics to separate
    no-landing from race-loss.
- **v110 (`Terminus_v110_landdiag.ipa`, 22:19)**: removes the warm GPU bursts
  during pressure, extends the final scan to classify tracked pages as leaf
  PTE / chunk-data / original canary / other, and runs that scan after leaf
  cycle 1 (`CYCLE1`) as well as at the end (`FINAL`).
- **Run 202 (v110_landdiag)** disconnected during setup after
  `SHARED_READY`, before `SPRAY_SETUP`; 16e returned as `available (paired)`
  after ~15 s. Pulled crash logs with `idevicecrashreport`:
  `panic-full-2026-12-27-221401.0002.ips`, panic
  `Unexpected fault in kernel physical aperture`, panicked task pid 777
  `Terminus`, fault PC in a KRW read during marker `WalkUserVA`.
  Root cause: `WalkUserVA` validated only that the leaf PA was in the
  managed range, not intermediate L1/L2 page-table PAs; an L1/L2 page-table
  page outside `[vm_pages_first_pnum, +count)` made `pa+delta` point outside
  the physmap. Fixed in v111 with `BypassPAManaged()` guard on every
  intermediate child PA and the leaf PA before reading through the alias.
- **v111 (`Terminus_v111_walkguard.ipa`, 22:26)**: same landing diagnostics
  as v110 plus the `WalkUserVA` physmap guard. Installed after the panic
  reboot; run 203 launched at 22:27 with a 240 s watchdog.
- **Run 203 (v111)** completed cleanly (`== PASS ==`). No panic, confirming
  the `WalkUserVA` guard fixed the physmap fault. All 256 tracked pages were
  still original canaries at `CYCLE1` and `FINAL` (`leaf=0 chunkData=0
  canary=256`). `host_statistics64` free count froze at 155549 after chunk 4,
  while the actual free pages were ~75k at cycle 2; the loop stopped after
  24 chunks, leaving ~1.2 GB free, so no tracked page was reclaimed.
- **v112 (`Terminus_v112_sysmem.ipa`)**: added sampled tracked-page scan, a
  pre-trigger full alias scan that `madvise`s tracked pages trapped in
  pressure chunks, and `kern.memorystatus_level` logging. `vm.page_free_count`
  sysctl is unavailable (`sysFree=0`), but `kern.memorystatus_level` works.
- **Run 204 (v112)**: self-test passed; sample at chunk 3 reported
  `leaf=0 chunkData=0 freeQ=2 comp=1 kw=9`, triggering far too early
  (`msLevel=48`). `PRETRIGGER` and `CYCLE1`/`FINAL` were all `canary=256`,
  `leaf=0`, `gpuData=0`, `pt=0`. Root cause: the sampler read offset `+0x28`
  from the physical page's own physmap alias instead of the `vm_page`
  metadata array (`gVM.pagesPtr + index*0x40 + 0x28`), producing bogus
  free/comp/wired counts.
- **v113 (`Terminus_v113_mslevel.ipa`)**: fixed the sampler to read real
  `vm_page` metadata; pressure now continues until
  `kern.memorystatus_level <= 14` (or 52 chunks max) and only actual content
  reuse (leaf PTE or `0xD...` chunk data) triggers early. Run 205 launched
  with a 240 s watchdog.
