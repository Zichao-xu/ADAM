#pragma once
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum UATProbeMode : uint32_t {
    kUATProbeModeUnmapReclaim   = 0,  // warm TLB on persistent queue -> release victim -> spray reclaim -> store old VAs
    kUATProbeModePurgeVolatile  = 1,  // same, plus setPurgeableState:Volatile before release
    kUATProbeModePurgeEmpty     = 2,  // same, plus setPurgeableState:Empty before release
    kUATProbeModeColdTLBControl = 3   // negative control: recreate probe queue (cold ASID/TLB) right before probe store
} UATProbeMode;

typedef struct UATCandidateConfig {
    uint32_t mode;                     // UATProbeMode
    uint32_t trials;                   // number of trials to run (e.g. 100)
    uint32_t victimBytes;              // multiple of 16384, >= 16384 (e.g. 65536 or 1048576)
    uint32_t reclaimCount;             // number of Shared MTLBuffers allocated immediately after victim release (e.g. 128)
    uint32_t warmIterations;           // warm store passes over every 16KB page (e.g. 3)
    uint32_t timeoutMs;                // bounded completion timeout per GPU dispatch (e.g. 250)
    uint32_t delayAfterReclaimUs;      // optional usleep after reclaim before probe store (0 = tightest)
    BOOL     keepQueueAcrossTrials;    // keep same probe MTLCommandQueue across trials (fixed ASID/ctx); recreate on fault/timeout
} UATCandidateConfig;

typedef struct UATCandidateResult {
    uint32_t trialsRun;
    uint32_t warmSuccess;              // victim canary verified after warm store (mapped + TLB populated)
    uint32_t warmFailed;               // warm store failed/faulted/verification mismatch
    uint32_t releaseDeferred;          // victim MTLBuffer still alive after inner autoreleasepool drain (expect 0)
    uint32_t cleanMisses;              // probe CB completed and zero reclaim canaries were modified
    uint32_t probeCompleted;           // probe store CB completed without error
    uint32_t probeGpuFaults;           // probe store CB returned error (expected when stale TLB absent and PTE invalid)
    uint32_t probeTimeouts;            // probe CB did not finish within timeoutMs
    uint32_t cpuClobbersBeforeProbe;   // canary mismatches found before probe store ran (baseline sanity, expect ~0)
    uint32_t staleHits;                // UNAMBIGUOUS: magic written to old V_i found in reclaim buffer whose VA range excludes V_i
    uint32_t vaReuseAmbiguousHits;     // magic found in reclaim buffer that currently owns V_i (legit remap, not stale TLB)
    uint32_t otherTrialMagicHits;      // magic belonging to an earlier trial found (late write after timeout, etc.)
    uint32_t trialsWithStaleHit;       // distinct trials with >= 1 unambiguous stale hit
    uint64_t firstStaleTrial;          // UINT64_MAX if none
    uint64_t firstStaleGpuVA;          // old V_i that was written via stale translation
    uint64_t firstStaleReclaimGpuVA;   // gpuAddress of reclaim buffer whose physical page received the write
    uint64_t firstStaleValueFound;     // magic value read from reclaim buffer
    double   elapsedMs;
} UATCandidateResult;

UATCandidateConfig UATMakeDefaultConfig(UATProbeMode mode);

// Runs synchronously on the calling thread. Pure public Metal APIs, no IOKit, no entitlements.
UATCandidateResult UATRunCandidateProbe(UATCandidateConfig cfg);

// Formats a concise multi-line NSString summary for on-device UI / console logging.
NSString* UATFormatCandidateResult(const UATCandidateResult& r);

#ifdef __cplusplus
}
#endif
