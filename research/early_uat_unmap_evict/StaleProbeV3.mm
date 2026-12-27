#import "StaleProbeV3.h"
#import <Metal/Metal.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>
#include <algorithm>

static NSString* const kV3Shader = @R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void v3_store(const device uint64_t* addrs [[buffer(0)]],
                     constant uint32_t& baseValue [[buffer(1)]],
                     constant uint32_t& count [[buffer(2)]],
                     uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
}
kernel void v3_probe_rw(const device uint64_t* addrs [[buffer(0)]],
                        constant uint32_t& baseValue [[buffer(1)]],
                        constant uint32_t& count [[buffer(2)]],
                        device uint32_t* outVals [[buffer(3)]],
                        uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
    outVals[tid] = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
}
)MSL";

extern "C" NSString* UATRunStaleProbeV3(uint32_t reclaimMode, uint32_t purgeMode, uint32_t trials,
                                        uint32_t victimBytes, uint32_t reclaimBytes, uint32_t reclaimCount,
                                        uint32_t delayAfterReleaseUs) {
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kV3Shader options:nil error:&err];
        if (!lib) return [NSString stringWithFormat:@"V3_MSL_ERR %@", err];
        id<MTLComputePipelineState> pS = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"v3_store"] error:&err];
        id<MTLComputePipelineState> pP = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"v3_probe_rw"] error:&err];
        if (!pS || !pP) return [NSString stringWithFormat:@"V3_PSO_ERR %@", err];

        uint32_t pages = victimBytes / 16384;
        uint32_t rPagesPerBuf = reclaimBytes / 16384;
        id<MTLBuffer> ab = [dev newBufferWithLength:pages*8 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outB = [dev newBufferWithLength:pages*4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> dummy = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];

        MTLResidencySetDescriptor* rd = [MTLResidencySetDescriptor new]; rd.initialCapacity = 1;
        id<MTLResidencySet> rsDummy = [dev newResidencySetWithDescriptor:rd error:nil];
        [rsDummy addAllocation:dummy]; [rsDummy commit];

        id<MTLCommandQueue> q = [dev newCommandQueue];

        auto runWarm = [&](uint32_t valBase, id<MTLBuffer> mapV) -> BOOL {
            uint32_t cnt = pages;
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            [e setComputePipelineState:pS];
            [e setBuffer:ab offset:0 atIndex:0];
            [e setBytes:&valBase length:4 atIndex:1];
            [e setBytes:&cnt length:4 atIndex:2];
            if (mapV) [e useResource:mapV usage:MTLResourceUsageWrite];
            [e dispatchThreads:MTLSizeMake(pages,1,1) threadsPerThreadgroup:MTLSizeMake(pages,1,1)];
            [e endEncoding]; [cb commit]; [cb waitUntilCompleted];
            return cb.status == MTLCommandBufferStatusCompleted;
        };

        auto runProbe = [&](uint32_t valBase) -> int {
            uint32_t cnt = pages;
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            [e setComputePipelineState:pP];
            [e setBuffer:ab offset:0 atIndex:0];
            [e setBytes:&valBase length:4 atIndex:1];
            [e setBytes:&cnt length:4 atIndex:2];
            [e setBuffer:outB offset:0 atIndex:3];
            // NOTE: deliberately do NOT declare victim or reclaim buffers in encoder.
            [e dispatchThreads:MTLSizeMake(pages,1,1) threadsPerThreadgroup:MTLSizeMake(pages,1,1)];
            [e endEncoding];
            [cb useResidencySet:rsDummy];
            [cb commit];
            [cb waitUntilCompleted];
            return cb.status == MTLCommandBufferStatusCompleted ? 1 : 0;
        };

        uint32_t preRelWarmOK = 0, preRelRsStoreOK = 0;
        uint32_t staleHits = 0, vaReuseAmbig = 0, anyClobberOther = 0, cleanTrials = 0;
        uint32_t probeOK = 0, probeFault = 0, probeOutMagic = 0, probeOutWarm = 0, probeOutZero = 0, probeOutOther = 0;
        uint32_t relDeferred = 0, vaOverlapPages = 0, firstStaleBufIdx = UINT32_MAX;
        uint64_t firstStaleOldVA = 0, firstStaleNewVA = 0;
        uint32_t firstTrialHit = UINT32_MAX;

        for (uint32_t t = 0; t < trials; ++t) {

            std::vector<uint64_t> oldVAs(pages, 0);
            uint64_t oldV0 = 0;
            uint32_t warmBase = 0x40000000u | ((t & 0xFF) << 8);
            uint32_t ctrlBase = 0x60000000u | ((t & 0xFF) << 8);
            uint32_t magicBase = 0x70000000u | ((t & 0xFF) << 8);
            __weak id<MTLBuffer> weakV = nil;
            {
                @autoreleasepool {
                    id<MTLBuffer> v = [dev newBufferWithLength:victimBytes options:MTLResourceStorageModeShared];
                    weakV = v;
                    oldV0 = v.gpuAddress;
                    for (uint32_t i = 0; i < pages; ++i) oldVAs[i] = oldV0 + (uint64_t)i*16384;
                    memcpy(ab.contents, oldVAs.data(), pages*8);

                    // Warm via useResource + raw store
                    if (runWarm(warmBase, v)) {
                        volatile uint32_t* cp = (volatile uint32_t*)v.contents;
                        BOOL ok = YES; for (uint32_t i=0;i<pages;++i) if (cp[i*4096] != warmBase+i) ok = NO;
                        if (ok) preRelWarmOK++;
                    }

                    // Pre-release oracle check: rsDummy-only raw store MUST hit v
                    if (runProbe(ctrlBase) == 1) {
                        volatile uint32_t* cp = (volatile uint32_t*)v.contents;
                        BOOL ok = YES; for (uint32_t i=0;i<pages;++i) if (cp[i*4096] != ctrlBase+i) ok = NO;
                        if (ok) preRelRsStoreOK++;
                    }

                    // restore warm values for clean post-release check
                    runWarm(warmBase, v);

                    if (purgeMode == 1) [v setPurgeableState:MTLPurgeableStateVolatile];
                    else if (purgeMode == 2) [v setPurgeableState:MTLPurgeableStateEmpty];

                    v = nil;
                }
            }
            if (weakV != nil) relDeferred++;
            if (delayAfterReleaseUs) usleep(delayAfterReleaseUs);

            bool trialHit = false;
            if (reclaimMode == 1) {
                std::vector<void*> maps(reclaimCount, MAP_FAILED);
                for (uint32_t j = 0; j < reclaimCount; ++j) {
                    void* mp = mmap(NULL, victimBytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                    maps[j] = mp;
                    if (mp != MAP_FAILED) {
                        volatile uint32_t* p = (volatile uint32_t*)mp;
                        for (uint32_t i = 0; i < pages; ++i) p[i*4096] = 0x20000000u | (j << 8) | i;
                    }
                }
                int st = runProbe(magicBase);
                if (st == 1) probeOK++; else probeFault++;
                uint32_t* o = (uint32_t*)outB.contents;
                for (uint32_t i = 0; i < pages; ++i) {
                    if (o[i] == magicBase + i) probeOutMagic++;
                    else if (o[i] == warmBase + i) probeOutWarm++;
                    else if (o[i] == 0) probeOutZero++;
                    else probeOutOther++;
                }
                for (uint32_t j = 0; j < reclaimCount; ++j) {
                    if (maps[j] != MAP_FAILED) {
                        volatile uint32_t* p = (volatile uint32_t*)maps[j];
                        for (uint32_t i = 0; i < pages; ++i) {
                            uint32_t got = p[i*4096];
                            uint32_t exp = 0x20000000u | (j << 8) | i;
                            if (got == exp) continue;
                            if ((got & 0xFFFFFF00u) == (magicBase & 0xFFFFFF00u) && (got & 0xFFu) < pages) {
                                staleHits++; trialHit = true;
                                if (firstTrialHit == UINT32_MAX) firstTrialHit = t;
                            } else anyClobberOther++;
                        }
                        munmap(maps[j], victimBytes);
                    }
                }
            } else {
                NSMutableArray<id<MTLBuffer>>* rbs = [NSMutableArray arrayWithCapacity:reclaimCount];
                std::vector<uint64_t> rStart(reclaimCount, 0), rEnd(reclaimCount, 0);
                for (uint32_t j = 0; j < reclaimCount; ++j) {
                    id<MTLBuffer> rb = [dev newBufferWithLength:reclaimBytes options:MTLResourceStorageModeShared];
                    if (!rb) break;
                    rStart[j] = rb.gpuAddress;
                    rEnd[j] = rStart[j] + rb.length;
                    volatile uint32_t* p = (volatile uint32_t*)rb.contents;
                    for (uint32_t i = 0; i < rPagesPerBuf; ++i) p[i*4096] = 0x20000000u | (j << 8) | (i & 0xFF);
                    [rbs addObject:rb];
                }
                uint32_t actualR = (uint32_t)rbs.count;
                for (uint32_t i = 0; i < pages; ++i) {
                    for (uint32_t j = 0; j < actualR; ++j) {
                        if (oldVAs[i] >= rStart[j] && oldVAs[i] < rEnd[j]) vaOverlapPages++;
                    }
                }

                int st = runProbe(magicBase);
                if (st == 1) probeOK++; else probeFault++;
                uint32_t* o = (uint32_t*)outB.contents;
                for (uint32_t i = 0; i < pages; ++i) {
                    if (o[i] == magicBase + i) probeOutMagic++;
                    else if (o[i] == warmBase + i) probeOutWarm++;
                    else if (o[i] == 0) probeOutZero++;
                    else probeOutOther++;
                }

                for (uint32_t j = 0; j < actualR; ++j) {
                    id<MTLBuffer> rb = rbs[j];
                    volatile uint32_t* p = (volatile uint32_t*)rb.contents;
                    for (uint32_t i = 0; i < rPagesPerBuf; ++i) {
                        uint32_t got = p[i*4096];
                        uint32_t exp = 0x20000000u | (j << 8) | (i & 0xFF);
                        if (got == exp) continue;
                        uint64_t slotVA = rStart[j] + (uint64_t)i * 16384;
                        if ((got & 0xFFFFFF00u) == (magicBase & 0xFFFFFF00u)) {
                            uint32_t vSlot = got & 0xFFu;
                            if (vSlot < pages) {
                                uint64_t vOld = oldVAs[vSlot];
                                BOOL insideSameR = (vOld >= rStart[j] && vOld < rEnd[j]);
                                if (insideSameR) vaReuseAmbig++;
                                else {
                                    staleHits++; trialHit = true;
                                    if (firstTrialHit == UINT32_MAX) {
                                        firstTrialHit = t; firstStaleBufIdx = j;
                                        firstStaleOldVA = vOld; firstStaleNewVA = slotVA;
                                    }
                                }
                            } else anyClobberOther++;
                        } else {
                            anyClobberOther++;
                        }
                    }
                    [rb setPurgeableState:MTLPurgeableStateEmpty];
                }
            }
            if (reclaimMode != 1) {
                // Force reclaim backing pages back to OS so Metal cache pool doesn't accumulate to per-process-limit
            }
            if (!trialHit) cleanTrials++;
        }

        return [NSString stringWithFormat:
            @"V3 rMode=%u pMode=%u size=%u/%u rCnt=%u delay=%u trials=%u | preWarmOK=%u preRsStoreOK=%u relDef=%u | "
             "probeOK=%u fault=%u clean=%u STALE=%u vaAmbig=%u otherClob=%u vaOverlapPages=%u | outMagic=%u outWarm=%u outZero=%u outOther=%u | first=(t%u buf%u oldVA0x%llx newVA0x%llx)",
            reclaimMode, purgeMode, victimBytes, reclaimBytes, reclaimCount, delayAfterReleaseUs, trials,
            preRelWarmOK, preRelRsStoreOK, relDeferred, probeOK, probeFault, cleanTrials, staleHits, vaReuseAmbig, anyClobberOther,
            vaOverlapPages, probeOutMagic, probeOutWarm, probeOutZero, probeOutOther,
            firstTrialHit, firstStaleBufIdx, firstStaleOldVA, firstStaleNewVA];
    }
}
