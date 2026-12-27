#import "UATUnmapDiag.h"
#import <Metal/Metal.h>
#include <mach/mach_time.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>
#include <algorithm>

static NSString* const kDiagShader = @R"MSL(
#include <metal_stdlib>
using namespace metal;

kernel void diag_store(const device uint64_t* addrs [[buffer(0)]],
                       constant uint64_t& baseValue [[buffer(1)]],
                       constant uint32_t& count [[buffer(2)]],
                       uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    uint64_t a = addrs[tid];
    if ((a & 7ull) != 0) return;
    volatile device uint64_t* p = (volatile device uint64_t*)(uintptr_t)a;
    *p = baseValue + (uint64_t)tid;
}

kernel void diag_load(const device uint64_t* addrs [[buffer(0)]],
                      constant uint32_t& count [[buffer(1)]],
                      device uint64_t* outVals [[buffer(2)]],
                      uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    uint64_t a = addrs[tid];
    if ((a & 7ull) != 0) return;
    volatile device uint64_t* p = (volatile device uint64_t*)(uintptr_t)a;
    outVals[tid] = *p;
}
)MSL";

static uint64_t NowNs() {
    return mach_absolute_time(); // ticks; convert via info below
}
static double TicksToNs(uint64_t dt) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (double)dt * (double)tb.numer / (double)tb.denom;
}

extern "C" NSString* UATRunUnmapDiag(uint32_t mode, uint32_t trials, uint32_t victimBytes, uint32_t mmapBlocks) {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:kDiagShader options:nil error:&err];
    if (!lib) return [NSString stringWithFormat:@"DIAG_ERR lib %@", err];
    id<MTLComputePipelineState> pStore = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"diag_store"] error:&err];
    id<MTLComputePipelineState> pLoad = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"diag_load"] error:&err];
    if (!pStore || !pLoad) return [NSString stringWithFormat:@"DIAG_ERR pso %@", err];

    uint32_t pages = victimBytes / 16384;
    id<MTLBuffer> addrBuf = [dev newBufferWithLength:(pages * 8) options:MTLResourceStorageModeShared];
    id<MTLBuffer> outBuf = [dev newBufferWithLength:(pages * 8) options:MTLResourceStorageModeShared];
    id<MTLCommandQueue> q = [dev newCommandQueue];

    auto runKernel = [&](bool isStore, const std::vector<uint64_t>& vas, uint64_t base, id<MTLBuffer> warmMap) -> int {
        memcpy(addrBuf.contents, vas.data(), pages * 8);
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        uint32_t cnt = pages;
        if (isStore) {
            [enc setComputePipelineState:pStore];
            [enc setBuffer:addrBuf offset:0 atIndex:0];
            [enc setBytes:&base length:8 atIndex:1];
            [enc setBytes:&cnt length:4 atIndex:2];
        } else {
            [enc setComputePipelineState:pLoad];
            [enc setBuffer:addrBuf offset:0 atIndex:0];
            [enc setBytes:&cnt length:4 atIndex:1];
            [enc setBuffer:outBuf offset:0 atIndex:2];
        }
        if (warmMap) [enc useResource:warmMap usage:(isStore ? MTLResourceUsageWrite : MTLResourceUsageRead)];
        [enc dispatchThreads:MTLSizeMake(pages, 1, 1) threadsPerThreadgroup:MTLSizeMake(pages, 1, 1)];
        [enc endEncoding];
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [cb addCompletedHandler:^(id<MTLCommandBuffer> b) { (void)b; dispatch_semaphore_signal(sem); }];
        [cb commit];
        long w = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 300 * 1000000LL));
        if (w != 0) return -1;
        return (cb.status == MTLCommandBufferStatusCompleted) ? 1 : 0;
    };

    uint32_t okCnt = 0, stillWarm = 0, zeroReads = 0, otherReads = 0, releaseDeferred = 0;
    uint32_t warmFail = 0, gpuFault = 0, timeout = 0;
    uint32_t mmapMagicHits = 0, mmapOtherClobber = 0, trialsWithMmapHit = 0;
    double sumReleaseUs = 0, sumMmapUs = 0;
    uint64_t firstOtherSample[4] = {0,0,0,0};
    uint64_t firstVA = 0;

    for (uint32_t t = 0; t < trials; ++t) {
        std::vector<uint64_t> vas(pages, 0);
        const uint64_t warmBase = 0xABCD000000000000ULL | ((uint64_t)(t & 0xFFFF) << 16);
        __weak id<MTLBuffer> weakV = nil;
        id<MTLBuffer> keepAlive = nil;
        uint64_t relUs = 0;
        {
            @autoreleasepool {
                id<MTLBuffer> v = [dev newBufferWithLength:victimBytes options:MTLResourceStorageModeShared];
                for (uint32_t i = 0; i < pages; ++i) vas[i] = v.gpuAddress + (uint64_t)i * 16384;
                weakV = v;
                int wst = runKernel(true, vas, warmBase, v);
                if (wst != 1) { warmFail++; }
                // verify CPU side
                volatile uint64_t* cp = (volatile uint64_t*)v.contents;
                for (uint32_t i = 0; i < pages; ++i) {
                    if (cp[i * 2048] != (warmBase + i)) warmFail++;
                }
                if (mode == 0) {
                    keepAlive = v;
                }
                uint64_t r0 = NowNs();
                v = nil;
                uint64_t r1 = NowNs();
                relUs = TicksToNs(r1 - r0) / 1000.0;
            }
        }
        if (mode == 0 && keepAlive != nil) weakV = nil; // expected still alive for control
        if (weakV != nil) releaseDeferred++;
        sumReleaseUs += relUs;
        if (firstVA == 0) firstVA = vas[0];

        if (mode == 0) {
            // buf still alive: run a fresh load WITHOUT warmMap (unbound raw load)
            int lst = runKernel(false, vas, 0, nil);
            if (lst == 1) {
                uint64_t* o = (uint64_t*)outBuf.contents;
                for (uint32_t i = 0; i < pages; ++i) if (o[i] == warmBase + i) okCnt++;
            }
        } else if (mode == 1) {
            // zero reclaim, immediate raw load from old V_i
            int lst = runKernel(false, vas, 0, nil);
            if (lst == -1) timeout++;
            else if (lst == 0) gpuFault++;
            else {
                uint64_t* o = (uint64_t*)outBuf.contents;
                for (uint32_t i = 0; i < pages; ++i) {
                    uint64_t val = o[i];
                    if (val == warmBase + i) stillWarm++;
                    else if (val == 0) zeroReads++;
                    else {
                        otherReads++;
                        if (firstOtherSample[0] == 0) { firstOtherSample[0]=val; firstOtherSample[1]=t; firstOtherSample[2]=i; firstOtherSample[3]=val; }
                    }
                }
            }
        } else {
            // mmap anonymous CPU pages reclaim (no GPU VA changes, no GMMU TLB disturbance)
            std::vector<void*> maps(mmapBlocks, nullptr);
            uint64_t m0 = NowNs();
            for (uint32_t j = 0; j < mmapBlocks; ++j) {
                void* p = mmap(NULL, victimBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                maps[j] = p;
                if (p != MAP_FAILED) {
                    volatile uint64_t* mp = (volatile uint64_t*)p;
                    for (uint32_t i = 0; i < pages; ++i) {
                        mp[i * 2048] = 0xCAFE000000000000ULL | ((uint64_t)j << 16) | i;
                    }
                }
            }
            uint64_t m1 = NowNs();
            sumMmapUs += TicksToNs(m1 - m0) / 1000.0;

            const uint64_t magicBase = 0x57AA000000000000ULL | ((uint64_t)(t & 0xFFFF) << 16);
            int sst = runKernel(true, vas, magicBase, nil);
            int lst = runKernel(false, vas, 0, nil);
            (void)lst;
            if (sst == -1) timeout++;
            else if (sst == 0) gpuFault++;

            bool anyHitThis = false;
            for (uint32_t j = 0; j < mmapBlocks; ++j) {
                if (maps[j] != MAP_FAILED) {
                    volatile uint64_t* mp = (volatile uint64_t*)maps[j];
                    for (uint32_t i = 0; i < pages; ++i) {
                        uint64_t got = mp[i * 2048];
                        uint64_t expectCanary = 0xCAFE000000000000ULL | ((uint64_t)j << 16) | i;
                        if (got == expectCanary) continue;
                        if ((got & 0xFFFF000000000000ULL) == 0x57AA000000000000ULL) {
                            mmapMagicHits++; anyHitThis = true;
                        } else {
                            mmapOtherClobber++;
                        }
                    }
                    munmap(maps[j], victimBytes);
                }
            }
            if (anyHitThis) trialsWithMmapHit++;
        }
    }

    return [NSString stringWithFormat:
        @"DIAG mode=%u trials=%u warmFail=%u relDef=%u | m0_okSlots=%u/%u | m1 stillWarmSlots=%u zeroSlots=%u otherSlots=%u sample0x%llx(t%u,i%u) | "
         "m2 mmapMagicHits=%u (trials=%u) mmapOtherClobber=%u | gpuFault=%u timeout=%u | avgReleaseUs=%.1f avgMmapUs=%.1f firstVA=0x%llx",
        mode, trials, warmFail, releaseDeferred,
        okCnt, mode==0 ? trials*pages : 0,
        stillWarm, zeroReads, otherReads, firstOtherSample[0], (uint32_t)firstOtherSample[1], (uint32_t)firstOtherSample[2],
        mmapMagicHits, trialsWithMmapHit, mmapOtherClobber, gpuFault, timeout,
        trials ? sumReleaseUs/trials : 0, trials ? sumMmapUs/trials : 0, firstVA];
}
