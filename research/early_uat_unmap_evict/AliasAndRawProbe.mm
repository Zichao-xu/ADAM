#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>
#include <cstring>
#include <cstdio>

static NSString* const kARShader = @R"MSL(
#include <metal_stdlib>
using namespace metal;

kernel void ar_store(const device uint64_t* addrs [[buffer(0)]],
                     constant uint32_t& baseValue [[buffer(1)]],
                     constant uint32_t& count [[buffer(2)]],
                     uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
}

kernel void ar_probe_rw(const device uint64_t* addrs [[buffer(0)]],
                        constant uint32_t& baseValue [[buffer(1)]],
                        constant uint32_t& count [[buffer(2)]],
                        device uint32_t* outVals [[buffer(3)]],
                        uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
    outVals[tid] = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
}

kernel void ar_read(const device uint64_t* addrs [[buffer(0)]],
                    constant uint32_t& count [[buffer(2)]],
                    device uint32_t* outVals [[buffer(3)]],
                    uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    outVals[tid] = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
}
)MSL";

namespace {
struct Runner {
    id<MTLDevice> dev;
    id<MTLComputePipelineState> pStore, pRW, pRead;
    id<MTLBuffer> ab, outB, dummy;
    id<MTLResidencySet> rsDummy;
    id<MTLCommandQueue> q;

    bool init(uint32_t pages) {
        dev = MTLCreateSystemDefaultDevice();
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kARShader options:nil error:&err];
        if (!lib) { NSLog(@"AR_MSL_ERR %@", err); return false; }
        pStore = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"ar_store"] error:&err];
        pRW = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"ar_probe_rw"] error:&err];
        pRead = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"ar_read"] error:&err];
        if (!pStore || !pRW || !pRead) { NSLog(@"AR_PSO_ERR %@", err); return false; }
        ab = [dev newBufferWithLength:pages*8 options:MTLResourceStorageModeShared];
        outB = [dev newBufferWithLength:pages*4 options:MTLResourceStorageModeShared];
        dummy = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
        MTLResidencySetDescriptor* rd = [MTLResidencySetDescriptor new]; rd.initialCapacity = 1;
        rsDummy = [dev newResidencySetWithDescriptor:rd error:nil];
        [rsDummy addAllocation:dummy]; [rsDummy commit];
        q = [dev newCommandQueue];
        return q != nil;
    }

    int runStore(const std::vector<uint64_t>& vas, uint32_t base, id<MTLBuffer> declaredBuf) {
        uint32_t n = (uint32_t)vas.size();
        memcpy(ab.contents, vas.data(), n*8);
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
        [e setComputePipelineState:pStore];
        [e setBuffer:ab offset:0 atIndex:0];
        [e setBytes:&base length:4 atIndex:1];
        [e setBytes:&n length:4 atIndex:2];
        if (declaredBuf) [e useResource:declaredBuf usage:MTLResourceUsageWrite];
        [e dispatchThreads:MTLSizeMake(n,1,1) threadsPerThreadgroup:MTLSizeMake(n > 64 ? 64 : n,1,1)];
        [e endEncoding];
        if (!declaredBuf) [cb useResidencySet:rsDummy];
        [cb commit];
        [cb waitUntilCompleted];
        return cb.status == MTLCommandBufferStatusCompleted ? 1 : 0;
    }

    int runRead(const std::vector<uint64_t>& vas, uint32_t* outVals) {
        uint32_t n = (uint32_t)vas.size();
        memcpy(ab.contents, vas.data(), n*8);
        memset(outB.contents, 0xFF, n*4);
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
        [e setComputePipelineState:pRead];
        [e setBuffer:ab offset:0 atIndex:0];
        [e setBytes:&n length:4 atIndex:2];
        [e setBuffer:outB offset:0 atIndex:3];
        [e dispatchThreads:MTLSizeMake(n,1,1) threadsPerThreadgroup:MTLSizeMake(n > 64 ? 64 : n,1,1)];
        [e endEncoding];
        [cb useResidencySet:rsDummy];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status == MTLCommandBufferStatusCompleted) {
            memcpy(outVals, outB.contents, n*4);
            return 1;
        }
        return 0;
    }

    int runRW(const std::vector<uint64_t>& vas, uint32_t base, uint32_t* outVals) {
        uint32_t n = (uint32_t)vas.size();
        if (!n) return 1;
        memcpy(ab.contents, vas.data(), n*8);
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
        [e setComputePipelineState:pRW];
        [e setBuffer:ab offset:0 atIndex:0];
        [e setBytes:&base length:4 atIndex:1];
        [e setBytes:&n length:4 atIndex:2];
        [e setBuffer:outB offset:0 atIndex:3];
        [e dispatchThreads:MTLSizeMake(n,1,1) threadsPerThreadgroup:MTLSizeMake(n > 64 ? 64 : n,1,1)];
        [e endEncoding];
        [cb useResidencySet:rsDummy];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status == MTLCommandBufferStatusCompleted) {
            memcpy(outVals, outB.contents, n*4);
            return 1;
        }
        return 0;
    }
};
}


// useHeap: 0 plain MTLBuffer, 1 MTLHeap placement
// purgeMode: 0 none, 1 Volatile, 2 Empty on buf (and heap if useHeap)
// writeMode: 0 read-only, 1 guarded write ONLY to slots proven to read a live mmap canary
extern "C" NSString* UATRunLargeReleaseProbe(uint32_t useHeap, uint32_t purgeMode, uint32_t writeMode,
                                              uint32_t trials, uint32_t size,
                                              uint32_t mmapCount, uint32_t mmapBlockBytes) {
    @autoreleasepool {
        uint32_t pages = size / 16384;
        uint32_t mpPages = mmapBlockBytes / 16384;
        Runner r;
        if (!r.init(pages)) return @"LARGEREL_INIT_FAIL";
        uint32_t tg = pages > 64 ? 64 : pages;

        uint32_t warmOK = 0, preReadOK = 0, relGone = 0, relGoneImm = 0;
        uint32_t readOK = 0, readFault = 0, outWarm = 0, outCanary = 0, outZero = 0, outOther = 0;
        uint32_t trialsWithCanary = 0, gwQualPages = 0, gwCBOK = 0, mmapHitPages = 0, afterFaultWarmOK = 0;
        uint32_t firstFaultTrial = UINT32_MAX, firstCanaryTrial = UINT32_MAX;
        uint64_t firstOldVA = 0;
        int hadFault = 0;

        for (uint32_t t = 0; t < trials; ++t) {
            uint32_t warmBase = 0x10000000u + t * 0x10000u;
            uint32_t magicBase = 0x70000000u + t * 0x10000u;
            uint64_t V0 = 0;
            __weak id<MTLBuffer> wb = nil;
            __weak id<MTLHeap> wh = nil;
            {
                @autoreleasepool {
                    {
                        if (useHeap == 0) {
                            id<MTLBuffer> b = [r.dev newBufferWithLength:size options:MTLResourceStorageModeShared];
                            if (!b) { NSLog(@"alloc fail size=%u", size); continue; }
                            wb = b;
                            V0 = b.gpuAddress;
                            std::vector<uint64_t> vas(pages);
                            for (uint32_t i = 0; i < pages; ++i) vas[i] = V0 + (uint64_t)i*16384;
                            if (r.runStore(vas, warmBase, b)) {
                                volatile uint32_t* cp = (volatile uint32_t*)b.contents;
                                BOOL ok = YES;
                                for (uint32_t i = 0; i < pages; ++i) if (cp[i*4096] != warmBase + i) ok = NO;
                                if (ok) { warmOK++; if (hadFault) afterFaultWarmOK++; }
                            }
                            std::vector<uint32_t> pre(pages, 0);
                            if (r.runRead(vas, pre.data())) {
                                BOOL ok = YES;
                                for (uint32_t i = 0; i < pages; ++i) if (pre[i] != warmBase + i) ok = NO;
                                if (ok) preReadOK++;
                            }
                            if (purgeMode == 1) [b setPurgeableState:MTLPurgeableStateVolatile];
                            else if (purgeMode == 2) [b setPurgeableState:MTLPurgeableStateEmpty];
                            b = nil;
                        } else {
                            MTLHeapDescriptor* hd = [MTLHeapDescriptor new];
                            hd.size = size;
                            hd.type = MTLHeapTypePlacement;
                            hd.storageMode = MTLStorageModeShared;
                            id<MTLHeap> h = [r.dev newHeapWithDescriptor:hd];
                            if (!h) continue;
                            wh = h;
                            {
                                id<MTLBuffer> b = [h newBufferWithLength:size options:hd.resourceOptions offset:0];
                                if (b) {
                                    V0 = b.gpuAddress;
                                    std::vector<uint64_t> vas(pages);
                                    for (uint32_t i = 0; i < pages; ++i) vas[i] = V0 + (uint64_t)i*16384;
                                    if (r.runStore(vas, warmBase, b)) {
                                        volatile uint32_t* cp = (volatile uint32_t*)b.contents;
                                        BOOL ok = YES;
                                        for (uint32_t i = 0; i < pages; ++i) if (cp[i*4096] != warmBase + i) ok = NO;
                                        if (ok) warmOK++;
                                    }
                                    std::vector<uint32_t> pre(pages, 0);
                                    if (r.runRead(vas, pre.data())) {
                                        BOOL ok = YES;
                                        for (uint32_t i = 0; i < pages; ++i) if (pre[i] != warmBase + i) ok = NO;
                                        if (ok) preReadOK++;
                                    }
                                    if (purgeMode == 1) [b setPurgeableState:MTLPurgeableStateVolatile];
                                    else if (purgeMode == 2) [b setPurgeableState:MTLPurgeableStateEmpty];
                                }
                            }
                            if (purgeMode == 2) [h setPurgeableState:MTLPurgeableStateEmpty];
                            h = nil;
                        }
                    }
                }
                BOOL goneImm = (useHeap == 0) ? (wb == nil) : (wh == nil);
                if (goneImm) relGoneImm++;
                for (int w = 0; w < 200; ++w) {
                    BOOL g = (useHeap == 0) ? (wb == nil) : (wh == nil);
                    if (g) break;
                    usleep(100);
                }
                BOOL goneFinal = (useHeap == 0) ? (wb == nil) : (wh == nil);
                if (goneFinal) relGone++;
            }

            std::vector<void*> maps(mmapCount, MAP_FAILED);
            for (uint32_t j = 0; j < mmapCount; ++j) {
                void* mp = mmap(NULL, mmapBlockBytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                maps[j] = mp;
                if (mp != MAP_FAILED) {
                    volatile uint32_t* p = (volatile uint32_t*)mp;
                    for (uint32_t i = 0; i < mpPages; ++i) {
                        p[i*4096] = 0x30000000u | ((j & 0xFFFu) << 12) | (i & 0xFFFu);
                    }
                }
            }

            std::vector<uint64_t> vas(pages);
            for (uint32_t i = 0; i < pages; ++i) vas[i] = V0 + (uint64_t)i*16384;
            std::vector<uint32_t> vals(pages, 0);
            bool trialCanary = false;
            std::vector<bool> matched(pages, false);
            if (r.runRead(vas, vals.data())) {
                readOK++;
                for (uint32_t i = 0; i < pages; ++i) {
                    uint32_t v = vals[i];
                    if (v == warmBase + i) { outWarm++; continue; }
                    if (v == 0) { outZero++; continue; }
                    if ((v & 0xF0000000u) == 0x30000000u) {
                        uint32_t j = (v >> 12) & 0xFFFu;
                        uint32_t idx = v & 0xFFFu;
                        if (j < mmapCount && idx < mpPages && maps[j] != MAP_FAILED) {
                            volatile uint32_t* mp = (volatile uint32_t*)maps[j];
                            if (mp[idx*4096] == v) {
                                outCanary++; matched[i] = true; trialCanary = true;
                                if (firstCanaryTrial == UINT32_MAX) { firstCanaryTrial = t; firstOldVA = vas[i]; }
                                continue;
                            }
                        }
                    }
                    outOther++;
                }
            } else {
                readFault++;
                if (firstFaultTrial == UINT32_MAX) firstFaultTrial = t;
                hadFault = 1;
            }
            if (trialCanary) trialsWithCanary++;

            if (writeMode == 1 && trialCanary) {
                std::vector<uint64_t> qvas;
                for (uint32_t i = 0; i < pages; ++i) if (matched[i]) qvas.push_back(vas[i]);
                gwQualPages += (uint32_t)qvas.size();
                if (!qvas.empty()) {
                    std::vector<uint32_t> wout(qvas.size(), 0);
                    if (r.runRW(qvas, magicBase, wout.data())) {
                        gwCBOK++;
                        for (uint32_t j = 0; j < mmapCount; ++j) {
                            if (maps[j] == MAP_FAILED) continue;
                            volatile uint32_t* mp = (volatile uint32_t*)maps[j];
                            for (uint32_t i = 0; i < mpPages; ++i) {
                                uint32_t got = mp[i*4096];
                                if (got >= magicBase && got < magicBase + qvas.size()) mmapHitPages++;
                            }
                        }
                    }
                }
            }

            for (uint32_t j = 0; j < mmapCount; ++j) if (maps[j] != MAP_FAILED) munmap(maps[j], mmapBlockBytes);
            (void)tg;
        }

        return [NSString stringWithFormat:
            @"LARGEREL heap=%u purge=%u wMode=%u sizeMB=%u mCnt=%u mBlkKB=%u trials=%u | warmOK=%u preReadOK=%u relGoneImm=%u relGone20ms=%u | "
             "readOK=%u readFault=%u firstFaultT=%u afterFaultWarm=%u | outWarm=%u outCanary=%u outZero=%u outOther=%u tCanary=%u | "
             "gwQual=%u gwCBOK=%u mmapHitPages=%u | firstCanary=(t%u va0x%llx)",
            useHeap, purgeMode, writeMode, size/1048576, mmapCount, mmapBlockBytes/1024, trials, warmOK, preReadOK, relGoneImm, relGone,
            readOK, readFault, firstFaultTrial, afterFaultWarmOK,
            outWarm, outCanary, outZero, outOther, trialsWithCanary,
            gwQualPages, gwCBOK, mmapHitPages, firstCanaryTrial, firstOldVA];
    }
}

static NSString* HexDump(const uint8_t* p, size_t n) {
    NSMutableString* s = [NSMutableString string];
    for (size_t i = 0; i < n; i += 8) {
        uint64_t v = 0;
        memcpy(&v, p + i, (i + 8 <= n) ? 8 : (n - i));
        [s appendFormat:@"%02zx:%llx ", i, (unsigned long long)v];
    }
    return s;
}

extern "C" NSString* UATRunRawSelectorProbe(void) {
    @autoreleasepool {
        NSMutableString* out = [NSMutableString string];
        io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
        if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAccelerator"));
        if (!svc) return @"RAW no AGX service";
        io_connect_t conn = IO_OBJECT_NULL;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
        [out appendFormat:@"open kr=0x%x conn=0x%x\n", kr, conn];
        if (kr != KERN_SUCCESS) { IOObjectRelease(svc); return out; }

        const size_t roSizes[4] = {536, 8, 32, 16};
        for (uint32_t sel = 2; sel <= 5; ++sel) {
            uint8_t buf[536] = {0}; size_t sz = roSizes[sel-2];
            kr = IOConnectCallStructMethod(conn, sel, NULL, 0, buf, &sz);
            [out appendFormat:@"sel%u kr=0x%x sz=%zu %@\n", sel, kr, sz, HexDump(buf, sz > 32 ? 32 : sz)];
        }

        for (int iter = 0; iter < 3; ++iter) {
            uint8_t in[88] = {0}, stOut[256] = {0};
            uint32_t type = (iter == 2) ? 0x40 : 0;
            memcpy(in, &type, 4);
            uint64_t len = (iter == 2) ? (1024*1024) : 65536;
            memcpy(in + 0x48, &len, 8);
            uint32_t cm = 1;
            memcpy(in + 0x30, &cm, 4);
            size_t outSz = sizeof(stOut);
            kr = IOConnectCallStructMethod(conn, 8, in, sizeof(in), stOut, &outSz);
            uint32_t rid24 = 0, rid0 = 0;
            memcpy(&rid24, stOut + 0x24, 4);
            memcpy(&rid0, stOut, 4);
            uint32_t rid = rid24 ? rid24 : rid0;
            [out appendFormat:@"sel8 type=0x%x len=%llu kr=0x%x outSz=%zu rid=0x%x %@\n",
                type, (unsigned long long)len, kr, outSz, rid, HexDump(stOut, outSz > 96 ? 96 : outSz)];

            if (kr == KERN_SUCCESS && rid) {
                // sel 26 purgeable state: sIn=1, stIn=12, sOut=1 (scalar output!)
                uint64_t inSc[1] = {rid};
                uint32_t states[3] = {2, 1, 3};
                for (int s = 0; s < 3; ++s) {
                    uint32_t stIn[3] = {states[s], 0, 0};
                    uint64_t outSc[1] = {99};
                    uint32_t outScCnt = 1;
                    kern_return_t kr26 = IOConnectCallMethod(conn, 26, inSc, 1, stIn, 12, outSc, &outScCnt, NULL, NULL);
                    [out appendFormat:@"  sel26 state=%u kr=0x%x outSc=%llu cnt=%u\n", states[s], kr26, (unsigned long long)outSc[0], outScCnt];
                }
                kern_return_t kr9 = IOConnectCallScalarMethod(conn, 9, inSc, 1, NULL, NULL);
                kern_return_t kr9b = IOConnectCallScalarMethod(conn, 9, inSc, 1, NULL, NULL);
                [out appendFormat:@"  sel9 kr=0x%x secondDel kr=0x%x\n", kr9, kr9b];
            }
        }
        IOServiceClose(conn);
        IOObjectRelease(svc);
        return out;
    }
}
