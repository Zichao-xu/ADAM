#include <vector>
extern "C" NSString* RunRSPTest(uint32_t victimBytes, uint32_t trials);
#import <Metal/Metal.h>
#import <Foundation/Foundation.h>

static NSString* src = @R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void rp_store(const device uint64_t* addrs [[buffer(0)]],
                     constant uint32_t& val [[buffer(1)]],
                     uint tid [[thread_position_in_grid]]) {
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, val + tid, memory_order_relaxed);
}
)MSL";

NSString* RunRSPTest(uint32_t victimBytes, uint32_t trials) {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"rp_store"] error:&err];
    uint32_t pages = victimBytes / 16384;
    id<MTLBuffer> ab = [dev newBufferWithLength:pages*8 options:MTLResourceStorageModeShared];

    // Dummy buffer attached via residency set to make probe CB fully initialized in process address space
    id<MTLBuffer> dummy = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
    MTLResidencySetDescriptor* rd = [MTLResidencySetDescriptor new]; rd.initialCapacity = 1;
    id<MTLResidencySet> rsDummy = [dev newResidencySetWithDescriptor:rd error:nil];
    [rsDummy addAllocation:dummy]; [rsDummy commit];

    id<MTLCommandQueue> q = [dev newCommandQueue];

    auto runStore = ^(uint32_t val, id<MTLBuffer> warmMap, BOOL useRS) -> BOOL {
        uint32_t* ap = (uint32_t*)ab.contents; (void)ap;
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
        [e setComputePipelineState:pso];
        [e setBuffer:ab offset:0 atIndex:0];
        [e setBytes:&val length:4 atIndex:1];
        if (warmMap) [e useResource:warmMap usage:MTLResourceUsageWrite];
        [e dispatchThreads:MTLSizeMake(pages,1,1) threadsPerThreadgroup:MTLSizeMake(pages,1,1)];
        [e endEncoding];
        if (useRS) [cb useResidencySet:rsDummy];
        [cb commit]; [cb waitUntilCompleted];
        return cb.status == MTLCommandBufferStatusCompleted;
    };

    uint32_t warmOK = 0, ctrlRSOK = 0, ctrlNoneOK = 0, postRelStillMapped = 0;
    for (uint32_t t = 0; t < trials; ++t) {
        std::vector<uint64_t> vas(pages);
        uint32_t wv = 0x10000000u + t;
        uint32_t cv = 0x20000000u + t;
        {
            @autoreleasepool {
                id<MTLBuffer> v = [dev newBufferWithLength:victimBytes options:MTLResourceStorageModeShared];
                for (uint32_t i=0;i<pages;++i) vas[i] = v.gpuAddress + i*16384;
                memcpy(ab.contents, vas.data(), pages*8);
                volatile uint32_t* cp = (volatile uint32_t*)v.contents;

                runStore(wv, v, NO); // warm with useResource
                BOOL wok = YES; for (uint32_t i=0;i<pages;++i) if (cp[i*4096] != wv+i) wok = NO;
                if (wok) warmOK++;

                runStore(cv, nil, YES); // probe-style CB with rsDummy ONLY (no v declared)
                BOOL cok = YES; for (uint32_t i=0;i<pages;++i) if (cp[i*4096] != cv+i) cok = NO;
                if (cok) ctrlRSOK++;

                // restore wv via CPU for next sub-check? run wv again via useResource for clean post-release check
                runStore(wv, v, NO);
                v = nil;
            }
        }
        // victim released: run rsDummy store (magic) and check a new same-VA b2? For now check postRel via load later
        uint32_t mv = 0x30000000u + t;
        runStore(mv, nil, YES);
        (void)postRelStillMapped;
    }
    return [NSString stringWithFormat:@"RSCTL size=%u trials=%u | warm(useRes)OK=%u | preRelease_rsDummyOnlyOK=%u | relDone=1",
        victimBytes, trials, warmOK, ctrlRSOK];
}
