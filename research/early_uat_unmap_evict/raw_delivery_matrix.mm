#import <Metal/Metal.h>
#import <Foundation/Foundation.h>

static NSString* src = @R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void rm_store(const device uint64_t* addrs [[buffer(0)]],
                     constant uint32_t& val [[buffer(1)]],
                     uint tid [[thread_position_in_grid]]) {
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, val + tid, memory_order_relaxed);
}
)MSL";

static NSString* RunMatrix(void) {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    if (!lib) return [NSString stringWithFormat:@"LIBERR %@", err];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"rm_store"] error:&err];
    id<MTLCommandQueue> qWarm = [dev newCommandQueue];
    id<MTLCommandQueue> qOther = [dev newCommandQueue];

    MTLResidencySetDescriptor* rd = [MTLResidencySetDescriptor new];
    rd.initialCapacity = 4;
    id<MTLResidencySet> rsEmpty = [dev newResidencySetWithDescriptor:rd error:nil];
    [rsEmpty commit];

    NSMutableString* out = [NSMutableString string];
    for (int bIdx = 0; bIdx < 2; bIdx++) {
        id<MTLBuffer> b = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
        uint64_t va = b.gpuAddress;
        MTLResidencySetDescriptor* rd2 = [MTLResidencySetDescriptor new]; rd2.initialCapacity = 1;
        id<MTLResidencySet> rsB = [dev newResidencySetWithDescriptor:rd2 error:nil];
        [rsB addAllocation:b]; [rsB commit];

        // 0: warm qWarm via useResource + raw store
        id<MTLBuffer> ab = [dev newBufferWithLength:32 options:MTLResourceStorageModeShared];
        uint64_t* ap = (uint64_t*)ab.contents;
        for (int i=0;i<4;i++) ap[i] = va + i*16384;

        int modes[5] = {0,1,2,3,4}; // 0=none, 1=useResource(b), 2=rsB, 3=rsEmpty, 4=none on qOther
        const char* names[5] = {"qWarm_none","qWarm_useRes","qWarm_rsB","qWarm_rsEmpty","qOther_none"};
        for (int m = 0; m < 5; m++) {
            volatile uint32_t* cp = (volatile uint32_t*)b.contents;
            uint32_t canary = 0xEEEE0000u + m;
            for (int i=0;i<4;i++) cp[i*4096] = canary;
            // sync canary into GPU via a dummy bound touch on qWarm? For clean check, write canary via GPU rm_store first
            // Instead: just run test store with val = 0x10000000*m and check if b changed from canary.
            // Note CPU write may be in CPU cache; read back b.contents right after test CB to check GPU store effect.

            id<MTLCommandQueue> q = (m == 4) ? qOther : qWarm;
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            uint32_t val = 0x10000000u * (m+1);
            [e setComputePipelineState:pso];
            [e setBuffer:ab offset:0 atIndex:0];
            [e setBytes:&val length:4 atIndex:1];
            if (m == 1) [e useResource:b usage:MTLResourceUsageWrite];
            [e dispatchThreads:MTLSizeMake(4,1,1) threadsPerThreadgroup:MTLSizeMake(4,1,1)];
            [e endEncoding];
            if (m == 2) [cb useResidencySet:rsB];
            if (m == 3) [cb useResidencySet:rsEmpty];
            [cb commit];
            [cb waitUntilCompleted];

            // Read b back on qWarm via a BOUND kernel load to avoid CPU stale cache ambiguity? CPU .contents should be fine on UMA.
            int changedSlots = 0;
            for (int i=0;i<4;i++) if (cp[i*4096] == val + (uint32_t)i) changedSlots++;
            [out appendFormat:@"[%s] status=%ld changed=%d/4 sample=0x%x expected=0x%x\n",
                names[m], (long)cb.status, changedSlots, cp[0], val];
        }
        b = nil;
    }
    return out;
}

#ifndef NO_MAIN
int main() { @autoreleasepool { printf("%s", RunMatrix().UTF8String); } return 0; }
#endif
