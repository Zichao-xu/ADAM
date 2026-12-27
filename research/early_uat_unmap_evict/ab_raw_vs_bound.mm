#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
#include <unistd.h>

static NSString* src = @R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void ab_test(const device uint64_t* addrs [[buffer(0)]],
                    device uint32_t* outVals [[buffer(1)]],
                    device const uint32_t* boundBuf [[buffer(2)]],
                    uint tid [[thread_position_in_grid]]) {
    if (tid >= 4) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    uint32_t raw = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
    uint32_t bnd = atomic_fetch_add_explicit((device atomic_uint*)(uintptr_t)&boundBuf[tid*4096], (uint)0, memory_order_relaxed);
    outVals[tid*2] = raw;
    outVals[tid*2+1] = bnd;
}
)MSL";

static void doTest(id<MTLDevice> dev, id<MTLComputePipelineState> pso, const char* label, uint32_t delayUs) {
    @autoreleasepool {
        id<MTLCommandQueue> q = [dev newCommandQueue];
        id<MTLBuffer> addrB = [dev newBufferWithLength:64 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outB = [dev newBufferWithLength:64 options:MTLResourceStorageModeShared];
        uint64_t V = 0;
        uint32_t warm = 0xA1000000u;
        {
            @autoreleasepool {
                id<MTLBuffer> v = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
                V = v.gpuAddress;
                volatile uint32_t* p = (volatile uint32_t*)v.contents;
                for (int i=0;i<4;i++) p[i*4096] = warm + i;
                // proper useResource mapping + sync
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                uint64_t* ab = (uint64_t*)addrB.contents; for(int i=0;i<4;i++) ab[i]=V+i*16384;
                [e setComputePipelineState:pso];
                [e setBuffer:addrB offset:0 atIndex:0];
                [e setBuffer:outB offset:0 atIndex:1];
                [e setBuffer:v offset:0 atIndex:2];
                [e useResource:v usage:MTLResourceUsageRead];
                [e dispatchThreads:MTLSizeMake(4,1,1) threadsPerThreadgroup:MTLSizeMake(4,1,1)];
                [e endEncoding]; [cb commit]; [cb waitUntilCompleted];
                v = nil;
            }
        }
        if (delayUs) usleep(delayUs);
        id<MTLBuffer> b2 = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
        volatile uint32_t* bp = (volatile uint32_t*)b2.contents;
        uint32_t b2v = 0xB2220000u;
        for (int i=0;i<4;i++) bp[i*4096] = b2v + i;

        uint64_t* ab = (uint64_t*)addrB.contents; for(int i=0;i<4;i++) ab[i]=V+i*16384;
        uint32_t* ob = (uint32_t*)outB.contents;

        // Q1: same queue, b2 bound to index 2
        memset(ob, 0, 32);
        id<MTLCommandBuffer> cb1 = [q commandBuffer];
        id<MTLComputeCommandEncoder> e1 = [cb1 computeCommandEncoder];
        [e1 setComputePipelineState:pso];
        [e1 setBuffer:addrB offset:0 atIndex:0];
        [e1 setBuffer:outB offset:0 atIndex:1];
        [e1 setBuffer:b2 offset:0 atIndex:2];
        [e1 dispatchThreads:MTLSizeMake(4,1,1) threadsPerThreadgroup:MTLSizeMake(4,1,1)];
        [e1 endEncoding]; [cb1 commit]; [cb1 waitUntilCompleted];

        // Q2: brand-new queue, b2 bound to index 2
        id<MTLCommandQueue> q2 = [dev newCommandQueue];
        memset(ob+4, 0, 0); uint32_t obCopy[8]; memcpy(obCopy, ob, 32);
        memset(ob, 0, 32);
        id<MTLCommandBuffer> cb2 = [q2 commandBuffer];
        id<MTLComputeCommandEncoder> e2 = [cb2 computeCommandEncoder];
        [e2 setComputePipelineState:pso];
        [e2 setBuffer:addrB offset:0 atIndex:0];
        [e2 setBuffer:outB offset:0 atIndex:1];
        [e2 setBuffer:b2 offset:0 atIndex:2];
        [e2 dispatchThreads:MTLSizeMake(4,1,1) threadsPerThreadgroup:MTLSizeMake(4,1,1)];
        [e2 endEncoding]; [cb2 commit]; [cb2 waitUntilCompleted];

        printf("[%s delay=%u] V=0x%llx b2VA=0x%llx (eq=%d)\n", label, delayUs, V, (unsigned long long)b2.gpuAddress, b2.gpuAddress==V);
        printf("  Q_same: raw=%x,%x,%x,%x  bound=%x,%x,%x,%x\n", obCopy[0],obCopy[2],obCopy[4],obCopy[6], obCopy[1],obCopy[3],obCopy[5],obCopy[7]);
        printf("  Q_fresh: raw=%x,%x,%x,%x  bound=%x,%x,%x,%x\n", ob[0],ob[2],ob[4],ob[6], ob[1],ob[3],ob[5],ob[7]);
    }
}

int main() { @autoreleasepool {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    if (!lib) { NSLog(@"err %@", err); return 1; }
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"ab_test"] error:&err];
    doTest(dev, pso, "test1", 0);
    doTest(dev, pso, "test2", 0);
    doTest(dev, pso, "test3", 500);
    return 0;
} }
