#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <vector>
#include <cstring>

static NSString* const kVOShader = @R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void vo_store(const device uint64_t* addrs [[buffer(0)]],
                     constant uint32_t& baseValue [[buffer(1)]],
                     constant uint32_t& count [[buffer(2)]],
                     uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
}
kernel void vo_rw(const device uint64_t* addrs [[buffer(0)]],
                  constant uint32_t& baseValue [[buffer(1)]],
                  constant uint32_t& count [[buffer(2)]],
                  device uint32_t* outVals [[buffer(3)]],
                  uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    atomic_exchange_explicit(p, baseValue + tid, memory_order_relaxed);
    outVals[tid] = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
}
kernel void vo_read(const device uint64_t* addrs [[buffer(0)]],
                    constant uint32_t& count [[buffer(2)]],
                    device uint32_t* outVals [[buffer(3)]],
                    uint tid [[thread_position_in_grid]]) {
    if (tid >= count) return;
    device atomic_uint* p = (device atomic_uint*)(uintptr_t)addrs[tid];
    outVals[tid] = atomic_fetch_add_explicit(p, (uint)0, memory_order_relaxed);
}
)MSL";

extern "C" NSString* UATRunVAOracle(uint32_t doWrite) {
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kVOShader options:nil error:&err];
        if (!lib) return [NSString stringWithFormat:@"MSL err %@", err];
        id<MTLComputePipelineState> pS = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"vo_store"] error:&err];
        id<MTLComputePipelineState> pRW = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"vo_rw"] error:&err];
        id<MTLComputePipelineState> pR = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"vo_read"] error:&err];
        if (!pS || !pRW || !pR) return @"PSO err";

        uint32_t N = 16;
        id<MTLBuffer> ab = [dev newBufferWithLength:N*8 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outB = [dev newBufferWithLength:N*4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> dummy = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
        MTLResidencySetDescriptor* rd = [MTLResidencySetDescriptor new]; rd.initialCapacity = 1;
        id<MTLResidencySet> rsDummy = [dev newResidencySetWithDescriptor:rd error:nil];
        [rsDummy addAllocation:dummy]; [rsDummy commit];
        id<MTLCommandQueue> q = [dev newCommandQueue];

        auto probeR = [&](uint64_t base) -> NSString* {
            std::vector<uint64_t> vas(N);
            for (uint32_t i = 0; i < N; ++i) vas[i] = base + i*16384;
            memcpy(ab.contents, vas.data(), N*8);
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            [e setComputePipelineState:pR];
            [e setBuffer:ab offset:0 atIndex:0];
            [e setBytes:&N length:4 atIndex:2];
            [e setBuffer:outB offset:0 atIndex:3];
            [e dispatchThreads:MTLSizeMake(N,1,1) threadsPerThreadgroup:MTLSizeMake(N,1,1)];
            [e endEncoding];
            [cb useResidencySet:rsDummy];
            [cb commit]; [cb waitUntilCompleted];
            uint32_t v0 = ((uint32_t*)outB.contents)[0];
            uint32_t nz = 0;
            for (uint32_t i = 0; i < N; ++i) if (((uint32_t*)outB.contents)[i] != 0) nz++;
            return [NSString stringWithFormat:@"st=%lu v0=0x%x nz=%u", (unsigned long)cb.status, v0, nz];
        };
        auto probeW = [&](uint64_t base, uint32_t mv) -> NSString* {
            std::vector<uint64_t> vas(N);
            for (uint32_t i = 0; i < N; ++i) vas[i] = base + i*16384;
            memcpy(ab.contents, vas.data(), N*8);
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            [e setComputePipelineState:pRW];
            [e setBuffer:ab offset:0 atIndex:0];
            [e setBytes:&mv length:4 atIndex:1];
            [e setBytes:&N length:4 atIndex:2];
            [e setBuffer:outB offset:0 atIndex:3];
            [e dispatchThreads:MTLSizeMake(N,1,1) threadsPerThreadgroup:MTLSizeMake(N,1,1)];
            [e endEncoding];
            [cb useResidencySet:rsDummy];
            [cb commit]; [cb waitUntilCompleted];
            return [NSString stringWithFormat:@"wst=%lu rb0=0x%x", (unsigned long)cb.status, ((uint32_t*)outB.contents)[0]];
        };

        NSMutableString* out = [NSMutableString string];
        // 1. Never-mapped candidate addresses (various regions)
        uint64_t cands[] = {
            0x10000000000ULL + 0x4000000000ULL, // region 5 far end-ish (1TB base + 256GB)
            0x7200000000ULL + 0x100000000ULL,   // region 6
            0x1000000000ULL + 0x500000000ULL,   // region 1
            0x10000018000ULL + 0x200000000ULL   // near default heap base + 8GB
        };
        for (int k = 0; k < 4; ++k) {
            if (doWrite) [out appendFormat:@"cand[%d] 0x%llx W: %@\n", k, cands[k], probeW(cands[k], 0x77770000 + k*0x100)];
            else [out appendFormat:@"cand[%d] 0x%llx R: %@\n", k, cands[k], probeR(cands[k])];
        }

        // 2. Live -> released transitions across sizes (1MB x 40 trials), record read-back right after release and after +5ms
        for (uint32_t szMB : {1u, 16u}) {
            uint32_t pages = szMB * 64;
            id<MTLBuffer> ab2 = [dev newBufferWithLength:pages*8 options:MTLResourceStorageModeShared];
            id<MTLBuffer> out2 = [dev newBufferWithLength:pages*4 options:MTLResourceStorageModeShared];
            auto readPages = [&](uint64_t base) -> NSString* {
                std::vector<uint64_t> vas(pages);
                for (uint32_t i = 0; i < pages; ++i) vas[i] = base + i*16384;
                memcpy(ab2.contents, vas.data(), pages*8);
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                [e setComputePipelineState:pR];
                [e setBuffer:ab2 offset:0 atIndex:0];
                uint32_t cnt = pages;
                [e setBytes:&cnt length:4 atIndex:2];
                [e setBuffer:out2 offset:0 atIndex:3];
                [e dispatchThreads:MTLSizeMake(pages,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [e endEncoding]; [cb useResidencySet:rsDummy]; [cb commit]; [cb waitUntilCompleted];
                uint32_t* o = (uint32_t*)out2.contents;
                uint32_t warm = 0, z = 0, oth = 0;
                for (uint32_t i = 0; i < pages; ++i) {
                    if (o[i] == 0) z++;
                    else if (o[i] == 0x12340000u + i) warm++;
                    else oth++;
                }
                return [NSString stringWithFormat:@"st%lu(w%u z%u o%u)", (unsigned long)cb.status, warm, z, oth];
            };
            
            uint32_t immWarm=0, immZero=0, immMix=0, lateWarm=0, lateZero=0, lateOther=0, vChanged=0;
            uint64_t firstVA = 0;
            for (uint32_t t = 0; t < 40; ++t) {
                uint64_t vaddr = 0;
                {
                    @autoreleasepool {
                        id<MTLBuffer> b = [dev newBufferWithLength:szMB*1048576 options:MTLResourceStorageModeShared];
                        vaddr = b.gpuAddress;
                        if (t == 0) firstVA = vaddr;
                        // warm first uint32 of each page with 0x1234xxxx via CPU
                        // GPU warm store via declared resource
                        std::vector<uint64_t> vas(pages);
                        for (uint32_t i = 0; i < pages; ++i) vas[i] = vaddr + (uint64_t)i*16384;
                        memcpy(ab2.contents, vas.data(), pages*8);
                        id<MTLCommandBuffer> cbw = [q commandBuffer];
                        id<MTLComputeCommandEncoder> ew = [cbw computeCommandEncoder];
                        [ew setComputePipelineState:pS];
                        [ew setBuffer:ab2 offset:0 atIndex:0];
                        uint32_t wbv = 0x12340000u, cnt = pages;
                        [ew setBytes:&wbv length:4 atIndex:1];
                        [ew setBytes:&cnt length:4 atIndex:2];
                        [ew useResource:b usage:MTLResourceUsageWrite];
                        [ew dispatchThreads:MTLSizeMake(pages,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [ew endEncoding]; [cbw commit]; [cbw waitUntilCompleted];
                        b = nil;
                    }
                }
                NSString* rImm = readPages(vaddr);
                usleep(5000);
                NSString* rLate = readPages(vaddr);
                if (t < 4 || [rImm isEqualToString:rLate] == NO) {
                    [out appendFormat:@"sz%u t%u V=0x%llx imm=%@ late5ms=%@\n", szMB, t, vaddr, rImm, rLate];
                }
                (void)immWarm; (void)immZero; (void)immMix; (void)lateWarm; (void)lateZero; (void)lateOther; (void)vChanged;
            }
            (void)firstVA;
        }
        return out;
    }
}
