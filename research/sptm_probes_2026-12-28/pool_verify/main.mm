#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"clean_multi.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);
    Class realCls = [MTLCreateSystemDefaultDevice() class];

    id<MTLDevice> devs[8];
    io_service_t svcs[8];
    id<MTLCommandQueue> qs[8];
    id<MTLComputePipelineState> psos[8];
    id<MTLBuffer> bufs[8];
    NSError* err = nil;

    for (int i = 0; i < 8; i++) {
        io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
        svcs[i] = svc;
        id d = ((id(*)(id, SEL, io_service_t))objc_msgSend)([realCls alloc], @selector(initWithAcceleratorPort:), svc);
        devs[i] = d;
        void* dref = *(void**)((char*)(__bridge void*)d + 656);
        uint32_t conn = *(uint32_t*)((char*)dref + 0x14);
        qs[i] = [d newCommandQueue];
        bufs[i] = [d newBufferWithLength:256 options:MTLResourceStorageModeShared];
        memset(bufs[i].contents, 0x11, 256);
        id<MTLLibrary> lib = [d newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; kernel void k(device uint32_t* p [[buffer(0)]], uint i [[thread_position_in_grid]]) { p[i] = 0x55550000u | i; }" options:nil error:&err];
        psos[i] = [d newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err];
        fprintf(f, "dev[%d] conn=%#x pso=%p q=%p\n", i, conn, psos[i], qs[i]);
    }

    for (int i = 0; i < 8; i++) {
        id<MTLCommandBuffer> cb = [qs[i] commandBuffer];
        id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
        if (!ce) { fprintf(f, "dev[%d] ce nil\n", i); continue; }
        [ce setComputePipelineState:psos[i]];
        [ce setBuffer:bufs[i] offset:0 atIndex:0];
        [ce dispatchThreads:MTLSizeMake(16,1,1) threadsPerThreadgroup:MTLSizeMake(16,1,1)];
        [ce endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        fprintf(f, "submit[%d] status=%ld buf[0]=%x err=%s\n", i, (long)cb.status, ((uint32_t*)bufs[i].contents)[0], cb.error ? [[cb.error description] UTF8String] : "none");
    }
    fprintf(f, "all finished\n");
    fclose(f);
    return 0;
}
