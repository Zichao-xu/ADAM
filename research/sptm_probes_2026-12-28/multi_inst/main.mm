#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdio.h>
#include <string.h>

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"blit_inst.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);
    Class realCls = [MTLCreateSystemDefaultDevice() class];

    for (int i = 0; i < 6; i++) {
        io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
        id<MTLDevice> d = ((id(*)(id, SEL, io_service_t))objc_msgSend)([realCls alloc], @selector(initWithAcceleratorPort:), svc);
        void* dref = *(void**)((char*)(__bridge void*)d + 656);
        uint32_t conn = *(uint32_t*)((char*)dref + 0x14);
        id<MTLCommandQueue> q = [d newCommandQueue];
        id<MTLBuffer> b1 = [d newBufferWithLength:256 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b2 = [d newBufferWithLength:256 options:MTLResourceStorageModeShared];
        memset(b1.contents, 0x11, 256); memset(b2.contents, 0x22, 256);
        fprintf(f, "dev[%d] conn=%#x bufs created gpu1=%#llx gpu2=%#llx\n", i, conn, (unsigned long long)b1.gpuAddress, (unsigned long long)b2.gpuAddress);
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
        fprintf(f, "   blit=%p\n", blit);
        if (!blit) continue;
        [blit fillBuffer:b1 range:NSMakeRange(0, 256) value:0x33];
        [blit copyFromBuffer:b1 sourceOffset:0 toBuffer:b2 destinationOffset:0 size:256];
        [blit endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        fprintf(f, "   cb status=%ld b1[0]=%x b2[0]=%x\n", (long)cb.status, *(uint8_t*)b1.contents, *(uint8_t*)b2.contents);
    }
    fprintf(f, "all ok\n");
    fclose(f);
    return 0;
}
