#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
int main() {
    id<MTLDevice> d = MTLCreateSystemDefaultDevice();
    MTLHeapDescriptor* hd = [MTLHeapDescriptor new];
    hd.size = 262144;
    hd.type = MTLHeapTypePlacement;
    hd.storageMode = MTLStorageModeShared;
    id<MTLHeap> h = [d newHeapWithDescriptor:hd];
    MTLResourceOptions ro = hd.resourceOptions;
    id<MTLBuffer> b1 = [h newBufferWithLength:65536 options:ro offset:0];
    NSLog(@"b1=%p gpu=0x%llx ro=0x%lx", b1, b1.gpuAddress, (unsigned long)ro);
    volatile uint32_t* p = (volatile uint32_t*)b1.contents;
    p[0] = 0x11223344;
    uint64_t oldVA = b1.gpuAddress;
    __weak id<MTLBuffer> wb1 = b1;
    [b1 makeAliasable];
    NSLog(@"after makeAliasable wb1=%p b1.contents=%p p[0]=%x", wb1, b1.contents, p[0]);
    id<MTLBuffer> b2 = [h newBufferWithLength:65536 options:ro offset:0];
    NSLog(@"b2=%p gpu=0x%llx oldVA=0x%llx sameVA=%d contentsP0=%x", b2, b2.gpuAddress, oldVA, b2.gpuAddress==oldVA, ((volatile uint32_t*)b2.contents)[0]);
    return 0;
}
