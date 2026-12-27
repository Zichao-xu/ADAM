#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
int main() {
    id<MTLDevice> d = MTLCreateSystemDefaultDevice();
    NSLog(@"heapBufferAlignment=%llu heapTextureAlignment=%llu", (unsigned long long)16384ULL, (unsigned long long)16384ULL);
    for (int opt = 0; opt < 4; ++opt) {
        MTLHeapDescriptor* hd = [MTLHeapDescriptor new];
        hd.size = 262144;
        hd.resourceOptions = MTLResourceStorageModeShared | (opt << 4); // storageMode bits 0-3, cpuCache bits 4-5? actually check
        hd.storageMode = MTLStorageModeShared;
        id<MTLHeap> h = [d newHeapWithDescriptor:hd];
        MTLResourceOptions ro = hd.resourceOptions;
        id<MTLBuffer> bAuto = [h newBufferWithLength:65536 options:ro];
        id<MTLBuffer> bOff = [h newBufferWithLength:65536 options:ro offset:0];
        id<MTLBuffer> bOff2 = [h newBufferWithLength:65536 options:ro offset:16384ULL];
        NSLog(@"opt=%d ro=0x%lx auto=%p (gpu 0x%llx len %llu) off0=%p offAlign=%p used=%llu", opt, (unsigned long)ro, bAuto, bAuto.gpuAddress, (unsigned long long)bAuto.length, bOff, bOff2, (unsigned long long)h.usedSize);
        if (bOff) { [bOff makeAliasable]; id<MTLBuffer> bRe = [h newBufferWithLength:65536 options:ro offset:0]; NSLog(@"  bOff after alias -> new off0 = %p gpu=0x%llx vs old 0x%llx", bRe, bRe.gpuAddress, bOff.gpuAddress); }
    }
    return 0;
}
