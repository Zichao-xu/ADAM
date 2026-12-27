#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
int main() {
    id<MTLDevice> d = MTLCreateSystemDefaultDevice();
    uint64_t szs[3] = {65536ULL, 262144ULL, 1048576ULL};
    for (int si = 0; si < 3; ++si) {
        uint64_t sz = szs[si];
        for (int sm = 0; sm < 2; ++sm) {
            MTLHeapDescriptor* hd = [MTLHeapDescriptor new];
            hd.size = sz;
            hd.storageMode = sm == 0 ? MTLStorageModeShared : MTLStorageModePrivate;
            hd.hazardTrackingMode = MTLHazardTrackingModeTracked;
            id<MTLHeap> h = [d newHeapWithDescriptor:hd];
            NSLog(@"sz=%llu sm=%d heap=%p used=%llu curAlloc=%llu", sz, sm, h, (unsigned long long)h.usedSize, (unsigned long long)h.currentAllocatedSize);
            id<MTLBuffer> b = [h newBufferWithLength:sz options:MTLResourceStorageModeShared offset:0];
            NSLog(@"  newBufferWithLength sz offset0 -> %p gpu=0x%llx", b, b.gpuAddress);
            if (b) { [b makeAliasable]; NSLog(@"  makeAliasable ok"); }
            id<MTLBuffer> b3 = [h newBufferWithLength:sz options:MTLResourceStorageModeShared offset:0];
            NSLog(@"  after alias newBuffer offset0 -> %p gpu=0x%llx", b3, b3.gpuAddress);
        }
    }
    return 0;
}
