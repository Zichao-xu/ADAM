#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>

static int safe_read(const void* src, void* dst, size_t n) {
    mach_vm_size_t rsz = 0; mach_vm_address_t ra = (mach_vm_address_t)src;
    vm_region_basic_info_data_64_t info; mach_msg_type_number_t c = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t port;
    if (vm_region_64(mach_task_self(), (vm_address_t*)&ra, (vm_size_t*)&rsz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &c, &port) != KERN_SUCCESS) return 0;
    if (!(info.protection & VM_PROT_READ)) return 0;
    if ((uintptr_t)src < (uintptr_t)ra || (uintptr_t)src + n > (uintptr_t)ra + rsz) return 0;
    memcpy(dst, src, n); return 1;
}
typedef void (*SubmitFn)(id, SEL, void*, unsigned long long);
static SubmitFn origSubmit = NULL;
static volatile int gDone = 0;
static int gIntercept = 0;

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long count) {
    if (!gIntercept || count != 1) { origSubmit(self, _cmd, cbs, count); return; }
    id cb = ((__unsafe_unretained id*)cbs)[0];
    for (int off = 8; off < 0x600; off += 8) {
        uint64_t st = 0;
        if (!safe_read((char*)(__bridge void*)cb + off, &st, 8) || !st) continue;
        uint64_t r20=0, r28=0, r60=0, r68=0;
        if (!safe_read((void*)(st+0x20), &r20, 8) || !safe_read((void*)(st+0x28), &r28, 8) ||
            !safe_read((void*)(st+0x60), &r60, 8) || !safe_read((void*)(st+0x68), &r68, 8)) continue;
        if (!r20 || !r28 || !r60 || !r68) continue;
        uint8_t bufA[0x4000] = {0}, bufB[0x4000] = {0};
        if (!safe_read((void*)r28, bufA, 0x4000) || !safe_read((void*)r68, bufB, 0x4000)) continue;
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        [NSData dataWithBytes:bufA length:0x4000];
        NSData *dA = [[NSData alloc] initWithBytes:bufA length:0x4000];
        NSData *dB = [[NSData alloc] initWithBytes:bufB length:0x4000];
        [dA writeToFile:[docs stringByAppendingPathComponent:@"blitA.bin"] atomically:YES];
        [dB writeToFile:[docs stringByAppendingPathComponent:@"blitB.bin"] atomically:YES];
        break;
    }
    gDone++;
}

int main() {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    id<MTLCommandQueue> q = [dev newCommandQueue];
    Class cls = [q class]; Method m = NULL;
    while (cls && !m) {
        Method found = class_getInstanceMethod(cls, NSSelectorFromString(@"_submitCommandBuffers:count:"));
        Method sm = class_getSuperclass(cls) ? class_getInstanceMethod(class_getSuperclass(cls), NSSelectorFromString(@"_submitCommandBuffers:count:")) : NULL;
        if (found && (!sm || method_getImplementation(found) != method_getImplementation(sm))) m = found;
        if (!m) cls = class_getSuperclass(cls);
    }
    origSubmit = (SubmitFn)method_getImplementation(m);
    method_setImplementation(m, (IMP)hookedSubmit);

    id<MTLBuffer> b1 = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
    id<MTLBuffer> b2 = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
    gIntercept = 1;
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
    [blit fillBuffer:b1 range:NSMakeRange(0, 256) value:0x42];
    [blit copyFromBuffer:b1 sourceOffset:0 toBuffer:b2 destinationOffset:0 size:256];
    [blit endEncoding];
    [cb commit];
    for (int w=0; w<200 && gDone<1; w++) usleep(10*1000);
    gIntercept = 0;
    return 0;
}
