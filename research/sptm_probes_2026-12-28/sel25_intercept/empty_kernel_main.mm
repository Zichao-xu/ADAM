#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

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
static uint8_t gShA[0x4000], gShB[0x4000];
static uint32_t gRecW0 = 0, gRecW1 = 0;

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long count) {
    if (!gIntercept || count != 1) { origSubmit(self, _cmd, cbs, count); return; }
    id cb = ((__unsafe_unretained id*)cbs)[0];
    uint8_t rec[0x40] = {0};
    ((void(*)(id, SEL, void*, id))objc_msgSend)(cb, NSSelectorFromString(@"fillCommandBufferArgs:commandQueue:"), rec, self);
    gRecW0 = *(uint32_t*)rec; gRecW1 = *(uint32_t*)(rec+4);
    for (int off = 8; off < 0x600; off += 8) {
        uint64_t st = 0;
        if (!safe_read((char*)(__bridge void*)cb + off, &st, 8) || !st) continue;
        uint64_t r20=0, r28=0, r60=0, r68=0;
        if (!safe_read((void*)(st+0x20), &r20, 8) || !safe_read((void*)(st+0x28), &r28, 8) ||
            !safe_read((void*)(st+0x60), &r60, 8) || !safe_read((void*)(st+0x68), &r68, 8)) continue;
        if (!r20 || !r28 || !r60 || !r68) continue;
        if (!safe_read((void*)r28, gShA, 0x4000)) continue;
        if (!safe_read((void*)r68, gShB, 0x4000)) continue;
        break;
    }
    gDone++;
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* lf = fopen([[docs stringByAppendingPathComponent:@"empty_kernel.log"] UTF8String], "w");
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

    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; kernel void emptyk() { }" options:nil error:&err];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"emptyk"] error:&err];
    fprintf(lf, "empty pso=%p\n", pso); fflush(lf);

    id<MTLSharedEvent> ev = [dev newSharedEvent];
    int before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
    [ce setComputePipelineState:pso];
    [ce dispatchThreads:MTLSizeMake(16,1,1) threadsPerThreadgroup:MTLSizeMake(16,1,1)];
    [ce endEncoding];
    [cb encodeSignalEvent:ev value:4343];
    [cb commit];
    for (int w=0; w<200 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;

    [[NSData dataWithBytes:gShA length:0x4000] writeToFile:[docs stringByAppendingPathComponent:@"emptyA.bin"] atomically:YES];
    [[NSData dataWithBytes:gShB length:0x4000] writeToFile:[docs stringByAppendingPathComponent:@"emptyB.bin"] atomically:YES];
    fprintf(lf, "captured empty kernel: gDone=%d recW0=%u recW1=%u ev=%llu\n", gDone, gRecW0, gRecW1, (unsigned long long)ev.signaledValue);
    fflush(lf);

    // Test replay on 2 fresh RAW connections with official outer shB (copied as-is, patch rec rids)
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    for (int t = 0; t < 3; t++) {
        io_connect_t c = 0;
        IOServiceOpen(svc, mach_task_self(), 1, &c);
        uint8_t qIn[0x410]={0}, qOut[16]={0}; size_t qOutSz=16;
        IOConnectCallMethod(c, 6, NULL, 0, qIn, 0x410, NULL, NULL, qOut, &qOutSz);
        uint64_t qid = *(uint64_t*)qOut;
        uint64_t nsIn[2]={0x100,0x28}; uint8_t nOut[16]={0}; size_t nOutSz=16;
        IOConnectCallMethod(c, 14, nsIn, 2, NULL, 0, NULL, NULL, nOut, &nOutSz);
        uint64_t nqId = *(uint32_t*)(nOut+8);
        uint64_t bIn[2]={qid,nqId};
        IOConnectCallMethod(c, 24, bIn, 2, NULL, 0, NULL, NULL, NULL, NULL);

        uint64_t in2[2]={1,0x10000}; uint8_t oA[16]={0}, oB[16]={0}; size_t sA=16, sB=16;
        IOConnectCallMethod(c, 12, in2, 2, NULL, 0, NULL, NULL, oA, &sA);
        IOConnectCallMethod(c, 12, in2, 2, NULL, 0, NULL, NULL, oB, &sB);
        memset((void*)*(uint64_t*)oA, 0, 0x10000); memset((void*)*(uint64_t*)oB, 0, 0x10000);
        memcpy((void*)*(uint64_t*)oA, gShA, 0x404);
        memcpy((void*)*(uint64_t*)oB, gShB, 0x200); *(uint32_t*)((char*)*(uint64_t*)oB + 0x24) |= 0x80000000;
        uint8_t rec[0x40]={0}; *(uint32_t*)rec = *(uint32_t*)(oA+12); *(uint32_t*)(rec+4) = *(uint32_t*)(oB+12);
        uint64_t si[4]={qid,0,1,0x40}; uint64_t so[1]={0}; uint32_t soc=1;
        uint64_t evBefore = ev.signaledValue;
        kern_return_t kr = IOConnectCallMethod(c, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
        usleep(300*1000);
        fprintf(lf, "Raw replay %d: kr=%#x status=%llu ev before=%llu after=%llu (target 4242)\n",
                t, kr, (unsigned long long)so[0], (unsigned long long)evBefore, (unsigned long long)ev.signaledValue);
        fflush(lf);
        IOServiceClose(c);
    }
    fclose(lf);
    exit(0);
}
