#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

static void logf2(FILE* f, const char* fmt, ...) {
    char buf[1024]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(stderr, "%s", buf); if (f) { fprintf(f, "%s", buf); fflush(f); }
}
static FILE* lf = NULL;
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
static int gIntercept = 0;
static volatile int gDone = 0;
static uint8_t gRec[0x40];
static uint32_t gConn = 0;
static uint64_t gQid = 0;

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long countPacked) {
    logf2(lf, "hookedSubmit called! intercept=%d count=%llu\n", gIntercept, countPacked);
    if (!gIntercept || countPacked != 1) { origSubmit(self, _cmd, cbs, countPacked); return; }
    uint64_t selfv = (uint64_t)(__bridge void*)self;
    logf2(lf, "  selfv=%llx\n", (unsigned long long)selfv);
    uint64_t iqv = 0, sub = 0;
    safe_read((char*)(__bridge void*)self + 384, &iqv, 8);
    safe_read((void*)(iqv + 0x10), &sub, 8);
    safe_read((void*)(sub + 0x14), &gConn, 4); // conn is u32 at sub+0x14
    safe_read((void*)(iqv + 0x18), &gQid, 8);
    SEL fs = NSSelectorFromString(@"fillCommandBufferArgs:commandQueue:");
    ((void(*)(id, SEL, void*, id))objc_msgSend)(((__unsafe_unretained id*)cbs)[0], fs, gRec, self);
    // Do NOT forward -> clean unsubmitted shmems
    gDone++;
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    lf = fopen([[docs stringByAppendingPathComponent:@"clean_replay.log"] UTF8String], "w");
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    id<MTLCommandQueue> q = [dev newCommandQueue];

    Class cls = [q class]; Method m = NULL;
    while (cls && !m) {
        Method found = class_getInstanceMethod(cls, NSSelectorFromString(@"_submitCommandBuffers:count:"));
        Method sm = class_getSuperclass(cls) ? class_getInstanceMethod(class_getSuperclass(cls), NSSelectorFromString(@"_submitCommandBuffers:count:")) : NULL;
        if (found && (!sm || method_getImplementation(found) != method_getImplementation(sm))) m = found;
        if (!m) cls = class_getSuperclass(cls);
    }
    // enumerate all submit methods on class hierarchy
    for (Class cc = [q class]; cc; cc = class_getSuperclass(cc)) {
        unsigned int mc=0; Method* ms = class_copyMethodList(cc, &mc);
        for (unsigned int k=0;k<mc;k++) {
            const char* nm = sel_getName(method_getName(ms[k]));
            if (strstr(nm, "submit") || strstr(nm, "commit")) logf2(lf, "method on %s: %s\n", class_getName(cc), nm);
        }
        free(ms);
    }
    logf2(lf, "target method cls=%s imp=%p\n", class_getName(cls), method_getImplementation(m));
    origSubmit = (SubmitFn)method_getImplementation(m);
    method_setImplementation(m, (IMP)hookedSubmit);

    // Test 1: pure SignalEvent via intercepted official encode + manual sel 25
    id<MTLSharedEvent> ev1 = [dev newSharedEvent];
    int before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb1 = [q commandBuffer];
    [cb1 encodeSignalEvent:ev1 value:777];
    [cb1 commit];
    for (int w=0; w<100 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;
    logf2(lf, "T1 captured gDone=%d conn=%#x qid=%llu rec0=%u rec1=%u rec2=%u ptr1=%llx ptr2=%llx\n",
          gDone, gConn, (unsigned long long)gQid, *(uint32_t*)gRec, *(uint32_t*)(gRec+4), *(uint32_t*)(gRec+8),
          (unsigned long long)*(uint64_t*)(gRec+0x10), (unsigned long long)*(uint64_t*)(gRec+0x18));
    if (gConn) {
        uint8_t rec1[0x40]; memcpy(rec1, gRec, 0x40);
        uint64_t si[4] = {gQid, 0, 1, 0x40}; uint64_t so[1] = {0}; uint32_t soc = 1;
        kern_return_t kr = IOConnectCallMethod(gConn, 25, si, 4, rec1, 0x40, so, &soc, NULL, NULL);
        usleep(300*1000);
        logf2(lf, "T1 manual sel25 kr=%#x status=%llu ev1=%llu (alive)\n", kr, (unsigned long long)so[0], (unsigned long long)ev1.signaledValue);
    }

    // Test 2: fillBuffer 0x42 via fresh command queue & fresh event
    id<MTLCommandQueue> q2 = [dev newCommandQueue];
    id<MTLBuffer> buf = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
    memset(buf.contents, 0x11, 256);
    id<MTLSharedEvent> ev2 = [dev newSharedEvent];
    before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb2 = [q2 commandBuffer];
    id<MTLBlitCommandEncoder> blit = [cb2 blitCommandEncoder];
    [blit fillBuffer:buf range:NSMakeRange(0, 256) value:0x42];
    [blit endEncoding];
    [cb2 encodeSignalEvent:ev2 value:888];
    [cb2 commit];
    for (int w=0; w<100 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;
    logf2(lf, "T2 captured gDone=%d conn=%#x qid=%llu rec0=%u rec1=%u rec2=%u\n",
          gDone, gConn, (unsigned long long)gQid, *(uint32_t*)gRec, *(uint32_t*)(gRec+4), *(uint32_t*)(gRec+8));
    if (gConn) {
        uint8_t rec2[0x40]; memcpy(rec2, gRec, 0x40);
        uint64_t si[4] = {gQid, 0, 1, 0x40}; uint64_t so[1] = {0}; uint32_t soc = 1;
        kern_return_t kr = IOConnectCallMethod(gConn, 25, si, 4, rec2, 0x40, so, &soc, NULL, NULL);
        usleep(500*1000);
        int cnt42=0; for (int j=0;j<256;j++) if (((uint8_t*)buf.contents)[j]==0x42) cnt42++;
        logf2(lf, "T2 manual sel25 kr=%#x status=%llu cnt42=%d/256 ev2=%llu (alive)\n", kr, (unsigned long long)so[0], cnt42, (unsigned long long)ev2.signaledValue);
    }
    if (lf) fclose(lf);
    exit(0);
}
