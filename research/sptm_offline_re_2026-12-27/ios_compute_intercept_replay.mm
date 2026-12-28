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

static FILE* lf = NULL;
static void logf2(const char* fmt, ...) {
    char buf[1024]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(lf, "%s", buf); fflush(lf);
}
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
static uint32_t gConn = 0;
static uint64_t gQid = 0;
static uint8_t gRec[0x40];
static uint64_t gShAAddr = 0, gShBAddr = 0;
static char gDir[512];

static void myFillArgs(id self, SEL _cmd, void* args, id queue) {
    // call original fill first (we will hook submit separately, so here we just log? No, easier to hook _submitCommandBuffers and call fillCommandBufferArgs ourselves, then find storage ivar on cb)
}

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long count) {
    if (!gIntercept || count < 1 || count > 8) { origSubmit(self, _cmd, cbs, count); return; }
    uint64_t iqv = 0, sub = 0, conn = 0, qid = 0;
    safe_read((char*)(__bridge void*)self + 384, &iqv, 8);
    safe_read((void*)(iqv + 0x10), &sub, 8);
    safe_read((void*)(sub + 0x14), &conn, 4);
    safe_read((void*)(iqv + 0x18), &qid, 8);
    gConn = (uint32_t)conn; gQid = qid;

    id cb = ((__unsafe_unretained id*)cbs)[0];
    memset(gRec, 0, sizeof(gRec));
    SEL fs = NSSelectorFromString(@"fillCommandBufferArgs:commandQueue:");
    ((void(*)(id, SEL, void*, id))objc_msgSend)(cb, fs, gRec, self);
    uint32_t segID = *(uint32_t*)gRec, kcID = *(uint32_t*)(gRec+4);
    logf2("hook count=%llu conn=%#x qid=%llu segID=%u kcID=%u\n", count, gConn, (unsigned long long)gQid, segID, kcID);

    // Find storage ivar per Mac script
    for (int off = 8; off < 0x600; off += 8) {
        uint64_t st = 0;
        if (!safe_read((char*)(__bridge void*)cb + off, &st, 8) || !st) continue;
        uint64_t r20=0, r28=0, r60=0, r68=0;
        if (!safe_read((void*)(st+0x20), &r20, 8) || !safe_read((void*)(st+0x28), &r28, 8) ||
            !safe_read((void*)(st+0x60), &r60, 8) || !safe_read((void*)(st+0x68), &r68, 8)) continue;
        if (!r20 || !r28 || !r60 || !r68) continue;
        uint8_t b0, b1;
        if (!safe_read((void*)r28, &b0, 1) || !safe_read((void*)r68, &b1, 1)) continue;
        logf2("FOUND storage at cb+%#x st=%#llx: r28(shA?)=%#llx r68(shB?)=%#llx\n", off, (unsigned long long)st, (unsigned long long)r28, (unsigned long long)r68);
        uint8_t* dA = (uint8_t*)malloc(0x4000); uint8_t* dB = (uint8_t*)malloc(0x4000);
        memset(dA, 0, 0x4000); memset(dB, 0, 0x4000);
        safe_read((void*)r28, dA, 0x4000);
        safe_read((void*)r68, dB, 0x4000);
        char path1[600], path2[600];
        snprintf(path1, sizeof(path1), "%s/shA.bin", gDir);
        snprintf(path2, sizeof(path2), "%s/shB.bin", gDir);
        FILE* f1 = fopen(path1, "wb"); fwrite(dA, 1, 0x4000, f1); fclose(f1);
        FILE* f2 = fopen(path2, "wb"); fwrite(dB, 1, 0x4000, f2); fclose(f2);
        free(dA); free(dB);
        gShAAddr = r28; gShBAddr = r68;
        break;
    }
    gDone++;
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    strcpy(gDir, [docs UTF8String]);
    lf = fopen([[docs stringByAppendingPathComponent:@"compute_capture.log"] UTF8String], "w");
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

    id<MTLBuffer> buf = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
    memset(buf.contents, 0x11, 256);
    id<MTLSharedEvent> ev = [dev newSharedEvent];
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; kernel void k(device uint32_t* p [[buffer(0)]], uint i [[thread_position_in_grid]]) { p[i] = 0x42420000u | i; }" options:nil error:&err];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err];
    logf2("pso=%p err=%s\n", pso, err ? [[err description] UTF8String] : "none");

    int before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
    [ce setComputePipelineState:pso];
    [ce setBuffer:buf offset:0 atIndex:0];
    [ce dispatchThreads:MTLSizeMake(16,1,1) threadsPerThreadgroup:MTLSizeMake(16,1,1)];
    [ce endEncoding];
    [cb encodeSignalEvent:ev value:555];
    [cb commit];
    for (int w=0; w<200 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;
    logf2("captured gDone=%d buf0=%x ev=%llu\n", gDone, *(uint32_t*)buf.contents, (unsigned long long)ev.signaledValue);

    // Replay via sel 25 on Metal's conn!
    if (gConn) {
        uint8_t rec[0x40]; memcpy(rec, gRec, 0x40);
        // Keep block ptrs? Previously keeping original rec worked when intercepting before submission. Zero block ptrs to be safe? Test as-is first.
        uint64_t si[4] = {gQid, 0, 1, 0x40}; uint64_t so[1]={0}; uint32_t soc=1;
        kern_return_t kr = IOConnectCallMethod(gConn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
        usleep(500*1000);
        logf2("REPLAY compute sel25 kr=%#x status=%llu ev=%llu u32[0..7]=%x %x %x %x %x %x %x %x\n",
              kr, (unsigned long long)so[0], (unsigned long long)ev.signaledValue,
              ((uint32_t*)buf.contents)[0], ((uint32_t*)buf.contents)[1], ((uint32_t*)buf.contents)[2], ((uint32_t*)buf.contents)[3],
              ((uint32_t*)buf.contents)[4], ((uint32_t*)buf.contents)[5], ((uint32_t*)buf.contents)[6], ((uint32_t*)buf.contents)[7]);
    }
    fclose(lf);
    exit(0);
}
