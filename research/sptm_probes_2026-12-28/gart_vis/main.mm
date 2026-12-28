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
static uint32_t gMetalConn = 0;
static uint64_t gMetalQid = 0, gMetalShA = 0, gMetalShB = 0;
static uint8_t gMetalRec[0x40];
static uint8_t gShABytes[0x4000], gShBBytes[0x4000];

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long count) {
    if (!gIntercept || count != 1) { origSubmit(self, _cmd, cbs, count); return; }
    uint64_t iqv = 0, sub = 0, conn = 0, qid = 0;
    safe_read((char*)(__bridge void*)self + 384, &iqv, 8);
    safe_read((void*)(iqv + 0x10), &sub, 8);
    safe_read((void*)(sub + 0x14), &conn, 4);
    safe_read((void*)(iqv + 0x18), &qid, 8);
    gMetalConn = (uint32_t)conn; gMetalQid = qid;
    id cb = ((__unsafe_unretained id*)cbs)[0];
    memset(gMetalRec, 0, sizeof(gMetalRec));
    ((void(*)(id, SEL, void*, id))objc_msgSend)(cb, NSSelectorFromString(@"fillCommandBufferArgs:commandQueue:"), gMetalRec, self);

    for (int off = 8; off < 0x600; off += 8) {
        uint64_t st = 0;
        if (!safe_read((char*)(__bridge void*)cb + off, &st, 8) || !st) continue;
        uint64_t r20=0, r28=0, r60=0, r68=0;
        if (!safe_read((void*)(st+0x20), &r20, 8) || !safe_read((void*)(st+0x28), &r28, 8) ||
            !safe_read((void*)(st+0x60), &r60, 8) || !safe_read((void*)(st+0x68), &r68, 8)) continue;
        if (!r20 || !r28 || !r60 || !r68) continue;
        if (!safe_read((void*)r28, gShABytes, 0x4000)) continue;
        if (!safe_read((void*)r68, gShBBytes, 0x4000)) continue;
        gMetalShA = r28; gMetalShB = r68;
        break;
    }
    gDone++;
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* lf = fopen([[docs stringByAppendingPathComponent:@"gart_vis.log"] UTF8String], "w");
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
    uint32_t gpuVA = (uint32_t)[buf gpuAddress]; // log full 64-bit too
    fprintf(lf, "MTLBuffer gpuAddress = %#llx\n", (unsigned long long)[buf gpuAddress]);
    fflush(lf);

    // Use compute kernel writing 0x77770000 | i to buffer
    NSError* err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; kernel void k(device uint32_t* p [[buffer(0)]], uint i [[thread_position_in_grid]]) { p[i] = 0x77770000u | i; }" options:nil error:&err];
    id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err];
    memset(buf.contents, 0x11, 256);

    int before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
    [ce setComputePipelineState:pso];
    [ce setBuffer:buf offset:0 atIndex:0];
    [ce dispatchThreads:MTLSizeMake(16,1,1) threadsPerThreadgroup:MTLSizeMake(16,1,1)];
    [ce endEncoding];
    [cb commit];
    for (int w=0; w<200 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;
    fprintf(lf, "captured: metalConn=%#x qid=%llu recSeg=%u recKc=%u shA=%llx shB=%llx buf0(before replay)=%x\n",
            gMetalConn, (unsigned long long)gMetalQid, *(uint32_t*)gMetalRec, *(uint32_t*)(gMetalRec+4),
            (unsigned long long)gMetalShA, (unsigned long long)gMetalShB, *(uint32_t*)buf.contents);
    fflush(lf);

    // Sanity 1: replay on Metal's own conn & queue -> should write buf
    uint64_t si[4] = {gMetalQid, 0, 1, 0x40}; uint64_t so[1]={0}; uint32_t soc=1;
    uint8_t rec1[0x40]; memcpy(rec1, gMetalRec, 0x40);
    IOConnectCallMethod(gMetalConn, 25, si, 4, rec1, 0x40, so, &soc, NULL, NULL);
    usleep(300*1000);
    fprintf(lf, "Sanity Metal conn replay: kr-status=%llu buf[0]=%x buf[1]=%x (expect 0x77770000, 0x77770001)\n",
            (unsigned long long)so[0], ((uint32_t*)buf.contents)[0], ((uint32_t*)buf.contents)[1]);
    fflush(lf);

    // Test: replay on a BRAND NEW raw connection (fresh IOGPUDevice + fresh GART)
    // Find where gpuAddress is stored in shA to also test patching
    uint64_t ga = (uint64_t)[buf gpuAddress];
    int foundOffsets[32]; int nfo = 0;
    for (int off = 0; off < 0x1000; off += 4) {
        uint64_t v = *(uint64_t*)(gShABytes + off);
        if (v == ga && nfo < 32) foundOffsets[nfo++] = off;
    }
    fprintf(lf, "gpuAddress %#llx found at %d offsets in shA: ", (unsigned long long)ga, nfo);
    for (int i=0;i<nfo;i++) fprintf(lf, "%#x ", foundOffsets[i]);
    fprintf(lf, "\n"); fflush(lf);

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    for (int rawIdx = 0; rawIdx < 2; rawIdx++) {
        io_connect_t rconn = 0;
        IOServiceOpen(svc, mach_task_self(), 1, &rconn);
        uint8_t qIn[0x410]={0}, qOut[16]={0}; size_t qOutSz=16;
        IOConnectCallMethod(rconn, 6, NULL, 0, qIn, 0x410, NULL, NULL, qOut, &qOutSz);
        uint64_t rqid = *(uint64_t*)qOut;
        uint64_t nsIn[2]={0x100,0x28}; uint8_t nOut[16]={0}; size_t nOutSz=16;
        IOConnectCallMethod(rconn, 14, nsIn, 2, NULL, 0, NULL, NULL, nOut, &nOutSz);
        uint64_t nqId = *(uint32_t*)(nOut+8);
        uint64_t bIn[2]={rqid, nqId};
        IOConnectCallMethod(rconn, 24, bIn, 2, NULL, 0, NULL, NULL, NULL, NULL);

        // Create raw shmems and copy shA/shB
        uint64_t in2[2]={1,0x10000}; uint8_t oA[16]={0}, oB[16]={0}; size_t sA=16, sB=16;
        IOConnectCallMethod(rconn, 12, in2, 2, NULL, 0, NULL, NULL, oA, &sA);
        IOConnectCallMethod(rconn, 12, in2, 2, NULL, 0, NULL, NULL, oB, &sB);
        uint64_t vaA = *(uint64_t*)oA, vaB = *(uint64_t*)oB;
        uint32_t ridA = *(uint32_t*)(oA+12), ridB = *(uint32_t*)(oB+12);
        memset((void*)vaA, 0, 0x10000); memset((void*)vaB, 0, 0x10000);
        memcpy((void*)vaA, gShABytes, 0x1000);
        memcpy((void*)vaB, gShBBytes, 0x1000);
        // Also set shB+0x40.. valid len? Use official shB outer as captured (type1 + type0 w27=0xf0)
        // rec: segListID=ridA, kcID=ridB; zero +0x10.. block ptrs? Metal rec's block ptrs belong to Metal, zero them for raw
        uint8_t rec[0x40]={0}; *(uint32_t*)rec = ridA; *(uint32_t*)(rec+4) = ridB;
        memset(buf.contents, 0x33, 256);
        uint64_t rsi[4] = {rqid, 0, 1, 0x40}; uint64_t rso[1]={0}; uint32_t rsoc=1;
        kern_return_t kr = IOConnectCallMethod(rconn, 25, rsi, 4, rec, 0x40, rso, &rsoc, NULL, NULL);
        usleep(500*1000);
        fprintf(lf, "Raw conn %d replay (rconn=%#x rqid=%llu): kr=%#x status=%llu buf[0]=%x buf[1]=%x\n",
                rawIdx, rconn, (unsigned long long)rqid, kr, (unsigned long long)rso[0],
                ((uint32_t*)buf.contents)[0], ((uint32_t*)buf.contents)[1]);
        fflush(lf);
        IOServiceClose(rconn);
    }
    fclose(lf);
    exit(0);
}
