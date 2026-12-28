#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef void* (*DevCreateFn)(io_service_t);
typedef void* (*ResCreateFn)(void*, const void*, uint32_t);
typedef uint64_t (*GetU64Fn)(void*);

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"blit_raw.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);
    dlopen("/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU", RTLD_NOW | RTLD_GLOBAL);

    DevCreateFn pDevCreate = (DevCreateFn)dlsym(RTLD_DEFAULT, "IOGPUDeviceCreate");
    ResCreateFn pResCreate = (ResCreateFn)dlsym(RTLD_DEFAULT, "IOGPUResourceCreate");
    GetU64Fn pGetGPUVA = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetGPUVirtualAddress");
    GetU64Fn pGetData = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetDataBytes");
    GetU64Fn pGetShared = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetClientShared");

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    void* dref = pDevCreate(svc);
    uint32_t conn = *(uint32_t*)((char*)dref + 0x14);
    fprintf(f, "dref=%p conn=%#x\n", dref, conn);

    // Create resource on this connection (try type=0x40 with flag=0x30 and alignment 0x40)
    uint8_t desc[0x200] = {0};
    *(uint32_t*)(desc+0) = 0; // type 0 worked before and gave GPUVA
    *(uint32_t*)(desc+0x14) = 0x10;
    *(uint32_t*)(desc+0x38) = 0x40;
    *(uint64_t*)(desc+0x48) = 0x4000;
    uint32_t outSize = *(uint32_t*)((char*)dref + 0x34) + 0x58 + 0x200;
    void* r = pResCreate(dref, desc, outSize > 0x1000 ? 0x1000 : outSize);
    uint64_t gpuVA = pGetGPUVA(r), cpuData = pGetData(r), shared = pGetShared(r);
    fprintf(f, "res=%p gpuVA=%#llx cpuData=%#llx shared=%#llx\n", r, (unsigned long long)gpuVA, (unsigned long long)cpuData, (unsigned long long)shared);
    if (cpuData) memset((void*)cpuData, 0x11, 256);

    // Load blitA/blitB, replace +0x3ec (and any 0x1000001ce00) with gpuVA
    NSBundle* mb = [NSBundle mainBundle];
    NSData* dA = [NSData dataWithContentsOfFile:[mb pathForResource:@"blitA" ofType:@"bin"]];
    NSData* dB = [NSData dataWithContentsOfFile:[mb pathForResource:@"blitB" ofType:@"bin"]];
    uint8_t a[0x10000], b[0x10000];
    memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
    memcpy(a, dA.bytes, 0x1000); memcpy(b, dB.bytes, 0x1000);

    uint64_t origGA = 0x1000001ce00ULL;
    for (int off = 0; off < 0x1000; off += 4) {
        if (*(uint64_t*)(a+off) == origGA) {
            fprintf(f, "patching gpuVA at shA+%#x\n", off);
            *(uint64_t*)(a+off) = gpuVA;
        }
    }

    // Build queue on conn via sel 6 using sel 14 notification queue
    uint8_t qIn[0x410]={0}, qOut[16]={0}; size_t qs=16;
    IOConnectCallMethod(conn, 6, NULL, 0, qIn, 0x410, NULL, NULL, qOut, &qs);
    uint64_t qid = *(uint64_t*)qOut;
    uint64_t ns[2]={0x100,0x28}; uint8_t no[16]={0}; size_t nsz=16;
    IOConnectCallMethod(conn, 14, ns, 2, NULL, 0, NULL, NULL, no, &nsz);
    uint64_t bIn[2]={qid, *(uint32_t*)(no+8)};
    IOConnectCallMethod(conn, 24, bIn, 2, NULL, 0, NULL, NULL, NULL, NULL);

    // Create shA/shB via sel 12 (size 0x10000 -> mapped 0x4000 per vm_region earlier! So allocate with larger size or write only 0x4000 bytes)
    uint64_t in[2]={1,0x10000}; uint8_t oA[16]={0}, oB[16]={0}; size_t sA=16, sB=16;
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, oA, &sA);
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, oB, &sB);
    uint64_t vaA = *(uint64_t*)oA, vaB = *(uint64_t*)oB;
    memset((void*)vaA, 0, 0x4000); memset((void*)vaB, 0, 0x4000);
    memcpy((void*)vaA, a, 0x1000);
    // Clean type-0 single segment in shB: segCount=1 at +8, ctrl at +0xc (use both w27=0 and w27=0x30 tested)
    *(uint32_t*)(b+0) = 0; *(uint32_t*)(b+4) = 0;
    *(uint32_t*)(b+8) = 1; *(uint32_t*)(b+12) = 0x80000030;
    *(uint32_t*)(b+0x10) = 0; *(uint32_t*)(b+0x14) = 0;
    *(uint32_t*)(b+0x18) = 0xac; *(uint32_t*)(b+0x1c) = 0x404;
    *(uint32_t*)(b+0x20) = 0; *(uint32_t*)(b+0x24) = 0; *(uint32_t*)(b+0x28) = 0; *(uint32_t*)(b+0x2c) = 0;
    memcpy((void*)vaB, b, 0x100);

    uint8_t rec[0x40]={0}; *(uint32_t*)rec = *(uint32_t*)(oA+12); *(uint32_t*)(rec+4) = *(uint32_t*)(oB+12);
    uint64_t si[4]={qid,0,1,0x40}, so[1]={0}; uint32_t soc=1;
    kern_return_t kr = IOConnectCallMethod(conn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
    usleep(500*1000);
    fprintf(f, "blit raw submit kr=%#x status=%llu\n", kr, (unsigned long long)so[0]);
    if (cpuData) {
        fprintf(f, "cpuData u32[0..7]: %08x %08x %08x %08x %08x %08x %08x %08x\n",
            ((uint32_t*)cpuData)[0], ((uint32_t*)cpuData)[1], ((uint32_t*)cpuData)[2], ((uint32_t*)cpuData)[3],
            ((uint32_t*)cpuData)[4], ((uint32_t*)cpuData)[5], ((uint32_t*)cpuData)[6], ((uint32_t*)cpuData)[7]);
    }
    fclose(f);
    return 0;
}
