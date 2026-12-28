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
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"res.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);

    dlopen("/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU", RTLD_NOW | RTLD_GLOBAL);
    DevCreateFn pDevCreate = (DevCreateFn)dlsym(RTLD_DEFAULT, "IOGPUDeviceCreate");
    ResCreateFn pResCreate = (ResCreateFn)dlsym(RTLD_DEFAULT, "IOGPUResourceCreate");
    GetU64Fn pGetGPUVA = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetGPUVirtualAddress");
    GetU64Fn pGetData = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetDataBytes");
    GetU64Fn pGetShared = (GetU64Fn)dlsym(RTLD_DEFAULT, "IOGPUResourceGetClientShared");
    fprintf(f, "syms: %p %p %p %p %p\n", pDevCreate, pResCreate, pGetGPUVA, pGetData, pGetShared);

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    void* dref = pDevCreate(svc);
    fprintf(f, "dref=%p conn=%#x\n", dref, *(uint32_t*)((char*)dref+0x14));

    // Build input desc (from caller disasm: x22 buffer; [x22]=type (3 for shmem alloc?), [x22+0x14]=flags, [x22+0x38]=align/size, [x22+0x48]=size)
    for (int t = 0; t < 4; t++) {
        uint8_t desc[0x200] = {0};
        uint32_t type = (t == 0 ? 0x40 : (t == 1 ? 0x3 : (t == 2 ? 0x1 : 0x0)));
        *(uint32_t*)(desc+0) = type;
        *(uint32_t*)(desc+0x14) = 0x10; // flags
        *(uint32_t*)(desc+0x38) = 0x40; // alignment (from caller: w23)
        *(uint64_t*)(desc+0x48) = 0x4000; // size
        uint32_t outSize = *(uint32_t*)((char*)dref + 0x34) + 0x58 + 0x200;
        if (outSize > 0x1000) outSize = 0x1000;
        void* r = pResCreate(dref, desc, outSize);
        fprintf(f, "type=%#x -> r=%p\n", type, r);
        if (r) {
            uint64_t gpuva = pGetGPUVA(r), data = pGetData(r), shared = pGetShared(r);
            fprintf(f, "   gpuVA=%#llx data=%#llx shared=%#llx\n", (unsigned long long)gpuva, (unsigned long long)data, (unsigned long long)shared);
            if (data) { memset((void*)data, 0xab, 64); }
        }
    }
    fprintf(f, "done\n");
    fclose(f);
    return 0;
}
