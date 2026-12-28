#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>

typedef void* (*DevCreateFn)(io_service_t);
typedef void* (*QCCreateFn)(void*, const void*, uint32_t);

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"devs3.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    DevCreateFn pCreate = (DevCreateFn)dlsym(RTLD_DEFAULT, "IOGPUDeviceCreate");
    QCCreateFn pQCreate = (QCCreateFn)dlsym(RTLD_DEFAULT, "IOGPUCommandQueueCreate");

    // Test 1: IOGPUDeviceCreate + IOGPUCommandQueueCreate on fresh dref (safe per known IOGPU API)
    for (int i = 0; i < 3; i++) {
        void* dref = pCreate(svc);
        uint8_t qIn[0x410] = {0};
        void* q = pQCreate ? pQCreate(dref, qIn, 0) : NULL;
        fprintf(f, "pCreate dref=%p conn=%#x -> q=%p\n", dref, *(uint32_t*)((char*)dref+0x14), q);
        if (q) {
            uint64_t qbuf[8];
            memcpy(qbuf, q, 64);
            fprintf(f, "   q: %016llx %016llx %016llx %016llx\n", (unsigned long long)qbuf[0], (unsigned long long)qbuf[1], (unsigned long long)qbuf[2], (unsigned long long)qbuf[3]);
        }
    }

    // Test 2: AGXMetalG18P class of default device - find real class name
    Class realCls = [MTLCreateSystemDefaultDevice() class];
    fprintf(f, "default MTLDevice class = %s\n", class_getName(realCls));
    // Its superclass chain class names:
    for (Class c = realCls; c; c = class_getSuperclass(c)) {
        fprintf(f, "   super: %s\n", class_getName(c));
    }
    fclose(f);
    return 0;
}
