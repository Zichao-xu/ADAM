#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdio.h>
#include "mtl_multi_gart.h"
extern "C" void STO_RegisterQueueDevice(void*, void*);

static void **gDevs = NULL;
static void **gQs = NULL;
static uint32_t gCount = 0;

extern "C" uint32_t MTLMG_CreateDevices(uint32_t count, void **outDevices) {
    if (gDevs) MTLMG_ReleaseAll();
    id<MTLDevice> defDev = MTLCreateSystemDefaultDevice();
    if (!defDev) return 0;
    Class cls = object_getClass(defDev); // concrete AGX subclass, NOT _MTLDevice base
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAccelerator"));
    if (!svc) {
        // fallback: match first IOGPU service class name containing "AGXAccelerator"
        svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG15X"));
    }
    SEL sInit = NSSelectorFromString(@"initWithAcceleratorPort:");
    if (![cls instancesRespondToSelector:sInit] || !svc) { printf("MTLMG: no initWithAcceleratorPort or svc\n"); return 0; }
    gDevs = (void**)calloc(count, sizeof(void*));
    gQs = (void**)calloc(count, sizeof(void*));
    gCount = count;
    uint32_t made = 0;
    for (uint32_t k = 0; k < count; k++) {
        id<MTLDevice> d = ((id(*)(id,SEL,io_service_t))objc_msgSend)([cls alloc], sInit, svc);
        if (!d) break;
        id<MTLCommandQueue> q = [d newCommandQueue];
        if (!q) break;
        CFRetain((__bridge CFTypeRef)d);
        CFRetain((__bridge CFTypeRef)q);
        gDevs[k] = (__bridge void*)d;
        gQs[k] = (__bridge void*)q;
        STO_RegisterQueueDevice((__bridge void*)q, (__bridge void*)d);
        if (outDevices) outDevices[k] = (__bridge_retained void*)d;
        made++;
    }
    return made;
}
extern "C" uint32_t MTLMG_DeviceConnect(uint32_t idx) {
    if (idx >= gCount || !gDevs[idx]) return 0;
    id<MTLDevice> dev = (__bridge id<MTLDevice>)gDevs[idx];
    void *dref = NULL;
    for (Class c = object_getClass(dev); c; c = class_getSuperclass(c)) {
        Ivar iv = class_getInstanceVariable(c, "_deviceRef");
        if (iv) { dref = *(void**)((uint8_t*)(__bridge void*)dev + ivar_getOffset(iv)); break; }
    }
    return dref ? *(uint32_t*)((uint8_t*)dref + 0x14) : 0;
}
extern "C" void *MTLMG_DeviceQueue(uint32_t idx) {
    if (idx >= gCount || !gQs[idx]) return NULL;
    return gQs[idx];
}
extern "C" void MTLMG_ReleaseAll(void) {
    for (uint32_t i = 0; i < gCount; i++) { if (gQs[i]) CFRelease(gQs[i]); if (gDevs[i]) CFRelease(gDevs[i]); }
    free(gDevs); free(gQs); gDevs = NULL; gQs = NULL; gCount = 0;
}
