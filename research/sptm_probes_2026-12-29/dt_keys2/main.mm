#import <IOKit/IOKitLib.h>
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <unistd.h>

static void logline(const char* fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(stderr, "%s", buf);
    fflush(stderr);
}

static void printVal(NSString* k, id v, const char* src) {
    if ([v isKindOfClass:[NSData class]]) {
        NSData* d = (NSData*)v;
        NSString* hx = [[d subdataWithRange:NSMakeRange(0, MIN((NSUInteger)16, d.length))] description];
        logline("[DT2] %s %s = data[%lu] %s\n", src, k.UTF8String, (unsigned long)d.length, hx.UTF8String);
    } else if ([v isKindOfClass:[NSNumber class]]) {
        logline("[DT2] %s %s = num %llu (0x%llx)\n", src, k.UTF8String, [v unsignedLongLongValue], [v unsignedLongLongValue]);
    } else {
        logline("[DT2] %s %s = %s\n", src, k.UTF8String, [[v description] UTF8String]);
    }
}

static void checkNode(const char* path, NSArray<NSString*>* directKeys) {
    io_registry_entry_t e = IORegistryEntryFromPath(kIOMainPortDefault, path);
    if (!e) { logline("[DT2] no entry %s\n", path); return; }
    CFMutableDictionaryRef props = NULL;
    if (IORegistryEntryCreateCFProperties(e, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
        NSDictionary* d = (__bridge_transfer NSDictionary*)props;
        logline("[DT2] ENUM %s count=%lu\n", path, (unsigned long)d.count);
        for (NSString* k in d) printVal(k, d[k], path);
    }
    for (NSString* k in directKeys) {
        CFTypeRef v = IORegistryEntryCreateCFProperty(e, (__bridge CFStringRef)k, kCFAllocatorDefault, 0);
        if (v) {
            printVal(k, (__bridge_transfer id)v, "DIRECT");
        } else {
            logline("[DT2] DIRECT %s %s = <null>\n", path, k.UTF8String);
        }
    }
    IOObjectRelease(e);
}

int main() {
    @autoreleasepool {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            logline("[DT2] begin\n");
            NSArray<NSString*>* keys = @[
                @"gpu-iouat", @"agx-address-space-mgmt-mode", @"issue-gmmu-tlbis-at-retype",
                @"verify-gmmu-tlbis-at-sync", @"uat-vaddr-size", @"uat-segment-limit",
                @"uat-mapping-limit", @"uat-enforce-gpu-carveout", @"gfx-shared-region-base",
                @"gfx-shared-region-size", @"avoid-tlbi-in-map", @"uat-ttbat-size"
            ];
            checkNode("IODeviceTree:/arm-io/sgx", keys);
            checkNode("IODeviceTree:/chosen", keys);
            checkNode("IODeviceTree:/arm-io", keys);
            checkNode("IODeviceTree:/", keys);
            logline("[DT2] done (exiting 0)\n");
            _exit(0);
        });
        CFRunLoopRun();
        return 0;
    }
}
