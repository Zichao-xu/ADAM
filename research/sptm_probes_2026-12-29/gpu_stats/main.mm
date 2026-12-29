// gpu_stats — read AGX "GPU Stats" / AGXStatistics from the IOKit registry.
//
// Why: AGX registers SPTM event counters
//   kern.sptm.event_counters.{RETYPES, SWWA_TLBI_ASID, SWWA_TLBI_ALL,
//                             UAT_UNMAP_PROCESSED, UAT_UNMAP_MARKED, UAT_UNMAP_UNMARKED}
// and buckets their deltas into latency histograms inside AGXSPTMTelemetryWorkLoop
// (action at 0xfffffe00084e2384). If those histograms are published as an IOService
// property, we get a PURE USERSPACE observable for UAT unmap / TLBI activity —
// exactly the missing observation surface that does not require clean GPU execution.
//
// Read-only. No KRW. No GPU submission. Exits fast.

#import <IOKit/IOKitLib.h>
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>

static FILE* lf = NULL;
static void logline(const char* fmt, ...) {
    char buf[8192]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(stderr, "%s", buf);
    if (lf) { fprintf(lf, "%s", buf); fflush(lf); }
}

static void dumpValue(NSString* key, id v, int depth) {
    NSString* pad = [@"" stringByPaddingToLength:depth*2 withString:@" " startingAtIndex:0];
    if ([v isKindOfClass:[NSDictionary class]]) {
        NSDictionary* d = (NSDictionary*)v;
        logline("%s%s = dict(%lu)\n", pad.UTF8String, key.UTF8String, (unsigned long)d.count);
        if (depth < 3) {
            for (NSString* k in d) dumpValue(k, d[k], depth+1);
        }
    } else if ([v isKindOfClass:[NSArray class]]) {
        NSArray* a = (NSArray*)v;
        logline("%s%s = array(%lu)\n", pad.UTF8String, key.UTF8String, (unsigned long)a.count);
        if (depth < 3) {
            for (NSUInteger i = 0; i < a.count && i < 24; i++)
                dumpValue([NSString stringWithFormat:@"[%lu]", (unsigned long)i], a[i], depth+1);
        }
    } else if ([v isKindOfClass:[NSData class]]) {
        NSData* d = (NSData*)v;
        const uint8_t* p = (const uint8_t*)d.bytes;
        NSMutableString* hx = [NSMutableString string];
        for (NSUInteger i = 0; i < d.length && i < 64; i++) [hx appendFormat:@"%02x", p[i]];
        logline("%s%s = data[%lu] %s\n", pad.UTF8String, key.UTF8String, (unsigned long)d.length, hx.UTF8String);
        // If it looks like an array of u64 counters, print them.
        if (d.length >= 8 && d.length % 8 == 0 && d.length <= 4096) {
            NSMutableString* q = [NSMutableString string];
            NSUInteger n = d.length / 8;
            for (NSUInteger i = 0; i < n && i < 40; i++) {
                uint64_t x = 0; memcpy(&x, p + i*8, 8);
                [q appendFormat:@"%llu ", (unsigned long long)x];
            }
            logline("%s  u64[%lu]: %s\n", pad.UTF8String, (unsigned long)n, q.UTF8String);
        }
    } else if ([v isKindOfClass:[NSNumber class]]) {
        logline("%s%s = %llu (0x%llx)\n", pad.UTF8String, key.UTF8String,
                [v unsignedLongLongValue], [v unsignedLongLongValue]);
    } else {
        NSString* s = [v description];
        if (s.length > 300) s = [s substringToIndex:300];
        logline("%s%s = %s\n", pad.UTF8String, key.UTF8String, s.UTF8String);
    }
}

static void dumpService(io_service_t svc, const char* label) {
    if (!svc) { logline("[%s] no service\n", label); return; }
    io_name_t name; IORegistryEntryGetName(svc, name);
    char path[512]; IORegistryEntryGetPath(svc, kIOServicePlane, path);
    logline("\n=== [%s] name=%s path=%s ===\n", label, name, path);
    CFMutableDictionaryRef props = NULL;
    kern_return_t kr = IORegistryEntryCreateCFProperties(svc, &props, kCFAllocatorDefault, 0);
    if (kr == KERN_SUCCESS && props) {
        NSDictionary* d = (__bridge_transfer NSDictionary*)props;
        logline("[%s] ENUM count=%lu\n", label, (unsigned long)d.count);
        for (NSString* k in d) dumpValue(k, d[k], 1);
    } else {
        logline("[%s] enum failed kr=%#x\n", label, kr);
    }
    // Direct probes for the interesting keys even if filtered from the enum.
    // "Context Switch Latencies" is published under "GPU Stats" by AGX at
    // 0xfffffe000858745c and is fed by the SPTM event counters
    // (UAT_UNMAP_PROCESSED / MARKED / UNMARKED, SWWA_TLBI_ASID / ALL, RETYPES).
    NSArray<NSString*>* keys = @[
        @"GPU Stats", @"Context Switch Latencies", @"AGXStatistics",
        @"IOReportLegend", @"IOReportLegendPublic",
        @"PerformanceStatistics", @"Internal Statistics",
        @"Performance", @"CounterList", @"CounterValues", @"GPURawCounterBundle",
        @"SPTMStatistics", @"SPTM Stats", @"UAT Stats", @"ThrottleStateCounters",
        @"GPU Restart Count", @"Last GPU Restart", @"THM Counters"
    ];
    for (NSString* k in keys) {
        CFTypeRef v = IORegistryEntryCreateCFProperty(svc, (__bridge CFStringRef)k, kCFAllocatorDefault, 0);
        if (v) { logline("[%s] DIRECT hit:\n", label); dumpValue(k, (__bridge_transfer id)v, 1); }
    }
}

static void run(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    lf = fopen([[docs stringByAppendingPathComponent:@"gpu_stats.log"] UTF8String], "w");
    logline("GPU_STATS begin\n");

    // 1. The accelerator itself.
    io_service_t acc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    dumpService(acc, "AGXAcceleratorG18P");

    // 2. Walk all children of the accelerator (stats often live on a child nub).
    if (acc) {
        io_iterator_t it = 0;
        if (IORegistryEntryGetChildIterator(acc, kIOServicePlane, &it) == KERN_SUCCESS) {
            io_service_t ch;
            int n = 0;
            while ((ch = IOIteratorNext(it)) && n < 24) {
                char lbl[64]; snprintf(lbl, sizeof(lbl), "child%d", n);
                dumpService(ch, lbl);
                IOObjectRelease(ch);
                n++;
            }
            IOObjectRelease(it);
        }
    }

    // 3. Any IOReport / statistics-bearing service related to AGX.
    const char* classes[] = {"AGXStatistics", "AGXArmFirmware", "IOGPUDevice", "AGXSPTMTelemetry"};
    for (int i = 0; i < 4; i++) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(classes[i]), &it) != KERN_SUCCESS) continue;
        io_service_t s; int n = 0;
        while ((s = IOIteratorNext(it)) && n < 3) {
            dumpService(s, classes[i]);
            IOObjectRelease(s); n++;
        }
        IOObjectRelease(it);
    }

    if (acc) IOObjectRelease(acc);
    logline("\nGPU_STATS done\n");
    fclose(lf); lf = NULL;
    _exit(0);
}

int main() {
    @autoreleasepool {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ run(); });
        CFRunLoopRun();
        return 0;
    }
}