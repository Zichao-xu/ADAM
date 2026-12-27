#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <unistd.h>
#include <cstring>

extern "C" NSString* UATRunQuickSelProbe(void) {
    @autoreleasepool {
        NSMutableString* out = [NSMutableString string];
        io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
        io_connect_t conn = IO_OBJECT_NULL;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
        [out appendFormat:@"open kr=0x%x\n", kr];
        if (kr != KERN_SUCCESS) return out;

        // 1. sel 6 with exact size 0x410 and various +0x30 values
        uint32_t szs[3] = {0x410u, 0x420u, 0x400u};
        for (int si = 0; si < 3; ++si) {
            uint32_t sz = szs[si];
            uint8_t in[0x600] = {0}, outB[64] = {0};
            size_t outSz = sizeof(outB);
            kr = IOConnectCallStructMethod(conn, 6, in, sz, outB, &outSz);
            uint64_t qid = 0, f550 = 0; memcpy(&qid, outB, 8); memcpy(&f550, outB+8, 8);
            [out appendFormat:@"sel6 sz=0x%x zero-in kr=0x%x outSz=%zu qid=%llu f550=0x%llx\n", sz, kr, outSz, qid, f550];
            if (kr == KERN_SUCCESS && qid) {
                uint64_t q = qid;
                kern_return_t kd = IOConnectCallScalarMethod(conn, 7, &q, 1, NULL, NULL);
                [out appendFormat:@"  sel7 del q=%llu kr=0x%x\n", q, kd];
            }
        }
        uint32_t vals30[5] = {0x20, 0x40, 0x100, 0x1000, 0x10000};
        for (int i = 0; i < 5; ++i) {
            uint8_t in[0x410] = {0}, outB[64] = {0};
            size_t outSz = sizeof(outB);
            memcpy(in + 0x30, &vals30[i], 4);
            kr = IOConnectCallStructMethod(conn, 6, in, sizeof(in), outB, &outSz);
            uint64_t qid = 0; memcpy(&qid, outB, 8);
            [out appendFormat:@"sel6 sz=0x410 +30=0x%x kr=0x%x qid=%llu\n", vals30[i], kr, qid];
            if (kr == KERN_SUCCESS && qid) {
                uint64_t q = qid;
                IOConnectCallScalarMethod(conn, 7, &q, 1, NULL, NULL);
            }
        }

        // 2. sel 55 (sIn=0, stIn=0, sOut=0, stOut=0)
        kern_return_t kr55 = IOConnectCallStructMethod(conn, 55, NULL, 0, NULL, NULL);
        [out appendFormat:@"sel55 kr=0x%x\n", kr55];

        IOServiceClose(conn);
        IOObjectRelease(svc);
        return out;
    }
}
