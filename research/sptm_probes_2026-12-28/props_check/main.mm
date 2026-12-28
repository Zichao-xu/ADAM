#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"props2.log"] UTF8String], "w");
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));

    // Open 3 connections (only 3, not many!) to compare read-only structs between connections
    for (int cIdx = 0; cIdx < 3; cIdx++) {
        io_connect_t conn = 0;
        IOServiceOpen(svc, mach_task_self(), 1, &conn);
        fprintf(f, "conn[%d]=%#x\n", cIdx, conn);
        uint32_t sels[5] = {2,3,4,5,26}; for (int si=0; si<5; si++) { uint32_t sel = sels[si];
            uint8_t out[1024]; memset(out, 0, sizeof(out)); size_t outSz = (sel==2?536:(sel==3?8:(sel==4?32:(sel==5?16:64))));
            uint64_t scOut[32]; uint32_t scCnt = 32;
            kern_return_t kr = IOConnectCallStructMethod(conn, sel, NULL, 0, out, &outSz);
            fprintf(f, "  sel %u struct kr=%#x outSz=%zu scCnt=%u sc=[%llx %llx] bytes:", sel, kr, outSz, scCnt, (unsigned long long)scOut[0], (unsigned long long)scOut[1]);
            for (int i = 0; i < 64 && i < (int)outSz; i += 4) {
                fprintf(f, " %08x", *(uint32_t*)(out+i));
            }
            fprintf(f, "\n");
        }
        IOServiceClose(conn);
    }
    fclose(f);
    return 0;
}
