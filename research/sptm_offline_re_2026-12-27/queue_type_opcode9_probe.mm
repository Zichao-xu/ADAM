#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static io_connect_t conn;
static uint64_t makeQ(void) {
    uint8_t qIn[0x410] = {0}, qOut[16] = {0}; size_t qOutSz = 16;
    IOConnectCallMethod(conn, 6, NULL, 0, qIn, 0x410, NULL, NULL, qOut, &qOutSz);
    uint64_t qid = *(uint64_t*)qOut;
    uint64_t nsIn[2] = {0x100, 0x28}; uint8_t nOut[16] = {0}; size_t nOutSz = 16;
    IOConnectCallMethod(conn, 14, nsIn, 2, NULL, 0, NULL, NULL, nOut, &nOutSz);
    uint64_t nqId = *(uint32_t*)(nOut + 8);
    uint64_t bIn[2] = {qid, nqId};
    IOConnectCallMethod(conn, 24, bIn, 2, NULL, 0, NULL, NULL, NULL, NULL);
    return qid;
}
static uint64_t submitType1(uint64_t qid, uint32_t op, uint64_t val) {
    uint64_t in2[2] = {1, 0x10000}; uint8_t oA[16]={0}, oB[16]={0}; size_t sA=16, sB=16;
    IOConnectCallMethod(conn, 12, in2, 2, NULL, 0, NULL, NULL, oA, &sA);
    IOConnectCallMethod(conn, 12, in2, 2, NULL, 0, NULL, NULL, oB, &sB);
    uint8_t* a = (uint8_t*)*(uint64_t*)oA; uint8_t* b = (uint8_t*)*(uint64_t*)oB;
    memset(a, 0, 0x100); memset(b, 0, 0x100);
    *(uint32_t*)(a+0) = op; *(uint32_t*)(a+4) = 16; *(uint64_t*)(a+8) = val;
    *(uint32_t*)(b+8) = 1; *(uint32_t*)(b+12) = 0xc0000001;
    *(uint32_t*)(b+16) = 0; *(uint32_t*)(b+20) = 16;
    uint8_t rec[0x40]={0}; *(uint32_t*)rec = *(uint32_t*)(oA+12); *(uint32_t*)(rec+4) = *(uint32_t*)(oB+12);
    uint64_t si[4] = {qid, 0, 1, 0x40}; uint64_t so[1]={0}; uint32_t soc=1;
    kern_return_t kr = IOConnectCallMethod(conn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
    return (kr == 0) ? so[0] : (0xdead00000000ULL | kr);
}
int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* lf = fopen([[docs stringByAppendingPathComponent:@"setqtype2.log"] UTF8String], "w");
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    IOServiceOpen(svc, mach_task_self(), 1, &conn);
    uint64_t vals[] = {0, 1, 2, 3, 7, 8, 15, 16, 0x20, 100};
    for (int i = 0; i < 10; i++) {
        uint64_t qid = makeQ();
        uint64_t st = submitType1(qid, 9, vals[i]);
        fprintf(lf, "op=9 val=%llu -> status=%#llx\n", (unsigned long long)vals[i], (unsigned long long)st);
        fflush(lf);
    }
    fclose(lf);
    exit(0);
}
