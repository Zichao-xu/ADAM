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

static void makeShmems(uint64_t* vA, uint32_t* rA, uint64_t* vB, uint32_t* rB) {
    uint64_t in[2]={1, 0x10000}; uint8_t o1[16]={0}, o2[16]={0}; size_t s1=16,s2=16;
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, o1, &s1);
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, o2, &s2);
    *vA=*(uint64_t*)o1; *rA=*(uint32_t*)(o1+12);
    *vB=*(uint64_t*)o2; *rB=*(uint32_t*)(o2+12);
}

static uint64_t sendType1(uint64_t qid, const uint8_t* data, uint32_t len) {
    uint64_t vaA, vaB; uint32_t rA, rB;
    makeShmems(&vaA, &rA, &vaB, &rB);
    memset((void*)vaA, 0, 0x100); memset((void*)vaB, 0, 0x100);
    memcpy((void*)vaA, data, len);
    uint8_t* b = (uint8_t*)vaB;
    *(uint32_t*)(b+8) = 1; *(uint32_t*)(b+12) = 0xc0000001;
    *(uint32_t*)(b+16) = 0; *(uint32_t*)(b+20) = len;
    uint8_t rec[0x40]={0}; *(uint32_t*)rec = rA; *(uint32_t*)(rec+4) = rB;
    uint64_t si[4]={qid,0,1,0x40}; uint64_t so[1]={0}; uint32_t soc=1;
    IOConnectCallMethod(conn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
    return so[0];
}

static uint64_t sendSeg0(uint64_t qid, const uint8_t* compA, uint32_t lenA) {
    uint64_t vaA, vaB; uint32_t rA, rB;
    makeShmems(&vaA, &rA, &vaB, &rB);
    memset((void*)vaA, 0, 0x4000); memset((void*)vaB, 0, 0x100);
    memcpy((void*)vaA, compA, lenA);
    uint8_t* b = (uint8_t*)vaB;
    // Type 0 single segment from 0xac to 0x404
    *(uint32_t*)(b+8) = 1; *(uint32_t*)(b+12) = 0x80000000;
    *(uint32_t*)(b+0x18) = 0xac; *(uint32_t*)(b+0x1c) = lenA;
    uint8_t rec[0x40]={0}; *(uint32_t*)rec = rA; *(uint32_t*)(rec+4) = rB;
    uint64_t si[4]={qid,0,1,0x40}; uint64_t so[1]={0}; uint32_t soc=1;
    kern_return_t kr = IOConnectCallMethod(conn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
    usleep(200*1000);
    return (kr == 0) ? so[0] : (0xdead00000000ULL | kr);
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* lf = fopen([[docs stringByAppendingPathComponent:@"raw_comp.log"] UTF8String], "w");
    NSBundle* mb = [NSBundle mainBundle];
    NSData* dA = [NSData dataWithContentsOfFile:[mb pathForResource:@"compA" ofType:@"bin"]];
    NSData* compA = dA;
    fprintf(lf, "compA len=%lu\n", (unsigned long)compA.length);
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));

    // Test on 2 fresh connections to see if iOS-local compute command block runs cleanly on raw queue
    for (int c = 0; c < 2; c++) {
        IOServiceOpen(svc, mach_task_self(), 1, &conn);
        // Case 0: queue+0x548 = 0 (main GART)
        uint64_t q0 = makeQ();
        uint64_t st0 = sendSeg0(q0, (const uint8_t*)compA.bytes, 0x404);
        fprintf(lf, "conn %d mainGART (type=0): status=%#llx\n", c, (unsigned long long)st0);
        fflush(lf);
        IOServiceClose(conn);
    }

    // On a 3rd connection: switch queue+0x548 to 1,3,7 using op=9 on same queue and run compute block
    IOServiceOpen(svc, mach_task_self(), 1, &conn);
    uint64_t vals[4] = {0, 1, 3, 7};
    for (int k = 0; k < 4; k++) {
        uint64_t qk = makeQ();
        uint8_t cmd[16] = {0};
        *(uint32_t*)(cmd+0) = 9; *(uint32_t*)(cmd+4) = 16; *(uint64_t*)(cmd+8) = vals[k];
        uint64_t stSet = sendType1(qk, cmd, 16);
        uint64_t stComp = sendSeg0(qk, (const uint8_t*)compA.bytes, 0x404);
        fprintf(lf, "type=%llu: set_status=%#llx compute_seg_status=%#llx\n", (unsigned long long)vals[k], (unsigned long long)stSet, (unsigned long long)stComp);
        fflush(lf);
    }
    fclose(lf);
    exit(0);
}
