#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

static void logf2(FILE* f, const char* fmt, ...) {
    char buf[1024]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(stderr, "%s", buf); if (f) { fprintf(f, "%s", buf); fflush(f); }
}

static io_connect_t conn;
static uint64_t qid;

static void setupRaw(void) {
    conn = 0; qid = 0;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
    uint8_t qIn[0x410] = {0}, qOut[16] = {0}; size_t qOutSz = 16;
    kern_return_t kr6 = IOConnectCallMethod(conn, 6, NULL, 0, qIn, 0x410, NULL, NULL, qOut, &qOutSz);
    qid = *(uint64_t*)qOut;
    uint64_t nsIn[2] = {0x100, 0x28}; uint8_t nOut[16] = {0}; size_t nOutSz = 16;
    kern_return_t kr14 = IOConnectCallMethod(conn, 14, nsIn, 2, NULL, 0, NULL, NULL, nOut, &nOutSz);
    uint64_t nqId = *(uint32_t*)(nOut + 8);
    uint64_t bIn[2] = {qid, nqId};
    kern_return_t kr24 = IOConnectCallMethod(conn, 24, bIn, 2, NULL, 0, NULL, NULL, NULL, NULL);
    fprintf(stderr, "setupRaw open=%#x sel6=%#x qid=%llu sel14=%#x sel24=%#x\n", kr, kr6, (unsigned long long)qid, kr14, kr24);
}

static void makeShmems(uint64_t* vA, uint32_t* rA, uint64_t* vB, uint32_t* rB) {
    uint64_t in[2]={1, 0x10000}; uint8_t o1[16]={0}, o2[16]={0}; size_t s1=16,s2=16;
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, o1, &s1);
    IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, o2, &s2);
    *vA=*(uint64_t*)o1; *rA=*(uint32_t*)(o1+12);
    *vB=*(uint64_t*)o2; *rB=*(uint32_t*)(o2+12);
}

// Build type-0 segment list in shB: header(0x10) + seg0(0x20)
static void buildSegList(uint8_t* shB, uint32_t segCount, uint32_t start, uint32_t end, uint32_t ctrlLow, uint32_t segCountField) {
    memset(shB, 0, 0x100);
    *(uint32_t*)(shB + 8) = segCount;
    *(uint32_t*)(shB + 12) = segCountField; // must be 0 (high 6 bits checked in outer? actually [shB+0xc] checked lsr 0x1a at 0xa0ac304? no that's [x28+0x1c])
    // Note: at 0xa0ac284 ldr w9,[x25,#8] = segment count; 0xa0ac300 ldr w8,[x28,#0x1c] where x28 = shB+0x10
    *(uint32_t*)(shB + 0x10 + 0) = 0; // tag low (u64)
    *(uint32_t*)(shB + 0x10 + 8) = start; // w24 = start in shA
    *(uint32_t*)(shB + 0x10 + 12) = end;  // w25 = end in shA
    *(uint32_t*)(shB + 0x10 + 16) = 0;    // kc_off = 0
    *(uint32_t*)(shB + 0x10 + 28) = 0;    // extra count n = 0 -> stride 0x20
    (void)ctrlLow;
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* lf = fopen([[docs stringByAppendingPathComponent:@"seg0_probe.log"] UTF8String], "w");
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    id<MTLSharedEvent> ev = [dev newSharedEvent];
    uint32_t evPort = *(uint32_t*)((char*)(__bridge void*)ev + 8);

    // Test cases: each uses a brand-new connection + queue + shmems
    // Case 0: Positive control via type 1 SignalEvent (sanity)
    // Case 1: Type 0 (ctrl=0x80000000) with shA[0]=SignalEvent (wrong parser, expect status=10 or 0 with sigEv unchanged) + 3D block {0x10000, 8}
    // Case 2: Type 0 (ctrl=0x80000000) with shA = {0x10000, size=0x20} padded -> expect 0x100 from 0x855bf94
    // Case 3: Type 0 (ctrl=0x80000010 or len) variant to test non-zero w27 type-0 branch
    for (int t = 0; t < 4; t++) {
        setupRaw();
        uint64_t vaA, vaB; uint32_t ridA, ridB;
        makeShmems(&vaA, &ridA, &vaB, &ridB);
        memset((void*)vaA, 0, 0x1000); memset((void*)vaB, 0, 0x1000);

        if (t == 0) {
            // positive control
            uint8_t* a = (uint8_t*)vaA;
            *(uint32_t*)a = 3; *(uint32_t*)(a+4) = 0x18;
            *(uint32_t*)(a+8) = evPort; *(uint64_t*)(a+16) = 1001;
            uint8_t* b = (uint8_t*)vaB;
            *(uint32_t*)(b+8) = 1; *(uint32_t*)(b+12) = 0xc0000001;
            *(uint32_t*)(b+16) = 0; *(uint32_t*)(b+20) = 0x18;
        } else if (t == 1) {
            // Type 0, seg [0, 8): {0x10000, 8}
            *(uint32_t*)vaA = 0x10000; *(uint32_t*)(vaA+4) = 8;
            buildSegList((uint8_t*)vaB, 1, 0, 8, 0, 0);
        } else if (t == 2) {
            // Type 0, seg [0, 0x20): {0x10000, 0x20}
            *(uint32_t*)vaA = 0x10000; *(uint32_t*)(vaA+4) = 0x20;
            buildSegList((uint8_t*)vaB, 1, 0, 0x20, 0, 0);
        } else if (t == 3) {
            // Type 0 outer with ctrl = 0x80000030 (w27=0x30 != 0) -> outer calls vt+0xa8 directly too? check 0xa0ae438
            // Actually in 0xa0ae330 type-0 non-zero w27 ALSO jumps to 0xa0ae438 which calls vt+0xa8!
            // Difference: x1 = [sp,#0x18] = rec in both cases. Let's verify!
            *(uint32_t*)vaA = 0x10000; *(uint32_t*)(vaA+4) = 0x20;
            buildSegList((uint8_t*)vaB, 1, 0, 0x20, 0, 0);
            *(uint32_t*)((uint8_t*)vaB + 12) = 0x80000030;
        }

        uint8_t rec[0x40]={0}; *(uint32_t*)rec=ridA; *(uint32_t*)(rec+4)=ridB; *(uint32_t*)(rec+8)=0;
        uint64_t si[4]={qid,0,1,0x40}; uint64_t so[1]={0xdeadbeef}; uint32_t soc=1;
        kern_return_t kr = IOConnectCallMethod(conn, 25, si, 4, rec, 0x40, so, &soc, NULL, NULL);
        usleep(100*1000);
        logf2(lf, "T%d kr=%#x status=%llu (0x%llx) sigEv=%llu\n", t, kr, (unsigned long long)so[0], (unsigned long long)so[0], (unsigned long long)ev.signaledValue);
        IOServiceClose(conn);
    }
    if(lf) fclose(lf);
    exit(0);
}
