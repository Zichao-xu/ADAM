#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

static FILE* lf = NULL;
static void logf2(const char* fmt, ...) {
    char buf[1024]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fprintf(lf, "%s", buf); fflush(lf);
}
static int safe_read(const void* src, void* dst, size_t n) {
    mach_vm_size_t rsz = 0; mach_vm_address_t ra = (mach_vm_address_t)src;
    vm_region_basic_info_data_64_t info; mach_msg_type_number_t c = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t port;
    if (vm_region_64(mach_task_self(), (vm_address_t*)&ra, (vm_size_t*)&rsz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &c, &port) != KERN_SUCCESS) return 0;
    if (!(info.protection & VM_PROT_READ)) return 0;
    if ((uintptr_t)src < (uintptr_t)ra || (uintptr_t)src + n > (uintptr_t)ra + rsz) return 0;
    memcpy(dst, src, n); return 1;
}

typedef void (*SubmitFn)(id, SEL, void*, unsigned long long);
static SubmitFn origSubmit = NULL;
static volatile int gDone = 0;
static int gIntercept = 0;

// Candidate pointers found from cb graph
static void* gPtrs[512];
static int gNumPtrs = 0;
static void addPtr(void* p) {
    if (!p || (uintptr_t)p < 0x100000000ULL || (uintptr_t)p >= 0x800000000ULL) return;
    for (int i=0;i<gNumPtrs;i++) if (gPtrs[i]==p) return;
    if (gNumPtrs < 512) gPtrs[gNumPtrs++] = p;
}

static int safe_read_page(const void* src, void* dst, size_t n) {
    size_t copied = 0;
    const uint8_t* s = (const uint8_t*)src; uint8_t* d = (uint8_t*)dst;
    while (copied < n) {
        uintptr_t cur = (uintptr_t)(s + copied);
        uintptr_t page = cur & ~0x3fffULL;
        size_t in_page = 0x4000 - (cur - page);
        if (in_page > n - copied) in_page = n - copied;
        mach_vm_size_t rsz = 0; mach_vm_address_t ra = (mach_vm_address_t)page;
        vm_region_basic_info_data_64_t info; mach_msg_type_number_t c = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t port;
        if (vm_region_64(mach_task_self(), (vm_address_t*)&ra, (vm_size_t*)&rsz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &c, &port) != KERN_SUCCESS) return copied > 0 ? (int)copied : 0;
        if (!(info.protection & VM_PROT_READ)) return copied > 0 ? (int)copied : 0;
        memcpy(d + copied, (const void*)cur, in_page);
        copied += in_page;
    }
    return (int)copied;
}

static void scanObj(void* obj, int depth) {
    if (!obj || depth <= 0) return;
    uint8_t buf[0x400];
    if (safe_read_page(obj, buf, sizeof(buf)) < 64) return;
    for (int off = 0; off < 0x400; off += 8) {
        uint64_t v = *(uint64_t*)(buf + off);
        if (v >= 0x100000000ULL && v < 0x400000000ULL) {
            uint8_t chk[32];
            if (safe_read_page((void*)v, chk, 32) >= 32) {
                addPtr((void*)v);
            }
        }
    }
}

static void hookedSubmit(id self, SEL _cmd, void* cbs, unsigned long long count) {
    if (!gIntercept || count < 1 || count > 16) { origSubmit(self, _cmd, cbs, count); return; }
    uint64_t iqv = 0, sub = 0, conn = 0, qid = 0;
    safe_read((char*)(__bridge void*)self + 384, &iqv, 8);
    safe_read((void*)(iqv + 0x10), &sub, 8);
    safe_read((void*)(sub + 0x14), &conn, 4);
    safe_read((void*)(iqv + 0x18), &qid, 8);
    logf2("hook count=%llu conn=%#x qid=%llu\n", count, (uint32_t)conn, (unsigned long long)qid);

    for (unsigned long long i = 0; i < count; i++) {
        id cb = ((__unsafe_unretained id*)cbs)[i];
        uint8_t rec[512]; memset(rec, 0, sizeof(rec));
        SEL fs = NSSelectorFromString(@"fillCommandBufferArgs:commandQueue:");
        ((void(*)(id, SEL, void*, id))objc_msgSend)(cb, fs, rec, self);
        logf2("cb[%llu] rec: ", i);
        for (int k=0;k<12;k++) logf2("%08x ", ((uint32_t*)rec)[k]);
        logf2("\n");

        // Collect pointers from cb, self, and rec block pointers
        addPtr((__bridge void*)cb);
        addPtr((__bridge void*)self);
        for (int k = 4; k < 12; k += 2) {
            uint64_t pv = ((uint64_t*)rec)[k/2];
            addPtr((void*)pv);
        }
        int before = gNumPtrs;
        for (int j = 0; j < before; j++) scanObj(gPtrs[j], 3);

        // For every candidate pointer, look at its first 0x80 bytes and check if it looks like command shmem content
        NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        for (int p = 0; p < gNumPtrs; p++) {
            uint8_t head[0x100];
            if (!safe_read(gPtrs[p], head, sizeof(head))) continue;
            // shmem command stream typically starts with u64 tag (like 0x5e2f...), count u32, ctrl u32 (0x4000xxxx / 0x8000xxxx / 0xc000xxxx)
            uint32_t w1 = *(uint32_t*)(head+4);
            uint32_t w2 = *(uint32_t*)(head+8);
            uint32_t w3 = *(uint32_t*)(head+12);
            int nonzero = 0; for (int z=0;z<0x100;z++) if (head[z]) nonzero++;
            if (nonzero > 8) {
                uint8_t dump[0x8000]; memset(dump, 0, sizeof(dump));
                size_t got = 0;
                for (size_t off=0; off<sizeof(dump); off+=0x4000) {
                    if (safe_read((uint8_t*)gPtrs[p]+off, dump+off, 0x4000)) got += 0x4000;
                    else break;
                }
                NSString *fn = [NSString stringWithFormat:@"shmem_%d_%p.bin", p, gPtrs[p]];
                [[NSData dataWithBytes:dump length:got] writeToFile:[dir stringByAppendingPathComponent:fn] atomically:YES];
                logf2("dumped cand[%d] %p -> %s (%zu bytes), head: %08x %08x %08x %08x\n", p, gPtrs[p], [fn UTF8String], got, w1, w2, w3, *(uint32_t*)(head+16));
            }
        }
        // Also dump pointers referenced directly in args rec? rec[0] and rec[1] are rids (1,2), not pointers.
    }
    gDone++;
    // Do NOT forward submit so shmem stays clean for potential replay
}

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    lf = fopen([[docs stringByAppendingPathComponent:@"dump_shmem.log"] UTF8String], "w");
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    id<MTLCommandQueue> q = [dev newCommandQueue];

    Class cls = [q class]; Method m = NULL;
    while (cls && !m) {
        Method found = class_getInstanceMethod(cls, NSSelectorFromString(@"_submitCommandBuffers:count:"));
        Method sm = class_getSuperclass(cls) ? class_getInstanceMethod(class_getSuperclass(cls), NSSelectorFromString(@"_submitCommandBuffers:count:")) : NULL;
        if (found && (!sm || method_getImplementation(found) != method_getImplementation(sm))) m = found;
        if (!m) cls = class_getSuperclass(cls);
    }
    origSubmit = (SubmitFn)method_getImplementation(m);
    method_setImplementation(m, (IMP)hookedSubmit);

    // Test A: compute pass that writes magic to buffer + signal
    id<MTLBuffer> buf = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
    memset(buf.contents, 0x11, 256);
    id<MTLSharedEvent> ev = [dev newSharedEvent];

    // Use blit fillBuffer (known to execute cleanly on replay)
    int before = gDone; gIntercept = 1;
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
    [blit fillBuffer:buf range:NSMakeRange(0, 256) value:0x42];
    [blit endEncoding];
    [cb encodeSignalEvent:ev value:888];
    [cb commit];
    for (int w=0; w<200 && gDone==before; w++) usleep(10*1000);
    gIntercept = 0;
    logf2("gDone=%d captured pointers=%d\n", gDone, gNumPtrs);
    fclose(lf);
    exit(0);
}
