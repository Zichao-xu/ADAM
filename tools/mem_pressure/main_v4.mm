// MEM_PRESSURE v4 — MTLBuffer Private 全量驻留版 (T8150, 24A437)
// v3 教训：sel8 GVA 写入未落地（wire 只 +243MB / 7.5GB touched）。
// v4 回归已验证路径：MTLBuffer Private + blit fill 全量写（S24 wire_fail 证明可驻留，
// 3072MB 才 jetsam）。加 increased-memory-limit entitlement 后上限更高。
// 策略：64MB Private buffer × N，每个 blit fill 全量；分档逼近 free 地板；HOLD 维持。
#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/sysctl.h>
#include <mach/mach.h>

static FILE* lf;
static void logline(const char* fmt,...){char b[2048];va_list ap;va_start(ap,fmt);vsnprintf(b,sizeof b,fmt,ap);va_end(ap);fprintf(stderr,"%s",b);if(lf){fprintf(lf,"%s",b);fflush(lf);}}

static uint64_t readRecoveryCount(void){
    io_service_t acc=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("AGXAcceleratorG18P"));
    if(!acc) return 0;
    uint64_t rc=0;
    CFTypeRef ref=IORegistryEntryCreateCFProperty(acc,CFSTR("PerformanceStatistics"),kCFAllocatorDefault,0);
    if(ref&&CFGetTypeID(ref)==CFDictionaryGetTypeID()){
        CFNumberRef n=(CFNumberRef)CFDictionaryGetValue((CFDictionaryRef)ref,CFSTR("recoveryCount"));
        if(n) CFNumberGetValue(n,kCFNumberSInt64Type,&rc);
        CFRelease(ref);
    }
    if(acc) IOObjectRelease(acc);
    return rc;
}
static void getMem(int64_t* freeP,int64_t* compP,int64_t* wireP){
    static mach_port_t h=0; if(!h) h=mach_host_self();
    static vm_statistics64_data_t v; static mach_msg_type_number_t c=HOST_VM_INFO64_COUNT;
    if(host_statistics64(h,HOST_VM_INFO64,(host_info64_t)&v,&c)==KERN_SUCCESS){
        if(freeP)*freeP=v.free_count; if(compP)*compP=v.compressor_page_count;
        if(wireP)*wireP=v.wire_count;
    }
}
static int64_t memLevel(void){
    int32_t lvl=0; size_t sz=sizeof lvl;
    sysctlbyname("kern.memorystatus_level",&lvl,&sz,NULL,0);
    return lvl;
}
static int64_t selfFootprint(void){
    task_vm_info_data_t tvi; mach_msg_type_number_t c=TASK_VM_INFO_COUNT;
    if(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&tvi,&c)!=KERN_SUCCESS) return -1;
    return (int64_t)(tvi.phys_footprint/16384);
}
static void dump(const char* tag){
    int64_t f,c,w; getMem(&f,&c,&w);
    logline("%s free=%.0fMB comp=%.0fMB wire=%.0fMB lvl=%d fp=%.0fMB\n",
        tag,f*16384.0/1048576.0,c*16384.0/1048576.0,w*16384.0/1048576.0,
        (int)memLevel(),selfFootprint()*16384.0/1048576.0);
}

static id<MTLDevice> gDev;
static id<MTLCommandQueue> gQ;

// blit fill entire buffer with pattern (wires all pages)
static int fillBuf(id<MTLBuffer> buf,id<MTLBuffer> src,NSUInteger srcLen){
    id<MTLCommandBuffer> cb=[gQ commandBuffer];
    id<MTLBlitCommandEncoder> be=[cb blitCommandEncoder];
    NSUInteger total=buf.length;
    NSUInteger off=0;
    while(off<total){
        NSUInteger chunk=MIN(srcLen,total-off);
        [be copyFromBuffer:src sourceOffset:0 toBuffer:buf destinationOffset:off size:chunk];
        off+=chunk;
    }
    [be endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    return (cb.status==MTLCommandBufferStatusCompleted)?0:-1;
}

int main(int argc,char**argv){
    @autoreleasepool{
    NSString* docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject;
    lf=fopen([[docs stringByAppendingPathComponent:@"mem_pressure.log"] UTF8String],"w");
    int targetMB=argc>1?atoi(argv[1]):90;
    int maxRounds=argc>2?atoi(argv[2]):120;
    logline("MEM_PRESSURE v4 begin target_free=%dMB maxRounds=%d\n",targetMB,maxRounds);
    uint64_t rec0=readRecoveryCount();
    dump("P0-baseline");

    gDev=MTLCreateSystemDefaultDevice();
    if(!gDev){logline("no dev\n");fclose(lf);return 1;}
    gQ=[gDev newCommandQueue];
    // 1MB shared source filled with pattern
    id<MTLBuffer> src=[gDev newBufferWithLength:1<<20 options:MTLResourceStorageModeShared];
    memset(src.contents,0x5A,1<<20);

    NSMutableArray* hold=[NSMutableArray array];
    int ok=0, fail=0;
    int64_t fp0=selfFootprint();
    for(int r=0;r<maxRounds;r++){
        id<MTLBuffer> P=[gDev newBufferWithLength:64<<20 options:MTLResourceStorageModePrivate];
        if(!P){logline("A alloc FAIL r=%d\n",r);fail++;break;}
        int st=fillBuf(P,src,1<<20);
        if(st!=0){logline("A fill FAIL r=%d\n",r);fail++;break;}
        ok++; [hold addObject:P];
        if(r%4==3){
            dump("A-progress");
            int64_t f,c,w; getMem(&f,&c,&w);
            if(f*16384.0/1048576.0 < targetMB){
                logline("A TARGET REACHED free=%.0fMB after %d rounds\n",f*16384.0/1048576.0,r+1);
                break;
            }
            if(memLevel()<15){logline("A lvl floor %d stop\n",(int)memLevel());break;}
        }
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("A ABORT recDelta=%lld r=%d\n",(long long)(rc-rec0),r);break;}
    }
    logline("A RESULT ok=%d fail=%d held=%luMB fpDelta=%lldMB\n",ok,fail,(unsigned long)ok*64,(long long)(selfFootprint()-fp0));
    dump("A-final");

    dump("HOLD-start");
    for(int t=0;t<45;t++){
        sleep(2);
        if(t%5==4) dump("HOLD-tick");
    }
    dump("HOLD-end");
    uint64_t recZ=readRecoveryCount();
    logline("FINAL recovery=%llu delta=%lld\n",(unsigned long long)recZ,(long long)(recZ-rec0));
    fclose(lf);
    return 0;
    }}
