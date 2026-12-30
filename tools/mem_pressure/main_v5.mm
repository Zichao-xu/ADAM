// MEM_PRESSURE v5 — 细粒度 + sustain 保活版 (T8150, 24A437)
// v4 证明 8×64MB 可到 free=70MB，但 HOLD 被 jetsam。v5：16MB/轮细粒度逼近，
// 到目标后 sustain：周期性释放最旧块+补新块（footprint 不单调涨，压力维持）。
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
static double freeMB(void){int64_t f,c,w;getMem(&f,&c,&w);return f*16384.0/1048576.0;}
static void dump(const char* tag){
    int64_t f,c,w; getMem(&f,&c,&w);
    logline("%s free=%.0fMB comp=%.0fMB wire=%.0fMB lvl=%d fp=%.0fMB\n",
        tag,f*16384.0/1048576.0,c*16384.0/1048576.0,w*16384.0/1048576.0,
        (int)memLevel(),selfFootprint()*16384.0/1048576.0);
}

static id<MTLDevice> gDev;
static id<MTLCommandQueue> gQ;
static id<MTLBuffer> gSrc;

static int fillBuf(id<MTLBuffer> buf){
    id<MTLCommandBuffer> cb=[gQ commandBuffer];
    id<MTLBlitCommandEncoder> be=[cb blitCommandEncoder];
    NSUInteger total=buf.length, off=0, srcLen=gSrc.length;
    while(off<total){
        NSUInteger chunk=MIN(srcLen,total-off);
        [be copyFromBuffer:gSrc sourceOffset:0 toBuffer:buf destinationOffset:off size:chunk];
        off+=chunk;
    }
    [be endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    return (cb.status==MTLCommandBufferStatusCompleted)?0:-1;
}
static id<MTLBuffer> newChunk(void){
    id<MTLBuffer> P=[gDev newBufferWithLength:16<<20 options:MTLResourceStorageModePrivate];
    if(!P) return nil;
    if(fillBuf(P)!=0) return nil;
    return P;
}

int main(int argc,char**argv){
    @autoreleasepool{
    NSString* docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject;
    lf=fopen([[docs stringByAppendingPathComponent:@"mem_pressure.log"] UTF8String],"w");
    int targetMB=argc>1?atoi(argv[1]):90;
    int sustainSec=argc>2?atoi(argv[2]):120;
    logline("MEM_PRESSURE v5 begin target_free=%dMB sustain=%ds\n",targetMB,sustainSec);
    uint64_t rec0=readRecoveryCount();
    dump("P0-baseline");

    gDev=MTLCreateSystemDefaultDevice();
    if(!gDev){logline("no dev\n");fclose(lf);return 1;}
    gQ=[gDev newCommandQueue];
    gSrc=[gDev newBufferWithLength:1<<20 options:MTLResourceStorageModeShared];
    memset(gSrc.contents,0x5A,1<<20);

    NSMutableArray* hold=[NSMutableArray array];
    int ok=0;
    // phase 1: ramp — 16MB chunks until free < target
    for(int r=0;r<400;r++){
        id<MTLBuffer> P=newChunk();
        if(!P){logline("RAMP alloc/fill FAIL r=%d\n",r);break;}
        ok++; [hold addObject:P];
        if(r%8==7){
            dump("RAMP");
            if(freeMB()<targetMB){logline("RAMP TARGET free=%.0fMB r=%d\n",freeMB(),r+1);break;}
            if(memLevel()<12){logline("RAMP lvl floor stop\n");break;}
        }
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("RAMP ABORT recDelta=%lld\n",(long long)(rc-rec0));break;}
    }
    logline("RAMP done ok=%d held=%luMB\n",ok,(unsigned long)ok*16);
    dump("RAMP-final");

    // phase 2: sustain — every 2s drop oldest chunk, add new one (keep pressure, cap footprint)
    dump("SUSTAIN-start");
    int cycles=0, drops=0;
    for(int t=0;t<sustainSec/2;t++){
        sleep(2);
        // drop oldest
        if(hold.count>0){
            [hold removeObjectAtIndex:0];
            drops++;
        }
        // add new if free drifted above target+40
        if(freeMB()>targetMB+40){
            id<MTLBuffer> P=newChunk();
            if(P) [hold addObject:P];
        }
        cycles++;
        if(t%5==4) dump("SUSTAIN-tick");
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("SUSTAIN ABORT recDelta=%lld\n",(long long)(rc-rec0));break;}
    }
    logline("SUSTAIN done cycles=%d drops=%d held=%luMB\n",cycles,drops,(unsigned long)hold.count*16);
    dump("SUSTAIN-end");
    uint64_t recZ=readRecoveryCount();
    logline("FINAL recovery=%llu delta=%lld\n",(unsigned long long)recZ,(long long)(recZ-rec0));
    fclose(lf);
    return 0;
    }}
