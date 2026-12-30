// MEM_PRESSURE v8 — lvl 感知 + 硬上限版 (T8150, 24A437)
// v5 教训：free_count≠压力。jetsam 后系统 free 虚高（缓存可回收），RAMP 只看 free 会跑满。
// v6：停止条件 = lvl<20 或 free<target（先到先停）+ 总字节硬上限 2GB。
// 到压力后 HOLD 30s 供竞态实验窗口，然后主动释放退出（让系统恢复，下轮循环再来）。
#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <time.h>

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
    int lvlFloor=argc>2?atoi(argv[2]):25;
    int holdSec=argc>3?atoi(argv[3]):20;
    logline("MEM_PRESSURE v8 begin target_free=%dMB lvlFloor=%d hold=%ds runid=%ld\n",targetMB,lvlFloor,holdSec,(long)time(NULL));
    uint64_t rec0=readRecoveryCount();
    dump("P0-baseline");

    gDev=MTLCreateSystemDefaultDevice();
    if(!gDev){logline("no dev\n");fclose(lf);return 1;}
    gQ=[gDev newCommandQueue];
    gSrc=[gDev newBufferWithLength:1<<20 options:MTLResourceStorageModeShared];
    memset(gSrc.contents,0x5A,1<<20);

    NSMutableArray* hold=[NSMutableArray array];
    int ok=0;
    const int MAX_CHUNKS=320;   // 128×16MB = 2GB hard cap
    int reached=0;
    for(int r=0;r<MAX_CHUNKS;r++){
        id<MTLBuffer> P=newChunk();
        if(!P){logline("RAMP alloc/fill FAIL r=%d\n",r);break;}
        ok++; [hold addObject:P];
        if(r%4==3){
            dump("RAMP");
            double fm=freeMB(); int64_t lv=memLevel();
            if(fm<targetMB || lv<lvlFloor){
                logline("RAMP PRESSURE REACHED free=%.0fMB lvl=%d r=%d\n",fm,(int)lv,r+1);
                reached=1; break;
            }
        }
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("RAMP ABORT recDelta=%lld\n",(long long)(rc-rec0));break;}
    }
    logline("RAMP done ok=%d held=%luMB reached=%d\n",ok,(unsigned long)ok*16,reached);
    dump("RAMP-final");

    // HOLD: keep pressure for the race window
    dump("HOLD-start");
    for(int t=0;t<holdSec/2;t++){
        sleep(2);
        if(t%5==4) dump("HOLD-tick");
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("HOLD ABORT recDelta=%lld\n",(long long)(rc-rec0));break;}
    }
    dump("HOLD-end");

    // graceful release: let system recover before exit
    [hold removeAllObjects];
    usleep(500000);
    dump("RELEASED");
    uint64_t recZ=readRecoveryCount();
    logline("FINAL recovery=%llu delta=%lld\n",(unsigned long long)recZ,(long long)(recZ-rec0));
    fclose(lf);
    return 0;
    }}
