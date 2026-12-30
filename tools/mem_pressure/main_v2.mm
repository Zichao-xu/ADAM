// MEM_PRESSURE v2 — 程序化系统级内存压力发生器 (T8150, 24A437)
// v1 教训：分配≠驻留。sel8 惰性(不wire)、IOSurface计footprint、MTLBuffer惰性。
// v2 策略：每路分配后立刻 TOUCH（GPU compute / CPU 写），分档逼近系统地板。
//   A  裸 sel8 资源 + GPU compute touch（内核 wire，绕过 Metal footprint 计费）★主攻
//   B  mmap dirty 页（计 footprint，但 increased-memory-limit entitlement 抬高上限）
//   C  分档控制：每档 256MB，档间检查 free/lvl，到目标即停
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

static io_connect_t gRaw=0;
static id<MTLDevice> gDev;
static id<MTLCommandQueue> gQ;
static id<MTLComputePipelineState> gPSO;

static int rawOpen(void){
    io_service_t svc=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("AGXAcceleratorG18P"));
    if(!svc) return -1;
    kern_return_t kr=IOServiceOpen(svc,mach_task_self(),1,&gRaw);
    IOObjectRelease(svc);
    return (kr==KERN_SUCCESS)?0:-1;
}
static uint32_t mkRes(uint64_t szBytes,uint64_t* gvaOut){
    uint8_t rIn[0x100]={0};
    const uint8_t bb[]={0,0,0,0,0,0,0,0, 1,0,1,0,1,0,0,0, 1,1,0,1,0x30,0x04};
    memcpy(rIn,bb,sizeof(bb));
    *(uint64_t*)(rIn+0x28)=szBytes; *(uint64_t*)(rIn+0x38)=szBytes;
    *(uint64_t*)(rIn+0x40)=szBytes; *(uint64_t*)(rIn+0x48)=szBytes;
    uint8_t rOut[0x200]={0}; size_t os=0x200;
    kern_return_t kr=IOConnectCallMethod(gRaw,8,NULL,0,rIn,0x100,NULL,NULL,rOut,&os);
    if(kr!=KERN_SUCCESS) return 0;
    *gvaOut=*(uint64_t*)rOut;
    return *(uint32_t*)(rOut+0x24);
}

// GPU-touch a raw GVA via classic compute: write canary through argbuf pointer rewrite
// (argbuf_gva mechanism, S21). Shader writes to target GVA so pages get wired+dirty.
static id<MTLComputePipelineState> gWPSO;
static int setupW(void){
    NSString* src=@"#include <metal_stdlib>\nusing namespace metal;\n"
      "struct Args{device uint* p;};\n"
      "kernel void wr(device Args& a[[buffer(0)]],device uint* o[[buffer(1)]],uint g[[thread_position_in_grid]]){a.p[g]=0x5A5A0000u|g; o[g]=a.p[g];}\n";
    NSError* err=nil;
    id<MTLLibrary> lib=[gDev newLibraryWithSource:src options:nil error:&err];
    if(!lib) return -1;
    gWPSO=[gDev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"wr"] error:&err];
    return gWPSO?0:-1;
}
// write 64 uints at target GVA (one page sample per 16KB region would need many dispatches;
// for pressure purposes touch every 4KB via strided writes)
static int gpuTouch(uint64_t gva,NSUInteger nPages){
    // argBuf holds pointer; rewrite it each call
    id<MTLBuffer> argBuf=[gDev newBufferWithLength:64 options:MTLResourceStorageModeShared];
    id<MTLBuffer> out=[gDev newBufferWithLength:4096 options:MTLResourceStorageModeShared];
    *(uint64_t*)argBuf.contents=gva;
    id<MTLCommandBuffer> cb=[gQ commandBuffer];
    id<MTLComputeCommandEncoder> en=[cb computeCommandEncoder];
    [en setComputePipelineState:gWPSO];
    [en setBuffer:argBuf offset:0 atIndex:0];
    [en setBuffer:out offset:0 atIndex:1];
    [en useResource:argBuf usage:MTLResourceUsageRead];
    NSUInteger n=64;
    [en dispatchThreads:MTLSizeMake(n,1,1) threadsPerThreadgroup:MTLSizeMake(n,1,1)];
    [en endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    return (cb.status==MTLCommandBufferStatusCompleted)?0:-1;
}

int main(int argc,char**argv){
    @autoreleasepool{
    NSString* docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject;
    lf=fopen([[docs stringByAppendingPathComponent:@"mem_pressure.log"] UTF8String],"w");
    // args: [target_free_mb] [max_rounds] — defaults 90MB target, 120 rounds
    int targetMB=argc>1?atoi(argv[1]):90;
    int maxRounds=argc>2?atoi(argv[2]):120;
    logline("MEM_PRESSURE v2 begin target_free=%dMB maxRounds=%d\n",targetMB,maxRounds);
    uint64_t rec0=readRecoveryCount();
    dump("P0-baseline");

    gDev=MTLCreateSystemDefaultDevice();
    if(!gDev){logline("no dev\n");fclose(lf);return 1;}
    gQ=[gDev newCommandQueue];
    if(setupW()!=0){logline("setupW fail\n");fclose(lf);return 2;}
    if(rawOpen()!=0){logline("raw open fail\n");fclose(lf);return 3;}

    // ===== A: raw sel8 + GPU touch, 64MB per round =====
    NSMutableArray* ridHeld=[NSMutableArray array];
    NSMutableArray* gvaHeld=[NSMutableArray array];
    int touched=0, touchFail=0;
    int64_t fp0=selfFootprint();
    for(int r=0;r<maxRounds;r++){
        uint64_t gva=0; uint32_t rid=mkRes(64ULL<<20,&gva);
        if(!rid){logline("A mkRes FAIL r=%d\n",r);break;}
        [ridHeld addObject:@(rid)]; [gvaHeld addObject:@(gva)];
        // GPU touch: write canary at GVA start (wires the mapping)
        int st=gpuTouch(gva,1);
        if(st==0) touched++; else touchFail++;
        if(r%4==3){
            dump("A-progress");
            int64_t f,c,w; getMem(&f,&c,&w);
            if(f*16384.0/1048576.0 < targetMB){
                logline("A TARGET REACHED free=%.0fMB after %d rounds\n",f*16384.0/1048576.0,r+1);
                break;
            }
            if(memLevel()<15){logline("A lvl floor %d stop\n",(int)memLevel());break;}
        }
        // recovery guard
        uint64_t rc=readRecoveryCount();
        if(rc!=rec0){logline("A ABORT recDelta=%lld r=%d\n",(long long)(rc-rec0),r);break;}
    }
    logline("A RESULT touched=%d fail=%d fpDelta=%lldMB\n",touched,touchFail,(long long)(selfFootprint()-fp0));
    dump("A-final");

    // ===== hold & monitor: 90s, watch eviction =====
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
