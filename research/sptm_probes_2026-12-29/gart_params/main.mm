// GART_PARAMS — Session 24 step 5. Read the ACTUAL reclaim parameters.
// gart_reg's dumpProps found nothing on AGX/IOGPUDevice; the props may sit on
// the provider chain or /chosen boot-args. Walk the whole IOService plane
// ancestry + /chosen, and dump every gart/reclaim/purge key. Also enumerate
// our task's IOGPU user clients to locate Metal's connection.
#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <stdarg.h>
static FILE* lf=NULL;
static void logline(const char* fmt,...){char b[2048];va_list ap;va_start(ap,fmt);vsnprintf(b,sizeof b,fmt,ap);va_end(ap);fprintf(stderr,"%s",b);if(lf){fprintf(lf,"%s",b);fflush(lf);}}
static void dumpKeys(io_service_t svc,const char* tag){
    CFMutableDictionaryRef props=NULL;
    if(IORegistryEntryCreateCFProperties(svc,&props,kCFAllocatorDefault,0)!=KERN_SUCCESS||!props)return;
    NSDictionary* d=(__bridge_transfer NSDictionary*)props;
    for(NSString* k in d){
        NSString* lk=k.lowercaseString;
        if([lk containsString:@"gart"]||[lk containsString:@"reclaim"]||[lk containsString:@"purge"]||[lk containsString:@"evict"]||[lk containsString:@"boot-args"]){
            logline("%s %@ = %@\n",tag,k,d[k]);}
    }
}
static void run(void){
    NSString* docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject;
    lf=fopen([[docs stringByAppendingPathComponent:@"gart_params.log"] UTF8String],"w");
    logline("GART_PARAMS begin\n");
    // /chosen boot-args
    io_service_t chosen=IORegistryEntryFromPath(kIOMainPortDefault,"IODeviceTree:/chosen");
    if(chosen){dumpKeys(chosen,"chosen");IOObjectRelease(chosen);}
    // walk AGX ancestry
    io_service_t acc=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("AGXAcceleratorG18P"));
    if(acc){
        io_service_t cur=acc; int depth=0;
        while(cur&&depth<10){
            io_name_t name; IORegistryEntryGetName(cur,name);
            char tag[128]; snprintf(tag,sizeof tag,"L%d:%s",depth,name);
            dumpKeys(cur,tag);
            io_service_t parent=0;
            if(IORegistryEntryGetParentEntry(cur,kIOServicePlane,&parent)!=KERN_SUCCESS)break;
            if(cur!=acc)IOObjectRelease(cur);
            cur=parent; depth++;
        }
        if(cur&&cur!=acc)IOObjectRelease(cur);
        // children too
        io_iterator_t it;
        if(IORegistryEntryGetChildIterator(acc,kIOServicePlane,&it)==KERN_SUCCESS){
            io_service_t ch;int n=0;
            while((ch=IOIteratorNext(it))&&n<12){
                io_name_t name;IORegistryEntryGetName(ch,name);
                char tag[128];snprintf(tag,sizeof tag,"child:%s",name);
                dumpKeys(ch,tag);IOObjectRelease(ch);n++;}
            IOObjectRelease(it);}
        IOObjectRelease(acc);
    }
    // also IOGPUFamily / IOGPU entries by name
    const char* classes[]={"IOGPUFamily","IOGPUDevice","AGXFamilyAccelerator","AppleG18P"};
    for(int ci=0;ci<4;ci++){const char* cls=classes[ci];
        io_service_t s=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching(cls));
        if(s){dumpKeys(s,cls);IOObjectRelease(s);}
    }
    logline("GART_PARAMS done\n");
    fclose(lf);_exit(0);
}
int main(void){@autoreleasepool{dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{run();});dispatch_main();}return 0;}
