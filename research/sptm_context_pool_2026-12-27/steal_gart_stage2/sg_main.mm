#import <UIKit/UIKit.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include "steal_gart.h"

static void Emit(NSString *s) {
    const char *p = s.UTF8String;
    fprintf(stdout, "%s\n", p);
    fflush(stdout);
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)opts {
    // Optional stage override via UserDefaults / launch argument: -sgstage 2
    uint32_t stage = 2;
    NSArray *args = NSProcessInfo.processInfo.arguments;
    for (NSUInteger i = 0; i + 1 < args.count; i++) {
        if ([args[i] isEqualToString:@"-sgstage"]) stage = (uint32_t)strtoul([args[i+1] UTF8String], NULL, 10);
    }
    const char *modeC = "default";
    NSString *modeStr = nil;
    for (NSUInteger i = 0; i + 1 < args.count; i++) {
        if ([args[i] isEqualToString:@"-sgmode"]) modeStr = args[i+1];
    }
    modeC = modeStr ? [modeStr UTF8String] : "default";
    char *buf = (char *)calloc(1, 131072);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            Emit([NSString stringWithFormat:@"=== SG_RUN BEGIN stage=%u mode=%s ===", stage, modeC]);
            int rc = steal_gart_run_stage(stage, 0, modeC, buf, 131072);
            fprintf(stdout, "=== SG_RUN RET rc=%d ===\n", rc);
            fflush(stdout);
            usleep(300 * 1000);
            // exit(0) for stage 1; stage 2 keeps process alive so conns/GART stay open unless mode has exit
            if (!(modeC && strstr(modeC, "hold=1"))) {
                usleep(200 * 1000);
                exit(0);
            }
            for (;;) pause();
        }
    });
    return YES;
}
- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    return [[UISceneConfiguration alloc] initWithName:@"Default" sessionRole:session.role];
}
@end

int main(int argc, char **argv) { @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(AppDelegate.class)); } }
