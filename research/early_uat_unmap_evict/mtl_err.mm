#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
int main(int argc, char** argv) { @autoreleasepool {
  NSString* s = [NSString stringWithContentsOfFile:@"/tmp/uat_device_run/ashader.metal" encoding:NSUTF8StringEncoding error:nil];
  id<MTLDevice> d = MTLCreateSystemDefaultDevice();
  NSError* e = nil;
  id<MTLLibrary> l = [d newLibraryWithSource:s options:nil error:&e];
  NSLog(@"lib=%@ err=%@", l, e);
} return 0; }
