#import <Foundation/Foundation.h>
#import "StaleProbeV3.h"
int main() { @autoreleasepool {
  NSLog(@"%@", UATRunStaleProbeV3(0, 0, 100, 65536, 1048576, 32, 0));
  NSLog(@"%@", UATRunStaleProbeV3(1, 0, 100, 65536, 65536, 64, 0));
  NSLog(@"%@", UATRunStaleProbeV3(0, 2, 100, 65536, 1048576, 32, 0));
} return 0; }
