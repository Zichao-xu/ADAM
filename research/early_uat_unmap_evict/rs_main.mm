#import <Foundation/Foundation.h>
extern "C" NSString* RunRSPTest(uint32_t, uint32_t);
int main() { @autoreleasepool {
  NSLog(@"%@", RunRSPTest(65536, 200));
  NSLog(@"%@", RunRSPTest(1048576, 100));
} return 0; }
