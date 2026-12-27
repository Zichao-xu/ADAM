#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
extern "C" NSString* UATRunUnmapAtomicSweep(uint32_t);
int main() { @autoreleasepool { NSLog(@"\n%@", UATRunUnmapAtomicSweep(65536)); } return 0; }
