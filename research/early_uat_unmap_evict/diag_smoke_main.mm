#import <Foundation/Foundation.h>
#import "UATUnmapDiag.h"
int main() { @autoreleasepool {
  for (uint32_t m = 0; m < 3; m++) NSLog(@"%@", UATRunUnmapDiag(m, 50, 65536, 32));
} return 0; }
