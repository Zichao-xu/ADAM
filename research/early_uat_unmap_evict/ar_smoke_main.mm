#import <Foundation/Foundation.h>
extern "C" NSString* UATRunLargeReleaseProbe(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
int main() {
    @autoreleasepool {
        NSLog(@"%@", UATRunLargeReleaseProbe(0, 0, 1, 10, 1048576, 8, 262144));
        NSLog(@"%@", UATRunLargeReleaseProbe(1, 2, 1, 10, 1048576, 8, 262144));
    }
    return 0;
}
