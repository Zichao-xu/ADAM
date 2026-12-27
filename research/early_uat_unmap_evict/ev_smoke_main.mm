#import <Foundation/Foundation.h>
extern "C" NSString* UATRunCacheEvictProbe(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
int main() {
    @autoreleasepool {
        NSLog(@"%@", UATRunCacheEvictProbe(0, 65536, 64, 16, 5, 1));
    }
    return 0;
}
