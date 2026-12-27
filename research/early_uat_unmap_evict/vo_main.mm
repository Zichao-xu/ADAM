#import <Foundation/Foundation.h>
extern "C" NSString* UATRunVAOracle(uint32_t doWrite);
int main(int argc, char** argv) {
    @autoreleasepool { NSLog(@"%@", UATRunVAOracle(argc > 1 ? 1 : 0)); }
    return 0;
}
