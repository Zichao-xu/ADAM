#pragma once

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

NS_ASSUME_NONNULL_BEGIN

@interface MetalLoadGen : NSObject

+ (instancetype)new NS_UNAVAILABLE;
- (instancetype)init NS_UNAVAILABLE;

/// Each buffer is mb MiB. Returns nil for invalid sizes or Metal setup failure.
- (nullable instancetype)initWithDevice:(id<MTLDevice>)dev
                            queueCount:(int)nq
                              bufferMB:(NSUInteger)mb;

/// Starts one asynchronous run per instance. Reports cumulative attempts and
/// errors serially on a background thread, including a final report after drain.
- (void)startChurnForSeconds:(double)secs
                     threads:(int)nthreads
                      report:(void (^ _Nullable)(NSUInteger iter, NSUInteger errs))cb;

/// Stops submission, joins the workers and drains GPU work. Safe to repeat
/// and to call from the report block. A stopped instance cannot be restarted.
- (void)stop;

@end

NS_ASSUME_NONNULL_END
