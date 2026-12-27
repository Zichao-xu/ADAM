#import "MetalLoadGen.h"

#import <dispatch/dispatch.h>
#include <atomic>
#include <cmath>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static constexpr NSUInteger kMiB = 1024 * 1024;
static constexpr NSUInteger kBufferPairs = 2;
// Bound outstanding allocations to three sets of buffers per queue.
static constexpr NSUInteger kQueueDepth = 3;

static NSString *const kCopySource =
    @"#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "kernel void copyWords(device const uint *src [[buffer(0)]],\n"
    "                      device uint *dst [[buffer(1)]],\n"
    "                      uint2 pos [[thread_position_in_grid]],\n"
    "                      uint2 grid [[threads_per_grid]]) {\n"
    "    size_t i = size_t(pos.y) * grid.x + pos.x;\n"
    "    dst[i] = src[i];\n"
    "}\n";

@implementation MetalLoadGen {
    id<MTLDevice> _device;
    NSArray<id<MTLCommandQueue>> *_queues;
    id<MTLComputePipelineState> _pipeline;
    NSUInteger _length;
    MTLSize _groups, _threads;

    std::atomic<bool> _stopping;
    std::atomic<NSUInteger> _iterations, _errors;
    dispatch_group_t _work;
    dispatch_group_t _reporting;
    NSThread *_reportThread;
}

- (instancetype)initWithDevice:(id<MTLDevice>)dev queueCount:(int)nq bufferMB:(NSUInteger)mb {
    self = [super init];
    if (!self || !dev || nq <= 0 || !mb) return nil;

    _stopping = false;
    _iterations = _errors = 0;
    _work = dispatch_group_create();
    @try {
        if (mb > dev.maxBufferLength / kMiB) return nil;
        _device = dev;
        _length = mb * kMiB;

        NSError *error = nil;
        id<MTLLibrary> library = [dev newLibraryWithSource:kCopySource options:nil error:&error];
        id<MTLFunction> function = [library newFunctionWithName:@"copyWords"];
        if (!function) return nil;
        _pipeline = [dev newComputePipelineStateWithFunction:function error:&error];
        if (!_pipeline) return nil;

        // One row per MiB keeps the grid exact even on GPUs requiring full groups.
        NSUInteger words = kMiB / sizeof(uint32_t);
        NSUInteger width = _pipeline.threadExecutionWidth;
        if (!width) return nil;
        while (words % width) --width;
        _threads = MTLSizeMake(width, 1, 1);
        _groups = MTLSizeMake(words / width, mb, 1);

        NSMutableArray<id<MTLCommandQueue>> *queues = [NSMutableArray new];
        for (int i = 0; i < nq; ++i) {
            id<MTLCommandQueue> queue = [dev newCommandQueueWithMaxCommandBufferCount:kQueueDepth];
            if (!queue) return nil;
            [queues addObject:queue];
        }
        _queues = queues;
    } @catch (NSException *exception) {
        return nil;
    }
    return self;
}

- (BOOL)encodeAndCommit:(id<MTLCommandBuffer>)cmd {
    id<MTLBuffer> shared[kBufferPairs], priv[kBufferPairs];
    for (NSUInteger i = 0; i < kBufferPairs; ++i) {
        shared[i] = [_device newBufferWithLength:_length options:MTLResourceStorageModeShared];
        priv[i] = [_device newBufferWithLength:_length options:MTLResourceStorageModePrivate];
        void *contents = shared[i].contents;
        if (!contents || !priv[i]) return NO;
        uint32_t pattern = arc4random();
        memset_pattern4(contents, &pattern, _length);
    }

    id<MTLComputeCommandEncoder> encoder = [cmd computeCommandEncoder];
    if (!encoder) return NO;
    [encoder setComputePipelineState:_pipeline];
    for (NSUInteger i = 0; i < kBufferPairs; ++i) {
        [encoder setBuffer:shared[i] offset:0 atIndex:0];
        [encoder setBuffer:priv[i] offset:0 atIndex:1];
        [encoder dispatchThreadgroups:_groups threadsPerThreadgroup:_threads];
    }
    [encoder endEncoding];

    [cmd addCompletedHandler:^(id<MTLCommandBuffer> finished) {
        @try {
            if (finished.status == MTLCommandBufferStatusError) ++self->_errors;
        } @catch (NSException *exception) {
            ++self->_errors;
        } @finally {
            dispatch_group_leave(self->_work);
        }
    }];
    dispatch_group_enter(_work);
    @try {
        [cmd commit];
    } @catch (NSException *exception) {
        dispatch_group_leave(_work);
        return NO;
    }

    switch (arc4random_uniform(4)) {
        case 0: [cmd waitUntilCompleted]; break;
        case 1: usleep(1 + arc4random_uniform(1000)); break;
        default: break;
    }
    return YES;
}

- (void)runWorker:(NSUInteger)index until:(NSTimeInterval)deadline {
    NSProcessInfo *clock = NSProcessInfo.processInfo;
    while (!_stopping.load() && clock.systemUptime < deadline) {
        @autoreleasepool {
            @try {
                // The default command buffer retains all bindings past this pool.
                id<MTLCommandBuffer> cmd = [_queues[index] commandBuffer];
                // Acquiring a slot can block while the queue is full.
                if (_stopping.load() || clock.systemUptime >= deadline) break;
                if (!cmd || ![self encodeAndCommit:cmd]) ++_errors;
            } @catch (NSException *exception) {
                ++_errors;
            }
            ++_iterations;
            index = (index + 1) % _queues.count;
        }
    }
}

- (void)drain {
    // NSThread has no join. Workers and every committed command share this group.
    dispatch_group_wait(_work, DISPATCH_TIME_FOREVER);
    @synchronized (self) {
        _queues = nil;
        _pipeline = nil;
        _device = nil;
    }
}

- (void)startChurnForSeconds:(double)secs
                     threads:(int)nthreads
                      report:(void (^)(NSUInteger, NSUInteger))cb {
    @synchronized (self) {
        if (_reporting || _stopping.load() || !std::isfinite(secs) || secs <= 0 || nthreads <= 0)
            return;
        _reporting = dispatch_group_create();
        NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + secs;
        for (int i = 0; i < nthreads; ++i) {
            NSUInteger index = static_cast<NSUInteger>(i) % _queues.count;
            dispatch_group_enter(_work);
            @try {
                NSThread *thread = [[NSThread alloc] initWithBlock:^{
                    @try {
                        @autoreleasepool {
                            [self runWorker:index until:deadline];
                        }
                    } @finally {
                        dispatch_group_leave(self->_work);
                    }
                }];
                [thread start];
            } @catch (NSException *exception) {
                ++_errors;
                dispatch_group_leave(_work);
            }
        }

        // Keep client callbacks off both worker threads and Metal completion threads.
        dispatch_group_async(_reporting, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
            @autoreleasepool {
                @synchronized (self) { self->_reportThread = NSThread.currentThread; }
                while (cb) {
                    dispatch_time_t next = dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC);
                    if (dispatch_group_wait(self->_work, next) == 0) break;
                    @autoreleasepool { cb(self->_iterations.load(), self->_errors.load()); }
                }
                [self drain];
                if (cb) cb(self->_iterations.load(), self->_errors.load());
                @synchronized (self) { self->_reportThread = nil; }
            }
        });
    }
}

- (void)stop {
    BOOL waitForReporter;
    @synchronized (self) {
        _stopping = true;
        waitForReporter = _reporting && _reportThread != NSThread.currentThread;
    }
    // The reporter drains the run before its final callback. Never join ourselves.
    if (waitForReporter) dispatch_group_wait(_reporting, DISPATCH_TIME_FOREVER);
    else [self drain];
}

@end
