#pragma once

#import <Foundation/Foundation.h>

/// Runs a read-only userspace IOKit environment inventory and returns a plain-text
/// report suitable for direct logging. All API failures are reported as hex codes.
FOUNDATION_EXPORT NSString * _Nonnull RunUATEnvProbe(void)
    __attribute__((visibility("default")));
