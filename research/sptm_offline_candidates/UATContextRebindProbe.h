#pragma once
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct UATCtxRebindConfig {
    uint32_t trials;              // e.g. 200
    uint32_t bufBytes;            // multiple of 16384, e.g. 65536
    uint32_t timeoutMs;           // bounded GPU wait, e.g. 200
    uint32_t interQueueDelayUs;   // optional us delay between destroying queue A and creating queue B (0 = immediate)
} UATCtxRebindConfig;

typedef struct UATCtxRebindResult {
    uint32_t trialsRun;
    uint32_t warmSuccess;
    uint32_t warmFailed;
    uint32_t queueAReleaseDeferred;  // queue A still alive after inner pool drain (couldn't force teardown)
    uint32_t probeCompleted;         // queue B raw store to old VA completed without Metal error
    uint32_t probeFaults;            // queue B raw store faulted (expected when ASID flush succeeded and VA unmapped)
    uint32_t probeTimeouts;
    uint32_t controlWroteBufA;       // sacrificial cold queue also reached bufA (shared mapping / other reason)
    uint32_t staleCtxHits;           // UNAMBIGUOUS: queue B wrote magic into bufA, AND control fresh queue could NOT
    uint32_t trialsWithStaleHit;
    uint64_t firstStaleTrial;        // UINT64_MAX if none
    uint64_t firstStaleVA;           // bufA old gpuAddress that was hit
    double elapsedMs;
} UATCtxRebindResult;

UATCtxRebindConfig UATMakeDefaultCtxRebindConfig(void);
UATCtxRebindResult UATRunContextRebindProbe(UATCtxRebindConfig cfg);
NSString* UATFormatCtxRebindResult(const UATCtxRebindResult& r);

#ifdef __cplusplus
}
#endif
