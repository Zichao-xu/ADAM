// mtl_multi_gart.h — Multiple native MTLDevice instances with independent GART + native Metal queues.
// Provided by session 53cfb4a6. Safe C/ObjC interface, no raw queue selectors needed.
#ifndef MTL_MULTI_GART_H
#define MTL_MULTI_GART_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// Creates up to 'count' independent MTLDevice instances on the matching AGX accelerator service.
// Returns number actually created (0 on failure). Each instance gets its own underlying IOKit connection,
// its own GART (VA base typically starts at 0x10000018000 for each), and supports newCommandQueue/commit/useResource.
uint32_t MTLMG_CreateDevices(uint32_t count, void **outDevices /* array of id<MTLDevice> retained */);
// Returns the io_connect_t backing the MTLDevice's IOGPUDevice (devRef+0x14), or 0.
uint32_t MTLMG_DeviceConnect(uint32_t idx);
// Returns an autoreleased/retained reference pointer to the MTLCommandQueue of instance idx (created on demand).
void *MTLMG_DeviceQueue(uint32_t idx);
// Releases all devices created by MTLMG_CreateDevices.
void MTLMG_ReleaseAll(void);
#ifdef __cplusplus
}
#endif
#endif
