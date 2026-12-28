#import <Metal/Metal.h>
#import <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <mach/mach.h>

int main() {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    FILE* f = fopen([[docs stringByAppendingPathComponent:@"shaddr.log"] UTF8String], "w");
    setvbuf(f, NULL, _IONBF, 0);
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    id<MTLBuffer> b = [dev newBufferWithLength:4096 options:MTLResourceStorageModeShared];
    fprintf(f, "MTLBuffer cpu contents=%p gpuAddress=%#llx\n", b.contents, (unsigned long long)b.gpuAddress);

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    io_connect_t conn = 0;
    IOServiceOpen(svc, mach_task_self(), 1, &conn);
    for (int i = 0; i < 3; i++) {
        uint64_t in[2] = {1, 0x10000};
        uint8_t o[16] = {0}; size_t os = 16;
        kern_return_t kr = IOConnectCallMethod(conn, 12, in, 2, NULL, 0, NULL, NULL, o, &os);
        uint64_t v0 = *(uint64_t*)o;
        uint32_t h = *(uint32_t*)(o+8), r = *(uint32_t*)(o+12);
        fprintf(f, "sel12 #%d kr=%#x out0=%#llx (u32: %#x) handle=%#x rid=%#x\n", i, kr, (unsigned long long)v0, (uint32_t)v0, h, r);
        // check vm_region of out0 (is it a valid mapped userspace address?)
        mach_vm_address_t ra = v0; mach_vm_size_t rsz = 0;
        vm_region_basic_info_data_64_t info; mach_msg_type_number_t c = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t port;
        kern_return_t vkr = vm_region_64(mach_task_self(), (vm_address_t*)&ra, (vm_size_t*)&rsz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &c, &port);
        fprintf(f, "   vm_region(out0): kr=%#x base=%#llx size=%#llx prot=%x\n", vkr, (unsigned long long)ra, (unsigned long long)rsz, info.protection);

        // Also test selector 14 with {0x1000, 0x28} (shmem size like Mac) to see what it returns
    }
    // Also check IOConnectMapMemory64 on shmem handle (index 0?) to map CPU side if out0 is GPU address
    for (int idx = 0; idx < 4; idx++) {
        uint64_t addr = 0, sz = 0; mach_port_t mem = MACH_PORT_NULL;
        kern_return_t kr = IOConnectMapMemory64(conn, idx, mach_task_self(), &addr, &sz, kIOMapAnywhere);
        fprintf(f, "IOConnectMapMemory64(conn, %d): kr=%#x addr=%#llx sz=%#llx\n", idx, kr, (unsigned long long)addr, (unsigned long long)sz);
    }
    fclose(f);
    return 0;
}
