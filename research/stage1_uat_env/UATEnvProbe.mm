#import "UATEnvProbe.h"

#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#include <algorithm>
#include <string.h>

namespace {

// Append a kern_return_t (or local error code) in canonical hex form.
void logKR(NSMutableString *log, NSString *what, kern_return_t kr) {
    [log appendFormat:@"%@ kr=0x%08x\n", what,
                      static_cast<unsigned int>(kr)];
}

void releaseIO(io_object_t obj) {
    if (obj != IO_OBJECT_NULL) {
        IOObjectRelease(obj);
    }
}

NSString *nsStringFromIOName(const io_name_t name) {
    return [[NSString alloc] initWithBytes:name
                                    length:strnlen(name, sizeof(io_name_t))
                                  encoding:NSUTF8StringEncoding] ?: @"(invalid-utf8)";
}

// Render a CFProperty value: CFData as hex + little-endian u64, CFNumber as value.
void appendPropertyValue(NSMutableString *log, NSString *label, CFTypeRef value) {
    if (!value) {
        [log appendFormat:@"  %@: ABSENT\n", label];
        return;
    }
    if (CFGetTypeID(value) == CFDataGetTypeID()) {
        NSData *data = (__bridge NSData *)value;
        const uint8_t *bytes = static_cast<const uint8_t *>(data.bytes);
        NSUInteger len = data.length;
        NSMutableString *hex = [NSMutableString string];
        for (NSUInteger i = 0; i < len; ++i) {
            [hex appendFormat:@"%02x", bytes[i]];
        }
        uint64_t le = 0;
        NSUInteger n = std::min<NSUInteger>(len, sizeof(le));
        for (NSUInteger i = 0; i < n; ++i) {
            le |= static_cast<uint64_t>(bytes[i]) << (8 * i);
        }
        [log appendFormat:@"  %@: CFData len=%lu hex=[%@] u64le=0x%016llx (%llu)\n",
                          label, (unsigned long)len, hex,
                          static_cast<unsigned long long>(le),
                          static_cast<unsigned long long>(le)];
        return;
    }
    if (CFGetTypeID(value) == CFNumberGetTypeID()) {
        long long v = 0;
        CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberLongLongType, &v);
        [log appendFormat:@"  %@: CFNumber 0x%llx (%lld)\n", label, v, v];
        return;
    }
    if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
        BOOL b = CFBooleanGetValue(static_cast<CFBooleanRef>(value));
        [log appendFormat:@"  %@: CFBoolean %@\n", label, b ? @"YES" : @"NO"];
        return;
    }
    CFStringRef desc = CFCopyDescription(value);
    [log appendFormat:@"  %@: %@\n", label,
                      desc ? (__bridge NSString *)desc : @"<non-description>"];
    if (desc) CFRelease(desc);
}

void readProperty(NSMutableString *log, io_registry_entry_t entry,
                  NSString *propName, NSString *label) {
    CFTypeRef value = IORegistryEntryCreateCFProperty(
        entry, (__bridge CFStringRef)propName, kCFAllocatorDefault, 0);
    appendPropertyValue(log, label, value);
    if (value) CFRelease(value);
}

// Recursively find the first registry entry named `target` under `parent`.
// Returns a retained reference (caller releases) or IO_OBJECT_NULL.
io_registry_entry_t findChildByName(io_registry_entry_t parent,
                                    const char *target, int depth) {
    if (depth > 16 || parent == IO_OBJECT_NULL) return IO_OBJECT_NULL;
    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = IORegistryEntryGetChildIterator(parent, kIODeviceTreePlane, &iter);
    if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL) {
        // Fall back to the general service plane if DeviceTree plane is unavailable.
        kr = IORegistryEntryGetChildIterator(parent, kIOServicePlane, &iter);
        if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL) {
            releaseIO(iter);
            return IO_OBJECT_NULL;
        }
    }
    io_registry_entry_t found = IO_OBJECT_NULL;
    io_object_t child = IO_OBJECT_NULL;
    while ((child = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        io_name_t name = {};
        if (IORegistryEntryGetName(child, name) == KERN_SUCCESS &&
            strcmp(name, target) == 0) {
            found = child; // transfer the iterator's retained reference
            break;
        }
        found = findChildByName(child, target, depth + 1);
        IOObjectRelease(child);
        if (found != IO_OBJECT_NULL) break;
    }
    IOObjectRelease(iter);
    return found;
}

void probeDeviceTree(NSMutableString *log) {
    NSArray<NSString *> *kSgxProps = @[
        @"gpu-iouat",
        @"issue-gmmu-tlbis-at-retype",
        @"verify-gmmu-tlbis-at-sync",
        @"gmmu-tlbi-verification-reg",
        @"gmmu-tlbi-verification-bit",
        @"agx-address-space-mgmt-mode",
        @"gfx-handoff-base",
        @"gfx-handoff-size",
        @"gfx-shared-region-base",
        @"gfx-shared-region-size",
        @"gpu-region-base",
        @"gpu-region-size",
    ];

    [log appendString:@"\n=== DeviceTree /arm-io/sgx ===\n"];
    io_registry_entry_t sgx = IORegistryEntryFromPath(kIOMainPortDefault,
                                                      "IODeviceTree:/arm-io/sgx");
    [log appendFormat:@"IORegistryEntryFromPath(DeviceTree:/arm-io/sgx) -> %@\n",
                      sgx != IO_OBJECT_NULL ? @"OK" : @"FAILED (will search by name)"];

    io_registry_entry_t treeRoot = IO_OBJECT_NULL;
    if (sgx == IO_OBJECT_NULL) {
        treeRoot = IORegistryGetRootEntry(kIOMainPortDefault);
        if (treeRoot != IO_OBJECT_NULL) {
            sgx = findChildByName(treeRoot, "sgx", 0);
            releaseIO(treeRoot);
        }
        [log appendFormat:@"Fallback recursive lookup for 'sgx' -> %@\n",
                          sgx != IO_OBJECT_NULL ? @"OK" : @"FAILED"];
    }

    if (sgx != IO_OBJECT_NULL) {
        for (NSString *prop in kSgxProps) {
            readProperty(log, sgx, prop, prop);
        }

        // List every property name present on this node to surface model-specific keys.
        CFMutableDictionaryRef props = NULL;
        kern_return_t kr = IORegistryEntryCreateCFProperties(sgx, &props,
                                                             kCFAllocatorDefault, 0);
        if (kr != KERN_SUCCESS || !props) {
            logKR(log, @"sgx IORegistryEntryCreateCFProperties", kr);
        } else {
            NSArray *keys = [(__bridge NSDictionary *)props allKeys];
            keys = [keys sortedArrayUsingSelector:@selector(compare:)];
            NSMutableString *joined = [NSMutableString string];
            for (NSString *k in keys) {
                if (joined.length) [joined appendString:@", "];
                [joined appendString:k];
            }
            [log appendFormat:@"sgx all property names (%lu): %@\n",
                              (unsigned long)keys.count, joined];
            CFRelease(props);
        }
        releaseIO(sgx);
    }

    [log appendString:@"\n=== DeviceTree /chosen gpu-iouat ===\n"];
    io_registry_entry_t chosen = IORegistryEntryFromPath(kIOMainPortDefault,
                                                         "IODeviceTree:/chosen");
    if (chosen == IO_OBJECT_NULL) {
        [log appendString:@"IODeviceTree:/chosen: FAILED to open node\n"];
    } else {
        readProperty(log, chosen, @"gpu-iouat", @"chosen/gpu-iouat");
        releaseIO(chosen);
    }
}

// Service name inventory logic contributed by Codex, extended with class name.
void appendServiceName(NSMutableString *log, io_service_t service) {
    io_name_t bytes = {};
    kern_return_t kr = IORegistryEntryGetName(service, bytes);
    if (kr != KERN_SUCCESS) {
        logKR(log, @"IORegistryEntryGetName", kr);
        return;
    }
    io_name_t cls = {};
    kr = IOObjectGetClass(service, cls);
    NSString *clsName = (kr == KERN_SUCCESS) ? nsStringFromIOName(cls) : @"(unknown)";
    NSString *name = nsStringFromIOName(bytes);
    if ([name containsString:@"GPU"] || [name containsString:@"AGX"] ||
        [name containsString:@"IOUAT"] ||
        [clsName containsString:@"GPU"] || [clsName containsString:@"AGX"] ||
        [clsName containsString:@"IOUAT"]) {
        [log appendFormat:@"  name=%@ class=%@\n", name, clsName];
    }
}

void appendMatchingServices(NSMutableString *log) {
    [log appendString:@"\n=== Registry services matching GPU/AGX/IOUAT ===\n"];
    CFMutableDictionaryRef match = IOServiceMatching(kIOServiceClass);
    if (!match) {
        [log appendString:@"IOServiceMatching failed (local)\n"];
        return;
    }
    io_iterator_t iterator = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, match, &iterator);
    if (kr != KERN_SUCCESS) {
        logKR(log, @"IOServiceGetMatchingServices", kr);
        releaseIO(iterator);
        return;
    }
    while (io_service_t service = IOIteratorNext(iterator)) {
        @autoreleasepool {
            appendServiceName(log, service);
        }
        releaseIO(service);
    }
    releaseIO(iterator);
}

// Read-only GPU user client query probes. Never pass input scalars or input
// structures, and never invoke resource-creating selectors outside {2,3,4,5}.
void probeGPUUserClient(NSMutableString *log) {
    [log appendString:@"\n=== GPU user client read-only probe ===\n"];
    NSArray<NSString *> *classes = @[ @"IOGPU", @"AGXAccelerator" ];
    io_service_t service = IO_OBJECT_NULL;
    io_iterator_t iter = IO_OBJECT_NULL;
    NSString *matchedClass = nil;

    for (NSString *cls in classes) {
        CFMutableDictionaryRef match = IOServiceMatching(cls.UTF8String);
        if (!match) continue;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter);
        if (kr != KERN_SUCCESS) {
            logKR(log, [NSString stringWithFormat:@"IOServiceGetMatchingServices(%@)", cls], kr);
            releaseIO(iter);
            iter = IO_OBJECT_NULL;
            continue;
        }
        service = IOIteratorNext(iter);
        if (service != IO_OBJECT_NULL) {
            matchedClass = cls;
            break;
        }
        releaseIO(iter);
        iter = IO_OBJECT_NULL;
    }

    if (service == IO_OBJECT_NULL) {
        [log appendString:@"No IOGPU/AGXAccelerator service found\n"];
        releaseIO(iter);
        return;
    }

    io_name_t name = {}, svcClass = {};
    IORegistryEntryGetName(service, name);
    IOObjectGetClass(service, svcClass);
    [log appendFormat:@"Service matched by %@: name=%@ class=%@\n",
                      matchedClass, nsStringFromIOName(name), nsStringFromIOName(svcClass)];

    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 1, &conn);
    logKR(log, @"IOServiceOpen(clientType=1)", kr);

    if (kr == KERN_SUCCESS && conn != IO_OBJECT_NULL) {
        struct Query { uint32_t sel; size_t capacity; const char *tag; };
        const Query queries[] = {
            {3, 8,   "required"},
            {5, 16,  "required"},
            {4, 32,  "optional"},
            {2, 536, "optional"},
        };
        for (const auto &q : queries) {
            uint8_t buf[1024];
            memset(buf, 0, sizeof(buf));
            size_t outSize = q.capacity;
            kern_return_t kr1 = IOConnectCallStructMethod(conn, q.sel,
                                                          NULL, 0,
                                                          buf, &outSize);
            size_t dump1 = std::min({outSize, q.capacity, static_cast<size_t>(64)});
            NSMutableString *hex1 = [NSMutableString string];
            for (size_t i = 0; i < dump1; ++i) [hex1 appendFormat:@"%02x", buf[i]];
            [log appendFormat:@"  sel=%u (%s) StructMethod: kr=0x%08x outSize=%lu hex64=[%@]\n",
                              q.sel, q.tag, static_cast<unsigned int>(kr1),
                              (unsigned long)outSize, hex1];

            memset(buf, 0, sizeof(buf));
            size_t outSize2 = q.capacity;
            uint32_t outScalarCnt = 0; // no scalar outputs requested
            kern_return_t kr2 = IOConnectCallMethod(conn, q.sel,
                                                    NULL, 0,          // no scalar inputs
                                                    NULL, 0,          // no struct input
                                                    NULL, &outScalarCnt, // no scalar outputs
                                                    buf, &outSize2);
            size_t dump2 = std::min({outSize2, q.capacity, static_cast<size_t>(64)});
            NSMutableString *hex2 = [NSMutableString string];
            for (size_t i = 0; i < dump2; ++i) [hex2 appendFormat:@"%02x", buf[i]];
            [log appendFormat:@"  sel=%u (%s) CallMethod:    kr=0x%08x outSize=%lu hex64=[%@]\n",
                              q.sel, q.tag, static_cast<unsigned int>(kr2),
                              (unsigned long)outSize2, hex2];
        }
        kern_return_t closeKr = IOServiceClose(conn);
        logKR(log, @"IOServiceClose", closeKr);
    }

    if (iter != IO_OBJECT_NULL) {
        // Drain remaining iterator handles so we do not leak other matching services.
        io_object_t extra = IO_OBJECT_NULL;
        while ((extra = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
            IOObjectRelease(extra);
        }
    }
    releaseIO(iter);
    releaseIO(service);
}

} // namespace

NSString *RunUATEnvProbe(void) {
    @autoreleasepool {
        NSMutableString *log = [NSMutableString stringWithString:@"=== UAT Env Probe Report ===\n"];
        @try {
            probeDeviceTree(log);
        } @catch (NSException *e) {
            [log appendFormat:@"[exception in probeDeviceTree] %@\n", e];
        }
        @try {
            appendMatchingServices(log);
        } @catch (NSException *e) {
            [log appendFormat:@"[exception in appendMatchingServices] %@\n", e];
        }
        @try {
            probeGPUUserClient(log);
        } @catch (NSException *e) {
            [log appendFormat:@"[exception in probeGPUUserClient] %@\n", e];
        }
        return [log copy];
    }
}
