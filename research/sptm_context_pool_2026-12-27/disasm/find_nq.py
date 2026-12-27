import struct, sys
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi/pylibs')
from capstone import *

path = '/tmp/vm_work/darwin-vm/firmware/bootkc'
data = open(path, 'rb').read()
ncmds = struct.unpack_from('<I', data, 0x10)[0]
off = 0x20
segs = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', data, off)
    if cmd == 0x19:
        name = data[off+8:off+24].rstrip(b'\0').decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
        segs.append((name, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + filesize:
            return fileoff + (va - vmaddr)
    return None

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def dis(va_start, va_end):
    o = va2off(va_start)
    for ins in md.disasm(data[o:o+(va_end-va_start)], va_start):
        print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")

# Find who calls namespace add (to +0x90): check funcs around 0xa079800..0xa079958 and 0xa09a5f0..0xa09ad14
print("=== namespace functions 0xa0797c0..0xa079958 ===")
dis(0xfffffe000a0797c0, 0xfffffe000a079958)

print("\n=== 0xa09a5f0 (sel 14 helper) ===")
dis(0xfffffe000a09a5f0, 0xfffffe000a09a620)

print("\n=== 0xa09a1e4 (sel 12 helper) ===")
dis(0xfffffe000a09a1e4, 0xfffffe000a09a334)

# Also check Mac IOGPU userspace for notification queue creation selector
# Search strings in AGXG18P or IOGPUFamily kext for method names!
for k in ['com.apple.AGXG18P.macho', 'com.apple.iokit.IOGPUFamily.macho']:
    import os
    p = '/tmp/sptm_parallel/A2_agx_abi/kexts/' + k
    if os.path.exists(p):
        kd = open(p, 'rb').read()
        import re
        strs = set(re.findall(rb's_[a-z_]{3,50}', kd))
        print(f"\n{k} s_* method names:")
        for s in sorted(strs):
            print(" ", s.decode())
