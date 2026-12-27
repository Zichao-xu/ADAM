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

print("=== namespace lookups 0xa09a5d8..0xa09a610 ===")
dis(0xfffffe000a09a5c0, 0xfffffe000a09a610)

print("\n=== 0xa082f94 (convert obj for queue+0x428) ===")
dis(0xfffffe000a082f94, 0xfffffe000a083020)

print("\n=== sels 10..20 wrappers (0xa07c508..0xa07c640) ===")
dis(0xfffffe000a07c508, 0xfffffe000a07c640)

print("\n=== submit worker 0xa0ab3b4..0xa0ab800 ===")
dis(0xfffffe000a0ab3b4, 0xfffffe000a0ab800)
