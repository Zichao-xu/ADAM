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

print("=== sel 24 (0xa07c640..0xa07c6fc) ===")
dis(0xfffffe000a07c640, 0xfffffe000a07c6fc)
print("\n=== sel 25 wrapper (0xa07c6fc..0xa07c98c) ===")
dis(0xfffffe000a07c6fc, 0xfffffe000a07c98c)
