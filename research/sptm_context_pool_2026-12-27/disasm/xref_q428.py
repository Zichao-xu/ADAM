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

target = 0xfffffe000a0ab25c
# scan BL instructions in __TEXT_EXEC
name, vmaddr, vmsize, fileoff, filesize = [s for s in segs if s[0]=='__TEXT_EXEC'][0]
chunk = data[fileoff:fileoff+filesize]
print("Scanning BL to target...")
for i in range(0, len(chunk), 4):
    w = struct.unpack_from('<I', chunk, i)[0]
    if (w & 0xfc000000) == 0x94000000:
        imm26 = w & 0x03ffffff
        if imm26 & 0x02000000: imm26 -= 0x04000000
        va = vmaddr + i
        dest = (va + (imm26 << 2)) & 0xffffffffffffffff
        if dest == target:
            print(f"BL xref at {va:#x}")

# scan data pointers (PAC signed or raw?) in __DATA_CONST for low32 matching
low = target & 0xffffffff
# PAC signed pointers on iOS kernel: high bits have PAC, low 32 bits = offset or VA low 32
print("Scanning pointers in data segments...")
for name, vmaddr, vmsize, fileoff, filesize in segs:
    if name in ('__DATA_CONST', '__DATA'):
        ch = data[fileoff:fileoff+filesize]
        for i in range(0, len(ch), 8):
            v = struct.unpack_from('<Q', ch, i)[0]
            # Check if low 32 bits matches low 32 of target or file offset
            foff = va2off(target)
            if (v & 0xffffffff) == (target & 0xffffffff) or (v & 0xffffffff) == (foff & 0xffffffff):
                print(f"ptr match at {vmaddr+i:#x}: {v:#x}")

# Dump TableA at 0xfffffe000830cf18
tva = 0xfffffe000830cf18
toff = va2off(tva)
print(f"\nTableA at {tva:#x} (fileoff {toff:#x}):")
for sel in range(56):
    e = data[toff+sel*24: toff+(sel+1)*24]
    fn, si, sts, so, sto = struct.unpack('<QIIII', e)
    # compute VA: low32 + 0xfffffe0007004000
    fva = 0xfffffe0007004000 + (fn & 0xffffffff)
    print(f"sel {sel:2d}: fn={fva:#x} (raw {fn:#x}) sIn={si:#x} stIn={sts:#x} sOut={so:#x} stOut={sto:#x}")
