import struct, sys
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi/pylibs')
from capstone import *

path = '/tmp/vm_work/darwin-vm/firmware/bootkc'
data = open(path, 'rb').read()
# parse macho segments (64-bit)
magic = struct.unpack_from('<I', data, 0)[0]
ncmds = struct.unpack_from('<I', data, 0x10)[0]
off = 0x20
segs = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', data, off)
    if cmd == 0x19: # LC_SEGMENT_64
        name = data[off+8:off+24].rstrip(b'\0').decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
        segs.append((name, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + filesize:
            return fileoff + (va - vmaddr)
    return None

def off2va(o):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if fileoff <= o < fileoff + filesize:
            return vmaddr + (o - fileoff)
    return None

for s in segs:
    print(s[0], hex(s[1]), hex(s[3]), hex(s[4]))

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

# Find function writing offset 0x428 near 0xa0ab2b0
def disasm(va, count=80):
    o = va2off(va)
    out = []
    for i, ins in enumerate(md.disasm(data[o:o+count*4], va)):
        out.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        if i >= count-1: break
    return out

print("\n--- disasm 0xa0ab240..0xa0ab3b4 ---")
for line in disasm(0xfffffe000a0ab240, (0xa0ab3b4-0xa0ab240)//4):
    print(line)

# search entire __TEXT_EXEC for instructions with #0x428 store and nearby ldr/str +0x430
for name, vmaddr, vmsize, fileoff, filesize in segs:
    if name == '__TEXT_EXEC':
        text_start, text_off, text_sz = vmaddr, fileoff, filesize
        break

hits = []
chunk = data[text_off:text_off+text_sz]
for ins in md.disasm(chunk, text_start):
    if '#0x428]' in ins.op_str and ins.mnemonic in ('str','stur'):
        hits.append(ins.address)
print("\nstr to +0x428 addresses:", [hex(h) for h in hits])
