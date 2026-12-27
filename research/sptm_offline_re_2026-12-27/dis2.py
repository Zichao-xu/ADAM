import sys, struct
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi/pylibs')
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi')
import kc, capstone

BASE = 0xfffffe0007004000
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.skipdata = True

def rbytes(va, sz):
    off = va - BASE
    if off < 0 or off+sz > len(kc.data): raise KeyError(hex(va))
    return kc.data[off:off+sz]

def q(va):
    return struct.unpack('<Q', rbytes(va, 8))[0]

def ptr(va):
    v = q(va)
    if v == 0: return 0
    if (v >> 56) in (0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f):
        return BASE + (v & 0xffffffff)
    return v

def dis(a, b):
    for ins in md.disasm(rbytes(a, b-a), a):
        print(f"{hex(ins.address)}: {ins.mnemonic:8s} {ins.op_str}")

if __name__ == '__main__':
    if sys.argv[1] == 'dis':
        dis(int(sys.argv[2], 16), int(sys.argv[3], 16))
