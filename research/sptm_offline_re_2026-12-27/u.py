import sys
sys.path.insert(0, '/tmp/sptm_next')
import dis2
BASE = dis2.BASE

def unfix(v):
    if v == 0: return 0
    lo = v & 0xffffffff
    top = v >> 56
    # PAC data pointer (top 0x80..0x9f) or chained fixup pointer (top byte 0x10..0x3f or hi small with nonzero next)
    va = BASE + lo
    if not (0xfffffe0007000000 <= va < 0xfffffe000c000000):
        return v
    if (0x80 <= top <= 0x9f) or (top in (0x10, 0x20, 0x30, 0x40, 0x01, 0x02, 0x03, 0x04)) or (top == 0 and v >> 32 != 0):
        return va
    return v

def ptr(va):
    return unfix(dis2.q(va))
