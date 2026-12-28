import sys, struct
sys.path.insert(0,'/tmp/sptm_parallel/A2_agx_abi')
import kc

# build global fileoff -> VA map using outer/inner segment fileoff (aligned)
fo_segs = []
for s in kc.all_segs:
    if s['filesize']:
        fo_segs.append((s['fileoff'], s['fileoff']+s['filesize'], s['vmaddr']))
fo_segs.sort()
import bisect
starts = [x[0] for x in fo_segs]
def fo_to_va(fo):
    i = bisect.bisect_right(starts, fo) - 1
    for j in range(max(0, i-3), min(len(fo_segs), i+2)):
        a, b, v = fo_segs[j]
        if a <= fo < b:
            return v + (fo - a)
    return None

def decode(v):
    # chained fixup in kernelcache: raw = (auth_flag<<63?) | discriminator<<32 | fileoff
    lo = v & 0xffffffff
    hi = v >> 32
    if lo == 0: return 0
    # kext VAs in this cache are 0xfffffe0007000000..0xfffffe000c000000 -> file offsets < 0x4ae4000
    if 0x8000 <= lo < 0x4ae4000 and hi != 0:
        # chained fixup: next field (bits 0..10 or 32..42) and discriminator/flags; verify target looks like kernel text/data VA
        va = fo_to_va(lo)
        if va is not None and 0xfffffe0007000000 <= va < 0xfffffe000c000000:
            return va
    if (v >> 56) == 0 and (v & 0xffffffff) == 0 and hi:
        va = fo_to_va(hi)
        return va
    return v

def find_ptr_refs(target_va):
    hits = []
    # search every __DATA_CONST/__DATA segment's bytes via file offsets
    seen_off = set()
    for s in kc.all_segs:
        if s['filesize'] == 0 or 'DATA' not in s['name']: continue
        # compute target's fileoff
        toff = kc.va_to_off(target_va)
        pat = struct.pack('<I', toff)
        buf = kc.data
        pos = 0
        while True:
            idx = buf.find(pat, pos)
            if idx < 0: break
            pos = idx + 1
            if idx % 8 == 0 and idx not in seen_off:
                v = struct.unpack_from('<Q', buf, idx)[0]
                if decode(v) == target_va:
                    va = fo_to_va(idx)
                    if va is not None:
                        seen_off.add(idx)
                        hits.append(va)
    return hits
