import sys
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi/pylibs')
sys.path.insert(0, '/tmp/sptm_parallel/A2_agx_abi')
import dis2, kc, struct

# Build clean non-overlapping executable ranges, preferring specific __text sections, plus outer __TEXT_EXEC
secs=[]
for name,m in kc.machos.items():
    for s in m['segs']:
        for sec in s['sects']:
            if sec['ssize']>0 and ('__text' in sec['sname']) and not ('__cstring' in sec['sname']):
                secs.append((sec['saddr'], sec['ssize'], name+'/'+sec['sname']))
# dedup overlaps (inner kext segments sometimes overlap outer ranges)
secs.sort(key=lambda x: x[0])
merged=[]
for a,sz,n in secs:
    if merged and a < merged[-1][0]+merged[-1][1]:
        continue
    merged.append((a,sz,n))
print('merged text ranges:', len(merged), file=sys.stderr)

def iter_insns(filter_fn=None):
    for a,sz,n in merged:
        if filter_fn and not filter_fn(a,sz,n): continue
        buf=dis2.rbytes(a, sz)
        # disassemble one instruction at a time to never lose sync on embedded data
        for off in range(0, sz-3, 4):
            b=buf[off:off+4]
            for ins in dis2.md.disasm(b, a+off):
                yield ins
