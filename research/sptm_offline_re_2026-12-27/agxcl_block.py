#!/usr/bin/env python3
"""Offline parser / validator / VA-patcher for the AGX 0x10000 subtype-3 block.

Reconstructed from kernelcache disassembly:
  - 0xa0ae008 / 0xa0abe8c / 0xa0abcdc  (type-0 segment directory parser)
  - 0x84fc080 / 0x855f1f4 / 0x855bf94  (0x10000 AGXCL header parser)
  - 0x8507ad0, 0x84fdc90, 0x84fe480    (AGXCL body / descriptor builders)
  - 0x84f2a60, 0x84f2cac               (AGXCL prepare + pool_alloc call)
  - 0x85003ec                          (24-byte VA descriptor + 2-byte rid table consumer)
  - 0x84fe504/0x84fe51c/0x84ff000       (six <=0x3ff bitmasks consumed via 0x84f5834/0x84f59e4)

Usage:
  python3 agxcl_block.py verify compA.bin
  python3 agxcl_block.py verify compA.bin --shb compB.bin
  python3 agxcl_block.py patch compA.bin compA.raw.bin --own-base 0x10000000000 --own-size 0x100000
  python3 agxcl_block.py selftest
"""
import argparse, struct, sys

SRC_BASE = 0x10000000000
VA_MASK43 = 0x7ffffffffff

# block-relative VA qword offsets in a subtype-3 AGXCL block (base = start of the 0x10000 op)
BODY_VA_FIELDS = [
    (0x0c8, 'body+0x00', 'desc+0x480; emitted at GPU state reg w27-0x20 (0x1a420) - first faulting VA'),
    (0x120, 'body+0x58', 'desc+0x4d8; emitted at w27+0xd0 (0x1a510)'),
    (0x128, 'body+0x60', 'desc+0x4e0; copied as part of 16B at body+0x58'),
    (0x138, 'body+0x70', 'desc+0x4e8; emitted at w27+0x90 (0x1a4d0)'),
    (0x140, 'body+0x78', 'desc+0x4f0; emitted at w27+0x98 (0x1a4d8)'),
    (0x148, 'body+0x80', 'desc+0x4f8; emitted at w27+0xa0 (0x1a4e0)'),
    (0x150, 'body+0x88', 'desc+0x500; emitted at w27+0xa8 (0x1a4e8)'),
]
EXTRA_TABLE_OFF = 0x340   # subtype-3 compA/blitA: extra region begins at body_end = 0x330


def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]


def parse_type0_shb(shb):
    """Parse the shB layout used by 0xa0ae008 (type-1) / 0xa0abe8c (type-0, 0x84fc064).
    For a type-0 single-segment submission: shB+8=count, shB+0xc=0x80000000, first desc at +0x10.
    """
    tag = u64(shb, 0)
    count = u32(shb, 8)
    ctrl = u32(shb, 0xc)
    res = {'tag': tag, 'count': count, 'ctrl': ctrl, 'type': None, 'segments': [], 'errors': []}
    if ctrl & 0x40000000:
        res['type'] = 1
        return res
    res['type'] = 0
    if ctrl & 0x80000000 == 0:
        res['errors'].append('shB+0xc bit31 (last) not set')
    off = 0x10
    for i in range(count):
        if off + 0x20 > len(shb):
            res['errors'].append(f'seg{i}: descriptor exceeds shB ({off:#x})'); break
        seg = {'index': i, 'off': off, 'tag': u64(shb, off), 'start': u32(shb, off+8),
               'end': u32(shb, off+0xc), 'kc_off': u32(shb, off+0x10), 'n_extra': u32(shb, off+0x1c),
               'extras': []}
        if seg['n_extra'] >> 26:
            res['errors'].append(f'seg{i}: n_extra upper 6 bits non-zero ({seg["n_extra"]:#x})')
            res['segments'].append(seg); break
        step = 0x20 + (seg['n_extra'] & 0x3ffffff) * 0x40
        if off + step > len(shb):
            res['errors'].append(f'seg{i}: step {step:#x} exceeds shB'); res['segments'].append(seg); break
        eoff = off + 0x20
        for j in range(seg['n_extra'] & 0x3ffffff):
            ex = shb[eoff + j*0x40: eoff + (j+1)*0x40]
            ec = u16(ex, 0x3e)
            if ec >= 7:
                res['errors'].append(f'seg{i} extra{j}: count {ec} >= 7')
            rids = [u32(ex, 4*k) for k in range(min(ec, 7))]
            flags = [u16(ex, 0x30 + 2*k) for k in range(min(ec, 7))]
            seg['extras'].append({'index': j, 'rids': rids, 'flags': flags, 'count_field': ec})
        res['segments'].append(seg)
        off += step
    return res


def scan_va_like(buf, lo=0, hi=None):
    hi = len(buf) if hi is None else hi
    out = []
    for off in range(lo, hi-7, 4):
        v = u64(buf, off)
        if SRC_BASE <= v < 0x20000000000:
            out.append((off, v))
    return out


def parse_agxcl_block(buf, block_start=0xac, seg_end=None, verbose=True):
    """Parse/validate a 0x10000 subtype-3 block exactly along the kernel's checks."""
    r = {'block_start': block_start, 'errors': [], 'warnings': [], 'field_map': []}
    if block_start + 8 > len(buf):
        r['errors'].append('block < 8 bytes'); return r
    op = u32(buf, block_start); size = u32(buf, block_start+4)
    block_end = block_start + size
    r.update(op=op, size=size, block_end=block_end)
    if seg_end is not None:
        r['seg_end'] = seg_end
        if block_end > seg_end:
            r['errors'].append(f'block_end {block_end:#x} > segment end {seg_end:#x}')
    if block_end > len(buf):
        r['errors'].append(f'block_end {block_end:#x} > buffer {len(buf):#x}'); return r
    # 0x855f1f4: first 8 bytes = {op,size}; op must be 0x10000
    if op != 0x10000:
        r['errors'].append(f'op {op:#x} != 0x10000'); return r
    if size < 8 + 0xc0:
        r['errors'].append(f'size {size:#x} < 8+0xc0 (status 0xa/0x100)'); return r
    # 0x855bf94: copies 0xc0 bytes from block+0x08 into parsed_obj+0x10
    b = block_start
    # six u32 masks at block+0xac..0xc0 (obj+0xb4..0xc8) ORed and required <= 0x3ff
    masks = [u32(buf, b + 0xac + 4*i) for i in range(6)]
    ormask = 0
    for m in masks: ormask |= m
    r['masks_block_relative'] = {hex(0xac+4*i): m for i, m in enumerate(masks)}
    r['mask_or'] = ormask
    if ormask > 0x3ff:
        r['errors'].append(f'mask OR {ormask:#x} > 0x3ff (kernel status 0x109)')
    sub = u32(buf, b + 0xa8)
    r['subtype'] = sub
    if sub != 3:
        r['errors'].append(f'subtype {sub} != 3 (AGXCL); 2=AGX3D')
    L = u32(buf, b + 0xa4)
    A = u32(buf, b + 0x98)
    r['body_len'] = L; r['table_area_len_A'] = A
    body_start = b + 0xc8; body_end = body_start + L
    r['body_start'] = body_start; r['body_end'] = body_end
    if body_end > block_end:
        r['errors'].append(f'body_end {body_end:#x} > block_end {block_end:#x} (status 0x100)'); return r
    if L < 0x268:
        r['errors'].append(f'body_len {L:#x} < 0x268 (0x8507ad0 would fail status 0x100)')
    # optional sideband / second region fields
    r['sideband_field_0x90'] = u32(buf, b + 0x90)
    r['sideband_len_0x94'] = u32(buf, b + 0x94)
    r['second_region_0x9c'] = u32(buf, b + 0x9c)
    r['field_0xa0'] = u32(buf, b + 0xa0)
    # 24-byte table consumer (0x85003ec) is invoked only if block+0x98 != 0
    entries = []
    if A != 0:
        x = body_end
        if x + 0x10 > block_end:
            r['errors'].append('extra header overflows block'); return r
        c1, c2, f2, f3 = (u32(buf, x), u32(buf, x+4), u32(buf, x+8), u32(buf, x+0xc))
        r['extra_header'] = {'count_2byte': c1, 'count_24byte': c2, 'reserved1': f2, 'reserved2': f3}
        t1 = x + 0x10; t2 = t1 + 2*c1; tend = t2 + 24*c2
        r['table2byte_off'] = t1; r['table24_off'] = t2; r['tables_end'] = tend
        if tend > x + 0x10 + A:
            r['errors'].append(f'tables end {tend:#x} > extra region end {x+0x10+A:#x} (status 0x102)')
        if x + 0x10 + A > block_end:
            r['errors'].append('extra region exceeds block (status 0x100/0x102)')
        if x + 0x10 + A != block_end:
            r['warnings'].append(f'block has {block_end-(x+0x10+A):#x} trailing bytes after extra region')
        rids2 = [u16(buf, t1+2*i) for i in range(c1)]
        r['rid_table_u16'] = rids2
        for i in range(c2):
            eo = t2 + 24*i
            e = {'index': i, 'off': eo, 'va': u64(buf, eo) & VA_MASK43,
                 'raw_va_word': u64(buf, eo), 'rid_or_pad': u32(buf, eo+8),
                 'idx': u32(buf, eo+0xc), 'flags': u32(buf, eo+0x10),
                 'u16_14': u16(buf, eo+0x14), 'u16_16': u16(buf, eo+0x16)}
            entries.append(e)
            if not (e['flags'] & 2):
                r['warnings'].append(f'24B entry {i}: flags {e["flags"]:#x} lacks bit1 (x3=2 mask); 0x85003ec skips it')
            if e['u16_14'] == 0:
                r['warnings'].append(f'24B entry {i}: u16@+0x14 == 0 -> skipped')
        r['entries_24byte'] = entries
    # GPU VA fields
    vas = []
    for off, name, note in BODY_VA_FIELDS:
        v = u64(buf, b + off)
        vas.append({'name': name, 'block_off': off, 'abs_off': b + off, 'va': v, 'note': note,
                    'inside_src_base': SRC_BASE <= v < SRC_BASE + 0x1000000})
    for e in entries:
        vas.append({'name': f'extra24[{e["index"]}]+0x00', 'block_off': e['off']-b, 'abs_off': e['off'],
                    'va': e['va'], 'note': 'user buffer binding; consumed by 0x85003ec (type u16@+0x16==0x100 bypasses rid lookup)',
                    'inside_src_base': SRC_BASE <= e['va'] < SRC_BASE + 0x1000000})
    r['va_fields'] = vas
    # scan for any other VA-like literals not in known VA fields
    known = set(x['abs_off'] for x in vas)
    extra_like = []
    for off, v in scan_va_like(buf, b, block_end):
        if off not in known:
            extra_like.append((off, off-b, v))
    r['other_va_like'] = extra_like
    if extra_like:
        r['warnings'].append(f'other VA-like literals: {[(hex(x[0]), hex(x[2])) for x in extra_like]}')
    r['status'] = 0 if not r['errors'] else -1
    if verbose:
        print(f'block @ shA+{block_start:#x}: op={op:#x} size={size:#x} end={block_end:#x}')
        print(f'  subtype={sub} body_len={L:#x} body=[{body_start:#x},{body_end:#x}) table_area_A={A:#x}')
        print(f'  masks: ' + ' '.join(f'+{k}={v:#x}' for k, v in r['masks_block_relative'].items()))
        print(f'  errors={r["errors"]} warnings={r["warnings"]}')
        for v in vas:
            print(f'  VA {v["name"]:<16s} block+{v["block_off"]:#06x} = {v["va"]:#x}  {v["note"]}')
        if 'extra_header' in r:
            print('  extra header:', r['extra_header'])
            print('  u16 rid table:', r.get('rid_table_u16'))
            for e in entries:
                print(f'  24B[{e["index"]}] va={e["va"]:#x} rid_or_pad={e["rid_or_pad"]:#x} idx={e["idx"]:#x} flags={e["flags"]:#x} u16_14={e["u16_14"]:#x} u16_16={e["u16_16"]:#x}')
    return r


def patch_block(buf, block_start, own_base, own_size, src_base=SRC_BASE):
    """Retarget every known GPU VA field from src_base+off to own_base+off.
    Returns (patched_buf, changes, errors)."""
    pb = bytearray(buf); changes = []; errors = []
    r = parse_agxcl_block(buf, block_start, verbose=False)
    for v in r.get('va_fields', []):
        old = v['va']; off = v['abs_off']
        if not (src_base <= old < src_base + own_size):
            errors.append(f'{v["name"]}: old VA {old:#x} outside [{src_base:#x},{src_base+own_size:#x})')
            continue
        new = own_base + (old - src_base)
        if new >= own_base + own_size:
            errors.append(f'{v["name"]}: new VA {new:#x} exceeds own resource ({own_size:#x})')
            continue
        if v['name'].startswith('extra24'):
            # 64-bit word at entry+0x00 holds the 43-bit VA; preserve upper bits zero
            struct.pack_into('<Q', pb, off, new & VA_MASK43)
        else:
            struct.pack_into('<Q', pb, off, new)
        changes.append((v['name'], off-block_start if off >= block_start else off, old, new))
    return bytes(pb), changes, errors


def selftest():
    import os
    paths = [
        ('compA', '/Users/redacted/Research/adam-wip-check/research/sptm_probes_2026-12-28/pool_64/SegProbe.app/compA.bin', 0xac, 0x404),
        ('blitA', '/Users/redacted/Research/ADAM-SPTM-2026-12-27/tools/blit_raw/SegProbe.app/blitA.bin', 0xac, 0x404),
    ]
    ok = True
    for name, path, s, e in paths:
        if not os.path.exists(path):
            print(f'[{name}] missing {path}'); ok = False; continue
        buf = open(path, 'rb').read()
        print(f'===== {name} =====')
        # Construct the same shB that pool_64 submits (single type-0 segment, n_extra=0)
        shb = bytearray(0x400)
        struct.pack_into('<I', shb, 8, 1); struct.pack_into('<I', shb, 0xc, 0x80000000)
        struct.pack_into('<I', shb, 0x18, s); struct.pack_into('<I', shb, 0x1c, e)
        sr = parse_type0_shb(shb)
        print('shB:', sr['type'], 'segments:', sr['segments'], 'errors:', sr['errors'])
        r = parse_agxcl_block(buf, s, seg_end=e, verbose=True)
        if r['errors']: ok = False
        # apply retarget to an imaginary own 1MB resource and re-parse
        pb, changes, perr = patch_block(buf, s, 0x10000000000, 0x100000)
        print('patch (identity base, own resource 0x100000):')
        for c in changes: print('  ', c)
        print('  errors:', perr)
        pr = parse_agxcl_block(pb, s, seg_end=e, verbose=False)
        print('  reparse status:', pr['status'], 'errors:', pr['errors'])
        if perr or pr['errors']: ok = False
    print('SELFTEST', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('verify'); p.add_argument('sha'); p.add_argument('--shb'); p.add_argument('--start', type=lambda x: int(x, 0), default=0xac); p.add_argument('--end', type=lambda x: int(x, 0))
    p = sub.add_parser('patch'); p.add_argument('sha'); p.add_argument('out'); p.add_argument('--start', type=lambda x: int(x, 0), default=0xac); p.add_argument('--own-base', type=lambda x: int(x, 0), default=SRC_BASE); p.add_argument('--own-size', type=lambda x: int(x, 0), default=0x100000); p.add_argument('--shb')
    sub.add_parser('selftest')
    a = ap.parse_args()
    if a.cmd == 'selftest': return selftest()
    buf = open(a.sha, 'rb').read()
    seg_end = None
    if getattr(a, 'shb', None):
        shb = open(a.shb, 'rb').read()
        sr = parse_type0_shb(shb); print('shB:', sr)
        if sr['segments']: seg_end = sr['segments'][0]['end']
    if a.cmd == 'verify':
        r = parse_agxcl_block(buf, a.start, seg_end=seg_end or a.end, verbose=True)
        return 0 if not r['errors'] else 1
    if a.cmd == 'patch':
        pb, changes, errs = patch_block(buf, a.start, a.own_base, a.own_size)
        for c in changes: print('patch', c)
        for e in errs: print('ERROR', e)
        if errs: return 1
        open(a.out, 'wb').write(pb)
        print('wrote', a.out, len(pb), 'bytes')
        r = parse_agxcl_block(pb, a.start, seg_end=seg_end, verbose=True)
        return 0 if not r['errors'] else 1

if __name__ == '__main__':
    sys.exit(main())