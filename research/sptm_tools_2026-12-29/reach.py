#!/usr/bin/env python3
"""
reach.py — 用户态 selector → 内核目标函数 可达性分析（带间接 vtable 边）

用途：判定某个 IOUserClient external method 能否到达指定内核函数（如 pool_alloc）。
已在 Session 17 用 sel 265 交叉验证有效。

三个必须注意的坑（Session 17 都踩过）：
  1. 函数指针带 PAC 签名 → 必须用 vd.ptr 读，不能直接 struct.unpack u64。
  2. 函数入口取 'bti c'，不是 'pacibsp'（后者晚 4 字节，会导致 vtable 匹配全空）。
  3. 门控/字符串扫描要覆盖整个函数体，不能只看开头 N 条指令。

用法：
  python3 tools/reach.py com.apple.AGXG18P 0x8507d38 0x85094d4 [0x8508ff0 ...]
  python3 tools/reach.py com.apple.AGXG18P 0x8507d38 --ext-table 0x7f24938
"""
import sys, collections, re, argparse

sys.path.insert(0, '/Users/redacted/Research/ADAM-SPTM-2026-12-27/tools')
import vd

TEXT_LO, TEXT_HI = 0xfffffe0008400000, 0xfffffe0008600000


def load(kext):
    m = vd.kc.machos[kext]
    tseg = [s for s in m['segs'] if s['name'] == '__TEXT_EXEC'][0]
    ins = list(vd.md.disasm(vd.kc.read(tseg['vmaddr'], tseg['filesize']), tseg['vmaddr']))
    return m, ins


def strings(m):
    out = {}
    for s in m['segs']:
        if s['name'] != '__TEXT':
            continue
        for sec in s['sects']:
            if sec['sname'] != '__cstring':
                continue
            raw = vd.kc.read(sec['saddr'], sec['ssize'])
            for mt in re.finditer(rb'[ -~]{4,120}\x00', raw):
                out[sec['saddr'] + mt.start()] = mt.group(0)[:-1].decode()
    return out


def vptr_bases(ins):
    """由 adrp+add+add #0x10 模式识别构造函数写入的 vptr 基址。"""
    bases = set()
    for i in range(len(ins) - 2):
        a, b, c = ins[i], ins[i + 1], ins[i + 2]
        if a.mnemonic == 'adrp' and b.mnemonic == 'add' and c.mnemonic == 'add' and '#0x10' in c.op_str:
            try:
                pg = int(a.op_str.split(',')[1].strip().lstrip('#'), 16)
                im = int(b.op_str.split('#')[1], 16)
                bases.add(pg + im + 0x10)
            except Exception:
                pass
    return bases


def slot_map(bases, maxoff=0xa00):
    """槽偏移 -> 该偏移上所有可能的函数（对全部基址过近似合并）。"""
    off2t = collections.defaultdict(set)
    for B in bases:
        for off in range(0, maxoff, 8):
            try:
                p = vd.ptr(B + off)
            except Exception:
                break
            if TEXT_LO < p < TEXT_HI:
                off2t[off].add(p)
    return off2t


def build_graph(ins, off2t):
    g = collections.defaultdict(set)
    cur = None
    for i, x in enumerate(ins):
        if x.mnemonic == 'bti' and x.op_str == 'c':
            cur = x.address
        elif x.mnemonic == 'pacibsp' and cur is None:
            cur = x.address
        if cur is None:
            continue
        if x.mnemonic in ('bl', 'b') and x.op_str.startswith('#'):
            try:
                g[cur].add(int(x.op_str.lstrip('#'), 16))
            except Exception:
                pass
        if x.mnemonic in ('blraa', 'braa'):
            for k in range(i - 1, max(0, i - 8), -1):
                y = ins[k]
                if y.mnemonic == 'ldr' and '#' in y.op_str and ']' in y.op_str:
                    try:
                        off = int(y.op_str.split('#')[1].rstrip(']!'), 16)
                        g[cur] |= off2t.get(off, set())
                    except Exception:
                        pass
                    break
                if y.mnemonic == 'add' and '#' in y.op_str:
                    try:
                        off = int(y.op_str.split('#')[1], 16)
                        g[cur] |= off2t.get(off, set())
                    except Exception:
                        pass
                    break
    return g


def path_to(g, start, target, maxd=12):
    prev = {start: None}
    q = collections.deque([(start, 0)])
    while q:
        n, d = q.popleft()
        if n == target:
            path = []
            while n is not None:
                path.append(n)
                n = prev[n]
            return list(reversed(path))
        if d >= maxd:
            continue
        for t in g.get(n, ()):
            if t not in prev:
                prev[t] = n
                q.append((t, d + 1))
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('kext')
    ap.add_argument('target')
    ap.add_argument('starts', nargs='*')
    ap.add_argument('--ext-table', help='external method 表基址（fn 在项内 +8，步长 0x30，selector 基 0x100）')
    ap.add_argument('--count', type=int, default=0x13)
    a = ap.parse_args()

    m, ins = load(a.kext)
    bases = vptr_bases(ins)
    off2t = slot_map(bases)
    g = build_graph(ins, off2t)
    target = int(a.target, 16)
    if target < 0xfffffe0000000000:
        target |= 0xfffffe0000000000
    print(f'vptr bases={len(bases)}  slot offsets={len(off2t)}  graph nodes={len(g)}')

    starts = []
    if a.ext_table:
        base = int(a.ext_table, 16)
        if base < 0xfffffe0000000000:
            base |= 0xfffffe0000000000
        for n in range(a.count):
            fn = vd.ptr(base + n * 0x30 + 8)
            if fn:
                starts.append((f'sel{0x100 + n}', fn))
    for s in a.starts:
        v = int(s, 16)
        if v < 0xfffffe0000000000:
            v |= 0xfffffe0000000000
        starts.append((hex(v), v))

    strs = strings(m)
    for label, fn in starts:
        p = path_to(g, fn, target)
        if p:
            print(f'{label}: REACHABLE depth={len(p)-1}  ' + ' -> '.join(hex(x) for x in p))
        else:
            print(f'{label}: not reachable')
        # 全函数体扫 entitlement 字符串：边界取下一个 'bti c'（避免越界读到相邻函数）
        ents = set()
        end = fn + 0x2000
        for x in ins:
            if x.address > fn and x.mnemonic == 'bti' and x.op_str == 'c':
                end = x.address
                break
        for i in range(len(ins) - 1):
            x, y = ins[i], ins[i + 1]
            if not (fn <= x.address < end):
                continue
            if x.mnemonic == 'adrp' and y.mnemonic == 'add':
                try:
                    pg = int(x.op_str.split(',')[1].strip().lstrip('#'), 16)
                    im = int(y.op_str.split('#')[1], 16)
                    t = strs.get(pg + im, '')
                    if 'com.apple.private' in t:
                        ents.add(t)
                except Exception:
                    pass
        if ents:
            print(f'    entitlement strings in body: {sorted(ents)}')


if __name__ == '__main__':
    main()