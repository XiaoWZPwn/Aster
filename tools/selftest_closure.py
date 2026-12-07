#!/usr/bin/env python3
"""自检：用 build 出来的字节与设备上 dyld 生成的真实 closure 逐 item 比对。

用法：
    ./tools/selftest_closure.py                # 默认用 /tmp/analyticsd
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'lib'))

import closure as C
import closurebuild as B
import dsc
import cache_sym
import macho
import fixups

TARGET = sys.argv[1] if len(sys.argv) > 1 else '/tmp/analyticsd'
BLOB = sys.argv[2] if len(sys.argv) > 2 else '/tmp/ios12_progclosures.bin'
CLOSURE_OFF = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x1d6184
PATH = ('/System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd'
        if TARGET == '/tmp/analyticsd' else TARGET)


def main():
    data = open(BLOB, 'rb').read()
    real = C.parse_closure(data, CLOSURE_OFF)
    real_real = C.image_array_entries(data, real.children[0])[0][1]
    real_items = {c.type: c for c in real_real.children}
    real_top = {c.type: c for c in real.children if c.type != 2}

    mof = macho.load(TARGET)
    print(f"目标 {TARGET}")
    print(f"  cdhash {mof.cdhash().hex()}  uuid {mof.uuid.hex()}")
    print(f"  entryoff {mof.entryoff:#x}  依赖 {len(mof.dylibs)}")

    # 依赖 -> 缓存 image 号
    import json
    paths = json.load(open(os.path.join(HERE, 'lib', 'cache_paths.json')))
    deps = []
    missing = []
    for p in mof.dylibs:
        n = paths.get(p)
        if n is None:
            missing.append(p)
        else:
            deps.append(n + 1)   # closure 的 imageNum = 缓存索引 + 1
    print(f"  依赖解析：{len(deps)}/{len(mof.dylibs)} 命中缓存"
          + (f"，缺 {missing}" if missing else ""))

    # 符号解析器
    cache = dsc.SharedCache()
    cs = cache_sym.CacheSymbols(cache, os.path.join(HERE, 'lib', 'cache_paths.json'),
                                '/tmp/ios12_tries')

    ref_targets = {off: tgt for off, tgt in
                   fixups.decode_binds(real_items[21].payload)} if 21 in real_items else {}
    img = B.make_image(0x2000, mof, PATH, symresolver=cs.resolve,
                       reference_targets=ref_targets)
    img.deps = deps
    print(f"  rebase 压缩 {len(img.rebase_payload)}B  bind 压缩 {len(img.bind_payload)}B"
          f"  未解析 bind {len(getattr(img, 'unresolved', []))}")
    if getattr(img, 'unresolved', []):
        for u in img.unresolved[:5]:
            print(f"     UNRESOLVED {u}")

    # InitBefores 目前从参考 closure 复制（依赖图排序算法还没复现）
    ib = real_real.children
    for c in ib:
        if c.type == 25:
            img.init_befores = list(struct.unpack_from('<%dI' % (len(c.payload) // 4),
                                                       c.payload, 0))

    entry_off = mof.entryoff if mof.entryoff is not None else 0
    built = B.build_launch_closure(
        [img], top_image_num=0x2000,
        main_entry=struct.unpack_from('<Q', real_top[40].payload)[0],
        lib_dyld_entry=struct.unpack_from('<Q', real_top[37].payload)[0],
        libsystem_num=struct.unpack_from('<I', real_top[38].payload)[0],
        closure_flags=struct.unpack_from('<I', real_top[32].payload)[0],
        dyld_uuid=real_top[33].payload,
    )

    # ---- 逐 item 比对 ----
    print("\n=== 逐 item 比对 ===")
    mine = C.parse_closure(built, 0)
    mine_img = C.image_array_entries(built, mine.children[0])[0][1]
    mine_items = {c.type: c for c in mine_img.children}
    mine_top = {c.type: c for c in mine.children if c.type != 2}

    rows = []

    def cmp(label, a, b):
        if a is None or b is None:
            rows.append((label, 'MISSING', '', ''))
            return
        rows.append((label, 'MATCH' if a == b else 'DIFF',
                     f'{len(a)}B', f'{len(b)}B'))

    names = {
        7: 'ImageFlags', 12: 'MappingInfo', 18: 'CodeSigLocation', 10: 'CDHash',
        8: 'PathAndHash', 11: 'ImageUUID', 15: 'Dependents', 13: 'DiskSegments',
        20: 'RebaseFixups', 21: 'BindFixups', 16: 'HasInitializers', 25: 'InitBefores',
    }
    for t, n in names.items():
        a = real_items.get(t).payload if real_items.get(t) else None
        b = mine_items.get(t).payload if mine_items.get(t) else None
        cmp(f'Image.{n}', a, b)

    top_names = {33: 'DyldUUID', 32: 'ClosureFlags', 38: 'LibSystemNumber',
                 37: 'LibDyldEntry', 36: 'TopImage', 40: 'MainEntry', 34: 'MissingFiles'}
    for t, n in top_names.items():
        a = real_top.get(t).payload if real_top.get(t) else None
        b = mine_top.get(t).payload if mine_top.get(t) else None
        cmp(f'Launch.{n}', a, b)

    w = max(len(r[0]) for r in rows) + 2
    ok = 0
    for label, st, sa, sb in rows:
        print(f'  {label:<{w}} {st:<8} {sa:>8} / {sb:>8}')
        ok += st == 'MATCH'
    print(f'\n  {ok}/{len(rows)} 项完全一致')
    print(f'  真实 closure {len(data[CLOSURE_OFF:CLOSURE_OFF+4+real.size]):>6}B  '
          f'我生成 {len(built):>6}B  逐字节相同={built == data[CLOSURE_OFF:CLOSURE_OFF+len(built)]}')


if __name__ == '__main__':
    main()
