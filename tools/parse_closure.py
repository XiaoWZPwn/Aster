#!/usr/bin/env python3
"""parse_closure.py - 读取并解析设备 dyld 共享缓存 progClosures 段里的真实 launch closure。

用法:
    ./parse_closure.py --list                 # 列出所有 closure（偏移/大小/主镜像路径/cdhash）
    ./parse_closure.py --path analyticsd      # 定位并完整 dump 指定可执行文件的 closure
    ./parse_closure.py --offset 0x0           # dump 指定偏移处的 closure
    ./parse_closure.py --file blob.bin        # dump 本地 blob（单条 closure）

区域信息（progClosures / progClosuresTrie）从缓存 header 直接读，不写死。
首次 --list 会把 4MB 区域拉到本地缓存，之后秒开。
"""
import argparse
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'lib'))

import closure as C
import dsc

LOCAL_BLOB = '/tmp/ios12_progclosures.bin'


def fetch_region(force=False):
    """把 progClosures 段整体拉到本地（一次性 ssh）。"""
    cache = dsc.SharedCache()
    va, size = cache.prog_closures_addr, cache.prog_closures_size
    if not va or not size:
        sys.exit('缓存 header 里没有 progClosures 段')
    foff = cache.vm_to_file(va)
    if foff is None or foff % 4096:
        sys.exit(f'progClosures 文件偏移异常: {foff!r}')
    rounded = (size + 4095) // 4096 * 4096

    if not force and os.path.exists(LOCAL_BLOB) and os.path.getsize(LOCAL_BLOB) == rounded:
        return open(LOCAL_BLOB, 'rb').read()

    print(f'[fetch] va={va:#x} size={size:#x} fileoff={foff:#x} ({size/1024/1024:.2f} MB)',
          file=sys.stderr)
    cmd = (f'dd if={dsc.CACHE_PATH} bs=4096 skip={foff // 4096} '
           f'count={rounded // 4096} 2>/dev/null')
    data = subprocess.run([dsc.IDEV, cmd], capture_output=True).stdout
    if len(data) != rounded:
        sys.exit(f'读取长度不符: {len(data)} != {rounded}')
    open(LOCAL_BLOB, 'wb').write(data)
    return data


def top_image_path(blob, clo):
    """从 closure 里取出主标号镜像的路径（String 解码）。"""
    top = None
    for c in clo.children:
        if c.type == C.TYPE_TOP_IMAGE and len(c.payload) >= 4:
            top = struct.unpack_from('<I', c.payload, 0)[0]
            break
    for c in clo.children:
        if c.type != C.TYPE_IMAGE_ARRAY:
            continue
        for num, img in C.image_array_entries(blob, c):
            if top is not None and num != top:
                continue
            for child in img.children:
                if child.type == C.TYPE_PATH_AND_HASH:
                    return child.payload[4:].split(b'\0', 1)[0].decode('utf-8', 'replace'), num
    return None, top


def summarize(blob):
    rows = []
    for off, size in C.iter_closures(blob):
        clo = C.parse_closure(blob, off)
        path, num = top_image_path(blob, clo)
        cdhash = None
        for c in clo.children:
            if c.type == C.TYPE_IMAGE_ARRAY:
                for n, img in C.image_array_entries(blob, c):
                    if n != num:
                        continue
                    for child in img.children:
                        if child.type == C.TYPE_CDHASH:
                            cdhash = child.payload.hex()
        rows.append((off, size, num, path, cdhash))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', action='store_true', help='列出所有 closure')
    ap.add_argument('--path', help='按主镜像路径定位（子串匹配）')
    ap.add_argument('--offset', help='dump 指定偏移的 closure')
    ap.add_argument('--file', help='dump 本地 blob 文件')
    ap.add_argument('--refetch', action='store_true', help='重新从设备拉取')
    args = ap.parse_args()

    if args.file:
        blob = open(args.file, 'rb').read()
        off = int(args.offset, 0) if args.offset else 0
        print(C.dump_with_images(blob, C.parse_closure(blob, off)))
        return

    blob = fetch_region(args.refetch)

    if args.list or (not args.path and not args.offset):
        rows = summarize(blob)
        print(f'{"offset":>10} {"size":>8}  {"imgNum":>7}  {"cdhash":<40}  path')
        for off, size, num, path, cdhash in rows:
            print(f'{off:#10x} {size:>10}  '
                  f'{num if num is not None else 0:>7}  '
                  f'{(cdhash or "-"):<40}  {path or "<unknown>"}')
        print(f'\n共 {len(rows)} 条 closure，区域 {len(blob)} 字节')
        return

    if args.path:
        rows = [r for r in summarize(blob) if r[3] and args.path in r[3]]
        if not rows:
            sys.exit(f'未找到包含 {args.path!r} 的 closure')
        for off, size, num, path, cdhash in rows:
            print(f'=== @{off:#x} size={size:#x} imageNum={num:#x} cdhash={cdhash}\n    {path}\n')
        off = rows[0][0]
        print(C.dump_with_images(blob, C.parse_closure(blob, off)))
        return

    off = int(args.offset, 0)
    print(C.dump_with_images(blob, C.parse_closure(blob, off)))


if __name__ == '__main__':
    main()
