"""dsc.py - dyld_shared_cache (dyld-650, iOS 12) 解析器。

支持两种数据源：
  * local   直接读缓存文件
  * ssh     通过 tools/idev 远程分段读取（不用把 1.2GB 拉到本地）

header 字段偏移按 dyld-650.3.4 实测（本机 N61AP/16H88）标定：
  0x10 mappingOffset / 0x14 mappingCount
  0x18 imagesOffset  / 0x1c imagesCount
  0x28 codeSignatureOffset / 0x30 codeSignatureSize
  0x58 uuid[16]
  0xb8 progClosuresAddr / 0xc0 progClosuresSize
  0xc8 progClosuresTrieAddr / 0xd0 progClosuresTrieSize
  0xd8 platform / 0xdc formatVersion
"""
import json
import os
import struct
import subprocess

CACHE_PATH = '/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64'
IDEV = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'idev')


class Reader:
    """带小块缓存的随机读。"""

    def __init__(self, local=None):
        self.local = local
        self.f = open(local, 'rb') if local else None
        self.cache = {}

    def read(self, off, size):
        key = (off // 4096, size)
        if local_hit := self.cache.get(key):
            if local_hit[0] <= off and off + size <= local_hit[0] + len(local_hit[1]):
                start = off - local_hit[0]
                return local_hit[1][start:start + size]
        if self.f:
            self.f.seek(off)
            return self.f.read(size)
        # 远程：按 4K 对齐读
        base = off // 4096 * 4096
        length = ((off - base) + size + 4095) // 4096 * 4096
        raw = subprocess.run(
            [IDEV, f'dd if={CACHE_PATH} bs=4096 skip={base // 4096} count={length // 4096} 2>/dev/null'],
            capture_output=True, check=True).stdout
        self.cache[key] = (base, raw)
        s = off - base
        return raw[s:s + size]

    def close(self):
        if self.f:
            self.f.close()


class Mapping:
    def __init__(self, address, size, file_offset, max_prot, init_prot):
        self.address = address
        self.size = size
        self.file_offset = file_offset
        self.max_prot = max_prot
        self.init_prot = init_prot

    def vm_to_file(self, vm):
        if not (self.address <= vm < self.address + self.size):
            return None
        return self.file_offset + (vm - self.address)

    def __repr__(self):
        return (f"Mapping(vm={self.address:#x}+{self.size:#x}, "
                f"file={self.file_offset:#x}, prot={self.max_prot}/{self.init_prot})")


class ImageInfo:
    def __init__(self, address, mod_time, inode, path_offset, index):
        self.address = address
        self.mod_time = mod_time
        self.inode = inode
        self.path_offset = path_offset
        self.index = index
        self._path = None

    def __repr__(self):
        return f"ImageInfo(#{self.index} {self._path or '?'} @{self.address:#x})"


class SharedCache:
    def __init__(self, local=None):
        self.reader = Reader(local)
        hdr = self.reader.read(0, 0x140)
        if not hdr.startswith(b'dyld_v1'):
            raise ValueError("不是 dyld 共享缓存")
        self.header = hdr
        u32 = lambda o: struct.unpack_from('<I', hdr, o)[0]
        u64 = lambda o: struct.unpack_from('<Q', hdr, o)[0]

        self.mapping_offset = u32(0x10)
        self.mapping_count = u32(0x14)
        self.images_offset = u32(0x18)
        self.images_count = u32(0x1c)
        self.code_sign_offset = u64(0x28)
        self.code_sign_size = u64(0x30)
        self.uuid = hdr[0x58:0x68]
        self.prog_closures_addr = u64(0xb8)
        self.prog_closures_size = u64(0xc0)
        self.trie_addr = u64(0xc8)
        self.trie_size = u64(0xd0)
        self.platform = u32(0xd8)
        self.format_version = u32(0xdc)

        self.mappings = []
        for i in range(self.mapping_count):
            o = self.mapping_offset + i * 32
            a, s, fo, mx, ini = struct.unpack('<QQQII', self.reader.read(o, 32))
            self.mappings.append(Mapping(a, s, fo, mx, ini))

        self.images = []
        blob = self.reader.read(self.images_offset, self.images_count * 32)
        for i in range(self.images_count):
            a, mt, ino, pfo, _pad = struct.unpack_from('<QQQII', blob, i * 32)
            self.images.append(ImageInfo(a, mt, ino, pfo, i))

    # ---- 工具 ----
    def vm_to_file(self, vm):
        for m in self.mappings:
            r = m.vm_to_file(vm)
            if r is not None:
                return r
        return None

    def path_of(self, img):
        if img._path is None:
            raw = self.reader.read(img.path_offset, 512)
            img._path = raw.split(b'\0')[0].decode('utf-8', 'replace')
        return img._path

    def index_of_path(self, path):
        for img in self.images:
            if self.path_of(img) == path:
                return img.index
        return None

    def find_text(self, path):
        """返回 (vmaddr, file_offset) 便于后续打补丁定位。"""
        idx = self.index_of_path(path)
        if idx is None:
            return None
        img = self.images[idx]
        return img.address, self.vm_to_file(img.address)

    def describe(self):
        lines = [
            f"uuid              {self.uuid.hex()}",
            f"platform          {self.platform}  formatVersion {self.format_version}",
            f"mappings          {len(self.mappings)}",
        ]
        for m in self.mappings:
            lines.append(f"  {m}")
        lines += [
            f"images            {len(self.images)}",
            f"progClosures      vm={self.prog_closures_addr:#x} size={self.prog_closures_size:#x} "
            f"file={self.vm_to_file(self.prog_closures_addr)}",
            f"progClosuresTrie  vm={self.trie_addr:#x} size={self.trie_size:#x} "
            f"file={self.vm_to_file(self.trie_addr)}",
            f"codeSignature     file={self.code_sign_offset:#x} size={self.code_sign_size:#x}",
        ]
        return '\n'.join(lines)

    def dump_paths(self, out_json):
        """逐条读取（慢，每条一次远程读）。仅本地文件模式或无 SSH 时使用。"""
        table = {}
        for img in self.images:
            try:
                table[self.path_of(img)] = img.index
            except Exception:
                pass
        with open(out_json, 'w') as f:
            json.dump(table, f, ensure_ascii=False, indent=0)
        return table

    def build_path_index(self, out_json='cache_paths.json'):
        """一次性批量提取所有镜像路径并存成 JSON（远程模式下走单个 SSH 会话）。"""
        if self.reader.f:
            table = {}
            for img in self.images:
                table[self.path_of(img)] = img.index
            with open(out_json, 'w') as f:
                json.dump(table, f, ensure_ascii=False, indent=0)
            return table

        cmds = [f'C={CACHE_PATH}']
        for img in self.images:
            cmds.append(
                f"printf '{img.index}\\t'; "
                f"dd if=$C bs=1 skip={img.path_offset} count=160 2>/dev/null "
                f"| tr '\\000' '\\n' | head -1")
        script = '#!/bin/sh\n' + '\n'.join(cmds) + '\n'
        proc = subprocess.run([IDEV, 'sh -s'], input=script.encode(),
                              capture_output=True)
        table = {}
        for line in proc.stdout.decode('utf-8', 'replace').splitlines():
            if '\t' not in line:
                continue
            idx, _, path = line.partition('\t')
            path = path.strip()
            if idx.isdigit() and path.startswith('/'):
                table[path] = int(idx)
        with open(out_json, 'w') as f:
            json.dump(table, f, ensure_ascii=False, indent=0)
        return table


if __name__ == '__main__':
    import sys
    local = sys.argv[1] if len(sys.argv) > 1 and os.path.exists(sys.argv[1]) else None
    c = SharedCache(local)
    print(c.describe())
    if len(sys.argv) > 2 and sys.argv[-1] == '--paths':
        t = c.dump_paths('cache_paths.json')
        print(f"\n已导出 {len(t)} 条路径 -> cache_paths.json")
        for p in ['/usr/lib/libSystem.B.dylib', '/usr/lib/libobjc.A.dylib',
                  '/System/Library/Frameworks/Foundation.framework/Foundation']:
            print(f"  {p} -> {t.get(p)}")
