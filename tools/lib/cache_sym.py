"""cache_sym.py - 在 dyld 共享缓存里解析符号到 vmaddr。

closure 的 ResolvedSymbolTarget.sharedCache(offset) 语义（本机实测确认）：
    offset = 符号 vmaddr - cacheBase(0x180000000)

共享缓存镜像的 export trie 位置：
    file_offset = cache.__LINKEDIT.file_offset + image.export_off
（缓存镜像的 load command 偏移都是相对缓存 __LINKEDIT 段起址的）

另：缓存内部指针（ObjC isa/data 等）带 0x20000000000 偏置，
    解引用前要减去，见 POINTER_BIAS。
"""

import json
import os
import struct

# 本机 iPhone7,2 / iOS 12.5.8 的实测常量
CACHE_BASE = 0x180000000
POINTER_BIAS = 0x20000000000

EXPORT_SYMBOL_FLAGS_REEXPORT = 0x08
EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER = 0x10
EXPORT_SYMBOL_FLAGS_KIND_MASK = 0x03
EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0x02


def read_uleb(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7


def read_cstr(data, off):
    end = data.index(b'\0', off)
    return data[off:end].decode('ascii', 'replace'), end + 1


class TrieNode:
    __slots__ = ('flags', 'address', 'reexport_ordinal', 'reexport_name',
                 'children', 'has_terminal')

    def __init__(self):
        self.flags = 0
        self.address = 0
        self.reexport_ordinal = 0
        self.reexport_name = ''
        self.children = {}
        self.has_terminal = False


def parse_trie_node(data, off):
    """解析一个 trie 节点（含子节点递归）。"""
    node = TrieNode()
    terminal_size, p = read_uleb(data, off)
    if terminal_size:
        end = p + terminal_size
        node.has_terminal = True
        node.flags, p = read_uleb(data, p)
        if node.flags & EXPORT_SYMBOL_FLAGS_REEXPORT:
            node.reexport_ordinal, p = read_uleb(data, p)
            node.reexport_name, p = read_cstr(data, p)
        else:
            if node.flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER:
                # 顺序是 stub 在前、resolver 在后
                node.address, p = read_uleb(data, p)
                _resolver, p = read_uleb(data, p)
            else:
                node.address, p = read_uleb(data, p)
        p = end
    if p >= len(data):
        return node
    nchild = data[p]
    p += 1
    for _ in range(nchild):
        label, p = read_cstr(data, p)
        child_off, p = read_uleb(data, p)
        node.children[label] = child_off
    return node


def trie_lookup(data, symbol):
    """在 export trie 里查符号，返回 (flags, address) 或 None。

    address 是该镜像 __TEXT 内的偏移（dyld 语义：相对 mach_header）。
    """
    off = 0
    name = symbol
    while True:
        node = parse_trie_node(data, off)
        if not name:
            if not node.has_terminal:
                return None
            return node.flags, node.address
        # 最长前缀匹配
        for label in sorted(node.children, key=len, reverse=True):
            if name.startswith(label):
                off = node.children[label]
                name = name[len(label):]
                break
        else:
            return None


class CacheSymbols:
    """带本地缓存的共享缓存符号解析器。"""

    def __init__(self, cache, path_index_json=None, trie_cache_dir=None):
        self.cache = cache
        self.paths = {}
        if path_index_json and os.path.exists(path_index_json):
            with open(path_index_json) as f:
                self.paths = json.load(f)
        self.trie_dir = trie_cache_dir
        if self.trie_dir:
            os.makedirs(self.trie_dir, exist_ok=True)
        # 缓存的 __LINKEDIT 段（trie 的基准）
        self._linkedit = None
        self._hdr_cache = {}
        self._trie_cache = {}

    # ---- 基础读取 ----
    def linkedit(self):
        if self._linkedit is None:
            self._linkedit = self.cache.mappings[-1]
        return self._linkedit

    def read_vm(self, vm, size):
        fo = self.cache.vm_to_file(vm)
        if fo is None:
            raise ValueError(f"{vm:#x} 不在任何映射里")
        return self.cache.reader.read(fo, size)

    def image_index(self, path):
        idx = self.paths.get(path)
        if idx is None:
            idx = self.cache.index_of_path(path)
        return idx

    def image_text_vmaddr(self, idx):
        return self.cache.images[idx].address

    def image_header(self, idx):
        """读镜像 Mach-O 头 + load command，返回 dict。"""
        if idx in self._hdr_cache:
            return self._hdr_cache[idx]
        vm = self.image_text_vmaddr(idx)
        hdr = self.read_vm(vm, 32)
        ncmds, sizeofcmds = struct.unpack_from('<II', hdr, 16)
        blob = self.read_vm(vm, 32 + sizeofcmds)
        info = {'vmaddr': vm, 'text_vmaddr': vm, 'export_off': None,
                'dylibs': [], 'install_name': None}
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', blob, off)
            if cmd == 0x80000022:  # LC_DYLD_INFO_ONLY
                vals = struct.unpack_from('<10I', blob, off + 8)
                info['export_off'], info['export_size'] = vals[8], vals[9]
            elif cmd == 0x19:      # LC_SEGMENT_64
                segname = blob[off + 8:off + 24].rstrip(b'\0').decode('ascii', 'replace')
                vmaddr = struct.unpack_from('<Q', blob, off + 24)[0]
                if segname == '__TEXT':
                    info['text_vmaddr'] = vmaddr
            elif cmd in (0xc, 0x8000001f, 0x18):  # LOAD_DYLIB / WEAK / REEXPORT
                name_off = struct.unpack_from('<I', blob, off + 8)[0]
                end = blob.index(b'\0', off + name_off)
                info['dylibs'].append(blob[off + name_off:end].decode('ascii', 'replace'))
            elif cmd == 0xd:       # LC_ID_DYLIB
                name_off = struct.unpack_from('<I', blob, off + 8)[0]
                end = blob.index(b'\0', off + name_off)
                info['install_name'] = blob[off + name_off:end].decode('ascii', 'replace')
            off += cmdsize
        self._hdr_cache[idx] = info
        return info

    def export_trie(self, idx):
        if idx in self._trie_cache:
            return self._trie_cache[idx]
        info = self.image_header(idx)
        if info['export_off'] is None:
            return None
        if self.trie_dir:
            path = os.path.join(self.trie_dir, f'{idx:04d}.trie')
            if os.path.exists(path):
                data = open(path, 'rb').read()
                if len(data) >= 4:      # 跳过历史遗留的空文件
                    self._trie_cache[idx] = data
                    return data
        # 缓存镜像：export_off 直接就是缓存文件的偏移（本机实测，
        # 不是相对 __LINKEDIT 段起址）
        fo = info['export_off']
        size = info.get('export_size') or (1 << 20)
        data = self.cache.reader.read(fo, size)
        # 去掉尾部空洞：trie 解析不需要精确长度，但截断到合理值
        if data and data.count(0) > len(data) * 0.9:
            last = len(data) - len(data.lstrip(b'\0')[::-1].__len__())
            # 保守：保留到最后一个非零 + 4K
            nz = max(i for i, b in enumerate(data) if b) if any(data) else 0
            data = data[:min(len(data), nz + 4096)]
        if self.trie_dir:
            with open(os.path.join(self.trie_dir, f'{idx:04d}.trie'), 'wb') as f:
                f.write(data)
        self._trie_cache[idx] = data
        return data

    # ---- 对外接口 ----
    def lookup_in_image(self, idx, symbol):
        trie = self.export_trie(idx)
        if not trie:
            return None
        r = trie_lookup(trie, symbol)
        if r is None:
            return None
        flags, address = r
        if (flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE:
            return address      # 绝对地址，非 image 相对
        return self.image_header(idx)['text_vmaddr'] + address

    def resolve(self, dylib_path, symbol, depth=0, _visited=None):
        """(dylib, symbol) -> vmaddr。

        reexport 的符号可能不在本 dylib 的 trie 里（iOS 12 的 libSystem
        只用 136 字节 trie，把所有符号交给 reexport 链），所以查不到时
        递归搜它的 LC_LOAD/REEXPORT 依赖。
        """
        if depth > 8:
            return None
        if _visited is None:
            _visited = set()
        idx = self.image_index(dylib_path)
        if idx is None or idx in _visited:
            return None
        _visited.add(idx)

        trie = self.export_trie(idx)
        if not trie:
            return None
        info = _trie_lookup_full(trie, symbol)
        if info is None:
            hdr = self.image_header(idx)
            for dep in hdr['dylibs']:
                r = self.resolve(dep, symbol, depth + 1, _visited)
                if r is not None:
                    return r
            return None

        flags, address, re_ord, re_name = info
        if flags & EXPORT_SYMBOL_FLAGS_REEXPORT:
            hdr = self.image_header(idx)
            if re_ord <= 0 or re_ord > len(hdr['dylibs']):
                return None
            return self.resolve(hdr['dylibs'][re_ord - 1], re_name or symbol,
                                depth + 1, _visited)
        if (flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE:
            return address
        return self.image_header(idx)['text_vmaddr'] + address

def _trie_lookup_full(data, symbol):
    """返回 (flags, address, reexport_ordinal, reexport_name)。"""
    off = 0
    name = symbol
    while True:
        node = parse_trie_node(data, off)
        if not name:
            if not node.has_terminal:
                return None
            return (node.flags, node.address, node.reexport_ordinal,
                    node.reexport_name)
        for label in sorted(node.children, key=len, reverse=True):
            if name.startswith(label):
                off = node.children[label]
                name = name[len(label):]
                break
        else:
            return None
