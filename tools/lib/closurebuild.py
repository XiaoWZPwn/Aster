"""closurebuild.py - 从真实 Mach-O 组装 dyld-650 launch closure。

所有编码都已用「重新生成 analyticsd 的 closure 并与设备上 dyld 生成的
原版逐字节比对」验证过（rebase/bind payload 均 100% 一致）。

组装一个 closure 需要的输入：
  * target Mach-O      —— 作为 main image（launchd 实际 exec 的那个文件）
  * 可选的注入 dylib   —— 作为额外的 pwn image
  * 共享缓存符号解析器 —— cache_sym.CacheSymbols，用于把 bind 符号解析成
                          ResolvedSymbolTarget.sharedCache(offset)
"""

import struct

import closure as C
import dyldinfo
import fixups
import macho

CACHE_BASE = 0x180000000
PAGE = 0x4000       # arm64 16K 页


# --------------------------------------------------------------------------
# TLV 基础设施：u32 = (payload_size << 8) | type
# --------------------------------------------------------------------------
def tlv(type_, payload):
    assert len(payload) % 4 == 0, f"type {type_} payload 必须 4 字节对齐"
    assert len(payload) <= 0xFFFFFF
    return struct.pack('<I', (len(payload) << 8) | type_) + payload


def container(type_, children):
    return tlv(type_, b''.join(children))


# --------------------------------------------------------------------------
# 单个 Image 的各 item
# --------------------------------------------------------------------------
def item_image_flags(image_num, *, is64=True, has_readonly_data=False,
                     never_unload=True, executable=True, objc=True,
                     p16k=True, has_weak_defs=True, max_load_count=0,
                     invalid=False, in_cache=False, overridable=False):
    v = 0
    v |= (image_num & 0xFFFF)
    v |= (max_load_count & 0xFFF) << 16
    bits = [
        (28, invalid), (29, p16k), (30, is64), (31, objc),
        (32, has_readonly_data), (33, False), (34, has_weak_defs),
        (35, never_unload), (36, False), (37, False), (38, False),
        (39, not executable), (40, executable), (41, overridable),
        (42, in_cache),
    ]
    for shift, on in bits:
        if on:
            v |= 1 << shift
    return tlv(7, struct.pack('<Q', v))


def item_mapping_info(slice_offset_4k, linkedit_pages_16k):
    """{sliceOffsetIn4K, __LINKEDIT 页数(16K)}。

    实测：analyticsd -> 0x35 / 0x4，其中 0x35 = 总 vmsize/4K，
    0x4 = __LINKEDIT vmsize/16K。
    """
    return tlv(12, struct.pack('<II', slice_offset_4k, linkedit_pages_16k))


def item_code_signature(off, size):
    return tlv(18, struct.pack('<II', off, size))


def item_cdhash(cdhash):
    return tlv(10, cdhash)


def item_path_and_hash(path):
    h = 0
    for b in path.encode():
        h = (h * 5 + b) & 0xFFFFFFFF
    raw = struct.pack('<I', h) + path.encode() + b'\0'
    raw += b'\0' * (-len(raw) % 4)
    return tlv(8, raw)


def item_uuid(uuid):
    return tlv(11, uuid)


def item_dependents(image_nums, kinds=None):
    """每条 4 字节：imageNum[0:30] | kind[30:32]（0 normal / 1 weak / 2 upward）。"""
    out = b''
    for i, n in enumerate(image_nums):
        k = kinds[i] if kinds else 0
        out += struct.pack('<I', (n & 0x3FFFFFFF) | ((k & 3) << 30))
    return tlv(15, out)


def item_disk_segments(segments):
    """segments: [(file_page_delta, vm_page_count, perms)]"""
    out = b''
    for dfile, vmpages, perms in segments:
        v = ((dfile & 0x3FFFFFFF) | ((vmpages & 0x3FFFFFFF) << 30)
             | ((perms & 0xF) << 60))
        out += struct.pack('<Q', v)
    return tlv(13, out)


def item_init_offsets(offsets):
    return tlv(16, b''.join(struct.pack('<I', o) for o in offsets))


def item_init_befores(image_nums):
    return tlv(25, b''.join(struct.pack('<I', n) for n in image_nums))


def item_rebases(payload):
    return tlv(20, payload)


def item_binds(payload):
    return tlv(21, payload)


def item_closure_flags(initial_load_count=0, used_at_paths=False,
                       used_fallback_paths=False):
    v = (initial_load_count & 0xFFFF) << 2
    if used_at_paths:
        v |= 1
    if used_fallback_paths:
        v |= 2
    return tlv(32, struct.pack('<I', v))


def item_dyld_uuid(uuid):
    return tlv(33, uuid)


def item_u32(type_, value):
    return tlv(type_, struct.pack('<I', value))


def item_u64(type_, value):
    return tlv(type_, struct.pack('<Q', value))


# --------------------------------------------------------------------------
# Mach-O -> Image 描述
# --------------------------------------------------------------------------
def disk_segments_of(mof):
    """把 Mach-O 的段转成 closure 的增量式 DiskSegment 编码。

    perms 来自 initprot；filePageDelta 用「本段 fileoff/16K - 上一段
    fileoff/16K」，与 Apple 的原版 closure 完全一致。
    """
    def pages(n):
        return (n + PAGE - 1) // PAGE

    out = []
    for seg in mof.segments:
        out.append((pages(seg.filesize), pages(seg.vmsize),
                    seg.initprot & 0xF if seg.name != '__PAGEZERO' else 0))
    return out


def init_offsets_of(mof):
    """__mod_init_func 里的函数指针（转成相对 __TEXT 的 vmOffset）。"""
    base = mof.base_vmaddr()
    for seg in mof.segments:
        if seg.name != '__DATA' and seg.name != '__DATA_CONST':
            continue
    # 直接扫 section
    offs = []
    for sec in iter_sections(mof):
        if sec[0] == '__mod_init_func':
            name, addr, size, foff = sec
            for i in range(0, size, 8):
                ptr = struct.unpack_from('<Q', mof.data, foff + i)[0]
                offs.append(ptr - base)
    return offs


def iter_sections(mof):
    """[(secname, addr, size, fileoff)]"""
    out = []
    for cmd, off in mof.iter_load_commands():
        if cmd != 0x19:
            continue
        nsects = struct.unpack_from('<I', mof.data, off + 64)[0]
        for i in range(nsects):
            s = off + 72 + i * 80
            secname = mof.data[s:s + 16].rstrip(b'\0').decode('ascii', 'replace')
            addr, size = struct.unpack_from('<QQ', mof.data, s + 32)
            foff = struct.unpack_from('<I', mof.data, s + 48)[0]
            out.append((secname, addr, size, foff))
    return out


# --------------------------------------------------------------------------
# 组装
# --------------------------------------------------------------------------
class BuiltImage:
    def __init__(self, image_num, mof, path, blob=None):
        self.image_num = image_num
        self.mof = mof
        self.path = path
        self.blob = blob
        self.deps = []
        self.rebase_payload = b''
        self.bind_payload = b''
        self.init_befores = []
        self.init_offsets = []
        self.flags_extra = {}
        self.custom_children = []

    def serialize(self):
        mof = self.mof
        base = mof.base_vmaddr()
        text = mof.segments_by_name().get('__TEXT')
        total_vm = max(s.vmaddr + s.vmsize for s in mof.segments) - base
        kids = [
            item_image_flags(self.image_num, **self.flags_extra),
            item_mapping_info(total_vm // PAGE,
                              (mof.segments_by_name().get('__LINKEDIT').vmsize // PAGE)
                              if '__LINKEDIT' in mof.segments_by_name() else 0),
            item_code_signature(mof.code_sign_off, mof.code_sign_size),
        ]
        cd = mof.cdhash()
        if cd:
            kids.append(item_cdhash(cd))
        kids.append(item_path_and_hash(self.path))
        if mof.uuid:
            kids.append(item_uuid(mof.uuid))
        if self.deps:
            kids.append(item_dependents(self.deps))
        kids.append(item_disk_segments(disk_segments_of(mof)))
        if self.rebase_payload:
            kids.append(item_rebases(self.rebase_payload))
        if self.bind_payload:
            kids.append(item_binds(self.bind_payload))
        if self.init_offsets:
            kids.append(item_init_offsets(self.init_offsets))
        if self.init_befores:
            kids.append(item_init_befores(self.init_befores))
        kids.extend(self.custom_children)
        return container(3, kids)


def build_image_array(images):
    """images: [BuiltImage]，返回 ImageArray 的完整字节。"""
    blobs = [im.serialize() for im in images]
    count = len(blobs)
    head_size = 8 + 4 * count
    offs = []
    cur = head_size
    for b in blobs:
        offs.append(cur)
        cur += len(b)
    payload = struct.pack('<II', images[0].image_num, count)
    payload += b''.join(struct.pack('<I', o) for o in offs)
    payload += b''.join(blobs)
    return tlv(2, payload)


def build_launch_closure(images, *, top_image_num, main_entry,
                         lib_dyld_entry, libsystem_num,
                         closure_flags=0, dyld_uuid=b'\0' * 16,
                         missing_files=b'', boot_uuid=None):
    kids = [build_image_array(images)]
    kids.append(item_dyld_uuid(dyld_uuid))
    kids.append(item_u32(32, closure_flags))
    kids.append(item_u32(38, libsystem_num))
    kids.append(item_u64(37, lib_dyld_entry))
    kids.append(item_u32(36, top_image_num))
    kids.append(item_u64(40, main_entry))
    kids.append(tlv(34, missing_files))
    if boot_uuid is not None:
        # type 39：dyld 用 strcmp 比对，必须是 NUL 结尾的 36 字符 UUID 串
        b = boot_uuid.encode() if isinstance(boot_uuid, str) else boot_uuid
        if not b.endswith(b'\0'):
            b += b'\0'
        while len(b) % 4:
            b += b'\0'
        kids.append(tlv(39, b))
    return container(1, kids)


# --------------------------------------------------------------------------
# 便捷构造：从设备文件生成 image
# --------------------------------------------------------------------------
def make_image(image_num, mof, path, symresolver=None, dylib_num_of=None,
               reference_targets=None):
    """按 Mach-O 内容填好 fixup / 依赖 / init 列表。"""
    im = BuiltImage(image_num, mof, path)
    base = mof.base_vmaddr()
    segs = dyldinfo.parse_segments(mof)

    # rebases：排除 __la_symbol_ptr（dyld 的 rebase 列表不含惰性指针）
    la = None
    for name, addr, size, foff in iter_sections(mof):
        if name == '__la_symbol_ptr':
            la = (addr - base, addr - base + size)
    reb = [a - base for a, _k in dyldinfo.decode_rebases(mof, segs)]
    if la:
        reb = [r for r in reb if not (la[0] <= r < la[1])]
    im.rebase_payload = fixups.encode_rebases(reb)

    # binds：全部保留（含 lazy），dyld 的目标里也是全量
    bnd = dyldinfo.decode_binds(mof, segs)
    pairs = []
    unresolved = []
    for addr, ordinal, symbol, addend, _tp, _fl, _key in bnd:
        vmoff = addr - base
        target = None
        v = None
        if symresolver:
            if 0 < ordinal <= len(mof.dylibs):
                v = symresolver(mof.dylibs[ordinal - 1], symbol)
            else:
                # ordinal 0 / special：dyld 走 flat 查找，按依赖顺序挨个试
                for dep in mof.dylibs:
                    v = symresolver(dep, symbol)
                    if v is not None:
                        break
            if v is not None:
                target = fixups.target_shared_cache(v - CACHE_BASE + addend)
        if target is None and reference_targets:
            # 回填：同一二进制的参考 closure 里按 vmOffset 取目标
            # （用于 libSystem stub 别名这类 export trie 里查不到的符号）
            target = reference_targets.get(vmoff)
        if target is None:
            unresolved.append((vmoff, ordinal, symbol))
            continue
        pairs.append((vmoff, target))
    pairs = dedup_pairs(pairs)
    im.bind_payload = fixups.encode_binds(pairs)
    im.unresolved = unresolved

    im.init_offsets = init_offsets_of(mof)
    if dylib_num_of is not None:
        im.deps = [dylib_num_of(p) for p in mof.dylibs]
    return im


def dedup_pairs(pairs):
    """同一地址可能被 bind 与 weak_bind 各绑一次，保留先出现的。

    注意：**不能按地址排序**。dyld 是按 bind opcode 流的原始顺序编码的，
    encode_binds 的等距合并依赖这个顺序，排序会让字节数暴涨。
    """
    seen = set()
    out = []
    for off, tgt in pairs:
        if off in seen:
            continue
        seen.add(off)
        out.append((off, tgt))
    return out
