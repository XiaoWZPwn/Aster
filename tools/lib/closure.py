"""closure.py - dyld launch closure TLV 读写库。

格式依据 Fugu14 ClosurePwn (Linus Henze, Closure.swift)，每个 item 是：
    uint32 header = (body_size << 8) | type
    body[body_size]

LaunchClosure(1) 与 Image(3) 是容器，body 是子 item 的串接。
其余是叶子。类型编号见下方 TYPE_*。
"""
import struct

# 以下编号是对 iOS 12.5.8 的 /usr/lib/dyld (dyld-650.3.4) 反汇编后逐条核对的结果，
# 并用共享缓存 progClosures 段里的真实 closure 交叉验证过（4/5/6/23/28-31/42 未使用）。
TYPE_LAUNCH_CLOSURE = 1
TYPE_IMAGE_ARRAY = 2
TYPE_IMAGE = 3
TYPE_IMAGE_FLAGS = 7
TYPE_PATH_AND_HASH = 8
TYPE_FILE_INFO = 9
TYPE_CDHASH = 10
TYPE_IMAGE_UUID = 11
TYPE_MAPPING_INFO = 12
TYPE_DISK_SEGMENTS = 13
TYPE_CACHE_SEGMENTS = 14
TYPE_DEPENDENTS = 15
TYPE_HAS_INITIALIZERS = 16
TYPE_DOF_OFFSETS = 17
TYPE_CODE_SIGNATURE_LOCATION = 18
TYPE_FAIRPLAY_RANGE = 19
TYPE_REBASE_FIXUPS = 20
TYPE_BIND_FIXUPS = 21
TYPE_PATCHABLE_EXPORTS = 22
TYPE_CACHE_OVERRIDE = 24
TYPE_INIT_BEFORES = 25
TYPE_TEXT_FIXUPS = 26
TYPE_CHAINED_TARGETS = 27
TYPE_CLOSURE_FLAGS = 32
TYPE_DYLD_UUID = 33
TYPE_MISSING_FILES = 34
TYPE_ENVVARS = 35
TYPE_TOP_IMAGE = 36
TYPE_LIBDYLD_ENTRY = 37
TYPE_LIBSYSTEM_NUMBER = 38
TYPE_BOOT_UUID = 39
TYPE_MAIN_ENTRY = 40
TYPE_START_ENTRY = 41
TYPE_INTERPOSING_TUPLES = 43

# 名字表，供 dump 使用
TYPE_NAMES = {
    1: 'LaunchClosure', 2: 'ImageArray', 3: 'Image', 7: 'ImageFlags',
    8: 'PathAndHash', 9: 'FileInfo', 10: 'CDHash', 11: 'ImageUUID',
    12: 'MappingInfo', 13: 'DiskSegments', 14: 'CacheSegments',
    15: 'Dependents', 16: 'HasInitializers', 17: 'DofOffsets',
    18: 'CodeSignatureLocation', 19: 'FairPlayRange', 20: 'RebaseFixups',
    21: 'BindFixups', 22: 'PatchableExports', 24: 'CacheOverride',
    25: 'InitBefores', 26: 'TextFixups', 27: 'ChainedTargets',
    32: 'ClosureFlags', 33: 'DyldUUID', 34: 'MissingFiles', 35: 'EnvVars',
    36: 'TopImage', 37: 'LibDyldEntry', 38: 'LibSystemNumber',
    39: 'BootUUID', 40: 'MainEntry', 41: 'StartEntry',
    43: 'InterposingTuples',
}

# 容器型 item（body 是子 item 串接）。
# 注意 ImageArray(2) 不是 TLV 容器：它的 payload 是定长头 {u32 startImageNum; u32 count;
# u32 imageOffset[count]}，imageOffset 相对 payload 起址，指向内嵌的 Image(3) 容器。
CONTAINER_TYPES = (1, 3)

# ImageFlags 位定义（与 dyld/ClosurePwn 一致）
FLAG_IMAGE_NUM = (0, 0xFFFF)
FLAG_MAX_LOAD_COUNT = (16, 0xFFF)
FLAG_IS_INVALID = (28, 0x1)
FLAG_HAS_16KB_PAGES = (29, 0x1)
FLAG_IS_64 = (30, 0x1)
FLAG_HAS_OBJC = (31, 0x1)
FLAG_MAY_HAVE_PLUS_LOADS = (32, 0x1)
FLAG_IS_ENCRYPTED = (33, 0x1)
FLAG_HAS_WEAK_DEFS = (34, 0x1)
FLAG_NEVER_UNLOAD = (35, 0x1)
FLAG_CWD_SAME_AS_THIS = (36, 0x1)
FLAG_IS_PLATFORM_BINARY = (37, 0x1)
FLAG_IS_BUNDLE = (38, 0x1)
FLAG_IS_DYLIB = (39, 0x1)
FLAG_IS_EXECUTABLE = (40, 0x1)
FLAG_OVERRIDABLE_DYLIB = (41, 0x1)
FLAG_IN_DYLD_CACHE = (42, 0x1)
FLAG_HAS_TERMINATORS = (43, 0x1)
FLAG_HAS_READ_ONLY_DATA = (44, 0x1)
FLAG_HAS_CHAINED_FIXUPS = (45, 0x1)
FLAG_HAS_PRECOMPUTED_OBJC = (46, 0x1)


def _getbits(v, shift, mask):
    return (v >> shift) & mask


def _setbits(v, shift, mask, val):
    return (v & ~(mask << shift)) | ((val & mask) << shift)


def path_hash(path: bytes):
    """dyld 的路径哈希：h = h*5 + byte，不含结尾 NUL。"""
    h = 0
    for c in path:
        if c == 0:
            break
        h = (h * 5 + c) & 0xFFFFFFFF
    return h


class Item:
    type = 0

    def body(self) -> bytes:
        raise NotImplementedError

    def emit(self) -> bytes:
        b = self.body()
        if len(b) > 0xFFFFFF:
            raise ValueError(f"item type {self.type} body too large: {len(b)}")
        return struct.pack('<I', (len(b) << 8) | self.type) + b

    def __len__(self):
        return len(self.emit())


class Container(Item):
    """LaunchClosure / Image：body 为子 item 串接。"""
    def __init__(self, type_, children=None):
        self.type = type_
        self.children = children or []

    def body(self):
        return b''.join(c.emit() for c in self.children)

    def find(self, type_):
        for c in self.children:
            if c.type == type_:
                return c
        return None

    def get_or_create(self, cls):
        found = self.find(cls.type)
        if isinstance(found, cls):
            return found
        new = cls()
        self.children.append(new)
        return new


class LaunchClosure(Container):
    def __init__(self, children=None):
        super().__init__(TYPE_LAUNCH_CLOSURE, children)

    @property
    def image_array(self):
        a = self.find(TYPE_IMAGE_ARRAY)
        return a if isinstance(a, ImageArray) else None

    @property
    def top_image_number(self):
        t = self.find(TYPE_TOP_IMAGE)
        return t.image_number if t else None

    @top_image_number.setter
    def top_image_number(self, v):
        t = self.get_or_create(TopImage)
        t.image_number = v

    @property
    def flags(self):
        f = self.find(TYPE_CLOSURE_FLAGS)
        return f if isinstance(f, ClosureFlags) else None

    def image(self, number):
        arr = self.image_array
        if not arr:
            return None
        for im in arr.images:
            if im.image_number == number:
                return im
        return None


class ImageArray(Item):
    type = TYPE_IMAGE_ARRAY

    def __init__(self, first_image_number=0, has_roots=False, images=None):
        self.first_image_number = first_image_number
        self.has_roots = has_roots
        self.images = images or []

    def body(self):
        start = 8 + len(self.images) * 4
        offsets = b''
        data = b''
        for im in self.images:
            offsets += struct.pack('<I', start + len(data))
            data += im.emit()
        count = len(self.images) | (0x80000000 if self.has_roots else 0)
        return struct.pack('<II', self.first_image_number, count) + offsets + data


class Image(Container):
    def __init__(self, children=None):
        super().__init__(TYPE_IMAGE, children)

    @property
    def flags(self):
        f = self.find(TYPE_IMAGE_FLAGS)
        return f if isinstance(f, ImageFlags) else None

    @property
    def image_number(self):
        f = self.flags
        return f.image_num if f else None

    @image_number.setter
    def image_number(self, v):
        f = self.get_or_create(ImageFlags)
        if self.children[0] is not f:
            self.children.remove(f)
            self.children.insert(0, f)
        f.image_num = v

    def set_flag(self, shift, mask, val):
        f = self.get_or_create(ImageFlags)
        f.raw = _setbits(f.raw, shift, mask, val)
        return f


class ImageFlags(Item):
    type = TYPE_IMAGE_FLAGS

    def __init__(self, raw=0):
        self.raw = raw

    @property
    def image_num(self):
        return _getbits(self.raw, *FLAG_IMAGE_NUM)

    @image_num.setter
    def image_num(self, v):
        self.raw = _setbits(self.raw, FLAG_IMAGE_NUM[0], FLAG_IMAGE_NUM[1], v)

    def flag(self, spec, value=None):
        shift, mask = spec
        if value is None:
            return _getbits(self.raw, shift, mask)
        self.raw = _setbits(self.raw, shift, mask, value)

    def body(self):
        return struct.pack('<Q', self.raw)

    def describe(self):
        bits = [n for n, s in [
            ('invalid', FLAG_IS_INVALID), ('16KB', FLAG_HAS_16KB_PAGES), ('64', FLAG_IS_64),
            ('objc', FLAG_HAS_OBJC), ('neverUnload', FLAG_NEVER_UNLOAD),
            ('platform', FLAG_IS_PLATFORM_BINARY), ('bundle', FLAG_IS_BUNDLE),
            ('dylib', FLAG_IS_DYLIB), ('exec', FLAG_IS_EXECUTABLE),
            ('inCache', FLAG_IN_DYLD_CACHE), ('r/o data', FLAG_HAS_READ_ONLY_DATA),
            ('chained', FLAG_HAS_CHAINED_FIXUPS), ('preObjC', FLAG_HAS_PRECOMPUTED_OBJC),
        ] if self.flag((s[0], s[1]))]
        return f"num={self.image_num:#x} [{','.join(bits)}]"


class PathAndHash(Item):
    type = TYPE_PATH_AND_HASH

    def __init__(self, path='', hash_=None):
        self._path = path
        self._hash = path_hash(path.encode()) if path else 0
        if hash_ is not None:
            self._hash = hash_

    @property
    def path(self):
        return self._path

    @path.setter
    def path(self, v):
        self._path = v
        self._hash = path_hash(v.encode())

    @property
    def hash(self):
        return self._hash

    def body(self):
        d = struct.pack('<I', self._hash) + self._path.encode()
        while not d or d[-1] != 0 or len(d) % 4:
            d += b'\0'
        return d


class FileInfo(Item):
    type = TYPE_FILE_INFO

    def __init__(self, inode=0, mtime=0):
        self.inode = inode
        self.mtime = mtime

    def body(self):
        return struct.pack('<QQ', self.inode, self.mtime)


class CDHashEntry(Item):
    type = TYPE_CDHASH

    def __init__(self, cdhash=b''):
        self.cdhash = cdhash

    def body(self):
        if len(self.cdhash) != 20:
            raise ValueError("cdhash 必须是 20 字节")
        return self.cdhash


class ImageUUID(Item):
    type = TYPE_IMAGE_UUID

    def __init__(self, uuid=b'\0' * 16):
        self.uuid = uuid

    def body(self):
        return self.uuid


class MappingInfo(Item):
    type = TYPE_MAPPING_INFO

    def __init__(self, total_vm_pages=0, slice_offset_in_4k=0):
        self.total_vm_pages = total_vm_pages
        self.slice_offset_in_4k = slice_offset_in_4k

    def body(self):
        return struct.pack('<II', self.total_vm_pages, self.slice_offset_in_4k)


class DiskSegments(Item):
    type = TYPE_DISK_SEGMENTS

    def __init__(self, segments=None):
        self.segments = segments or []  # [(file_pages, vm_pages, perms, not_segment)]

    def add(self, file_pages, vm_pages, perms, not_segment=False):
        self.segments.append((file_pages, vm_pages, perms, not_segment))

    def body(self):
        out = b''
        for fp, vp, perms, notseg in self.segments:
            raw = (fp & 0x3FFFFFFF) | ((vp & 0x3FFFFFFF) << 30) | ((perms & 7) << 60)
            if notseg:
                raw |= 1 << 63
            out += struct.pack('<Q', raw)
        return out


class Dependents(Item):
    type = TYPE_DEPENDENTS

    LINK_REGULAR, LINK_WEAK, LINK_UPWARD, LINK_REEXPORT = 0, 1, 2, 3

    def __init__(self, images=None):
        self.images = images or []  # [(image_number, link_kind)]

    def add(self, num, kind=0):
        self.images.append((num, kind))

    def body(self):
        out = b''
        for num, kind in self.images:
            out += struct.pack('<I', (num & 0x3FFFFFFF) | ((kind & 3) << 30))
        return out


class CodeSignatureLocation(Item):
    type = TYPE_CODE_SIGNATURE_LOCATION

    def __init__(self, file_offset=0, file_size=0):
        self.file_offset = file_offset
        self.file_size = file_size

    def body(self):
        return struct.pack('<II', self.file_offset, self.file_size)


class BindFixups(Item):
    """经典 rebase/bind（iOS 12 用这个，不是 chained fixups）。"""
    type = TYPE_BIND_FIXUPS

    def __init__(self, patterns=None):
        self.patterns = patterns or []

    def body(self):
        out = b''
        for target, extra in self.patterns:
            out += struct.pack('<QQ', target, extra)
        return out


class InitBefores(Item):
    type = TYPE_INIT_BEFORES

    def __init__(self, images=None):
        self.images = images or []

    def body(self):
        return b''.join(struct.pack('<I', i) for i in self.images)


class ClosureFlags(Item):
    type = TYPE_CLOSURE_FLAGS

    def __init__(self, raw=0):
        self.raw = raw

    @property
    def init_image_count(self):
        return _getbits(self.raw, 2, 0xFFFF)

    @init_image_count.setter
    def init_image_count(self, v):
        self.raw = _setbits(self.raw, 2, 0xFFFF, v)

    @property
    def used_at_paths(self):
        return bool(self.raw & 1)

    @used_at_paths.setter
    def used_at_paths(self, v):
        self.raw = _setbits(self.raw, 0, 1, 1 if v else 0)

    @property
    def has_inserted_libraries(self):
        return bool(_getbits(self.raw, 18, 1))

    @has_inserted_libraries.setter
    def has_inserted_libraries(self, v):
        self.raw = _setbits(self.raw, 18, 1, 1 if v else 0)

    def body(self):
        return struct.pack('<I', self.raw)


class DyldUUID(Item):
    type = TYPE_DYLD_UUID

    def __init__(self, uuid=b'\0' * 16):
        self.uuid = uuid

    def body(self):
        return self.uuid


class MissingFiles(Item):
    type = TYPE_MISSING_FILES

    def __init__(self, files=None):
        self.files = files or []

    def body(self):
        out = b''
        for f in self.files:
            b = f.encode()
            if not b or b[-1] != 0:
                b += b'\0'
            out += b
        return out


class TopImage(Item):
    type = TYPE_TOP_IMAGE

    def __init__(self, image_number=0):
        self.image_number = image_number

    def body(self):
        return struct.pack('<I', self.image_number)


class LibDyldEntry(Item):
    type = TYPE_LIBDYLD_ENTRY

    def __init__(self, target=0):
        self.target = target

    def body(self):
        return struct.pack('<Q', self.target)


class LibSystemNumber(Item):
    type = TYPE_LIBSYSTEM_NUMBER

    def __init__(self, image_number=0):
        self.image_number = image_number

    def body(self):
        return struct.pack('<I', self.image_number)


class _TargetItem(Item):
    def __init__(self, target=0):
        self.target = target

    def body(self):
        return struct.pack('<Q', self.target)


class MainEntry(_TargetItem):
    type = TYPE_MAIN_ENTRY


class StartEntry(_TargetItem):
    type = TYPE_START_ENTRY


class Generic(Item):
    def __init__(self, type_=0, data=b''):
        self.type = type_
        self.data = data

    def body(self):
        return self.data


# ---- ResolvedSymbolTarget 编码 ----
TARGET_REBASE = 0
TARGET_SHARED_CACHE = 1
TARGET_IMAGE = 2
TARGET_ABSOLUTE = 3


def target_rebase():
    return 0


def target_shared_cache(offset):
    return (offset << 2) | 1


def target_image(number, offset):
    return ((number & 0xFFFFF) << 2) | ((offset & 0xFFFFFFFFFF) << 24) | 2


def target_absolute(addr):
    return (addr << 2) | 3


def target_decode(raw):
    kind = raw & 3
    if kind == 0:
        return ('rebase', 0)
    if kind == 1:
        return ('cache', raw >> 2)
    if kind == 2:
        return ('image', (raw >> 2) & 0xFFFFF, (raw & 0xFFFFFFFFFF000000) >> 24)
    return ('absolute', raw >> 2)


CAST = {
    TYPE_LAUNCH_CLOSURE: LaunchClosure, TYPE_IMAGE_ARRAY: ImageArray, TYPE_IMAGE: Image,
    TYPE_IMAGE_FLAGS: ImageFlags, TYPE_PATH_AND_HASH: PathAndHash, TYPE_FILE_INFO: FileInfo,
    TYPE_CDHASH: CDHashEntry, TYPE_IMAGE_UUID: ImageUUID, TYPE_MAPPING_INFO: MappingInfo,
    TYPE_DISK_SEGMENTS: DiskSegments, TYPE_DEPENDENTS: Dependents,
    TYPE_CODE_SIGNATURE_LOCATION: CodeSignatureLocation, TYPE_BIND_FIXUPS: BindFixups,
    TYPE_INIT_BEFORES: InitBefores, TYPE_CLOSURE_FLAGS: ClosureFlags, TYPE_DYLD_UUID: DyldUUID,
    TYPE_MISSING_FILES: MissingFiles, TYPE_TOP_IMAGE: TopImage, TYPE_LIBDYLD_ENTRY: LibDyldEntry,
    TYPE_LIBSYSTEM_NUMBER: LibSystemNumber, TYPE_MAIN_ENTRY: MainEntry, TYPE_START_ENTRY: StartEntry,
}


def parse(data, offset=0):
    v = struct.unpack_from('<I', data, offset)[0]
    type_, size = v & 0xFF, v >> 8
    body = data[offset + 4:offset + 4 + size]

    if type_ == TYPE_LAUNCH_CLOSURE:
        return LaunchClosure(_parse_children(body))
    if type_ == TYPE_IMAGE:
        return Image(_parse_children(body))
    if type_ == TYPE_IMAGE_ARRAY:
        first, count = struct.unpack_from('<II', body, 0)
        n = count & 0x7FFFFFFF
        has_roots = bool(count >> 31)
        images = []
        for i in range(n):
            off = struct.unpack_from('<I', body, 8 + i * 4)[0]
            images.append(parse(body, off))
        return ImageArray(first, has_roots, images)
    if type_ == TYPE_IMAGE_FLAGS:
        return ImageFlags(struct.unpack_from('<Q', body, 0)[0])
    if type_ == TYPE_PATH_AND_HASH:
        h = struct.unpack_from('<I', body, 0)[0]
        p = body[4:].split(b'\0')[0].decode('utf-8', 'replace')
        return PathAndHash(p, h)
    if type_ == TYPE_FILE_INFO:
        return FileInfo(*struct.unpack_from('<QQ', body, 0))
    if type_ == TYPE_CDHASH:
        return CDHashEntry(body)
    if type_ == TYPE_IMAGE_UUID:
        return ImageUUID(body[:16])
    if type_ == TYPE_MAPPING_INFO:
        return MappingInfo(*struct.unpack_from('<II', body, 0))
    if type_ == TYPE_DISK_SEGMENTS:
        segs = []
        for i in range(len(body) // 8):
            raw = struct.unpack_from('<Q', body, i * 8)[0]
            segs.append((raw & 0x3FFFFFFF, (raw >> 30) & 0x3FFFFFFF,
                         (raw >> 60) & 7, bool(raw >> 63)))
        return DiskSegments(segs)
    if type_ == TYPE_DEPENDENTS:
        imgs = []
        for i in range(len(body) // 4):
            raw = struct.unpack_from('<I', body, i * 4)[0]
            imgs.append((raw & 0x3FFFFFFF, (raw >> 30) & 3))
        return Dependents(imgs)
    if type_ == TYPE_CODE_SIGNATURE_LOCATION:
        return CodeSignatureLocation(*struct.unpack_from('<II', body, 0))
    if type_ == TYPE_BIND_FIXUPS:
        pats = []
        for i in range(len(body) // 16):
            pats.append(struct.unpack_from('<QQ', body, i * 16))
        return BindFixups(pats)
    if type_ == TYPE_INIT_BEFORES:
        return InitBefores([struct.unpack_from('<I', body, i * 4)[0] for i in range(len(body) // 4)])
    if type_ == TYPE_CLOSURE_FLAGS:
        return ClosureFlags(struct.unpack_from('<I', body, 0)[0])
    if type_ == TYPE_DYLD_UUID:
        return DyldUUID(body[:16])
    if type_ == TYPE_MISSING_FILES:
        return MissingFiles([f for f in body.split(b'\0') if f])
    if type_ == TYPE_TOP_IMAGE:
        return TopImage(struct.unpack_from('<I', body, 0)[0])
    if type_ in (TYPE_LIBDYLD_ENTRY, TYPE_MAIN_ENTRY, TYPE_START_ENTRY):
        return CAST[type_](struct.unpack_from('<Q', body, 0)[0])
    if type_ == TYPE_LIBSYSTEM_NUMBER:
        return LibSystemNumber(struct.unpack_from('<I', body, 0)[0])
    return Generic(type_, body)


def _parse_children(body):
    out = []
    off = 0
    while off + 4 <= len(body):
        v = struct.unpack_from('<I', body, off)[0]
        size = v >> 8
        out.append(parse(body, off))
        off += 4 + size
    return out


def dump(closure, indent=0):
    pad = ' ' * indent
    lines = []
    if isinstance(closure, Container):
        name = {1: 'LaunchClosure', 3: 'Image'}[closure.type]
        lines.append(f"{pad}{name} ({len(closure.children)} children)")
        for c in closure.children:
            lines.append(dump(c, indent + 2))
    elif isinstance(closure, ImageArray):
        lines.append(f"{pad}ImageArray first={closure.first_image_number:#x} "
                     f"roots={closure.has_roots} n={len(closure.images)}")
        for im in closure.images:
            lines.append(dump(im, indent + 2))
    elif isinstance(closure, ImageFlags):
        lines.append(f"{pad}ImageFlags {closure.describe()}")
    elif isinstance(closure, PathAndHash):
        lines.append(f"{pad}PathAndHash {closure.path!r} hash={closure.hash:#x}")
    elif isinstance(closure, Dependents):
        lines.append(f"{pad}Dependents {[hex(n) for n, k in closure.images]}")
    elif isinstance(closure, DiskSegments):
        lines.append(f"{pad}DiskSegments {closure.segments}")
    elif isinstance(closure, MappingInfo):
        lines.append(f"{pad}MappingInfo pages={closure.total_vm_pages} slice4k={closure.slice_offset_in_4k}")
    elif isinstance(closure, CDHashEntry):
        lines.append(f"{pad}CDHash {closure.cdhash.hex()}")
    elif isinstance(closure, TopImage):
        lines.append(f"{pad}TopImage {closure.image_number:#x}")
    elif isinstance(closure, ClosureFlags):
        lines.append(f"{pad}ClosureFlags raw={closure.raw:#x} initCount={closure.init_image_count}")
    elif isinstance(closure, InitBefores):
        lines.append(f"{pad}InitBefores {closure.images}")
    elif isinstance(closure, CodeSignatureLocation):
        lines.append(f"{pad}CodeSig off={closure.file_offset:#x} size={closure.file_size:#x}")
    elif isinstance(closure, _TargetItem):
        lines.append(f"{pad}{type(closure).__name__} {target_decode(closure.target)}")
    else:
        lines.append(f"{pad}{type(closure).__name__}")
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# 原始字节解析：直接读设备上的 closure（共享缓存 progClosures 段）
# 依据 dyld-650.3.4 的 ContainerTypedBytes::findAttributePayload 反汇编：
#   header 低 8 位 = type，高 24 位 = payload 长度（4 字节对齐）
#   payload 紧跟 header（+4），容器 payload 为子 item 串接
# ---------------------------------------------------------------------------

class RawItem:
    __slots__ = ('off', 'type', 'size', 'payload', 'children')

    def __init__(self, off, type_, size, payload):
        self.off = off
        self.type = type_
        self.size = size
        self.payload = payload
        self.children = []

    @property
    def name(self):
        return TYPE_NAMES.get(self.type, f'Unknown({self.type})')


def image_array_entries(data, arr_item):
    """解析 ImageArray 的定长 payload，返回 [(imageNum, RawItem)]。

    布局（来自 ImageArray::imageForNum 反汇编）:
        u32 startImageNum
        u32 count
        u32 imageOffset[count]   // 相对 payload 起址，指向 Image 容器
    """
    p = arr_item.payload
    if len(p) < 8:
        return []
    start, count = struct.unpack_from('<II', p, 0)
    out = []
    for i in range(count):
        rel = struct.unpack_from('<I', p, 8 + 4 * i)[0]
        off = arr_item.off + 4 + rel
        t, sz = read_header(data, off)
        img = RawItem(off, t, sz, data[off + 4:off + 4 + sz])
        img.children = _parse_container(data, off, sz, 2, 6)
        out.append((start + i, img))
    return out


def read_header(data, off):
    v = struct.unpack_from('<I', data, off)[0]
    return v & 0xFF, v >> 8


def _parse_container(data, off, size, depth, max_depth):
    end = off + 4 + size
    p = off + 4
    out = []
    while p + 4 <= end:
        t, s = read_header(data, p)
        if 4 + s > end - p:
            break
        item = RawItem(p, t, s, data[p + 4:p + 4 + s])
        if t in CONTAINER_TYPES and 0 < depth < max_depth:
            item.children = _parse_container(data, p, s, depth + 1, max_depth)
        out.append(item)
        if s == 0:
            break
        p += 4 + s
    return out


def parse_closure(data, off=0, max_depth=6):
    """解析 off 处的一个 closure，返回 RawItem（type 应为 1）。"""
    t, s = read_header(data, off)
    item = RawItem(off, t, s, data[off + 4:off + 4 + s])
    item.children = _parse_container(data, off, s, 1, max_depth)
    return item


def iter_closures(data, off=0, limit=10000):
    """progClosures 段里 closure 是首尾相接的，逐个吐出。"""
    p = off
    n = 0
    while p + 4 <= len(data) and n < limit:
        t, s = read_header(data, p)
        if t != TYPE_LAUNCH_CLOSURE or s == 0 or p + 4 + s > len(data):
            break
        yield p, s
        p += 4 + s
        n += 1


def describe_item(item):
    """把 leaf item 的 payload 解成人能看的形式。"""
    p = item.payload
    t = item.type
    try:
        if t == TYPE_IMAGE_FLAGS and len(p) >= 8:
            v = struct.unpack_from('<Q', p, 0)[0]
            return (f"imageNum={_getbits(v,0,0xFFFF):#x} "
                    f"maxLoadCount={_getbits(v,16,0xFFF)} "
                    f"invalid={_getbits(v,28,1)} p16k={_getbits(v,29,1)} "
                    f"64={_getbits(v,30,1)} objc={_getbits(v,31,1)} "
                    f"plusLoads={_getbits(v,32,1)} enc={_getbits(v,33,1)} "
                    f"weakDefs={_getbits(v,34,1)} neverUnload={_getbits(v,35,1)} "
                    f"cwdSame={_getbits(v,36,1)} platform={_getbits(v,37,1)} "
                    f"bundle={_getbits(v,38,1)} dylib={_getbits(v,39,1)} "
                    f"exe={_getbits(v,40,1)} overridable={_getbits(v,41,1)} "
                    f"inCache={_getbits(v,42,1)}")
        if t == TYPE_PATH_AND_HASH and len(p) >= 4:
            h = struct.unpack_from('<I', p, 0)[0]
            s = p[4:].split(b'\0', 1)[0]
            return f"hash={h:#x} path={s!r}"
        if t == TYPE_FILE_INFO and len(p) >= 16:
            mt, ino = struct.unpack_from('<QQ', p, 0)
            return f"mtime={mt} inode={ino}"
        if t == TYPE_CDHASH:
            return f"cdhash({len(p)}B)={p.hex()}"
        if t in (TYPE_IMAGE_UUID, TYPE_DYLD_UUID, TYPE_BOOT_UUID):
            return f"uuid={p.hex()}"
        if t == TYPE_MAPPING_INFO and len(p) >= 8:
            a, b = struct.unpack_from('<II', p, 0)
            return f"slice4kPages={a:#x} vmPagesToMap={b:#x}"
        if t == TYPE_CODE_SIGNATURE_LOCATION and len(p) >= 8:
            a, b = struct.unpack_from('<II', p, 0)
            return f"fileOffset={a:#x} fileSize={b:#x}"
        if t == TYPE_FAIRPLAY_RANGE and len(p) >= 8:
            a, b = struct.unpack_from('<II', p, 0)
            return f"off={a:#x} size={b:#x}"
        if t == TYPE_DISK_SEGMENTS:
            segs = [struct.unpack_from('<Q', p, i)[0] for i in range(0, len(p) - 7, 8)]
            # u64: filePageDelta[0:30] | vmPageCount[30:60] | perms[60:64]
            return f"{len(segs)} segs " + " ".join(
                f"[dfile={_getbits(v,0,0x3FFFFFFF):#x}p vm={_getbits(v,30,0x3FFFFFFF):#x}p "
                f"prot={_getbits(v,60,0xF)}]"
                for v in segs)
        if t == TYPE_DEPENDENTS:
            # u32: imageNum[0:30] | kind[30:32]   (kind: 0=normal 1=weak 2=upward)
            kinds = {0: 'n', 1: 'w', 2: 'u'}
            deps = []
            for i in range(0, len(p) - 3, 4):
                v = struct.unpack_from('<I', p, i)[0]
                deps.append(f"{v & 0x3FFFFFFF:#x}{kinds.get((v >> 30) & 3, '?')}")
            return f"{len(deps)} deps " + " ".join(deps)
        if t == TYPE_TOP_IMAGE and len(p) >= 4:
            return f"imageNum={struct.unpack_from('<I', p, 0)[0]:#x}"
        if t == TYPE_CLOSURE_FLAGS and len(p) >= 4:
            v = struct.unpack_from('<I', p, 0)[0]
            return (f"raw={v:#x} usedAtPaths={v & 1} usedFallbackPaths={(v >> 1) & 1} "
                    f"initialLoadCount={(v >> 2) & 0xFFFF}")
        if t in (TYPE_LIBDYLD_ENTRY, TYPE_MAIN_ENTRY, TYPE_START_ENTRY) and len(p) >= 8:
            v = struct.unpack_from('<Q', p, 0)[0]
            return f"raw={v:#x} kind={v & 3} value={v >> 2:#x}"
        if t in (TYPE_LIBSYSTEM_NUMBER,) and len(p) >= 4:
            return f"imageNum={struct.unpack_from('<I', p, 0)[0]:#x}"
        if t in (TYPE_REBASE_FIXUPS, TYPE_BIND_FIXUPS, TYPE_TEXT_FIXUPS,
                 TYPE_CHAINED_TARGETS, TYPE_INIT_BEFORES, TYPE_DOF_OFFSETS):
            u32 = [struct.unpack_from('<I', p, i)[0] for i in range(0, len(p) - 3, 4)]
            return f"{len(u32)} u32 " + " ".join(f"{x:#x}" for x in u32[:10]) + (
                " ..." if len(u32) > 10 else "")
        if t == TYPE_MISSING_FILES:
            return f"{len(p)}B {p[:48]!r}"
        if t == TYPE_ENVVARS:
            return f"{len(p)}B {p[:64]!r}"
    except Exception as e:
        return f"<decode error: {e}>"
    return p[:32].hex() + ("..." if len(p) > 32 else "")


def dump_closure(item, indent=0):
    pad = '  ' * indent
    out = [f"{pad}@{item.off:#07x} {item.type:>2} {item.name:<22} size={item.size:#06x}  "
           f"{describe_item(item)}"]
    for c in item.children:
        out.append(dump_closure(c, indent + 1))
    return '\n'.join(out)


def dump_with_images(data, item, indent=0):
    """dump_closure 的增强版：把 ImageArray 里内嵌的 Image 也展开。"""
    txt = [dump_closure(item, indent)]
    for c in item.children:
        if c.type == TYPE_IMAGE_ARRAY:
            for num, img in image_array_entries(data, c):
                txt.append(' ' * (indent + 1) * 2 + f"[imageNum={num:#x}]")
                txt.append(dump_closure(img, indent + 2))
    return '\n'.join(txt)
