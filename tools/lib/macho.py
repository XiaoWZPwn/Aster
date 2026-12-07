"""macho.py - 最小 Mach-O 解析器（arm64）：段、依赖、UUID、代码签名、cdhash。

只依赖标准库。用于给 closure 的 Image 条目提供 ground truth 数据。
"""
import hashlib
import struct

MH_MAGIC_64 = 0xfeedfacf
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1b
LC_LOAD_DYLIB = 0xc
LC_CODE_SIGNATURE = 0x1d
LC_MAIN = 0x80000028
CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0
CSSLOT_CODEDIRECTORY = 0


class Segment:
    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.maxprot = maxprot
        self.initprot = initprot

    def __repr__(self):
        return (f"Segment({self.name!r}, vm={self.vmaddr:#x}+{self.vmsize:#x}, "
                f"file={self.fileoff:#x}+{self.filesize:#x}, prot={self.initprot})")


class MachO:
    def __init__(self, data):
        self.data = data
        magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _res = \
            struct.unpack_from('<IiiIIIII', data, 0)
        if magic != MH_MAGIC_64:
            raise ValueError(f"不是 64 位 Mach-O (magic={magic:#x})")
        self.filetype = filetype
        self.ncmds = ncmds
        self.segments = []
        self.dylibs = []
        self.install_name = None
        self.uuid = None
        self.code_sign_off = 0
        self.code_sign_size = 0
        self.entryoff = None
        self.dyld_info = None
        self._load_commands = []
        self._parse_load_commands()

    def iter_load_commands(self):
        """返回 [(cmd, cmdsize 起始偏移)]，供外部解析未覆盖的 load command。"""
        return list(self._load_commands)

    def base_vmaddr(self):
        """镜像的 __TEXT 段 vmaddr（dyld 的 runtimeOffset 基准）。"""
        if '__TEXT' in self.segments_by_name():
            return self.segments_by_name()['__TEXT'].vmaddr
        if self.segments:
            return self.segments[0].vmaddr
        return 0

    def segments_by_name(self):
        return {s.name: s for s in self.segments}

    def _parse_load_commands(self):
        off = 0x20
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from('<II', self.data, off)
            self._load_commands.append((cmd, off))
            if cmd == 0x80000022:  # LC_DYLD_INFO_ONLY
                keys = ('rebase_off', 'rebase_size', 'bind_off', 'bind_size',
                        'weak_bind_off', 'weak_bind_size', 'lazy_bind_off',
                        'lazy_bind_size', 'export_off', 'export_size')
                vals = struct.unpack_from('<10I', self.data, off + 8)
                self.dyld_info = dict(zip(keys, vals))
            if cmd == LC_SEGMENT_64:
                (segname, vmaddr, vmsize, fileoff, filesize, maxprot,
                 initprot, nsects, flags) = struct.unpack_from('<16sQQQQiiII', self.data, off + 8)
                self.segments.append(Segment(
                    segname.rstrip(b'\0').decode('ascii', 'replace'),
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot))
            elif cmd == LC_UUID:
                self.uuid = self.data[off + 8:off + 24]
            elif cmd in (LC_LOAD_DYLIB, 0x8000001f):  # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
                name_off = struct.unpack_from('<I', self.data, off + 8)[0]
                end = self.data.index(b'\0', off + name_off)
                self.dylibs.append(self.data[off + name_off:end].decode('ascii', 'replace'))
            elif cmd == 0xd:  # LC_ID_DYLIB
                name_off = struct.unpack_from('<I', self.data, off + 8)[0]
                end = self.data.index(b'\0', off + name_off)
                self.install_name = self.data[off + name_off:end].decode('ascii', 'replace')
            elif cmd == LC_CODE_SIGNATURE:
                self.code_sign_off, self.code_sign_size = struct.unpack_from('<II', self.data, off + 8)
            elif cmd == LC_MAIN:
                self.entryoff = struct.unpack_from('<Q', self.data, off + 8)[0]
            off += cmdsize

    # ---- 代码签名 ----
    def code_directory(self):
        """返回 CodeDirectory 二进制（用于计算 cdhash）。"""
        if not self.code_sign_size:
            return None
        base = self.code_sign_off
        magic, length, count = struct.unpack_from('>III', self.data, base)
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            return None
        for i in range(count):
            slot_type, offset = struct.unpack_from('>II', self.data, base + 12 + i * 8)
            if slot_type == CSSLOT_CODEDIRECTORY:
                cd_off = base + offset
                cd_magic, cd_len = struct.unpack_from('>II', self.data, cd_off)
                return self.data[cd_off:cd_off + cd_len]
        return None

    def cdhash(self, algo='sha256'):
        cd = self.code_directory()
        if cd is None:
            return None
        h = hashlib.sha256(cd) if algo == 'sha256' else hashlib.sha1(cd)
        return h.digest()[:20]

    def page_count(self):
        return sum(s.vmsize // 0x1000 for s in self.segments)


def load(path):
    with open(path, 'rb') as f:
        return MachO(f.read())


if __name__ == '__main__':
    import sys
    m = load(sys.argv[1])
    print("filetype:", m.filetype, "segments:", len(m.segments))
    for s in m.segments:
        print("  ", s)
    print("uuid:", m.uuid.hex() if m.uuid else None)
    print("entryoff:", m.entryoff)
    cd = m.cdhash()
    print("cdhash:", cd.hex() if cd else None)
    print("dylibs:")
    for d in m.dylibs:
        print("  ", d)
