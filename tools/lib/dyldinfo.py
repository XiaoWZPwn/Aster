"""Mach-O classic (LC_DYLD_INFO_ONLY) rebase/bind opcode 解码器。

iOS 12 的二进制用经典 dyld info opcodes（非 chained fixups），
dyld3 在构建 launch closure 时把这些 opcode 展开成 closure 的
RebaseFixups / BindFixups 数组。这个模块做同样的事，用于：
  1. 校验收到的 closure fixup 数据是否正确（与真实 closure 比对）
  2. 为新的目标二进制生成 closure fixup 数据
"""

import struct

REBASE_OPCODE_MASK = 0xF0
REBASE_IMMEDIATE_MASK = 0x0F
REBASE_OPCODE_DONE = 0x00
REBASE_OPCODE_SET_TYPE_IMM = 0x10
REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB = 0x20
REBASE_OPCODE_ADD_ADDR_ULEB = 0x30
REBASE_OPCODE_ADD_ADDR_IMM_SCALED = 0x40
REBASE_OPCODE_DO_REBASE_IMM_TIMES = 0x50
REBASE_OPCODE_DO_REBASE_ULEB_TIMES = 0x60
REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB = 0x70
REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB = 0x80

BIND_OPCODE_MASK = 0xF0
BIND_IMMEDIATE_MASK = 0x0F
BIND_OPCODE_DONE = 0x00
BIND_OPCODE_SET_DYLIB_ORDINAL_IMM = 0x10
BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB = 0x20
BIND_OPCODE_SET_DYLIB_SPECIAL_IMM = 0x30
BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM = 0x40
BIND_OPCODE_SET_TYPE_IMM = 0x50
BIND_OPCODE_SET_ADDEND_SLEB = 0x60
BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB = 0x70
BIND_OPCODE_ADD_ADDR_ULEB = 0x80
BIND_OPCODE_DO_BIND = 0x90
BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB = 0xA0
BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED = 0xB0
BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB = 0xC0
BIND_OPCODE_THREADED = 0xD0

BIND_TYPE_POINTER = 1
BIND_TYPE_TEXT_ABSOLUTE32 = 2
BIND_TYPE_TEXT_PCREL32 = 3


def read_uleb(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result & 0xFFFFFFFFFFFFFFFF, off


def read_sleb(data, off):
    result = 0
    shift = 0
    byte = 0
    while True:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            break
    if byte & 0x40:
        result |= -(1 << shift)
    return result, off


class SegInfo:
    __slots__ = ('name', 'vmaddr', 'vmsize', 'fileoff', 'filesize', 'initprot')

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, initprot):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.initprot = initprot

    def __repr__(self):
        return (f"<{self.name} vm={self.vmaddr:#x}+{self.vmsize:#x} "
                f"file={self.fileoff:#x}+{self.filesize:#x} prot={self.initprot}>")


def parse_segments(macho):
    """从 MachOFile 对象里取出 segment 列表（顺序与 load command 一致）。"""
    segs = []
    for cmd, off in macho.iter_load_commands():
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = macho.data[off + 8:off + 24].rstrip(b'\0').decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', macho.data, off + 24)
            initprot = struct.unpack_from('<i', macho.data, off + 60)[0]
            segs.append(SegInfo(segname, vmaddr, vmsize, fileoff, filesize, initprot & 7))
    return segs


def decode_rebases(macho, segs):
    """展开 rebase opcodes，返回 [(vmaddr, kind)]。

    vmaddr 是绝对虚拟地址；dyld 的 closure 里用 runtimeOffset（相对 image base），
    这里同时返回绝对地址，调用方自行相减。
    """
    out = []
    info = macho.dyld_info
    if not info or not info.get('rebase_size'):
        return out
    data = macho.data
    p = info['rebase_off']
    end = p + info['rebase_size']
    seg_index = 0
    seg_offset = 0
    rebase_type = 0

    def emit(n, skip=0):
        nonlocal seg_offset
        for _ in range(n):
            if seg_index >= len(segs):
                return
            out.append(((segs[seg_index].vmaddr + seg_offset) & 0xFFFFFFFFFFFFFFFF,
                        rebase_type))
            seg_offset = (seg_offset + 8 + skip) & 0xFFFFFFFFFFFFFFFF

    while p < end:
        byte = data[p]
        p += 1
        opcode = byte & REBASE_OPCODE_MASK
        imm = byte & REBASE_IMMEDIATE_MASK
        if opcode == REBASE_OPCODE_DONE:
            break
        elif opcode == REBASE_OPCODE_SET_TYPE_IMM:
            rebase_type = imm
        elif opcode == REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
            seg_index = imm
            seg_offset, p = read_uleb(data, p)
        elif opcode == REBASE_OPCODE_ADD_ADDR_ULEB:
            v, p = read_uleb(data, p)
            seg_offset = (seg_offset + v) & 0xFFFFFFFFFFFFFFFF
        elif opcode == REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
            seg_offset += imm * 8
        elif opcode == REBASE_OPCODE_DO_REBASE_IMM_TIMES:
            emit(imm)
        elif opcode == REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
            n, p = read_uleb(data, p)
            emit(n)
        elif opcode == REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
            v, p = read_uleb(data, p)
            emit(1, skip=v)
        elif opcode == REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
            n, p = read_uleb(data, p)
            skip, p = read_uleb(data, p)
            emit(n, skip=skip)
        else:
            raise ValueError(f"bad rebase opcode {opcode:#x} at {p-1:#x}")
    return out


def decode_binds(macho, segs):
    """展开 bind opcodes，返回 [(vmaddr, ordinal, symbol, addend, bind_type, flags)]。

    ordinal: 1-based 普通库 <0 为 special（-1 self, -2 flat, -3 weak）
    """
    out = []
    ordinals = []
    info = macho.dyld_info
    for key in ('bind_off', 'weak_bind_off', 'lazy_bind_off'):
        if not info or not info.get(key.replace('_off', '_size')):
            ordinals.append(None)
            continue
        ordinals.append((info[key], info[key.replace('_off', '_size')], key))
    data = macho.data
    for ent in ordinals:
        if ent is None:
            continue
        start, size, key = ent
        p = start
        end = p + size
        seg_index = 0
        seg_offset = 0
        ordinal = 0
        symbol = ''
        addend = 0
        bind_type = BIND_TYPE_POINTER
        sym_flags = 0

        def emit():
            nonlocal seg_offset
            if seg_index >= len(segs):
                return
            out.append(((segs[seg_index].vmaddr + seg_offset) & 0xFFFFFFFFFFFFFFFF,
                        ordinal, symbol, addend, bind_type, sym_flags, key))

        while p < end:
            byte = data[p]
            p += 1
            opcode = byte & BIND_OPCODE_MASK
            imm = byte & BIND_IMMEDIATE_MASK
            if opcode == BIND_OPCODE_DONE:
                if key != 'lazy_bind_off':
                    break
                continue
            elif opcode == BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                ordinal = imm
            elif opcode == BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                ordinal, p = read_uleb(data, p)
            elif opcode == BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                ordinal = imm if imm == 0 else (0xF0 | imm) - 0x100
            elif opcode == BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                sym_flags = imm
                e = data.index(b'\0', p)
                symbol = data[p:e].decode('ascii', 'replace')
                p = e + 1
            elif opcode == BIND_OPCODE_SET_TYPE_IMM:
                bind_type = imm
            elif opcode == BIND_OPCODE_SET_ADDEND_SLEB:
                addend, p = read_sleb(data, p)
            elif opcode == BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                seg_index = imm
                seg_offset, p = read_uleb(data, p)
            elif opcode == BIND_OPCODE_ADD_ADDR_ULEB:
                v, p = read_uleb(data, p)
                seg_offset = (seg_offset + v) & 0xFFFFFFFFFFFFFFFF
            elif opcode == BIND_OPCODE_DO_BIND:
                emit()
                seg_offset += 8
            elif opcode == BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                emit()
                v, p = read_uleb(data, p)
                seg_offset = (seg_offset + 8 + v) & 0xFFFFFFFFFFFFFFFF
            elif opcode == BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                emit()
                seg_offset += 8 + imm * 8
            elif opcode == BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                n, p = read_uleb(data, p)
                skip, p = read_uleb(data, p)
                for _ in range(n):
                    emit()
                    seg_offset += 8 + skip
            elif opcode == BIND_OPCODE_THREADED:
                # iOS 12 不该出现，出现说明不是 classic fixups
                raise ValueError(f"threaded bind opcode at {p-1:#x}")
            else:
                raise ValueError(f"bad bind opcode {opcode:#x} at {p-1:#x}")
    return out
