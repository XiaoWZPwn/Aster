"""closure fixup 编解码（dyld-650 / iOS 12 实测格式）。

编码规则来自 dyld-650.3.4 的 `Image::forEachFixup`（0x2d414）与
`ClosureBuilder::addRebaseInfo` / `ImageWriter::setRebaseInfo` 反汇编：

RebaseFixups（type 20）是 u32 数组，每条：
    entry = (stride << 28) | (n1 << 20) | count
  解码状态机（offset 为相对 image base 的 vmOffset）：
    n1 = (entry >> 20) & 0xFF
    count = entry & 0xFFFFF
    stride = entry >> 28
    if n1 == 0:
        if (entry & 0xF00FFFFF) == 0:  offset = 0          # 归零
        else:                          offset += count * stride        # 纯跳过（字节）
    else:
        for _ in range(count):
            for _ in range(n1):
                emit(offset); offset += ptrSize
            offset += stride * ptrSize                      # 跳过 stride*8 字节
  注意纯跳过路径不加 ptrSize 倍数；n1>0 路径的 stride 乘 ptrSize。

BindFixups（type 21）每条 16 字节：
    { u64 target; u64 extra }
    extra = vmOffset[0:40] | skipCount[40:48] | repeatCount[48:64]
  解码：重复 repeatCount 次，每次 emit(vmOffset, target) 后
        vmOffset += (skipCount + 1) * 8

ResolvedSymbolTarget（u64）：
    raw & 3 == 0 -> rebase
    raw & 3 == 1 -> shared cache，offset = raw >> 2
    raw & 3 == 2 -> image，imageNum = (raw >> 2) & 0xFFFFF，offset = raw >> 24
    raw & 3 == 3 -> 绝对地址，address = raw >> 2
"""

import struct

PTR = 8
MAX_COUNT = 0xFFFFF      # count 20 bits
MAX_N1 = 0xFF            # n1 8 bits
MAX_STRIDE = 0xF         # stride 4 bits


# --------------------------------------------------------------------------
# 解码
# --------------------------------------------------------------------------
def decode_rebases(payload, ptr_size=PTR):
    """把 RebaseFixups payload 展开成 vmOffset 列表。"""
    n = len(payload) // 4
    entries = struct.unpack_from('<%dI' % n, payload, 0)
    out = []
    off = 0
    for e in entries:
        n1 = (e >> 20) & MAX_N1
        cnt = e & MAX_COUNT
        stride = e >> 28
        if n1 == 0:
            if (e & 0xF00FFFFF) == 0:
                off = 0
            else:
                off += cnt * stride
            continue
        for _ in range(cnt):
            for _ in range(n1):
                out.append(off)
                off += ptr_size
            off += stride * ptr_size
    return out


def decode_binds(payload):
    """把 BindFixups payload 展开成 [(vmOffset, target_raw)]。"""
    n = len(payload) // 16
    out = []
    for i in range(n):
        target, extra = struct.unpack_from('<QQ', payload, i * 16)
        off = extra & 0xFFFFFFFFFF
        skip = (extra >> 40) & 0xFF
        rep = extra >> 48
        for _ in range(rep):
            out.append((off, target))
            off += (skip + 1) * PTR
    return out


# --------------------------------------------------------------------------
# 编码
# --------------------------------------------------------------------------
def _split_delta(delta):
    """把纯跳过量拆成 (stride, count)，保持 stride 最小（dyld 优先 stride=1）。"""
    if delta <= 0:
        return None
    for stride in range(1, MAX_STRIDE + 1):
        if delta % stride == 0 and delta // stride <= MAX_COUNT:
            return stride, delta // stride
    return None


def encode_rebases(offsets, ptr_size=PTR, merge=True):
    """把 vmOffset 升序列表压成 RebaseFixups payload。

    merge=True 时把相邻完全相同的 entry 合并进 count（dyld writer 的行为），
    这样 output 与真实 closure 的数组更接近。
    """
    offs = sorted(offsets)
    entries = []
    off = 0
    i = 0
    total = len(offs)

    def push(e):
        # dyld writer 的合并条件：新 entry 与上一条的 bits20-31（n1 + stride）
        # 相同就把上一条的 count 加 1、不新增 entry（见 ClosureBuilder::addRebaseInfo
        # 0x323f0 的 eor/lsr #20 判断）。
        if (merge and entries and (entries[-1] >> 20) == (e >> 20)
                and (entries[-1] & MAX_COUNT) < MAX_COUNT):
            entries[-1] = (entries[-1] & 0xFFF00000) | ((entries[-1] & MAX_COUNT) + 1)
        else:
            entries.append(e)

    while i < total:
        target = offs[i]
        # 1) 先纯跳过到 target
        if off < target:
            delta = target - off
            sp = _split_delta(delta)
            if sp is None:
                raise ValueError(f"无法编码的跳过量 {delta:#x} (offset={target:#x})")
            stride, cnt = sp
            push((stride << 28) | cnt)      # n1 = 0
            off += cnt * stride
        elif off > target:
            raise ValueError(f"offset 交叉 {off:#x} > {target:#x}")
        # 2) 数连续 8 字节步进的 run
        run = 1
        while i + run < total and offs[i + run] == off + run * ptr_size:
            run += 1
        run = min(run, MAX_N1)
        # 3) run 之后的间隙
        nxt = i + run
        if nxt < total:
            gap = offs[nxt] - (off + run * ptr_size)
        else:
            gap = 0
        stride = 0
        if gap:
            if gap % ptr_size == 0 and gap // ptr_size <= MAX_STRIDE:
                stride = gap // ptr_size
            else:
                stride = 0      # 拆成「run + 单独纯跳过」
        push((stride << 28) | (run << 20) | 1)
        off += run * ptr_size + stride * ptr_size
        i = nxt
        if gap and stride == 0:
            sp = _split_delta(gap)
            if sp is None:
                raise ValueError(f"无法编码的间隙 {gap:#x}")
            s2, c2 = sp
            push((s2 << 28) | c2)
            off += c2 * s2
    return b''.join(struct.pack('<I', e) for e in entries)


def encode_binds(pairs):
    """[(vmOffset, target_raw)] -> BindFixups payload（自动合并等距重复）。"""
    items = list(pairs)
    out = []
    i = 0
    n = len(items)
    while i < n:
        off, target = items[i]
        # 找「同 target、等距、连续」的重复
        rep = 1
        skip = 0
        if i + 1 < n:
            t2, o2 = items[i + 1][1], items[i + 1][0]
            if t2 == target and o2 > off:
                step = o2 - off
                if step % PTR == 0:
                    cand_skip = step // PTR - 1
                    if 0 <= cand_skip <= 0xFF:
                        j = i + 1
                        while (j < n and items[j][1] == target
                               and items[j][0] == off + (j - i) * step
                               and (j - i) <= 0xFFFF):
                            j += 1
                        rep = j - i
                        skip = cand_skip
        extra = (off & 0xFFFFFFFFFF) | (skip << 40) | (rep << 48)
        out.append(struct.pack('<QQ', target, extra))
        i += rep
    return b''.join(out)


# --------------------------------------------------------------------------
# 符号目标编码
# --------------------------------------------------------------------------
def target_rebase():
    return 0


def target_shared_cache(offset):
    return ((offset & 0xFFFFFFFFFFFFFFF) << 2) | 1


def target_image(image_num, offset):
    return ((image_num & 0xFFFFF) << 2) | ((offset & 0xFFFFFFFFFF) << 24) | 2


def target_absolute(address):
    return ((address & 0x3FFFFFFFFFFFFFFF) << 2) | 3


def decode_target(raw):
    kind = raw & 3
    if kind == 0:
        return ('rebase', 0, 0)
    if kind == 1:
        return ('sharedCache', 0, raw >> 2)
    if kind == 2:
        return ('image', (raw >> 2) & 0xFFFFF, raw >> 24)
    return ('absolute', 0, raw >> 2)
