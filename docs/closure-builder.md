# Closure Builder (Research and Verification Record)

## Conclusion in one sentence

`tools/build_closure_v2.py` can **fully rebuild an iOS 12.5.8 launch closure from a Mach-O,
byte-for-byte identical to the original that dyld itself generated on the device** (analyticsd, 14,032 bytes, 19/19 items identical).

```
$ ./tools/build_closure_v2.py rebuild \
    --target /tmp/analyticsd \
    --path /System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd \
    --out /tmp/rebuild.closure \
    --ref /tmp/ios12_progclosures.bin --ref-offset 0x1d6184
...
19/19 items fully identical   byte-for-byte identical: True
```

The significance of this result: it is not "looks similar", but that **all the encoding rules are correct**. Only with this can we generate closures that dyld will accept for arbitrary target binaries, rather than only modifying 8 bytes in place.

---

## Verification chain (each step has an independent ground truth)

| Stage | Verification method | Result |
|---|---|---|
| Closure container encoding | Disassemble `ContainerTypedBytes::findAttributePayload` + 785 real closures | `u32 = size<<8 \| type`, payload at +4, 4-byte aligned |
| Item type table | Read back immediates from each accessor (274 symbols) | All 41 items recovered |
| **RebaseFixups encoding** | Independently decode Mach-O rebase opcodes → re-encode → compare with original | **3004 B / 751 entries byte-for-byte identical** |
| **BindFixups encoding** | Same as above | **10208 B byte-for-byte identical** |
| Symbol target semantics | Read ObjC class objects in the cache to verify names | `offset = vmaddr - 0x180000000`, 4/4 hits |
| DiskSegment | Align with segment filesize/vmsize | `dfile = ceil(filesize/16K)`, `vm = ceil(vmsize/16K)` |
| Dependents | — | `imageNum = cache image index + 1` |
| **Overall** | Rebuild analyticsd's closure | **Byte-for-byte identical** |

---

## Key format details (easy to get wrong)

1. **Rebase is delta-compressed**, not an array of offsets:
   ```
   entry = (stride << 28) | (n1 << 20) | count
   ```
   - `n1 == 0` → pure skip: `offset += count * stride` (bytes, **not multiplied by 8**)
   - `n1 > 0` → repeat `count` times { emit `n1` rebases 8 bytes apart, then skip `stride*8` }
   - `(entry & 0xF00FFFFF) == 0` → `offset` reset to zero (segment boundary reset)

2. **dyld's rebase list does not include `__la_symbol_ptr`**. analyticsd has 3052 rebase opcodes, but only 2744 appear in the closure; the difference of 308 is exactly the lazy symbol pointer range. Copying the opcodes verbatim makes closure validation fail.

3. **Bind cannot be sorted by address**. dyld encodes in the original order of the bind opcode stream, compressing equal-spacing repeats via `repeatCount`. Encoding after sorting inflates the size from 10,208 to 12,544 bytes.

4. **`ADD_ADDR_ULEB` uses 64-bit wraparound to represent negative offsets** (`0xffffffffffff7700` = -0x8900). Without a 64-bit mask you decode a bunch of garbage addresses at the 2^60 scale.

5. **`EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER` field order is stub first, resolver second**. Reading them backwards points the bindings of the `_dispatch_*` family at wrong addresses.

6. **PathAndHash payload must be 4-byte aligned** (zero-padded after the trailing NUL), otherwise all subsequent items of the whole closure are misaligned.

7. **ImageArray image numbers must be consecutive** (`firstImageNum + index`), so the payload can only immediately follow the main image, no gaps allowed.

---

## Tool inventory

| File | Role |
|---|---|
| `lib/dyldinfo.py` | Mach-O classic rebase/bind opcode decoding (including uleb 64-bit wraparound) |
| `lib/fixups.py` | Closure fixup encoding/decoding + `ResolvedSymbolTarget` encoding/decoding |
| `lib/closurebuild.py` | Assemble Image / ImageArray / LaunchClosure from a Mach-O |
| `lib/cache_sym.py` | Shared-cache export trie symbol resolution (including recursive reexports) |
| `lib/dsc.py` | Shared-cache parsing (segmented SSH reads, 1.7 s) |
| `lib/macho.py` | Mach-O parsing + cdhash (byte-for-byte matches `codesign`) |
| `build_closure_v2.py` | CLI: `selftest` / `rebuild` / `clone` / `inject` |
| `selftest_closure.py` | Compare each item of rebuild result with original |
| `parse_closure.py` | Dump any closure on the device |

---

## Usage

### 1. Self-test (no network or device needed, uses a local blob)

```bash
./tools/build_closure_v2.py selftest
```

### 2. Rebuild / clone

```bash
# Full rebuild
./tools/build_closure_v2.py rebuild --target <macho> --path <device-path> --out out.closure

# Clone an existing closure on the device, swapping the main image for another binary
./tools/build_closure_v2.py clone --target /tmp/keybagd \
    --path /System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd \
    --out /tmp/keybagd.closure --ref-offset 0x1d6184
```

### 3. Inject with a payload

```bash
./tools/build_closure_v2.py inject --target /tmp/keybagd \
    --path /System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd \
    --payload payloads/stage1.dylib --entry-offset 0x0 \
    --out /tmp/pwn.closure
```

Resulting structure:

```
LaunchClosure
├── ImageArray
│   ├── image 0x2000 (keybagd, as the exec'd "main image")
│   │   flags/mapping/codesig/cdhash/path/uuid/deps/disksegs/rebase/bind/inits
│   └── image 0x2001 (payload dylib)
│       flags/mapping/path/uuid/deps/disksegs/rebase/inits
├── DyldUUID (all zeros — dyld does not validate)
├── ClosureFlags
├── LibSystemNumber
├── LibDyldEntry
├── TopImage = 0x2000
├── MainEntry = image 0x2001 + 0   ← entry redirected to the payload
└── MissingFiles (empty)
```

---

## Known limitations (two, neither affects structural correctness)

1. **10 libc symbols cannot be resolved**: `_bzero _memchr _memcmp _memcpy _memmove _memset
   _strcmp _strcpy _strlen _strstr`. They are provided by the cache's libSystem stub alias table
   and are not in any image's export trie.
   - Handling: `rebuild/clone` backfills from the reference closure by vmOffset when using the same binary;
   - No impact on the injected payload — the payload is designed to have zero binds.

2. **`InitBefores` (type 25) is dyld's init ordering derived from the dependency graph**, and this sorting algorithm has not been reproduced.
   - Same binary: copy from the reference closure (this is why rebuild can be byte-for-byte identical);
   - Different binary (e.g. swapping analyticsd for keybagd): degrade to an approximation using its own dependency list. Before going on-device, it should be cross-checked against keybagd's full dependency set.

---

## One step still missing before going on-device

The closure file must be placed where dyld will read it:

```
{/private/var/tmp or $TMPDIR}/com.apple.dyld/<basename>-<UUID32hex>.closure
```

But the order in `_main` is **check the cache trie first; if it hits and validates, use it directly — the file is never looked at**. The analyticsd closure in this device's cache is currently valid, so the file path is never reached. To reach the file path, the cached closure must first be invalidated (swap the main executable → cdhash/UUID change).

This step touches system files and requires separate confirmation before proceeding.
