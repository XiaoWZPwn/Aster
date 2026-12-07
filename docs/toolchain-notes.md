# iOS 12.5.8 Closure Toolchain Notes

Built from scratch for the iPhone 6 (N61AP) / iOS 12.5.8 (16H88) / Chimera research target, with Fugu14's ClosurePwn used as historical reference. This document describes prototypes and measured behavior, not a supported jailbreak workflow.

## Files

| File | Role | Status |
|---|---|---|
| `lib/macho.py` | Mach-O parsing: segments, dependencies, UUID, install_name, code-signature location, cdhash | Verified (cdhash byte-for-byte matches `codesign`) |
| `lib/closure.py` | dyld launch closure TLV read/write (types 1/2/3/7/8/9/10/11/12/13/15/18/21/25/32/33/34/36/37/38/40/41/42) | emit↔parse round-trip consistent |
| `lib/dsc.py` | dyld shared-cache parsing (dyld-650 header layout, mappings, image table, progClosures, path index) | Verified on device |
| `build_closure.py` | Generate a closure (three images: main/pwn/pool) | 416-byte skeleton generated |
| `idev` | Device SSH wrapper | Passwordless access working |
| `build_payload.sh` | Freestanding arm64 payload: compile → ad-hoc sign → deliver to `/usr/bin` → execute | Verified |

## Usage

```bash
# 1. Build the cache path index (one-time, ~70 s)
cd tools/lib && python3 -c "import dsc; dsc.SharedCache().build_path_index('cache_paths.json')"

# 2. Generate the closure
python3 tools/build_closure.py \
    --target /tmp/keybagd \
    --inject payloads/stage1.dylib \
    --index tools/lib/cache_paths.json \
    --out payloads/analyticsd.closure --dump
```

## Key facts measured on this machine

- Cache `progClosures` **exists**: vm `0x1c3de8000`, size `0x40c980`; trie vm `0x1c41f4980`, size `0x9998`
- Cache `platform=2`, `formatVersion=10`, uuid `71678cfc98103badb25af7e8c9688d52`
- 1439 images; libSystem=0, libobjc=3, CoreFoundation=37, Foundation=47
- dyld is `650.3.4`, containing Closure.cpp / ClosureBuilder / ClosureWriter
- Symbol `__ZN5dyld318entryVectorForDyldE` exists (LibDyldEntry is resolvable)
- dyld has a closure-file fallback path, but it checks the shared-cache trie first; file closures also carry identity and boot-session validation. This fallback is not a completed untether mechanism.

## Incomplete / to be verified

1. Target-specific `MainEntry` and `LibDyldEntry` values still need validation for injected binaries.
2. `InitBefores` ordering for a different main binary is currently approximated unless a matching reference closure is available.
3. Shared-cache placement, code-signature behavior, and an actual boot-time injection have not been completed. Any cache modification would require a verified backup and rollback plan.

---

## dyld-650 closure format (confirmed by disassembly + real samples)

Specification document: [dyld650-closure-format.md](dyld650-closure-format.md)

```bash
# List all 785 launch closures in the device cache
./tools/parse_closure.py --list

# Locate and fully dump a daemon's closure
./tools/parse_closure.py --path analyticsd

# Dump a specified offset / local blob
./tools/parse_closure.py --offset 0x1d6184
./tools/parse_closure.py --file /tmp/blob.bin
```

The first run pulls the 4 MB `progClosures` segment to `/tmp/ios12_progclosures.bin`; subsequent runs are instant.
`lib/closure.py` adds `parse_closure` / `iter_closures` / `image_array_entries` /
`dump_with_images`; the TYPE_* constants have been corrected against 650 measurements
(including 14/16/17/19/20/22/24/26/27/35/39/43).

---

## Closure builder (can reproduce dyld's output byte-for-byte)

Details: [closure-builder.md](closure-builder.md)

```bash
# Self-test: rebuild analyticsd's closure and compare byte-for-byte with the device original
./tools/build_closure_v2.py selftest

# Full rebuild / clone / inject
./tools/build_closure_v2.py rebuild --target <macho> --path <device-path> --out out.closure
./tools/build_closure_v2.py clone   --target <macho> --path <device-path> --out out.closure --ref-offset 0x1d6184
./tools/build_closure_v2.py inject  --target <macho> --path <device-path> \
        --payload payloads/stage1.dylib --entry-offset 0x0 --out pwn.closure
```

New modules: `lib/dyldinfo.py` (rebase/bind opcode decoding), `lib/fixups.py` (closure
fixup encoding/decoding), `lib/closurebuild.py` (Mach-O → closure), `lib/cache_sym.py`
(export trie symbol resolution).
