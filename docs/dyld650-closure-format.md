# dyld-650.3.4 Launch Closure Format Notes (iOS 12.5.8)

All conclusions in this document come from two independent evidence chains that cross-validate each other:

1. **Disassembly** of `/usr/lib/dyld` (dyld-650.3.4, with a local symbol table, 274 `dyld3::closure::*` symbols);
2. **Real samples**: all 785 closures in this device's shared-cache `progClosures` segment parsed one by one.

Sample characteristics: `progClosures` va `0x1c3de8000` / size `0x40c980`, `progClosuresTrie` va `0x1c41f4980` / size `0x9998`,
`platform=2`, `formatVersion=10`, cache UUID `71678cfc98103badb25af7e8c9688d52`.

---

## 1. Container encoding

`dyld3::closure::TypedBytes::payload()` is a single instruction `add x0, x0, #4`; the loop in
`ContainerTypedBytes::findAttributePayload` (`0x2c7b0`) gives all the rules:

```
Each item:
    uint32_t header = (payload_size << 8) | type      // low 8 bits type, high 24 bits length
    uint8_t  payload[payload_size]
    payload start = item start + 4
    container payload = concatenation of child items; the container's own header length includes all children
Constraints:
    (payload_size & 3) == 0        // 4-byte alignment, see tst w9,#0x300
    type == 0 or size out of bounds → parsing terminates
```

This is **exactly the same** as Fugu14's encoding for dyld-852; the differences are only in item type numbers and some leaf layouts.

## 2. Item type table (650 measured; 4/5/6/23/28-31/42 unused)

| type | Name | Container | Evidence / size constraints |
|---:|---|---|---|
| 1 | LaunchClosure | yes | top level, `iter_closures` walks them consecutively |
| 2 | ImageArray | no* | fixed header + embedded Image offset table, see §3 |
| 3 | Image | yes | child items: 7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/24/25/26/27 |
| 7 | ImageFlags | no | `size == 8`, see §4 |
| 8 | PathAndHash | no | `{u32 pathHash; char path[]}`, `leafName` requires size ≥ 5 |
| 9 | FileInfo | no | `size == 16`, `{u64 mtime; u64 inode}` |
| 10 | CDHash | no | `size == 20` |
| 11 | ImageUUID | no | `size == 16` |
| 12 | MappingInfo | no | `size == 8`, `{u32 sliceOffsetIn4KPages; u32 vmPagesToMap}` |
| 13 | DiskSegments | no | `size % 8 == 0`, each entry u64, see §5 |
| 14 | CacheSegments | no | `size % 8 == 0` |
| 15 | Dependents | no | `size % 4 == 0`, each entry u32, see §5 |
| 16 | HasInitializers | no | offset array (u32), `hasInitializers()` only checks existence |
| 17 | DofOffsets | no | u32 array |
| 18 | CodeSignatureLocation | no | `size == 8`, `{u32 fileOffset; u32 fileSize}` |
| 19 | FairPlayRange | no | `size == 8`, `{u32 offset; u32 size}` |
| 20 | RebaseFixups | no | variable-length pattern |
| 21 | BindFixups | no | 16 bytes per entry (`bindFixups()` takes `size>>4`) |
| 22 | PatchableExports | no | `{u32 count; u32 ?; {u32;u32}[count]}` |
| 24 | CacheOverride | no | `size == 4`, u32 cache image number |
| 25 | InitBefores | no | `size % 4 == 0`, u32 array of image numbers (init order) |
| 26 | TextFixups | no | 8 bytes per entry |
| 27 | ChainedTargets | no | 8 bytes per entry (`chainedTargets()` takes `size>>3`) |
| 32 | ClosureFlags | no | `size == 4`, **required** (missing → assertion `Closure missing Flags`) |
| 33 | DyldUUID | no | `size == 16`, all zeros means "no cache dependency" |
| 34 | MissingFiles | no | concatenated paths; size 0 means empty |
| 35 | EnvVars | no | concatenated environment variable names |
| 36 | TopImage | no | `size == 4`, u32 image number |
| 37 | LibDyldEntry | no | `size == 8`, ResolvedSymbolTarget |
| 38 | LibSystemNumber | no | `size == 4`, u32 image number |
| 39 | BootUUID | no | `size == 16` |
| 40 | MainEntry | no | `size == 8`, ResolvedSymbolTarget |
| 41 | StartEntry | no | `size == 8`, ResolvedSymbolTarget |
| 43 | InterposingTuples | no | `size % 16 == 0` |

\* ImageArray is not a TLV container, see below.

### 2.1 ImageArray (type 2) layout

From `ImageArray::imageForNum` (`0x2d7f0`):

```
u32 startImageNum            // payload[0]
u32 count                    // payload[1]
u32 imageOffset[count]       // payload[2+i], **relative to payload start**
→ Image container address = ImageArray.payload + imageOffset
```

### 2.2 ResolvedSymbolTarget (payload of 37/40/41)

u64, the low 2 bits are the kind (`Loader::resolveTarget` branches with `and w8,w19,#3`: 1=absolute, 2=?, 3=?), the high 62 bits are the value.

## 3. Image (type 3) fixed header = type 7

The first 16 bytes of an Image container are fixed: `[0:4]` is the container header, and the first child item at `[4:]` **must be type 7**, whose 8-byte payload carries the image number and all flag bits. Readers access it by fixed offset directly (`Image::imageNum()` = `ldrh [x0,#8]`).

```
u64 v inside payload:
  bit  0..15  imageNum
  bit 16..27  maxLoadCount
  bit 28      isInvalid              → 0x2c868: ldrb [x0,#11]; ubfx #4,#1
  bit 29      has16KBPages           → determines DiskSegment page size 0x4000 / 0x1000
  bit 30      is64
  bit 31      hasObjC
  bit 32      mayHavePlusLoads       → 0x2c958: ldrb [x0,#12]; and #1
  bit 33      isEncrypted
  bit 34      hasWeakDefs
  bit 35      neverUnload
  bit 36      cwdSameAsThis
  bit 37      isPlatformBinary
  bit 38      isBundle
  bit 39      isDylib
  bit 40      isExecutable
  bit 41      overridableDylib       → 0x2c964: ldrb [x0,#13]; ubfx #1,#1
  bit 42      inDyldCache            → 0x2c970: ldrb [x0,#13]; ubfx #2,#1
  bit 43      hasTerminators
  bit 44      hasReadOnlyData
  bit 45      hasChainedFixups
  bit 46      hasPrecomputedObjC
```

## 4. ClosureFlags (type 32) bit definitions

| Bit | Meaning | Evidence |
|---|---|---|
| 0 | usedAtPaths | `usedAtPaths()` = `flags & 1` |
| 1 | usedFallbackPaths | `usedFallbackPaths()` |
| 2..17 | initialLoadCount | `initialLoadCount()` = `(flags>>2)&0xFFFF` |

Measured: `AXUIViewService` = `0x57c` (loadCount 351), `analyticsd` = `0x2dc` (loadCount 183).

## 5. Two compact bitfield structures

### DiskSegment (type 13, 8 bytes per entry)

```
bit  0..29   filePageDelta        // file page offset delta from previous segment
bit 30..59   vmPageCount          // virtual page count (page size determined by ImageFlags.bit29)
bit 60..63   permissions          // 1=r, 3=rw, 5=r-x
bit 63       (permissions & 8) → skip this entry without delivering it
```

`forEachDiskSegment` accumulates file/vm offsets, so the segment table is **delta**-encoded.
In the sample, segment 0 is `__PAGEZERO`: `vmPageCount=0x40000` × 16 KB = 4 GB, prot 0.

### Dependent / LinkedImage (type 15, 4 bytes per entry)

```
bit  0..29   imageNum
bit 30..31   kind        0=normal 1=weak 2=upward
```

## 6. closureValid verification checklist (`0x78a0`, in execution order)

1. `Closure::images()` must exist (type 2)
2. The UUID from `builtAgainstDyldCache()` must equal the loaded cache's UUID (all 0 = expect no cache)
3. `topImage()` + `imageForNum()` must resolve successfully
4. The top-level Image's `CDHash` must equal the main executable's cdhash
5. `bootUUID()` (if present) must equal the current boot UUID
6. `ImageUUID` must equal the main executable's LC_UUID
7. Variables recorded in `EnvVars` must match current values (DYLD_VERSIONED_*, etc.)
8. Files listed in `MissingFiles` must **not exist**
9. `usedAtPaths` / `usedFallbackPaths` must be 0 unless the process allows it

On failure each check logs `dyld: closure %p not used because ...` and **silently falls back**.

## 7. Closure lookup order (`_main` 0x6700–0x7560) — critical

```
loadDyldCache
 ├─ sEnableClosures(0x5c0a8) != 0 ─────────────┐
 └─ otherwise: path not under /var/containers/Bundle/Application/
          or /private/var/containers/Bundle/Application/, and not FairPlay
          → still enters the closure flow below
                                                ▼
 findClosure(cache, mainExecutablePath)      ← shared-cache progClosuresTrie
 ├─ hit → closureValid(fromCache=true)
 │        ├─ pass → launchWithClosure          ★ at this point the file is **never looked at**
 │        └─ fail → ↓
 ▼
 buildClosureCachePath()   ← build the file path
 mapClosureFile(path)
 ├─ hit and closureValid(fromCache=false) passes → launchWithClosure
 └─ otherwise → buildLaunchClosure()  builds one at runtime → launchWithClosure
        └─ still fails → fall back to the old dyld2 path
```

### 7.1 Closure file cache path (`buildClosureCachePath` 0x b06c)

```
{TMPDIR or /private/var/tmp/} + "/com.apple.dyld/" + <executable name> + "-" + <UUID as 32 lowercase hex digits> + ".closure"
```

Evidence: `simple_getenv("TMPDIR")` (default `/private/var/tmp/`) → `strlcat("/com.apple.dyld/")`
→ `strrchr(path,'/')+1` to get the filename → byte-by-byte lowercase `%02x` → `strlcat("-")` + `strlcat(".closure")`,
with `stat64` + `mkdir(0700)` along the way.

This is a dyld closure-file fallback path, not a completed Fugu14-style untether. The cache trie is checked first; only after a cache entry is rejected does dyld try the file. The file must still pass identity and boot-session checks, so staging a file alone does not provide a persistent boot chain.

## 8. Measured sample (analyticsd)

```
closure @0x1d6184  size=0x36cc  imageNum=0x2000
  type 7  ImageFlags   imageNum=0x2000 p16k=1 64=1 objc=1 weakDefs=1 neverUnload=1 exe=1
  type 12 MappingInfo  slice4kPages=0x35 vmPagesToMap=0x4
  type 18 CodeSigLoc   fileOffset=0xcef10 size=0x1da0
  type 10 CDHash       c0e88e117590d33f4f4883b6097bb26175fada10
  type 8  PathAndHash  hash=0xfc835bf6 /System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd
  type 11 ImageUUID    f6989cb60f9c3b2e80afa5191aa8918a
  type 15 Dependents   12 deps
  type 13 DiskSegments 4 segs
  type 20 RebaseFixups 751 u32
  type 21 BindFixups   2552 u32 (159 entries of 16 bytes)
  type 16 HasInit      0x160 (88 u32 offsets)
  type 25 InitBefores  25 u32
  LaunchClosure: 33 DyldUUID=all-zero, 32 Flags=0x2dc, 38 LibSystem=0x1,
                 37 LibDyldEntry=0xc4078fa1, 36 TopImage=0x2000,
                 40 MainEntry=0x36b08008002, 34 MissingFiles=empty
```

Cross-validation: the cdhash of `/System/.../Support/analyticsd` on the device is `c0e88e11…`, LC_UUID = `F6989CB6-…`,
**byte-for-byte identical** to that cached closure → the closure is valid on this machine, and dyld will prefer it.

## 9. Tools

```bash
tools/parse_closure.py --list              # list all 785 closures (offset/size/path/cdhash)
tools/parse_closure.py --path analyticsd   # locate and fully dump
tools/parse_closure.py --offset 0x1d6184   # dump a specified offset
tools/parse_closure.py --file blob.bin     # dump a local blob
```
