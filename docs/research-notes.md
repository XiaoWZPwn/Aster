# ClosurePwn / iOS 12.5.8 Porting Research Notes

## 1. The essence of the approach

Inject a forged **launch closure** into the **dyld shared cache**, so that `analyticsd` (a system daemon that launchd always starts at boot) loads an attacker-controlled image while the device is still in the **unjailbroken state**. This yields root code execution from the moment of boot, which can then bring up the jailbreak environment. This is Fugu14's untether concept, ported to iOS 12.5.x.

Rationale: starting with dyld-650 (iOS 12), dyld3 closure support is built in. The shared cache can carry closures, and at startup dyld fetches them directly from the cache via `Closure.cpp`, **bypassing the kernel's exec cdhash / trust-cache validation**.

## 2. Workflow reconstructed from screenshots (6 stages)

| Stage | Content | Screenshot evidence |
|---|---|---|
| 0 Recon | Inventory of unpatched attack surface in 12.5.7: WebKit (23529/28205/37450), ImageIO (41064, first stage of BLASTPASS), libFontParser | IMG_0180 |
| 1 Userland primitive | Safari exploits WebKit, producing a stable primitive `primitive 10/10 hax-hit`, avg 133 ms, overlap idx=8 | IMG_0181 |
| 2 Packaging | `x1yjaill` deb: preinst backs up the live state to `/var/mobile/Library/ClosurePwn/`, postinst patches the cache | IMG_0173, IMG_0179 |
| 3 Cache patching | `dd` writes `analyticsd_closure_patched.bin` into `dyld_shared_cache_arm64` at a specified offset; then verifies written bytes at `0x…+delta` | IMG_0172, IMG_0182 |
| 4 Verification | Slide to power off (not reboot) → boot (unjailbroken) → re-jailbreak and reconnect SSH → check that `/var/root/poc_link` timestamp == boot time | IMG_0172 |
| 5 Iteration criteria | Use the analyticsd exit code to locate the failure point | IMG_0174, IMG_0186, IMG_0187 |
| 6 Wrap-up | Scripts can already exec (rc=7); assembling the `execve` argv/envp | IMG_0189, IMG_0190 |

## 3. Exit-code criteria (their table)

| rc | Meaning |
|---|---|
| 137 | Kernel signature-page kill (SIGKILL) — structure/length corrupted |
| 134 | Page readable, but dyld discarded our closure (fell back to dyld2) |
| 139 | Closure was adopted, payload's own segment is wrong (fix BUG 1/2) |
| 42 | All four checks passed |
| 18 | Expected value (normal path) |
| 1 / 7 | Reached our code; 7 = script runs, 1 = x0 overwritten by another pattern |

## 4. Four pitfalls they hit and solved/abandoned

1. **Closure cdhash validation** (`closureValid()`, dyld.cpp:5426-5439)
   `mainExecutableCDHash` comes from the kernel's fill-in at exec; in a jailbroken environment with code-signing enforcement disabled it is empty. As long as the closure carries t10 (cdHash) validation fails → `sEnableClosures=false` → silent fallback to dyld2, and the payload is never even looked at.
2. **The amfid angle (deemed a dead end)**: killall is ineffective (SIGTERM is masked), and kill -9 restarts it on demand; changing the slot to point at `_abort`, waiting for the launchd throttle window, and triggering validation all result in a new amfid starting normally without crashing — indicating that rejection happens in the **kernel `cs_validate` trust-cache lookup**, and the request is never dispatched to amfid at all. The closed loop:
   `self-signed binary → kernel computes CDHash → trust-cache lookup → miss → SIGKILL(9)`.
   Adding a cdhash requires writing kernel memory; writing kernel memory requires first running an exploit; and the exploit is blocked by the trust cache.
3. **Only 8 bytes of the target can be changed**: any modification to attribute lengths/structures (remove t16/t20, add an image, truncate rebase) yields 137. So the idea of "stuffing strings into the closure" was abandoned; instead, **reuse literal path strings already in the cache** and only change the 8-byte pointer to reference them.
4. **Critical boot-chain daemons cannot be used as test beds**: a broken `syslogd` breaks Wi-Fi, a broken `logd` hangs on the Apple logo. The next round of candidates must be root + RunAtLoad + non-critical (e.g. `backupd`).

## 5. Local iPhone 6 / 12.5.8 (N61AP, 16H88) measured conclusions

| Item | Result |
|---|---|
| Cache state | **Stock, unpatched** (1,276,837,888 B, mtime Jan 15 2026); no `ClosurePwn` backup → clean target, offsets not reusable |
| dyld version | **dyld-650.3.4**, includes full Closure.cpp / ClosureBuilder / ClosureWriter |
| Key closure strings | `found closure %p (size=%lu) in dyld shared cache`, `used cached closure %p for %s`, `not used because main executable cd-hash changed` → **the approach holds structurally on this device** |
| Cache header | `progClosuresAddr/Size = 0` → no pre-loaded closure; daemon closures are built at runtime, we must inject our own |
| Cache mappings | __TEXT `0x180000000 +0x2effc000` (file 0); __DATA `0x1b0ffc000` (file `0x2effc000`); __LINKEDIT `0x1bc8fc000` (file `0x388fc000`); codeSig `0x4b83c000 +0x974000` |
| Cache UUID | `71678cfc98103badb25af7e8c9688d52` (different from the friend's device; all offsets must be recomputed) |
| Execution policy (self-test matrix) | Unsigned → 137 at any path; ad-hoc signed → **executable only on the rootfs volume**, all of data volume `/private/var/*` gives 137 |
| launchd autostart | In jailbroken state an ad-hoc binary inside rootfs with RunAtLoad can be started successfully (verified) |
| analyticsd baseline | plist `UserName=_analyticsd`; run directly as root → rc=134 (boost fails to create `/var/root/state`); run as `_analyticsd` → rc=1 |
| Environment variables | 650 does not recognize `DYLD_PRINT_CLOSURES` (use `DYLD_PRINT_SEGMENTS` instead) |

## 6. Next steps (blockers)

To reproduce on this machine, a closure belonging to this build must be regenerated:

1. Parse the local cache's __LINKEDIT path table to locate analyticsd's dependency graph and available literal paths;
2. Generate a closure using dyld-650's Closure/ImageEntry format (byte-for-byte isomorphic to Apple's original, changing only four 8-byte targets);
3. Find a safely overwritable region in the cache and fix up the codeSig coverage accordingly (or exploit the data-only modification to bypass page validation);
4. Power off → power on → verify the `/var/root/poc_link` timestamp in the unjailbroken state.

**The fastest path is to obtain the friend's `x1yjaill` repository (including the closure rewriting tool)**, swap the device parameters to N61AP/16H88 plus the UUID above, and recompute the offsets; otherwise a closure writer must be implemented from scratch.
