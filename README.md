# Aster

> **Work in progress — not a usable jailbreak.** Aster is an experimental research project investigating an untethered jailbreak approach for selected iOS 12 devices. It is incomplete, has no public release, and must not be treated as an installer or a working jailbreak.

Aster explores whether dyld launch-closure behavior on iOS 12 can be used as part of an untethered boot chain. This repository publishes the project's **research notes** together with a **curated subset of the tooling**: closure parsing/building prototypes, the Mach-O and dyld-cache libraries they depend on, a few arm64 diagnostic payload sources, and a small reference pair from the public Spice project. Device captures, generated binaries, third-party source trees, and local SSH configuration are intentionally excluded. None of these pieces form a complete, reliable, or safely installable jailbreak.

## Project status

### Completed research and tooling

| Area | Completed work | Validation / scope |
|---|---|---|
| Mach-O and shared-cache inspection | Added Python parsers for Mach-O metadata, code-signing data, dyld shared-cache mappings, image tables, and paths. | Checked against the iPhone 6 / iOS 12.5.8 development target. |
| dyld 650 closure format | Implemented closure record parsing and serialization, including image arrays and closure-level records. | The analyticsd reference closure was reconstructed byte-for-byte: 14,032 bytes and 19 of 19 image items matched. |
| Rebase and bind fixups | Implemented decoders and encoders for dyld closure fixup data. | Rebase and bind records matched the reference closure byte-for-byte. |
| Closure utilities | Added command-line prototypes for inspecting, rebuilding, cloning, and generating injected-closure artifacts. | Artifact generation is available for research; installing or activating an injected closure at boot is not implemented. |
| arm64 payload experiments | Added small diagnostic and stage-one payload source prototypes. | These are research probes, not a complete jailbreak payload or installer. |
| racoon userland primitive (CVE-2020-3840) | Documented the off-by-one write-what-where primitive, GOT overwrite, and control-flow hijack to the `pivot_x21` gadget. | Verified on device; see the racoon research notes. A complete stage1 ROP chain is not implemented. |

These milestones cover offline analysis, prototype tooling, and userland exploit research only. **An end-to-end untethered jailbreak has not been achieved.**

### Still incomplete

- No end-to-end untethered jailbreak has been completed or released.
- The final boot-time injection path and the required shared-cache integration are not implemented as a supported workflow.
- There is no installer, recovery workflow, compatibility matrix, or validated rollback procedure.
- Device-specific offsets, cache contents, and execution behavior have not been generalized or independently validated across devices and iOS builds.

**Do not install or run these experiments on a device containing important data.** Some development scripts operate over SSH as root and can modify protected system files. Generated artifacts and results from one device are not portable to another.

## Intended research target

- **Device under investigation:** iPhone 6 (`iPhone7,2`, `N61AP`)
- **iOS build under investigation:** iOS 12.5.8 (`16H88`)
- **Architecture:** arm64

This describes the primary development target only; it is not a claim of support. No other device or iOS version should be considered compatible without separate testing.

## Vulnerabilities used

The research in this repository analyzes the following publicly documented vulnerabilities. They are studied as primitives for a potential boot chain; **none is packaged into a working exploit or jailbreak** here.

| CVE | Component | Class | Role in the research | Status |
|---|---|---|---|---|
| CVE-2020-3840 | `racoon` config parser (`cfparse.y` / `cftoken.l`) | Off-by-one leading to a repeated 4-byte write-what-where | Stage 2 (userland): corrupt `nbns4_index` / `dns4_index`, overwrite a `la_symbol_ptr` (`free` / `strdup` / `inet_pton`), and redirect execution into the `pivot_x21` gadget. | Reproduced on device; see the racoon research notes. |
| CVE-2018-4344 | kernel (CERT VU#127371, "lightspeed") | Kernel memory read/write | Considered only as a candidate for stage 3 (kernel R/W) after userland code execution. | Feasibility assessment only; no exploit implemented. |
| CVE-2020-9859 | kernel | Regression of CVE-2018-4344 | Same stage 3 candidate, tracked alongside the original advisory. | Feasibility assessment only; no exploit implemented. |

CVE-2020-3840 is the only one of these that has been exercised on the development device. The full details, verified address baseline, and control-flow evidence are in [the racoon exploit notes](docs/racoon-cve-2020-3840.md). The two kernel CVEs are listed for completeness of the intended chain; no kernel-level primitive has been built or validated in this work.

## Repository layout

```text
.
├── README.md                       # Project overview and status
├── LICENSE                         # GPL-3.0 license for this repository
├── docs/                           # Research and format notes
│   ├── research-notes.md           # Closure / launchd boot-chain notes
│   ├── toolchain-notes.md          # Cross-compile and signing toolchain notes
│   ├── closure-builder.md          # Closure rebuild / clone / inject notes
│   ├── dyld650-closure-format.md   # dyld 650 closure format notes
│   └── racoon-cve-2020-3840.md     # racoon CVE-2020-3840 userland exploit notes
├── tools/                          # Closure / Mach-O tooling (source only)
│   ├── build_closure.py            # Early closure-building prototype
│   ├── build_closure_v2.py         # Rebuild / clone / inject CLI
│   ├── parse_closure.py            # Closure inspection CLI
│   ├── selftest_closure.py         # Per-item rebuild comparison
│   ├── build_payload.sh            # arm64 payload build + deploy helper
│   ├── exectest.sh                 # Optional execution-policy test helper
│   ├── idev                        # SSH wrapper (env-var configuration)
│   ├── lib/                        # macho / closure / dsc / dyldinfo / fixups /
│   │                               # closurebuild / cache_sym modules
│   └── sdk/usr/lib/libSystem.tbd   # Minimal linker stub for payload builds
├── payloads/                       # Diagnostic payload sources (source only)
│   ├── f12slide.c                  # dyld shared-cache slide reader
│   ├── f12readmem.c                # Memory read probe
│   ├── f12gadget.c                 # Gadget byte-pattern scanner
│   ├── f12si.c                     # Child crash-status probe
│   ├── f12diag.c                   # Minimal Mach diagnostic probe
│   ├── f12regions.c                # VM-region enumeration probe
│   ├── probe.s                     # Minimal syscall-only arm64 probe
│   └── stage1.c                    # Minimal injected dylib prototype
├── work/                           # Small upstream reference excerpt
│   └── Spice/src/untether/         # racoon_www reference source and header
```

The published tooling is a curated subset kept small on purpose: source files only, with compiled binaries, device-specific cache indexes, third-party source trees, and local SSH configuration left out. The two files under `work/Spice/src/untether/` are retained as a MIT-licensed reference excerpt; they are not a standalone build target and require the rest of Spice's headers and project files. The scripts assume the tools are run from the repository root and, where noted, expect a separately configured test device.

## Development environment

The tooling is intended for macOS with Python 3; payload experiments additionally use Apple Clang and `codesign`. The closure utilities can be inspected without a device:

```sh
python3 tools/build_closure_v2.py --help
python3 tools/parse_closure.py --help
```

Device-backed operations require a separately configured, already jailbroken test device with SSH access. Configure the connection through environment variables (`IOS12_SSH_HOST`, `IOS12_SSH_PORT`, optionally `IOS12_SSH_KEY`) rather than editing `tools/idev`; no device credentials or private keys are included. Review any script before running it — some commands fetch cache data from a device, write local artifacts, or deploy output to the device, and thus are not compile-only or read-only.

## Documentation

- [Research notes: closure / launchd boot chain](docs/research-notes.md)
- [Toolchain notes](docs/toolchain-notes.md)
- [Closure builder notes](docs/closure-builder.md)
- [dyld 650 closure format notes](docs/dyld650-closure-format.md)
- [racoon CVE-2020-3840 userland exploit notes](docs/racoon-cve-2020-3840.md)

## Contributions

Contributions that improve reproducibility, documentation, parser correctness, or safe offline tests are welcome. Please distinguish measured results from hypotheses, include the exact device/build used for measurements, and do not submit personal device dumps, credentials, or generated firmware/cache files.

## License

The original content of this repository is licensed under the **GNU General Public License v3.0** (GPL-3.0). See [LICENSE](LICENSE) for the full text.

The third-party file under `work/Spice/` is a partial exception: it is reproduced from the [Spice](https://github.com/benms/spice) project by Jake Blair under the **MIT License**, with the full text at `work/Spice/LICENSE`. MIT-licensed code may be included in a GPL-3.0 project provided its copyright notice and license text are preserved, which is why it is attributed separately here. It is included solely as a reference implementation for the racoon research and remains under its original terms.

## Disclaimer

This repository is for security research and interoperability study. Use it only on devices you own or are authorized to test. The authors provide no warranty; you are responsible for any data loss, device malfunction, or other damage.
