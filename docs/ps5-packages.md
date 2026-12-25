# PS5 packages: FPKG and FFPFSC

Faceoff can run NHL 27 straight from the package it was distributed in —
`.pkg` / `.fpkg` (**FPKG**) and `.ffpfsc` / `.ffpfs` (**FFPFSC**) — with no
unpacking: the package is mounted through the emulator's archive layer, the
same way a `.zar` dump is, and the game tree inside becomes the game root.

## Running a package

* **Launcher:** the library scan picks up `.pkg`, `.fpkg`, `.ffpfsc` and
  `.ffpfs` files anywhere under your game roots, and the Browse dialogs list
  them. A package appears as a game of its own: the file name is the title.
  There is no icon or serial — reading those would need the full package
  chain inside the launcher, so none are invented.
* **Command line:** `Faceoff.exe --game "C:\path\to\NHL27.pkg"` (same for
  every supported extension).

On a successful mount the emulator prints one diagnostic line to the log,
e.g. `FPKG: mounted (...)` or `FFPFSC: mounted (...)`; a failure says which
layer refused the file.

## What the formats are

Both formats share one container: a finalized PS5 package starts with a
`\x7FFIH` header region (0x10000 bytes), followed by the PFS image, with the
`\x7FCNT` entry table after it. The content id from the container feeds the
key ladder that decrypts the PFS.

### FPKG (.pkg / .fpkg)

```
\x7FFIH / \x7FCNT container .................... pkgFpkg.{h,cpp}
  └─ outer PFS envelope (S32, AES-128-XTS) ..... pkgOuterPfs.{h,cpp}
      └─ uroot/{pfs_image.dat, naps_pkg_layout.dat}
          └─ NAPS block plan (4 dialects) ..... pkgNaps.{h,cpp}
              └─ Kraken chunks ................ pkgKraken.{h,cpp}
                  └─ inner PFSv2 ............... pkgPfsReader.{h,cpp}
                      └─ /uroot/app0 → archive root (pkgFpkgReader.{h,cpp})
```

The outer image is encrypted per 64 KiB block with a key ladder derived from
the package's content id (`SHA3 → HMAC → HMAC`, split into a data/tweak key
pair for XTS); the superblock stays in the clear, and `pfs_image.dat` blocks
use a different tweak space than everything else. The inner image is
described by a NAPS layout instead of being stored contiguously — a table of
block spans (four dialects exist; the reader validates the plan against the
fidx sentinel and probes `/uroot` before committing) — and its chunks are
Oodle Kraken / newLZ streams. Everything is resolved lazily against the
original file: no image is ever materialized on disk.

### FFPFSC (.ffpfsc / .ffpfs)

The same container and outer PFS, but the payload is a single PFSC file in
the uroot (the community builders name it `<titleId>.exfat`; the reader finds
it by its `PFSC` magic, so the name does not matter):

```
uroot/<titleId>.exfat (PFSC stream) ............. pkgPfsc.{h,cpp}
  └─ 64 KiB blocks, raw or zlib, offset table ... 
      └─ exFAT volume image ..................... pkgExfat.{h,cpp}
          └─ /app0 (or the volume root) → archive root (pkgFfpfscReader.{h,cpp})
```

A PFSC stream is a 0x30-byte header, a u64 block-offset table, and 64 KiB
blocks: a block stored at its full size is raw, a shorter one is a single
zlib stream. The decoded bytes form a complete exFAT volume — the reader
implements the subset needed for mounting it (boot sector, FAT chains and
NoFatChain, 0x83/0x81/0x82/0x85/0xC0/0xC1 entry sets, UTF-16 names) directly
over the decompression layer.

Both backends pick the archive root by looking for `eboot.bin`: `/app0` (or
`/uroot/app0`) first, then the volume/inner root — so `eboot.bin` and
`sce_sys/` appear as archive members.

## Tests

| Target | What it does |
|--------|--------------|
| `pkg_crypto_tests` | KAT vectors for SHA-256, SHA3-256, HMAC, AES-128 ECB/CBC/XTS |
| `pkg_fpkg_smoke_tests` | Builds a synthetic, layout-realistic FPKG (real XTS ladder and sector classification, NAPS plan, inner PFSv2) and opens it through the real chain — two scenarios: encrypted and plaintext community image |
| `pkg_ffpfsc_smoke_tests` | The same for FFPFSC, five scenarios: encrypted, unpadded final block, NoFatChain with a packed offset table, the alternate header field layout, and a negative no-PFSC case |

The smoke tests derive every input (content id, EKPFS/XTS ladders, zlib
streams) independently of the production code, so a reader that fabricates
or misreads any layer fails them. Both pass under `g++ -O2` and under
ASan/UBSan.

## Status and limitations

* The chains are covered end-to-end by the smoke tests above; validation
  against real retail images is the remaining open item.
* Encrypted images use the standard key ladder with the debug passcode
  (`"0" × 32`), which covers everything the usual package tools produce;
  plaintext community images (`PPRPLAIN-NOAUTH!` seed) open through the plain
  branch.
* `sce_sys` entries stored in the package's CNT container *outside* the PFS
  are not exposed as archive members yet, so the title starts with default
  parameters instead of its `param.json`.
* Packages are mounted read-only.

Internal working log with the full reverse-engineering detail:
[`PKGFPKG_STATUS.md`](../PKGFPKG_STATUS.md) (Russian).

## Credits and licensing

* Format knowledge comes from the faceoff-pkg reverse-engineering effort.
* The Kraken decoder is a clean-room port of the MIT-licensed
  [ProsperoPkgTool](https://github.com/pearlxcore/ProsperoPkgTool) reference;
  no GPL code was copied.
* zlib 1.3.1 is fetched at configure time for the PFSC blocks
  (see `3rdparty/CMakeLists.txt`; its license installs to `licenses/zlib`).
* All new code is GPL-2.0, like the rest of this repository.
