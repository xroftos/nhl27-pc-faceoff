// Frontend for the PS5 FPKG container (.pkg / .fpkg). See docs/faceoff-pkg/formats.md §1.
//
// The finalized-image layout (built the same way by Sony and the community
// tools): a 0x10000-byte FIH header region at file offset 0, then the shared
// AES-XTS-encrypted outer PFS image, then the \x7FCNT metadata container.
//
//   FIH block: magic "\x7FFIH" @0, format version u16 == 3 @0x06,
//   PFS image offset u64 @0x10 (0x10000), PFS image size u64 @0x18,
//   superblock offset u64 @0x20 / size u64 @0x28: absolute file offset and
//   0x10000 size of the plaintext outer-PFS superblock,
//   embedded-CNT offset u64 @0x58: absolute file offset of the CNT container
//   (after the PFS image in finalized packages).
//
//   CNT block (relative offsets): entryCount u32 @0x10, entryTableOffset
//   u32 @0x18, contentId @0x40 (NUL-padded to 48), drmType u32 @0x70,
//   contentType u32 @0x74; entries are 0x20 bytes.
//
// The image master key (EKPFS) is ComputeKeys(cid, passcode, idx=1) with the SHA3
// ladder (see pkgFpkg.cpp). The outer PFS derives its AES-128-XTS data/tweak
// keys from EKPFS and the per-image seed (see pkgOuterPfs.cpp).
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGFPKG_H_
#define KYTY_COMMON_PKGFPKG_H_

#include <cstdint>
#include <filesystem>

namespace Common::PkgFpkg {

// FPKG magic bytes: "\x7FFIH" (exactly four; byte @0x05 is the signed-byte
// variant, not part of the magic).
inline constexpr char kFpkgMagic[4] = {'\x7f', 'F', 'I', 'H'};

struct FpkgHeader {
	uint64_t pfs_offset = 0;           // @0x10 of FIH
	uint64_t pfs_size   = 0;           // @0x18 of FIH (0 when absent)
	uint64_t superblock_offset = 0;    // @0x20 of FIH (absolute file offset; 0 when absent)
	uint32_t entry_count = 0;          // @0x10 of CNT
	uint32_t entry_table_offset = 0;   // @0x18 of CNT
	uint8_t  content_id[48] = {};      // @0x40 of CNT
	uint32_t drm_type = 0;             // @0x70 of CNT
	uint32_t content_type = 0;         // @0x74 of CNT
};

// Image master key for the outer PFS (32 bytes, index 1 of the key ladder).
using EkpfsKey = uint8_t[32];

// Probes whether a file begins with the FPKG magic.
[[nodiscard]] bool ProbeFpkg(const std::filesystem::path& path);

// Parses the FPKG header and derives the EKPFS key using Common::PkgCrypto.
// Scene (retail-fake) packages use the debug passcode of 32 ASCII '0'; real
// retail titles need their real passcode, which is not available here.
[[nodiscard]] bool ParseFpkgHeader(const std::filesystem::path& path,
                                   FpkgHeader* header, EkpfsKey ekpfs);

} // namespace Common::PkgFpkg

#endif /* KYTY_COMMON_PKGFPKG_H_ */
