// Reader for the PS5 outer PFS envelope of an FPKG (docs/faceoff-pkg/formats.md §3).
//
// The outer image is a data-first block device: fixed 0x10000-byte blocks, file
// data first, then the naps_pkg_layout.dat blocks, then the single plaintext
// superblock, then the inode table and directory payloads. Every block except
// the superblock is AES-128-XTS encrypted. The per-block XTS sector is
// classification-driven (verified against reference packages):
//   * pfs_image.dat data blocks use sector = block index,
//   * every other block uses sector = 0x800000000000 | block index,
//   * the superblock is plaintext.
//
//   Superblock: magic 20130315 (LE i64) @0x08, dinodeCount i64@0x30,
//   dinodeBlockCount i64@0x40, S64 inode-sig @0x50 (0x310 bytes: 12 direct
//   BlockSig64 @+0x68 then 5 indirect @+0x248, each 32-byte sig + i64 block at
//   +32), seed16 @0x370. Seed "PPRPLAIN-NOAUTH!" marks an unencrypted,
//   unauthenticated (community) image.
//
//   S32 inode (0x2C8): mode u16@0, flags u32@4, size i64@8, sizeCompressed
//   i64@0x10, blocks u32@0x60, 12 direct BlockSig32 @0x64 (36-byte stride,
//   i32 block at +32), 5 indirect roots @0x214. The root directory (uroot) is
//   inode 2. Indirect roots anchor depth-(level+1) block-sig trees; leaves
//   hold data-block indexes, inner nodes child-block indexes (1820 per block).
//
// The XTS keys come from the EKPFS image key and the per-image seed:
//   inner   = HMAC-SHA256(EKPFS, seed16)
//   encKey  = HMAC-SHA256(inner, LE32(1) ‖ seed16)
//   tweakKey = encKey[0:16], dataKey = encKey[16:32]
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGOUTERPFS_H_
#define KYTY_COMMON_PKGOUTERPFS_H_

#include "common/file.h"
#include "common/pkgCrypto.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace Common::PkgOuterPfs {

inline constexpr uint64_t kOuterBlockSize = 0x10000;

// A uroot file with its resolved block list and sector classification.
struct OuterFile {
	std::string            name;
	uint64_t               size = 0;
	uint64_t               size_compressed = 0;
	std::vector<int32_t>   block_indexes;
	// Sector classification: pfs_image.dat data blocks use sector = block
	// index, every other block sector = 0x800000000000 | index.
	bool                   signed_sector = false;
};

class OuterPfs {
public:
	// Opens the outer PFS region [pfs_offset, pfs_offset + pfs_size) of `path`.
	// ekpfs is the 32-byte image master key (Common::PkgFpkg). superblock_hint
	// is the absolute file offset of the plaintext superblock (0 = scan; the
	// scan walks backwards from the image end, which is where data-first
	// layouts keep it). On failure fills *error (when non-null) and returns
	// nullptr.
	[[nodiscard]] static std::unique_ptr<OuterPfs> Open(const std::filesystem::path& path,
	                                                    uint64_t pfs_offset, uint64_t pfs_size,
	                                                    const uint8_t ekpfs[32],
	                                                    uint64_t superblock_hint,
	                                                    std::string* error);

	// The uroot enumeration, in dirent order (pfs_image.dat, naps_pkg_layout.dat...).
	[[nodiscard]] const std::vector<OuterFile>& Files() const { return m_files; }

	[[nodiscard]] const OuterFile* FindFile(std::string_view name) const;

	[[nodiscard]] int  SuperblockIndex() const { return m_super_index; }
	[[nodiscard]] bool IsPlainNoAuth() const { return m_plain; }

	// Reads file payload at `offset`; returns the number of bytes copied.
	[[nodiscard]] uint64_t ReadFile(const OuterFile& file, uint64_t offset, uint32_t size,
	                                void* data);

	OuterPfs(const OuterPfs&)            = delete;
	OuterPfs& operator=(const OuterPfs&) = delete;

private:
	struct S32Inode {
		uint16_t mode             = 0;
		uint32_t flags            = 0;
		int64_t  size             = 0;
		int64_t  size_compressed  = 0;
		uint32_t blocks           = 0;
		int32_t  direct[12]       = {};
		int32_t  indirect[5]      = {};
	};

	OuterPfs() = default;

	[[nodiscard]] bool ReadRawBlock(int index, void* data);
	// Decrypts one block into `data` (kOuterBlockSize bytes) honoring the
	// superblock/plain cases and the signed/data sector classification.
	[[nodiscard]] bool ReadBlock(int index, bool signed_sector, void* data);

	[[nodiscard]] bool ParseInodeTable(std::string* error);
	[[nodiscard]] bool ResolveBlocks(const S32Inode& inode, std::vector<int32_t>* out,
	                                 std::string* error);
	[[nodiscard]] bool CollectIndirectTree(int32_t root, int depth, size_t max_entries,
	                                      std::vector<int32_t>* out, std::string* error);

	std::unique_ptr<File>          m_file;
	uint64_t                       m_pfs_offset  = 0;
	uint64_t                       m_pfs_size    = 0;
	int                            m_block_count = 0;
	int                            m_super_index = -1;
	bool                           m_plain       = false;
	std::vector<uint8_t>           m_superblock;      // kOuterBlockSize bytes
	std::unique_ptr<PkgCrypto::AesXts> m_xts;
	std::vector<S32Inode>          m_inodes;
	std::vector<OuterFile>         m_files;

	mutable std::mutex m_mutex;
	int                m_cache_index  = -1;      // last decrypted block cache
	bool               m_cache_signed = false;
	std::vector<uint8_t> m_cache_block;
};

} // namespace Common::PkgOuterPfs

#endif /* KYTY_COMMON_PKGOUTERPFS_H_ */
