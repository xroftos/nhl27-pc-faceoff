// NAPS streaming layout decoder for the PS5 inner package image
// (docs/faceoff-pkg/formats.md §7).
//
// `pfs_image.dat` is a raw concatenation of per-block payloads (raw/stored or
// Kraken-compressed); its geometry lives only in the sibling
// `naps_pkg_layout.dat`: a 16-byte header (two bit-packed u64 words), then
// outer-block digests (8 each), shuffle patterns (8 each), fidx entries
// (6 each: 40-bit LE uncompressed offset + type byte, trailing type-0x40
// sentinel = mount end), u2c entries (10 each: u24 base + 7 delta bytes, one
// per group of 8 uncompressed blocks) and the bit-packed 9-byte CblockInfo
// records (STD spans and RUN anchors) at the align8(...) base.
//
// Four traversal dialects cover the known writer variants; the first whose
// logical map validates (fidx mount sentinel, then a /uroot probe when several
// remain) is selected:
//   1. compatible-coffset-v1 — legacy Sony debug layout,
//   2. native-span-v1       — modern RUN-rebased data-first layout,
//   3. indexed-coffset-v1   — native plus whole-page sparse restoration,
//   4. sparse-fidx          — last resort: non-sentinel 0x40 fidx sparse pages.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGNAPS_H_
#define KYTY_COMMON_PKGNAPS_H_

#include "common/pkgPfsReader.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace Common::PkgNaps {

// One decoded block of the inner image (a normalized NAPS plan entry).
struct Block {
	uint64_t compressed_offset = 0;    // absolute offset in pfs_image.dat
	uint32_t compressed_length = 0;     // total compressed bytes (0 for dedup)
	uint32_t even_compressed_length = 0;
	uint64_t uncompressed_offset = 0;  // absolute offset in the mount
	uint32_t uncompressed_length = 0;  // <= 0x40000
	bool     is_kraken = false;
	bool     is_zero_hole = false;
	bool     is_alias = false;
	int32_t  source_block = -1;
	uint32_t kraken_flags = 0;
};

// Reads raw (outer-PFS-decrypted) pfs_image.dat bytes; returns bytes read.
using InnerImageReader = std::function<uint64_t(uint64_t offset, uint32_t length, void* data)>;

// Highest 64 KiB-aligned uncompressed boundary of the mount.
[[nodiscard]] uint64_t MountSize(const std::vector<Block>& blocks);

// Walks `naps_pkg_layout.dat` and selects a block plan. image_length is the
// pfs_image.dat size; probe (optional) validates a candidate plan (the inner
// PFSv2 /uroot check) when several dialects produce different maps. Returns
// false and fills *error on failure.
[[nodiscard]] bool SelectBlockPlan(const uint8_t* naps, size_t naps_size, uint64_t image_length,
                                   std::vector<Block>* blocks, std::string* dialect,
                                   std::string* error,
                                   const std::function<bool(const std::vector<Block>&)>& probe);

// Decodes one block (uncompressed_length bytes into dst).
[[nodiscard]] bool DecodeBlock(const std::vector<Block>& blocks, size_t index,
                                const InnerImageReader& read, uint64_t image_length, void* dst,
                                std::string* error);

// Mount source serving the NAPS-reconstructed inner mount without
// materializing it; only touched blocks are decoded.
class NapsMountSource final: public PkgPfsReader::MountSource {
public:
	NapsMountSource(std::vector<Block> blocks, InnerImageReader read, uint64_t image_length);

	[[nodiscard]] uint64_t Size() const override;
	[[nodiscard]] uint64_t Read(uint64_t offset, uint32_t size, void* data) override;

	// Caps the total number of decoded bytes; 0 (default) means unlimited.
	// The dialect probe uses this so a wrong interpretation fails fast
	// instead of walking a bogus multi-gigabyte logical span.
	void SetDecodeBudget(uint64_t bytes) const { m_decode_budget = bytes; }

private:
	[[nodiscard]] bool GetBlock(size_t index, std::vector<uint8_t>* out) const;

	std::vector<Block> m_blocks;
	InnerImageReader  m_read;
	uint64_t          m_image_length = 0;
	uint64_t          m_size         = 0;
	uint64_t          m_covered_end  = 0;

	mutable std::mutex           m_mutex;
	mutable int64_t              m_cache_index   = -1;
	mutable std::vector<uint8_t> m_cache;
	mutable uint64_t            m_decode_budget = 0;
	mutable uint64_t            m_decoded_total = 0;
};

} // namespace Common::PkgNaps

#endif /* KYTY_COMMON_PKGNAPS_H_ */
