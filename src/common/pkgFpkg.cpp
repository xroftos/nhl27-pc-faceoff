// Frontend for the PS5 FPKG container (.pkg / .fpkg). See pkgFpkg.h.

#include "common/pkgFpkg.h"

#include "common/file.h"
#include "common/pkgCrypto.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace Common::PkgFpkg {

namespace {

constexpr size_t kPasscodeLen = 32;
constexpr uint8_t kDebugPasscode[kPasscodeLen] = {
    '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
    '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
};

// The finalized-image layout keeps the FIH header region in [0, 0x10000).
constexpr uint64_t kHeaderRegionSize = 0x10000;

// ComputeKeys(cid, passcode, idx) = SHA3-256( SHA3-256(BE32(idx)) ‖
// SHA3-256(cid.pad48) ‖ passcode ). The content id is already 48 bytes.
void ComputeKeys(const uint8_t cid[48], const uint8_t passcode[32], uint32_t idx,
                 uint8_t out[32]) {
	uint8_t idx_be[4];
	idx_be[0] = static_cast<uint8_t>(idx >> 24);
	idx_be[1] = static_cast<uint8_t>(idx >> 16);
	idx_be[2] = static_cast<uint8_t>(idx >> 8);
	idx_be[3] = static_cast<uint8_t>(idx);

	uint8_t h_idx[32];
	PkgCrypto::Sha3_256(idx_be, sizeof(idx_be), h_idx);

	uint8_t h_cid[32];
	PkgCrypto::Sha3_256(cid, 48, h_cid);

	uint8_t msg[96];
	std::memcpy(msg + 0, h_idx, 32);
	std::memcpy(msg + 32, h_cid, 32);
	std::memcpy(msg + 64, passcode, 32);
	PkgCrypto::Sha3_256(msg, sizeof(msg), out);
}

uint32_t LoadLE32(const uint8_t* p) {
	return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
	       (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t LoadLE64(const uint8_t* p) {
	uint64_t v = 0;
	for (int i = 0; i < 8; ++i) {
		v |= static_cast<uint64_t>(p[i]) << (8 * i);
	}
	return v;
}

bool ReadAt(File& file, uint64_t offset, size_t size, uint8_t* out) {
	if (!file.Seek(offset)) {
		return false;
	}
	uint32_t read = 0;
	file.Read(out, static_cast<uint32_t>(size), &read);
	return read == size;
}

} // namespace

bool ProbeFpkg(const std::filesystem::path& path) {
	File file;
	if (!file.Open(path, File::Mode::Read)) {
		return false;
	}
	uint8_t prefix[4] = {};
	uint32_t read = 0;
	file.Read(prefix, sizeof(prefix), &read);
	return read == sizeof(prefix) && std::memcmp(prefix, kFpkgMagic, sizeof(prefix)) == 0;
}

bool ParseFpkgHeader(const std::filesystem::path& path, FpkgHeader* header, EkpfsKey ekpfs) {
	if (header == nullptr) {
		return false;
	}
	File file;
	if (!file.Open(path, File::Mode::Read)) {
		return false;
	}
	const uint64_t file_size = file.Size();

	uint8_t prefix[0x80] = {};
	if (file_size < sizeof(prefix) || !ReadAt(file, 0, sizeof(prefix), prefix)) {
		return false;
	}
	if (std::memcmp(prefix, kFpkgMagic, 4) != 0) {
		return false;
	}
	// Format version u16 @0x06 must be 3; byte @0x05 (0x00 debug / 0x80
	// official) does not matter for reading.
	if (prefix[0x06] != 3 || prefix[0x07] != 0) {
		return false;
	}

	header->pfs_offset = LoadLE64(prefix + 0x10);
	header->pfs_size   = LoadLE64(prefix + 0x18);

	// Absolute file offset of the plaintext outer-PFS superblock, validated as a
	// block-aligned offset inside the PFS region (block 0 is always data).
	// 0 means the field is absent and the outer reader must scan for it.
	const uint64_t superblock = LoadLE64(prefix + 0x20);
	header->superblock_offset = 0;
	if (superblock >= header->pfs_offset + 0x10000 &&
	    (superblock - header->pfs_offset) % 0x10000 == 0) {
		header->superblock_offset = superblock;
	}

	// The \x7FCNT metadata container. Finalized images keep it after the PFS
	// image; the FIH header names its absolute offset @0x58. Tools that place
	// the container inside the FIH header region are covered by a bounded scan.
	uint64_t embedded_cnt = LoadLE64(prefix + 0x58);

	bool have_cnt = false;
	auto parse_cnt_at = [&](uint64_t offset) -> bool {
		if (offset > file_size || sizeof(prefix) > file_size - offset) {
			return false;
		}
		uint8_t cnt[0x80] = {};
		if (!ReadAt(file, offset, sizeof(cnt), cnt)) {
			return false;
		}
		if (cnt[0] != '\x7f' || cnt[1] != 'C' || cnt[2] != 'N' || cnt[3] != 'T') {
			return false;
		}
		const uint32_t entry_count = LoadLE32(cnt + 0x10);
		const uint32_t table_offset = LoadLE32(cnt + 0x18);
		if (entry_count == 0 || entry_count > 0x10000 || table_offset == 0 ||
		    table_offset > 0x10000000) {
			return false;
		}
		// The content id has the fixed shape "XXXXXXX-XXXXXXXXX_XX-…": bytes 6
		// and 16 of the id anchor it and keep digests from posing as CNT magics.
		if (cnt[0x40 + 6] != '-' || cnt[0x40 + 16] != '_') {
			return false;
		}
		header->entry_count        = entry_count;
		header->entry_table_offset = table_offset;
		std::memcpy(header->content_id, cnt + 0x40, 48);
		header->drm_type     = LoadLE32(cnt + 0x70);
		header->content_type = LoadLE32(cnt + 0x74);
		return true;
	};

	if (embedded_cnt != 0) {
		have_cnt = parse_cnt_at(embedded_cnt);
	}
	if (!have_cnt) {
		const size_t scan = static_cast<size_t>(std::min<uint64_t>(kHeaderRegionSize, file_size));
		std::vector<uint8_t> region(scan);
		if (ReadAt(file, 0, scan, region.data())) {
			for (size_t i = 0; i + 4 <= region.size(); ++i) {
				if (region[i] == '\x7f' && region[i + 1] == 'C' && region[i + 2] == 'N' &&
				    region[i + 3] == 'T' && parse_cnt_at(i)) {
					have_cnt = true;
					break;
				}
			}
		}
	}
	if (!have_cnt) {
		return false;
	}

	// EKPFS key: ComputeKeys(contentId, debug passcode, idx=1).
	ComputeKeys(header->content_id, kDebugPasscode, 1, ekpfs);
	return true;
}

} // namespace Common::PkgFpkg
