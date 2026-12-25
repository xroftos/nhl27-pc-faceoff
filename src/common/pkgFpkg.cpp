// Frontend for the PS5 FPKG container (.pkg / .fpkg). See pkgFpkg.h.

#include "common/pkgFpkg.h"

#include "common/file.h"
#include "common/pkgCrypto.h"

#include <cstring>
#include <vector>

namespace Common::PkgFpkg {

namespace {

constexpr size_t kPasscodeLen = 32;
constexpr uint8_t kDebugPasscode[kPasscodeLen] = {
    '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
    '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
};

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

bool ReadWholePrefix(const std::filesystem::path& path, size_t size,
                    std::vector<uint8_t>& out) {
	Common::File file;
	if (!file.Open(path, Common::File::Mode::Read)) {
		return false;
	}
	out.resize(size);
	uint32_t read = 0;
	file.Read(out.data(), static_cast<uint32_t>(size), &read);
	return read == size;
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

} // namespace

bool ProbeFpkg(const std::filesystem::path& path) {
	std::vector<uint8_t> prefix;
	if (!ReadWholePrefix(path, sizeof(kFpkgMagic) - 1, prefix)) {
		return false;
	}
	return std::memcmp(prefix.data(), kFpkgMagic, sizeof(kFpkgMagic) - 1) == 0;
}

bool ParseFpkgHeader(const std::filesystem::path& path, FpkgHeader* header,
                     EkpfsKey ekpfs) {
	if (header == nullptr) {
		return false;
	}
	std::vector<uint8_t> prefix;
	// The CNT block follows the FIH header inside the first 0x80 bytes of the file.
	if (!ReadWholePrefix(path, 0x80, prefix)) {
		return false;
	}
	if (std::memcmp(prefix.data(), kFpkgMagic, sizeof(kFpkgMagic) - 1) != 0) {
		return false;
	}
	// Format version u16 @0x06 must be 3.
	if (prefix[0x06] != 3 || prefix[0x07] != 0) {
		return false;
	}

	header->pfs_offset = LoadLE64(prefix.data() + 0x10);
	header->pfs_size   = LoadLE64(prefix.data() + 0x18);

	// Absolute file offset of the plaintext outer-PFS superblock, validated as a
	// block-aligned offset inside the PFS region (block 0 is always data).
	// 0 means the field is absent and the outer reader must scan for the superblock.
	const uint64_t superblock = LoadLE64(prefix.data() + 0x20);
	header->superblock_offset = 0;
	if (superblock >= header->pfs_offset + 0x10000 && (superblock - header->pfs_offset) % 0x10000 == 0) {
		header->superblock_offset = superblock;
	}

	// The CNT block ("\x7FCNT") follows the FIH header. Scan the first 0x80 bytes
	// for its magic; the CNT fields are relative to the CNT block start.
	size_t cnt_off = std::string::npos;
	for (size_t i = 0; i + 4 <= prefix.size(); ++i) {
		if (prefix[i] == '\x7f' && prefix[i + 1] == 'C' && prefix[i + 2] == 'N' &&
		    prefix[i + 3] == 'T') {
			cnt_off = i;
			break;
		}
	}
	if (cnt_off == std::string::npos || cnt_off + 0x78 > prefix.size()) {
		return false;
	}
	const uint8_t* cnt = prefix.data() + cnt_off;
	header->entry_count = LoadLE32(cnt + 0x10);
	header->entry_table_offset = LoadLE32(cnt + 0x18);
	std::memcpy(header->content_id, cnt + 0x40, 48);
	header->drm_type = LoadLE32(cnt + 0x70);
	header->content_type = LoadLE32(cnt + 0x74);

	// EKPFS key: ComputeKeys(contentId, debug passcode, idx=1).
	ComputeKeys(header->content_id, kDebugPasscode, 1, ekpfs);
	return true;
}

} // namespace Common::PkgFpkg
