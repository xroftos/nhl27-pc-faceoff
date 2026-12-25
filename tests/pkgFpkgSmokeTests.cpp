// End-to-end smoke test for the PS5 FPKG archive chain (pkgFpkg ->
// pkgOuterPfs -> pkgNaps -> pkgPfsReader -> pkgFpkgReader).
//
// Builds a synthetic but layout-realistic FPKG — FIH header region, outer
// PFS with a plaintext superblock, embedded CNT container after the image,
// NAPS streaming layout with a RUN record and mount sentinel, inner PFSv2
// image in the data-first layout — writes it to a temp file and opens it
// through the real reader chain. Two scenarios: an AES-XTS encrypted image
// and a community image left in the clear ("PPRPLAIN-NOAUTH!").
//
// Every input the reader needs (content id, EKPFS key, XTS key ladder) is
// derived here independently of the production code, so a reader that
// fabricates or misreads any of them fails the test.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0).

#include "common/archive.h"
#include "common/pkgCrypto.h"
#include "common/pkgFpkgReader.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Common::File stand-in. The standalone g++ run of this test does not link
// the common library, only the package chain's small File surface
// (Open/Size/Seek/Read on the host file). The CMake target links `common`
// and defines KYTY_PKGFPKG_SMOKE_LINKS_COMMON, which disables the stand-in.
// ---------------------------------------------------------------------------
#ifndef KYTY_PKGFPKG_SMOKE_LINKS_COMMON

struct Common::File::FilePrivate {
	std::FILE* handle = nullptr;
};

Common::File::File() : m_p(std::make_unique<FilePrivate>()) {}

Common::File::~File() {
	Close();
}

void Common::File::Close() {
	if (m_p != nullptr && m_p->handle != nullptr) {
		std::fclose(m_p->handle);
		m_p->handle = nullptr;
	}
}

bool Common::File::Open(const std::filesystem::path& name, Mode mode) {
	Close();
	if (mode != Mode::Read) {
		return false; // the package chain only reads
	}
	m_file_name      = name;
	m_p->handle = std::fopen(name.string().c_str(), "rb");
	return m_p->handle != nullptr;
}

uint64_t Common::File::Size() const {
	if (m_p->handle == nullptr) {
		return 0;
	}
	std::fseek(m_p->handle, 0, SEEK_END);
	return static_cast<uint64_t>(std::ftell(m_p->handle));
}

bool Common::File::Seek(uint64_t offset) {
	return m_p->handle != nullptr &&
	       std::fseek(m_p->handle, static_cast<long>(offset), SEEK_SET) == 0;
}

void Common::File::Read(void* data, uint32_t size, uint32_t* bytes_read) {
	uint32_t got = 0;
	if (m_p->handle != nullptr && data != nullptr && size != 0) {
		got = static_cast<uint32_t>(std::fread(data, 1, size, m_p->handle));
	}
	if (bytes_read != nullptr) {
		*bytes_read = got;
	}
}

bool Common::File::IsInvalid() const {
	return m_p->handle == nullptr;
}

#endif // !KYTY_PKGFPKG_SMOKE_LINKS_COMMON

// ---------------------------------------------------------------------------
// Test scaffolding.
// ---------------------------------------------------------------------------
namespace {

constexpr size_t kBlock    = 0x10000;
constexpr uint64_t kSigned = 0x800000000000ULL;

constexpr size_t kOuterInodeSize   = 0x2C8;
constexpr size_t kOuterDirectBase  = 0x64;   // + j*36 + 32 -> block index
constexpr size_t kOuterIndirectBase = 0x214; // + j*36 + 32

constexpr size_t kInnerInodeSize = 0xA8;

// "UP0001-SMOKETEST_00-0000000000000000" — the exact retail content-id shape
// (byte 6 '-', byte 16 '_'), 36 characters.
constexpr char kContentId[37] = "UP0001-SMOKETEST_00-0000000000000000";

// A 16-byte seed that is not the plain no-auth seed.
constexpr char kSeed[17] = "SMOKE-SEED-12345";

// The unencrypted, unauthenticated community-image seed.
constexpr char kPlainSeed[17] = "PPRPLAIN-NOAUTH!";

const std::string kEbootMarker = "KYTY-SMOKE-EBOOT!";
constexpr size_t   kEbootSize   = 0x180;

const std::string kParamJson = "{\"titleId\":\"SMOKETEST\"}";

std::vector<uint8_t> BuildEboot() {
	std::vector<uint8_t> data(kEbootSize, 0);
	std::memcpy(data.data(), kEbootMarker.data(), kEbootMarker.size());
	for (size_t i = kEbootMarker.size(); i < data.size(); ++i) {
		data[i] = static_cast<uint8_t>(i * 7 + 3);
	}
	return data;
}

void PutLE16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
	b[off]     = static_cast<uint8_t>(v);
	b[off + 1] = static_cast<uint8_t>(v >> 8);
}

void PutLE32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
	b[off]     = static_cast<uint8_t>(v);
	b[off + 1] = static_cast<uint8_t>(v >> 8);
	b[off + 2] = static_cast<uint8_t>(v >> 16);
	b[off + 3] = static_cast<uint8_t>(v >> 24);
}

void PutLE64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
	for (int i = 0; i < 8; ++i) {
		b[off + static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
	}
}

// Label of the scenario currently under test, for failure messages.
const char* g_scenario = "encrypted";

void Check(bool value, const char* text) {
	if (!value) {
		std::fprintf(stderr, "pkgFpkgSmokeTests: FAILED (%s): %s\n", g_scenario, text);
		std::abort();
	}
}

// ---------------------------------------------------------------------------
// Inner PFSv2 image (data-first): payload blocks, plaintext superblock,
// inode table, then directory blocks. The superblock sits past the middle so
// the reader's backward scan is exercised.
// ---------------------------------------------------------------------------
std::vector<uint8_t> BuildInnerImage() {
	// Block map: 0 eboot.bin, 1 param.json, 2 superblock, 3 inode table,
	// 4 root dirents, 5 uroot, 6 app0, 7 sce_sys.
	std::vector<uint8_t> img(8 * kBlock, 0);

	const std::vector<uint8_t> eboot = BuildEboot();
	std::memcpy(img.data() + 0 * kBlock, eboot.data(), eboot.size());
	std::memcpy(img.data() + 1 * kBlock, kParamJson.data(), kParamJson.size());

	// Superblock (block 2).
	PutLE64(img, 2 * kBlock + 0x00, 2);          // version
	PutLE64(img, 2 * kBlock + 0x08, 20130315);   // magic
	PutLE32(img, 2 * kBlock + 0x20, 0x10000);    // block size
	PutLE64(img, 2 * kBlock + 0x30, 6);          // inode count

	// Inode table (block 3): 6 inodes x 0xA8. The reader uses mode@0,
	// size@8 and dataOffset@0x60; everything else stays zero.
	const size_t it = 3 * kBlock;
	auto put_inode = [&](size_t index, uint16_t mode, uint64_t size, uint64_t data_offset) {
		const size_t at = it + index * kInnerInodeSize;
		PutLE16(img, at + 0x00, mode);
		PutLE64(img, at + 0x08, size);
		PutLE64(img, at + 0x60, data_offset);
	};
	put_inode(0, 0x416D, 64, 4 * kBlock);            // root: uroot
	put_inode(1, 0x416D, 64, 5 * kBlock);            // uroot: app0
	put_inode(2, 0x416D, 64, 6 * kBlock);            // app0: eboot.bin + sce_sys
	put_inode(3, 0x816D, kEbootSize, 0 * kBlock);    // eboot.bin
	put_inode(4, 0x416D, 64, 7 * kBlock);            // sce_sys: param.json
	put_inode(5, 0x816D, kParamJson.size(), 1 * kBlock); // param.json

	// Directory blocks: {ino u32, type u32, nameLen u32, recLen u32, name}.
	auto put_dirent = [&](size_t block, size_t pos, uint32_t ino, uint32_t type,
	                      const char* name) -> size_t {
		const size_t name_len = std::strlen(name);
		const size_t rec_len  = 16 + name_len;
		const size_t at       = block * kBlock + pos;
		PutLE32(img, at + 0x00, ino);
		PutLE32(img, at + 0x04, type);
		PutLE32(img, at + 0x08, static_cast<uint32_t>(name_len));
		PutLE32(img, at + 0x0C, static_cast<uint32_t>(rec_len));
		std::memcpy(img.data() + at + 0x10, name, name_len);
		return pos + rec_len;
	};
	constexpr uint32_t kTypeDir  = 3;
	constexpr uint32_t kTypeFile = 1;

	size_t pos = 0;
	pos = put_dirent(4, pos, 1, kTypeDir, "uroot");
	pos = put_dirent(5, 0, 2, kTypeDir, "app0");
	pos = put_dirent(6, 0, 3, kTypeFile, "eboot.bin");
	pos = put_dirent(6, pos, 4, kTypeDir, "sce_sys");
	pos = put_dirent(7, 0, 5, kTypeFile, "param.json");
	(void)pos;

	return img;
}

// ---------------------------------------------------------------------------
// NAPS layout blob for an all-stored image (compression type 0): eight
// 64 KiB logical blocks, one RUN rebasing the compressed cursor to the second
// 256 KiB page, and the trailing fidx sentinel naming the mount end.
// ---------------------------------------------------------------------------
std::vector<uint8_t> BuildNaps() {
	constexpr uint64_t kMountEnd = 8 * kBlock;
	constexpr uint32_t kMod256K  = 0x3FFFF;

	std::vector<uint8_t> naps(130, 0);

	// Header: word0 = files-1 | compressionType<<24 | keys-1<<26 |
	// numShuffle<<28 | numUBlocks<<32; word1 = numOuter | (numCblockInfo-2)<<24.
	constexpr uint32_t kNumFiles        = 2;  // payload entry + mount sentinel
	constexpr uint32_t kNumUblocks      = 2;  // 256 KiB pages
	constexpr uint32_t kNumCblockInfo   = 10; // 9 STDs + 1 RUN
	const uint64_t     word0 = (kNumFiles - 1) | (0ULL << 24) | (0ULL << 26) |
	                           (0ULL << 28) | (static_cast<uint64_t>(kNumUblocks) << 32);
	const uint64_t word1 = 0 | (static_cast<uint64_t>(kNumCblockInfo - 2) << 24);
	PutLE64(naps, 0, word0);
	PutLE64(naps, 8, word1);

	// fidx: {offset 0, type 0x10}, {mount end, sentinel 0x40}.
	size_t fidx = 16;
	for (int b = 0; b < 5; ++b) {
		naps[fidx + static_cast<size_t>(b)] = 0; // offset 0, LE40
	}
	naps[fidx + 5] = 0x10;
	fidx += 6;
	for (int b = 0; b < 5; ++b) {
		naps[fidx + static_cast<size_t>(b)] =
		    static_cast<uint8_t>((kMountEnd >> (8 * b)) & 0xFF);
	}
	naps[fidx + 5] = 0x40;

	// u2c: one entry (2 ublocks -> 1 group of 8): base = STD index of page 0
	// (record 0), delta[0] = STD index of page 1 (record 5, after the RUN).
	const size_t u2c = 16 + 6 * kNumFiles;
	naps[u2c + 0] = 0;
	naps[u2c + 1] = 0;
	naps[u2c + 2] = 0;
	naps[u2c + 3] = 5;

	// CblockInfo: 9-byte records at align8(8*0 + 10*1 + 6*(2-1) + 29) = 40.
	const size_t cbi = 40;
	auto put_std = [&](size_t index, uint32_t coff, uint32_t uoff, uint32_t clen_even_minus1,
	                   uint8_t even, uint8_t odd, uint8_t kde, uint8_t raw8) {
		const size_t at = cbi + index * 9;
		uint64_t    lo = coff & kMod256K;
		lo |= static_cast<uint64_t>(uoff & kMod256K) << 20;
		lo |= static_cast<uint64_t>(clen_even_minus1 & 0x1FFFF) << 38;
		lo |= static_cast<uint64_t>(even & 7) << 55;
		lo |= static_cast<uint64_t>(odd & 7) << 58;
		lo |= static_cast<uint64_t>(kde & 7) << 61;
		PutLE64(naps, at, lo);
		naps[at + 8] = static_cast<uint8_t>(raw8 | ((kde >> 3) & 7));
	};
	auto put_run = [&](size_t index, uint32_t end_coff_mod, uint32_t coff_start_256k) {
		const size_t at = cbi + index * 9;
		uint64_t    lo = end_coff_mod & kMod256K;
		lo |= 1ULL << 18;                                     // is_run
		lo |= static_cast<uint64_t>(coff_start_256k & 0x3FFF) << 50; // low 14 bits
		PutLE64(naps, at, lo);
		naps[at + 8] = static_cast<uint8_t>((coff_start_256k >> 14) & 0xFF);
	};

	// Page 0: blocks 0-3, compressed offsets 0x00000-0x3FFFF.
	for (uint32_t i = 0; i < 4; ++i) {
		put_std(i, i * 0x10000, i * 0x10000, 0xFFFF, 1, 0, 0, 0x08);
	}
	// RUN: the previous span ends at 0x40000 (mod 0), the next starts on page 1.
	put_run(4, 0, 1);
	// Page 1: blocks 4-7, compressed offsets 0x40000-0x7FFFF (mod page 1).
	for (uint32_t i = 0; i < 4; ++i) {
		put_std(5 + i, i * 0x10000, i * 0x10000, 0xFFFF, 1, 0, 0, 0x08);
	}
	// Terminator: uoff = mount end mod 256K = 0, zero selectors.
	put_std(9, 0, 0, 0, 0, 0, 0, 0x00);

	return naps;
}

// ---------------------------------------------------------------------------
// Outer PFS envelope: 12 blocks — pfs_image.dat (8), naps_pkg_layout.dat (1),
// plaintext superblock (1), inode table (1), uroot dirents (1). Either
// encrypted with the real AES-128-XTS ladder and per-block sector
// classification, or left in the clear with the "PPRPLAIN-NOAUTH!" seed of
// community images (the plain branch of the outer reader).
// ---------------------------------------------------------------------------
std::vector<uint8_t> BuildOuterImage(const uint8_t ekpfs[32], uint64_t* superblock_offset,
                                     bool encrypted) {
	std::vector<uint8_t> img(12 * kBlock, 0);

	// File payloads.
	const std::vector<uint8_t> inner = BuildInnerImage();
	std::memcpy(img.data() + 0 * kBlock, inner.data(), inner.size());
	const std::vector<uint8_t> naps = BuildNaps();
	std::memcpy(img.data() + 8 * kBlock, naps.data(), naps.size());

	// Superblock (block 9, plaintext).
	const size_t sb = 9 * kBlock;
	PutLE64(img, sb + 0x00, 2);
	PutLE64(img, sb + 0x08, 20130315);
	PutLE64(img, sb + 0x30, 5); // dinode count: 0, 1 unused, uroot, 2 files
	PutLE64(img, sb + 0x40, 1); // dinode table block count
	PutLE64(img, sb + 0xD8, 10); // inode-sig db[0].block -> the inode table
	const char* seed = encrypted ? kSeed : kPlainSeed;
	std::memcpy(img.data() + sb + 0x370, seed, 16);
	*superblock_offset = sb;

	// S32 inode table (block 10): 5 inodes x 0x2C8.
	const size_t it = 10 * kBlock;
	auto put_outer_inode = [&](size_t index, uint16_t mode, uint64_t size,
	                           uint64_t size_compressed, uint32_t blocks,
	                           const std::vector<uint32_t>& direct) {
		const size_t at = it + index * kOuterInodeSize;
		PutLE16(img, at + 0x00, mode);
		PutLE64(img, at + 0x08, size);
		PutLE64(img, at + 0x10, size_compressed);
		PutLE32(img, at + 0x60, blocks);
		for (size_t j = 0; j < direct.size(); ++j) {
			PutLE32(img, at + kOuterDirectBase + j * 36 + 32, direct[j]);
		}
	};
	put_outer_inode(2, 0x416D, 64, 64, 1, {11});                              // uroot
	put_outer_inode(3, 0x816D, inner.size(), inner.size(), 8, {0, 1, 2, 3, 4, 5, 6, 7});
	put_outer_inode(4, 0x816D, naps.size(), naps.size(), 1, {8});             // naps

	// uroot dirents (block 11).
	auto put_outer_dirent = [&](size_t pos, uint32_t ino, uint32_t type, const char* name) {
		const size_t name_len = std::strlen(name);
		const size_t rec_len  = 16 + name_len;
		const size_t at       = 11 * kBlock + pos;
		PutLE32(img, at + 0x00, ino);
		PutLE32(img, at + 0x04, type);
		PutLE32(img, at + 0x08, static_cast<uint32_t>(name_len));
		PutLE32(img, at + 0x0C, static_cast<uint32_t>(rec_len));
		std::memcpy(img.data() + at + 0x10, name, name_len);
		return pos + rec_len;
	};
	size_t pos = 0;
	pos = put_outer_dirent(pos, 3, 1, "pfs_image.dat");
	pos = put_outer_dirent(pos, 4, 1, "naps_pkg_layout.dat");
	(void)pos;

	if (encrypted) {
		// XTS key ladder, exactly as the outer reader derives it from EKPFS
		// and the per-image seed.
		uint8_t inner_key[32] = {};
		Common::PkgCrypto::HmacSha256(ekpfs, 32, reinterpret_cast<const uint8_t*>(kSeed), 16,
		                              inner_key);
		uint8_t message[20] = {1, 0, 0, 0}; // LE32(1) ‖ seed
		std::memcpy(message + 4, kSeed, 16);
		uint8_t enc_key[32] = {};
		Common::PkgCrypto::HmacSha256(inner_key, 32, message, sizeof(message), enc_key);
		const Common::PkgCrypto::AesXts xts(enc_key + 16, enc_key);

		// Encrypt every block except the plaintext superblock. Sector
		// classification: pfs_image.dat data blocks use the plain index,
		// every other block the flagged one.
		for (size_t block = 0; block < 12; ++block) {
			if (block == 9) {
				continue;
			}
			const uint64_t sector = block < 8 ? block : (kSigned | block);
			xts.Encrypt(img.data() + block * kBlock, img.data() + block * kBlock, kBlock,
			            sector);
		}
	}
	return img;
}

// EKPFS = the SHA3 key ladder over the content id and the debug passcode,
// computed independently of pkgFpkg.cpp.
void DeriveEkpfs(const char content_id[36], uint8_t ekpfs[32]) {
	uint8_t cid[48] = {};
	std::memcpy(cid, content_id, 36);
	uint8_t passcode[32] = {};
	std::memset(passcode, '0', 32);

	uint8_t idx_be[4]  = {0, 0, 0, 1};
	uint8_t h_idx[32]  = {};
	uint8_t h_cid[32]  = {};
	Common::PkgCrypto::Sha3_256(idx_be, 4, h_idx);
	Common::PkgCrypto::Sha3_256(cid, 48, h_cid);

	uint8_t msg[96] = {};
	std::memcpy(msg + 0, h_idx, 32);
	std::memcpy(msg + 32, h_cid, 32);
	std::memcpy(msg + 64, passcode, 32);
	Common::PkgCrypto::Sha3_256(msg, 96, ekpfs);
}

std::vector<uint8_t> BuildFpkg(bool encrypted) {
	uint8_t ekpfs[32] = {};
	DeriveEkpfs(kContentId, ekpfs);

	uint64_t superblock_offset = 0;
	const std::vector<uint8_t> outer =
	    BuildOuterImage(ekpfs, &superblock_offset, encrypted);
	const uint64_t pfs_offset = 0x10000;
	const uint64_t pfs_size   = outer.size();
	const uint64_t cnt_offset = pfs_offset + pfs_size;

	std::vector<uint8_t> pkg(pfs_offset + pfs_size + 0x80, 0);

	// FIH header region (0x10000 bytes, mostly zero beyond the fields).
	pkg[0] = '\x7f';
	pkg[1] = 'F';
	pkg[2] = 'I';
	pkg[3] = 'H';
	pkg[4] = 0x01;                    // key type
	pkg[5] = 0x00;                    // signed byte: debug
	PutLE16(pkg, 0x06, 3);           // format version
	PutLE32(pkg, 0x08, 1);
	PutLE64(pkg, 0x10, pfs_offset);
	PutLE64(pkg, 0x18, pfs_size);
	PutLE64(pkg, 0x20, pfs_offset + superblock_offset); // absolute superblock offset
	PutLE64(pkg, 0x28, 0x10000);     // superblock size
	PutLE64(pkg, 0x58, cnt_offset);  // embedded CNT container
	PutLE64(pkg, 0x60, 0x10000);
	PutLE64(pkg, 0x68, 0x800000000000ULL);

	std::memcpy(pkg.data() + pfs_offset, outer.data(), outer.size());

	// CNT container.
	uint8_t* cnt = pkg.data() + cnt_offset;
	cnt[0]       = '\x7f';
	cnt[1]       = 'C';
	cnt[2]       = 'N';
	cnt[3]       = 'T';
	PutLE32(pkg, static_cast<size_t>(cnt_offset) + 0x10, 1);     // entry count
	PutLE32(pkg, static_cast<size_t>(cnt_offset) + 0x18, 0x2000); // entry table offset
	std::memcpy(cnt + 0x40, kContentId, 36);
	PutLE32(pkg, static_cast<size_t>(cnt_offset) + 0x70, 0); // drm type
	PutLE32(pkg, static_cast<size_t>(cnt_offset) + 0x74, 0); // content type

	return pkg;
}

// The full assertion suite, run against every scenario.
void CheckArchive(const std::shared_ptr<Common::ArchiveReader>& reader) {
	// Archive root: the /uroot/app0 directory.
	auto root = reader->Find("");
	Check(root.has_value() && !root->is_file, "archive root is not a directory");

	auto listing = reader->List("");
	Check(listing.size() == 2, "archive root listing must hold eboot.bin and sce_sys");
	bool has_eboot  = false;
	bool has_sce_sys = false;
	for (const auto& entry: listing) {
		has_eboot   = has_eboot || (entry.is_file && entry.name == "eboot.bin");
		has_sce_sys = has_sce_sys || (!entry.is_file && entry.name == "sce_sys");
	}
	Check(has_eboot && has_sce_sys, "archive root listing is wrong");

	// eboot.bin: full and windowed reads.
	const auto eboot = reader->Find("eboot.bin");
	Check(eboot.has_value() && eboot->is_file && eboot->size == kEbootSize,
	      "eboot.bin entry is wrong");

	std::vector<uint8_t> buffer(kEbootSize, 0);
	Check(reader->Read(eboot->id, 0, kEbootSize, buffer.data()) == kEbootSize,
	      "eboot.bin full read failed");
	Check(buffer == BuildEboot(), "eboot.bin content mismatch");

	constexpr uint32_t kWindow = 0x40;
	Check(reader->Read(eboot->id, 0x100, kWindow, buffer.data()) == kWindow,
	      "eboot.bin windowed read failed");
	Check(std::memcmp(buffer.data(), BuildEboot().data() + 0x100, kWindow) == 0,
	      "eboot.bin windowed content mismatch");
	Check(reader->Read(eboot->id, kEbootSize, kWindow, buffer.data()) == 0,
	      "read past the end of eboot.bin must fail");

	// sce_sys/param.json through the nested directory.
	const auto param = reader->Find("sce_sys/param.json");
	Check(param.has_value() && param->is_file && param->size == kParamJson.size(),
	      "sce_sys/param.json entry is wrong");
	std::vector<uint8_t> json(kParamJson.size() + 1, 0);
	Check(reader->Read(param->id, 0, kParamJson.size(), json.data()) == kParamJson.size(),
	      "param.json read failed");
	Check(std::memcmp(json.data(), kParamJson.data(), kParamJson.size()) == 0,
	      "param.json content mismatch");

	const auto sce_sys = reader->List("sce_sys");
	Check(sce_sys.size() == 1 && sce_sys[0].is_file && sce_sys[0].name == "param.json",
	      "sce_sys listing is wrong");

	// Negative lookups.
	Check(!reader->Find("missing.bin").has_value(), "missing.bin must not be found");
	Check(!reader->Find("eboot.bin/nested").has_value(), "a file cannot hold children");
	Check(!reader->Find("sce_sys/missing").has_value(), "sce_sys/missing must not be found");
}

} // namespace

int main() {
	std::filesystem::path dir = "/tmp/opencode";
	std::error_code      ec;
	if (!std::filesystem::is_directory(dir, ec)) {
		dir = std::filesystem::temp_directory_path(ec);
	}

	// Scenario 1: an encrypted package with the real key ladder. Scenario 2:
	// a community image left in the clear, where the outer reader must take
	// the plain "PPRPLAIN-NOAUTH!" branch and never touch crypto.
	struct Scenario {
		const char* name;
		bool        encrypted;
		const char* file_name;
	};
	for (const Scenario& scenario:
	     {Scenario {"encrypted", true, "pkgFpkgSmokeTest.pkg"},
	      Scenario {"plain", false, "pkgFpkgSmokeTestPlain.pkg"}}) {
		g_scenario          = scenario.name;
		const auto pkg_path = dir / scenario.file_name;
		{
			const std::vector<uint8_t> pkg = BuildFpkg(scenario.encrypted);
			// path::c_str() is wchar_t* on Windows; string() is the portable spelling.
			std::FILE*                 f   = std::fopen(pkg_path.string().c_str(), "wb");
			Check(f != nullptr, "cannot create the synthetic package");
			const size_t wrote = std::fwrite(pkg.data(), 1, pkg.size(), f);
			std::fclose(f);
			Check(wrote == pkg.size(), "short write of the synthetic package");
		}

		auto reader = Common::PkgFpkgReader::OpenFpkgArchive(pkg_path);
		Check(reader != nullptr, "OpenFpkgArchive failed on the synthetic package");
		CheckArchive(reader);

		std::filesystem::remove(pkg_path, ec);
	}

	std::printf("pkgFpkgSmokeTests: all cases passed\n");
	return 0;
}
