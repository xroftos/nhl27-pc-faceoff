// End-to-end smoke test for the PS5 FFPFSC archive chain (pkgFpkg ->
// pkgOuterPfs -> pkgPfsc -> pkgExfat -> pkgFfpfscReader).
//
// Builds a synthetic but layout-realistic FFPFSC — FIH header region, outer
// PFS with a plaintext superblock whose uroot holds a single PFSC payload
// file, the PFSC stream (raw + zlib blocks, table at 0x400) wrapping an
// exFAT volume (boot sector, FAT chains, allocation bitmap / up-case /
// volume-label entries, app0/eboot.bin + sce_sys/param.json), and the
// embedded CNT container — writes it to a temp file and opens it through
// the real reader chain.
//
// Scenarios:
//   1. encrypted: AES-XTS outer image with the real key ladder;
//   2. plain-partial: community "PPRPLAIN-NOAUTH!" image whose final PFSC
//      block is not padded (the reader must zero-fill the tail);
//   3. plain-nofatchain: NoFatChain stream entries, a packed offset table
//      and the game tree at the exFAT root (archive root falls back to "");
//   4. plain-shifted: the 4-byte-shifted header field arrangement of
//      docs/faceoff-pkg/formats.md §5 with a padded table and no size
//      field (block count comes from the monotonic-prefix walk);
//   5. no-pfsc: a uroot file that is not a PFSC stream must fail to open.
//
// Every input the reader needs (content id, EKPFS key, XTS key ladder,
// zlib streams) is derived here independently of the production code, so a
// reader that fabricates or misreads any of them fails the test.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0).

#include "common/archive.h"
#include "common/pkgCrypto.h"
#include "common/pkgFfpfscReader.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
#include <zlib.h>

// ---------------------------------------------------------------------------
// Common::File stand-in. The standalone g++ run of this test does not link
// the common library, only the package chain's small File surface
// (Open/Size/Seek/Read on the host file). The CMake target links `common`
// and defines KYTY_PKGFFPFSC_SMOKE_LINKS_COMMON, which disables the stand-in.
// ---------------------------------------------------------------------------
#ifndef KYTY_PKGFFPFSC_SMOKE_LINKS_COMMON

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
	m_file_name = name;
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

#endif // !KYTY_PKGFFPFSC_SMOKE_LINKS_COMMON

// ---------------------------------------------------------------------------
// Test scaffolding.
// ---------------------------------------------------------------------------
namespace {

constexpr size_t kBlock    = 0x10000;
constexpr uint64_t kSigned = 0x800000000000ULL;

constexpr size_t kOuterInodeSize    = 0x2C8;
constexpr size_t kOuterDirectBase  = 0x64;   // + j*36 + 32 -> block index
constexpr size_t kOuterIndirectBase = 0x214; // + j*36 + 32

// "UP0001-SMOKETEST_00-0000000000000000" — the exact retail content-id shape
// (byte 6 '-', byte 16 '_'), 36 characters.
constexpr char kContentId[37] = "UP0001-SMOKETEST_00-0000000000000000";

// A 16-byte seed that is not the plain no-auth seed.
constexpr char kSeed[17] = "SMOKE-SEED-12345";

// The unencrypted, unauthenticated community-image seed.
constexpr char kPlainSeed[17] = "PPRPLAIN-NOAUTH!";

// The exFAT cluster size of the synthetic volume (one sector per cluster).
constexpr size_t kExfatSector  = 512;
constexpr size_t kExfatCluster = 512;

// exFAT geometry: boot sector at 0, FAT at sector 128, heap at sector 256.
constexpr size_t kExfatFatSector  = 128;
constexpr size_t kExfatHeapSector = 256;

// PFSC stream geometry (mkpfs constants).
constexpr size_t kPfscBlockSize = 0x10000;
constexpr size_t kPfscTablePos  = 0x400;
constexpr size_t kPfscDataStart = 0x10000;

const std::string kEbootMarker = "KYTY-SMOKE-EBOOT!";
constexpr size_t   kEbootSize   = 0x600; // three exFAT clusters
const std::string kParamJson    = "{\"titleId\":\"SMOKETEST\"}";

const char* kPayloadName = "SMOKETEST_00.exfat"; // "<titleId>.exfat" in real packages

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
		std::fprintf(stderr, "pkgFfpfscSmokeTests: FAILED (%s): %s\n", g_scenario, text);
		std::abort();
	}
}

std::vector<uint8_t> CompressZlib(const uint8_t* data, size_t size) {
	std::vector<uint8_t> out(compressBound(static_cast<uLongf>(size)));
	uLongf written = static_cast<uLongf>(out.size());
	Check(compress2(out.data(), &written, data, static_cast<uLong>(size), 6) == Z_OK,
	      "zlib compress failed");
	out.resize(static_cast<size_t>(written));
	return out;
}

// ---------------------------------------------------------------------------
// exFAT volume (clean-room from the public Microsoft exFAT specification):
// sector 0 boot, FAT at sector 128, then the cluster heap: bitmap, up-case
// table, root directory, app0 directory, sce_sys directory, eboot.bin data,
// param.json data. One cluster per 512-byte sector.
// ---------------------------------------------------------------------------
std::vector<uint8_t> BuildExfat(bool tree_in_app0, bool no_fat_chain) {
	// Cluster plan (cluster numbers, heap starts at 2).
	const uint32_t c_bitmap  = 2;
	const uint32_t c_upcase  = 3;
	const uint32_t c_root     = 4;
	const uint32_t c_app0     = tree_in_app0 ? 5 : 0;
	const uint32_t c_sce_sys = tree_in_app0 ? 6 : 5;
	const uint32_t c_eboot   = c_sce_sys + 1;
	const uint32_t c_param   = c_sce_sys + 4;
	const uint32_t cluster_count = c_param - 2 + 1;

	const size_t heap_bytes = static_cast<size_t>(cluster_count) * kExfatCluster;
	std::vector<uint8_t> img(kExfatHeapSector * kExfatSector + heap_bytes, 0);

	// --- Boot sector. ---
	img[0] = 0xEB;
	img[1] = 0x76;
	img[2] = 0x90;
	std::memcpy(img.data() + 3, "EXFAT   ", 8);
	const uint64_t volume_sectors = img.size() / kExfatSector;
	PutLE64(img, 0x48, volume_sectors);
	PutLE32(img, 0x50, kExfatFatSector);            // FatOffset (sectors)
	PutLE32(img, 0x54, 1);                          // FatLength (sectors)
	PutLE32(img, 0x58, kExfatHeapSector);           // ClusterHeapOffset
	PutLE32(img, 0x5C, cluster_count);
	PutLE32(img, 0x60, c_root);                     // FirstClusterOfRoot
	PutLE16(img, 0x68, 0x0100);                     // FileSystemRevision 1.0
	PutLE16(img, 0x6A, 0);                          // VolumeFlags: FAT 0 active
	img[0x6C] = 9;                                  // BytesPerSectorShift
	img[0x6D] = 0;                                  // SectorsPerClusterShift
	img[0x6E] = 1;                                  // NumberOfFats
	img[0x1FE] = 0x55;
	img[0x1FF] = 0xAA;

	// --- FAT. ---
	const size_t fat = kExfatFatSector * kExfatSector;
	auto fat_put = [&](uint32_t cluster, uint32_t value) {
		PutLE32(img, fat + static_cast<size_t>(cluster) * 4, value);
	};
	constexpr uint32_t kEoc = 0xFFFFFFFF;
	fat_put(0, 0xFFFFFFF8);
	fat_put(1, kEoc);
	fat_put(c_bitmap, kEoc);
	fat_put(c_upcase, kEoc);
	fat_put(c_root, kEoc); // the root chain is always FAT-walked by the reader
	if (tree_in_app0) {
		fat_put(c_app0, kEoc);
	}
	fat_put(c_sce_sys, kEoc);
	for (uint32_t i = 0; i < 3; ++i) {
		fat_put(c_eboot + i, no_fat_chain ? 0 : (i < 2 ? c_eboot + i + 1 : kEoc));
	}
	fat_put(c_param, no_fat_chain ? 0 : kEoc);

	// --- Cluster heap helpers. ---
	const size_t heap = kExfatHeapSector * kExfatSector;
	auto cluster_at   = [&](uint32_t cluster) -> size_t {
		return heap + static_cast<size_t>(cluster - 2) * kExfatCluster;
	};

	// Allocation bitmap: every heap cluster in use.
	for (uint32_t c = 2; c < 2 + cluster_count; ++c) {
		img[cluster_at(c_bitmap) + (c - 2) / 8] |= static_cast<uint8_t>(1u << ((c - 2) % 8));
	}

	// Directory entry helpers.
	auto put_bitmap_entry = [&](size_t pos) {
		img[pos] = 0x83; // allocation bitmap, first copy
		PutLE32(img, pos + 0x10, c_bitmap);
		PutLE64(img, pos + 0x18, kExfatCluster);
	};
	auto put_upcase_entry = [&](size_t pos) {
		img[pos] = 0x82; // up-case table, first copy
		PutLE32(img, pos + 0x08, c_upcase);
		PutLE64(img, pos + 0x10, kExfatCluster);
	};
	auto put_label_entry = [&](size_t pos) {
		img[pos]     = 0x81; // volume label
		img[pos + 1] = 5;
		const char*  label = "SMOKE";
		for (size_t i = 0; i < 5; ++i) {
			PutLE16(img, pos + 2 + 2 * i, static_cast<uint16_t>(label[i]));
		}
	};
	// One 0x85 + 0xC0 + names set; returns the position after the set.
	auto put_file_set = [&](size_t pos, const char* name, bool is_dir, uint32_t first_cluster,
	                        uint64_t vdl, uint64_t data_length) -> size_t {
		const size_t units    = std::strlen(name); // ASCII: one UTF-16 unit per char
		const size_t names    = (units + 14) / 15;
		const size_t secondaries = 1 + names;

		img[pos] = 0x85;
		img[pos + 1] = static_cast<uint8_t>(secondaries);
		PutLE16(img, pos + 0x04, is_dir ? 0x0010 : 0x0020); // attributes

		const size_t stream = pos + 32;
		img[stream] = 0xC0;
		img[stream + 1] = no_fat_chain ? 0x03 : 0x01; // AllocationPossible | NoFatChain
		img[stream + 3] = static_cast<uint8_t>(units); // NameLength
		PutLE64(img, stream + 0x08, vdl);              // ValidDataLength
		PutLE32(img, stream + 0x14, first_cluster);
		PutLE64(img, stream + 0x18, data_length);      // DataLength

		for (size_t n = 0; n < names; ++n) {
			const size_t at = pos + 64 + n * 32;
			img[at] = 0xC1;
			for (size_t j = 0; j < 15; ++j) {
				const size_t unit = n * 15 + j;
				if (unit >= units) {
					break;
				}
				PutLE16(img, at + 2 + 2 * j, static_cast<uint16_t>(name[unit]));
			}
		}
		return pos + 32 * (1 + secondaries);
	};

	// --- Root directory. ---
	{
		size_t pos = cluster_at(c_root);
		put_bitmap_entry(pos);
		pos += 32;
		put_upcase_entry(pos);
		pos += 32;
		put_label_entry(pos);
		pos += 32;
		if (tree_in_app0) {
			pos = put_file_set(pos, "app0", true, c_app0, kExfatCluster, kExfatCluster);
		} else {
			pos = put_file_set(pos, "eboot.bin", false, c_eboot, kEbootSize, kEbootSize);
			pos = put_file_set(pos, "sce_sys", true, c_sce_sys, kExfatCluster, kExfatCluster);
		}
		img[pos] = 0x00; // end of directory
	}
	if (tree_in_app0) {
		size_t pos = cluster_at(c_app0);
		pos = put_file_set(pos, "eboot.bin", false, c_eboot, kEbootSize, kEbootSize);
		pos = put_file_set(pos, "sce_sys", true, c_sce_sys, kExfatCluster, kExfatCluster);
		img[pos] = 0x00;
	}
	{
		size_t pos = cluster_at(c_sce_sys);
		pos = put_file_set(pos, "param.json", false, c_param, kParamJson.size(), kExfatCluster);
		img[pos] = 0x00;
	}

	// --- File data. ---
	const std::vector<uint8_t> eboot = BuildEboot();
	std::memcpy(img.data() + cluster_at(c_eboot), eboot.data(), eboot.size());
	std::memcpy(img.data() + cluster_at(c_param), kParamJson.data(), kParamJson.size());

	return img;
}

// ---------------------------------------------------------------------------
// PFSC stream: block 0 raw, the rest zlib. The header field arrangement and
// the table padding vary per scenario.
// ---------------------------------------------------------------------------
enum class PfscLayout {
	Scene,   // version @0x08, sizes @0x0C/@0x10, table @0x18, data @0x20, length @0x28
	Shifted, // version @0x0C, sizes @0x10/@0x18, table @0x20, data @0x28, no length
};

std::vector<uint8_t> BuildPfsc(const std::vector<uint8_t>& payload, PfscLayout layout,
                              bool partial_last_block, bool packed_table) {
	Check(!payload.empty(), "PFSC payload is empty");
	const size_t blocks = (payload.size() + kPfscBlockSize - 1) / kPfscBlockSize;

	const size_t table_capacity = blocks + 1;
	const size_t data_start =
	    packed_table ? kPfscTablePos + table_capacity * 8 : kPfscDataStart;

	std::vector<uint8_t> out(data_start, 0);
	std::memcpy(out.data(), "PFSC", 4);

	if (layout == PfscLayout::Scene) {
		const uint64_t logical = static_cast<uint64_t>(blocks) * kPfscBlockSize;
		PutLE32(out, 0x08, 6);                            // version
		PutLE32(out, 0x0C, kPfscBlockSize);               // block size (u32)
		PutLE64(out, 0x10, kPfscBlockSize);               // block size (u64)
		PutLE64(out, 0x18, kPfscTablePos);                // offset table position
		PutLE64(out, 0x20, data_start);                   // data start
		PutLE64(out, 0x28, logical);                       // padded logical size
	} else {
		PutLE32(out, 0x0C, 6);                            // version (shifted layout)
		PutLE64(out, 0x10, kPfscBlockSize);                // block size
		PutLE64(out, 0x18, kPfscBlockSize);               // block size, again
		PutLE64(out, 0x20, kPfscTablePos);                // offset table position
		PutLE64(out, 0x28, data_start);                   // data start
	}

	// Blocks: the first is always raw, the rest zlib. The final block is the
	// exact tail when partial_last_block is set (decoding yields fewer than
	// blockSize bytes), or the zero-padded tail otherwise.
	std::vector<std::vector<uint8_t>> stored;
	for (size_t b = 0; b < blocks; ++b) {
		const size_t at  = b * kPfscBlockSize;
		const size_t len = std::min(kPfscBlockSize, payload.size() - at);
		if (b == 0) {
			stored.emplace_back(payload.data() + at, payload.data() + at + len);
			continue;
		}
		if (b + 1 == blocks && partial_last_block) {
			stored.push_back(CompressZlib(payload.data() + at, len));
		} else {
			std::vector<uint8_t> full(payload.data() + at, payload.data() + at + len);
			full.resize(kPfscBlockSize, 0);
			stored.push_back(CompressZlib(full.data(), full.size()));
		}
	}

	// Offset table: (blocks + 1) absolute u64 offsets, zero padding after.
	uint64_t cursor = data_start;
	PutLE64(out, kPfscTablePos, cursor);
	for (size_t b = 0; b < blocks; ++b) {
		cursor += stored[b].size();
		PutLE64(out, kPfscTablePos + (b + 1) * 8, cursor);
	}

	// Block data.
	for (const auto& block: stored) {
		out.insert(out.end(), block.begin(), block.end());
	}
	return out;
}

// ---------------------------------------------------------------------------
// Outer PFS envelope: payload blocks first (data-first layout), then the
// plaintext superblock, the inode table and the uroot dirents. Either
// encrypted with the real AES-128-XTS ladder and per-block sector
// classification, or left in the clear with the "PPRPLAIN-NOAUTH!" seed of
// community images (the plain branch of the outer reader). The single uroot
// file is the PFSC payload (named "<titleId>.exfat" by the real builders),
// or an arbitrary blob for the negative scenario.
// ---------------------------------------------------------------------------
std::vector<uint8_t> BuildOuterImage(const uint8_t ekpfs[32], uint64_t* superblock_offset,
                                     bool encrypted, const std::vector<uint8_t>& payload) {
	const size_t payload_blocks = (payload.size() + kBlock - 1) / kBlock;
	// Payload, superblock, inode table, uroot dirents.
	const size_t total_blocks = payload_blocks + 3;
	std::vector<uint8_t> img(total_blocks * kBlock, 0);

	std::memcpy(img.data(), payload.data(), payload.size());
	const size_t payload_end = payload_blocks * kBlock;

	// Superblock (plaintext).
	const size_t sb = payload_end;
	PutLE64(img, sb + 0x00, 2);
	PutLE64(img, sb + 0x08, 20130315);
	PutLE64(img, sb + 0x30, 5);  // dinode count: 0, 1 unused, uroot, payload
	PutLE64(img, sb + 0x40, 1);  // dinode table block count
	PutLE64(img, sb + 0xD8, payload_blocks + 1); // inode-sig db[0] -> inode table
	const char* seed = encrypted ? kSeed : kPlainSeed;
	std::memcpy(img.data() + sb + 0x370, seed, 16);
	*superblock_offset = sb;

	// S32 inode table.
	const size_t it = (payload_blocks + 1) * kBlock;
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
	std::vector<uint32_t> payload_direct;
	for (size_t b = 0; b < payload_blocks; ++b) {
		payload_direct.push_back(static_cast<uint32_t>(b));
	}
	put_outer_inode(2, 0x416D, 64, 64, 1, {static_cast<uint32_t>(payload_blocks + 2)});
	put_outer_inode(3, 0x816D, payload.size(), payload.size(),
	                static_cast<uint32_t>(payload_blocks), payload_direct);

	// uroot dirents.
	const size_t dr = (payload_blocks + 2) * kBlock;
	const size_t name_len = std::strlen(kPayloadName);
	const size_t rec_len  = 16 + name_len;
	PutLE32(img, dr + 0x00, 3);
	PutLE32(img, dr + 0x04, 1);
	PutLE32(img, dr + 0x08, static_cast<uint32_t>(name_len));
	PutLE32(img, dr + 0x0C, static_cast<uint32_t>(rec_len));
	std::memcpy(img.data() + dr + 0x10, kPayloadName, name_len);

	if (encrypted) {
		// XTS key ladder, exactly as the outer reader derives it from EKPFS
		// and the per-image seed. The payload file is not "pfs_image.dat",
		// so every one of its blocks uses the flagged sector.
		uint8_t inner_key[32] = {};
		Common::PkgCrypto::HmacSha256(ekpfs, 32, reinterpret_cast<const uint8_t*>(kSeed), 16,
		                              inner_key);
		uint8_t message[20] = {1, 0, 0, 0}; // LE32(1) ‖ seed
		std::memcpy(message + 4, kSeed, 16);
		uint8_t enc_key[32] = {};
		Common::PkgCrypto::HmacSha256(inner_key, 32, message, sizeof(message), enc_key);
		const Common::PkgCrypto::AesXts xts(enc_key + 16, enc_key);

		for (size_t block = 0; block < total_blocks; ++block) {
			if (block == sb / kBlock) {
				continue; // the superblock stays plaintext
			}
			xts.Encrypt(img.data() + block * kBlock, img.data() + block * kBlock, kBlock,
			            kSigned | block);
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

	uint8_t idx_be[4] = {0, 0, 0, 1};
	uint8_t h_idx[32] = {};
	uint8_t h_cid[32] = {};
	Common::PkgCrypto::Sha3_256(idx_be, 4, h_idx);
	Common::PkgCrypto::Sha3_256(cid, 48, h_cid);

	uint8_t msg[96] = {};
	std::memcpy(msg + 0, h_idx, 32);
	std::memcpy(msg + 32, h_cid, 32);
	std::memcpy(msg + 64, passcode, 32);
	Common::PkgCrypto::Sha3_256(msg, 96, ekpfs);
}

// The finalized-image envelope: FIH header region, outer PFS image, embedded
// CNT container — identical in shape to an FPKG.
std::vector<uint8_t> BuildFfpfsc(bool encrypted, const std::vector<uint8_t>& payload) {
	uint8_t ekpfs[32] = {};
	DeriveEkpfs(kContentId, ekpfs);

	uint64_t superblock_offset = 0;
	const std::vector<uint8_t> outer = BuildOuterImage(ekpfs, &superblock_offset, encrypted, payload);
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

// The full assertion suite, run against every positive scenario.
void CheckArchive(const std::shared_ptr<Common::ArchiveReader>& reader) {
	// Archive root: the app0 directory (or the exFAT root for root trees).
	auto root = reader->Find("");
	Check(root.has_value() && !root->is_file, "archive root is not a directory");

	auto listing = reader->List("");
	Check(listing.size() == 2, "archive root listing must hold eboot.bin and sce_sys");
	bool has_eboot   = false;
	bool has_sce_sys = false;
	for (const auto& entry: listing) {
		has_eboot   = has_eboot || (entry.is_file && entry.name == "eboot.bin");
		has_sce_sys = has_sce_sys || (!entry.is_file && entry.name == "sce_sys");
	}
	Check(has_eboot && has_sce_sys, "archive root listing is wrong");

	// eboot.bin: full and windowed reads (multi-cluster FAT/contiguous chain).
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
	Check(reader->Read(param->id, 0, static_cast<uint32_t>(kParamJson.size()), json.data()) ==
	          kParamJson.size(),
	      "param.json read failed");
	Check(std::memcmp(json.data(), kParamJson.data(), kParamJson.size()) == 0,
	      "param.json content mismatch");

	const auto sce_sys = reader->List("sce_sys");
	Check(sce_sys.size() == 1 && sce_sys[0].is_file && sce_sys[0].name == "param.json",
	      "sce_sys listing is wrong");

	// Case-insensitive lookup, the convention of the package chain.
	const auto mixed = reader->Find("SCE_SYS/PARAM.JSON");
	Check(mixed.has_value() && mixed->is_file, "case-insensitive lookup failed");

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

	// Every scenario varies one layer of the chain; the assertions are shared.
	struct Scenario {
		const char* name;
		bool        encrypted;
		bool        tree_in_app0;
		bool        no_fat_chain;
		bool        partial_last_block;
		bool        packed_table;
		PfscLayout  layout;
		bool        expect_open;
	};
	for (const Scenario& scenario:
	     {Scenario {"encrypted", true, true, false, false, false, PfscLayout::Scene, true},
	      Scenario {"plain-partial", false, true, false, true, false, PfscLayout::Scene, true},
	      Scenario {"plain-nofatchain", false, false, true, false, true, PfscLayout::Scene, true},
	      Scenario {"plain-shifted", false, true, false, false, false, PfscLayout::Shifted, true},
	      Scenario {"no-pfsc", false, true, false, false, false, PfscLayout::Scene, false}}) {
		g_scenario = scenario.name;

		std::vector<uint8_t> payload;
		if (scenario.expect_open) {
			const std::vector<uint8_t> exfat =
			    BuildExfat(scenario.tree_in_app0, scenario.no_fat_chain);
			payload = BuildPfsc(exfat, scenario.layout, scenario.partial_last_block,
			                    scenario.packed_table);
		} else {
			// A uroot file that does not start with the PFSC magic.
			payload = std::vector<uint8_t>(0x20000, 0x5A);
		}

		const auto pkg_path = dir / "pkgFfpfscSmokeTest.pkg.ffpfsc";
		{
			const std::vector<uint8_t> pkg = BuildFfpfsc(scenario.encrypted, payload);
			// path::c_str() is wchar_t* on Windows; string() is the portable spelling.
			std::FILE*                 f   = std::fopen(pkg_path.string().c_str(), "wb");
			Check(f != nullptr, "cannot create the synthetic package");
			const size_t wrote = std::fwrite(pkg.data(), 1, pkg.size(), f);
			std::fclose(f);
			Check(wrote == pkg.size(), "short write of the synthetic package");
		}

		auto reader = Common::PkgFfpfscReader::OpenFfpfscArchive(pkg_path);
		if (scenario.expect_open) {
			Check(reader != nullptr, "OpenFfpfscArchive failed on the synthetic package");
			CheckArchive(reader);
			std::printf("pkgFfpfscSmokeTests: %s passed\n", scenario.name);
		} else {
			Check(reader == nullptr, "a package without a PFSC payload must not open");
			std::printf("pkgFfpfscSmokeTests: %s rejected as expected\n", scenario.name);
		}

		std::filesystem::remove(pkg_path, ec);
	}

	std::printf("pkgFfpfscSmokeTests: all cases passed\n");
	return 0;
}
