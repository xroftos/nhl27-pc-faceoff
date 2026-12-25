// Reader for the PS5 outer PFS envelope of an FPKG. See pkgOuterPfs.h.

#include "common/pkgOuterPfs.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace Common::PkgOuterPfs {

namespace {

constexpr int64_t kSuperMagic = 20130315;

constexpr size_t kS32InodeSize = 0x2C8;
constexpr size_t kBlockSig32Stride = 36;     // 32-byte sig + i32 block index
constexpr size_t kBlockSig32BlockOffset = 32;
constexpr size_t kS32DirectOffset  = 0x64;    // 12 x BlockSig32
constexpr size_t kS32IndirectOffset = 0x214;  // 5 x BlockSig32

// The superblock inode-sig is an S64 inode (0x310 bytes): 12 direct BlockSig64
// entries at +0x68 then 5 indirect entries at +0x248, each a 32-byte signature
// followed by the i64 block index at +32.
constexpr size_t kS64InodeSigOffset      = 0x50;
constexpr size_t kS64InodeSigSize       = 0x310;
constexpr size_t kS64DirectOffset       = 0x68;
constexpr size_t kS64IndirectOffset     = 0x248;
constexpr size_t kBlockSig64Stride       = 40;
constexpr size_t kBlockSig64BlockOffset  = 32;

constexpr size_t kSuperSeedOffset = 0x370;
constexpr size_t kTreeEntriesPerBlock = kOuterBlockSize / kBlockSig32Stride; // 1820

constexpr uint64_t kSignedSectorFlag = 0x800000000000ULL;

constexpr char kPlainNoAuthSeed[17] = "PPRPLAIN-NOAUTH!";

uint16_t LoadLE16(const uint8_t* p) {
	return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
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

bool IEquals(std::string_view a, std::string_view b) {
	return a.size() == b.size() &&
	       std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
		       return std::tolower(static_cast<unsigned char>(x)) ==
		              std::tolower(static_cast<unsigned char>(y));
	       });
}

} // namespace

std::unique_ptr<OuterPfs> OuterPfs::Open(const std::filesystem::path& path, uint64_t pfs_offset,
                                         uint64_t pfs_size, const uint8_t ekpfs[32],
                                         uint64_t superblock_hint, std::string* error) {
	auto outer = std::unique_ptr<OuterPfs>(new OuterPfs());

	outer->m_file = std::make_unique<File>();
	if (!outer->m_file->Open(path, File::Mode::Read)) {
		if (error != nullptr) *error = "cannot open package file";
		return nullptr;
	}

	const uint64_t file_size = outer->m_file->Size();
	if (pfs_offset >= file_size || pfs_size < kOuterBlockSize ||
	    pfs_offset > file_size - pfs_size) {
		if (error != nullptr) *error = "PFS region is outside the package file";
		return nullptr;
	}
	outer->m_pfs_offset = pfs_offset;
	outer->m_pfs_size   = pfs_size;
	outer->m_block_count = static_cast<int>(pfs_size / kOuterBlockSize);
	if (outer->m_block_count < 2) {
		if (error != nullptr) *error = "PFS region is too small";
		return nullptr;
	}

	// Locate the plaintext superblock: version u64 == 2 at block+0x00 and
	// magic 20130315 (LE i64) at block+0x08. ReadRawBlock reads whole 64 KiB
	// blocks, so the probe buffer is a full block.
	std::vector<uint8_t> probe(kOuterBlockSize);
	const int hint_index = superblock_hint >= pfs_offset + kOuterBlockSize &&
	                               (superblock_hint - pfs_offset) % kOuterBlockSize == 0
	                           ? static_cast<int>((superblock_hint - pfs_offset) / kOuterBlockSize)
	                           : -1;
	if (hint_index >= 0 && hint_index < outer->m_block_count) {
		if (outer->ReadRawBlock(hint_index, probe.data()) && LoadLE64(probe.data()) == 2 &&
		    LoadLE64(probe.data() + 8) == kSuperMagic) {
			outer->m_super_index = hint_index;
		}
	}
	if (outer->m_super_index < 0) {
		// The data-first layout keeps the superblock right before the inode
		// table, near the image end, so scan backwards from there.
		for (int i = outer->m_block_count - 1; i >= 0; --i) {
			if (outer->ReadRawBlock(i, probe.data()) && LoadLE64(probe.data()) == 2 &&
			    LoadLE64(probe.data() + 8) == kSuperMagic) {
				outer->m_super_index = i;
				break;
			}
		}
	}
	if (outer->m_super_index < 0) {
		if (error != nullptr) *error = "no plaintext PFS superblock found in the outer image";
		return nullptr;
	}

	outer->m_superblock.resize(kOuterBlockSize);
	if (!outer->ReadRawBlock(outer->m_super_index, outer->m_superblock.data())) {
		if (error != nullptr) *error = "cannot read the PFS superblock";
		return nullptr;
	}
	const uint8_t* super = outer->m_superblock.data();

	uint8_t seed[16] = {};
	std::memcpy(seed, super + kSuperSeedOffset, sizeof(seed));
	outer->m_plain = std::memcmp(seed, kPlainNoAuthSeed, sizeof(seed)) == 0;

	if (!outer->m_plain) {
		// XTS key ladder: inner = HMAC(EKPFS, seed); encKey = HMAC(inner,
		// LE32(1) ‖ seed); tweakKey = encKey[0:16], dataKey = encKey[16:32].
		uint8_t inner[32] = {};
		PkgCrypto::HmacSha256(ekpfs, 32, seed, sizeof(seed), inner);

		uint8_t message[20] = {};
		message[0] = 1; // LE32(1)
		std::memcpy(message + 4, seed, sizeof(seed));
		uint8_t enc_key[32] = {};
		PkgCrypto::HmacSha256(inner, sizeof(inner), message, sizeof(message), enc_key);

		outer->m_xts = std::make_unique<PkgCrypto::AesXts>(enc_key + 16, enc_key);
	}

	if (!outer->ParseInodeTable(error)) {
		return nullptr;
	}
	return outer;
}

bool OuterPfs::ReadRawBlock(int index, void* data) {
	if (index < 0 || index >= m_block_count) {
		return false;
	}
	if (!m_file->Seek(m_pfs_offset + static_cast<uint64_t>(index) * kOuterBlockSize)) {
		return false;
	}
	uint32_t read = 0;
	m_file->Read(data, kOuterBlockSize, &read);
	return read == kOuterBlockSize;
}

bool OuterPfs::ReadBlock(int index, bool signed_sector, void* data) {
	if (index == m_super_index) {
		return ReadRawBlock(index, data); // plaintext
	}

	{
		std::lock_guard lock(m_mutex);
		if (m_cache_index == index && m_cache_signed == signed_sector) {
			std::memcpy(data, m_cache_block.data(), kOuterBlockSize);
			return true;
		}
	}

	if (m_plain) {
		return ReadRawBlock(index, data);
	}

	std::vector<uint8_t> cipher(kOuterBlockSize);
	if (!ReadRawBlock(index, cipher.data())) {
		return false;
	}
	const uint64_t sector = signed_sector
	                           ? (static_cast<uint64_t>(index) | kSignedSectorFlag)
	                           : static_cast<uint64_t>(index);
	m_xts->Decrypt(cipher.data(), static_cast<uint8_t*>(data), kOuterBlockSize, sector);

	{
		std::lock_guard lock(m_mutex);
		m_cache_index  = index;
		m_cache_signed = signed_sector;
		m_cache_block.assign(static_cast<uint8_t*>(data),
		                     static_cast<uint8_t*>(data) + kOuterBlockSize);
	}
	return true;
}

bool OuterPfs::ParseInodeTable(std::string* error) {
	const uint8_t* super = m_superblock.data();
	const uint8_t* sig  = super + kS64InodeSigOffset; // S64 inode-sig, 0x310 bytes

	// Indirect roots of the inode-sig tree: 5 BlockSig64 entries; the inode
	// table starts after the superblock plus the used (nonzero) indirect blocks.
	int indirect_count = 0;
	for (int i = 0; i < 5; ++i) {
		const uint64_t root = LoadLE64(
		    sig + kS64IndirectOffset + i * kBlockSig64Stride + kBlockSig64BlockOffset);
		if (root > 0) {
			++indirect_count;
		}
	}

	const int64_t dinode_count = static_cast<int64_t>(LoadLE64(super + 0x30));
	const int64_t dinode_block_count = static_cast<int64_t>(LoadLE64(super + 0x40));
	if (dinode_count < 3 || dinode_count > 0x1000000 || dinode_block_count < 1 ||
	    dinode_block_count > m_block_count || dinode_block_count > 0x10000) {
		if (error != nullptr) {
			*error = "outer PFS superblock declares an implausible inode table";
		}
		return false;
	}

	// Primary: the table follows the superblock and the inode-sig indirect
	// blocks. Fallback: db[0] of the inode-sig names the first table block.
	const int arithmetic_start = m_super_index + 1 + indirect_count;
	int       db0_start = static_cast<int>(LoadLE64(
	    sig + kS64DirectOffset + kBlockSig64BlockOffset));

	std::vector<int> candidates;
	candidates.push_back(arithmetic_start);
	if (db0_start > 0 && db0_start < m_block_count && db0_start != arithmetic_start) {
		candidates.push_back(db0_start);
	}

	std::vector<uint8_t> table;
	for (int start: candidates) {
		if (start < 0 || start + dinode_block_count > m_block_count) {
			continue;
		}
		table.assign(static_cast<size_t>(dinode_block_count) * kOuterBlockSize, 0);
		bool ok = true;
		for (int64_t b = 0; b < dinode_block_count; ++b) {
			if (!ReadBlock(start + static_cast<int>(b), true,
			               table.data() + static_cast<size_t>(b) * kOuterBlockSize)) {
				ok = false;
				break;
			}
		}
		if (!ok) {
			continue;
		}

		m_inodes.resize(static_cast<size_t>(dinode_count));
		for (int64_t i = 0; i < dinode_count; ++i) {
			const uint8_t* raw = table.data() + static_cast<size_t>(i) * kS32InodeSize;
			S32Inode& inode = m_inodes[static_cast<size_t>(i)];
			inode.mode        = LoadLE16(raw);
			inode.flags       = LoadLE32(raw + 4);
			inode.size        = static_cast<int64_t>(LoadLE64(raw + 8));
			inode.size_compressed = static_cast<int64_t>(LoadLE64(raw + 0x10));
			inode.blocks      = LoadLE32(raw + 0x60);
			for (int j = 0; j < 12; ++j) {
				inode.direct[j] = static_cast<int32_t>(LoadLE32(
				    raw + kS32DirectOffset + j * kBlockSig32Stride + kBlockSig32BlockOffset));
			}
			for (int j = 0; j < 5; ++j) {
				inode.indirect[j] = static_cast<int32_t>(LoadLE32(
				    raw + kS32IndirectOffset + j * kBlockSig32Stride + kBlockSig32BlockOffset));
			}
		}

		// uroot (inode 2) is the root directory. A wrong passcode decrypts the
		// signed inode table to garbage, which almost always shows here first.
		if (dinode_count <= 2) {
			continue;
		}
		const S32Inode& uroot = m_inodes[2];
		if ((uroot.mode & 0xF000) != 0x4000 || uroot.size <= 0 ||
		    static_cast<uint64_t>(uroot.size) >
		        static_cast<uint64_t>(m_block_count) * kOuterBlockSize ||
		    uroot.blocks == 0 || uroot.blocks > static_cast<uint32_t>(m_block_count)) {
			continue;
		}

		// Read the uroot dirent stream and enumerate the files.
		std::vector<int32_t> blocks;
		std::string resolve_error;
		if (!ResolveBlocks(uroot, &blocks, &resolve_error)) {
			continue;
		}

		std::vector<uint8_t> dirents(static_cast<size_t>(
		    std::min<uint64_t>(static_cast<uint64_t>(uroot.size),
		                       static_cast<uint64_t>(blocks.size()) * kOuterBlockSize)));
		uint64_t written = 0;
		std::vector<uint8_t> block_scratch(kOuterBlockSize);
		for (int32_t block_index: blocks) {
			if (written >= dirents.size()) {
				break;
			}
			if (!ReadBlock(block_index, true, block_scratch.data())) {
				ok = false;
				break;
			}
			const size_t take = static_cast<size_t>(
			    std::min<uint64_t>(kOuterBlockSize, dirents.size() - written));
			std::memcpy(dirents.data() + written, block_scratch.data(), take);
			written += take;
		}
		if (!ok) {
			continue;
		}

		m_files.clear();
		bool valid = true;
		size_t pos = 0;
		while (pos + 16 <= dirents.size()) {
			const uint8_t* de = dirents.data() + pos;
			const uint32_t child  = LoadLE32(de);
			/*const uint32_t type = */ LoadLE32(de + 4);
			const uint32_t name_len = LoadLE32(de + 8);
			const uint32_t rec_len  = LoadLE32(de + 12);
			if (rec_len == 0) {
				break; // zero padding
			}
			if (rec_len < 16 || rec_len > dirents.size() - pos ||
			    name_len > rec_len - 16 || child >= m_inodes.size()) {
				valid = false;
				break;
			}
			std::string name(reinterpret_cast<const char*>(de + 16), name_len);
			pos += rec_len;
			if (name == "." || name == "..") {
				continue;
			}
			const S32Inode& inode = m_inodes[child];
			OuterFile file;
			file.name            = std::move(name);
			file.size            = inode.size > 0 ? static_cast<uint64_t>(inode.size) : 0;
			file.size_compressed = inode.size_compressed > 0
		                               ? static_cast<uint64_t>(inode.size_compressed)
		                               : 0;
			file.signed_sector  = !IEquals(file.name, "pfs_image.dat");
			if (!ResolveBlocks(inode, &file.block_indexes, nullptr)) {
				valid = false;
				break;
			}
			m_files.push_back(std::move(file));
		}
		if (!valid || m_files.empty()) {
			m_files.clear();
			continue;
		}
		return true;
	}

	if (error != nullptr) {
		*error = "the outer PFS inode table did not yield a valid uroot directory "
		         "(wrong passcode, unsupported layout, or corrupt package)";
	}
	return false;
}

bool OuterPfs::ResolveBlocks(const S32Inode& inode, std::vector<int32_t>* out,
                              std::string* error) {
	if (inode.blocks > static_cast<uint32_t>(m_block_count)) {
		if (error != nullptr) {
			*error = "outer inode declares more blocks than the image has";
		}
		return false;
	}
	const size_t blocks = inode.blocks;
	out->clear();
	out->reserve(blocks);

	for (int i = 0; i < 12 && out->size() < blocks; ++i) {
		if (inode.direct[i] < 0 || inode.direct[i] >= m_block_count) {
			if (error != nullptr) *error = "outer inode direct block out of range";
			return false;
		}
		out->push_back(inode.direct[i]);
	}
	for (int level = 0; level < 5 && out->size() < blocks; ++level) {
		if (inode.indirect[level] <= 0) {
			continue;
		}
		if (!CollectIndirectTree(inode.indirect[level], level + 1, blocks, out, error)) {
			return false;
		}
	}
	if (out->size() < blocks) {
		if (error != nullptr) *error = "outer inode indirect tree is incomplete";
		return false;
	}
	return true;
}

bool OuterPfs::CollectIndirectTree(int32_t root, int depth, size_t max_entries,
                                   std::vector<int32_t>* out, std::string* error) {
	if (depth < 1 || depth > 5) {
		if (error != nullptr) *error = "outer indirect tree depth out of range";
		return false;
	}
	if (root < 0 || root >= m_block_count) {
		if (error != nullptr) *error = "outer indirect block out of range";
		return false;
	}
	if (out->size() >= max_entries) {
		return true;
	}

	std::vector<uint8_t> block(kOuterBlockSize);
	if (!ReadBlock(root, true, block.data())) {
		if (error != nullptr) *error = "cannot read outer indirect block";
		return false;
	}

	for (size_t i = 0; i < kTreeEntriesPerBlock && out->size() < max_entries; ++i) {
		const int32_t child = static_cast<int32_t>(
		    LoadLE32(block.data() + i * kBlockSig32Stride + kBlockSig32BlockOffset));
		if (depth == 1) {
			if (child < 0 || child >= m_block_count) {
				if (error != nullptr) *error = "outer indirect leaf block out of range";
				return false;
			}
			out->push_back(child);
		} else if (child > 0) {
			if (!CollectIndirectTree(child, depth - 1, max_entries, out, error)) {
				return false;
			}
		} else {
			if (error != nullptr) *error = "outer indirect block entry has no child";
			return false;
		}
	}
	return true;
}

const OuterFile* OuterPfs::FindFile(std::string_view name) const {
	for (const auto& file: m_files) {
		if (IEquals(file.name, name)) {
			return &file;
		}
	}
	return nullptr;
}

uint64_t OuterPfs::ReadFile(const OuterFile& file, uint64_t offset, uint32_t size, void* data) {
	if (file.block_indexes.empty() || offset >= file.size || size == 0) {
		return 0;
	}
	const uint64_t wanted = std::min<uint64_t>(size, file.size - offset);

	auto*    out    = static_cast<uint8_t*>(data);
	uint64_t copied = 0;
	size_t   block_no = static_cast<size_t>(offset / kOuterBlockSize);

	std::vector<uint8_t> block(kOuterBlockSize);
	while (copied < wanted && block_no < file.block_indexes.size()) {
		if (!ReadBlock(file.block_indexes[block_no], file.signed_sector, block.data())) {
			return copied;
		}
		const size_t in_block = static_cast<size_t>(
			block_no == static_cast<size_t>(offset / kOuterBlockSize) ? offset % kOuterBlockSize : 0);
		const size_t take = static_cast<size_t>(
			std::min<uint64_t>(kOuterBlockSize - in_block, wanted - copied));
		std::memcpy(out + copied, block.data() + in_block, take);
		copied += take;
		++block_no;
	}
	return copied;
}

} // namespace Common::PkgOuterPfs
