// Reader for the PS5 inner PFSv2 filesystem. See pkgPfsReader.h.

#include "common/pkgPfsReader.h"

#include <algorithm>
#include <cstring>

namespace Common::PkgPfsReader {

namespace {

constexpr uint64_t kSuperMagic0 = 2;
constexpr uint64_t kSuperMagic1 = 20130315;
constexpr uint32_t kBlockSize   = 0x10000;

constexpr size_t kInodeSize       = 0xA8;
constexpr size_t kInodesPerBlock  = kBlockSize / kInodeSize; // 390; the block tail is unused

// Inode mode families: the high mode nibble selects the type. 0x416D/0x4168 are
// directories, 0x816D/0x8168 are regular files (the low bits differ per subtree).
constexpr uint16_t kModeTypeMask = 0xF000;
constexpr uint16_t kModeTypeDir  = 0x4000;
constexpr uint16_t kModeTypeFile = 0x8000;

constexpr size_t  kDirentHeaderSize = 16;
constexpr int32_t kDirentTypeDir   = 3;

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

} // namespace

InnerPfsReader::InnerPfsReader(std::unique_ptr<MountSource> source)
    : m_source(std::move(source)) {}

std::unique_ptr<InnerPfsReader> InnerPfsReader::Open(std::unique_ptr<MountSource> source) {
	if (source == nullptr) {
		return nullptr;
	}
	auto reader = std::unique_ptr<InnerPfsReader>(new InnerPfsReader(std::move(source)));
	if (!reader->Init()) {
		return nullptr;
	}
	return reader;
}

bool InnerPfsReader::Init() {
	m_mount_size = m_source->Size();
	if (m_mount_size < kBlockSize) {
		return false;
	}

	const auto super = FindSuperblock();
	if (!super) {
		return false;
	}
	m_super = *super;

	// Inode count i64@0x30 of the superblock.
	uint8_t header[0x38] = {};
	if (m_source->Read(m_super, sizeof(header), header) != sizeof(header)) {
		return false;
	}
	const int64_t inode_count = static_cast<int64_t>(LoadLE64(header + 0x30));
	if (inode_count < 1 || inode_count > 0x10000000) {
		return false; // implausible: protects against a wrong-key garbage superblock
	}
	m_inode_count = static_cast<uint32_t>(inode_count);

	// The inode table must fit inside the mount.
	const uint64_t inode_blocks = (static_cast<uint64_t>(m_inode_count) + kInodesPerBlock - 1) /
	                               kInodesPerBlock;
	const uint64_t table_start = m_super + kBlockSize;
	if (inode_blocks > (m_mount_size - table_start) / kBlockSize) {
		return false;
	}

	m_inodes.resize(m_inode_count);
	for (uint32_t i = 0; i < m_inode_count; ++i) {
		if (!ReadInode(i, &m_inodes[i])) {
			return false;
		}
	}

	// The root must be a directory.
	if (!m_inodes[0].IsDirectory()) {
		return false;
	}

	// Handle community generators that truncated the 64-bit inode data offsets
	// to 32 bits once the metadata region moved past 4 GiB (known generator
	// bug): directory contents always live in the metadata region that follows
	// the inode table, so a directory offset below that region has lost its
	// high dword. Reconstruct it so listing works; file payloads with truncated
	// offsets stay invalid and their reads fail.
	const uint64_t metadata_start = table_start + inode_blocks * kBlockSize;
	if (metadata_start > 0xFFFFFFFFULL) {
		const uint64_t high = metadata_start & 0xFFFFFFFF00000000ULL;
		for (auto& inode: m_inodes) {
			if (!inode.IsDirectory() || inode.size <= 0) {
				continue;
			}
			if (inode.data_offset < metadata_start) {
				const uint64_t fixed = high | (inode.data_offset & 0xFFFFFFFFULL);
				if (fixed >= metadata_start && fixed < m_mount_size) {
					inode.data_offset = fixed;
				}
			}
		}
	}

	// Validate the root directory contents once so a garbage inode table fails
	// here with a clear cause instead of on every lookup.
	Directory root;
	return LoadDirectory(0, &root);
}

std::optional<uint64_t> InnerPfsReader::FindSuperblock() const {
	// The superblock lives at a 64 KiB boundary. Data-first images place it
	// after the payload (near the mount end); older layouts place it first.
	// Alternate a forward and a backward scan so both are found after only
	// min(offset, size - offset) probes on multi-gigabyte mounts.
	const uint64_t size = m_mount_size;
	uint8_t        probe[0x28] = {};
	for (uint64_t i = 0;; ++i) {
		bool any = false;

		const uint64_t forward = i * kBlockSize;
		if (forward + kBlockSize <= size) {
			any = true;
			if (m_source->Read(forward, sizeof(probe), probe) == sizeof(probe) &&
			    LoadLE64(probe) == kSuperMagic0 && LoadLE64(probe + 8) == kSuperMagic1 &&
			    LoadLE32(probe + 0x20) == kBlockSize) {
				return forward;
			}
		}

		if (size >= kBlockSize) {
			const uint64_t last = size - kBlockSize;
			if (i * kBlockSize <= last) {
				any = true;
				const uint64_t backward = last - i * kBlockSize;
				if (backward != forward &&
				    m_source->Read(backward, sizeof(probe), probe) == sizeof(probe) &&
				    LoadLE64(probe) == kSuperMagic0 && LoadLE64(probe + 8) == kSuperMagic1 &&
				    LoadLE32(probe + 0x20) == kBlockSize) {
					return backward;
				}
			}
		}

		if (!any) {
			return {};
		}
	}
}

bool InnerPfsReader::ReadInode(uint32_t index, Inode* out) const {
	const uint64_t block  = index / kInodesPerBlock;
	const uint64_t slot   = index % kInodesPerBlock;
	const uint64_t offset = m_super + kBlockSize + block * kBlockSize + slot * kInodeSize;

	uint8_t raw[kInodeSize] = {};
	if (m_source->Read(offset, sizeof(raw), raw) != sizeof(raw)) {
		return false;
	}

	out->mode        = LoadLE16(raw);
	out->size        = static_cast<int64_t>(LoadLE64(raw + 0x08));
	out->data_offset = LoadLE64(raw + 0x60);
	return true;
}

bool InnerPfsReader::ReadRange(uint64_t offset, uint64_t size, void* data) const {
	if (size == 0) {
		return true;
	}
	if (offset + size > m_mount_size) {
		return false;
	}
	auto*    out  = static_cast<uint8_t*>(data);
	uint64_t done = 0;
	while (done < size) {
		const uint32_t chunk = static_cast<uint32_t>(std::min<uint64_t>(0x100000, size - done));
		const uint64_t got   = m_source->Read(offset + done, chunk, out + done);
		if (got == 0) {
			return false;
		}
		done += got;
	}
	return true;
}

bool InnerPfsReader::LoadDirectory(uint32_t inode, Directory* out) const {
	if (inode >= m_inode_count || !m_inodes[inode].IsDirectory()) {
		return false;
	}
	const Inode& dir = m_inodes[inode];
	if (dir.size <= 0 || static_cast<uint64_t>(dir.size) > 0x10000000) {
		return false; // a directory listing larger than 256 MiB is not plausible
	}
	const uint64_t size = static_cast<uint64_t>(dir.size);

	std::vector<uint8_t> data(static_cast<size_t>(size));
	if (!ReadRange(dir.data_offset, size, data.data())) {
		return false;
	}

	out->entries.clear();
	out->inodes.clear();
	size_t pos = 0;
	while (pos + kDirentHeaderSize <= data.size()) {
		const uint8_t* de        = data.data() + pos;
		const uint32_t child    = LoadLE32(de);
		const int32_t  type      = static_cast<int32_t>(LoadLE32(de + 4));
		const int32_t  name_len  = static_cast<int32_t>(LoadLE32(de + 8));
		const int32_t  rec_len   = static_cast<int32_t>(LoadLE32(de + 12));
		if (rec_len == 0) {
			break; // the writer zero-pads each 64 KiB directory block
		}
		if (rec_len < static_cast<int32_t>(kDirentHeaderSize) ||
		    rec_len > static_cast<int32_t>(data.size() - pos) ||
		    name_len < 1 || name_len > rec_len - static_cast<int32_t>(kDirentHeaderSize) ||
		    child >= m_inode_count) {
			return false;
		}
		std::string name(reinterpret_cast<const char*>(de + kDirentHeaderSize),
		                 static_cast<size_t>(name_len));
		pos += static_cast<size_t>(rec_len);
		if (name == "." || name == "..") {
			continue;
		}
		if (name.find('/') != std::string::npos) {
			return false;
		}
		const bool is_dir = (type == kDirentTypeDir);
		if (is_dir != m_inodes[child].IsDirectory()) {
			return false; // the dirent type disagrees with the inode
		}
		out->entries.push_back({std::move(name), !is_dir});
		out->inodes.push_back(child);
	}
	return true;
}

const InnerPfsReader::Directory* InnerPfsReader::DirectoryListing(std::string_view member,
                                                                  uint32_t* dir_inode) const {
	// Walk the path components from the root, caching each directory listing
	// under its canonical path. The returned listing is that of `member`
	// itself (the empty path is the mount root); nullptr when any component
	// is missing or is not a directory.
	std::lock_guard lock(m_mutex);

	uint32_t    current = 0;
	std::string key;      // canonical path of `current`
	const Directory* listing = nullptr;

	auto ensure = [this](uint32_t inode, const std::string& k) -> const Directory* {
		auto it = m_cache.find(k);
		if (it == m_cache.end()) {
			Directory dir;
			if (!LoadDirectory(inode, &dir)) {
				return nullptr;
			}
			// unordered_map keeps element pointers stable across rehashes.
			it = m_cache.emplace(k, std::move(dir)).first;
		}
		return &it->second;
	};

	listing = ensure(current, key);
	if (listing == nullptr) {
		return nullptr;
	}

	size_t pos = 0;
	while (pos < member.size()) {
		const size_t end = member.find('/', pos);
		const std::string_view component =
		    member.substr(pos, end == std::string_view::npos ? member.size() - pos : end - pos);
		pos = (end == std::string_view::npos) ? member.size() : end + 1;
		if (component.empty()) {
			continue; // collapse duplicate separators
		}

		int64_t child = -1;
		for (size_t i = 0; i < listing->entries.size(); ++i) {
			if (listing->entries[i].name == component) {
				child = listing->inodes[i];
				break;
			}
		}
		if (child < 0) {
			return nullptr;
		}
		current = static_cast<uint32_t>(child);
		key     = key.empty() ? std::string(component) : key + "/" + std::string(component);
		listing = ensure(current, key);
		if (listing == nullptr) {
			return nullptr;
		}
	}

	*dir_inode = current;
	return listing;
}

std::optional<InnerPfsReader::Entry> InnerPfsReader::Find(std::string_view member) const {
	// Empty path = the mount root.
	if (member.empty()) {
		return Entry {0, static_cast<uint64_t>(m_inodes[0].size), false};
	}

	const size_t slash = member.rfind('/');
	const std::string_view parent_view =
	    member.substr(0, slash == std::string_view::npos ? 0 : slash);
	const std::string_view last =
	    member.substr(slash == std::string_view::npos ? 0 : slash + 1);

	// A trailing separator addresses the directory itself.
	if (last.empty()) {
		uint32_t inode = 0;
		if (DirectoryListing(parent_view, &inode) == nullptr) {
			return {};
		}
		return Entry {inode, static_cast<uint64_t>(m_inodes[inode].size), false};
	}

	uint32_t parent_inode = 0;
	const Directory* parent = DirectoryListing(parent_view, &parent_inode);
	if (parent == nullptr) {
		return {};
	}
	for (size_t i = 0; i < parent->entries.size(); ++i) {
		if (parent->entries[i].name == last) {
			return Entry {parent->inodes[i], static_cast<uint64_t>(m_inodes[parent->inodes[i]].size),
			              parent->entries[i].is_file};
		}
	}
	return {};
}

std::vector<File::DirEntry> InnerPfsReader::List(std::string_view member) const {
	uint32_t inode = 0;
	const Directory* dir = DirectoryListing(member, &inode);
	if (dir == nullptr) {
		return {};
	}
	return dir->entries;
}

uint64_t InnerPfsReader::Read(uint64_t id, uint64_t offset, uint32_t size, void* data) const {
	if (id >= m_inode_count || !m_inodes[static_cast<size_t>(id)].IsFile()) {
		return 0;
	}
	const Inode&   inode    = m_inodes[static_cast<size_t>(id)];
	const uint64_t file_size = static_cast<uint64_t>(inode.size);
	if (file_size > m_mount_size || inode.data_offset > m_mount_size - file_size) {
		return 0; // out-of-range payload (corrupt or truncated by its generator)
	}
	if (offset >= file_size || size == 0) {
		return 0;
	}
	const uint64_t wanted = std::min<uint64_t>(size, file_size - offset);
	if (!ReadRange(inode.data_offset + offset, wanted, data)) {
		return 0;
	}
	return wanted;
}

} // namespace Common::PkgPfsReader
