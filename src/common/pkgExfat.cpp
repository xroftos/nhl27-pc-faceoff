// Reader for the exFAT volume image of an FFPFSC package. See pkgExfat.h.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). Clean-room implementation
// from the public Microsoft exFAT specification; no external exFAT code was
// referenced.

#include "common/pkgExfat.h"

#include <cctype>
#include <cstring>

namespace Common::PkgExfat {

namespace {

constexpr size_t  kSectorSize      = 512;
constexpr size_t  kDirentSize      = 32;
constexpr uint8_t kEndOfDirectory  = 0x00;
constexpr uint8_t kFlagInUse       = 0x80;

constexpr uint8_t kEntryBitmap     = 0x83;
constexpr uint8_t kEntryLabel      = 0x81;
constexpr uint8_t kEntryUpcase     = 0x82;
constexpr uint8_t kEntryFile      = 0x85;
constexpr uint8_t kEntryStream     = 0xC0;
constexpr uint8_t kEntryName      = 0xC1;

constexpr uint16_t kAttributeDirectory = 0x10;
constexpr uint8_t  kFlagNoFatChain      = 0x02;

constexpr uint32_t kFatEocMin = 0xFFFFFFF8u; // >= this value ends a chain

// A directory's dirent area is bounded well below this; a loop guard only.
constexpr uint64_t kMaxDirectoryBytes = 16 * 1024 * 1024;
constexpr uint32_t kMaxSecondaryCount = 18;   // 1 stream + 17 name entries

uint16_t LoadLE16(const uint8_t* p) {
	return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
	                             (static_cast<uint16_t>(p[1]) << 8));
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

bool IsValidCluster(uint32_t cluster, uint32_t cluster_count) {
	return cluster >= 2 && cluster < cluster_count + 2;
}

// ASCII case-insensitive equality, the convention of the package chain.
bool NameEquals(std::string_view a, std::string_view b) {
	if (a.size() != b.size()) {
		return false;
	}
	for (size_t i = 0; i < a.size(); ++i) {
		const auto x = static_cast<unsigned char>(a[i]);
		const auto y = static_cast<unsigned char>(b[i]);
		if (std::tolower(x) != std::tolower(y)) {
			return false;
		}
	}
	return true;
}

// Appends UTF-16LE code units to a UTF-8 string (one code unit per char;
// surrogate pairs consume two units).
void Utf16ToUtf8(const uint16_t* chars, size_t count, std::string* out) {
	for (size_t i = 0; i < count; ++i) {
		uint32_t cp = chars[i];
		if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < count) {
			const uint32_t lo = chars[i + 1];
			if (lo >= 0xDC00 && lo <= 0xDFFF) {
				cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
				++i;
			}
		}
		if (cp < 0x80) {
			out->push_back(static_cast<char>(cp));
		} else if (cp < 0x800) {
			out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
			out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		} else if (cp < 0x10000) {
			out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
			out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		} else {
			out->push_back(static_cast<char>(0xF0 | (cp >> 18)));
			out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
			out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
	}
}

} // namespace

ExfatReader::ExfatReader(std::unique_ptr<PkgPfsReader::MountSource> source)
    : m_source(std::move(source)) {}

bool ExfatReader::ReadVolumeBytes(uint64_t offset, uint32_t size, void* data) const {
	if (size == 0) {
		return true;
	}
	if (offset + size > m_volume_bytes) {
		return false;
	}
	return m_source->Read(offset, size, data) == size;
}

bool ExfatReader::ReadCluster(uint32_t cluster, void* data) const {
	if (!IsValidCluster(cluster, m_cluster_count)) {
		return false;
	}
	const uint64_t at = m_heap_offset + static_cast<uint64_t>(cluster - 2) * m_cluster_size;
	return ReadVolumeBytes(at, m_cluster_size, data);
}

uint32_t ExfatReader::FatEntry(uint32_t cluster) const {
	uint8_t entry[4] = {};
	if (!ReadVolumeBytes(m_fat_offset + static_cast<uint64_t>(cluster) * 4, 4, entry)) {
		return kFatEocMin;
	}
	return LoadLE32(entry);
}

bool ExfatReader::Init() {
	std::vector<uint8_t> boot(kSectorSize, 0);
	if (m_source->Size() < kSectorSize || m_source->Read(0, kSectorSize, boot.data()) != kSectorSize) {
		return false;
	}

	// Boot sector identity.
	if (boot[0] != 0xEB || boot[1] != 0x76 || boot[2] != 0x90) {
		return false;
	}
	if (std::memcmp(boot.data() + 3, "EXFAT   ", 8) != 0) {
		return false;
	}
	if (boot[0x1FE] != 0x55 || boot[0x1FF] != 0xAA) {
		return false;
	}

	const uint64_t volume_length = LoadLE64(boot.data() + 0x48); // in sectors
	const uint64_t fat_offset    = LoadLE32(boot.data() + 0x50); // in sectors
	const uint64_t fat_length    = LoadLE32(boot.data() + 0x54); // in sectors
	const uint64_t heap_offset   = LoadLE32(boot.data() + 0x58); // in sectors
	const uint64_t cluster_count = LoadLE32(boot.data() + 0x5C);
	const uint64_t root_cluster  = LoadLE32(boot.data() + 0x60);
	const uint32_t sector_shift  = boot[0x6C];
	const uint32_t cluster_shift = boot[0x6D];

	if (sector_shift < 9 || sector_shift > 12) {
		return false;
	}
	if (cluster_shift > 25 - sector_shift) {
		return false;
	}
	m_sector_size  = 1u << sector_shift;
	m_cluster_size = m_sector_size << cluster_shift;

	m_volume_bytes = volume_length * m_sector_size;
	const uint64_t source_bytes = m_source->Size();
	if (m_volume_bytes == 0 || m_volume_bytes > source_bytes) {
		m_volume_bytes = source_bytes;
	}
	if (m_volume_bytes < 2 * kSectorSize) {
		return false;
	}

	m_fat_offset    = fat_offset * m_sector_size;
	m_heap_offset   = heap_offset * m_sector_size;
	m_cluster_count = static_cast<uint32_t>(cluster_count);
	m_root_cluster  = static_cast<uint32_t>(root_cluster);

	// Geometry sanity: the FAT precedes the heap, the heap fits in the volume.
	if (m_cluster_count == 0 || m_cluster_count > 0x7FFFFFF8u ||
	    !IsValidCluster(m_root_cluster, m_cluster_count)) {
		return false;
	}
	if (fat_offset + fat_length > heap_offset) {
		return false;
	}
	const uint64_t heap_bytes = static_cast<uint64_t>(m_cluster_count) * m_cluster_size;
	if (m_heap_offset + heap_bytes > m_volume_bytes) {
		return false;
	}

	m_scratch.resize(m_cluster_size);

	// The root has no stream entry: its dirent area is the whole chain.
	uint64_t bytes   = 0;
	uint32_t cluster = m_root_cluster;
	while (IsValidCluster(cluster, m_cluster_count) && bytes < kMaxDirectoryBytes) {
		bytes += m_cluster_size;
		cluster = FatEntry(cluster);
		if (cluster >= kFatEocMin) {
			break;
		}
	}
	if (bytes == 0 || bytes >= kMaxDirectoryBytes) {
		return false;
	}

	Node root;
	root.name          = "";
	root.is_file       = false;
	root.first_cluster = m_root_cluster;
	root.valid_length  = bytes;
	m_nodes.push_back(std::move(root));
	return true;
}

bool ExfatReader::LoadDirectory(uint64_t dir_id) const {
	// m_nodes grows while children are materialized, so the parent node is
	// addressed by index only; its children are attached at the end.
	if (!m_nodes[static_cast<size_t>(dir_id)].loaded) {
		const Node& dir = m_nodes[static_cast<size_t>(dir_id)];
		if (dir.is_file) {
			m_nodes[static_cast<size_t>(dir_id)].loaded = true;
			return true;
		}
		if (dir.first_cluster == 0 || dir.valid_length == 0) {
			m_nodes[static_cast<size_t>(dir_id)].loaded = true;
			return true; // an empty directory
		}

		std::vector<uint8_t> area(static_cast<size_t>(dir.valid_length), 0);
		const uint64_t got =
		    ReadNodeBytes(dir, dir_id, 0, static_cast<uint32_t>(area.size()), area.data());
		if (got != area.size()) {
			return false;
		}

		std::vector<uint64_t> children;
		for (size_t pos = 0; pos + kDirentSize <= area.size(); pos += kDirentSize) {
			const uint8_t* entry = area.data() + pos;
			const uint8_t  type   = entry[0];

			if (type == kEndOfDirectory) {
				break; // the volume's end-of-directory marker
			}
			if ((type & kFlagInUse) == 0) {
				continue; // deleted or unused entry
			}
			if (type == kEntryBitmap || type == kEntryUpcase || type == kEntryLabel) {
				continue; // volume-structure primaries
			}
			if (type != kEntryFile) {
				continue; // unknown entry types are skipped
			}

			// A file directory entry set: 0x85 header + SecondaryCount entries.
			const uint32_t secondary_count = entry[1];
			if (secondary_count == 0 || secondary_count > kMaxSecondaryCount) {
				continue;
			}
			const bool is_dir = (LoadLE16(entry + 0x04) & kAttributeDirectory) != 0;

			bool     have_stream   = false;
			bool     no_fat_chain  = false;
			uint32_t name_length   = 0;
			uint32_t appended      = 0; // UTF-16 code units taken so far
			uint32_t first_cluster = 0;
			uint64_t valid_length  = 0;
			uint64_t data_length   = 0;
			std::string name;

			for (uint32_t s = 0; s < secondary_count; ++s) {
				const size_t secondary_at = pos + (s + 1) * kDirentSize;
				if (secondary_at + kDirentSize > area.size()) {
					break;
				}
				const uint8_t* secondary = area.data() + secondary_at;
				const uint8_t  sec_type  = secondary[0];
				if ((sec_type & kFlagInUse) == 0) {
					continue;
				}
				if (sec_type == kEntryStream) {
					if (have_stream) {
						break; // one stream per set
					}
					have_stream   = true;
					no_fat_chain  = (secondary[1] & kFlagNoFatChain) != 0;
					name_length   = secondary[3];
					valid_length  = LoadLE64(secondary + 0x08);
					first_cluster = LoadLE32(secondary + 0x14);
					data_length   = LoadLE64(secondary + 0x18);
				} else if (sec_type == kEntryName) {
					if (!have_stream || appended >= name_length) {
						continue;
					}
					uint16_t chars[15] = {};
					std::memcpy(chars, secondary + 2, sizeof(chars));
					size_t want = name_length - appended;
					if (want > 15) {
						want = 15;
					}
					Utf16ToUtf8(chars, want, &name);
					appended += static_cast<uint32_t>(want);
				}
			}
			pos += secondary_count * kDirentSize; // consume the whole set

			if (!have_stream || name_length == 0 || appended != name_length ||
			    name.empty() || name == "." || name == ".." ||
			    name.find('/') != std::string::npos) {
				continue;
			}

			Node child;
			child.name          = std::move(name);
			child.is_file       = !is_dir;
			child.no_fat_chain  = no_fat_chain;
			child.first_cluster = first_cluster;
			if (is_dir) {
				// A directory's dirent area is ValidDataLength bytes, falling
				// back to the allocated length for builders that leave it 0.
				child.valid_length = valid_length != 0 ? valid_length : data_length;
				if (child.valid_length == 0 || child.valid_length > kMaxDirectoryBytes ||
				    !IsValidCluster(first_cluster, m_cluster_count)) {
					continue;
				}
			} else {
				child.valid_length = valid_length; // a file's size
			}
			children.push_back(m_nodes.size());
			m_nodes.push_back(std::move(child));
		}

		m_nodes[static_cast<size_t>(dir_id)].children = std::move(children);
		m_nodes[static_cast<size_t>(dir_id)].loaded  = true;
	}
	return true;
}

uint32_t ExfatReader::ChainCluster(const Node& node, uint64_t index, uint64_t node_id) const {
	// Continue the last walk when it is on the same chain.
	if (m_walk_node == node_id && index >= m_walk_index && m_walk_index > 0) {
		uint32_t cluster = m_walk_cluster;
		for (uint64_t steps = index - m_walk_index; steps > 0; --steps) {
			if (node.no_fat_chain) {
				++cluster;
			} else {
				cluster = FatEntry(cluster);
			}
			if (!IsValidCluster(cluster, m_cluster_count)) {
				return 0;
			}
		}
		m_walk_index   = static_cast<uint32_t>(index);
		m_walk_cluster = cluster;
		return cluster;
	}

	uint32_t cluster = node.first_cluster;
	if (!IsValidCluster(cluster, m_cluster_count)) {
		return 0;
	}
	for (uint64_t step = 0; step < index; ++step) {
		if (node.no_fat_chain) {
			++cluster;
		} else {
			cluster = FatEntry(cluster);
		}
		if (!IsValidCluster(cluster, m_cluster_count)) {
			return 0;
		}
	}
	m_walk_node    = node_id;
	m_walk_index   = static_cast<uint32_t>(index);
	m_walk_cluster = cluster;
	return cluster;
}

uint64_t ExfatReader::ReadNodeBytes(const Node& node, uint64_t node_id, uint64_t offset,
                                    uint32_t size, void* data) const {
	if (size == 0 || offset >= node.valid_length) {
		return 0;
	}
	const uint64_t available = node.valid_length - offset;
	uint64_t       to_copy   = size < available ? size : available;

	auto*     out  = static_cast<uint8_t*>(data);
	uint64_t done = 0;
	while (done < to_copy) {
		const uint64_t cluster_index = (offset + done) / m_cluster_size;
		const uint32_t in_cluster    = static_cast<uint32_t>((offset + done) % m_cluster_size);
		const uint64_t left_cluster  = m_cluster_size - in_cluster;
		const uint64_t take =
		    to_copy - done < left_cluster ? to_copy - done : left_cluster;
		const uint32_t cluster = ChainCluster(node, cluster_index, node_id);
		if (cluster == 0 || !ReadCluster(cluster, m_scratch.data())) {
			break;
		}
		std::memcpy(out + done, m_scratch.data() + in_cluster, static_cast<size_t>(take));
		done += take;
	}
	return done;
}

// m_mutex must be held by the caller.
bool ExfatReader::ResolveDirectory(std::string_view member, uint64_t* dir_id) const {
	if (!LoadDirectory(0)) {
		return false;
	}
	uint64_t current = 0;

	size_t pos = 0;
	while (pos < member.size()) {
		const size_t end = member.find('/', pos);
		const std::string_view component =
		    member.substr(pos, end == std::string_view::npos ? member.size() - pos : end - pos);
		pos = (end == std::string_view::npos) ? member.size() : end + 1;
		if (component.empty()) {
			continue; // collapse duplicate separators
		}

		uint64_t child = m_nodes.size();
		for (const uint64_t id: m_nodes[static_cast<size_t>(current)].children) {
			if (NameEquals(m_nodes[static_cast<size_t>(id)].name, component)) {
				child = id;
				break;
			}
		}
		if (child == m_nodes.size() || m_nodes[static_cast<size_t>(child)].is_file ||
		    !LoadDirectory(child)) {
			return false;
		}
		current = child;
	}

	*dir_id = current;
	return true;
}

std::unique_ptr<ExfatReader> ExfatReader::Open(
    std::unique_ptr<PkgPfsReader::MountSource> source) {
	if (source == nullptr) {
		return nullptr;
	}
	auto reader = std::unique_ptr<ExfatReader>(new ExfatReader(std::move(source)));
	if (!reader->Init()) {
		return nullptr;
	}
	return reader;
}

std::optional<ExfatReader::Entry> ExfatReader::Find(std::string_view member) const {
	if (member.empty()) {
		// The volume root; its dirent-area length is fixed at Init.
		return Entry {0, m_nodes[0].valid_length, false};
	}

	const size_t slash = member.rfind('/');
	const std::string_view parent_view =
	    member.substr(0, slash == std::string_view::npos ? 0 : slash);
	const std::string_view last =
	    member.substr(slash == std::string_view::npos ? 0 : slash + 1);

	std::lock_guard lock(m_mutex);

	// A trailing separator addresses the directory itself.
	if (last.empty()) {
		uint64_t dir_id = 0;
		if (!ResolveDirectory(parent_view, &dir_id)) {
			return {};
		}
		return Entry {dir_id, m_nodes[static_cast<size_t>(dir_id)].valid_length, false};
	}

	uint64_t dir_id = 0;
	if (!ResolveDirectory(parent_view, &dir_id)) {
		return {};
	}
	for (const uint64_t id: m_nodes[static_cast<size_t>(dir_id)].children) {
		const Node& child = m_nodes[static_cast<size_t>(id)];
		if (NameEquals(child.name, last)) {
			return Entry {id, child.valid_length, child.is_file};
		}
	}
	return {};
}

std::vector<File::DirEntry> ExfatReader::List(std::string_view member) const {
	std::vector<File::DirEntry> result;

	std::lock_guard lock(m_mutex);
	uint64_t dir_id = 0;
	if (!ResolveDirectory(member, &dir_id)) {
		return result;
	}
	for (const uint64_t id: m_nodes[static_cast<size_t>(dir_id)].children) {
		const Node& child = m_nodes[static_cast<size_t>(id)];
		result.push_back({child.name, child.is_file});
	}
	return result;
}

uint64_t ExfatReader::Read(uint64_t id, uint64_t offset, uint32_t size, void* data) const {
	std::lock_guard lock(m_mutex);
	if (id >= m_nodes.size()) {
		return 0;
	}
	const Node& node = m_nodes[static_cast<size_t>(id)];
	if (!node.is_file) {
		return 0;
	}
	return ReadNodeBytes(node, id, offset, size, data);
}

} // namespace Common::PkgExfat
