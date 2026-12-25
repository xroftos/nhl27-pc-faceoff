// Reader for the exFAT volume image carried as the payload of an FFPFSC
// (.ffpfsc / .ffpfs) package (docs/faceoff-pkg/formats.md §6): the PFSC
// file in the outer-PFS uroot decodes to a raw exFAT volume, and the game
// tree lives at its root or one level down ("app0").
//
// Implemented clean-room from the public Microsoft exFAT specification
// (exFAT revision 1.0). Only the pieces a mount needs are covered:
//   * boot sector: JumpBoot, "EXFAT   ", VolumeLength u64 @0x48,
//     FatOffset u32 @0x50 / FatLength u32 @0x54 (sector units),
//     ClusterHeapOffset u32 @0x58, ClusterCount u32 @0x5C,
//     FirstClusterOfRoot u32 @0x60, BytesPerSectorShift u8 @0x6C,
//     SectorsPerClusterShift u8 @0x6D, BootSignature 55 AA @0x1FE;
//   * FAT: u32 entries, 0 = free, 2..ClusterCount+1 valid, >= 0xFFFFFFF8 ends;
//   * 32-byte directory entries: 0x83 allocation bitmap, 0x81 volume label,
//     0x82 up-case table, 0x85 file set header (SecondaryCount @0x01,
//     Attributes u16 @0x04, 0x10 = directory), 0xC0 stream extension
//     (GeneralSecondaryFlags @0x01 bit1 = NoFatChain, NameLength @0x03,
//     ValidDataLength u64 @0x08, FirstCluster u32 @0x14, DataLength u64
//     @0x18), 0xC1 file name (15 UTF-16LE chars at @0x02); a type byte of
//     0x00 ends the directory. A file's byte length is ValidDataLength.
//
// The byte source is Common::PkgPfsReader::MountSource, so the FFPFSC chain
// feeds it the PFSC-decoded image without materializing it. Lookups are
// ASCII case-insensitive, matching the rest of the package chain.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). No external exFAT code
// was referenced.

#ifndef KYTY_COMMON_PKGEXFAT_H_
#define KYTY_COMMON_PKGEXFAT_H_

#include "common/file.h"
#include "common/pkgPfsReader.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Common::PkgExfat {

// Read-only exFAT volume. Member paths use '/' separators without a leading
// slash and address the volume root as ""; entry ids are stable node
// indices valid for the reader's lifetime.
class ExfatReader {
public:
	struct Entry {
		uint64_t id;
		uint64_t size;
		bool     is_file;
	};

	// Opens the volume found in `source`. Returns nullptr when the source
	// does not hold a supported exFAT filesystem (bad boot sector, geometry
	// out of range, unusable root directory).
	[[nodiscard]] static std::unique_ptr<ExfatReader> Open(
	    std::unique_ptr<PkgPfsReader::MountSource> source);

	[[nodiscard]] std::optional<Entry>        Find(std::string_view member) const;
	[[nodiscard]] std::vector<File::DirEntry> List(std::string_view member) const;
	// Reads from an open file entry; returns the number of bytes copied.
	[[nodiscard]] uint64_t Read(uint64_t id, uint64_t offset, uint32_t size, void* data) const;

	ExfatReader(const ExfatReader&)            = delete;
	ExfatReader& operator=(const ExfatReader&) = delete;

private:
	struct Node {
		std::string name;             // original case, as stored in the dirents
		bool     is_file        = false;
		bool     loaded         = false; // directory children materialized
		bool     no_fat_chain   = false;
		uint32_t first_cluster  = 0;
		uint64_t valid_length    = 0;   // files: size; directories: dirent area
		std::vector<uint64_t> children; // directory child node ids
	};

	explicit ExfatReader(std::unique_ptr<PkgPfsReader::MountSource> source);

	[[nodiscard]] bool Init();
	[[nodiscard]] bool ReadVolumeBytes(uint64_t offset, uint32_t size, void* data) const;
	[[nodiscard]] bool ReadCluster(uint32_t cluster, void* data) const;
	[[nodiscard]] uint32_t FatEntry(uint32_t cluster) const;
	[[nodiscard]] bool LoadDirectory(uint64_t dir_id) const;

	// Resolves a directory path ("" = volume root) and makes sure its
	// children are materialized; returns false when the path is missing or
	// is not a directory.
	[[nodiscard]] bool ResolveDirectory(std::string_view member, uint64_t* dir_id) const;

	// Returns cluster index `index` of the node's chain (following the FAT,
	// or stepping contiguously for NoFatChain). 0 when past the chain end.
	[[nodiscard]] uint32_t ChainCluster(const Node& node, uint64_t index,
	                                    uint64_t node_id) const;
	// Reads up to size bytes at `offset` of the node's data area.
	[[nodiscard]] uint64_t ReadNodeBytes(const Node& node, uint64_t node_id, uint64_t offset,
	                                     uint32_t size, void* data) const;

	std::unique_ptr<PkgPfsReader::MountSource> m_source;

	uint64_t m_volume_bytes = 0;
	uint64_t m_fat_offset   = 0; // byte offset of the FAT
	uint64_t m_heap_offset  = 0; // byte offset of cluster 2
	uint32_t m_cluster_count = 0;
	uint32_t m_root_cluster = 0;
	uint32_t m_sector_size  = 0;
	uint32_t m_cluster_size = 0;

	mutable std::mutex  m_mutex;
	mutable std::vector<Node> m_nodes; // node 0 = volume root

	// Chain-walk continuation cache for sequential reads.
	mutable uint64_t m_walk_node    = static_cast<uint64_t>(-1);
	mutable uint32_t m_walk_index   = 0;
	mutable uint32_t m_walk_cluster = 0;

	// Scratch cluster reused across reads (guarded by m_mutex).
	mutable std::vector<uint8_t> m_scratch;
};

} // namespace Common::PkgExfat

#endif /* KYTY_COMMON_PKGEXFAT_H_ */
