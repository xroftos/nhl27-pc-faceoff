// Reader for the PS5 inner PFSv2 filesystem (docs/faceoff-pkg/formats.md §4).
//
// The inner PFSv2 image of an FPKG is a flat data-first mount: file payload
// bytes live at their absolute inode data offsets, the plaintext superblock is
// found by scanning 64 KiB boundaries (probe: i64@0 == 2, i64@8 == 20130315,
// u32@0x20 == 0x10000), and the inode table starts one block after it. Inodes
// are 0xA8 bytes, packed 390 per 64 KiB block (the block tail is unused, they
// are NOT one contiguous array). The root directory is inode 0.
//
//   Inode:  mode u16@0 (0x4xxx dir / 0x8xxx file), size i64@8, dataOffset u64@0x60.
//   Dirent: ino u32@0, type i32@4 (3 = directory), nameLen i32@8, recLen i32@0xC,
//           ASCII name@0x10. recLen == 0 ends the (zero-padded) block.
//
// The byte source is abstract (Common::PkgPfsReader::MountSource) so the FPKG
// chain can feed it the NAPS-reconstructed mount without materializing it and
// a future FFPFSC chain can feed it other payloads.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGPFSREADER_H_
#define KYTY_COMMON_PKGPFSREADER_H_

#include "common/file.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace Common::PkgPfsReader {

// Seekable byte source of a whole reconstructed PFSv2 mount image.
class MountSource {
public:
	virtual ~MountSource() = default;

	[[nodiscard]] virtual uint64_t Size() const = 0;

	// Reads up to size bytes at offset; returns the number of bytes read.
	[[nodiscard]] virtual uint64_t Read(uint64_t offset, uint32_t size, void* data) = 0;
};

// Read-only PFSv2 filesystem. Member paths use '/' separators without a
// leading slash ("uroot/app0/eboot.bin"); the empty path is the mount root.
// Entry ids are inode indices and stay valid for the reader's lifetime.
class InnerPfsReader {
public:
	struct Entry {
		uint64_t id;
		uint64_t size;
		bool     is_file;
	};

	// Scans for the superblock, parses and validates the inode table. Returns
	// nullptr when the source does not contain a supported PFSv2 filesystem.
	[[nodiscard]] static std::unique_ptr<InnerPfsReader> Open(std::unique_ptr<MountSource> source);

	[[nodiscard]] std::optional<Entry>        Find(std::string_view member) const;
	[[nodiscard]] std::vector<File::DirEntry> List(std::string_view member) const;
	// Reads from an open file entry; returns the number of bytes copied.
	[[nodiscard]] uint64_t Read(uint64_t id, uint64_t offset, uint32_t size, void* data) const;

	InnerPfsReader(const InnerPfsReader&)            = delete;
	InnerPfsReader& operator=(const InnerPfsReader&) = delete;

private:
	struct Inode {
		uint16_t mode        = 0;
		uint64_t data_offset = 0;
		int64_t  size        = 0;

		// Mode families: the high nibble selects the type; 0x416D/0x4168 are
		// directories and 0x816D/0x8168 are regular files.
		[[nodiscard]] bool IsDirectory() const { return (mode & 0xF000) == 0x4000; }
		[[nodiscard]] bool IsFile() const { return (mode & 0xF000) == 0x8000; }
	};

	struct Directory {
		std::vector<File::DirEntry> entries;   // names + is_file flags
		std::vector<uint32_t>      inodes;    // parallel child inode indices
	};

	explicit InnerPfsReader(std::unique_ptr<MountSource> source);

	[[nodiscard]] bool Init();
	[[nodiscard]] std::optional<uint64_t> FindSuperblock() const;
	[[nodiscard]] bool ReadInode(uint32_t index, Inode* out) const;
	[[nodiscard]] bool ReadRange(uint64_t offset, uint64_t size, void* data) const;
	[[nodiscard]] bool LoadDirectory(uint32_t inode, Directory* out) const;
	// Resolves a directory path ("" = mount root) and returns its cached
	// listing plus the directory's inode; nullptr when the path is not a
	// directory. Element pointers stay valid across cache growth.
	[[nodiscard]] const Directory* DirectoryListing(std::string_view member,
	                                                uint32_t* dir_inode) const;

	std::unique_ptr<MountSource> m_source;
	uint64_t                     m_super      = 0;   // mount offset of the superblock
	uint64_t                     m_mount_size = 0;
	uint32_t                     m_inode_count = 0;
	std::vector<Inode>           m_inodes;

	mutable std::mutex                            m_mutex;
	mutable std::unordered_map<std::string, Directory> m_cache; // path -> dirents
};

} // namespace Common::PkgPfsReader

#endif /* KYTY_COMMON_PKGPFSREADER_H_ */
