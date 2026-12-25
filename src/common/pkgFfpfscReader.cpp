// FFPFSC archive backend: the FIH -> outer PFS -> PFSC -> exFAT chain.
// See pkgFfpfscReader.h.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#include "common/pkgFfpfscReader.h"

#include "common/pkgExfat.h"
#include "common/pkgFpkg.h"
#include "common/pkgOuterPfs.h"
#include "common/pkgPfsc.h"
#include "common/pkgPfsReader.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace Common::PkgFfpfscReader {

namespace {

// Seekable byte source over the decoded PFSC stream: one block cache, the
// block-offset table in memory and zero-fill past a partial final block.
// The outer PFS and the payload file are owned by the archive reader (the
// source holds raw pointers only and is destroyed before them).
class PfscMountSource final: public PkgPfsReader::MountSource {
public:
	PfscMountSource(PkgOuterPfs::OuterPfs* outer, const PkgOuterPfs::OuterFile* file)
	    : m_outer(outer), m_file(file) {}

	[[nodiscard]] bool Init(std::string* error) {
		uint8_t header_bytes[0x30] = {};
		if (m_file->size < 0x30 ||
		    m_outer->ReadFile(*m_file, 0, sizeof(header_bytes), header_bytes) !=
		        sizeof(header_bytes)) {
			*error = "cannot read the PFSC header";
			return false;
		}
		if (PkgPfsc::ParseHeader(header_bytes, sizeof(header_bytes), &m_header) !=
		    PkgPfsc::DecodeStatus::Success) {
			*error = "unsupported or corrupt PFSC header";
			return false;
		}
		m_block_size = m_header.block_size;

		// The table region: [table_pos, data_start). Its size is only an
		// upper bound on the real entries, so load it whole and resolve the
		// true block count below.
		const uint64_t span = m_header.data_start - m_header.table_pos;
		if (span / 8 > 64 * 1024 * 1024) { // a nonsensical table, way past any image
			*error = "PFSC block offset table is unreasonably large";
			return false;
		}
		std::vector<uint8_t> table(static_cast<size_t>(span), 0);
		if (m_outer->ReadFile(*m_file, m_header.table_pos, static_cast<uint32_t>(table.size()),
		                      table.data()) != table.size()) {
			*error = "cannot read the PFSC block offset table";
			return false;
		}

		auto load = [&table](size_t index) -> uint64_t {
			uint64_t v = 0;
			for (int i = 0; i < 8; ++i) {
				v |= static_cast<uint64_t>(table[index * 8 + static_cast<size_t>(i)]) << (8 * i);
			}
			return v;
		};
		const size_t capacity = table.size() / 8;
		const uint64_t file_size = m_file->size;

		auto monotonic = [&](size_t count) -> bool {
			if (count == 0 || count + 1 > capacity) {
				return false;
			}
			if (load(0) != m_header.data_start) {
				return false;
			}
			for (size_t i = 1; i <= count; ++i) {
				if (load(i) <= load(i - 1) || load(i) > file_size) {
					return false;
				}
			}
			return true;
		};

		// Block count, most specific first:
		//   1. the header's logical size (scene-standard layout; the table may
		//      hold zero padding after the real entries);
		//   2. the longest strictly-increasing prefix of the table (a packed
		//      table, or a padded one without a size field).
		uint64_t blocks = 0;
		bool     ok     = false;
		if (m_header.logical_size != 0) {
			const uint64_t by_size = m_header.logical_size / m_block_size;
			if (by_size > 0 && monotonic(static_cast<size_t>(by_size))) {
				blocks = by_size;
				ok     = true;
			}
		}
		if (!ok) {
			size_t prefix = 0;
			while (prefix + 1 < capacity && load(prefix + 1) > load(prefix) &&
			       load(prefix + 1) <= file_size) {
				++prefix;
			}
			if (prefix > 0 && monotonic(prefix)) {
				blocks = prefix;
				ok     = true;
			}
		}
		if (!ok) {
			*error = "PFSC block offset table is corrupt";
			return false;
		}

		m_offsets.resize(static_cast<size_t>(blocks) + 1);
		for (size_t i = 0; i <= static_cast<size_t>(blocks); ++i) {
			m_offsets[i] = load(i);
		}
		m_logical = m_header.logical_size != 0 ? m_header.logical_size
		                                       : blocks * m_block_size;
		m_cache_index = static_cast<uint64_t>(-1);
		m_cache.resize(m_block_size);
		m_raw.resize(m_block_size);
		return true;
	}

	[[nodiscard]] uint64_t Size() const override { return m_logical; }

	[[nodiscard]] uint64_t Read(uint64_t offset, uint32_t size, void* data) override {
		if (size == 0) {
			return 0;
		}
		if (offset >= m_logical) {
			return 0;
		}
		const uint64_t available = m_logical - offset;
		uint64_t       to_copy   = size < available ? size : available;

		std::lock_guard lock(m_mutex);
		auto*     out  = static_cast<uint8_t*>(data);
		uint64_t done = 0;
		while (done < to_copy) {
			const uint64_t block_index = (offset + done) / m_block_size;
			const uint32_t in_block   = static_cast<uint32_t>((offset + done) % m_block_size);
			const uint64_t left_block = m_block_size - in_block;
			const uint64_t take = to_copy - done < left_block ? to_copy - done : left_block;

			if (block_index >= m_offsets.size() - 1 || !LoadBlock(block_index)) {
				break;
			}
			std::memcpy(out + done, m_cache.data() + in_block, static_cast<size_t>(take));
			done += take;
		}
		return done;
	}

private:
	// m_mutex must be held. Decodes block `index` into the cache, zero-fills
	// past a partial final block.
	[[nodiscard]] bool LoadBlock(uint64_t index) const {
		if (m_cache_index == index) {
			return true;
		}
		const uint64_t at  = m_offsets[static_cast<size_t>(index)];
		uint64_t       len = m_offsets[static_cast<size_t>(index) + 1] - at;
		if (len > m_block_size) {
			return false;
		}
		if (len != 0 &&
		    m_outer->ReadFile(*m_file, at, static_cast<uint32_t>(len), m_raw.data()) != len) {
			return false;
		}
		size_t produced = 0;
		if (PkgPfsc::DecodeBlock(m_raw.data(), static_cast<size_t>(len), m_cache.data(),
		                         m_block_size, &produced) != PkgPfsc::DecodeStatus::Success) {
			return false;
		}
		if (produced < m_block_size) {
			std::memset(m_cache.data() + produced, 0, m_block_size - produced);
		}
		m_cache_index = index;
		return true;
	}

	PkgOuterPfs::OuterPfs*             m_outer; // not owned
	const PkgOuterPfs::OuterFile*      m_file;  // not owned
	PkgPfsc::Header                    m_header {};
	uint32_t                           m_block_size = 0;
	std::vector<uint64_t>              m_offsets; // blockCount + 1
	uint64_t                           m_logical  = 0;

	mutable std::mutex         m_mutex;
	mutable uint64_t           m_cache_index = static_cast<uint64_t>(-1);
	mutable std::vector<uint8_t> m_cache; // last decoded block
	mutable std::vector<uint8_t> m_raw;   // stored bytes of one block
};

// ArchiveReader wrapper: archive-root members are routed into the exFAT
// volume under m_base ("app0" for packages built the standard way).
class FfpfscArchiveReader final: public ArchiveReader {
public:
	FfpfscArchiveReader(std::unique_ptr<PkgOuterPfs::OuterPfs> outer,
	                    std::unique_ptr<PkgExfat::ExfatReader> exfat, std::string base)
	    : m_outer(std::move(outer)), m_exfat(std::move(exfat)), m_base(std::move(base)) {}

	std::optional<Entry> Find(std::string_view member) override {
		const auto entry = m_exfat->Find(Map(member));
		if (!entry) {
			return {};
		}
		return Entry {entry->id, entry->size, entry->is_file};
	}

	std::vector<File::DirEntry> List(std::string_view member) override {
		return m_exfat->List(Map(member));
	}

	uint64_t Read(uint64_t id, uint64_t offset, uint32_t size, void* data) override {
		return m_exfat->Read(id, offset, size, data);
	}

private:
	// archive.cpp routes already-normalized members (no leading or trailing
	// slash); "" addresses the archive root itself.
	[[nodiscard]] std::string Map(std::string_view member) const {
		std::string mapped(m_base);
		if (!member.empty()) {
			if (!mapped.empty()) {
				mapped += '/';
			}
			mapped.append(member);
		}
		return mapped;
	}

	// Declared before m_exfat: destroyed after it (reverse order), so the
	// mount source's raw outer-PFS pointers are gone only after the source.
	std::unique_ptr<PkgOuterPfs::OuterPfs>     m_outer;
	std::unique_ptr<PkgExfat::ExfatReader> m_exfat;

	// The exFAT path of the archive root.
	std::string m_base;
};

} // namespace

std::shared_ptr<ArchiveReader> OpenFfpfscArchive(const std::filesystem::path& path) {
	PkgFpkg::FpkgHeader header {};
	std::array<uint8_t, 32> ekpfs {};
	if (!PkgFpkg::ParseFpkgHeader(path, &header, ekpfs.data())) {
		return {};
	}

	std::string error;
	auto        outer = PkgOuterPfs::OuterPfs::Open(path, header.pfs_offset, header.pfs_size,
                                                 ekpfs.data(), header.superblock_offset, &error);
	if (outer == nullptr) {
		::printf("FFPFSC open failed (outer PFS): %s\n", error.c_str());
		return {};
	}

	// The payload is the one uroot file that starts with the PFSC magic
	// (community builders name it "<titleId>.exfat").
	const PkgOuterPfs::OuterFile* payload = nullptr;
	for (const auto& candidate: outer->Files()) {
		if (candidate.size < 0x30) {
			continue;
		}
		uint8_t probe[4] = {};
		if (outer->ReadFile(candidate, 0, sizeof(probe), probe) == sizeof(probe) &&
		    std::memcmp(probe, "PFSC", 4) == 0) {
			payload = &candidate;
			break;
		}
	}
	if (payload == nullptr) {
		::printf("FFPFSC open failed: uroot holds no PFSC payload\n");
		return {};
	}

	auto source = std::make_unique<PfscMountSource>(outer.get(), payload);
	if (!source->Init(&error)) {
		::printf("FFPFSC open failed (PFSC): %s\n", error.c_str());
		return {};
	}

	auto exfat = PkgExfat::ExfatReader::Open(std::move(source));
	if (exfat == nullptr) {
		::printf("FFPFSC open failed: no exFAT volume inside the PFSC payload\n");
		return {};
	}

	// Resolve the archive root: standard packages keep the game tree in
	// /app0; tolerate trees directly at the volume root. Prefer the
	// candidate that actually holds eboot.bin.
	std::string base;
	bool        have_base      = false;
	bool        base_has_eboot = false;
	for (const std::string_view candidate: {"app0", ""}) {
		const auto entry = exfat->Find(candidate);
		if (!entry || entry->is_file) {
			continue;
		}
		if (!have_base) {
			base      = std::string(candidate);
			have_base = true;
		}
		for (const auto& de: exfat->List(candidate)) {
			if (de.is_file && de.name == "eboot.bin") {
				base           = std::string(candidate);
				base_has_eboot = true;
				break;
			}
		}
		if (base_has_eboot) {
			break;
		}
	}
	if (!have_base) {
		::printf("FFPFSC open failed: the exFAT volume has no usable root directory\n");
		return {};
	}

	::printf("FFPFSC: mounted (payload \"%s\", archive root at \"%s\")\n", payload->name.c_str(),
	         base.c_str());
	return std::make_shared<FfpfscArchiveReader>(std::move(outer), std::move(exfat),
	                                             std::move(base));
}

} // namespace Common::PkgFfpfscReader
