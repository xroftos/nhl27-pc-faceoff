// FPKG archive backend: the FIH -> outer PFS -> NAPS -> inner PFSv2 chain.
// See pkgFpkgReader.h.

#include "common/pkgFpkgReader.h"

#include "common/pkgFpkg.h"
#include "common/pkgNaps.h"
#include "common/pkgOuterPfs.h"
#include "common/pkgPfsReader.h"

#include <array>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace Common::PkgFpkgReader {

namespace {

// The NAPS layout blob of a multi-gigabyte image stays well below this; larger
// blobs are treated as corrupt.
constexpr uint64_t kMaxNapsSize = 4 * 1024 * 1024;

// Budget for the /uroot probe that disambiguates NAPS interpretations.
constexpr uint64_t kProbeDecodeBudget = 32 * 1024 * 1024;

// ArchiveReader wrapper: archive-root members are routed into the inner image
// under m_base ("uroot/app0" for packages built the standard way).
class FpkgArchiveReader final: public ArchiveReader {
public:
	FpkgArchiveReader(std::unique_ptr<PkgOuterPfs::OuterPfs> outer,
	                  std::unique_ptr<PkgPfsReader::InnerPfsReader> inner, std::string base)
	    : m_outer(std::move(outer)), m_inner(std::move(inner)), m_base(std::move(base)) {}

	std::optional<Entry> Find(std::string_view member) override {
		const auto entry = m_inner->Find(Map(member));
		if (!entry) {
			return {};
		}
		return Entry {entry->id, entry->size, entry->is_file};
	}

	std::vector<File::DirEntry> List(std::string_view member) override {
		return m_inner->List(Map(member));
	}

	uint64_t Read(uint64_t id, uint64_t offset, uint32_t size, void* data) override {
		return m_inner->Read(id, offset, size, data);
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

	// Declared before m_inner: destroyed after it (reverse order), so the
	// mount source's image-reader lambda, which reaches back into this
	// object, is gone before the outer PFS is.
	std::unique_ptr<PkgOuterPfs::OuterPfs>         m_outer;
	std::unique_ptr<PkgPfsReader::InnerPfsReader> m_inner;

	// The inner-image path of the archive root.
	std::string m_base;
};

} // namespace

std::shared_ptr<ArchiveReader> OpenFpkgArchive(const std::filesystem::path& path) {
	PkgFpkg::FpkgHeader      header {};
	std::array<uint8_t, 32> ekpfs {};
	if (!PkgFpkg::ParseFpkgHeader(path, &header, ekpfs.data())) {
		return {};
	}

	std::string error;
	auto        outer = PkgOuterPfs::OuterPfs::Open(path, header.pfs_offset, header.pfs_size,
                                                 ekpfs.data(), header.superblock_offset, &error);
	if (outer == nullptr) {
		::printf("FPKG open failed (outer PFS): %s\n", error.c_str());
		return {};
	}

	const auto* image      = outer->FindFile("pfs_image.dat");
	const auto* naps_file  = outer->FindFile("naps_pkg_layout.dat");
	if (image == nullptr || naps_file == nullptr || image->size == 0 || naps_file->size == 0 ||
	    naps_file->size > kMaxNapsSize) {
		::printf("FPKG open failed: uroot must hold pfs_image.dat and naps_pkg_layout.dat\n");
		return {};
	}

	// The layout blob travels signed, whole and small: read it in one go.
	std::vector<uint8_t> naps(static_cast<size_t>(naps_file->size));
	if (outer->ReadFile(*naps_file, 0, static_cast<uint32_t>(naps.size()), naps.data()) !=
	    naps.size()) {
		::printf("FPKG open failed: cannot read naps_pkg_layout.dat\n");
		return {};
	}

	// Raw (outer-PFS-decrypted) pfs_image.dat bytes for the NAPS layer. The
	// lambda outlives this function inside the mount source, so it must hold
	// the OuterPfs object itself (owned by the reader for the whole lifetime),
	// never a reference to a local.
	auto read_image = [outer_pfs = outer.get(), image](uint64_t offset, uint32_t length,
	                                                   void* data) -> uint64_t {
		return outer_pfs->ReadFile(*image, offset, length, data);
	};

	// Disambiguation probe: the inner image of a real package has /uroot.
	const auto probe = [&read_image, image_length = image->size](
	                       const std::vector<PkgNaps::Block>& candidate) -> bool {
		auto source =
		    std::make_unique<PkgNaps::NapsMountSource>(candidate, read_image, image_length);
		source->SetDecodeBudget(kProbeDecodeBudget);
		auto inner = PkgPfsReader::InnerPfsReader::Open(std::move(source));
		if (inner == nullptr) {
			return false;
		}
		const auto uroot = inner->Find("uroot");
		return uroot.has_value() && !uroot->is_file;
	};

	std::vector<PkgNaps::Block> blocks;
	std::string                 dialect;
	if (!PkgNaps::SelectBlockPlan(naps.data(), naps.size(), image->size, &blocks, &dialect,
	                              &error, probe)) {
		::printf("FPKG open failed (NAPS): %s\n", error.c_str());
		return {};
	}

	auto source = std::make_unique<PkgNaps::NapsMountSource>(std::move(blocks),
	                                                         std::move(read_image), image->size);
	auto inner   = PkgPfsReader::InnerPfsReader::Open(std::move(source));
	if (inner == nullptr) {
		::printf("FPKG open failed: no PFSv2 filesystem inside pfs_image.dat\n");
		return {};
	}

	// Resolve the archive root: standard packages keep the game tree at
	// /uroot/app0; tolerate game trees directly at /uroot or the mount root.
	// Prefer the candidate that actually holds eboot.bin.
	std::string base;
	bool        have_base      = false;
	bool        base_has_eboot = false;
	for (const std::string_view candidate: {"uroot/app0", "uroot", ""}) {
		const auto entry = inner->Find(candidate);
		if (!entry || entry->is_file) {
			continue;
		}
		if (!have_base) {
			base      = std::string(candidate);
			have_base = true;
		}
		for (const auto& de: inner->List(candidate)) {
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
		::printf("FPKG open failed: the inner image has no usable root directory\n");
		return {};
	}

	::printf("FPKG: mounted (NAPS dialect \"%s\", archive root at \"%s\")\n", dialect.c_str(),
	         base.c_str());
	return std::make_shared<FpkgArchiveReader>(std::move(outer), std::move(inner),
	                                           std::move(base));
}

} // namespace Common::PkgFpkgReader
