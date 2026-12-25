// FPKG archive backend: chains the container header, the outer PFS envelope,
// the NAPS streaming layout and the inner PFSv2 image into one ArchiveReader.
//
//   FIH/CNT header (pkgFpkg) -> outer PFS uroot (pkgOuterPfs)
//     -> pfs_image.dat + naps_pkg_layout.dat -> NAPS block plan (pkgNaps)
//     -> inner PFSv2 (pkgPfsReader)
//
// The archive root maps to the game tree inside the inner image ("/uroot/app0"
// for packages built the standard way), so "eboot.bin" and "sce_sys/..." are
// archive members, matching how the emulator mounts an app0 directory.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGFPKGREADER_H_
#define KYTY_COMMON_PKGFPKGREADER_H_

#include "common/archive.h"

#include <filesystem>
#include <memory>

namespace Common::PkgFpkgReader {

// Opens an FPKG (.pkg / .fpkg) as an archive reader. Returns nullptr when the
// file is not a supported FPKG (wrong magic, wrong passcode, unsupported NAPS
// dialect or a corrupt chain); a diagnostic goes to stdout.
[[nodiscard]] std::shared_ptr<ArchiveReader> OpenFpkgArchive(const std::filesystem::path& path);

} // namespace Common::PkgFpkgReader

#endif /* KYTY_COMMON_PKGFPKGREADER_H_ */
