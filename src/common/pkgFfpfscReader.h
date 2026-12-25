// FFPFSC archive backend: chains the container header, the outer PFS
// envelope, the PFSC payload file and the exFAT volume into one ArchiveReader.
//
//   FIH/CNT header (pkgFpkg) -> outer PFS uroot (pkgOuterPfs)
//     -> the single PFSC file (<titleId>.exfat; found by magic)
//     -> block decompression (pkgPfsc) -> exFAT volume image (pkgExfat)
//
// The archive root maps to the game tree inside the volume ("/app0" or the
// volume root, whichever holds eboot.bin), matching the FPKG backend.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGFFPFSCREADER_H_
#define KYTY_COMMON_PKGFFPFSCREADER_H_

#include "common/archive.h"

#include <filesystem>
#include <memory>

namespace Common::PkgFfpfscReader {

// Opens an FFPFSC (.ffpfsc / .ffpfs) as an archive reader. Returns nullptr
// when the file is not a supported FFPFSC (wrong magic, wrong passcode, no
// PFSC payload in uroot, a corrupt PFSC stream or no exFAT volume inside
// it); a diagnostic goes to stdout.
[[nodiscard]] std::shared_ptr<ArchiveReader> OpenFfpfscArchive(const std::filesystem::path& path);

} // namespace Common::PkgFfpfscReader

#endif /* KYTY_COMMON_PKGFFPFSCREADER_H_ */
