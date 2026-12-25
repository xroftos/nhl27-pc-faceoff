// Reader for the PS5 PFSC (compressed PFS stream) format used as the payload
// of FFPFSC (.ffpfsc / .ffpfs) packages.
//
// Format (see docs/faceoff-pkg/formats.md):
//   "PFSC" @0, version u32 == 6 @0x0C, block size @0x10, table position @0x20,
//   data start @0x28. Followed by (blockCount + 1) little-endian u64 block
//   offsets. A block whose stored length equals the block size is raw; otherwise
//   it is a zlib stream with a 2-byte header, decompressing to blockSize bytes.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGPFSC_H_
#define KYTY_COMMON_PKGPFSC_H_

#include <cstddef>
#include <cstdint>
#include <memory>

namespace Common::PkgPfsc {

enum class DecodeStatus {
	Success               = 0,
	Malformed             = 1,
	UnsupportedVersion    = 2,
	UnsupportedCompression = 3,
	IoError               = 4,
};

// Decodes one PFSC block. On success returns the number of output bytes
// written (<= dstSize) and advances neither input nor output pointers beyond
// what was consumed. src points at the compressed block data; srcSize is the
// number of compressed bytes available for this block (offset[i+1] - offset[i]).
[[nodiscard]] DecodeStatus DecodeBlock(const uint8_t* src, size_t srcSize,
                                       uint8_t* dst, size_t dstSize,
                                       size_t* bytesOut);

// Parses a PFSC header from the beginning of a file image. Fills out block
// count, block size, the offset table position and the data start. The caller
// is responsible for reading the (blockCount + 1) u64 offsets from the file at
// tablePos.
[[nodiscard]] DecodeStatus ParseHeader(const uint8_t* header, size_t headerSize,
                                       uint32_t* version, uint32_t* blockSize,
                                       uint64_t* tablePos, uint64_t* dataStart,
                                       uint64_t* blockCount);

} // namespace Common::PkgPfsc

#endif /* KYTY_COMMON_PKGPFSC_H_ */
