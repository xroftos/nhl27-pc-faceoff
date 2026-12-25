// Reader for the PS5 PFSC (compressed PFS stream) format used as the payload
// of FFPFSC (.ffpfsc / .ffpfs) packages: the outer-PFS uroot holds a single
// PFSC file whose decoded bytes form a complete exFAT volume image.
//
// A PFSC file is a 0x30-byte fixed header, a u64 block-offset table at
// tablePos (typically 0x400), then the block data at dataStart. The two
// leading bytes of a compressed block are the zlib stream header itself
// (0x78 ...), not a separate field. Block rules (verified against the
// community FFPFSC builders, whose files mount on real consoles):
//   * a block whose stored length equals the block size is raw;
//   * otherwise it is one zlib stream decompressing to at most blockSize
//     bytes; builders pad the payload to whole blocks, so the final zlib
//     block normally yields exactly blockSize bytes.
//
// Two header field arrangements exist and are auto-detected by ParseHeader
// (see pkgPfsc.cpp): the scene-standard layout shared by the FFPFSC
// builders (version @0x08, block size @0x0C u32 / @0x10 u64, tablePos
// @0x18, dataStart @0x20, logical size @0x28), and the transcription used
// by docs/faceoff-pkg/formats.md §5 (version @0x0C, block size @0x10 /
// @0x18, tablePos @0x20, dataStart @0x28, no logical size field). The
// scene-standard layout is tried first and validated with a strong
// block-count cross-check.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). The format knowledge comes
// from the faceoff-pkg reverse-engineering effort; no GPL code was copied.

#ifndef KYTY_COMMON_PKGPFSC_H_
#define KYTY_COMMON_PKGPFSC_H_

#include <cstddef>
#include <cstdint>

namespace Common::PkgPfsc {

enum class DecodeStatus {
	Success                = 0,
	Malformed              = 1,
	UnsupportedVersion     = 2,
	UnsupportedCompression = 3,
	IoError                = 4,
};

struct Header {
	uint32_t version      = 0;
	uint32_t block_size   = 0;
	uint64_t table_pos    = 0; // absolute offset of the block-offset table
	uint64_t data_start   = 0; // absolute offset of the first block
	uint64_t logical_size = 0; // padded decoded size; 0 when the header has
	                          // no usable size field (blockCount * blockSize
	                          // is then the upper bound)
};

// Decodes one PFSC block. src points at the stored block bytes; srcSize is
// the stored length (offset[i+1] - offset[i]), dstSize is the block size. A
// full block decodes to exactly dstSize bytes; a final partial block may
// decode to fewer, in which case the caller zero-fills the remainder. The
// number of bytes actually produced goes to *bytesOut.
[[nodiscard]] DecodeStatus DecodeBlock(const uint8_t* src, size_t srcSize,
                                       uint8_t* dst, size_t dstSize,
                                       size_t* bytesOut);

// Parses the fixed 0x30-byte header, auto-detecting the field layout. On
// success the header fields are validated (sane block size, table and data
// geometry); the block count itself is derived by the stream layer, which
// must read the offset table to know how many entries are real (the table
// region may be padded up to dataStart).
[[nodiscard]] DecodeStatus ParseHeader(const uint8_t* header, size_t headerSize,
                                       Header* out);

} // namespace Common::PkgPfsc

#endif /* KYTY_COMMON_PKGPFSC_H_ */
