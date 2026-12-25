// Reader for the PS5 PFSC (compressed PFS stream) format. See pkgPfsc.h.
//
// This file is part of nhl27-pc-faceoff (GPL-2.0). It uses zlib (RFC 1950/1951)
// for the compressed blocks; link with zlib when building.

#include "common/pkgPfsc.h"

#include <cstring>
#include <zlib.h>

namespace Common::PkgPfsc {

namespace {

constexpr uint32_t kExpectedVersion = 6;
constexpr char     kMagic[4]         = {'P', 'F', 'S', 'C'};
constexpr size_t   kFixedHeaderSize  = 0x30;
constexpr uint64_t kMinBlockSize     = 512;
constexpr uint64_t kMaxBlockSize     = 0x100000; // sanity bound; real streams use 64 KiB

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

bool IsPowerOfTwo(uint64_t v) {
	return v != 0 && (v & (v - 1)) == 0;
}

bool SaneBlockSize(uint64_t bs) {
	return bs >= kMinBlockSize && bs <= kMaxBlockSize && IsPowerOfTwo(bs);
}

// Geometry shared by both layouts: the table must sit past the fixed header
// and the data past the table. The span between them is only an upper bound
// on the table (real writers pad it), so the true block count is resolved by
// the stream layer, not here.
bool ValidateGeometry(uint64_t bs, uint64_t tablePos, uint64_t dataStart) {
	if (!SaneBlockSize(bs)) {
		return false;
	}
	if (tablePos < kFixedHeaderSize || dataStart <= tablePos) {
		return false;
	}
	if (dataStart - tablePos < 8 || (dataStart - tablePos) % 8 != 0) {
		return false;
	}
	return true;
}

// Scene-standard layout (shared by the community FFPFSC builders):
//   version u32 @0x08, block size u32 @0x0C, block size u64 @0x10,
//   tablePos u64 @0x18, dataStart u64 @0x20, logical size u64 @0x28.
bool TrySceneLayout(const uint8_t* header, Header* out) {
	const uint32_t version = LoadLE32(header + 0x08);
	if (version != kExpectedVersion) {
		return false;
	}
	const uint32_t bs32 = LoadLE32(header + 0x0C);
	const uint64_t bs64 = LoadLE64(header + 0x10);
	if (bs32 != bs64 || !ValidateGeometry(bs64, LoadLE64(header + 0x18),
	                                      LoadLE64(header + 0x20))) {
		return false;
	}
	uint64_t logical = LoadLE64(header + 0x28);
	if (logical != 0 && (logical % bs64 != 0 || logical / bs64 == 0)) {
		return false; // an unusable size field: not this layout
	}
	out->version      = version;
	out->block_size   = bs32;
	out->table_pos    = LoadLE64(header + 0x18);
	out->data_start   = LoadLE64(header + 0x20);
	out->logical_size = logical;
	return true;
}

// Layout as transcribed in docs/faceoff-pkg/formats.md §5 (a 4-byte shifted
// variant observed during the reverse-engineering effort):
//   version u32 @0x0C, block size u64 @0x10, block size u64 @0x18,
//   tablePos u64 @0x20, dataStart u64 @0x28. No logical size field.
bool TryShiftedLayout(const uint8_t* header, Header* out) {
	const uint32_t version = LoadLE32(header + 0x0C);
	if (version != kExpectedVersion) {
		return false;
	}
	const uint64_t bs    = LoadLE64(header + 0x10);
	const uint64_t bs2   = LoadLE64(header + 0x18);
	const uint64_t table = LoadLE64(header + 0x20);
	const uint64_t data  = LoadLE64(header + 0x28);
	if (bs != bs2 || !ValidateGeometry(bs, table, data)) {
		return false;
	}
	out->version      = version;
	out->block_size   = static_cast<uint32_t>(bs);
	out->table_pos    = table;
	out->data_start   = data;
	out->logical_size = 0; // unknown: bound by blockCount * blockSize
	return true;
}

} // namespace

DecodeStatus DecodeBlock(const uint8_t* src, size_t srcSize, uint8_t* dst,
                         size_t dstSize, size_t* bytesOut) {
	if (bytesOut != nullptr) {
		*bytesOut = 0;
	}
	if (src == nullptr || dst == nullptr) {
		return DecodeStatus::Malformed;
	}
	if (srcSize == 0) {
		return DecodeStatus::Success; // empty block: the caller zero-fills
	}
	if (srcSize > dstSize) {
		return DecodeStatus::Malformed; // stored longer than the logical block
	}

	// A raw block: stored length equals the block size.
	if (srcSize == dstSize) {
		std::memcpy(dst, src, srcSize);
		if (bytesOut != nullptr) {
			*bytesOut = srcSize;
		}
		return DecodeStatus::Success;
	}

	// Otherwise one zlib stream. Full blocks decode to exactly dstSize; the
	// final partial block may end sooner, which the caller pads with zeros.
	z_stream stream {};
	stream.zalloc = Z_NULL;
	stream.zfree  = Z_NULL;
	stream.opaque = Z_NULL;
	if (inflateInit(&stream) != Z_OK) {
		return DecodeStatus::IoError;
	}
	stream.next_in  = const_cast<Bytef*>(src);
	stream.avail_in = static_cast<uInt>(srcSize);
	stream.next_out = dst;
	stream.avail_out = static_cast<uInt>(dstSize);
	const int ret   = inflate(&stream, Z_NO_FLUSH);
	const size_t produced = dstSize - static_cast<size_t>(stream.avail_out);
	inflateEnd(&stream);

	if (ret == Z_DATA_ERROR || ret == Z_MEM_ERROR || ret == Z_NEED_DICT) {
		return DecodeStatus::UnsupportedCompression;
	}
	if (ret != Z_STREAM_END && produced != dstSize) {
		// The stream ended early without finishing: corrupt or truncated.
		return DecodeStatus::Malformed;
	}
	if (bytesOut != nullptr) {
		*bytesOut = produced;
	}
	return DecodeStatus::Success;
}

DecodeStatus ParseHeader(const uint8_t* header, size_t headerSize, Header* out) {
	if (header == nullptr || out == nullptr || headerSize < kFixedHeaderSize) {
		return DecodeStatus::Malformed;
	}
	if (std::memcmp(header, kMagic, sizeof(kMagic)) != 0) {
		return DecodeStatus::Malformed;
	}
	if (LoadLE32(header + 0x08) != kExpectedVersion &&
	    LoadLE32(header + 0x0C) != kExpectedVersion) {
		return DecodeStatus::UnsupportedVersion;
	}

	Header parsed {};
	if (TrySceneLayout(header, &parsed) || TryShiftedLayout(header, &parsed)) {
		*out = parsed;
		return DecodeStatus::Success;
	}
	return DecodeStatus::Malformed;
}

} // namespace Common::PkgPfsc
