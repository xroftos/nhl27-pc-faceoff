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
constexpr char kMagic[4] = {'P', 'F', 'S', 'C'};

// zlib stream wrapper for a single inflate session.
class ZlibInflater {
public:
	ZlibInflater() {
		std::memset(&m_stream, 0, sizeof(m_stream));
		m_stream.zalloc = Z_NULL;
		m_stream.zfree = Z_NULL;
		m_stream.opaque = Z_NULL;
	}
	~ZlibInflater() { (void)inflateEnd(&m_stream); }

	[[nodiscard]] bool Init() {
		return inflateInit(&m_stream) == Z_OK;
	}

	// Decompress src[srcSize] into dst[dstSize]. dstSize is the expected
	// output length (a full PFSC block). Returns Z_OK on success, Z_BUF_ERROR
	// if the stream ended exactly, or another zlib error otherwise.
	int Inflate(const uint8_t* src, size_t srcSize, uint8_t* dst, size_t dstSize,
	            size_t* produced) {
		m_stream.next_in = const_cast<Bytef*>(src);
		m_stream.avail_in = static_cast<uInt>(srcSize);
		m_stream.next_out = dst;
		m_stream.avail_out = static_cast<uInt>(dstSize);
		*produced = 0;
		int ret = inflate(&m_stream, Z_NO_FLUSH);
		*produced = dstSize - static_cast<size_t>(m_stream.avail_out);
		return ret;
	}

private:
	z_stream m_stream {};
};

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
		return DecodeStatus::Success; // empty block, nothing to do
	}

	// A raw block: stored length equals the block size.
	if (srcSize == dstSize) {
		std::memcpy(dst, src, srcSize);
		if (bytesOut != nullptr) {
			*bytesOut = srcSize;
		}
		return DecodeStatus::Success;
	}

	// Otherwise a zlib stream with a 2-byte header.
	ZlibInflater inflater;
	if (!inflater.Init()) {
		return DecodeStatus::IoError;
	}
	size_t produced = 0;
	int ret = inflater.Inflate(src, srcSize, dst, dstSize, &produced);
	if (ret != Z_OK && ret != Z_BUF_ERROR && ret != Z_STREAM_END) {
		return DecodeStatus::UnsupportedCompression;
	}
	if (produced != dstSize) {
		return DecodeStatus::Malformed;
	}
	if (bytesOut != nullptr) {
		*bytesOut = produced;
	}
	return DecodeStatus::Success;
}

DecodeStatus ParseHeader(const uint8_t* header, size_t headerSize,
                         uint32_t* version, uint32_t* blockSize,
                         uint64_t* tablePos, uint64_t* dataStart,
                         uint64_t* blockCount) {
	if (header == nullptr || headerSize < 0x30) {
		return DecodeStatus::Malformed;
	}
	if (std::memcmp(header, kMagic, 4) != 0) {
		return DecodeStatus::Malformed;
	}

	auto loadLE32 = [](const uint8_t* p) -> uint32_t {
		return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
		       (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
	};
	auto loadLE64 = [](const uint8_t* p) -> uint64_t {
		uint64_t v = 0;
		for (int i = 0; i < 8; ++i) {
			v |= static_cast<uint64_t>(p[i]) << (8 * i);
		}
		return v;
	};

	uint32_t ver = loadLE32(header + 0x0C);
	if (ver != kExpectedVersion) {
		return DecodeStatus::UnsupportedVersion;
	}
	uint32_t bs = loadLE32(header + 0x10);
	if (bs == 0) {
		return DecodeStatus::Malformed;
	}
	uint64_t tp = loadLE64(header + 0x20);
	uint64_t ds = loadLE64(header + 0x28);

	if (version != nullptr) *version = ver;
	if (blockSize != nullptr) *blockSize = bs;
	if (tablePos != nullptr) *tablePos = tp;
	if (dataStart != nullptr) *dataStart = ds;

	// blockCount is derived from the region between the offset table and the
	// data start: each offset is 8 bytes.
	if (blockCount != nullptr) {
		if (tp > ds || (ds - tp) % 8 != 0) {
			return DecodeStatus::Malformed;
		}
		uint64_t entries = (ds - tp) / 8;
		if (entries < 1) {
			return DecodeStatus::Malformed;
		}
		*blockCount = entries - 1; // (blockCount + 1) offsets
	}
	return DecodeStatus::Success;
}

} // namespace Common::PkgPfsc
