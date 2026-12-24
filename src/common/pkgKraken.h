#ifndef KYTY_COMMON_PKGKRAKEN_H_
#define KYTY_COMMON_PKGKRAKEN_H_

#include <cstddef>
#include <cstdint>

// Decoder for the Oodle Kraken ("newLZ") block format used inside the PS5 package
// inner PFS image and FFPFSC payloads.

namespace Common::PkgKraken {

enum class DecodeStatus {
	Success               = 0,
	Malformed             = 1,
	UnsupportedEntropy    = 2,
	UnsupportedExcessMode = 3,
};

/// A single sub-chunk decodes at most 128 KiB.
inline constexpr int32_t kChunkSize = 0x20000;

/// A whole block decodes at most 256 KiB (two sub-chunks).
inline constexpr int32_t kMaxBlockSize = 0x40000;

/// Decodes one whole block into dst. flags carries the per-sub-chunk type bits
/// (see the kChunk* constants in the implementation): low nibble describes the
/// first sub-chunk, high nibble the second. firstChunkComp is the compressed
/// size of the first sub-chunk and is only needed when the block spans two
/// sub-chunks (its output exceeds kChunkSize).
DecodeStatus DecodeBlock(const uint8_t* payload, size_t payloadSize, uint32_t flags, int32_t firstChunkComp,
                         uint8_t* dst, size_t dstSize);

} // namespace Common::PkgKraken

#endif /* KYTY_COMMON_PKGKRAKEN_H_ */
