#include "common/pkgKraken.h"

#include <algorithm>
#include <array>
#include <bit>
#include <vector>

// Port of ProsperoPkgTool's clean-room Oodle Kraken ("newLZ") block decoder
// (MIT, pearlxcore/ProsperoPkgTool, Compression/KrakenDecoder.cs).

namespace Common::PkgKraken {

namespace {

using u8  = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;

constexpr int kSeedSize = 8;

// Per-chunk flag bits describing how a multi-sub-chunk block is laid out.
constexpr int kChunk0SubLiteral = 0x01;
constexpr int kChunk0IsNewLz    = 0x02;
constexpr int kChunk1SubLiteral = 0x10;
constexpr int kChunk1IsNewLz    = 0x20;
constexpr int kChunk1RestartBit = 0x40;

// ------------------------------------------------------------------ helpers --

inline u8 At(const std::vector<u8>& b, int i) {
	return static_cast<u32>(i) < static_cast<u32>(b.size()) ? b[i] : 0;
}

inline u32 ReadLE32(const std::vector<u8>& b, int off) {
	u32 r = 0;
	for (int i = 0; i < 4; i++) {
		if (static_cast<u32>(off + i) < static_cast<u32>(b.size())) {
			r |= static_cast<u32>(b[off + i]) << (8 * i);
		}
	}
	return r;
}

inline u64 ReadLE64(const std::vector<u8>& b, int off) {
	u64 r = 0;
	for (int i = 0; i < 8; i++) {
		if (static_cast<u32>(off + i) < static_cast<u32>(b.size())) {
			r |= static_cast<u64>(b[off + i]) << (8 * i);
		}
	}
	return r;
}

inline void WriteLE32(std::vector<u8>& b, int off, u32 v) {
	for (int i = 0; i < 4; i++) {
		if (static_cast<u32>(off + i) < static_cast<u32>(b.size())) {
			b[off + i] = static_cast<u8>(v >> (8 * i));
		}
	}
}

inline void WriteLE64(std::vector<u8>& b, int off, u64 v) {
	for (int i = 0; i < 8; i++) {
		if (static_cast<u32>(off + i) < static_cast<u32>(b.size())) {
			b[off + i] = static_cast<u8>(v >> (8 * i));
		}
	}
}

// <bit> keeps these portable: MSVC has no __builtin_clz/__builtin_ctz, and
// every supported compiler lowers the std functions to lzcnt/bsr/tzcnt.
inline int CountLeadingZeros32(u32 x) {
	return std::countl_zero(x);
}
inline int CountTrailingZeros32(u32 x) {
	return std::countr_zero(x);
}
inline int MostSignificantBit(u32 x) {
	return x == 0 ? 0 : 31 - CountLeadingZeros32(x);
}
inline int LeastSignificantBit(u32 x) {
	return x == 0 ? 0 : CountTrailingZeros32(x);
}
inline int CountLeadingZeros(u32 x) {
	return x == 0 ? 31 : CountLeadingZeros32(x);
}

inline u32 RotLeft32(u32 x, int n) {
	return (x << n) | (x >> (32 - n));
}

// Manual byte shuffles: MSVC has no __builtin_bswap, and every compiler
// pattern-matches these into a single bswap instruction.
inline u32 BSwap32(u32 v) {
	return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
inline u64 BSwap64(u64 v) {
	return (static_cast<u64>(BSwap32(static_cast<u32>(v))) << 32) |
	       BSwap32(static_cast<u32>(v >> 32));
}

// --------------------------------------------------------------- BitReader --

// MSB-first bit reader with a 24-bit refill window; works both forward and
// backward over the same byte range.
struct BitReader {
	const std::vector<u8>* data = nullptr;
	int                     P      = 0; // current byte index
	int                     Bound  = 0; // fwd: exclusive high bound; bwd: inclusive low bound
	u32                     Bits   = 0;
	int                     BitPos = 24;
	bool                    backward = false;

	u8 DataAt(int i) const {
		return static_cast<u32>(i) < static_cast<u32>(data->size()) ? (*data)[i] : 0;
	}

	static BitReader MakeForward(const std::vector<u8>& d, int start, int end) {
		BitReader r;
		r.data     = &d;
		r.P        = start;
		r.Bound    = end;
		r.Bits     = 0;
		r.BitPos   = 24;
		r.backward = false;
		r.RefillForward();
		return r;
	}

	static BitReader MakeBackward(const std::vector<u8>& d, int low, int high) {
		BitReader r;
		r.data     = &d;
		r.P        = high;
		r.Bound    = low;
		r.Bits     = 0;
		r.BitPos   = 24;
		r.backward = true;
		r.RefillBackward();
		return r;
	}

	void Refill() {
		if (backward) {
			RefillBackward();
		} else {
			RefillForward();
		}
	}

	void RefillForward() {
		while (BitPos > 0) {
			Bits |= static_cast<u32>(P < Bound ? DataAt(P) : 0) << BitPos;
			BitPos -= 8;
			P++;
		}
	}

	void RefillBackward() {
		while (BitPos > 0) {
			P--;
			Bits |= static_cast<u32>(P >= Bound ? DataAt(P) : 0) << BitPos;
			BitPos -= 8;
		}
	}

	int ReadBit() {
		Refill();
		int r = static_cast<int>(Bits >> 31);
		Bits <<= 1;
		BitPos += 1;
		return r;
	}

	int ReadBitNoRefill() {
		int r = static_cast<int>(Bits >> 31);
		Bits <<= 1;
		BitPos += 1;
		return r;
	}

	u32 ReadBitsNoRefill(int n) {
		u32 r = Bits >> ((32 - n) & 31);
		Bits <<= n;
		BitPos += n;
		return r;
	}

	u32 ReadBitsNoRefillZero(int n) {
		u32 r = Bits >> 1 >> (31 - n);
		Bits <<= n;
		BitPos += n;
		return r;
	}

	int ReadFluff(int numSymbols) {
		if (numSymbols == 256) {
			return 0;
		}
		int x = 257 - numSymbols;
		if (x > numSymbols) {
			x = numSymbols;
		}
		x *= 2;
		int  y = MostSignificantBit(static_cast<u32>(x - 1)) + 1;
		u32  v = Bits >> (32 - y);
		u32  z = static_cast<u32>((1 << y) - x);
		if ((v >> 1) >= z) {
			Bits <<= y;
			BitPos += y;
			return static_cast<int>(v - z);
		}
		Bits <<= (y - 1);
		BitPos += (y - 1);
		return static_cast<int>(v >> 1);
	}

	u32 ReadExtra(int n) {
		u32 rv;
		if (n <= 24) {
			rv = ReadBitsNoRefillZero(n);
		} else {
			rv = ReadBitsNoRefill(24) << (n - 24);
			RefillForward();
			rv += ReadBitsNoRefill(n - 24);
		}
		RefillForward();
		return rv;
	}

	u32 ReadExtraBackward(int n) {
		u32 rv;
		if (n <= 24) {
			rv = ReadBitsNoRefillZero(n);
		} else {
			rv = ReadBitsNoRefill(24) << (n - 24);
			RefillBackward();
			rv += ReadBitsNoRefill(n - 24);
		}
		RefillBackward();
		return rv;
	}

	u32 ReadDistance(u32 v) {
		u32 w, m, rv;
		int n;
		if (v < 0xF0) {
			n  = static_cast<int>(v >> 4) + 4;
			w  = RotLeft32(Bits | 1, n);
			BitPos += n;
			m  = (2u << n) - 1;
			Bits = w & ~m;
			rv = ((w & m) << 4) + (v & 0xF) - 248;
		} else {
			n  = static_cast<int>(v - 0xF0) + 4;
			w  = RotLeft32(Bits | 1, n);
			BitPos += n;
			m  = (2u << n) - 1;
			Bits = w & ~m;
			rv = 8322816 + ((w & m) << 12);
			RefillForward();
			rv += Bits >> 20;
			BitPos += 12;
			Bits <<= 12;
		}
		RefillForward();
		return rv;
	}

	u32 ReadDistanceBackward(u32 v) {
		u32 w, m, rv;
		int n;
		if (v < 0xF0) {
			n  = static_cast<int>(v >> 4) + 4;
			w  = RotLeft32(Bits | 1, n);
			BitPos += n;
			m  = (2u << n) - 1;
			Bits = w & ~m;
			rv = ((w & m) << 4) + (v & 0xF) - 248;
		} else {
			n  = static_cast<int>(v - 0xF0) + 4;
			w  = RotLeft32(Bits | 1, n);
			BitPos += n;
			m  = (2u << n) - 1;
			Bits = w & ~m;
			rv = 8322816 + ((w & m) << 12);
			RefillBackward();
			rv += Bits >> 20;
			BitPos += 12;
			Bits <<= 12;
		}
		RefillBackward();
		return rv;
	}

	bool ReadLength(u32& v) {
		v = 0;
		int n = 31 - MostSignificantBit(Bits);
		if (n > 12) {
			return false;
		}
		BitPos += n;
		Bits <<= n;
		RefillForward();
		n += 7;
		BitPos += n;
		v = (Bits >> (32 - n)) - 64;
		Bits <<= n;
		RefillForward();
		return true;
	}

	bool ReadLengthBackward(u32& v) {
		v = 0;
		int n = 31 - MostSignificantBit(Bits);
		if (n > 12) {
			return false;
		}
		BitPos += n;
		Bits <<= n;
		RefillBackward();
		n += 7;
		BitPos += n;
		v = (Bits >> (32 - n)) - 64;
		Bits <<= n;
		RefillBackward();
		return true;
	}
};

// ---------------------------------------------------- Golomb-Rice tables ----

constexpr u32 kRiceValue[256] = {
    0x80000000, 0x00000007, 0x10000006, 0x00000006, 0x20000005, 0x00000105, 0x10000005, 0x00000005,
    0x30000004, 0x00000204, 0x10000104, 0x00000104, 0x20000004, 0x00010004, 0x10000004, 0x00000004,
    0x40000003, 0x00000303, 0x10000203, 0x00000203, 0x20000103, 0x00010103, 0x10000103, 0x00000103,
    0x30000003, 0x00020003, 0x10010003, 0x00010003, 0x20000003, 0x01000003, 0x10000003, 0x00000003,
    0x50000002, 0x00000402, 0x10000302, 0x00000302, 0x20000202, 0x00010202, 0x10000202, 0x00000202,
    0x30000102, 0x00020102, 0x10010102, 0x00010102, 0x20000102, 0x01000102, 0x10000102, 0x00000102,
    0x40000002, 0x00030002, 0x10020002, 0x00020002, 0x20010002, 0x01010002, 0x10010002, 0x00010002,
    0x30000002, 0x02000002, 0x11000002, 0x01000002, 0x20000002, 0x00000012, 0x10000002, 0x00000002,
    0x60000001, 0x00000501, 0x10000401, 0x00000401, 0x20000301, 0x00010301, 0x10000301, 0x00000301,
    0x30000201, 0x00020201, 0x10010201, 0x00010201, 0x20000201, 0x01000201, 0x10000201, 0x00000201,
    0x40000101, 0x00030101, 0x10020101, 0x00020101, 0x20010101, 0x01010101, 0x10010101, 0x00010101,
    0x30000101, 0x02000101, 0x11000101, 0x01000101, 0x20000101, 0x00000111, 0x10000101, 0x00000101,
    0x50000001, 0x00040001, 0x10030001, 0x00030001, 0x20020001, 0x01020001, 0x10020001, 0x00020001,
    0x30010001, 0x02010001, 0x11010001, 0x01010001, 0x20010001, 0x00010011, 0x10010001, 0x00010001,
    0x40000001, 0x03000001, 0x12000001, 0x02000001, 0x21000001, 0x01000011, 0x11000001, 0x01000001,
    0x30000001, 0x00000021, 0x10000011, 0x00000011, 0x20000001, 0x00001001, 0x10000001, 0x00000001,
    0x70000000, 0x00000600, 0x10000500, 0x00000500, 0x20000400, 0x00010400, 0x10000400, 0x00000400,
    0x30000300, 0x00020300, 0x10010300, 0x00010300, 0x20000300, 0x01000300, 0x10000300, 0x00000300,
    0x40000200, 0x00030200, 0x10020200, 0x00020200, 0x20010200, 0x01010200, 0x10010200, 0x00010200,
    0x30000200, 0x02000200, 0x11000200, 0x01000200, 0x20000200, 0x00000210, 0x10000200, 0x00000200,
    0x50000100, 0x00040100, 0x10030100, 0x00030100, 0x20020100, 0x01020100, 0x10020100, 0x00020100,
    0x30010100, 0x02010100, 0x11010100, 0x01010100, 0x20010100, 0x00010110, 0x10010100, 0x00010100,
    0x40000100, 0x03000100, 0x12000100, 0x02000100, 0x21000100, 0x01000110, 0x11000100, 0x01000100,
    0x30000100, 0x00000120, 0x10000110, 0x00000110, 0x20000100, 0x00001100, 0x10000100, 0x00000100,
    0x60000000, 0x00050000, 0x10040000, 0x00040000, 0x20030000, 0x01030000, 0x10030000, 0x00030000,
    0x30020000, 0x02020000, 0x11020000, 0x01020000, 0x20020000, 0x00020010, 0x10020000, 0x00020000,
    0x40010000, 0x03010000, 0x12010000, 0x02010000, 0x21010000, 0x01010010, 0x11010000, 0x01010000,
    0x30010000, 0x00010020, 0x10010010, 0x00010010, 0x20010000, 0x00011000, 0x10010000, 0x00010000,
    0x50000000, 0x04000000, 0x13000000, 0x03000000, 0x22000000, 0x02000010, 0x12000000, 0x02000000,
    0x31000000, 0x01000020, 0x11000010, 0x01000010, 0x21000000, 0x01001000, 0x11000000, 0x01000000,
    0x40000000, 0x00000030, 0x10000020, 0x00000020, 0x20000010, 0x00001010, 0x10000010, 0x00000010,
    0x30000000, 0x00002000, 0x10001000, 0x00001000, 0x20000000, 0x00100000, 0x10000000, 0x00000000,
};

constexpr u8 kRiceLength[256] = {
    0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 4, 5, 5, 6, 5, 6, 6, 7, 5, 6, 6, 7, 6, 7, 7, 8,
};

// ---------------------------------------------------- Golomb-Rice decoding --

struct GolombReader {
	const std::vector<u8>* Data   = nullptr;
	int                    P      = 0;
	int                    End    = 0;
	int                    BitPos = 0;
};

bool DecodeGolombRiceLengths(std::vector<u8>& dst, int size, GolombReader& br) {
	int p       = br.P;
	int pEnd    = br.End;
	int dstPos  = 0;
	int dstEnd  = size;
	if (p >= pEnd) {
		return false;
	}

	int count = -br.BitPos;
	u32 v     = static_cast<u32>(At(*br.Data, p++) & (255 >> br.BitPos));
	for (;;) {
		if (v == 0) {
			count += 8;
		} else {
			u32 x  = kRiceValue[v];
			u32 lo = static_cast<u32>(count) + (x & 0x0F0F0F0Fu);
			WriteLE32(dst, dstPos, lo);
			WriteLE32(dst, dstPos + 4, (x >> 4) & 0x0F0F0F0Fu);
			dstPos += kRiceLength[v];
			if (dstPos >= dstEnd) {
				break;
			}
			count = static_cast<int>(x >> 28);
		}
		if (p >= pEnd) {
			return false;
		}
		v = At(*br.Data, p++);
	}
	if (dstPos > dstEnd) {
		int nn = dstPos - dstEnd;
		do {
			v &= v - 1;
		} while (--nn != 0);
	}
	int bitpos = 0;
	if ((v & 1) == 0) {
		p--;
		int q = LeastSignificantBit(v);
		bitpos = 8 - q;
	}
	br.P      = p;
	br.BitPos = bitpos;
	return true;
}

bool DecodeGolombRiceBits(std::vector<u8>& dst, int size, int bitcount, GolombReader& br) {
	if (bitcount == 0) {
		return true;
	}
	int dstPos   = 0;
	int dstEnd   = size;
	int p        = br.P;
	int bitpos   = br.BitPos;

	int bitsRequired  = bitpos + bitcount * size;
	int bytesRequired = (bitsRequired + 7) >> 3;
	if (bytesRequired > br.End - p) {
		return false;
	}

	br.P      = p + (bitsRequired >> 3);
	br.BitPos = bitsRequired & 7;

	u64 bak = ReadLE64(dst, dstEnd);

	if (bitcount == 1) {
		do {
			u64 bits = static_cast<u8>(BSwap32(ReadLE32(*br.Data, p)) >> (24 - bitpos));
			p += 1;
			bits = (bits | (bits << 28)) & 0xF0000000Full;
			bits = (bits | (bits << 14)) & 0x3000300030003ull;
			bits = (bits | (bits << 7)) & 0x0101010101010101ull;
			u64 cur = ReadLE64(dst, dstPos);
			WriteLE64(dst, dstPos, cur * 2 + BSwap64(bits));
			dstPos += 8;
		} while (dstPos < dstEnd);
	} else if (bitcount == 2) {
		do {
			u64 bits = static_cast<uint16_t>(BSwap32(ReadLE32(*br.Data, p)) >> (16 - bitpos));
			p += 2;
			bits = (bits | (bits << 24)) & 0xFF000000FFull;
			bits = (bits | (bits << 12)) & 0xF000F000F000Full;
			bits = (bits | (bits << 6)) & 0x0303030303030303ull;
			u64 cur = ReadLE64(dst, dstPos);
			WriteLE64(dst, dstPos, cur * 4 + BSwap64(bits));
			dstPos += 8;
		} while (dstPos < dstEnd);
	} else { // bitcount == 3
		do {
			u64 bits = static_cast<u64>((BSwap32(ReadLE32(*br.Data, p)) >> (8 - bitpos)) & 0xFFFFFF);
			p += 3;
			bits = (bits | (bits << 20)) & 0xFFF00000Full;
			bits = (bits | (bits << 10)) & 0x3F003F003F003Full;
			bits = (bits | (bits << 5)) & 0x0707070707070707ull;
			u64 cur = ReadLE64(dst, dstPos);
			WriteLE64(dst, dstPos, cur * 8 + BSwap64(bits));
			dstPos += 8;
		} while (dstPos < dstEnd);
	}
	WriteLE64(dst, dstEnd, bak);
	return true;
}

// ----------------------------------------------------------- Huffman LUT ----

struct HuffLookup {
	std::array<u8, 2048 + 16> BitsToLen {};
	std::array<u8, 2048 + 16> BitsToSym {};
};

constexpr u32 kCodePrefixBase[12] = {
    0x0, 0x0, 0x2, 0x6, 0xE, 0x1E, 0x3E, 0x7E, 0xFE, 0x1FE, 0x2FE, 0x3FE,
};

int Reverse11(int v) {
	int r = 0;
	for (int k = 0; k < 11; k++) {
		r = (r << 1) | (v & 1);
		v >>= 1;
	}
	return r;
}

void ReverseBits2048(const std::array<u8, 2048 + 16>& input, std::array<u8, 2048 + 16>& output) {
	for (int i = 0; i < 2048; i++) {
		output[i] = input[Reverse11(i)];
	}
}

bool HuffBuildLookup(const u32 prefixBase[12], const u32 prefixCur[12], HuffLookup& lut,
                     const std::vector<u8>& syms) {
	u32 currslot = 0;
	for (u32 i = 1; i < 11; i++) {
		u32 start = prefixBase[i];
		u32 count = prefixCur[i] - start;
		if (count != 0) {
			u32 stepsize = 1u << static_cast<int>(11 - i);
			u32 numToSet = count << static_cast<int>(11 - i);
			if (currslot + numToSet > 2048) {
				return false;
			}
			for (u32 k = 0; k < numToSet; k++) {
				lut.BitsToLen[currslot + k] = static_cast<u8>(i);
			}
			int p = static_cast<int>(currslot);
			for (u32 j = 0; j != count; j++, p += static_cast<int>(stepsize)) {
				u8 fill = syms[start + j];
				for (u32 k = 0; k < stepsize; k++) {
					lut.BitsToSym[p + static_cast<int>(k)] = fill;
				}
			}
			currslot += numToSet;
		}
	}
	if (prefixCur[11] - prefixBase[11] != 0) {
		u32 numToSet = prefixCur[11] - prefixBase[11];
		if (currslot + numToSet > 2048) {
			return false;
		}
		for (u32 k = 0; k < numToSet; k++) {
			lut.BitsToLen[currslot + k] = 11;
		}
		std::copy_n(syms.begin() + prefixBase[11], numToSet, lut.BitsToSym.begin() + currslot);
		currslot += numToSet;
	}
	return currslot == 2048;
}

int HuffReadCodeLengthsOld(BitReader& bits, std::vector<u8>& syms, u32 codePrefix[12]) {
	if (bits.ReadBitNoRefill() != 0) {
		int sym        = 0;
		int codelen    = 0;
		int numSymbols = 0;
		int avgBitsX4  = 32;
		int forcedBits = static_cast<int>(bits.ReadBitsNoRefill(2));
		u32 thres      = 1u << (31 - static_cast<int>(20u >> forcedBits));
		int n;
		bool skip = bits.ReadBit() != 0;

		for (;;) {
			if (!skip) {
				if ((bits.Bits & 0xFF000000u) == 0) {
					return -1;
				}
				sym += static_cast<int>(bits.ReadBitsNoRefill(2 * (CountLeadingZeros(bits.Bits) + 1))) - 2 + 1;
				if (sym >= 256) {
					break;
				}
			}
			skip = false;

			bits.Refill();
			if ((bits.Bits & 0xFF000000u) == 0) {
				return -1;
			}
			n = static_cast<int>(bits.ReadBitsNoRefill(2 * (CountLeadingZeros(bits.Bits) + 1))) - 2 + 1;
			if (sym + n > 256) {
				return -1;
			}
			bits.Refill();
			numSymbols += n;
			do {
				if (bits.Bits < thres) {
					return -1;
				}
				int lz = CountLeadingZeros(bits.Bits);
				int v  = static_cast<int>(bits.ReadBitsNoRefill(lz + forcedBits + 1)) + ((lz - 1) << forcedBits);
				codelen = (-(v & 1) ^ (v >> 1)) + ((avgBitsX4 + 2) >> 2);
				if (codelen < 1 || codelen > 11) {
					return -1;
				}
				avgBitsX4 = codelen + ((3 * avgBitsX4 + 2) >> 2);
				bits.Refill();
				syms[codePrefix[codelen]++] = static_cast<u8>(sym++);
			} while (--n != 0);

			if (sym == 256) {
				break;
			}
		}
		return (sym == 256 && numSymbols >= 2) ? numSymbols : -1;
	} else {
		int numSymbols = static_cast<int>(bits.ReadBitsNoRefill(8));
		if (numSymbols == 0) {
			return -1;
		}
		if (numSymbols == 1) {
			syms[0] = static_cast<u8>(bits.ReadBitsNoRefill(8));
		} else {
			int codelenBits = static_cast<int>(bits.ReadBitsNoRefill(3));
			if (codelenBits > 4) {
				return -1;
			}
			for (int i = 0; i < numSymbols; i++) {
				bits.Refill();
				int sym     = static_cast<int>(bits.ReadBitsNoRefill(8));
				int codelen = static_cast<int>(bits.ReadBitsNoRefillZero(codelenBits)) + 1;
				if (codelen > 11) {
					return -1;
				}
				syms[codePrefix[codelen]++] = static_cast<u8>(sym);
			}
		}
		return numSymbols;
	}
}

struct HuffRange {
	int Symbol;
	int Num;
};

int HuffConvertToRanges(std::vector<HuffRange>& range, int numSymbols, int p, const std::vector<u8>& symlen,
                        int symlenOff, BitReader& bits) {
	int numRanges = p >> 1;
	int v;
	int symIdx = 0;

	if ((p & 1) != 0) {
		bits.Refill();
		v = symlen[symlenOff++];
		if (v >= 8) {
			return -1;
		}
		symIdx = static_cast<int>(bits.ReadBitsNoRefill(v + 1)) + (1 << (v + 1)) - 1;
	}
	int symsUsed = 0;

	for (int i = 0; i < numRanges; i++) {
		bits.Refill();
		v = symlen[symlenOff];
		if (v >= 9) {
			return -1;
		}
		int num = static_cast<int>(bits.ReadBitsNoRefillZero(v)) + (1 << v);
		v = symlen[symlenOff + 1];
		if (v >= 8) {
			return -1;
		}
		int space = static_cast<int>(bits.ReadBitsNoRefill(v + 1)) + (1 << (v + 1)) - 1;
		range[i].Symbol = symIdx;
		range[i].Num    = num;
		symsUsed += num;
		symIdx += num + space;
		symlenOff += 2;
	}

	if (symIdx >= 256 || symsUsed >= numSymbols || symIdx + numSymbols - symsUsed > 256) {
		return -1;
	}

	range[numRanges].Symbol = symIdx;
	range[numRanges].Num    = numSymbols - symsUsed;
	return numRanges + 1;
}

int HuffReadCodeLengthsNew(BitReader& bits, std::vector<u8>& syms, u32 codePrefix[12]) {
	int forcedBits = static_cast<int>(bits.ReadBitsNoRefill(2));
	int numSymbols = static_cast<int>(bits.ReadBitsNoRefill(8)) + 1;
	int fluff      = bits.ReadFluff(numSymbols);

	std::vector<u8> codeLen(512 + 16, 0);
	GolombReader     br2;
	br2.Data   = bits.data;
	br2.BitPos = (bits.BitPos - 24) & 7;
	br2.End    = bits.Bound;
	br2.P      = bits.P - ((24 - bits.BitPos + 7) >> 3);

	if (!DecodeGolombRiceLengths(codeLen, numSymbols + fluff, br2)) {
		return -1;
	}
	for (int z = 0; z < 16; z++) {
		codeLen[numSymbols + fluff + z] = 0;
	}
	if (!DecodeGolombRiceBits(codeLen, numSymbols, forcedBits, br2)) {
		return -1;
	}

	bits.BitPos = 24;
	bits.P      = br2.P;
	bits.Bits   = 0;
	bits.Refill();
	bits.Bits <<= br2.BitPos;
	bits.BitPos += br2.BitPos;

	u32 runningSum = 0x1e;
	for (int i = 0; i < numSymbols; i++) {
		int v = codeLen[i];
		v     = -(v & 1) ^ (v >> 1);
		int cl = v + static_cast<int>(runningSum >> 2) + 1;
		if (cl < 1 || cl > 11) {
			return -1;
		}
		codeLen[i]  = static_cast<u8>(cl);
		runningSum  = static_cast<u32>(static_cast<int>(runningSum) + v);
	}

	std::vector<HuffRange> range(128);
	int ranges = HuffConvertToRanges(range, numSymbols, fluff, codeLen, numSymbols, bits);
	if (ranges <= 0) {
		return -1;
	}

	int cp = 0;
	for (int i = 0; i < ranges; i++) {
		int sym = range[i].Symbol;
		int nn  = range[i].Num;
		do {
			syms[codePrefix[codeLen[cp++]]++] = static_cast<u8>(sym++);
		} while (--nn != 0);
	}
	return numSymbols;
}

// ---------------------------------------------------- Huffman core --------

struct HuffStreamReader {
	const std::vector<u8>* data    = nullptr;
	std::vector<u8>*       output  = nullptr;
	int                    Src     = 0;
	int                    SrcEnd  = 0;
	int                    SrcMid  = 0;
	int                    SrcMidOriginal = 0;
	u32                    SrcBits    = 0;
	u32                    SrcMidBits = 0;
	u32                    SrcEndBits = 0;
	int                    SrcBitpos    = 0;
	int                    SrcMidBitpos = 0;
	int                    SrcEndBitpos = 0;
	int                    OutOff = 0;
	int                    OutEnd = 0;
};

bool DecodeHuffmanCore(HuffStreamReader& hr, const HuffLookup& lut) {
	const std::vector<u8>& data  = *hr.data;
	std::vector<u8>&       outp  = *hr.output;
	const auto&             b2len = lut.BitsToLen;
	const auto&             b2sym = lut.BitsToSym;

	int  src           = hr.Src;
	u32  srcBits       = hr.SrcBits;
	int  srcBitpos     = hr.SrcBitpos;
	int  srcMid        = hr.SrcMid;
	u32  srcMidBits    = hr.SrcMidBits;
	int  srcMidBitpos  = hr.SrcMidBitpos;
	int  srcEnd        = hr.SrcEnd;
	u32  srcEndBits    = hr.SrcEndBits;
	int  srcEndBitpos  = hr.SrcEndBitpos;
	int  dst           = hr.OutOff;
	int  dstEnd        = hr.OutEnd;

	if (src > srcMid) {
		return false;
	}

	int k, n;
	for (;;) {
		if (dst >= dstEnd) {
			break;
		}

		if (srcMid - src <= 1) {
			if (srcMid - src == 1) {
				srcBits |= static_cast<u32>(data[src]) << srcBitpos;
			}
		} else {
			srcBits |= static_cast<u32>(data[src] | (data[src + 1] << 8)) << srcBitpos;
		}
		k = static_cast<int>(srcBits & 0x7FF);
		n = b2len[k];
		srcBitpos -= n;
		srcBits >>= n;
		outp[dst++] = b2sym[k];
		src += (7 - srcBitpos) >> 3;
		srcBitpos &= 7;

		if (dst < dstEnd) {
			if (srcEnd - srcMid <= 1) {
				if (srcEnd - srcMid == 1) {
					srcEndBits |= static_cast<u32>(data[srcMid]) << srcEndBitpos;
					srcMidBits |= static_cast<u32>(data[srcMid]) << srcMidBitpos;
				}
			} else {
				u32 vv = static_cast<u32>(data[srcEnd - 2] | (data[srcEnd - 1] << 8));
				srcEndBits |= (((vv >> 8) | (vv << 8)) & 0xFFFFu) << srcEndBitpos;
				srcMidBits |= static_cast<u32>(data[srcMid] | (data[srcMid + 1] << 8)) << srcMidBitpos;
			}
			k = static_cast<int>(srcEndBits & 0x7FF);
			n = b2len[k];
			outp[dst++] = b2sym[k];
			srcEndBitpos -= n;
			srcEndBits >>= n;
			srcEnd -= (7 - srcEndBitpos) >> 3;
			srcEndBitpos &= 7;
			if (dst < dstEnd) {
				k = static_cast<int>(srcMidBits & 0x7FF);
				n = b2len[k];
				outp[dst++] = b2sym[k];
				srcMidBitpos -= n;
				srcMidBits >>= n;
				srcMid += (7 - srcMidBitpos) >> 3;
				srcMidBitpos &= 7;
			}
		}
		if (src > srcMid || srcMid > srcEnd) {
			return false;
		}
	}
	if (src != hr.SrcMidOriginal || srcEnd != srcMid) {
		return false;
	}
	return true;
}

int DecodeHuffman(const std::vector<u8>& src, int srcStart, int srcSize, std::vector<u8>& output, int outputSize,
                  int type) {
	int       srcEnd = srcStart + srcSize;
	BitReader bits   = BitReader::MakeForward(src, srcStart, srcEnd);

	u32             codePrefix[12];
	std::copy_n(kCodePrefixBase, 12, codePrefix);
	std::vector<u8> syms(1280, 0);

	int numSyms;
	if (bits.ReadBitNoRefill() == 0) {
		numSyms = HuffReadCodeLengthsOld(bits, syms, codePrefix);
	} else if (bits.ReadBitNoRefill() == 0) {
		numSyms = HuffReadCodeLengthsNew(bits, syms, codePrefix);
	} else {
		return -1;
	}

	if (numSyms < 1) {
		return -1;
	}

	int sp = bits.P - ((24 - bits.BitPos) / 8);

	if (numSyms == 1) {
		u8 fill = syms[0];
		for (int i = 0; i < outputSize; i++) {
			output[i] = fill;
		}
		return srcSize;
	}

	HuffLookup lut;
	if (!HuffBuildLookup(kCodePrefixBase, codePrefix, lut, syms)) {
		return -1;
	}

	HuffLookup rev;
	ReverseBits2048(lut.BitsToLen, rev.BitsToLen);
	ReverseBits2048(lut.BitsToSym, rev.BitsToSym);

	if (type == 1) {
		if (sp + 3 > srcEnd) {
			return -1;
		}
		int splitMid = src[sp] | (src[sp + 1] << 8);
		sp += 2;
		HuffStreamReader hr;
		hr.data           = &src;
		hr.output         = &output;
		hr.OutOff         = 0;
		hr.OutEnd         = outputSize;
		hr.Src            = sp;
		hr.SrcEnd         = srcEnd;
		hr.SrcMid         = sp + splitMid;
		hr.SrcMidOriginal = sp + splitMid;
		if (!DecodeHuffmanCore(hr, rev)) {
			return -1;
		}
	} else {
		if (sp + 6 > srcEnd) {
			return -1;
		}
		int halfOut  = (outputSize + 1) >> 1;
		int splitMid = src[sp] | (src[sp + 1] << 8) | (src[sp + 2] << 16);
		sp += 3;
		if (splitMid > srcEnd - sp) {
			return -1;
		}
		int srcMid    = sp + splitMid;
		int splitLeft = src[sp] | (src[sp + 1] << 8);
		sp += 2;
		if (srcMid - sp < splitLeft + 2 || srcEnd - srcMid < 3) {
			return -1;
		}
		int splitRight = src[srcMid] | (src[srcMid + 1] << 8);
		if (srcEnd - (srcMid + 2) < splitRight + 2) {
			return -1;
		}

		HuffStreamReader hr1;
		hr1.data           = &src;
		hr1.output         = &output;
		hr1.OutOff         = 0;
		hr1.OutEnd         = halfOut;
		hr1.Src            = sp;
		hr1.SrcEnd         = srcMid;
		hr1.SrcMid         = sp + splitLeft;
		hr1.SrcMidOriginal = sp + splitLeft;
		if (!DecodeHuffmanCore(hr1, rev)) {
			return -1;
		}

		HuffStreamReader hr2;
		hr2.data           = &src;
		hr2.output         = &output;
		hr2.OutOff         = halfOut;
		hr2.OutEnd         = outputSize;
		hr2.Src            = srcMid + 2;
		hr2.SrcEnd         = srcEnd;
		hr2.SrcMid         = srcMid + 2 + splitRight;
		hr2.SrcMidOriginal = srcMid + 2 + splitRight;
		if (!DecodeHuffmanCore(hr2, rev)) {
			return -1;
		}
	}
	return srcSize;
}

// --------------------------------------------------- DecodeBytes ----------

// Returns the number of source bytes consumed, or -1 malformed / -2 unsupported type.
int DecodeBytes(const std::vector<u8>& src, int sp, int srcEnd, int outputCap, std::vector<u8>& output,
                int& decodedSize) {
	output.clear();
	decodedSize = 0;
	int srcOrg  = sp;

	if (srcEnd - sp < 2) {
		return -1;
	}

	int chunkType = (src[sp] >> 4) & 0x7;
	int srcSize, dstSize;

	if (chunkType == 0) {
		if (src[sp] >= 0x80) {
			srcSize = ((src[sp] << 8) | src[sp + 1]) & 0xFFF;
			sp += 2;
		} else {
			if (srcEnd - sp < 3) {
				return -1;
			}
			srcSize = (src[sp] << 16) | (src[sp + 1] << 8) | src[sp + 2];
			if ((srcSize & ~0x3FFFF) != 0) {
				return -1;
			}
			sp += 3;
		}
		if (srcSize > outputCap || srcEnd - sp < srcSize) {
			return -1;
		}
		output.assign(src.begin() + sp, src.begin() + sp + srcSize);
		decodedSize = srcSize;
		return sp + srcSize - srcOrg;
	}

	if (src[sp] >= 0x80) {
		if (srcEnd - sp < 3) {
			return -1;
		}
		u32 bits = static_cast<u32>((src[sp] << 16) | (src[sp + 1] << 8) | src[sp + 2]);
		srcSize  = static_cast<int>(bits & 0x3FF);
		dstSize  = static_cast<int>(srcSize + ((bits >> 10) & 0x3FF) + 1);
		sp += 3;
	} else {
		if (srcEnd - sp < 5) {
			return -1;
		}
		u32 bits = static_cast<u32>((src[sp + 1] << 24) | (src[sp + 2] << 16) | (src[sp + 3] << 8) | src[sp + 4]);
		srcSize  = static_cast<int>(bits & 0x3FFFF);
		dstSize  = static_cast<int>((((bits >> 18) | (static_cast<u32>(src[sp]) << 14)) & 0x3FFFF) + 1);
		if (srcSize >= dstSize) {
			return -1;
		}
		sp += 5;
	}
	if (srcEnd - sp < srcSize || dstSize > outputCap) {
		return -1;
	}

	output.assign(dstSize, 0);
	int used;
	switch (chunkType) {
		case 2:
		case 4:
			used = DecodeHuffman(src, sp, srcSize, output, dstSize, chunkType >> 1);
			break;
		default:
			return -2;
	}
	if (used != srcSize) {
		return -1;
	}
	decodedSize = dstSize;
	return sp + srcSize - srcOrg;
}

// --------------------------------------------------- LZ streams -----------

struct LzStreams {
	std::vector<u8>  Literals;
	int              LiteralCount = 0;
	std::vector<u8>  Commands;
	int              CommandCount = 0;
	std::vector<i32> Distances;
	int              DistanceCount = 0;
	std::vector<i32> Lengths;
	int              LengthCount = 0;
};

void CombineScaledDistances(std::vector<i32>& offs, int count, int scale, const std::vector<u8>& extra) {
	for (int i = 0; i < count; i++) {
		offs[i] = static_cast<int8_t>(extra[i]) - offs[i] * scale;
	}
}

bool UnpackOffsets(const std::vector<u8>& src, int bsBegin, int bsEnd, bool excessFlag, int excessCount,
                   const std::vector<u8>& packedOffs, int offsCount, int offsScaling,
                   const std::vector<u8>& packedOffsExtra, const std::vector<u8>& packedLitLen, int lenCount,
                   std::vector<i32>& offsStream, std::vector<i32>& lenStream) {
	BitReader fwd = BitReader::MakeForward(src, bsBegin, bsEnd);
	BitReader bwd = BitReader::MakeBackward(src, bsBegin, bsEnd);

	int u32LenStreamSize = 0;
	if (!excessFlag) {
		if (bwd.Bits < 0x2000u) {
			return false;
		}
		int nn = 31 - MostSignificantBit(bwd.Bits);
		bwd.BitPos += nn;
		bwd.Bits <<= nn;
		bwd.RefillBackward();
		nn++;
		u32LenStreamSize = static_cast<int>((bwd.Bits >> (32 - nn)) - 1);
		bwd.BitPos += nn;
		bwd.Bits <<= nn;
		bwd.RefillBackward();
	} else {
		for (int q = 0; q < lenCount; q++) {
			if (packedLitLen[q] == 255) {
				u32LenStreamSize++;
			}
		}
	}

	if (offsScaling == 0) {
		int i = 0;
		while (i < offsCount) {
			offsStream[i] = -static_cast<i32>(fwd.ReadDistance(packedOffs[i]));
			i++;
			if (i >= offsCount) {
				break;
			}
			offsStream[i] = -static_cast<i32>(bwd.ReadDistanceBackward(packedOffs[i]));
			i++;
		}
	} else {
		int i = 0;
		while (i < offsCount) {
			u32 cmd = packedOffs[i];
			if ((cmd >> 3) > 26) {
				return false;
			}
			u32 off = ((8u + (cmd & 7)) << static_cast<int>(cmd >> 3)) | fwd.ReadExtra(static_cast<int>(cmd >> 3));
			offsStream[i] = 8 - static_cast<int>(off);
			i++;
			if (i >= offsCount) {
				break;
			}
			cmd = packedOffs[i];
			if ((cmd >> 3) > 26) {
				return false;
			}
			off = ((8u + (cmd & 7)) << static_cast<int>(cmd >> 3)) |
			      bwd.ReadExtraBackward(static_cast<int>(cmd >> 3));
			offsStream[i] = 8 - static_cast<int>(off);
			i++;
		}
		if (offsScaling != 1) {
			CombineScaledDistances(offsStream, offsCount, offsScaling, packedOffsExtra);
		}
	}

	if (u32LenStreamSize > 512) {
		return false;
	}
	std::vector<u32> u32s(static_cast<size_t>(u32LenStreamSize));

	if (excessFlag) {
		BitReader ea = BitReader::MakeForward(src, bsEnd, bsEnd + excessCount);
		BitReader eb = BitReader::MakeBackward(src, bsEnd, bsEnd + excessCount);
		int       i  = 0;
		for (; i + 1 < u32LenStreamSize; i += 2) {
			if (!ea.ReadLength(u32s[i])) {
				return false;
			}
			if (!eb.ReadLengthBackward(u32s[i + 1])) {
				return false;
			}
		}
		if (i < u32LenStreamSize && !ea.ReadLength(u32s[i])) {
			return false;
		}
	} else {
		int i = 0;
		for (; i + 1 < u32LenStreamSize; i += 2) {
			if (!fwd.ReadLength(u32s[i])) {
				return false;
			}
			if (!bwd.ReadLengthBackward(u32s[i + 1])) {
				return false;
			}
		}
		if (i < u32LenStreamSize && !fwd.ReadLength(u32s[i])) {
			return false;
		}
	}

	int aSeam = fwd.P - ((24 - fwd.BitPos) >> 3);
	int bSeam = bwd.P + ((24 - bwd.BitPos) >> 3);
	if (aSeam != bSeam && !excessFlag) {
		return false;
	}

	int u = 0;
	for (int i = 0; i < lenCount; i++) {
		u32 v = packedLitLen[i];
		if (v == 255) {
			if (u >= u32LenStreamSize) {
				return false;
			}
			v = u32s[u++] + 255;
		}
		lenStream[i] = static_cast<int>(v) + 3;
	}
	return u == u32LenStreamSize;
}

int ReadLzTable(const std::vector<u8>& src, int& spRef, int srcEnd, u8* dst, int dstStart, int dstSize, int offset,
                LzStreams& lzt) {
	int sp = spRef;

	if (offset == 0) {
		if (srcEnd - sp < kSeedSize) {
			return -1;
		}
		std::copy_n(src.begin() + sp, kSeedSize, dst + dstStart);
		sp += kSeedSize;
	}

	bool excessFlag  = false;
	int  excessCount = 0;
	if (sp < srcEnd && (src[sp] & 0x80) != 0) {
		u8 flag = src[sp++];
		if ((flag & 0xC0) != 0x80) {
			return -1;
		}
		excessFlag  = true;
		excessCount = flag & 0x3F;
		if (excessCount > 0x1F) {
			if (sp >= srcEnd) {
				return -1;
			}
			excessCount += src[sp++] * 0x20;
		}
		srcEnd -= excessCount;
		if (srcEnd < sp) {
			return -1;
		}
	}

	int litCount = 0;
	int n        = DecodeBytes(src, sp, srcEnd, dstSize, lzt.Literals, litCount);
	if (n < 0) {
		return n;
	}
	sp += n;
	lzt.LiteralCount = litCount;

	int cmdCount = 0;
	n            = DecodeBytes(src, sp, srcEnd, dstSize, lzt.Commands, cmdCount);
	if (n < 0) {
		return n;
	}
	sp += n;
	lzt.CommandCount = cmdCount;

	if (srcEnd - sp < 3) {
		return -1;
	}

	int             offsScaling = 0;
	std::vector<u8> packedOffsExtra;
	std::vector<u8> packedOffs;
	int             offsCount = 0;

	if ((src[sp] & 0x80) != 0) {
		offsScaling = src[sp] - 127;
		sp++;
		n = DecodeBytes(src, sp, srcEnd, cmdCount, packedOffs, offsCount);
		if (n < 0) {
			return n;
		}
		sp += n;
		if (offsScaling != 1) {
			int extraCount = 0;
			n = DecodeBytes(src, sp, srcEnd, offsCount, packedOffsExtra, extraCount);
			if (n < 0) {
				return n;
			}
			if (extraCount != offsCount) {
				return -1;
			}
			sp += n;
		}
	} else {
		n = DecodeBytes(src, sp, srcEnd, cmdCount, packedOffs, offsCount);
		if (n < 0) {
			return n;
		}
		sp += n;
	}
	lzt.DistanceCount = offsCount;

	std::vector<u8> packedLitLen;
	int             lenCount = 0;
	n = DecodeBytes(src, sp, srcEnd, dstSize >> 2, packedLitLen, lenCount);
	if (n < 0) {
		return n;
	}
	sp += n;
	lzt.LengthCount = lenCount;

	lzt.Distances.assign(static_cast<size_t>(offsCount), 0);
	lzt.Lengths.assign(static_cast<size_t>(lenCount), 0);

	if (!UnpackOffsets(src, sp, srcEnd, excessFlag, excessCount, packedOffs, offsCount, offsScaling,
	                   packedOffsExtra, packedLitLen, lenCount, lzt.Distances, lzt.Lengths)) {
		return -1;
	}
	spRef = sp;
	return sp;
}

bool ProcessLzRunsRaw(const LzStreams& lzt, u8* dst, int dstPos, int dstEnd, int dstStart) {
	const std::vector<u8>&  cmd    = lzt.Commands;
	int                     cmdPos = 0;
	int                     cmdEnd = lzt.CommandCount;
	const std::vector<i32>& len    = lzt.Lengths;
	int                     lenPos = 0;
	int                     lenEnd = lzt.LengthCount;
	const std::vector<u8>&  lit    = lzt.Literals;
	int                     litPos = 0;
	int                     litEnd = lzt.LiteralCount;
	const std::vector<i32>& offs   = lzt.Distances;
	int                     offsPos = 0;
	int                     offsEnd = lzt.DistanceCount;

	int recent[7] = {0, 0, 0, -8, -8, -8, 0};

	while (cmdPos < cmdEnd) {
		u32 f         = cmd[cmdPos++];
		u32 litlen    = f & 3;
		int offsIndex = static_cast<int>(f >> 6);
		u32 matchlen  = (f >> 2) & 0xF;

		if (litlen == 3) {
			if (lenPos >= lenEnd) {
				return false;
			}
			litlen = static_cast<u32>(len[lenPos++]);
		}
		recent[6] = offsPos < offsEnd ? offs[offsPos] : 0;

		if (litlen != 0) {
			if (litPos + litlen > static_cast<u32>(litEnd) || dstPos + litlen > static_cast<u32>(dstEnd)) {
				return false;
			}
			for (u32 c = 0; c < litlen; c++) {
				dst[dstPos + c] = lit[litPos + c];
			}
			dstPos += static_cast<int>(litlen);
			litPos += static_cast<int>(litlen);
		}

		int offset = recent[offsIndex + 3];
		recent[offsIndex + 3] = recent[offsIndex + 2];
		recent[offsIndex + 2] = recent[offsIndex + 1];
		recent[offsIndex + 1] = recent[offsIndex + 0];
		recent[3]             = offset;

		offsPos += ((offsIndex + 1) & 4) >> 2;

		if (dstPos + offset < dstStart) {
			return false;
		}
		int copyFrom = dstPos + offset;

		u32 actual;
		if (matchlen != 15) {
			actual = matchlen + 2;
		} else {
			if (lenPos >= lenEnd) {
				return false;
			}
			actual = 14 + static_cast<u32>(len[lenPos++]);
		}
		if (dstPos + actual > static_cast<u32>(dstEnd)) {
			return false;
		}
		for (u32 c = 0; c < actual; c++) {
			dst[dstPos + c] = dst[copyFrom + c];
		}
		dstPos += static_cast<int>(actual);
	}

	if (offsPos != offsEnd || lenPos != lenEnd) {
		return false;
	}
	int finalLen = dstEnd - dstPos;
	if (finalLen != litEnd - litPos) {
		return false;
	}
	for (int c = 0; c < finalLen; c++) {
		dst[dstPos + c] = lit[litPos + c];
	}
	return true;
}

bool ProcessLzRunsSub(const LzStreams& lzt, u8* dst, int dstPos, int dstEnd, int dstStart) {
	const std::vector<u8>&  cmd    = lzt.Commands;
	int                     cmdPos = 0;
	int                     cmdEnd = lzt.CommandCount;
	const std::vector<i32>& len    = lzt.Lengths;
	int                     lenPos = 0;
	int                     lenEnd = lzt.LengthCount;
	const std::vector<u8>&  lit    = lzt.Literals;
	int                     litPos = 0;
	int                     litEnd = lzt.LiteralCount;
	const std::vector<i32>& offs   = lzt.Distances;
	int                     offsPos = 0;
	int                     offsEnd = lzt.DistanceCount;

	int recent[7] = {0, 0, 0, -8, -8, -8, 0};
	int lastOffset = -8;

	while (cmdPos < cmdEnd) {
		u32 f         = cmd[cmdPos++];
		u32 litlen    = f & 3;
		int offsIndex = static_cast<int>(f >> 6);
		u32 matchlen  = (f >> 2) & 0xF;

		if (litlen == 3) {
			if (lenPos >= lenEnd) {
				return false;
			}
			litlen = static_cast<u32>(len[lenPos++]);
		}
		recent[6] = offsPos < offsEnd ? offs[offsPos] : 0;

		if (litlen != 0) {
			if (litPos + litlen > static_cast<u32>(litEnd) || dstPos + litlen > static_cast<u32>(dstEnd)) {
				return false;
			}
			for (u32 c = 0; c < litlen; c++) {
				dst[dstPos + c] = static_cast<u8>(lit[litPos + c] + dst[dstPos + static_cast<int>(c) + lastOffset]);
			}
			dstPos += static_cast<int>(litlen);
			litPos += static_cast<int>(litlen);
		}

		int offset = recent[offsIndex + 3];
		recent[offsIndex + 3] = recent[offsIndex + 2];
		recent[offsIndex + 2] = recent[offsIndex + 1];
		recent[offsIndex + 1] = recent[offsIndex + 0];
		recent[3]             = offset;
		lastOffset            = offset;

		offsPos += ((offsIndex + 1) & 4) >> 2;

		if (dstPos + offset < dstStart) {
			return false;
		}
		int copyFrom = dstPos + offset;

		u32 actual;
		if (matchlen != 15) {
			actual = matchlen + 2;
		} else {
			if (lenPos >= lenEnd) {
				return false;
			}
			actual = 14 + static_cast<u32>(len[lenPos++]);
		}
		if (dstPos + actual > static_cast<u32>(dstEnd)) {
			return false;
		}
		for (u32 c = 0; c < actual; c++) {
			dst[dstPos + c] = dst[copyFrom + c];
		}
		dstPos += static_cast<int>(actual);
	}

	if (offsPos != offsEnd || lenPos != lenEnd) {
		return false;
	}
	int finalLen = dstEnd - dstPos;
	if (finalLen != litEnd - litPos) {
		return false;
	}
	for (int c = 0; c < finalLen; c++) {
		dst[dstPos + c] = static_cast<u8>(lit[litPos + c] + dst[dstPos + c + lastOffset]);
	}
	return true;
}

bool ProcessLzRuns(int mode, u8* dst, int dstStart, int dstSize, int offset, const LzStreams& lzt) {
	int dstEnd      = dstStart + dstSize;
	int start       = dstStart + (offset == 0 ? kSeedSize : 0);
	int dstBaseStart = dstStart - offset;
	if (mode == 1) {
		return ProcessLzRunsRaw(lzt, dst, start, dstEnd, dstBaseStart);
	}
	if (mode == 0) {
		return ProcessLzRunsSub(lzt, dst, start, dstEnd, dstBaseStart);
	}
	return false;
}

DecodeStatus DecodeChunk(const std::vector<u8>& src, int srcStart, int srcLen, u8* dst, int dstStart, int dstSize,
                         bool withSeed, int literalMode) {
	if (dstSize <= 0 || srcLen < 0 || srcStart + srcLen > static_cast<int>(src.size())) {
		return DecodeStatus::Malformed;
	}
	int srcEnd = srcStart + srcLen;
	int sp     = srcStart;
	int offset = withSeed ? 0 : dstStart;

	LzStreams streams;
	int       rc = ReadLzTable(src, sp, srcEnd, dst, dstStart, dstSize, offset, streams);
	if (rc < 0) {
		return rc == -2 ? DecodeStatus::UnsupportedEntropy : DecodeStatus::Malformed;
	}

	bool ok = ProcessLzRuns(literalMode, dst, dstStart, dstSize, offset, streams);
	return ok ? DecodeStatus::Success : DecodeStatus::Malformed;
}

DecodeStatus DecodeBareEntropy(const std::vector<u8>& src, int srcStart, int srcLen, u8* outBuf, int dstStart,
                               int dstLen) {
	if (srcLen < 0 || srcStart + srcLen > static_cast<int>(src.size()) || dstLen < 0) {
		return DecodeStatus::Malformed;
	}
	std::vector<u8> dec;
	int             decCount = 0;
	int             used     = DecodeBytes(src, srcStart, srcStart + srcLen, dstLen, dec, decCount);
	if (used < 0) {
		return used == -2 ? DecodeStatus::UnsupportedEntropy : DecodeStatus::Malformed;
	}
	if (used != srcLen || decCount != dstLen) {
		return DecodeStatus::Malformed;
	}
	std::copy_n(dec.begin(), dstLen, outBuf + dstStart);
	return DecodeStatus::Success;
}

DecodeStatus DecodeSubChunk(const std::vector<u8>& src, int srcStart, int srcLen, u8* outBuf, int dstStart,
                            int dstLen, bool newLz, bool restart, int litMode) {
	if (srcLen < 0 || srcStart + srcLen > static_cast<int>(src.size()) || dstLen < 0) {
		return DecodeStatus::Malformed;
	}
	if (srcLen == dstLen) {
		std::copy_n(src.begin() + srcStart, dstLen, outBuf + dstStart);
		return DecodeStatus::Success;
	}
	return newLz ? DecodeChunk(src, srcStart, srcLen, outBuf, dstStart, dstLen, restart, litMode)
	             : DecodeBareEntropy(src, srcStart, srcLen, outBuf, dstStart, dstLen);
}

} // namespace

DecodeStatus DecodeBlock(const uint8_t* payload, size_t payloadSize, uint32_t flags, int32_t firstChunkComp,
                         uint8_t* dst, size_t dstSize) {
	if (dstSize == 0) {
		return payloadSize == 0 ? DecodeStatus::Success : DecodeStatus::Malformed;
	}
	if (payload == nullptr || dst == nullptr) {
		return DecodeStatus::Malformed;
	}

	std::vector<u8> src(payload, payload + payloadSize);

	bool chunk0NewLz = (flags & kChunk0IsNewLz) != 0;
	int  litMode0    = (flags & kChunk0SubLiteral) != 0 ? 0 : 1;
	bool multiChunk  = dstSize > static_cast<size_t>(kChunkSize);

	DecodeStatus st;
	if (!multiChunk) {
		st = DecodeSubChunk(src, 0, static_cast<int>(payloadSize), dst, 0, static_cast<int>(dstSize), chunk0NewLz,
		                    true, litMode0);
	} else {
		if (firstChunkComp <= 0 || firstChunkComp > static_cast<int>(payloadSize)) {
			return DecodeStatus::Malformed;
		}

		bool chunk1NewLz = (flags & kChunk1IsNewLz) != 0;
		int  litMode1    = (flags & kChunk1SubLiteral) != 0 ? 0 : 1;
		int  chunk1Comp  = static_cast<int>(payloadSize) - firstChunkComp;
		int  chunk1Dst   = static_cast<int>(dstSize) - kChunkSize;

		st = DecodeSubChunk(src, 0, firstChunkComp, dst, 0, kChunkSize, chunk0NewLz, true, litMode0);
		if (st != DecodeStatus::Success) {
			return st;
		}

		st = DecodeSubChunk(src, firstChunkComp, chunk1Comp, dst, kChunkSize, chunk1Dst, chunk1NewLz,
		                    (flags & kChunk1RestartBit) != 0, litMode1);
	}

	return st;
}

} // namespace Common::PkgKraken
