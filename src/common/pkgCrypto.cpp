#include "common/pkgCrypto.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace Common::PkgCrypto {

namespace {

// ---------------------------------------------------------------- SHA-256 --

constexpr uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

inline uint32_t Rotr32(uint32_t value, unsigned bits) {
	return bits == 0 ? value : ((value >> bits) | (value << (32 - bits)));
}

inline uint64_t Rotr64(uint64_t value, unsigned bits) {
	return bits == 0 ? value : ((value >> bits) | (value << (64 - bits)));
}

inline uint64_t Rotl64(uint64_t value, unsigned bits) {
	return bits == 0 ? value : ((value << bits) | (value >> (64 - bits)));
}

inline uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) {
	return z ^ (x & (y ^ z));
}

inline uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) {
	return (x & y) | (z & (x | y));
}

inline uint32_t LoadBE32(const uint8_t* p) {
	return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
	       (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void StoreBE32(uint8_t* p, uint32_t v) {
	p[0] = static_cast<uint8_t>(v >> 24);
	p[1] = static_cast<uint8_t>(v >> 16);
	p[2] = static_cast<uint8_t>(v >> 8);
	p[3] = static_cast<uint8_t>(v);
}

struct Sha256State {
	uint32_t h[8] {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	uint64_t bytes = 0;

	void Compress(const uint8_t block[64]) {
		uint32_t w[64];
		for (int i = 0; i < 16; ++i) {
			w[i] = LoadBE32(block + 4 * i);
		}
		for (int i = 16; i < 64; ++i) {
			const uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
			const uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
		uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
		for (int i = 0; i < 64; ++i) {
			const uint32_t t1 =
			    hh + (Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25)) + Ch(e, f, g) + K256[i] + w[i];
			const uint32_t t2 = (Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22)) + Maj(a, b, c);
			hh = g;
			g = f;
			f = e;
			e = d + t1;
			d = c;
			c = b;
			b = a;
			a = t1 + t2;
		}
		h[0] += a;
		h[1] += b;
		h[2] += c;
		h[3] += d;
		h[4] += e;
		h[5] += f;
		h[6] += g;
		h[7] += hh;
	}

	void Update(const uint8_t* data, size_t size) {
		bytes += size;
		while (size >= 64) {
			Compress(data);
			data += 64;
			size -= 64;
		}
	}
};

// --------------------------------------------------------------- SHA3-256 --

// Keccak-f[1600]. Flat lane index is x + 5*y with x the column.
constexpr uint64_t KeccakRoundConstants[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

// Rotation offsets r[x + 5*y] of the rho step.
constexpr unsigned KeccakRotations[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20,
                                           3,  10, 43, 25, 39, 41, 45, 15, 21, 8,
                                           18, 2,  61, 56, 14};

// Destination lane of the pi step for each source lane: b[y + 5*((2x+3y)%5)].
constexpr int KeccakPiLane[25] = {0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22,
                                  23, 8, 18, 3, 13, 14, 24, 9, 19, 4};

void KeccakF(uint64_t state[25]) {
	uint64_t a[25];
	uint64_t b[25];
	std::memcpy(a, state, sizeof(a));
	for (int round = 0; round < 24; ++round) {
		// theta
		uint64_t c[5];
		for (int x = 0; x < 5; ++x) {
			c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
		}
		for (int x = 0; x < 5; ++x) {
			const uint64_t d = c[(x + 4) % 5] ^ Rotl64(c[(x + 1) % 5], 1);
			for (int y = 0; y < 25; y += 5) {
				a[x + y] ^= d;
			}
		}
		// rho and pi
		for (int i = 0; i < 25; ++i) {
			b[KeccakPiLane[i]] = Rotl64(a[i], KeccakRotations[i]);
		}
		// chi
		for (int y = 0; y < 25; y += 5) {
			for (int x = 0; x < 5; ++x) {
				a[x + y] = b[x + y] ^ ((~b[(x + 1) % 5 + y]) & b[(x + 2) % 5 + y]);
			}
		}
		// iota
		a[0] ^= KeccakRoundConstants[round];
	}
	std::memcpy(state, a, sizeof(a));
}

// ------------------------------------------------------------------- AES ---

constexpr uint8_t Sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

constexpr uint8_t InvSbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

inline uint8_t Xtime(uint8_t x) {
	return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

// GF(2^8) multiply with the AES polynomial; the factors used here are 9, 11, 13 and 14.
inline uint8_t MulGF(uint8_t x, uint8_t factor) {
	uint8_t result = 0;
	uint8_t a      = x;
	for (uint8_t f = factor; f != 0; f >>= 1) {
		if (f & 1) {
			result ^= a;
		}
		a = Xtime(a);
	}
	return result;
}

inline uint32_t SubWord(uint32_t w) {
	return (static_cast<uint32_t>(Sbox[(w >> 24) & 0xff]) << 24) |
	       (static_cast<uint32_t>(Sbox[(w >> 16) & 0xff]) << 16) |
	       (static_cast<uint32_t>(Sbox[(w >> 8) & 0xff]) << 8) | static_cast<uint32_t>(Sbox[w & 0xff]);
}

inline uint32_t RotWord(uint32_t w) {
	return (w << 8) | (w >> 24);
}

} // namespace

void Sha256(const uint8_t* data, size_t size, Digest digest) {
	Sha256State state;
	state.Update(data, size);
	// Padding: 0x80, zeros, then the 64-bit big-endian bit length in the last 8 bytes. The
	// message is extended to a whole number of 64-byte blocks.
	uint8_t tail[128];
	std::memset(tail, 0, sizeof(tail));
	const size_t rest = size % 64;
	std::memcpy(tail, data + size - rest, rest);
	tail[rest] = 0x80;
	const bool two_blocks = rest >= 56;
	const uint64_t bits = state.bytes * 8;
	StoreBE32(tail + 56 + (two_blocks ? 64 : 0), static_cast<uint32_t>(bits >> 32));
	StoreBE32(tail + 60 + (two_blocks ? 64 : 0), static_cast<uint32_t>(bits));
	state.Compress(tail);
	if (two_blocks) {
		state.Compress(tail + 64);
	}
	for (int i = 0; i < 8; ++i) {
		StoreBE32(digest + 4 * i, state.h[i]);
	}
}

void HmacSha256(const uint8_t* key, size_t key_size, const uint8_t* data, size_t size, Digest mac) {
	uint8_t block_key[64];
	std::memset(block_key, 0, sizeof(block_key));
	if (key_size > 64) {
		Sha256(key, key_size, block_key);
	} else {
		std::memcpy(block_key, key, key_size);
	}
	// All HMAC inputs in the package readers are small (tens of bytes), so two contiguous
	// buffers are simpler than streaming and just as correct.
	std::vector<uint8_t> inner_block(64 + size);
	for (int i = 0; i < 64; ++i) {
		inner_block[i] = block_key[i] ^ 0x36;
	}
	std::memcpy(inner_block.data() + 64, data, size);
	uint8_t inner_hash[32];
	Sha256(inner_block.data(), inner_block.size(), inner_hash);

	std::vector<uint8_t> outer_block(96);
	for (int i = 0; i < 64; ++i) {
		outer_block[i] = block_key[i] ^ 0x5c;
	}
	std::memcpy(outer_block.data() + 64, inner_hash, 32);
	Sha256(outer_block.data(), outer_block.size(), mac);
}

void Sha3_256(const uint8_t* data, size_t size, Digest digest) {
	// Rate 136 bytes (1088-bit rate / 512-bit capacity split for SHA3-256). The lanes are
	// little-endian per FIPS 202; only little-endian hosts are supported, like the rest of
	// the emulator.
	constexpr size_t kRate = 136;
	uint64_t state[25] = {};
	size_t at = 0;
	while (size - at >= kRate) {
		for (size_t i = 0; i < kRate / 8; ++i) {
			uint64_t lane = 0;
			std::memcpy(&lane, data + at + 8 * i, 8);
			state[i] ^= lane;
		}
		KeccakF(state);
		at += kRate;
	}
	uint8_t last[kRate] = {};
	std::memcpy(last, data + at, size - at);
	last[size - at] = 0x06; // SHA3 domain separation
	last[kRate - 1] |= 0x80; // final set bit of the multi-rate padding
	for (size_t i = 0; i < kRate / 8; ++i) {
		uint64_t lane = 0;
		std::memcpy(&lane, last + 8 * i, 8);
		state[i] ^= lane;
	}
	KeccakF(state);
	for (int i = 0; i < 4; ++i) {
		std::memcpy(digest + 8 * i, &state[i], 8);
	}
}

Aes128::Aes128(const uint8_t key[16]) {
	uint32_t w[44];
	for (int i = 0; i < 4; ++i) {
		w[i] = (static_cast<uint32_t>(key[4 * i]) << 24) | (static_cast<uint32_t>(key[4 * i + 1]) << 16) |
		       (static_cast<uint32_t>(key[4 * i + 2]) << 8) | static_cast<uint32_t>(key[4 * i + 3]);
	}
	uint8_t rcon = 0x01;
	for (int i = 4; i < 44; ++i) {
		uint32_t temp = w[i - 1];
		if (i % 4 == 0) {
			temp = SubWord(RotWord(temp)) ^ (static_cast<uint32_t>(rcon) << 24);
			rcon = Xtime(rcon);
		}
		w[i] = w[i - 4] ^ temp;
	}
	std::memcpy(m_round_keys, w, sizeof(m_round_keys));
}

void Aes128::EncryptBlock(const uint8_t in_block[16], uint8_t out_block[16]) const {
	uint8_t s[16];
	std::memcpy(s, in_block, 16);
	auto add_round_key = [&](int round) {
		for (int i = 0; i < 4; ++i) {
			uint32_t word = m_round_keys[4 * round + i];
			s[4 * i] ^= static_cast<uint8_t>(word >> 24);
			s[4 * i + 1] ^= static_cast<uint8_t>(word >> 16);
			s[4 * i + 2] ^= static_cast<uint8_t>(word >> 8);
			s[4 * i + 3] ^= static_cast<uint8_t>(word);
		}
	};
	add_round_key(0);
	for (int round = 1; round < 10; ++round) {
		for (int i = 0; i < 16; ++i) {
			s[i] = Sbox[s[i]];
		}
		// ShiftRows: byte i of the state maps to row i%4, column i/4.
		uint8_t t = s[1];
		s[1] = s[5];
		s[5] = s[9];
		s[9] = s[13];
		s[13] = t;
		t = s[2];
		s[2] = s[10];
		s[10] = t;
		t = s[6];
		s[6] = s[14];
		s[14] = t;
		t = s[15];
		s[15] = s[11];
		s[11] = s[7];
		s[7] = s[3];
		s[3] = t;
		// MixColumns per column.
		for (int c = 0; c < 4; ++c) {
			uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
			s[4 * c] = static_cast<uint8_t>(Xtime(a0) ^ (Xtime(a1) ^ a1) ^ a2 ^ a3);
			s[4 * c + 1] = static_cast<uint8_t>(a0 ^ Xtime(a1) ^ (Xtime(a2) ^ a2) ^ a3);
			s[4 * c + 2] = static_cast<uint8_t>(a0 ^ a1 ^ Xtime(a2) ^ (Xtime(a3) ^ a3));
			s[4 * c + 3] = static_cast<uint8_t>((Xtime(a0) ^ a0) ^ a1 ^ a2 ^ Xtime(a3));
		}
		add_round_key(round);
	}
	for (int i = 0; i < 16; ++i) {
		s[i] = Sbox[s[i]];
	}
	uint8_t t = s[1];
	s[1] = s[5];
	s[5] = s[9];
	s[9] = s[13];
	s[13] = t;
	t = s[2];
	s[2] = s[10];
	s[10] = t;
	t = s[6];
	s[6] = s[14];
	s[14] = t;
	t = s[15];
	s[15] = s[11];
	s[11] = s[7];
	s[7] = s[3];
	s[3] = t;
	add_round_key(10);
	std::memcpy(out_block, s, 16);
}

void Aes128::DecryptBlock(const uint8_t in_block[16], uint8_t out_block[16]) const {
	// Exact inversion of EncryptBlock: every forward step is undone in reverse order. The
	// forward round r is [SubBytes, ShiftRows, MixColumns, AddRoundKey(r)], so its undo is
	// [AddRoundKey(r), InvMixColumns, InvShiftRows, InvSubBytes] - plain round keys.
	uint8_t s[16];
	std::memcpy(s, in_block, 16);
	auto add_round_key = [&](int round) {
		for (int i = 0; i < 4; ++i) {
			uint32_t word = m_round_keys[4 * round + i];
			s[4 * i] ^= static_cast<uint8_t>(word >> 24);
			s[4 * i + 1] ^= static_cast<uint8_t>(word >> 16);
			s[4 * i + 2] ^= static_cast<uint8_t>(word >> 8);
			s[4 * i + 3] ^= static_cast<uint8_t>(word);
		}
	};
	auto inv_shift_rows = [&]() {
		uint8_t t = s[13];
		s[13] = s[9];
		s[9]  = s[5];
		s[5]  = s[1];
		s[1]  = t;
		t = s[10];
		s[10] = s[2];
		s[2]  = t;
		t = s[14];
		s[14] = s[6];
		s[6]  = t;
		t = s[3];
		s[3]  = s[7];
		s[7]  = s[11];
		s[11] = s[15];
		s[15] = t;
	};
	auto inv_sub_bytes = [&]() {
		for (int i = 0; i < 16; ++i) {
			s[i] = InvSbox[s[i]];
		}
	};
	auto inv_mix_columns = [&]() {
		for (int c = 0; c < 4; ++c) {
			uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
			s[4 * c] = static_cast<uint8_t>(MulGF(a0, 14) ^ MulGF(a1, 11) ^ MulGF(a2, 13) ^ MulGF(a3, 9));
			s[4 * c + 1] = static_cast<uint8_t>(MulGF(a0, 9) ^ MulGF(a1, 14) ^ MulGF(a2, 11) ^ MulGF(a3, 13));
			s[4 * c + 2] = static_cast<uint8_t>(MulGF(a0, 13) ^ MulGF(a1, 9) ^ MulGF(a2, 14) ^ MulGF(a3, 11));
			s[4 * c + 3] = static_cast<uint8_t>(MulGF(a0, 11) ^ MulGF(a1, 13) ^ MulGF(a2, 9) ^ MulGF(a3, 14));
		}
	};
	add_round_key(10);
	inv_shift_rows();
	inv_sub_bytes();
	for (int round = 9; round >= 1; --round) {
		add_round_key(round);
		inv_mix_columns();
		inv_shift_rows();
		inv_sub_bytes();
	}
	add_round_key(0);
	std::memcpy(out_block, s, 16);
}

void AesEcbEncrypt(const Aes128& aes, const uint8_t* in, uint8_t* out, size_t size) {
	for (size_t at = 0; at + 16 <= size; at += 16) {
		aes.EncryptBlock(in + at, out + at);
	}
}

void AesEcbDecrypt(const Aes128& aes, const uint8_t* in, uint8_t* out, size_t size) {
	for (size_t at = 0; at + 16 <= size; at += 16) {
		aes.DecryptBlock(in + at, out + at);
	}
}

void AesCbcEncrypt(const Aes128& aes, const uint8_t iv[16], const uint8_t* in, uint8_t* out, size_t size) {
	uint8_t feedback[16];
	std::memcpy(feedback, iv, 16);
	for (size_t at = 0; at + 16 <= size; at += 16) {
		for (int i = 0; i < 16; ++i) {
			feedback[i] ^= in[at + i];
		}
		aes.EncryptBlock(feedback, feedback);
		std::memcpy(out + at, feedback, 16);
	}
}

void AesCbcDecrypt(const Aes128& aes, const uint8_t iv[16], const uint8_t* in, uint8_t* out, size_t size) {
	uint8_t feedback[16];
	std::memcpy(feedback, iv, 16);
	for (size_t at = 0; at + 16 <= size; at += 16) {
		uint8_t cipher[16];
		std::memcpy(cipher, in + at, 16);
		aes.DecryptBlock(cipher, out + at);
		for (int i = 0; i < 16; ++i) {
			out[at + i] ^= feedback[i];
		}
		std::memcpy(feedback, cipher, 16);
	}
}

AesXts::AesXts(const uint8_t data_key[16], const uint8_t tweak_key[16])
    : m_data(data_key), m_tweak(tweak_key) {}

void AesXts::Crypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector, bool encrypt) const {
	uint8_t tweak[16];
	std::memset(tweak, 0, sizeof(tweak));
	std::memcpy(tweak, &sector, sizeof(sector)); // little-endian u128; high 8 bytes stay zero
	uint8_t encrypted_tweak[16];
	m_tweak.EncryptBlock(tweak, encrypted_tweak);
	uint8_t current[16];
	std::memcpy(current, encrypted_tweak, 16);
	for (size_t at = 0; at < size; at += 16) {
		for (int i = 0; i < 16; ++i) {
			out[at + i] = in[at + i] ^ current[i];
		}
		int feedback = 0;
		for (int j = 0; j < 16; ++j) {
			const int next = current[j] >> 7;
			current[j] = static_cast<uint8_t>((current[j] << 1) | feedback);
			feedback = next;
		}
		if (feedback != 0) {
			current[0] ^= 0x87;
		}
	}
	const Aes128& aes = m_data;
	if (encrypt) {
		AesEcbEncrypt(aes, out, out, size);
	} else {
		AesEcbDecrypt(aes, out, out, size);
	}
	std::memcpy(current, encrypted_tweak, 16);
	for (size_t at = 0; at < size; at += 16) {
		for (int i = 0; i < 16; ++i) {
			out[at + i] ^= current[i];
		}
		int feedback = 0;
		for (int j = 0; j < 16; ++j) {
			const int next = current[j] >> 7;
			current[j] = static_cast<uint8_t>((current[j] << 1) | feedback);
			feedback = next;
		}
		if (feedback != 0) {
			current[0] ^= 0x87;
		}
	}
}

void AesXts::Decrypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector) const {
	Crypt(in, out, size, sector, false);
}

void AesXts::Encrypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector) const {
	Crypt(in, out, size, sector, true);
}

} // namespace Common::PkgCrypto
