#ifndef KYTY_COMMON_PKGCRYPTO_H_
#define KYTY_COMMON_PKGCRYPTO_H_

#include <cstddef>
#include <cstdint>

// Self-contained crypto primitives for the PS5 package readers (FPKG/FFPFSC
// backends in pkgFpkg.cpp / pkgPfsArchive.cpp). Written from the public
// standards: SHA-256 (FIPS 180-4), HMAC (RFC 2104), SHA3-256/Keccak (FIPS
// 202), AES-128 (FIPS 197), CBC and XTS (IEEE 1619). No external library.

namespace Common::PkgCrypto {

using Digest = uint8_t[32];

void Sha256(const uint8_t* data, size_t size, Digest digest);
void HmacSha256(const uint8_t* key, size_t key_size, const uint8_t* data, size_t size, Digest mac);
void Sha3_256(const uint8_t* data, size_t size, Digest digest);

// AES-128 with both directions. The outer PFS needs AES-XTS (decryption and
// tweak encryption) and the CNT entry protection needs AES-CBC decryption;
// the test fixture builders need the encryption directions as well.
class Aes128 {
public:
	explicit Aes128(const uint8_t key[16]);

	void EncryptBlock(const uint8_t in_block[16], uint8_t out_block[16]) const;
	void DecryptBlock(const uint8_t in_block[16], uint8_t out_block[16]) const;

	Aes128(const Aes128&)            = delete;
	Aes128& operator=(const Aes128&) = delete;

	// Test-only introspection: the raw big-endian key schedule words.
	[[nodiscard]] const uint32_t* RoundKeys() const { return m_round_keys; }

private:
	uint32_t m_round_keys[44] {};
};

// Electronic codebook over a whole buffer: every 16-byte block independently.
void AesEcbEncrypt(const Aes128& aes, const uint8_t* in, uint8_t* out, size_t size);
void AesEcbDecrypt(const Aes128& aes, const uint8_t* in, uint8_t* out, size_t size);

// CBC without padding; size must be a multiple of 16. The IV is read (and
// updated by the caller across calls when chaining is desired).
void AesCbcEncrypt(const Aes128& aes, const uint8_t iv[16], const uint8_t* in, uint8_t* out, size_t size);
void AesCbcDecrypt(const Aes128& aes, const uint8_t iv[16], const uint8_t* in, uint8_t* out, size_t size);

// AES-128-XTS as used by the PS5 outer PFS: each data unit (a whole 64 KiB
// PFS block, a multiple of 16) is one XTS sector. The tweak is the
// little-endian u128 sector index; ciphertext stealing is never needed here.
class AesXts {
public:
	AesXts(const uint8_t data_key[16], const uint8_t tweak_key[16]);

	void Decrypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector) const;
	void Encrypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector) const;

	AesXts(const AesXts&)            = delete;
	AesXts& operator=(const AesXts&) = delete;

private:
	void Crypt(const uint8_t* in, uint8_t* out, size_t size, uint64_t sector, bool encrypt) const;

	Aes128 m_data;
	Aes128 m_tweak;
};

} // namespace Common::PkgCrypto

#endif /* KYTY_COMMON_PKGCRYPTO_H_ */
