// Standalone known-answer tests for Common::PkgCrypto (SHA-256, SHA3-256,
// HMAC-SHA256, AES-128 ECB/CBC/XTS). Vectors from FIPS 180-4, FIPS 202,
// RFC 4231 and FIPS 197; XTS round-trip is self-checking.

#include "common/pkgCrypto.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

void Check(bool value, const char* text) {
	if (!value) {
		std::fprintf(stderr, "pkgCryptoTests: failed: %s\n", text);
		std::abort();
	}
}

bool HexEqual(const uint8_t* data, size_t size, const char* hex) {
	for (size_t i = 0; i < size; ++i) {
		char hi = hex[2 * i];
		char lo = hex[2 * i + 1];
		auto nibble = [](char c) -> uint8_t {
			if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
			if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
			if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
			return 0xff;
		};
		uint8_t want = static_cast<uint8_t>((nibble(hi) << 4) | nibble(lo));
		if (data[i] != want) {
			return false;
		}
	}
	return true;
}

void PrintHex(const uint8_t* data, size_t size) {
	for (size_t i = 0; i < size; ++i) {
		std::fprintf(stderr, "%02x", data[i]);
	}
}

} // namespace

int main() {
	// ---------- SHA-256 (FIPS 180-4) ----------
	{
		Common::PkgCrypto::Digest d{};
		Common::PkgCrypto::Sha256(nullptr, 0, d);
		Check(HexEqual(d, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
		      "sha256 empty");
		const char msg[] = "abc";
		Common::PkgCrypto::Sha256(reinterpret_cast<const uint8_t*>(msg), 3, d);
		Check(HexEqual(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
		      "sha256 abc");
	}

	// ---------- SHA3-256 (FIPS 202) ----------
	{
		Common::PkgCrypto::Digest d{};
		Common::PkgCrypto::Sha3_256(nullptr, 0, d);
		Check(HexEqual(d, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
		      "sha3_256 empty");
		const char msg[] = "abc";
		Common::PkgCrypto::Sha3_256(reinterpret_cast<const uint8_t*>(msg), 3, d);
		Check(HexEqual(d, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
		      "sha3_256 abc");
	}

	// ---------- HMAC-SHA256 (RFC 4231 test case 2) ----------
	{
		uint8_t key[20];
		std::memset(key, 0x0b, sizeof(key));
		const char data[] = "Hi There";
		Common::PkgCrypto::Digest mac{};
		Common::PkgCrypto::HmacSha256(key, sizeof(key),
		                              reinterpret_cast<const uint8_t*>(data), sizeof(data) - 1, mac);
		Check(HexEqual(mac, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
		      "hmac-sha256 rfc4231 case2");
	}

	// ---------- AES-128 ECB (FIPS 197) ----------
	{
		const uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                         0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
		const uint8_t pt[16]  = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
		const uint8_t want[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
		                          0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
		Common::PkgCrypto::Aes128 aes(key);
		uint8_t ct[16] = {};
		aes.EncryptBlock(pt, ct);
		Check(std::memcmp(ct, want, 16) == 0, "aes-128 ecb encrypt");
		uint8_t pt2[16] = {};
		aes.DecryptBlock(ct, pt2);
		Check(std::memcmp(pt2, pt, 16) == 0, "aes-128 ecb decrypt");
	}

	// ---------- AES-128 CBC ----------
	{
		const uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                         0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
		const uint8_t iv[16]  = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                         0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
		const uint8_t pt[32]  = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		                         0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
		Common::PkgCrypto::Aes128 aes(key);
		uint8_t ct[32] = {};
		Common::PkgCrypto::AesCbcEncrypt(aes, iv, pt, ct, 32);
		uint8_t rt[32] = {};
		Common::PkgCrypto::AesCbcDecrypt(aes, iv, ct, rt, 32);
		Check(std::memcmp(rt, pt, 32) == 0, "aes-128 cbc round-trip");
	}

	// ---------- AES-128 XTS ----------
	{
		const uint8_t data_key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                              0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
		const uint8_t tweak_key[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		                               0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
		uint8_t pt[64] = {};
		for (int i = 0; i < 64; ++i) pt[i] = static_cast<uint8_t>(i * 3 + 1);
		Common::PkgCrypto::AesXts xts(data_key, tweak_key);
		uint8_t ct[64] = {};
		xts.Encrypt(pt, ct, 64, 3);
		uint8_t rt[64] = {};
		xts.Decrypt(ct, rt, 64, 3);
		Check(std::memcmp(rt, pt, 64) == 0, "aes-128 xts round-trip sector 3");
		// Encrypting the same plaintext at a different sector must differ.
		uint8_t ct2[64] = {};
		xts.Encrypt(pt, ct2, 64, 7);
		Check(std::memcmp(ct, ct2, 64) != 0, "aes-128 xts tweak sensitivity");
	}

	// ---------- SHA3-256 multi-block (> 136 bytes) ----------
	{
		std::string msg;
		msg.reserve(200);
		for (int i = 0; i < 200; ++i) {
			msg.push_back(static_cast<char>('A' + (i % 26)));
		}
		Common::PkgCrypto::Digest d{};
		Common::PkgCrypto::Sha3_256(reinterpret_cast<const uint8_t*>(msg.data()),
		                            msg.size(), d);
		Check(HexEqual(d, 32, "b268a713d7767d0d01ddd145d66d250432103b0290381f50d4f76159b6d83cd0"),
		      "sha3_256 multi-block");
	}

	std::printf("pkgCryptoTests: all cases passed\n");
	return 0;
}
